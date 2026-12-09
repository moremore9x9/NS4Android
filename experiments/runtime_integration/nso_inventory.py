"""Leitor *sparse* de NSO0 Switch, para os oráculos locais do NS4Android.

Reconstrução independente a partir do contrato do nce-runtime/src/nso.cpp
fornecido pelo proprietário do projeto. O código NÃO contém conteúdo do jogo.

Compatibilidade principal: SparseNso(path, False/True), .segments (dicts),
.image_size, .mod_fields e .read(guest_offset, size).

Apenas os três segmentos NSO são descomprimidos. BSS é representado por
intervalo lógico, sem reservar o BSS enorme do main. Nenhum dado é fabricado
para lacunas não mapeadas. Falhas geram ValueError com contexto.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct
from typing import Any

_PAGE = 4096
_MAX_INITIALIZED = 64 * 1024 * 1024
_MAX_OFFSET = 1 << 32
_MAX_DYNAMIC = 4096


class NsoFormatError(ValueError):
    """NSO inválido, truncado ou fora do perfil suportado."""


def _ensure(ok: bool, message: str) -> None:
    if not ok:
        raise NsoFormatError(message)


def _u(data: bytes | bytearray, off: int, size: int, label: str) -> int:
    _ensure(off >= 0 and size >= 0 and off <= len(data) and size <= len(data) - off,
            f"{label}: offset 0x{off:x}, size 0x{size:x} fora do backing")
    return int.from_bytes(data[off:off + size], "little")


def _signed32(value: int) -> int:
    return value if value < (1 << 31) else value - (1 << 32)


def _lz4_block(payload: bytes, expected: int) -> bytes:
    """LZ4 raw block, com checagem de limites como em nso.cpp.

    Não aceita frame LZ4, offsets ainda não escritos, nem saída parcial.
    O crescimento de backreference usa fatias, sem loop byte-a-byte caro.
    """
    out = bytearray()
    ip = 0
    while ip < len(payload):
        token = payload[ip]
        ip += 1
        literal = token >> 4
        if literal == 15:
            while True:
                _ensure(ip < len(payload), "LZ4: comprimento literal truncado")
                part = payload[ip]
                ip += 1
                literal += part
                _ensure(literal <= expected, "LZ4: literais excedem saída")
                if part != 255:
                    break
        _ensure(literal <= len(payload) - ip and literal <= expected - len(out),
                "LZ4: literais fora de limites")
        out.extend(payload[ip:ip + literal])
        ip += literal
        if ip == len(payload):
            break
        _ensure(len(payload) - ip >= 2, "LZ4: offset de match truncado")
        offset = payload[ip] | (payload[ip + 1] << 8)
        ip += 2
        _ensure(offset > 0 and offset <= len(out), "LZ4: referência inválida")
        match = token & 15
        if match == 15:
            while True:
                _ensure(ip < len(payload), "LZ4: comprimento de match truncado")
                part = payload[ip]
                ip += 1
                match += part
                _ensure(match <= expected, "LZ4: match excede saída")
                if part != 255:
                    break
        match += 4
        _ensure(match <= expected - len(out), "LZ4: backreference excede saída")
        while match:
            n = min(match, offset)
            out.extend(out[-offset:][:n])
            match -= n
    _ensure(len(out) == expected, f"LZ4: tamanho {len(out)} diferente de {expected}")
    return bytes(out)


class SparseNso:
    """NSO com endereçamento por offset da imagem original (sem ASLR).

    O segundo argumento booleano é aceito para compatibilidade com os
    scripts antigos; ambos os valores preservam validação e leitura sparse.
    Não se pressupõe semântica adicional do sinalizador original ausente.
    """

    def __init__(self, path: str | Path, detailed: bool = False,
                 *, expected_sha256: str | None = None):
        self.path = Path(path)
        _ensure(0x100 <= self.path.stat().st_size <= _MAX_INITIALIZED,
                f"NSO file: tamanho inválido (máximo 64 MiB): {self.path}")
        raw = self.path.read_bytes()
        self.sha256 = hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None:
            _ensure(self.sha256 == expected_sha256,
                    f"NSO SHA-256 divergente: {self.path}: {self.sha256}")
        _ensure(len(raw) >= 0x100 and raw[:4] == b"NSO0", "NSO0: header/magic inválido")
        _ensure(_u(raw, 4, 4, "versão") == 0, "NSO0: versão não suportada")
        flags = _u(raw, 0x0c, 4, "flags")
        _ensure(not flags & ~0x3f, "NSO0: flags desconhecidas")
        self.flags = flags
        self.build_id = raw[0x40:0x60].hex()
        self.segments: list[dict[str, Any]] = []
        total = 0
        for index, name in enumerate(("text", "rodata", "data")):
            base = 0x10 + index * 16
            file_off = _u(raw, base, 4, f"{name}.file_off")
            mem_off = _u(raw, base + 4, 4, f"{name}.offset")
            size = _u(raw, base + 8, 4, f"{name}.size")
            compressed_bytes = _u(raw, 0x60 + index * 4, 4, f"{name}.compressed_size")
            _ensure(0 < size <= _MAX_INITIALIZED and total <= _MAX_INITIALIZED - size,
                    f"{name}: tamanho inicializado excede 64 MiB")
            _ensure(mem_off + size <= _MAX_OFFSET, f"{name}: VA relativa excede 32 bits")
            compressed = bool(flags & (1 << index))
            stored = compressed_bytes if compressed else size
            _ensure(stored > 0 and file_off <= len(raw) and stored <= len(raw) - file_off,
                    f"{name}: dados truncados em 0x{file_off:x}")
            content = (_lz4_block(raw[file_off:file_off + stored], size) if compressed
                       else bytes(raw[file_off:file_off + stored]))
            verified = False
            if flags & (1 << (3 + index)):
                wanted = raw[0xa0 + index * 32:0xa0 + (index + 1) * 32]
                _ensure(hashlib.sha256(content).digest() == wanted,
                        f"{name}: hash descomprimido divergente")
                verified = True
            self.segments.append({"name": name, "offset": mem_off,
                                  "size": size, "end": mem_off + size,
                                  "file_offset": file_off, "stored_size": stored,
                                  "compressed": compressed, "hash_verified": verified,
                                  "permissions": (5, 1, 3)[index], "content": content})
            total += size
        for i, seg in enumerate(self.segments):
            for other in self.segments[i + 1:]:
                _ensure(seg["end"] <= other["offset"] or other["end"] <= seg["offset"],
                        f"NSO0: segmentos {seg['name']} e {other['name']} sobrepostos")

        data = self.segments[2]
        self.header_zero_fill_begin = data["end"]
        self.header_zero_fill_end = data["end"] + _u(raw, 0x3c, 4, "BSS size")
        _ensure(self.header_zero_fill_end <= _MAX_OFFSET, "BSS: limite VA excedido")
        for seg in self.segments[:2]:
            _ensure(seg["end"] <= self.header_zero_fill_begin or
                    self.header_zero_fill_end <= seg["offset"],
                    f"BSS sobrepõe {seg['name']}")
        self.image_end = max(self.header_zero_fill_end, *(s["end"] for s in self.segments))
        self.image_size = (self.image_end + _PAGE - 1) & ~(_PAGE - 1)
        # O word de offset 4 pertence à imagem do NSO, NÃO ao header do arquivo.
        mod0 = self._read_int(4, 4)
        _ensure(self.read(mod0, 4) == b"MOD0", "MOD0: magic/range inválido")
        self.mod0 = mod0

        def rel(field: int) -> int:
            value = self.mod0 + _signed32(self._read_int(self.mod0 + field, 4))
            _ensure(0 <= value <= _MAX_OFFSET, f"MOD0: offset relativo {field} inválido")
            return value

        # Campos MOD0 padrão; endereços relativos à imagem, não VAs do processo.
        dynamic = rel(4)
        bss_start = rel(8)
        bss_end = rel(12)
        _ensure(self.header_zero_fill_begin <= bss_start <= bss_end <= self.header_zero_fill_end,
                "MOD0: BSS fora do zero-fill do header")
        self.mod_fields = {"dynamic": dynamic, "bss_start": bss_start,
                           "bss_end": bss_end, "eh_frame_hdr_start": rel(16),
                           "eh_frame_hdr_end": rel(20), "module_object": rel(24)}
        self.bss_start = bss_start
        self.bss_end = bss_end
        self.dynamic_entries: list[tuple[int, int]] = []
        self.dynamic: dict[int, int] = {}
        for index in range(_MAX_DYNAMIC):
            at = dynamic + index * 16
            entry = self.read(at, 16)
            tag, value = struct.unpack("<qQ", entry)
            if tag == 0:
                break
            self.dynamic_entries.append((tag, value))
            if tag != 1:
                _ensure(tag not in self.dynamic, f"DYNAMIC: tag duplicada {tag}")
            self.dynamic[tag] = value
        else:
            raise NsoFormatError("DYNAMIC: DT_NULL ausente nos primeiros 4096 registros")
        self.detailed = bool(detailed)

    def _read_int(self, offset: int, width: int) -> int:
        return int.from_bytes(self.read(offset, width), "little")

    def read(self, offset: int, size: int) -> bytes:
        """Lê dados originais descomprimidos ou BSS zero, nunca gaps.

        Consulta por intervalos; não materializa BSS. O formato de segmentos
        segue o usado por scripts de auditoria (`offset`, `size`, `end`, `content`).
        """
        _ensure(isinstance(offset, int) and isinstance(size, int) and
                0 <= offset <= _MAX_OFFSET and 0 <= size <= _MAX_INITIALIZED and
                size <= _MAX_OFFSET - offset, "NSO: leitura lógica inválida")
        if size == 0:
            return b""
        pieces: list[bytes] = []
        pos = offset
        remaining = size
        while remaining:
            matched = False
            for seg in self.segments:
                if seg["offset"] <= pos < seg["end"]:
                    n = min(remaining, seg["end"] - pos)
                    local = pos - seg["offset"]
                    pieces.append(seg["content"][local:local + n])
                    remaining -= n
                    pos += n
                    matched = True
                    break
            if matched:
                continue
            if self.header_zero_fill_begin <= pos < self.header_zero_fill_end:
                n = min(remaining, self.header_zero_fill_end - pos)
                pieces.append(bytes(n))
                remaining -= n
                pos += n
            else:
                raise NsoFormatError(f"NSO: leitura em gap 0x{pos:x} (início 0x{offset:x})")
        return b"".join(pieces)


__all__ = ["SparseNso", "NsoFormatError"]
