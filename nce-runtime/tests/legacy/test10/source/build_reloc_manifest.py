#!/usr/bin/env python3
"""Gera relocacoes AArch64 internas verificaveis do SDK sem tocar no original.

As relocações sem destino local seguro ficam classificadas, não fabricadas.
O manifesto é aplicado pela execução experimental antes de instalar permissões RX/R.
"""
from __future__ import annotations
import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path
from inspect_sdk_relocs import get_dynamic, dump_relocs, unpack_nso, u64

MAGIC = b'NS4RELA2'
RECORD = struct.Struct('<IIQQ')
SUPPORTED = {257: 'ABS64', 1025: 'GLOB_DAT', 1026: 'JUMP_SLOT', 1027: 'RELATIVE'}
IMAGE_SIZE = 0x1000000
HELPER_SLOT = 0xC33ED0
REQUIRED = {
    0xC3AC90: ('_ZN2nn2os6detail16g_OsBootParamterE', 0xCCC500, 1025),
    0xC344D0: ('_ZN2nn2os6detail23SetupThreadObjectUnsafeEPNS0_10ThreadTypeEPFvPvES4_S4_mi', 0x333FB0, 1026),
    0xC29D98: ('memset', 0x50A370, 1026),
}


def target_for_relocation(typ, sym_index, value, shndx, addend):
    """Devolve (target relativo ao módulo, causa de deferimento)."""
    if typ not in SUPPORTED:
        return None, 'unsupported_type'
    if typ == 1027:  # R_AARCH64_RELATIVE: B + A
        if sym_index != 0:
            return None, 'relative_with_symbol'
        return int(addend), None
    if shndx in (None, 0, 0xFFF1, 0xFFF2) or value is None:
        return None, 'unresolved_or_special_symbol'
    return int(value) + int(addend), None


def main():
    if len(sys.argv) != 3:
        raise ValueError('Uso: build_reloc_manifest.py <SDK original> <sdk_sections.bin>')
    sdk, bundle = map(Path, sys.argv[1:])
    mem, sections, bss = unpack_nso(sdk)
    dynamic = get_dynamic(mem, sections[0][1])
    if len(dynamic) != 1:
        raise ValueError('Tabelas MOD0 inesperadas; não interpretar endereços ambiguamente')
    relocs = dump_relocs(mem, dynamic[0])
    ro_begin, ro_end = sections[1][0], sections[1][0] + len(sections[1][1])
    data_begin = sections[2][0]
    data_end = data_begin + len(sections[2][1]) + bss
    image_end = max(data_end, ro_end)
    selected = {}
    deferred = Counter()
    deferred_examples = {}
    supported_types = Counter()

    def defer(reason, name, offset, typ):
        deferred[reason] += 1
        key = str(reason)
        if len(deferred_examples.get(key, [])) < 5:
            deferred_examples.setdefault(key, []).append({'name': name, 'offset': hex(offset), 'type': typ})

    for offset, typ, sym_index, name, value, shndx, addend, label in relocs:
        target, reason = target_for_relocation(typ, sym_index, value, shndx, addend)
        if reason:
            defer(reason, name, offset, typ)
            continue
        # Uma relocação não deve modificar código original.
        where = ((ro_begin <= offset and offset + 8 <= ro_end) or
                 (data_begin <= offset and offset + 8 <= data_end))
        if not where or offset % 8:
            defer('unsafe_write_location', name, offset, typ)
            continue
        if not 0 <= target < image_end:
            defer('target_outside_sdk', name, offset, typ)
            continue
        raw = u64(mem, offset)
        record = (offset, typ, target, raw)
        if offset in selected:
            if selected[offset][0] != record:
                raise ValueError(f'RELA conflitante em SDK+{offset:x}')
            continue
        selected[offset] = (record, name)
        supported_types[typ] += 1

    if len(selected) > 32000:
        raise ValueError('Manifesto excede limite bounded')
    helper = selected.get(HELPER_SLOT)
    if not helper or helper[0][1] != 1026 or not 0 <= helper[0][2] < sections[0][0] + len(sections[0][1]):
        raise ValueError('PLT+536930 sem helper interno executável verificado')
    if helper[0][3] != 0x522050:
        raise ValueError('Valor original do slot helper mudou')
    for off, (expected_name, expected_target, expected_type) in REQUIRED.items():
        if off not in selected:
            raise ValueError(f'RELA obrigatória ausente SDK+{off:x}')
        record, name = selected[off]
        if (name, record[2], record[1]) != (expected_name, expected_target, expected_type):
            raise ValueError(f'RELA obrigatória divergente SDK+{off:x}: {name!r} {record}')

    # Garantia: o BL do helper é original, não um salto adivinhado.
    call_pc = 0x334000
    inst = struct.unpack_from('<I', mem, call_pc)[0]
    if (inst & 0xFC000000) != 0x94000000:
        raise ValueError('SDK+334000 não contém BL original')
    imm = inst & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    if call_pc + imm * 4 != 0x536930:
        raise ValueError('BL do helper não leva a PLT+536930')
    if struct.unpack_from('<I', mem, 0x53693c)[0] != 0xD61F0220:
        raise ValueError('PLT helper não termina em BR X17')

    original = bundle.read_bytes()
    if not original.startswith(b'NS4PCK01'):
        raise ValueError('Bundle de segmentos inválido')
    if MAGIC in original:
        raise ValueError('Manifesto já anexado; execute pack_segments.py novamente')
    records = [selected[off][0] for off in sorted(selected)]
    trailer = MAGIC + struct.pack('<II', len(records), sum(deferred.values()))
    trailer += b''.join(RECORD.pack(*r) for r in records)
    bundle.write_bytes(original + trailer)
    metadata = {
        'sdk_sha256': hashlib.sha256(sdk.read_bytes()).hexdigest(),
        'all_relocations_parsed': len(relocs),
        'internal_applied_count': len(records),
        'counts_by_type': {SUPPORTED[k]: supported_types[k] for k in sorted(SUPPORTED)},
        'deferred_by_reason': dict(deferred),
        'deferred_examples': deferred_examples,
        'deferred_count': sum(deferred.values()),
        'helper': {'got': hex(HELPER_SLOT), 'symbol': helper[1], 'target_offset': hex(helper[0][2])},
        'manifest_sha256': hashlib.sha256(trailer).hexdigest(),
        'package_sha256': hashlib.sha256(original + trailer).hexdigest(),
        'notes': ['RELATIVE=B+A e ABS64/GLOB_DAT/JUMP_SLOT=S+A, somente alvos internos.',
                  'Símbolos externos e casos sem contrato seguro ficam não resolvidos.',
                  'Não executa construtores de rtld, init arrays nem aplica relocações em outros módulos.',
                  'Não é loader de SDK completo nem prova de startup.']
    }
    (bundle.parent / 'relocation_manifest.json').write_text(json.dumps(metadata, indent=2, ensure_ascii=False)+'\n')
    print('=== RELOCAÇÕES SDK ===')
    print('Total original:', len(relocs))
    print('Aplicáveis internas:', len(records), dict(metadata['counts_by_type']))
    print('Deferidas:', sum(deferred.values()), dict(deferred))
    print('Helper:', helper[1], 'SDK+' + format(helper[0][2], 'x'))
    print('Pacote:', len(original + trailer), 'bytes; SHA256', metadata['package_sha256'])

if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'ERRO DE RELOCAÇÃO: {exc}', file=sys.stderr)
        raise SystemExit(2)
