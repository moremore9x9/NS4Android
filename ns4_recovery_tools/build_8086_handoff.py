#!/usr/bin/env python3
"""Monta uma remessa focal 8086 para editar o renderer fora do Codex.

Inclui APENAS fontes selecionados do runtime e os dois shaders Maxwell
previamente capturados. Nunca inclui os seis NSOs, NSP, ROMFS ou chaves.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import zipfile

EXPECTED = {
    "vertexb": ("shader-1-17184063536.bin", "c9660d471073c4100ed36acecde53b0b1e428571222dc8475b881958fd5010e4", "0x400400030"),
    "fragment": ("shader-5-17184129072.bin", "74aedbd71402661a680fcd0e8e97afe55e74100234585ae997e0614730969b7a", "0x400410030"),
}
REQUIRED = (
    "nce-runtime/src/ipc.cpp",
    "nce-runtime/src/vulkan_draw.cpp",
    "nce-runtime/include/nce/ipc.hpp",
    "nce-runtime/include/nce/vulkan_draw.hpp",
    "nce-runtime/tests/integration/boot_thread.cpp",
    "nce-runtime/CMakeLists.txt",
    "nce-runtime/tools/run_phase11c6.py",
    "nce-runtime/tools/run_phase11o.py",
    "nce-runtime/reports/phase11ag/summary.json",
)
OPTIONAL = (
    "nce-runtime/docs/PHASE11AG_REPORT.md",
    "nce-runtime/src/process_sync.cpp",
    "nce-runtime/include/nce/process_sync.hpp",
    "references/p5r/tools/maxwell/spirv_harness/Exports.cs",
)


def make_bundle(root: Path, out: Path) -> dict:
    root = root.resolve()
    missing = [name for name in REQUIRED if not (root / name).is_file()]
    if missing:
        raise ValueError("Arquivos de integração ausentes: " + ", ".join(missing))
    capturedir = root / "private/shader8086"
    manifest_path = capturedir / "capture8086.manifest.json"
    metadata = json.loads(manifest_path.read_text(encoding="utf-8"))
    recorded = {item["stage"]: item for item in metadata["shaders"]}
    summary = json.loads((root / "nce-runtime/reports/phase11ag/summary.json").read_text(encoding="utf-8"))
    if summary.get("status") != "ORIGINAL_MALI_DRAW_COMMITTED":
        raise ValueError("Não é o baseline bem-sucedido da 11AG")
    blockers = summary.get("next_blocker", [])
    if len(blockers) < 2 or any(int(b.get("packet", -1)) != 8086 for b in blockers[:2]):
        raise ValueError("Fronteira 8086 não confirmada pelas duas bases")
    files = list(REQUIRED) + [p for p in OPTIONAL if (root / p).is_file()]
    info = {}
    for stage, (name, expected_sha, va) in EXPECTED.items():
        item = recorded.get(stage)
        if not item or item.get("filename") != name or item.get("sha256") != expected_sha or item.get("gpu_va") != va:
            raise ValueError("Manifesto da captura não corresponde ao shader " + stage)
        path = capturedir / name
        if not path.is_file() or path.is_symlink():
            raise ValueError("Arquivo do shader indisponível ou link simbólico: " + name)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if path.stat().st_size != 4048 or digest != expected_sha:
            raise ValueError("Shader não autenticado: " + name)
        for b in blockers[:2]:
            if b["vertex" if stage == "vertexb" else "fragment"].get("sha256") != expected_sha:
                raise ValueError("Shader diverge da evidência 11AG: " + stage)
        info[stage] = {"name": name, "sha256": digest, "gpu_va": va,
                       "sph_first_u32": hex(int.from_bytes(path.read_bytes()[:4], "little"))}
        files.append("private/shader8086/" + name)
    files.append("private/shader8086/capture8086.manifest.json")
    for rel in files:
        path = root / rel
        if not path.is_file() or path.is_symlink():
            raise ValueError("Arquivo incorreto ou link simbólico: " + rel)
        if path.stat().st_size > 15 * 1024 * 1024:
            raise ValueError("Arquivo muito grande para esta remessa: " + rel)
    if out.resolve().is_relative_to(root / "private/extracted"):
        raise ValueError("ZIP não deve ser salvo junto aos dados extraídos")
    out.parent.mkdir(parents=True, exist_ok=True)
    note = (
        "NS4Android — remessa focal para implementar suporte a shaders do pacote 8086.\n"
        "Base 11AG: draw8074 OK; 8086 pendente.\n"
        "Fontes inclusos são os atuais do projeto. Os dois .bin contêm código do jogo; ",
        "mantenha o arquivo privado. Sem NSOs, chaves, NSP nem RomFS.\n"
        "Implementação desejada: traduzir e cachear novos shaders por código+estado,\n"
        "generalizar vertex input e manter journal/ACK/fence do 8074.\n"
        "Não declarar o 8086 executado sem boot real e evidência Vulkan.\n"
    )
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=8) as z:
        z.writestr("REMESSA_8086_LEIA.md", "".join(note))
        for rel in files:
            z.write(root / rel, arcname=rel)
    return {"path": str(out), "files": len(files), "shaders": info}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=Path.cwd())
    p.add_argument("--out", type=Path, default=Path("ns4_8086_handoff.zip"))
    args = p.parse_args()
    try:
        result = make_bundle(args.root, args.out)
    except (ValueError, OSError, KeyError, TypeError, json.JSONDecodeError) as e:
        p.exit(2, f"ERRO: {e}\n")
    print(f"PACOTE PRONTO: {result['path']} ({result['files']} arquivos)")
    for stage, item in result["shaders"].items():
        print(f"  {stage}: SHA={item['sha256']} SPH={item['sph_first_u32']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
