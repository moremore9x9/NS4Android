#!/usr/bin/env python3
"""Copia e verifica os 2 shaders Maxwell do draw 8086 capturados no POCO.

Somente arquivos já presentes no diretório privado do runner, não executa
boot, não altera GPU e não envia conteúdo pela rede. Não publica dados que
não confiram com os SHA-256 medidos nos dois boots da Fase 11AG.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

CAPTURES = (
    ("vertexb", 1, 0x400400030,
     "c9660d471073c4100ed36acecde53b0b1e428571222dc8475b881958fd5010e4"),
    ("fragment", 5, 0x400410030,
     "74aedbd71402661a680fcd0e8e97afe55e74100234585ae997e0614730969b7a"),
)


def collect(adb: str, serial: str | None, remote: str, out: Path, dry: bool) -> int:
    if not remote.startswith("/data/local/tmp/ns4-11z/") or ".." in remote.split("/"):
        raise ValueError("Diretório remoto fora de /data/local/tmp/ns4-11z")
    out.mkdir(parents=True, exist_ok=True)
    manifest = []
    for kind, stage, addr, wanted in CAPTURES:
        filename = f"shader-{stage}-{addr}.bin"
        remote_file = remote.rstrip("/") + "/" + filename
        if dry:
            print(f"CAPTURA PREVISTA {kind:8} {remote_file} -> {out / filename}")
            continue
        cmd = [adb]
        if serial:
            cmd.extend(["-s", serial])
        # 'exec-out cat' preserva os bytes; os paths são construídos aqui.
        cmd.extend(["exec-out", "cat", remote_file])
        response = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  check=False, timeout=60)
        if response.returncode:
            print(f"ERRO ADB {kind}: {response.stderr.decode('utf-8', 'replace')[:500]}", file=sys.stderr)
            return 2
        blob = response.stdout
        digest = hashlib.sha256(blob).hexdigest()
        if len(blob) != 4048 or digest != wanted:
            print(f"ERRO INTEGRIDADE {kind}: bytes={len(blob)}, sha256={digest}; "
                  f"esperado 4048/{wanted}", file=sys.stderr)
            return 3
        destination = out / filename
        with tempfile.NamedTemporaryFile(prefix=".ns4-", dir=out, delete=False) as tmp:
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(blob)
            tmp_name = tmp.name
        os.replace(tmp_name, destination)
        manifest.append(dict(stage=kind, gpu_va=hex(addr), bytes=len(blob),
                             sha256=digest, filename=filename))
        print(f"OK {kind:8} VA={addr:#x} bytes={len(blob)} sha256={digest}")
    if not dry:
        metadata = dict(phase="11AG", frontier=8086, source="Android shader probe",
                        shaders=manifest)
        target = out / 'capture8086.manifest.json'
        target.write_text(json.dumps(metadata, indent=2) + "\n")
        target.chmod(0o600)
        print(f"CAPTURA VALIDADA: {target}")
    return 0


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--remote", default="/data/local/tmp/ns4-11z/shader8086")
    p.add_argument("--out", type=Path, default=Path("private") / "shader8086")
    p.add_argument("--adb", default="adb")
    p.add_argument("--serial", default=None)
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()
    try:
        raise SystemExit(collect(args.adb, args.serial, args.remote, args.out, args.dry_run))
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        p.exit(2, f"ERRO: {exc}\n")
