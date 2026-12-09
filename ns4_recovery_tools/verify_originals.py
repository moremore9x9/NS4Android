#!/usr/bin/env python3
"""Valida os 6 NSOs privados da variante original, sem modificar arquivos."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys


def run(root: Path) -> int:
    sys.path.insert(0, str(root / "experiments" / "runtime_integration"))
    from nso_inventory import SparseNso
    manifest = json.loads((root / "nce-runtime" / "variant_manifest.json").read_text())
    expected_names = ("rtld", "main", "sdk", "subsdk0", "subsdk1", "subsdk2")
    module_map = manifest["modules"]
    bad = 0
    for name in expected_names:
        entry = module_map[name]
        file = root / entry["path"]
        try:
            # Sem assumir que um pathname se refere à variante correta.
            original = SparseNso(file, False, expected_sha256=entry["sha256"])
            assert original.mod_fields["bss_start"] <= original.mod_fields["bss_end"]
            assert len(original.segments) == 3
            print(f"OK {name:8} SHA={original.sha256[:16]}... image={original.image_size:#x} "
                  f"MOD0={original.mod0:#x} segments={len(original.segments)}")
        except (OSError, ValueError, AssertionError) as exc:
            bad += 1
            print(f"FAIL {name:8} {type(exc).__name__}: {exc}", file=sys.stderr)
    if bad:
        print(f"{bad} módulos não verificados; interrompa a captura", file=sys.stderr)
    else:
        print("VALIDAÇÃO COMPLETA: seis NSOs originais autenticados")
    return int(bool(bad))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=Path.cwd(),
                   help="raiz Project-NS4Android")
    args = p.parse_args()
    raise SystemExit(run(args.root.resolve()))
