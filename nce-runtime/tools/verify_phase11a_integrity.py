#!/usr/bin/env python3
"""Confere entradas fixadas; nunca escreve nas entradas privadas/referências."""
import argparse
import datetime as dt
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
from run_legacy_test10 import ROOT, digest, write
HERE = ROOT / 'nce-runtime'


def verify(output):
    rows = []
    audit = json.loads((HERE / 'reports/project_audit.json').read_text())
    for name, record in audit['files'].items():
        rows.append((ROOT / 'private/extracted/exefs' / name, record['sha256'], 'PROJECT_AUDIT_BEFORE_11A'))
    legacy = json.loads((HERE / 'tests/legacy/test10/SOURCE_MANIFEST.json').read_text())
    for item in legacy['files'].values():
        rows.extend([(Path(item['source']), item['sha256'], 'SOURCE_MANIFEST_BEFORE_RUN'),
                     (ROOT / item['copy'], item['sha256'], 'IMMUTABLE_COPY_BEFORE_RUN')])
    comparison = json.loads((HERE / 'reports/phase11a/reference_file_comparison.json').read_text())
    for item in comparison['comparison']:
        for name in ('p4g', 'p5r'):
            if item.get(name + '_sha256'):
                rows.append((HERE / 'references' / name / item['path'], item[name + '_sha256'], 'REFERENCE_AUDIT_BEFORE_INTEGRATION'))
    historical_path = ROOT / 'experiments/test_results/sdk-boot-v4-11/integrity-after.json'
    historical = json.loads(historical_path.read_text())
    # Seleção pequena; não se anuncia revalidação de todos os 31 mil históricos.
    for name, value in historical.items():
        if (name in ('experiments/gen_storm.py', 'experiments/nso_mmap.py') or
                (name.startswith('experiments/') and '/generated/' in name and
                 Path(name).suffix in ('.c', '.h'))):
            rows.append((ROOT / name, value, 'ACCEPTED_PHASE_4_11_MANIFEST_HISTORICAL'))
    checks = []
    for path, expected, provenance in rows:
        actual = digest(path) if path.is_file() else None
        checks.append({'path': str(path), 'before_sha256': expected, 'after_sha256': actual,
                       'reference_provenance': provenance, 'unchanged': actual == expected})
    references = []
    for repository in comparison['repositories']:
        folder = HERE / 'references' / repository['name']
        rev = subprocess.run(['git', '-C', str(folder), 'rev-parse', 'HEAD'],
                             text=True, capture_output=True, check=True).stdout.strip()
        changes = subprocess.run(['git', '-C', str(folder), 'status', '--porcelain', '--untracked-files=no'],
                                 text=True, capture_output=True, check=True).stdout
        references.append({'name': repository['name'], 'before_commit': repository['commit'],
                           'after_commit': rev, 'tracked_changes': changes,
                           'unchanged': rev == repository['commit'] and not changes})
    report = {'schema': 'ns4-phase11a-integrity/1', 'utc': dt.datetime.now(dt.timezone.utc).isoformat(),
              'files_checked': len(checks), 'files': checks, 'references': references,
              'scope': 'Comparação com hashes prévios indicados; não é snapshot completo do disco nem prova por mtime.',
              'status': 'PASS' if all(row['unchanged'] for row in checks + references) else 'FAIL'}
    write(output, report)
    print(report['status'], len(checks), 'hashes e quatro HEADs/worktrees conferidos')
    return report['status'] == 'PASS'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=HERE / 'reports/phase11a/integrity.json')
    raise SystemExit(not verify(parser.parse_args().output))
