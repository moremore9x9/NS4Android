"""Replay recorded worker IStorage reads against the same verified RomFS source.
No payload, credential or private game code is written to the report.
"""
import json
import re
import subprocess
from pathlib import Path


def extract_trace(previous, destination):
    candidates = []
    for path in sorted((Path(previous) / 'android').glob('*-stdout.json')):
        try:
            guest = json.loads(json.loads(path.read_text())['stdout'])
            reads = guest.get('worker_storage_reads', [])
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        if reads:
            candidates.append(reads)
    if len(candidates) != 1:
        raise ValueError('expected one previous guest trace with worker_storage_reads')
    reads = candidates[0]
    if len(reads) > 100000:
        raise ValueError('trace too large')
    total = 0
    rows = []
    for entry in reads:
        offset, size, digest = (entry[k] for k in ('offset', 'size', 'sha256'))
        if type(offset) is not int or type(size) is not int or not 0 <= offset < 2**63 or not 0 <= size <= 16*1024**2 or not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
            raise ValueError('invalid previous read record')
        total += size
        if total > 1024**3:
            raise ValueError('trace byte limit exceeded')
        rows.append(f'{offset} {size} {digest}\n')
    Path(destination).write_text(''.join(rows))
    return len(rows), total


def replay(previous, out, executable, port, token):
    folder = Path(out) / 'host'
    folder.mkdir(parents=True, exist_ok=True)
    trace = folder / 'romfs-reference.tsv'
    report = folder / 'romfs-reference-replay.json'
    record = {'status': 'FAIL'}
    try:
        count, total = extract_trace(previous, trace)
        result = subprocess.run([str(executable), str(port), str(trace)], input=token+'\n', text=True, capture_output=True, timeout=180)
        if result.returncode:
            raise ValueError('reference replay failed: '+result.stderr.replace(token, '<redacted>'))
        record = json.loads(result.stdout)
        if record.get('status') != 'PASS' or record.get('verified_reads') != count or record.get('verified_bytes') != total:
            raise ValueError('reference replay counts mismatch')
        return record
    except Exception as error:
        record = {'status': 'FAIL', 'error': str(error).replace(token, '<redacted>')}
        raise
    finally:
        report.write_text(json.dumps(record, indent=2)+'\n')
