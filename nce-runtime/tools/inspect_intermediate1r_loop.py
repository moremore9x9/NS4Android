#!/usr/bin/env python3
"""Offline authenticated disassembly of the sampled main loop; no boot or guest edits."""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAIN_SHA = '596d5db51ccc0b108c183f8b63358be7d4ff1b138a8e26ac360cffedd1925050'


def fields(line):
    return dict(re.findall(r'(\w+)=([^\s]+)', line))


def collect(lines):
    base = end = identity = None
    samples, waits = [], []
    for line in lines:
        f = fields(line)
        if line.startswith('NCE_SAMPLE_MODULE ') and f.get('name') == 'main':
            base, end = int(f['base'], 16), int(f['text_end'], 16)
        elif line.startswith('NCE_SAMPLE_BIND ') and int(f['handle'], 16) == 0x20001:
            identity = int(f['id'], 16)
        elif line.startswith('NCE_LIVE_CONTEXT ') and identity is not None and int(f['id'], 16) == identity:
            pc = int(f['pc'], 16)
            if base is not None and base <= pc < end:
                samples.append(dict(f, pc_offset=pc-base, lr_offset=int(f['lr'],16)-base))
        elif line.startswith('NCE_WAIT_SAMPLE '):
            waits.append(f)
    if base is None or not samples:
        raise ValueError('sem contextos guest da main associados ao módulo autenticado')
    return base, end, samples, waits


def windows(samples, text_start, text_end):
    pcs = Counter(s['pc_offset'] for s in samples)
    returns = Counter(s['lr_offset'] for s in samples)
    # Capture both caller and callee; LR points AFTER the call, not at the BL.
    ranges = []
    for pc in sorted(set(pcs) | {lr-4 for lr in returns if text_start+4 <= lr < text_end}):
        lo, hi = max(text_start, pc-0x80), min(text_end, pc+0x104)
        if not text_start <= pc < text_end or pc % 4:
            raise ValueError('PC fora da TEXT original/alinhamento inválido')
        if ranges and lo <= ranges[-1][1]:
            ranges[-1][1] = max(hi, ranges[-1][1])
        else:
            ranges.append([lo, hi])
    return pcs, returns, ranges


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('log', type=Path, help='relatório textual 1R (ou stderr.json do runner)')
    args = ap.parse_args()
    content = args.log.read_text()
    if args.log.suffix == '.json':
        content = json.loads(content)['stdout']
    base, live_end, samples, waits = collect(content.splitlines())
    manifest = json.loads((ROOT/'nce-runtime/variant_manifest.json').read_text())
    rec = manifest['modules']['main']
    path = ROOT/rec['path']
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != rec['sha256'] or digest != MAIN_SHA:
        raise SystemExit('main não corresponde ao NSO autenticado v0; análise recusada')
    sys.path.insert(0, str(ROOT/'experiments/runtime_integration'))
    from nso_inventory import SparseNso
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    image = SparseNso(path, False)
    text = image.segments[0]
    start, end = text['offset'], text['end']
    if base+end != live_end:
        raise SystemExit('extent TEXT não corresponde ao módulo amostrado')
    pcs, returns, ranges = windows(samples, start, end)
    print('MAIN_AUTHENTICATED', digest, 'base', hex(base), 'text', hex(start), hex(end))
    print('SAMPLED_PC_COUNTS', {hex(k):v for k,v in pcs.items()})
    print('SAMPLED_LR_COUNTS', {hex(k):v for k,v in returns.items()})
    # Print register values only from actual samples; don't interpret them as pointers or locks.
    for i,s in enumerate(samples):
        print('MAIN_SAMPLE', i, json.dumps({k:v for k,v in s.items() if k.startswith('x') or k in ('pc','lr','sp','entered','completed','guest_tp')}))
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.skipdata = True
    for lo,hi in ranges:
        print('\nTEXT_WINDOW', hex(lo), hex(hi))
        for ins in cs.disasm(image.read(lo, hi-lo), lo):
            mark = (' [SAMPLE]' if ins.address in pcs else '') + (' [LR-4]' if ins.address+4 in returns else '')
            print(f'{ins.address:08x} {ins.bytes.hex():8s} {ins.mnemonic:10s} {ins.op_str}{mark}')
    # Exact register/wait word correlations only; not evidence that the register is dereferenced.
    links = set()
    for i,s in enumerate(samples):
        for k,v in s.items():
            if not re.fullmatch(r'x\d\d',k):
                continue
            for w in waits:
                for field in ('address','key'):
                    addr = int(w.get(field,'0'),16)
                    if addr and addr == int(v,16):
                        links.add((i,k,hex(addr),w.get('caller'),field))
    print('\nEXACT_REGISTER_WAIT_MATCHES', sorted(links))
    print('NOTE: static window only; no runtime dereference, no cause inferred from an address alone.')
    if hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
        raise SystemExit('main foi alterada durante a análise')


if __name__ == '__main__':
    main()
