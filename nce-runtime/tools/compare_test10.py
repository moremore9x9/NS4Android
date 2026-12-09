#!/usr/bin/env python3
"""Compara só observações expostas pelos dois programas, com endereços relativos."""
import argparse
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
from run_legacy_test10 import digest, write


def compare(baseline_path, integrated_path, output):
    old = json.loads(baseline_path.read_text())
    new = json.loads(integrated_path.read_text())
    assert old['status'] == new['status'] == 'PASS'
    assert old['sdk_sha256'] == new['sdk_sha256']
    key = lambda row: (row['guest_base'], row['priority'], row['mode'])
    old_cases = {key(row): row for row in old['cases']}
    new_cases = {key(row): row for row in new['cases']}
    assert len(old_cases) == len(new_cases) == 12 and old_cases.keys() == new_cases.keys()
    report = {
        'schema': 'ns4-phase11a-observation-comparison/1',
        'baseline': str(baseline_path), 'baseline_sha256': digest(baseline_path),
        'integrated': str(integrated_path), 'integrated_sha256': digest(integrated_path),
        'not_comparable': [
            'GPR completos, SIMD, FPCR/FPSR e X18: o legado não publica snapshot completo.',
            'Bytes completos ThreadType: o legado verifica campos/guardas, sem serializar todo o objeto.',
            'Endereços absolutos: legado usa SDK aleatório e pode usar stack alternativo; novo exige bases exatas.',
            'Não se trata de comparação instrucional com Unicorn ou kernel Horizon.',
        ],
        'cases': [],
    }
    for identity, previous in old_cases.items():
        current = new_cases[identity]
        a, b = previous['observation'], current['observation']
        raw_a = json.loads((baseline_path.parent / previous['evidence']).read_text())['stdout']
        raw_b = json.loads((integrated_path.parent / current['evidence']).read_text())['stdout']
        state = re.search(r'^STATE pc=([0-9a-f]+) sp=([0-9a-f]+) lr=([0-9a-f]+) virtual_tpidr=([0-9a-f]+)', raw_b, re.M)
        assert state, 'Snapshot integrado incompleto'
        pc, sp, lr, tpidr = [int(v, 16) for v in state.groups()]
        virtual_a = int(re.search(r'virtual TPIDR=([0-9a-f]+)', raw_a)[1], 16)
        stack_a, stack_b = int(a['stack_actual_mapping'], 16), int(b['stack_base'], 16)
        full = identity[2] == 'full-return'
        target_a = 'CALLABLE_RETURN' if full else a['final_pc_sdk_offset']
        target_b = 'CALLABLE_RETURN' if full and pc == lr else hex(pc - int(b['sdk_base'], 16))
        lr_a = 'CALLABLE_RETURN' if full else hex(int(a['LR'], 16) - int(a['sdk_actual_mapping'], 16))
        lr_b = 'CALLABLE_RETURN' if full and pc == lr else hex(lr - int(b['sdk_base'], 16))
        checks = {
            'both_executed_pass': previous['status'] == current['status'] == 'PASS' and a['valid'],
            'svc_calls': sum(a['counters'][s] for s in ('QueryMemory', 'GetThreadPriority', 'GetThreadId')) == b['svc_count'] == 3,
            'virtual_mrs': a['counters']['virtual_MRS'] == b['tls_reads'],
            'virtual_msr': a['counters']['virtual_MSR'] == b['tls_writes'],
            'priority': a['priority'] == b['priority'] == identity[1],
            'handle': int(a['handle'], 16) == b['handle'] == 0x20001,
            'thread_id_64': int(a['thread_id_64'], 16) == int(b['thread_id'], 16),
            'sp_relative': int(a['SP'], 16) - stack_a == sp - stack_b,
            'pc_destination': target_a == target_b,
            'lr_destination': lr_a == lr_b,
            'guest_tls_relative': (virtual_a - stack_a if virtual_a else 0) == (tpidr - stack_b if tpidr else 0),
            'host_tls': a['host_TLS_preserved'] and b['host_tls_preserved'],
            'guards': a['TLR_guards_intact'] and a['ThreadType_guards_intact'] and b['status'] == 'PASS',
            'new_api_wx': b['api'] == 'load_nso/MappedImage/Engine.execute' and not b['rwx'] and not b['sigtrap_execution'],
        }
        report['cases'].append({'guest_base': identity[0], 'priority': identity[1], 'mode': identity[2],
                                'status': 'PASS' if all(checks.values()) else 'FAIL', 'checks': checks})
    report['status'] = 'PASS' if all(row['status'] == 'PASS' for row in report['cases']) else 'FAIL'
    write(output, report)
    print(report['status'], len(report['cases']), 'contratos comparados')
    return report['status'] == 'PASS'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('integrated', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    raise SystemExit(not compare(args.baseline, args.integrated, args.output))
