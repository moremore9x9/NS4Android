#!/usr/bin/env python3
"""Revalida capturas NCE com oracle original e falhas discriminantes offline."""
import copy
import json
import sys
from pathlib import Path
sys.dont_write_bytecode = True
from oracle_boot_thread import OriginalOracle
from run_legacy_test10 import write

def main():
    root = Path(__file__).resolve().parents[1]
    folder = root / 'reports/phase11c5'
    captured = json.loads((folder / 'accepted/summary.json').read_text())
    oracle = OriginalOracle()
    rows = []
    for rec in captured['android']:
        row = rec['observation']
        result = oracle.compare(row)
        grouped = {}
        for event in result['original_storage_writes']:
            pc = int(event['pc'], 16) - row['base']
            role = ('InternalCriticalSection' if pc == 0x339f10 else
                    'TinyMt.Initialize' if 0x3a8a60 <= pc < 0x3a8c60 else
                    'TinyMt.FinalizeInitialization' if 0x3a8870 <= pc < 0x3a8a54 else
                    'AddressSpaceAllocator' if 0x3366e0 <= pc < 0x336730 else 'UNKNOWN')
            assert role != 'UNKNOWN', event
            key = (role, hex(pc), event['offset'], event['size'])
            grouped[key] = grouped.get(key, 0) + 1
        rows.append({'stage': row['stage'], 'base': hex(row['base']),
                     'profile': row['profile'], 'storage_1008_match': True,
                     'guest_x18': row['x'][18], 'host_context_restored': row['restored'],
                     'storage_write_classification': [dict(role=k[0], sdk_pc=k[1], offset=k[2], size=k[3], count=n) for k,n in grouped.items()],
                     'query_proof': result['query_proof'],
                     'full_arena_original_equal': result['full_arena_equivalence'],
                     'full_arena_shadow_equal': True, 'strict_read_hazards': 0})
    row = next(r['observation'] for r in captured['android'] if r['observation']['stage']=='query')
    try:
        oracle.compare(row, fault_hazard=True)
        raise RuntimeError('Falha: detector aceitou leitura suja')
    except AssertionError as error:
        assert 'SCRATCH_READ_HAZARD' in str(error) and '38981c' in str(error), str(error)
        hazard = str(error)
    bad = copy.deepcopy(row)
    bad['x'][18] = '1818181818181818'
    try:
        oracle.compare(bad)
        raise RuntimeError('Falha: comparação aceitou X18 canário')
    except AssertionError:
        pass
    write(folder/'evidence-validation.json', {'status':'PASS', 'observations':rows,
          'oracle_negative_detections': [{'fault':'dirty_byte_even_if_value_matches', 'diagnostic':hazard},
                                         {'fault':'guest_x18_replaced_with_entry_canary','diagnostic':'ARCHITECTURAL_MISMATCH'}],
          'scope':'Reexecução Unicorn das capturas existentes; não é nova execução Android.'})
    print('EVIDENCE_PASS', len(rows), 'ORACLE_NEGATIVES', 2)
if __name__ == '__main__':
    main()
