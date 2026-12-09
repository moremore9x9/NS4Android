#!/usr/bin/env python3
"""Oráculo independente de instruções; reutiliza apenas leitores de análise, read-only."""
import hashlib
import json
from pathlib import Path
import struct
import sys
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'experiments/runtime_integration'))
from nso_inventory import SparseNso
import unicorn as u
from unicorn import arm64_const as a


class OriginalOracle:
    def __init__(self):
        self.modules = {name: SparseNso(ROOT / 'private/extracted/exefs' / name, False)
                        for name in ('main', 'sdk')}
        variant = json.loads((ROOT / 'nce-runtime/variant_manifest.json').read_text())
        for name, module in self.modules.items():
            assert module.sha256 == variant['modules'][name]['sha256']
        sys.path.insert(0, str(ROOT / 'experiments/main_sdk_callchain'))
        from discovery import function_extents
        assert (0xe36ea0, 0xe36ea4) in function_extents(self.modules['main'])
        assert (0x330a30, 0x330a38) in function_extents(self.modules['sdk'])

    def records(self, name):
        m = self.modules[name]
        seen = set()
        for ptr, size in ((7, 8), (23, 2)):
            start, length = m.tag(ptr), m.tag(size)
            if not length:
                continue
            for i, values in enumerate(struct.iter_unpack('<QQq', m.read(start, length))):
                at = start + 24 * i
                if at not in seen:
                    seen.add(at)
                    offset, info, addend = values
                    yield at, offset, info & 0xffffffff, info >> 32, addend

    def bindings(self, row):
        gb = row['guest_base']; bases = {'main': gb, 'sdk': gb + 0x4a000000}
        tables = {name: {offset: (at, typ, si, addend) for at, offset, typ, si, addend in self.records(name)}
                  for name in self.modules}
        evidence = []
        for b in row['bindings']:
            owner = b['module']; m = self.modules[owner]
            at, typ, si, addend = tables[owner][b['offset']]
            assert (at, typ, si, addend) == (b['record_offset'], b['type'], b['symbol_index'], b['addend'])
            symbol = m.symbols[si]
            assert symbol['name'] == b['symbol']
            assert b['before'] == struct.unpack('<Q', m.read(b['offset'], 8))[0]
            name = symbol['name']
            if name.startswith('__rel_'):
                tag, sizetag = (7, 8) if '_dyn_' in name else (23, 2)
                s = bases[owner] + m.tag(tag) + (m.tag(sizetag) if name.endswith('_end') else 0)
            elif name == 'nnosGetDefaultUserExceptionStackForApplication':
                assert symbol['binding'] == 2 and not symbol['section']
                s = 0
            else:
                provider = 'sdk' if owner == 'main' else 'main'
                defs = [v for v in self.modules[provider].symbols
                        if v['name'] == name and v['section'] and v['binding'] == 1 and v['visibility'] == 0]
                assert len(defs) == 1 and defs[0]['type'] == 2
                s = bases[provider] + int(defs[0]['value'], 16)
            assert b['value'] == s + addend
            evidence.append({'module': owner, 'offset': b['offset'], 'expected': s + addend, 'symbol': name})
        assert len(evidence) == 17
        return evidence

    def compare(self, row):
        self.bindings(row)
        gb, pattern, stack, stop = row['guest_base'], row['pattern'], row['stack_base'], row['return_address']
        sdkbase = gb + 0x4a000000
        uc = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
        for name, offset in (('main', 0xe36ea0), ('main', 0x1318050), ('sdk', 0x330a30)):
            base = gb if name == 'main' else sdkbase
            page = offset & ~4095
            uc.mem_map(base + page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
            uc.mem_write(base + page, self.modules[name].read(page, 4096))
        slot = gb + 0x23c77c0
        uc.mem_map(slot & ~4095, 4096, u.UC_PROT_READ)
        uc.mem_write(slot & ~4095, self.modules['main'].read(0x23c7000, 4096))
        uc.mem_write(slot, struct.pack('<Q', sdkbase + 0x330a30))
        uc.mem_map(stack, 65536)
        initial = bytearray(b'\xcc' * 65536); initial[0x100] = pattern
        uc.mem_write(stack, bytes(initial))
        uc.mem_map(stop & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for i in range(31):
            uc.reg_write(getattr(a, f'UC_ARM64_REG_X{i}'), 0xcafe000000000000 + 0x100 * pattern + i)
        uc.reg_write(a.UC_ARM64_REG_X0, stack + 0x100)
        uc.reg_write(a.UC_ARM64_REG_X18, 0x1818181818181818)
        uc.reg_write(a.UC_ARM64_REG_X30, stop)
        uc.reg_write(a.UC_ARM64_REG_SP, stack + 0x8000)
        for i in range(32):
            uc.reg_write(getattr(a, f'UC_ARM64_REG_Q{i}'), ((0x8877665544330000 + i) << 64) | (0x1122334455660000 + i))
        states = {'NZCV': 0xa0000000, 'FPCR': 0x00400000, 'FPSR': 0x08000001,
                  'TPIDR_EL0': 0x1122334455667788, 'TPIDRRO_EL0': 0x8877665544332211}
        for name, value in states.items():
            uc.reg_write(getattr(a, 'UC_ARM64_REG_' + name), value)
        trace, writes = [], []
        uc.hook_add(u.UC_HOOK_CODE, lambda uc, pc, size, _: trace.append(hex(pc)))
        uc.hook_add(u.UC_HOOK_MEM_WRITE, lambda uc, access, address, size, value, _: writes.append([address, size, value]))
        uc.emu_start(gb + 0xe36ea0, stop, count=32)
        expected_trace = [gb + v for v in (0xe36ea0, 0x1318050, 0x1318054, 0x1318058, 0x131805c)] + [sdkbase + 0x330a30, sdkbase + 0x330a34]
        assert trace == list(map(hex, expected_trace))
        assert uc.reg_read(a.UC_ARM64_REG_PC) == stop and writes == [[stack + 0x100, 1, 0]]
        actual_x = [uc.reg_read(getattr(a, f'UC_ARM64_REG_X{i}')) for i in range(31)] + [uc.reg_read(a.UC_ARM64_REG_SP)]
        assert actual_x == [int(x, 16) for x in row['x']], 'GPR/SP mismatch'
        assert [uc.reg_read(getattr(a, f'UC_ARM64_REG_Q{i}')) for i in range(32)] == [int(v, 16) for v in row['v']], 'SIMD mismatch'
        for source, output in [('NZCV', 'nzcv'), ('FPCR', 'fpcr'), ('FPSR', 'fpsr'), ('TPIDR_EL0', 'tpidr'), ('TPIDRRO_EL0', 'tpidrro')]:
            assert uc.reg_read(getattr(a, 'UC_ARM64_REG_' + source)) == row[output], source
        original, native = bytes(uc.mem_read(stack, 65536)), bytes.fromhex(row['arena_hex'])
        assert len(native) == 65536
        differences = [i for i, (x, y) in enumerate(zip(original, native)) if x != y]
        assert all(0x7ff0 <= i < 0x8000 for i in differences), 'Undeclared memory mismatch'
        assert native[0x7ff0:0x8000] == struct.pack('<QQ', actual_x[0], actual_x[1])
        return {'status': 'REGISTER_AND_OBJECT_DIFFERENTIAL_PASS', 'original_instruction_trace': trace,
                'original_memory_writes': writes, 'original_final_pc': hex(stop),
                'compared_gprs': 31, 'compared_sp': True, 'compared_vectors': 32,
                'compared_system_state': list(states), 'object_bytes_exact': True,
                'arena_bytes_equal_outside_gate_scratch': 65520,
                'nce_gate_scratch': {'offset': 0x7ff0, 'size': 16, 'different_offsets': differences,
                                     'classification': 'NCE_INSTRUMENTATION_EFFECT_NOT_ORIGINAL_CODE'},
                'full_arena_memory_equivalence': False}
