#!/usr/bin/env python3
"""Contratos offline sem o NSO original: aritmética de relocações e tamanhos."""
import struct
import unittest
from build_reloc_manifest import target_for_relocation, RECORD, MAGIC


class TestRelocationArithmetic(unittest.TestCase):
    def test_relative_addend(self):
        self.assertEqual(target_for_relocation(1027, 0, 0, 0, 0xABCDEF), (0xABCDEF, None))
        self.assertEqual(target_for_relocation(1027, 0, 0, 0, -8), (-8, None))

    def test_relative_rejects_symbol(self):
        self.assertEqual(target_for_relocation(1027, 12, 0, 0, 16)[1], 'relative_with_symbol')

    def test_abs64_signed_addend(self):
        self.assertEqual(target_for_relocation(257, 5, 0x1000, 2, -0x20), (0xFE0, None))

    def test_jump_slot(self):
        self.assertEqual(target_for_relocation(1026, 12, 0x333FB0, 2, 0), (0x333FB0, None))

    def test_glob_dat(self):
        self.assertEqual(target_for_relocation(1025, 39, 0xCCC500, 67, 0), (0xCCC500, None))

    def test_undefined_import(self):
        self.assertEqual(target_for_relocation(1026, 12, 0, 0, 0)[1], 'unresolved_or_special_symbol')

    def test_absolute_special_deferred(self):
        self.assertEqual(target_for_relocation(257, 1, 0x100, 0xFFF1, 0)[1], 'unresolved_or_special_symbol')

    def test_unsupported(self):
        self.assertEqual(target_for_relocation(1024, 0, None, 0, 0)[1], 'unsupported_type')

    def test_manifest_binary_layout(self):
        record = RECORD.pack(0xC29D98, 1026, 0x50A370, 0x522050)
        self.assertEqual(len(record), 24)
        self.assertEqual(struct.unpack('<IIQQ', record), (0xC29D98, 1026, 0x50A370, 0x522050))
        self.assertEqual(len(MAGIC), 8)


if __name__ == '__main__':
    unittest.main(verbosity=2)
