#!/usr/bin/env python3
"""Testes puros e sem qualquer NSO comercial do parser de recuperação."""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "experiments" / "runtime_integration"))
from nso_inventory import SparseNso, NsoFormatError, _lz4_block  # noqa: E402


def literal_block(data: bytes) -> bytes:
    length = len(data)
    output = bytearray([(min(length, 15) << 4)])
    if length >= 15:
        remaining = length - 15
        while remaining >= 255:
            output.append(255)
            remaining -= 255
        output.append(remaining)
    return bytes(output) + data


def fixture(*, compressed=False, hashes=True, large_bss=False) -> bytes:
    text = bytearray(0x100)
    struct.pack_into('<I', text, 4, 0x40)
    text[0x40:0x44] = b'MOD0'
    struct.pack_into('<6i', text, 0x44,
                     0x100 - 0x40, 0x280 - 0x40,
                     (0x498b6a20 if large_bss else 0x300) - 0x40,
                     0, 0, 0x220 - 0x40)
    ro = bytearray(0x100)
    ro[0x35:0x39] = b'NS4!'
    data = bytearray(0x80)
    regions = (bytes(text), bytes(ro), bytes(data))
    header = bytearray(0x100)
    header[:4] = b'NSO0'
    flags = (7 if compressed else 0) | (0x38 if hashes else 0)
    struct.pack_into('<I', header, 0xc, flags)
    struct.pack_into('<I', header, 0x3c,
                     (0x498b6a20 - 0x280) if large_bss else 0x100)
    contents = bytearray(header)
    for idx, (off, blob) in enumerate(zip((0, 0x100, 0x200), regions)):
        encoded = literal_block(blob) if compressed else blob
        struct.pack_into('<3I', contents, 0x10 + idx * 16, len(contents), off, len(blob))
        struct.pack_into('<I', contents, 0x60 + idx * 4, len(encoded))
        contents[0xa0 + idx*32:0xa0 + (idx+1)*32] = hashlib.sha256(blob).digest()
        contents.extend(encoded)
    return bytes(contents)


class Tests(unittest.TestCase):
    def parse(self, blob: bytes, details: bool = False, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'sdk'
            path.write_bytes(blob)
            return SparseNso(path, details, **kwargs)

    def test_raw_segments_mod0_and_sparse_bss(self):
        nso = self.parse(fixture())
        self.assertEqual(nso.mod_fields['dynamic'], 0x100)
        self.assertEqual(nso.mod_fields['bss_start'], 0x280)
        self.assertEqual(nso.mod_fields['bss_end'], 0x300)
        self.assertEqual(nso.mod_fields['module_object'], 0x220)
        self.assertEqual(nso.image_size, 0x1000)
        self.assertEqual(nso.read(0x135, 4), b'NS4!')
        self.assertEqual(nso.read(0x27e, 8), bytes(8))
        self.assertEqual(nso.segments[1]['size'], 0x100)
        self.assertEqual(nso.dynamic_entries, [])

    def test_compressed_sha_lz4(self):
        nso = self.parse(fixture(compressed=True), True)
        self.assertTrue(all(s['hash_verified'] and s['compressed'] for s in nso.segments))
        self.assertEqual(nso.read(0x135, 4), b'NS4!')

    def test_lz4_overlapping_backreference(self):
        # LZ4: quatro literais + referência de offset 4/size 12.
        self.assertEqual(_lz4_block(b'\x48ABCD\x04\x00', 16), b'ABCD' * 4)

    def test_reject_unsupported_flags(self):
        blob = bytearray(fixture())
        struct.pack_into('<I', blob, 0xc, 0x80)
        with self.assertRaisesRegex(NsoFormatError, 'flags'):
            self.parse(bytes(blob))

    def test_expected_input_sha(self):
        blob = fixture()
        self.parse(blob, expected_sha256=hashlib.sha256(blob).hexdigest())
        with self.assertRaisesRegex(NsoFormatError, 'SHA-256'):
            self.parse(blob, expected_sha256='0' * 64)

    def test_no_full_bss_allocation(self):
        nso = self.parse(fixture(large_bss=True))
        self.assertGreater(nso.image_size, 1 << 30)
        self.assertEqual(nso.read(0x498b6a1f, 1), b'\0')
        with self.assertRaises(NsoFormatError):
            nso.read(0x498b6a20, 1)

    def test_reject_gap(self):
        blob = bytearray(fixture())
        # Desloca rodata +0x100, abrindo lacuna 0x100-0x200.
        struct.pack_into('<I', blob, 0x20+4, 0x200)
        # O campo MOD0 dynamic agora apontaria para um gap: rejeição explícita.
        with self.assertRaises(NsoFormatError):
            self.parse(bytes(blob))

    def test_reject_hash_tampering(self):
        blob = bytearray(fixture())
        blob[0x100 + 0x80] ^= 0x80
        with self.assertRaisesRegex(NsoFormatError, 'hash'):
            self.parse(bytes(blob))

    def test_reject_bad_header(self):
        with self.assertRaisesRegex(NsoFormatError, 'header'):
            self.parse(b'INVALID' + bytes(400))

    def test_reject_broken_lz4(self):
        blob = bytearray(fixture(compressed=True, hashes=False))
        # Troca bytes do primeiro bloco por match de offset zero.
        off = struct.unpack_from('<I', blob, 0x10)[0]
        blob[off:off+3] = bytes((0,0,0))
        with self.assertRaisesRegex(NsoFormatError, 'LZ4'):
            self.parse(bytes(blob))

    def test_reject_invalid_mod0(self):
        blob = bytearray(fixture(hashes=False))
        blob[0x100+0x40:0x100+0x44] = b'NOPE'
        with self.assertRaisesRegex(NsoFormatError, 'MOD0'):
            self.parse(bytes(blob))

    def test_reject_duplicate_dynamic_tag(self):
        blob = bytearray(fixture(hashes=False))
        ro_file = struct.unpack_from('<I',blob,0x20)[0]
        struct.pack_into('<qQqQ',blob,ro_file,6,0x100,6,0x100)
        with self.assertRaisesRegex(NsoFormatError, 'duplicada'):
            self.parse(bytes(blob))

    def test_reject_truncated_segment(self):
        with self.assertRaises(NsoFormatError):
            self.parse(fixture()[:-10])


if __name__ == '__main__':
    unittest.main(verbosity=2)
