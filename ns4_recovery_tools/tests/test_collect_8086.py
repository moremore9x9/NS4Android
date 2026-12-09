#!/usr/bin/env python3
import hashlib
from pathlib import Path
import sys
import tempfile
from unittest import TestCase, mock
import importlib.util

loc = Path(__file__).resolve().parents[1] / 'collect_shader_8086.py'
spec = importlib.util.spec_from_file_location('collector', loc)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

class CaptureTests(TestCase):
    def test_collect_both_hashes_and_manifest(self):
        blobs = (bytes(4048), bytes([1])*4048)
        stages = (("vertexb", 1, 0x400400030, hashlib.sha256(blobs[0]).hexdigest()),
                  ("fragment", 5, 0x400410030, hashlib.sha256(blobs[1]).hexdigest()))
        responses = [mock.Mock(returncode=0, stdout=b, stderr=b'') for b in blobs]
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(collector, 'CAPTURES', stages), \
                mock.patch.object(collector.subprocess, 'run', side_effect=responses):
            out = Path(directory) / 'private'
            result = collector.collect('adb', None, '/data/local/tmp/ns4-11z/shader8086', out, False)
            self.assertEqual(result, 0)
            self.assertEqual((out/'shader-1-17184063536.bin').read_bytes(), blobs[0])
            self.assertTrue((out/'capture8086.manifest.json').exists())

    def test_reject_bad_sha(self):
        fake = (("vertexb", 1, 0x400400030, '0'*64),)
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(collector, 'CAPTURES', fake), \
                mock.patch.object(collector.subprocess, 'run', return_value=mock.Mock(returncode=0, stdout=bytes(4048), stderr=b'')):
            result = collector.collect('adb', None, '/data/local/tmp/ns4-11z/shader8086', Path(directory), False)
            self.assertEqual(result, 3)
            self.assertFalse(any(Path(directory).glob('shader-*')))

    def test_remote_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                collector.collect('adb', None, '/sdcard/private', Path(directory), True)
