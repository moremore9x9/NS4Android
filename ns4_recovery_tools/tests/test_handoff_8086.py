#!/usr/bin/env python3
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from unittest import TestCase, mock
import zipfile

path = Path(__file__).resolve().parents[1] / 'build_8086_handoff.py'
spec = importlib.util.spec_from_file_location('handoff', path)
handoff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handoff)

class HandoffTests(TestCase):
    def setup_fixture(self, root):
        for name in handoff.REQUIRED:
            file = root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            if name.endswith('summary.json'):
                data = {'status':'ORIGINAL_MALI_DRAW_COMMITTED','next_blocker':[
                    {'packet':8086, 'vertex':{'sha256':hashlib.sha256(bytes(4048)).hexdigest()}, 'fragment':{'sha256':hashlib.sha256(bytes([1])*4048).hexdigest()}}
                    for _ in range(2)]}
                file.write_text(json.dumps(data))
            else:
                file.write_text('test')
        capture = root / 'private/shader8086'
        capture.mkdir(parents=True)
        blobs = {'vertexb': bytes(4048), 'fragment': bytes([1])*4048}
        expected = {}
        manifest = []
        for kind, n, va in [('vertexb', 'shader-1-17184063536.bin', '0x400400030'),
                            ('fragment', 'shader-5-17184129072.bin', '0x400410030')]:
            digest = hashlib.sha256(blobs[kind]).hexdigest()
            (capture/n).write_bytes(blobs[kind])
            expected[kind] = (n, digest, va)
            manifest.append({'stage': kind, 'filename': n, 'sha256': digest, 'gpu_va': va})
        (capture/'capture8086.manifest.json').write_text(json.dumps({'shaders':manifest}))
        return expected

    def test_verified_bundle_only_focal_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            expected=self.setup_fixture(root)
            (root/'private/extracted/exefs').mkdir(parents=True)
            (root/'private/extracted/exefs/sdk').write_bytes(b'private-no-shipping')
            with mock.patch.object(handoff, 'EXPECTED', expected):
                out=root/'handoff.zip'
                info=handoff.make_bundle(root,out)
                self.assertEqual(info['files'],len(handoff.REQUIRED)+3)
                with zipfile.ZipFile(out) as z:
                    names=z.namelist()
                    self.assertIn('private/shader8086/shader-1-17184063536.bin',names)
                    self.assertNotIn('private/extracted/exefs/sdk',names)
                    self.assertEqual(z.read('nce-runtime/src/ipc.cpp'),b'test')

    def test_refuse_tampered_shader(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            expected=self.setup_fixture(root)
            (root/'private/shader8086/shader-1-17184063536.bin').write_bytes(bytes([2])*4048)
            with mock.patch.object(handoff, 'EXPECTED', expected), self.assertRaises(ValueError):
                handoff.make_bundle(root,root/'handoff.zip')
            self.assertFalse((root/'handoff.zip').exists())
