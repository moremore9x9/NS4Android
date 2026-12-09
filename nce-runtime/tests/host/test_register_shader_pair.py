import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest

FILE=Path(__file__).parents[2]/'tools/register_shader_pair.py'
spec=importlib.util.spec_from_file_location('shader_register',FILE)
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def spv(stage, decorations=()):
    words=[0x07230203,0x00010000,0,16,0,(5<<16)|15,stage,1,0x6e69616d,0]
    for target,setid,binding in decorations:
        words.extend([(4<<16)|71,target,34,setid,(4<<16)|71,target,33,binding])
    return struct.pack('<'+'I'*len(words),*words)


class TestCache(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        original=[]
        for stage in ('vertexb','fragment'):
            content=(0x02060461 if stage=='vertexb' else 0x00065462).to_bytes(4,'little') + bytes([1 if stage=='vertexb' else 2])*4044
            filename=stage+'.bin'
            (self.root/filename).write_bytes(content)
            original.append({'stage':stage,'bytes':4048,'filename':filename,'sha256':hashlib.sha256(content).hexdigest()})
        (self.root/'capture.json').write_text(json.dumps({'phase':'11AG','frontier':8086,'shaders':original}))
        (self.root/'v.spv').write_bytes(spv(0,[(3,0,4)]))
        (self.root/'f.spv').write_bytes(spv(4,[(7,0,22),(8,2,128)]))
        # O teste de registro usa um validador FAKE para exercitar o fluxo;
        # não prova que estes SPIR-V sintéticos passam no spirv-val real.
        validator=self.root/'validator'
        validator.write_text('#!/bin/sh\nexit 0\n')
        validator.chmod(0o755)
        self.validator=str(validator)

    def tearDown(self):
        self.tmp.cleanup()

    def put(self,**changes):
        kw=dict(capture=self.root/'capture.json',directory=self.root/'out',
                layout='s12-a0_38400000_o0',vertex_spv=self.root/'v.spv',
                fragment_spv=self.root/'f.spv',validator=self.validator)
        kw.update(changes)
        return mod.register(**kw)

    def test_accept_verified_pair(self):
        result=self.put()
        self.assertEqual(result['layout'],'s12-a0_38400000_o0')
        self.assertTrue((self.root/'out/shader_pairs.v1').exists())
        self.assertEqual(len(list((self.root/'out/cache').glob('*.spv'))),2)
        self.put()
        self.assertEqual(len((self.root/'out/shader_pairs.v1').read_text().splitlines()),2)

    def test_tampering_original_fails(self):
        (self.root/'vertexb.bin').write_bytes(b'\0'*4048)
        with self.assertRaisesRegex(ValueError,'SHA'):
            self.put()

    def test_unknown_descriptor_fails(self):
        (self.root/'f.spv').write_bytes(spv(4,[(8,1,88)]))
        with self.assertRaisesRegex(ValueError,'bindings'):
            self.put()

    def test_wrong_stage_fails(self):
        (self.root/'v.spv').write_bytes(spv(4))
        with self.assertRaisesRegex(ValueError,'ExecutionModel'):
            self.put()

    def test_no_validator_fails(self):
        with self.assertRaisesRegex(ValueError,'indisponível'):
            self.put(validator='not-existent-spirv-val')

    def test_spirv_modified_duplicate_fails(self):
        self.put()
        # Segundo shader sintético com o mesmo stage, bytes diferentes.
        (self.root/'v.spv').write_bytes(spv(0,[(9,0,4)]))
        with self.assertRaisesRegex(ValueError,'SPIR-V diferente'):
            self.put()

if __name__=='__main__':unittest.main()
