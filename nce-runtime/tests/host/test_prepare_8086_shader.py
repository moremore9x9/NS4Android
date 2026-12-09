import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).parents[2]/'tools'))
import prepare_8086_cache as prep

class ShaderPreparation(unittest.TestCase):
    def test_instruction_roundtrip(self):
        hdr=[0x07230203,0x00010300,0,32,0]
        ops=[(17,[1]),(253,[])]
        self.assertEqual(prep.instructions(prep.encode(hdr,ops)),(hdr,ops))

    def test_reject_truncated(self):
        with self.assertRaises(ValueError):prep.instructions(b'\0'*20)
        b=struct.pack('<6I',0x07230203,0x00010300,0,32,0,(7<<16)|17)
        with self.assertRaises(ValueError):prep.instructions(b)

    def test_reject_unknown_module(self):
        with self.assertRaisesRegex(ValueError,'exato'):
            prep.adapt(b'x'*20,'vertex')

    def test_straightline_control_and_cbuf(self):
        # Synthetic instruction sequence, not a copyrighted shader fixture.
        b=bytearray(4048)
        for off in (0x58,0x60,0x68,0x78):
            struct.pack_into('<Q',b,off,(0x4c98<<48)|(8<<34))
        struct.pack_into('<Q',b,0x80,0xe30000000007000f)
        with patch.dict(prep.ORIGINAL,fragment=prep.sha(b)):
            result=prep.straight_line(b,'fragment')
            self.assertEqual(result['instructions'],{'MOV_C':4})
        # Disallow c[1] even under a mock matching digest.
        struct.pack_into('<Q',b,0x58,(0x4c98<<48)|(1<<34))
        with patch.dict(prep.ORIGINAL,fragment=prep.sha(b)):
            with self.assertRaisesRegex(ValueError,'CBUF diferente'):
                prep.straight_line(b,'fragment')
        # Unknown instruction is rejected; not treated as an empty operation.
        struct.pack_into('<Q',b,0x58,0xe2400fffff87000f)
        with patch.dict(prep.ORIGINAL,fragment=prep.sha(b)):
            with self.assertRaisesRegex(ValueError,'opcode'):
                prep.straight_line(b,'fragment')

    def test_stage_resource_admission(self):
        def module(stage,binding):
            return prep.encode([0x07230203,0x00010300,0,32,0],
                               [(15,[stage,1,0x6e69616d,0]),(71,[3,34,0]),(71,[3,33,binding])])
        self.assertEqual(prep.inspect_spirv(module(0,9),'vertexb'),[(0,9)])
        self.assertEqual(prep.inspect_spirv(module(4,27),'fragment'),[(0,27)])
        with self.assertRaisesRegex(ValueError,'bindings'):
            prep.inspect_spirv(module(0,27),'vertexb')
        with self.assertRaisesRegex(ValueError,'bindings'):
            prep.inspect_spirv(module(4,9),'fragment')

if __name__=='__main__':unittest.main()
