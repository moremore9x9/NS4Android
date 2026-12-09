import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from nvn_shader_stage import bn_vn_graphics_stage,extract,load_translation,split,store_translation
from collect_gpu_frontier import selected
from report_intermediate1r import public_receipt

class TestStages(unittest.TestCase):
    def fixture(self):
        ctrl=bytearray(0x880);struct.pack_into('<I',ctrl,0,0x98761234);struct.pack_into('<5I',ctrl,0x6f8,64,8,100,128,48)
        return bytes(ctrl)+bytes(range(128))
    def test_extract(self):
        raw=self.fixture()
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'stage.bin';p.write_bytes(raw)
            r=extract(p,Path(tmp)/'nvn-stages')
            self.assertEqual((Path(tmp)/r['code_file']).read_bytes(),raw[0x880:])
            self.assertEqual(r['identity'],hashlib.sha256(raw).hexdigest())
            self.assertEqual(r['translation'],'NOT_RUN')
            self.assertEqual(r['program_sha256'],hashlib.sha256(raw[0x880+48:0x880+112]).hexdigest())
    def test_bounds(self):
        raw=bytearray(self.fixture());struct.pack_into('<I',raw,0x704,129)
        with self.assertRaises(ValueError):split(raw)
        with self.assertRaises(ValueError):split(self.fixture()[:-1])
        raw=bytearray(self.fixture());struct.pack_into('<I',raw,0x708,80)
        with self.assertRaises(ValueError):split(raw)
    def test_bnvn_pair(self):
        blob = bytearray(0x1200)
        blob[:4] = b'BNVN'
        struct.pack_into('<2I', blob, 0x54, 0x1100, 0x100)
        ctrl, _ = split(self.fixture())
        blob[0x110:0x990] = ctrl
        struct.pack_into('<I', blob, 0x110+0x6f8, 0x50)
        for start in (0xa00, 0xb00):
            struct.pack_into('<I', blob, start, 0x12345678)
            struct.pack_into('<I', blob, start+0x30, 1<<10)
            if start==0xa00:
                self.assertEqual(bn_vn_graphics_stage(blob)[2], 'vertex')
        with self.assertRaises(ValueError):
            bn_vn_graphics_stage(blob)
    def test_cache_keys_and_checksum(self):
        ctrl,code = split(self.fixture())
        profile = dict(stage='vertex',translator_sha256='1'*64,target='vulkan1.1',
                       state={'clip_z':'manual'})
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            module=root/'test.spv';module.write_bytes(bytes(20))
            cache=root/'cache'
            output=store_translation(cache,ctrl,code,module,validator='/usr/bin/true',**profile)
            self.assertEqual(load_translation(cache,ctrl,code,**profile),output)
            other=dict(profile,state={'clip_z':'original'})
            self.assertIsNone(load_translation(cache,ctrl,code,**other))
            output.write_bytes(bytes([1])*20)
            with self.assertRaises(ValueError):load_translation(cache,ctrl,code,**profile)
    def test_report_keeps_hash_instead_of_payload(self):
        private='deadbeef'
        prefix='NVN_HOST_PAYLOAD scope=list key=1 index=0 bytes=4'
        got=public_receipt(prefix+' hex='+private)
        self.assertNotIn('hex=',got)
        self.assertEqual(got,prefix+' sha256='+hashlib.sha256(bytes.fromhex(private)).hexdigest())
        self.assertTrue(public_receipt(prefix+' hex=dead').endswith('payload=INVALID'))
    def test_collector(self):
        raw=self.fixture();sha=hashlib.sha256(raw).hexdigest()
        row=f'MAXWELL_RESOURCE_CAPTURE label=nvn-shader-stage va=123 sha256={sha} bytes={len(raw)}'
        self.assertEqual(len(selected(row+'\n'+row)),1)
if __name__=='__main__':unittest.main()
