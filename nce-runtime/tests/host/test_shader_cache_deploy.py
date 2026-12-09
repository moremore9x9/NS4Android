import hashlib
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('cache_deploy',Path(__file__).parents[2]/'tools/shader_cache_deploy.py')
helper=importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class Tests(unittest.TestCase):
    def setUp(self):
        self.context=tempfile.TemporaryDirectory()
        self.root=Path(self.context.name)
        (self.root/'cache').mkdir()
        self.data=struct.pack('<5I',0x07230203,0x10000,0,16,0)
        self.sha=hashlib.sha256(self.data).hexdigest()
        (self.root/'cache'/(self.sha+'.spv')).write_bytes(self.data)
        (self.root/'shader_pairs.v1').write_text('NS4_SHADER_PAIRS_V1\n'+
            '1'*64+' '+'2'*64+' s12-a0_38400000_o0 '+self.sha+' '+self.sha+'\n')
    def tearDown(self):self.context.cleanup()
    def test_valid(self):
        manifest,files,keys=helper.cached_artifacts(self.root)
        self.assertEqual(len(files),1)
        self.assertEqual(len(keys),1)
    def test_tamper(self):
        (self.root/'cache'/(self.sha+'.spv')).write_bytes(b'\0'*20)
        with self.assertRaises(ValueError):helper.cached_artifacts(self.root)
    def test_no_pairs(self):
        (self.root/'shader_pairs.v1').write_text('NS4_SHADER_PAIRS_V1\n')
        with self.assertRaises(ValueError):helper.cached_artifacts(self.root)
    def test_malformed(self):
        (self.root/'shader_pairs.v1').write_text('NS4_SHADER_PAIRS_V1\n../../etc/passwd')
        with self.assertRaises(ValueError):helper.cached_artifacts(self.root)

if __name__=='__main__':unittest.main()
