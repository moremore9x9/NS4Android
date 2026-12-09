#!/usr/bin/env python3
"""Revalida a closure histórica 4.7–4.9 sem executar ou reescrever seus testes."""
import ast
import hashlib
import json
import struct
import sys
from pathlib import Path
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'experiments/runtime_integration'))
from nso_inventory import SparseNso

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def audit(output):
    sdk_path=ROOT/'private/extracted/exefs/sdk';digest=sha(sdk_path)
    assert digest=='8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1'
    sdk=SparseNso(sdk_path,False)
    source=ROOT/'experiments/test_results/sdk-rng-v4-8/original-analysis.json';old=json.loads(source.read_text());assert old['sdk']['sha256']==digest
    entries={0x33a0d0,0x339f10,0x3899ac,0x536920,0x3a8a60,0x3a8870,0x537610,0x53bb20}
    functions=[f for f in old['functions'] if int(f['entry'],16) in entries];assert len(functions)==8
    for f in functions:
        data=bytes.fromhex(f['bytes']);assert sdk.read(int(f['entry'],16),len(data))==data
    raw_tables=sdk.read(sdk.tag(7),sdk.tag(8))+sdk.read(sdk.tag(23),sdk.tag(2))
    for link in old['plt_links']:
        data=bytes.fromhex(link['relocation']['raw_rela']);assert raw_tables.count(data)==1
        offset,info,addend=struct.unpack('<QQq',data);assert info&0xffffffff==1026 and addend==0
        assert sdk.read(offset,8).hex()==link['relocation']['original_bytes_at_write_location']
    fp=ROOT/'experiments/sdk_horizon_bridge/fixtures_bridge.py';node=ast.parse(fp.read_text());profiles=None
    for n in node.body:
        if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='WORDS' for t in n.targets):profiles=ast.literal_eval(n.value)
    assert profiles and len(profiles)==2
    artifacts={}
    for name,file in [('4.7','sdk-horizon-v4-7/path-analysis.json'),('4.8','sdk-rng-v4-8/original-analysis.json'),('4.9','sdk-layout-v4-9/original-analysis.json')]:
        p=ROOT/'experiments/test_results'/file;assert digest in p.read_text();artifacts[name]={'path':str(p.relative_to(ROOT)),'sha256':sha(p)}
    abi=ROOT/'experiments/test_results/sdk-horizon-v4-7/service-abi.json'
    result={'classification':'STATIC_VERIFIED_BYTE_IDENTICAL_HISTORICAL_CLOSURE','sdk_sha256':digest,'historical_artifacts':artifacts,'functions':functions,'plt_links':old['plt_links'],'seed_contract':old['seed_contract'],'entropy_profiles':[[hex(w) for w in profile] for profile in profiles],'abi_reference':{'path':str(abi.relative_to(ROOT)),'sha256':sha(abi),'references':json.loads(abi.read_text())['references']},'execution_source':'Nova execução NCE e novo Unicorn em verified-final; históricos não contam como regressões desta sessão'}
    Path(output).write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n');print('HISTORICAL_CLOSURE_REVALIDATED')
if __name__=='__main__':audit(sys.argv[1])
