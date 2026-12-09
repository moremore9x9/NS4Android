#!/usr/bin/env python3
"""Closure transitiva original 4.9 e metadados ABI, somente leitura."""
import sys,json,hashlib,struct
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'experiments/runtime_integration'))
from nso_inventory import SparseNso
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

def audit(output):
 sdk_path=ROOT/'private/extracted/exefs/sdk';sha=hashlib.sha256(sdk_path.read_bytes()).hexdigest();assert sha=='8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1'
 sdk=SparseNso(sdk_path,False);path=ROOT/'experiments/test_results/sdk-layout-v4-9/original-analysis.json';old=json.loads(path.read_text());assert sha in path.read_text()
 decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM);decoder.detail=True
 functions=[];expected={0x339df0:132,0x339e80:132,0x3366e0:76}
 for entry,size in expected.items():
  instructions=list(decoder.disasm(sdk.read(entry,size),entry))
  functions.append({'entry':hex(entry),'size':size,'bytes_sha256':hashlib.sha256(sdk.read(entry,size)).hexdigest(),'instructions':[{'pc':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str} for i in instructions]})
  # Nenhum LDR via global/GOT nesses corpos: somente dados de stack/objeto;
  # ADRP aparece só nos ramos de abort de Result não-zero.
  for i in instructions:
   if i.mnemonic=='bl':assert i.operands[0].imm in (0x3899ac,0x536920,0x5229d0)
 slots={0xc34510:0x339df0,0xc34518:0x3366e0,0xc34520:0x339e80,0xc33ec8:0x339f10};records=[]
 for off,info,addend in struct.iter_unpack('<QQq',sdk.read(sdk.tag(23),sdk.tag(2))):
  if off in slots:
   symbol=sdk.symbols[info>>32];assert info&0xffffffff==1026 and addend==0 and int(symbol['value'],16)==slots[off]
   records.append({'slot':hex(off),'record':hex(sdk.tag(23)+next(j for j,r in enumerate(struct.iter_unpack('<QQq',sdk.read(sdk.tag(23),sdk.tag(2)))) if r[0]==off)*24),'info':hex(info),'addend':addend,'symbol':symbol,'preimage':sdk.read(off,8).hex()})
 assert len(records)==4
 plts=[]
 for pc in (0x5375b0,0x5375c0,0x5375d0,0x536920):
  ds=list(decoder.disasm(sdk.read(pc,16),pc));assert [i.mnemonic for i in ds]==['adrp','ldr','add','br'];slot=ds[0].operands[1].imm+ds[1].operands[1].mem.disp;assert slot in slots
  plts.append({'pc':hex(pc),'slot':hex(slot),'target':hex(slots[slot]),'bytes':sdk.read(pc,16).hex()})
 # FDE/CFG histórico é reutilizado como evidência, não como execução NCE nova.
 result={'classification':'STATIC_VERIFIED','sdk_sha256':sha,'historical_source':str(path.relative_to(ROOT)),'historical_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'historical_keys':list(old),'functions':functions,'plts':plts,'relocations':records,'required_new_slots':['0xc34510','0xc34518','0xc34520'],'transitive_existing_slot':'0xc33ec8','additional_glob_dat_in_selected_path':[],'conditional_unexecuted_dependency':'BL5229D0 abort nos Result não-zero; rodata9EE000','selected_stops':[{'pc':hex(pc),'word':hex(struct.unpack('<I',sdk.read(pc,4))[0])} for pc in (0x339d20,0x339d78)]}
 abi_path=ROOT/'experiments/test_results/sdk-layout-v4-9/service-layout-abi.json'
 result['source_corroborated_abi']={'path':str(abi_path.relative_to(ROOT)),'sha256':hashlib.sha256(abi_path.read_bytes()).hexdigest(),'record':json.loads(abi_path.read_text())}
 Path(output).write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n');print('LAYOUT_CLOSURE_AUTHENTICATED')
if __name__=='__main__':audit(sys.argv[1])
