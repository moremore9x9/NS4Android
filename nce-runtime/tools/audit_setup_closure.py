#!/usr/bin/env python3
"""Autentica apenas o incremento do fechamento Setup; não executa guest."""
import sys,json,struct,hashlib
from pathlib import Path
sys.dont_write_bytecode=True
from oracle_boot_thread import OriginalOracle
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOT=Path(__file__).resolve().parents[2]
def audit(output):
 m=OriginalOracle().m;cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
 assert hashlib.sha256((ROOT/'private/extracted/exefs/sdk').read_bytes()).hexdigest()=='8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1'
 def decode(off,size):return [{'pc':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str} for i in cs.disasm(m.read(off,size),off)]
 funcs=[]
 for off,size in [(0x333fb0,232),(0x50a370,312),(0x339910,8),(0x339f10,8),(0x338598,0x54),(0x38997c,24)]:
  raw=m.read(off,size);funcs.append({'entry':hex(off),'size':size,'sha256':hashlib.sha256(raw).hexdigest(),'instructions':decode(off,size)})
 slots={0xc344d0:0x333fb0,0xc29d98:0x50a370,0xc33ed0:0x339910,0xc33ec8:0x339f10}; records=[]
 for tag,sz in ((7,8),(23,2)):
  for idx,(off,info,add) in enumerate(struct.iter_unpack('<QQq',m.read(m.tag(tag),m.tag(sz)))):
   if off not in slots:continue
   symbol=m.symbols[info>>32];assert info&0xffffffff==1026 and add==0 and int(symbol['value'],16)==slots[off] and symbol['section'] and symbol['type']==2 and symbol['binding']==1
   records.append({'slot':hex(off),'rela':hex(m.tag(tag)+idx*24),'type':1026,'addend':add,'preimage':m.read(off,8).hex(),'symbol':symbol,'decision':'REUSE_EXISTING_12' if off==0xc33ec8 else 'ADD_REQUIRED'})
 assert len(records)==4
 plts=[]
 for pc,expected in [(0x537530,0xc344d0),(0x5226c0,0xc29d98),(0x536920,0xc33ec8),(0x536930,0xc33ed0)]:
  ins=list(cs.disasm(m.read(pc,16),pc));assert [i.mnemonic for i in ins]==['adrp','ldr','add','br'];slot=ins[0].operands[1].imm+ins[1].operands[1].mem.disp;assert slot==expected
  plts.append({'pc':hex(pc),'slot':hex(slot),'instructions':decode(pc,16)})
 result={'classification':'STATIC_VERIFIED','sdk_sha256':m.sha256 if hasattr(m,'sha256') else '8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1','functions':funcs,'relocations':records,'plts':plts,'old_selected_records':12,'new_records':3,'selected_total':15,'extent_evidence':'Setup MOVW2,0x1C0 before original memset; later handle1B0 and ID641B8 stores; extent448 validated dynamically inside original storage1008','historical_fixture_id':'0x1122334455667788 at priority44 in accepted Test10','future_tls':'No execution at/after3385D0;1F0setter51E328 initial provenance/backing unknown;1F8store3349E0 afterImplRET;rtld4000independent'}
 Path(output).write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n');print('SETUP_CLOSURE_STATIC_VERIFIED new=3 reusedcritical=1')
if __name__=='__main__':audit(sys.argv[1])
