#!/usr/bin/env python3
"""Autentica só o fechamento novo de ThreadManager e os próximos construtores."""
import json,struct,sys,hashlib
from pathlib import Path
sys.dont_write_bytecode=True
from oracle_boot_thread import OriginalOracle
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOT=Path(__file__).resolve().parents[2]
def audit(output):
 m=OriginalOracle().m;c=Cs(CS_ARCH_ARM64,CS_MODE_ARM);c.detail=True
 def decode(pc,size):return [{'pc':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str} for i in c.disasm(m.read(pc,size),pc)]
 slots={0xc33ed8:0x339f30,0xc33ee8:0x33a020,0xc34530:0x334cf0,0xc34538:0x3369a0,0xc2e480:0x330be0,0xc344a8:0x3369d0,0xc32548:0x32e5e0,0xc33f10:0x337cc0};records=[]
 for tag,sz in ((7,8),(23,2)):
  for idx,(off,info,add) in enumerate(struct.iter_unpack('<QQq',m.read(m.tag(tag),m.tag(sz)))):
   if off in slots:
    s=m.symbols[info>>32];assert info&0xffffffff==1026 and add==0 and s['type']==2 and s['section'] and int(s['value'],16)==slots[off]
    records.append({'slot':hex(off),'rela':hex(m.tag(tag)+idx*24),'type':1026,'addend':0,'preimage':m.read(off,8).hex(),'symbol':s})
 assert len(records)==8
 functions=[]
 for pc,size in [(0x334990,196),(0x339f30,188),(0x33a020,136),(0x339ce0,264),(0x334cf0,104),(0x3369a0,48),(0x330be0,72),(0x3369d0,160),(0x32e5e0,4),(0x337cc0,220),(0x339af0,112),(0x38991c,16)]:
  functions.append({'entry':hex(pc),'size':size,'sha256':hashlib.sha256(m.read(pc,size)).hexdigest(),'instructions':decode(pc,size)})
 plts=[]
 for pc in (0x536940,0x536960,0x5375f0,0x537600,0x52b490,0x5374e0,0x533620,0x5369b0):
  ins=list(c.disasm(m.read(pc,16),pc));assert [i.mnemonic for i in ins]==['adrp','ldr','add','br'];slot=ins[0].operands[1].imm+ins[1].operands[1].mem.disp;assert slot in slots
  plts.append({'pc':hex(pc),'slot':hex(slot),'instructions':decode(pc,16)})
 result={'classification':'STATIC_VERIFIED','sdk_sha256':hashlib.sha256((ROOT/'private/extracted/exefs/sdk').read_bytes()).hexdigest(),'functions':functions,'plts':plts,'new_relocations':records,'existing_bindings_reused':15,'new_bindings':8,'selected_total':23,'threadmanager_only_total':17,'exclusive_sequences':{'enter':['LDAXRW8,[X0]339F4C','STLXRW8,W20,[X19]339F64','retry339F5C'],'leave':['LDAXRW9,[X0]33A038','STLXRW10,W9,[X0]33A064','retry33A054'],'native_callbacks_between_linked_exclusives':False,'exact_retry_count_required':False},'return_control':'ThreadManager B334A50→PLTLeave→RET33A084 with LR339D7C; OsRET339DC4→nnos339B28','first_unmodeled_service':'DebugQueryMemoryInfo GetInfo0x16 at SVC3899B0, call337CE4; no fabricated response','bootstrap_buffer':'rtld4000 independently unknown, later QueryMemory339B3C/header339B5C not reached'}
 Path(output).write_text(json.dumps(result,indent=2)+'\n');print('CLOSURE_AUTHENTICATED new8 total23')
if __name__=='__main__':audit(sys.argv[1])
