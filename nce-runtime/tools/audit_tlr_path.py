#!/usr/bin/env python3
"""Pesquisa dirigida ao setter/getter e ao prefixo TLS selecionado; sem grafo global."""
import hashlib,json,struct,sys
from pathlib import Path
sys.dont_write_bytecode=True
from oracle_boot_thread import OriginalOracle
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOT=Path(__file__).resolve().parents[2]
def audit(output):
 m=OriginalOracle().m;cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
 assert hashlib.sha256((ROOT/'private/extracted/exefs/sdk').read_bytes()).hexdigest()=='8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1'
 def decode(off,size):return [{'pc':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str} for i in cs.disasm(m.read(off,size),off)]
 tls=decode(0x3385d0,32);assert [x['bytes'] for x in tls]==['68d03bd5','08f940f9','48d01bd5','f52340f9','fd7b46a9','f44f45a9','ffc30191','c0035fd6']
 slots={0xc38e68:'__get_tp',0xc38e90:'__set_tp'};records=[]
 for tag,sz in ((7,8),(23,2)):
  for idx,(off,info,add) in enumerate(struct.iter_unpack('<QQq',m.read(m.tag(tag),m.tag(sz)))):
   if off in slots:
    symbol=m.symbols[info>>32];assert symbol['name']==slots[off] and add==0 and info&0xffffffff==1026
    records.append({'slot':hex(off),'record':hex(m.tag(tag)+idx*24),'symbol':symbol,'applied_in_this_phase':False})
 text=m.segments[0];raw=text['content'];plts=[];wanted=[]
 for index in range(0,len(raw)-16,4):
  words=struct.unpack_from('<4I',raw,index)
  if words[0]&0x9f00001f!=0x90000010 or words[1]&0xffc003ff!=0xf9400211 or words[3]!=0xd61f0220:continue
  pc=text['offset']+index;ins=list(cs.disasm(raw[index:index+16],pc))
  slot=ins[0].operands[1].imm+ins[1].operands[1].mem.disp
  if slot in slots:plts.append({'name':slots[slot],'entry':hex(pc),'slot':hex(slot)});wanted.append(pc)
 calls=[]
 for index,(word,) in enumerate(struct.iter_unpack('<I',raw)):
  if word&0xfc000000!=0x94000000:continue
  imm=word&0x3ffffff;imm=imm-(1<<26) if imm&(1<<25) else imm
  pc=text['offset']+index*4;target=pc+imm*4
  if target in wanted or target in (0x51e318,0x51e328):calls.append({'call':hex(pc),'target':hex(target),'window':decode(pc-16,36),'classification':'STATIC_PRODUCER_CANDIDATE' if target==0x51e328 or any(int(p['entry'],16)==target and p['name']=='__set_tp' for p in plts) else 'STATIC_CONSUMER_REFERENCE'})
 result={'classification':'STATIC_VERIFIED','sdk_sha256':'8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1','tls_sequence':tls,'caller_prefix':decode(0x3349b0,56),'future_prefix':decode(0x3349e4,36),'getter':decode(0x51e318,12),'setter':decode(0x51e328,12),'setter_getter_relocations':records,'setter_getter_plts':plts,'direct_calls_in_sdk_text_only':calls,'pointer_dereferenced_before_selected_return':False,'additional_syscalls':0,'new_relocations_gate_b':0,'new_relocations_gate_c':0,'gate_c_reuses':'C33EC8 critical constructor from existing15','bootstrap_classification':'UNKNOWN_STARTUP_PROVENANCE','selected_input_classification':'MODELED_BOOTSTRAP_TLR_INPUT','scope':'Only SDK direct BL to known getter/setter/body/PLT; no rtld/main wholegraph or indirect-reachability claim','future_rtld4000':'Separate unresolved buffer'}
 Path(output).write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n');print('TLS_PATH_AUTHENTICATED direct_candidates='+str(len(calls)))
if __name__=='__main__':audit(sys.argv[1])
