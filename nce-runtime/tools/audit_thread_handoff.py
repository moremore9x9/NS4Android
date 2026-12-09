#!/usr/bin/env python3
"""Auditoria limitada: prefixo ThreadManager, ABIs e dependências futuras, sem execução."""
import sys,json,hashlib,struct
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'experiments/runtime_integration'))
from nso_inventory import SparseNso
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

def audit(output):
 sdk=ROOT/'private/extracted/exefs/sdk';sha=hashlib.sha256(sdk.read_bytes()).hexdigest();assert sha=='8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1'
 m=SparseNso(sdk,False);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
 def decode(off,size):return [{'pc':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str} for i in cs.disasm(m.read(off,size),off)]
 functions=[{'entry':hex(off),'size':size,'instructions':decode(off,size)} for off,size in [(0x334990,196),(0x338540,224),(0x333fb0,232),(0x389814,24),(0x389864,24),(0x38997c,24)]]
 records=[];wanted={0xc34528,0xc34458,0xc3ac90};plts=[]
 for pc in (0x5375e0,0x537440,0x537530,0x536930,0x536940,0x536960):
  ins=list(cs.disasm(m.read(pc,16),pc));assert [i.mnemonic for i in ins]==['adrp','ldr','add','br'];slot=ins[0].operands[1].imm+ins[1].operands[1].mem.disp;wanted.add(slot);plts.append({'entry':hex(pc),'slot':hex(slot),'instructions':decode(pc,16)})
 for tag,size in ((7,8),(23,2)):
  for index,(off,info,addend) in enumerate(struct.iter_unpack('<QQq',m.read(m.tag(tag),m.tag(size)))):
   if off in wanted:records.append({'slot':hex(off),'record':hex(m.tag(tag)+index*24),'info':hex(info),'type':info&0xffffffff,'addend':addend,'symbol':m.symbols[info>>32],'preimage':m.read(off,8).hex()})
 assert len(records)==len(wanted)
 for r in records:
  assert r['type'] in (1025,1026) and r['addend']==0 and r['symbol']['section']
 history={}
 for tag,file in [('4.10','sdk-query-v4-10/original-analysis.json'),('4.11','sdk-boot-v4-11/original-analysis.json')]:
  p=ROOT/'experiments/test_results'/file;assert sha in p.read_text();history[tag]={'path':str(p.relative_to(ROOT)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
 # Busca limitada por instrução: só LDR/STR unsigned64 e MRSRO próximo, sem SSA global.
 text=m.segments[0];raw=text['content'];hits=[]
 for index,(word,) in enumerate(struct.iter_unpack('<I',raw)):
  if word&0xffc00000 not in (0xf9000000,0xf9400000) or ((word>>10)&0xfff) not in (62,63):continue
  pc=text['offset']+index*4;rn=(word>>5)&31
  previous=list(struct.iter_unpack('<I',raw[max(0,index*4-64):index*4]))
  if not any(w&~31==0xd53bd060 and w&31==rn for (w,) in previous):continue
  hits.append({'pc':hex(pc),'field':hex(((word>>10)&0xfff)*8),'window':decode(max(text['offset'],pc-16),24),'classification':'DIRECT_MRSRO_WINDOW_STATIC_ONLY'})
 abi={}
 for label,file in [('query','sdk-query-v4-10/service-abi.json'),('priority','sdk-boot-v4-11/service-abi.json')]:
  p=ROOT/'experiments/test_results'/file
  if p.exists():abi[label]={'path':str(p.relative_to(ROOT)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'record':json.loads(p.read_text())}
 result={'classification':'STATIC_VERIFIED_NOT_EXECUTED_C6','sdk_sha256':sha,'historical':history,'functions':functions,'plts':plts,'relocations':records,'abi':abi,'tlr_direct_accesses':hits,'tlr_1f0':{'consumer':'Impl3385D0 MRSRO /3385D4 LDR[RO+1F0] /3385D8 MSRTPIDR_EL0','producer':'API original __set_tp SDK+51E328: MRSRO/STRX0,[RO+1F0]/RET; argumentos e invocação inicializadora não demonstrados no fechamento selecionado','required_backing':'TLR guest legível e valor TLS válido no campo1F0; nenhum criado nesta fase'},'tlr_1f8':{'producer':'ThreadManager3349DC MRSRO /3349E0 STRX20,[RO+1F8]','value':'X20=ThreadManager.this+8=SDK+CCC088 no contexto integrado','order':'Impl retorna3385EC→3349B0; original executa inicializações/criticalctor antes da store3349E0; chamadas de lock/lista e tail leave536960 vêm depois, antes da continuação Os339D7C','required_backing':'TLR guest gravável em1F8; não é alias de1F0'},'next_minimal_checkpoint':'SetupThreadObjectUnsafe original via BL3385A8/PLT537530, após validar memset5226C0, criticalC1 e initializer536930; parar antes de GetThreadId3385BC se closure suportada','prohibited_execution_in_this_phase':['Setup333FB0','GetThreadIdSVC25','TLR1F0/1F8','ThreadManager return'],'tls_get_set':{'getter':decode(0x51e318,12),'setter':decode(0x51e328,12),'symbols':[x for x in m.symbols if x['name'] in ('__get_tp','__set_tp')]},'rtld_4000_buffer':'Continua independente e desconhecido'}
 Path(output).write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n');print('THREAD_HANDOFF_STATIC_VERIFIED',len(hits),'janelas TLR')
if __name__=='__main__':audit(sys.argv[1])
