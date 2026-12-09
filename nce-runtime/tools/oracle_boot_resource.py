"""Oráculo dos três limites 11C-2, com BL/PLT e prólogo originais."""
import sys,struct
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'experiments/runtime_integration'))
from nso_inventory import SparseNso
import unicorn as u
from unicorn import arm64_const as a
class OriginalOracle:
 def __init__(self):
  self.m=SparseNso(ROOT/'private/extracted/exefs/sdk',False)
 def bindings(self,row):
  assert row['status']=='AUTHENTICATED'
  m=self.m;found=[]
  for i,(off,info,addend) in enumerate(struct.iter_unpack('<QQq',m.read(m.tag(7),m.tag(8)))):
   if off==0xc3ac90:found.append((off,info,addend))
  assert len(found)==1
  off,info,addend=found[0];s=m.symbols[info>>32]
  assert info&0xffffffff==1025 and addend==0 and int(s['value'],16)==0xccc500 and s['section'] and s['name']==row['symbol']
 def compare(self,row):
  m=self.m;b=row['base'];stack=row['stack'];stage=row['stage'];offset={'precall':0x339b24,'entry':0x339ce0,'body':0x339cf8}[stage];stop=b+offset
  uc=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
  for off in (0x339000,0x537000,0xc3a000,0xc34000,0xccc000):
   uc.mem_map(b+off,4096);uc.mem_write(b+off,m.read(off,4096))
  # Descoberta independente das três RELA originais; sem valores de serviço.
  wanted={0xc3ac90,0xc3ac10,0xc344d8};verified=[]
  for tag,sz in ((7,8),(23,2)):
   for off,info,addend in struct.iter_unpack('<QQq',m.read(m.tag(tag),m.tag(sz))):
    if off in wanted:
     symbol=m.symbols[info>>32]
     assert info&0xffffffff in (1025,1026) and addend==0 and symbol['section']
     value=b+int(symbol['value'],16)+addend
     uc.mem_write(b+off,struct.pack('<Q',value));verified.append([hex(off),hex(value),symbol['name']])
  assert len(verified)==3
  uc.mem_map(stack,65536);uc.mem_write(stack,b'\xcc'*65536)
  for i in range(31):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0xcafe000000000000+i)
  for i,v in {0:0x20001,1:stack+0x1000,18:0x1818181818181818,30:row['initial_lr']}.items():uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),v)
  uc.reg_write(a.UC_ARM64_REG_SP,stack+0x8000)
  for i in range(32):uc.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),((0x8877665544330000+i)<<64)|(0x1122334455660000+i))
  states={'NZCV':0xa0000000,'FPCR':0x400000,'FPSR':0x08000001,'TPIDR_EL0':0x1122334455667788,'TPIDRRO_EL0':0x8877665544332211}
  for k,v in states.items():uc.reg_write(getattr(a,'UC_ARM64_REG_'+k),v)
  trace=[];writes=[]
  uc.hook_add(u.UC_HOOK_CODE,lambda uc,pc,size,_:trace.append(hex(pc)))
  uc.hook_add(u.UC_HOOK_MEM_WRITE,lambda uc,access,addr,size,val,_:writes.append([addr,size,val]))
  uc.emu_start(b+0x339af0,stop,count=64)
  expected=list(range(0x339af0,0x339b24,4))
  if stage!='precall':expected += [0x339b24]+list(range(0x537540,0x537550,4))
  if stage=='body':expected += list(range(0x339ce0,0x339cf8,4))
  assert trace==[hex(b+x) for x in expected] and uc.reg_read(a.UC_ARM64_REG_PC)==row['stop_pc']==stop
  assert row['object']==b+0xccc018 and row['constructor_slot']==b+0x339ce0
  if stage!='precall':assert uc.reg_read(a.UC_ARM64_REG_X30)==b+0x339b28
  assert [uc.reg_read(getattr(a,f'UC_ARM64_REG_X{i}')) for i in range(31)]+[uc.reg_read(a.UC_ARM64_REG_SP)]==[int(v,16) for v in row['x']]
  assert [uc.reg_read(getattr(a,f'UC_ARM64_REG_Q{i}')) for i in range(32)]==[int(v,16) for v in row['v']]
  for k,out in [('NZCV','nzcv'),('FPCR','fpcr'),('FPSR','fpsr'),('TPIDR_EL0','tpidr'),('TPIDRRO_EL0','tpidrro')]:assert uc.reg_read(getattr(a,'UC_ARM64_REG_'+k))==row[out]
  assert row['before']==0 and row['after']==struct.unpack('<Q',uc.mem_read(b+0xccc500,8))[0]==0x20001
  assert bytes.fromhex(row['global_page'])==bytes(uc.mem_read(b+0xccc000,4096))
  native=bytes.fromhex(row['arena']);original=bytes(uc.mem_read(stack,65536));sp=0x8000-0xc0-(0x40 if stage=='body' else 0)
  diff=[i for i,(x,y) in enumerate(zip(native,original)) if x!=y]
  assert all(sp-32<=i<sp for i in diff)
  x=[int(v,16) for v in row['x']]
  assert native[sp-32:sp]==struct.pack('<QQQQ',x[0],x[1],x[16],x[17])
  assert [b+0xccc500,8,0x20001] in writes
  return {'status':'DIFFERENTIAL_PASS_WITH_DECLARED_GATE_SCRATCH','stage':stage,'relocations':verified,'original_instruction_count':len(trace),'trace':trace,'original_writes':writes,'stop_pc':stop,'scratch':{'offset':sp-32,'size':32,'different_offsets':diff,'not_read_by_prefix':True},'full_arena_equivalence':False,'registers_fp_simd_tls_match':True,'boot_write_origin':hex(b+0x339b14)}
