#!/usr/bin/env python3
"""Revalida capturas originais da fase, classificando writes e scratch sem normalizar."""
import json,sys
from pathlib import Path
sys.dont_write_bytecode=True
from oracle_boot_thread import OriginalOracle
from run_legacy_test10 import write
ROOT=Path(__file__).resolve().parents[2]
def ranges(offsets):
 result=[]
 for i in offsets:
  if result and result[-1][1]==i:result[-1][1]=i+1
  else:result.append([i,i+1])
 return result

def main():
 p=ROOT/'nce-runtime/reports/phase11c6';raw=json.loads((p/'accepted-final/summary.json').read_text());oracle=OriginalOracle();rows=[]
 for rec in raw['android']:
  row=rec['observation'];d=oracle.compare(row);storage=bytes.fromhex(row['storage']);this=row['thread_this'];base=row['base'];off=this-(base+0xccc018)
  assert 0<=off<=1008-448 and bytes.fromhex(row['thread_view'])==storage[off:off+448]
  entry=d['setup_entry'];before=bytes.fromhex(entry['before']);after=bytes.fromhex(row['thread_view'])
  grouped={}
  for w in d['original_storage_writes']:
   pc=int(w['pc'],16)-base
   role=('InternalCriticalSection' if pc==0x339f10 else 'TinyMt.Initialize' if 0x3a8a60<=pc<0x3a8c60 else 'TinyMt.Finalize' if 0x3a8870<=pc<0x3a8a54 else 'AddressSpaceAllocator' if 0x3366e0<=pc<0x336730 else 'OriginalMemset' if 0x50a370<=pc<0x50a4a8 else 'SetupThreadObjectUnsafe' if 0x333fb0<=pc<0x334098 else 'ConditionVariableC1' if pc==0x339910 else 'ImplHandleStore' if pc==0x3385b8 else 'ImplThreadIdStore' if pc==0x3385cc else 'UNKNOWN')
   assert role!='UNKNOWN',w
   key=(role,hex(pc),w['offset'],w['size']);grouped[key]=grouped.get(key,0)+1
  rows.append({'stage':row['stage'],'guest_base':hex(base-0x4a000000),'profile':row['profile'],'stop':hex(row['stop_pc']-base),'thread_this':hex(this),'thread_manager_this':hex(this-8),'this_minus_resource_storage':hex(off),'contains_448_in_storage_1008':True,'entry_registers':entry['x'],'entry_sp':entry['sp'],'entry_bytes_448':entry['before'],'final_bytes_448':row['thread_view'],'changed_thread_byte_ranges':ranges([i for i,(a,b) in enumerate(zip(before,after)) if a!=b]),'storage_1008_match':True,'arena_shadow_match':True,'arena_uninstrumented_match':d['full_arena_equivalence'],'strict_scratch_original_read_hazards':0,'physical_host_restored':row['restored'],'guest_x18':row['x'][18],'nested_entries':d['nested_setup_entries'],'original_returns':d['returns'],'thread_id_wrapper_stores':d['thread_id_stores'],'storage_original_write_classification':[dict(role=k[0],sdk_pc=k[1],offset=k[2],size=k[3],count=v) for k,v in grouped.items()]})
 sample=next(r['observation'] for r in raw['android'] if r['stage']=='setup-return')
 try:oracle.compare(sample,fault_hazard='setup')
 except AssertionError as e:
  assert 'SCRATCH_READ_HAZARD' in str(e) and '334090' in str(e),str(e)
  hazard=str(e)
 else:raise AssertionError('Detector aceitou byte sujo')
 # Verifica que o negativo de memória atingiu exatamente o byte pretendido.
 name=next((p/'accepted-final/android').glob('*bad-object-effect*-stdout.json'))
 damaged=json.loads(json.loads(name.read_text())['stdout']);bad=bytes.fromhex(damaged['storage']);good=bytes.fromhex(sample['storage'])
 assert [i for i,(a,b) in enumerate(zip(good,bad)) if a!=b]==[damaged['thread_this']-(damaged['base']+0xccc018)+0x30]
 try:oracle.compare(damaged)
 except AssertionError as e:assert 'GLOBAL_PAGE_MISMATCH' in str(e)
 else:raise AssertionError('Efeito ilegal aceito')
 write(p/'evidence-validation.json',{'status':'PASS','observations':rows,'offline_scratch_negative':{'status':'DETECTED','diagnostic':hazard,'same_value_still_dirty_rejected':True},'object_effect_negative_exact_byte_confirmed':True,'scope':'Novas execuções Unicorn sobre capturas Android existentes; não contam como novas execuções nativas.'})
 print('SETUP_EVIDENCE_PASS',len(rows),'SCRATCH_NEGATIVE_DETECTED')
if __name__=='__main__':main()
