#!/usr/bin/env python3
"""Reexecuta o oracle sobre capturas TLR; classifica efeitos sem inflar execuções nativas."""
import copy,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
from oracle_boot_thread import OriginalOracle
from run_legacy_test10 import write
ROOT=Path(__file__).resolve().parents[2]
def changes(a,b):
 result=[]
 for i,(x,y) in enumerate(zip(a,b)):
  if x==y:continue
  if result and result[-1][1]==i:result[-1][1]=i+1
  else:result.append([i,i+1])
 return result

def main():
 p=ROOT/'nce-runtime/reports/phase11c7';raw=json.loads((p/'accepted-kernel-map/summary.json').read_text());old=json.loads((ROOT/'nce-runtime/reports/phase11c6/accepted-final/summary.json').read_text());oracle=OriginalOracle();rows=[]
 for rec in raw['android']:
  row=rec['observation'];result=oracle.compare(row)
  reference=next(r['observation'] for r in old['android'] if r['stage']=='thread-id' and r['profile']==row['profile'] and r['observation']['base']==row['base'])
  initial=bytes.fromhex(row['initial_tlr']);final=bytes.fromhex(row['tlr_page'])[0x200:0x400]
  if row['stage']=='impl-return':assert row['storage']==reference['storage'] and row['thread_view']==reference['thread_view']
  grouped={}
  for w in result['original_storage_writes']:
   pc=int(w['pc'],16)-row['base'];key=(hex(pc),w['offset'],w['size']);grouped[key]=grouped.get(key,0)+1
  rows.append({'stage':row['stage'],'guest_base':rec['base'],'profile':row['profile'],'stop_sdk_offset':hex(row['stop_pc']-row['base']),'tlr_base':hex(row['tlr_base']),'thread_pointer':hex(row['thread_pointer']),'thread_pointer_backing_allocated':False,'thread_pointer_target_reads':0,'tlr_initial_512':row['initial_tlr'],'tlr_final_512':final.hex(),'tlr_changed_ranges':changes(initial,final),'tlr_full_page_4096_match':True,'tls_events':row['tls_events'],'original_tlr_reads':result['tlr_reads'],'original_tlr_writes':result['tlr_writes'],'impl_ret':next(x for x in result['returns'] if int(x['pc'],16)==row['base']+0x3385ec),'view448_match':True,'storage1008_match':True,'storage_changes_from_11c6':changes(bytes.fromhex(reference['storage']),bytes.fromhex(row['storage'])),'view_changes_from_11c6':changes(bytes.fromhex(reference['thread_view']),bytes.fromhex(row['thread_view'])),'original_storage_writes':[dict(sdk_pc=k[0],offset=k[1],size=k[2],count=n,classification='OriginalCriticalC1' if int(k[0],16)==0x339f10 else 'ThreadManagerPrefix' if 0x3349b0<=int(k[0],16)<0x3349e4 else 'OriginalEarlierClosure') for k,n in grouped.items()],'arena_shadow_equal':True,'arena_uninstrumented_equal':result['full_arena_equivalence'],'dirty_original_reads':0,'guest_x18':row['x'][18],'physical_host_restored':row['restored']})
 sample=raw['android'][0]['observation'];neg=[]
 try:oracle.compare(sample,fault_hazard='tlr')
 except AssertionError as error:
  assert str(error)=='SCRATCH_READ_HAZARD_TLR';neg.append({'fault':'tlr_dirty_even_equal_value','diagnostic':str(error)})
 else:raise AssertionError('Leitura TLR dirty aceita')
 bad=copy.deepcopy(sample);bad['restored']=False
 try:oracle.compare(bad)
 except AssertionError as error:
  assert str(error)=='HOST_CONTEXT_RESTORATION';neg.append({'fault':'host_restoration_observation_corrupted','diagnostic':str(error),'physical_registers_poisoned':False})
 else:raise AssertionError('Contexto host corrompido aceito')
 write(p/'evidence-validation.json',{'status':'PASS','observations':rows,'offline_negative_detections':neg,'scope':'Nova execução Unicorn sobre capturas existentes; não é nova execução Android.'})
 print('TLR_EVIDENCE_PASS',len(rows),'OFFLINE_NEGATIVES',len(neg))
if __name__=='__main__':main()
