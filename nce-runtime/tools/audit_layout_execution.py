#!/usr/bin/env python3
"""Revalida capturas NCE, intervalos reais e detectores de scratch/X18."""
import copy,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
from oracle_boot_layout import OriginalOracle
from run_legacy_test10 import write

def audit(path,output):
 path=Path(path);source=json.loads(path.read_text());oracle=OriginalOracle();result={'cases':[],'layouts':[],'negatives':[]}
 for row in source['host']:
  l=row['layout'];modules=l['modules'];gb=next(m['base'] for m in modules if m['name']=='main')
  assert l['aslr_start']==0x8000000 and l['aslr_size']==0x7ff8000000 and l['stack_start']==gb-0x100000000 and l['stack_size']==0x80000000
  limit=1<<39;intervals=[]
  from nso_inventory import SparseNso
  from oracle_boot_layout import ROOT
  for m in modules:
   original=SparseNso(ROOT/'private/extracted/exefs'/m['name'],False)
   assert m['image_size']==original.image_size
   lo,hi=m['reservation_begin'],m['reservation_end'];image_end=m['base']+m['image_size'];pool_end=m['pool_begin']+m['pool_size']
   assert l['aslr_start']<=lo<=m['pool_begin']<pool_end<=m['base']<image_end<hi<=limit
   assert hi<=l['stack_start'] or lo>=l['stack_start']+l['stack_size']
   intervals.append((lo,hi))
  intervals.append((gb+0x2f0000000-4096,gb+0x2f0000000+65536+4096));intervals.sort()
  assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
  result['layouts'].append({'guest_base':hex(gb),'module_image_end_offset':hex(max(m['base']+m['image_size'] for m in modules)-gb),'reservation_end_offset':hex(max(m['reservation_end'] for m in modules)-gb),'status':'PASS_LAYOUT_INDEPENDENT','modules':modules})
 for record in source['android']:
  row=record['observation'];proof=oracle.compare(row);result['cases'].append({'base':record['base'],'profile':row['profile'],'stage':row['stage'],'proof':proof})
 row=next(r['observation'] for r in source['android'] if r['observation']['stage']=='first-memory')
 try:oracle.compare(row,fault_hazard=True)
 except AssertionError as e:
  assert 'SCRATCH_READ_HAZARD' in str(e) and f"{row['base']+0x3899b4:#x}" in str(e)
  result['negatives'].append({'fault':'dirty-byte-read-before-original-STR','status':'DETECTED','detail':str(e)})
 else:raise AssertionError('Detector scratch aceitou hazard')
 bad=copy.deepcopy(row);bad['x'][18]='1818181818181818'
 try:oracle.compare(bad)
 except AssertionError:result['negatives'].append({'fault':'wrong-initial-X18-canary','status':'DETECTED'})
 else:raise AssertionError('Detector aceitou X18 guest incorreto')
 result['status']='PASS';write(Path(output),result);print('LAYOUT_DIFFERENTIAL_AUDIT_PASS',len(result['cases']),len(result['negatives']))
if __name__=='__main__':audit(*sys.argv[1:])
