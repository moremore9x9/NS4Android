#!/usr/bin/env python3
"""Auditoria limitada de accounting, consumidor bootstrap e prefixo rtld."""
import hashlib,json,struct,sys
from pathlib import Path
sys.dont_write_bytecode=True
from audit_resource_prefix import audit,ROOT,SparseNso,Cs,CS_ARCH_ARM64,CS_MODE_ARM
from run_legacy_test10 import digest,write
from oracle_boot_thread import expected_accounting

def run(output):
 out=Path(output);out.mkdir(parents=True,exist_ok=True)
 known=out/'rtld-known-revalidated.json';audit(known);previous=json.loads(known.read_text())
 variant=json.loads((ROOT/'nce-runtime/variant_manifest.json').read_text())
 sdk=SparseNso(ROOT/variant['modules']['sdk']['path'],False);rtld=SparseNso(ROOT/variant['modules']['rtld']['path'],False)
 decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 def instructions(m,start,size):
  # Dados inline no rtld não interrompem a inspeção; não são caminhos executados.
  return [{'pc':hex(i.address),'word':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str}
          for off in range(start,start+size,4) for i in decoder.disasm(m.read(off,4),off)]
 assert rtld.u32(0)==0x14000002
 assert sdk.u32(0x337cd4)==0x528002c1 and sdk.u32(0x337cf4)==0x528002a1
 assert sdk.u32(0x339b38)==0xaa1603e2 and sdk.u32(0x339b3c)==0x94013f36
 assert rtld.u32(0x16e8)==0xd40000c1
 sources=[]
 paths=[ROOT/'nce-runtime/reports/phase11c7/abi-sources/kern_k_process.cpp']+list((out/'abi-sources').glob('*.hpp'))
 paths += [ROOT/'experiments/test_results/sdk-layout-v4-9/abi-sources'/n for n in (
  'Atmosphere-libraries__libmesosphere__source__svc__kern_svc_info.cpp',
  'Atmosphere-libraries__libmesosphere__source__kern_k_address_space_info.cpp',
  'Atmosphere-libraries__libvapours__include__vapours__svc__svc_memory_map.hpp')]
 for p in paths:sources.append({'path':str(p.relative_to(ROOT)),'sha256':digest(p),'revision':'6bfe5b8b26dd3fa1b5d739fda75cd501bfd23138'})
 write(out/'authentication.json',{
  'classification':'STATIC_VERIFIED','sdk_sha256':sdk.sha256,'rtld_sha256':rtld.sha256,
  'root_inputs':{'X0':'normal exception discriminator=0, controlled','W1':'selected main thread handle=20001, controlled','SP':'controlled 64KiB arena, aligned; not original NPDM stack','semantic_source':'KProcess::Run lines993-1000: SetArguments(0, thread_handle); normal launch semantics corroborated, numeric handle is a controlled fixture'},
  'rtld_entry':instructions(rtld,0,0xc4),'self_relocation':instructions(rtld,0x3f4,0x38),
  'module_enumeration':instructions(rtld,0x4cc,0x38),'query_wrapper':instructions(rtld,0x16e4,0x18),
  'original_start_path':previous['caller_bindings'],'bootstrap_relative':previous['rtld_x1_slot'],
  'callbacks':{'X2':hex(0x98+rtld.u32(0x98)),'X3':hex(0xac+rtld.u32(0xac))},
  'sdk_Start':instructions(sdk,0x29d9e0,0x60),
  'original_memory_accounting_consumer':instructions(sdk,0x337cc0,0xbc),
  'first_bootstrap_consumer':instructions(sdk,0x339b30,0x38),
  'rtld4000':{'image_end':rtld.image_size,'header_bss_end':rtld.bss_end,'mod0_bss_end':rtld.mod_fields['bss_end'],'classification':'UNKNOWN_STARTUP_PROVENANCE','backing_proven':False,'contents_proven':False,'producer_proven':False,'lifetime_proven':False},
  'first_rtld_blocker':{'call':'rtld+4D8','svc':'rtld+16E8','address':0,'requires':'QueryMemory process-wide contiguous intervals, including unmodeled/unmapped ranges; no fabricated answer'},
  'native_gate_preconditions':'MODELED_HORIZON_LAUNCH_INPUTS only; selected rtld prefix until first QueryMemory, no SDK handoff',
  'source_contract':{'revision':'6bfe5b8b26dd3fa1b5d739fda75cd501bfd23138','normal':'heap end - heap start + mapped physical memory','used':'normal+code+main_stack','total':'used+secure+free>maximum ? maximum-secure_non_default : free+used','secure_non_default':'secure resource charge only when system resource is non-default','maximum_Map39':'8GiB heap address-space maximum, distinct from resource budget','sources':sources},
  'fixture_accounting':expected_accounting(),
  'budget_assumptions':{'physical_resource_limit':'2GiB modeled, independent of device RAM/SDK branch; no claim about Nintendo capacity','code_charge':'unique 4KiB pages covering initialized NSO segments; deliberately modeled code_num_pages, excludes sparse BSS','main_stack':0,'normal':0,'secure':0,'secure_provenance':'non-secure modeled resource, no NPDM custom secure-resource allocator instantiated; SystemResourceSize32MiB not used as capacity','auxiliary':'host instrumentation/call arena/TLR not claimed as kernel allocation accounting'},
  'donor_review':{'p5r_commit':'c1ac91102749e2335971aaad658b70f20270feab','files':['runtime/src/kernel.cpp:692','runtime/src/svc_process.cpp:16-51'],'decision':'USE_AS_SEMANTIC_REFERENCE for dispatch only; donor fixed capacity/heap+64MiB and ignored handle rejected','code_copied':False}})
 print('PHASE11D_STATIC_PASS')
if __name__=='__main__':run(sys.argv[1] if len(sys.argv)>1 else ROOT/'nce-runtime/reports/phase11d')
