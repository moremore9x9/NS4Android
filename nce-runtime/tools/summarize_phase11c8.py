#!/usr/bin/env python3
"""Consolidação funcional curta; não transforma os casos compactos em diferencial."""
import datetime,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];HERE=ROOT/'nce-runtime';OUT=HERE/'reports/phase11c8'
def read(n):return json.loads((OUT/n).read_text())
def sha(p):return hashlib.file_digest(p.open('rb'),'sha256').hexdigest()
def main():
 run=read('accepted-final/summary.json');proof=read('evidence-validation.json');integrity=read('integrity.json')
 assert run['status']=='PASS_CONTINUOUS_THREADMANAGER_PATH' and proof['status']==integrity['status']=='PASS'
 assert len(run['android'])==4 and len(run['negatives'])==len(run['host_negatives'])==2
 assert {(r['base'],r['profile']) for r in run['android']}=={(b,p) for b in ('0x7000000000','0x7100000000') for p in (0,1)}
 assert sum('differential' in r['comparison'] for r in run['android'])==1
 assert all(r['observation']['lock']['final']==0 and r['observation']['saved_caller_lr']==r['observation']['base']+0x339b30 for r in run['android'])
 assert all(r['value']==r['readback'] for h in run['host'] for r in h['new_bindings'])
 assert read('host-sanitized/summary.json')['status']=='PASS'
 regression=read('regression-11c7-targeted/summary.json');assert regression['status']=='SMOKE_IMPL_RETURN_PASS' and regression['android'][0]['observation']['stop_pc']-regression['android'][0]['observation']['base']==0x3349e4
 files=['include/nce/process_layout.hpp','src/process_layout.cpp','tests/host/test_process_layout.cpp','tests/integration/boot_thread.cpp','tools/oracle_boot_thread.py','tools/run_phase11c6.py','tools/run_phase11c8.py','tools/audit_threadmanager_completion.py','tools/summarize_phase11c8.py','docs/PHASE11C8_REPORT.md','docs/PROJECT_STATE.md']
 summary={'schema':'ns4-phase11c8-final/1','status':'PASS_SELECTED_SCOPE','generated_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
 'gates':{'A':'PASS_ORIGINAL_THREADMANAGER_RETURN','B':'OPTIONAL_CONTINUOUS_SDK_PROGRESS'},'gate_b_milestone':'PASS_ORIGINAL_OSRESOURCE_RETURN',
 'variant':{'title_id':'01006CF00CF60000','cnmt_version':0,'sdk_sha256':'8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1','manifest_sha256':sha(HERE/'variant_manifest.json'),'six_modules_npdm_and_transport_hashes_verified':True},
 'native_evidence':{'path':'accepted-final/summary.json','primary_scenarios':4,'bases':['0x7000000000','0x7100000000'],'entropy_profiles':2,'full_final_state_unicorn_comparisons':1,'functional_only_cases':3,'all_gates_in_same_continuous_run':True,'fresh_entry':'SDK+339AF0','binary_sha256':run['binary_sha256'],'device':run['device'],'properties':run['properties'],'ndk':run['ndk']},
 'original_returns':{'threadmanager':'B334A50→PLT536960→LeaveRET33A084→Os339D7C','osresource':'RET339DC4→nnos339B28','new_nested_completed':['TlsManager334CF0','VammManager3369A0','InitializeReaderWriterLock330BE0','GetReservedRegion3369D0'],'evidence_policy':'Direct Native339D7C smoke, nativeLeave LR and acquired/released/list states, subsequent original constructors and nativeDebugFrame LR339B30; original RET PCs confirmed in representative Unicorn. No per-instruction native trace claimed.'},
 'lock':{'original_enter':'339F30','original_leave':'33A020','width_bits':32,'lifecycle':'0→0x20001→0','owner_source':'Original TLR1F8→ThreadType1B0','native_callbacks_between_linked_exclusives':False,'stlxr_success_forced':False,'retry_counts_compared':False,'list':'one node/sentinel, expected circular topology','metadata':'MainThread+NUL, count1, accumulatedstack65536; validated in owned storage'},
 'linking':{'previous':15,'new':8,'active_unique':23,'authentication':'authentication.json','readbacks':'accepted-final/host/audit-*.json','weak_provider':'C344A8 UNIQUE_WEAK_PROVIDER SDK; other7 UNIQUE_STRONG_PROVIDER','global_linking_completed':False},
 'modeled_state':{'tlr':'MODELED_BOOTSTRAP_TLR_INPUT, KernelMap-backed page08020000, logical08020200, ThreadPointer08022200 not dereferenced','thread':'Controlled handle20001, priority44, ID641122334455667788','entropy':'two unchanged deterministic fixtures','alias':'FIXTURE_CONTROLLED_GUEST_PROCESS_LAYOUT: start2000000000 size1000000000, no physical64GiB allocation','new_getinfo_selectors':[2,3],'abi':'memory-selector-abi.json','nintendo_kernel_executed':False},
 'frontier':{'pc':'SDK+3899B0','last_original_instruction':'SDK+3899AC STRX0 wrapper','service':'SVC29 GetInfo, W1=0x16 UsedNonSystemMemorySize, W2=FFFF8001, X3=0','caller':'DebugImpl::QueryMemoryInfo BL337CE4; LR337CE8; savednnosLR339B30','response_supplied':False,'first_unimplemented_requirement':'Coherent guest non-system physical-memory accounting; not hostRSS, sparse residency, or NPDM SystemResourceSize','later_selector':'0x15 TotalNonSystemMemorySize','independent_bootstrap_blockers':['Original ThreadPointer producer startup unverified','rtld4000 backing/contents/lifetime unknown; laterQueryMemory339B3C/header339B5C not reached']},
 'validation':{'post_capture_functional':'evidence-validation.json','full_register_fp_status_and_arena_shadow':'One representative original-Unicorn execution; not claimed for all compact cases','compact_cases':'No redundant arena/globalpage/threadview capture; fullstorage/TLR and functional register/SIMD/flags checks retained','scratch':'Existing32byte dirty-read checks preserved in representative replay; no byte equality normalization','exclusive_retry_stack_independence':'Retryloops access lock and do not change SP or gate sites','host_physical_x18_tpidr_fp_preserved':True,'guest_x18':'0xC'},
 'tests':{'primary_native_passes':4,'native_negative_detections':run['negatives'],'host_negative_detections':run['host_negatives'],'negative_target_validation':'negative-target-validation.json','host_ctest_suites':7,'asan_ubsan_host':'PASS','asan_fixed_layout':'KNOWN_DIAGNOSTIC_LIMITATION_FIXTURE_COLLISION_ERRNO17','targeted_nce_regression':'PASS11C7 single smoke to3349E4 with original oracle','historical_standalone_matrices_repeated':False,'transport_contract':'PASS existing10checks'},
 'integrity':integrity,'project_state':'docs/PROJECT_STATE.md',
 'intermediate_attempts_preserved':{'smoke':'NativeThreadManagerReturn and original oracle','smoke-progress':'Nativecontinuation; oracle mapping32E000 fixed, offlinevalidation preserved','accepted':'NDK compile failure before guest; accepted-final is actual final matrix'},
 'not_demonstrated':['nnosInitialize return','authentic rtld/bootstrap inputs','completeSDK/module initialization','QueryMemory for originalstartupbuffer','nnMain/game startup'],
 'next_functional_milestone':'Provide coherent GetInfo0x16/0x15 non-system memory contract, continue QueryMemoryInfo and authenticate first original bootstrap-input use. No11D started.',
 'implementation_sha256':{f:sha(HERE/f) for f in files}}
 (OUT/'summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False)+'\n');print(summary['status'],summary['gates'])
if __name__=='__main__':main()
