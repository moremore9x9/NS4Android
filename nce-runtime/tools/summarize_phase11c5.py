#!/usr/bin/env python3
"""Consolida evidência existente, sem reinterpretar testes como startup."""
import datetime
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
HERE=ROOT/'nce-runtime'
OUT=HERE/'reports/phase11c5'
def read(name):return json.loads((OUT/name).read_text())
def sha(path):return hashlib.file_digest(path.open('rb'),'sha256').hexdigest()
def main():
    native=read('accepted/summary.json'); ev=read('evidence-validation.json'); integrity=read('integrity.json')
    assert native['status']=='PASS_SELECTED_PRIORITY_PATH' and ev['status']==integrity['status']=='PASS'
    phases=['11a','11a-legacy','11b1','11b2','11c1','11c2','11c3','11c4']
    regressions={phase:read(f'regression-{phase}/summary.json')['status'] for phase in phases}
    assert all(x.startswith('PASS') for x in regressions.values())
    assert read('regression-test10-comparison.json')['status']=='PASS'
    observations=native['android']; counts={stage:sum(r['observation']['stage']==stage for r in observations) for stage in ('pre-query','query','priority')}
    assert counts=={'pre-query':2,'query':4,'priority':4} and len(native['negatives'])==16
    for r in observations:
        assert r['comparison']['storage_1008_bytes_match'] and r['comparison']['registers_fp_simd_tls_match'] and r['observation']['restored']
    sources=['CMakeLists.txt','include/nce/process_layout.hpp','src/process_layout.cpp','include/nce/thread_memory.hpp','src/thread_memory.cpp','tests/integration/boot_thread.cpp','tests/host/test_thread_memory.cpp','tools/run_phase11c5.py','tools/oracle_boot_thread.py','tools/audit_thread_handoff.py','tools/validate_phase11c5_evidence.py','tools/summarize_phase11c5.py','docs/PHASE11C5_REPORT.md']
    summary={
      'schema':'ns4-phase11c5-final/1','generated_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
      'status':'PASS_SELECTED_SCOPE','scope':'Somente 11C-5; ambiente e serviços explicitamente controlados',
      'gates':{'A':'PASS_QUERYMEMORY_BOUNDARY','B':'PASS_QUERYMEMORY_ROUNDTRIP','C':'PASS_SELECTED_PRIORITY_PATH'},
      'variant':{'title_id':'01006CF00CF60000','cnmt_version':0,'sdk_sha256':'8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1','manifest_sha256':sha(HERE/'variant_manifest.json'),'six_nsos_and_npdm_verified':True},
      'native_execution':{'evidence':'accepted/summary.json','observations':counts,'differential_observations':10,'bases':['0x7000000000','0x7100000000'],'entropy_profiles':2,'fresh_entry':'SDK+0x339AF0','stops':{'A':'SDK+0x389818','B':'SDK+0x338574','C':'SDK+0x3385A8'},'last_executed_instruction':'SDK+0x3385A4','device':read('device-properties.json'),'binary_sha256':native['binary_sha256'],'ndk':native['ndk']},
      'modeled_services':{'getinfo':80,'querymemory':8,'getthreadpriority':4,'classification':'MODELED_HORIZON_INPUT','firmware_kernel_executed':False,'query_region':{'base':'GB+0x2F0000000','size':'0x10000','type':4,'permission':3,'attribute':0,'refs':0,'padding':0,'provenance':'FIXTURE_CONTROLLED_CODEDATA_CALL_MEMORY'},'ownership':{'service':'MemoryInfo40 only','original_wrapper':'PageInfo4 and priority4','getinfo_service':'no guest memory write'}},
      'differential':{'evidence':'evidence-validation.json','full_gpr_sp_pc_simd_fp_status_logical_tls':True,'storage_bytes':1008,'storage_match_all_observations':True,'global_page_match':True,'full_arena_matches_instrumentation_shadow':True,'full_arena_matches_uninstrumented_original':False,'declared_difference':'Instrumentação32bytes[SP-32,SP); rastreada por byte; nenhuma leitura original suja aceita','original_dirty_read_hazards':0,'guest_x18':'0xC','physical_host_x18_tls_restored':True,'memoryinfo_bytes':40,'pageinfo_bytes':4,'storage_write_classification':'evidence-validation.json'},
      'thread':{'normal_boot_handle':'0x20001','provenance':'FIXTURE_CONTROLLED_MAIN_THREAD / FIXTURE_CONTROLLED_BOOT_HANDLE','original_producer':'SDK+339B14→CCC500','original_consumer':'SDK+338574/+338578→W1 at SVC0C','effective_priority':44,'priority_source':'NPDMinitial44; selected binding current/effective44; no modeled intervening priority change','boot_mismatch_negative':'Actual W1=0x20002 rejected against selected handle0x20001','sdk_threadtype_or_tlr_created':False},
      'tests':{'android_negative_detections':16,'negative_categories':[r['mode'] for r in native['negatives']],'offline_oracle_negative_detections':2,'host_ctest_suites':7,'host_and_android_thread_contract_checks_each':28,'asan_ubsan_ctest':'PASS','ubsan_ctest':'PASS','ubsan_private_audits_both_bases':'PASS','asan_fixed_layout':'DIAGNOSTIC_LIMITATION_FIXTURE_COLLISION_ERRNO17','regressions':regressions,'legacy_integrated_observation_comparison':'PASS_12_CONTRACTS','old_crash_timeout_serialization_harness_preserved':True},
      'integrity':{'evidence':'integrity.json','checked':integrity['checked'],'unchanged':integrity['unchanged'],'authorized_modified':[r['path'] for r in integrity['authorized_modified']],'unexpected_modified':0,'private_inputs_and_history_unchanged':True,'pinned_reference_heads_unchanged':True},
      'reference_reuse':{'evidence':'reference-review/review.json','p5r055_commit':'45c07a16c717d7140f2e576c06f4048625a9bc3f','license':'MIT','imported_code':False,'decision':'Somente referência de design; diagnóstico local limitado e validado'},
      'static_handoff':{'evidence':'thread-handoff-final.json','tlr_1f0_setter':'__set_tp SDK+51E328; initial caller/backing/value unknown','tlr_1f8_store':'SDK+3349E0 after ImplRET; separate field','executed':False},
      'not_demonstrated':['SetupThreadObjectUnsafe integrated execution','GetThreadId integrated execution','TLR initialization','ThreadManagerImpl return','ThreadManager return','OsResourceManager return','nnosInitialize return','authentic Horizon bootstrap','SDK initialization','game startup'],
      'next_dependency':'Authenticate BL3385A8/PLT537530/GOTC344D0→Setup333FB0 plus original memset5226C0, critical ctor and initializer536930; stop before GetThreadId3385BC. Subsequent TLR1F0 and1F8 need separately justified backing/provenance. rtld+4000 remains unknown.',
      'implementation_sha256':{name:sha(HERE/name) for name in sources}}
    (OUT/'summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False)+'\n')
    print(summary['status'],summary['gates'])
if __name__=='__main__':main()
