#!/usr/bin/env python3
"""Executa o fechamento original Setup com fases de transporte/guest/oracle separadas."""
import argparse,datetime as dt,json,secrets,select,shlex,subprocess,sys
from pathlib import Path
sys.dont_write_bytecode=True
from run_legacy_test10 import ROOT, command, detect_device, detect_ndk, digest, require, write
from shader_cache_deploy import cached_artifacts
from prepare_live_viewer import start_viewer
from auto_test_pad import AutoPad
from romfs_reference_replay import replay as replay_romfs_reference
from romfs_asset_index import run as map_romfs_assets, guest_reads
from nvn_runtime_probe import sampling_gates, parse_inventory, donor_inventory
from collect_gpu_frontier import collect as collect_gpu_frontier, audit_previous, verify_dma_alias_fixture
from oracle_boot_thread import OriginalOracle, validate_threadmanager_observation, verify_rtld_entry, verify_zero_body, verify_sparse_rtld, verify_rtld_sdk, verify_sm_boot, verify_resource_boot, verify_applet_boot, verify_alias_boot,verify_worker_boot,verify_native_boot,verify_lifecycle_boot,verify_heap_boot,verify_multipage_boot,verify_ssl_boot
HERE=ROOT/'nce-runtime'
class StageFailure(RuntimeError):
    def __init__(self,code,detail):self.code=code;super().__init__(detail)
def classify_discovery(record):
    return 'ADB_DISCOVERY_TIMEOUT' if record.get('timeout') else 'ADB_DEVICE_UNAVAILABLE'
def parse_exit(record):
    if record['timeout'] or record['returncode']!=0:raise StageFailure('ADB_TRANSPORT_FAILURE','resultado de launch indeterminado; consultar logs, não repetir guest')
    lines=[v for v in record['stdout'].splitlines() if v.startswith('NS4_EXIT=')]
    if len(lines)!=1:raise StageFailure('EVIDENCE_INCOMPLETE','marcador de exit remoto ausente')
    code=int(lines[0].split('=',1)[1])
    if code==124:raise StageFailure('GUEST_TIMEOUT','deadline remoto expirou')
    if code==125:raise StageFailure('HOST_NO_QUIESCENCE','host stop sem quiescência; evidência parcial preservada')
    if code in (126,127):raise StageFailure('GUEST_LAUNCH_FAILURE','executável não iniciou')
    if code>=128:raise StageFailure('GUEST_CRASH',f'exit remoto {code}')
    if code:raise StageFailure('GUEST_EXECUTION_FAILURE',f'exit remoto {code}')

def run(args):
 phase=getattr(args,'phase','11c6')
 out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=False)
 summary={'schema':f'ns4-phase{phase}-execution/1','host':[],'android':[],'negatives':[],'error':None,'execution_started':False,'failure_stage':None,'setup_attempts':[]}
 source=None;reverse_port=None;asset_index=None;nvn_inventory=None
 stage='INPUT_AUTHENTICATION'
 def checked(argv,file,timeout=60,transport=False):
    r=command(argv,out/file,timeout=timeout)
    if r['timeout'] or r['returncode']!=0:raise StageFailure('ADB_TRANSPORT_FAILURE' if transport else 'BUILD_OR_HOST_FAILURE',str(file))
    return r
 try:
    assert digest(HERE/'variant_manifest.json')==json.loads((HERE/'reports/phase11a/summary.json').read_text())['variant_sha256']
    variant=json.loads((HERE/'variant_manifest.json').read_text());names=['main','sdk','rtld','subsdk0','subsdk1','subsdk2'];inputs={n:variant['modules'][n] for n in names};inputs['main.npdm']=variant['npdm']
    for n,rec in inputs.items():assert digest(ROOT/rec['path'])==rec['sha256'],n
    manifest=out/'modules.tsv';manifest.write_text(''.join(n+' '+inputs[n]['sha256']+'\n' for n in names)+'@npdm '+inputs['main.npdm']['sha256']+'\n')
    stage='HOST_BUILD'
    build=HERE/'build/host'
    if not (phase=='11z' and args.smoke):
     checked(['cmake','-S',HERE,'-B',build,'-DCMAKE_BUILD_TYPE=Debug'],'host/configure.json',180)
     checked(['cmake','--build',build,'-j2'],'host/build.json',180)
    if not (phase in ('11c8','11d','11d2','11d3','11e','11f','11g','11h','11i','11j','11k','11l','11m','11n','11o','11p','11q','11r','11s','11t','11u','11v','11w','11x','11y','11z') and args.smoke):checked(['ctest','--test-dir',build,'--output-on-failure'],'host/ctest.json',180)
    if getattr(args,'nvn_runtime_probe',False):
      stage='NVN_STATIC_INVENTORY'
      record=checked([build/'ns4_boot_thread','--nvn-inventory',ROOT/'private/extracted/exefs',manifest],'host/nvn-inventory-command.json',90)
      nvn_inventory=parse_inventory(record['stdout'])
      write(out/'host/nvn-inventory.json',nvn_inventory)
      donors=donor_inventory(HERE/'references',nvn_inventory['game_names'])
      write(out/'host/nvn-donor-inventory.json',donors)
      summary['nvn_inventory']={k:nvn_inventory[k] for k in ('literal_counts','omitted','symbols')}
      summary['nvn_donors']={k:{f:v[f] for f in ('status','revision','runtime_files','registrations','game_literal_matches') if f in v} for k,v in donors.items()}
      (out/'host/nvn-names.txt').write_text(''.join(n+'\n' for n in nvn_inventory['requested']))
    oracle=OriginalOracle()
    for base in (() if phase in ('11q','11r','11s','11t','11u','11v','11w','11x','11y','11z') else ('0x7000000000','0x7100000000')):
      r=checked([build/'ns4_boot_thread',ROOT/'private/extracted/exefs',manifest,'audit',base,'sdk-accounted' if phase in ('11d','11d2','11d3','11e','11f','11g','11h','11i','11j','11k','11l','11m','11n','11o','11p','11q','11r','11s','11t','11u','11v','11w','11x','11y','11z') else 'sdk-progress' if phase=='11c8' else 'impl-return' if phase=='11c7' else 'setup-return'],f'host/audit-{base}.json',90)
      row=json.loads(r['stdout']);oracle.bindings(row);summary['host'].append(row)
      if phase=='11d2':
        view=checked([build/'ns4_boot_thread',ROOT/'private/extracted/exefs',manifest,'query-audit',base,'rtld-discover'],f'host/query-map-{base}.json',90)
        view=json.loads(view['stdout']);assert view['status']=='QUERY_MAP_VALIDATED'
        summary.setdefault('query_maps',[]).append({'base':base,'view':view})
    if phase=='11c8' and not args.smoke:
      summary['host_negatives']=[]
      for mode,expected in [('missing-enter','COMPLETION_REQUIRED_BINDING'),('bad-leave-binding','LINK_READBACK')]:
        r=checked([build/'ns4_boot_thread',ROOT/'private/extracted/exefs',manifest,mode,'0x7000000000','threadmanager-return'],f'host/{mode}.json',90)
        negative=json.loads(r['stdout']);assert negative['status']=='REJECTED' and negative['code']==expected
        summary['host_negatives'].append(negative)
    ndk,cxx=detect_ndk(args.ndk);build=HERE/'build/android'
    checked(['cmake','-S',HERE,'-B',build,'-DCMAKE_TOOLCHAIN_FILE='+str(ndk/'build/cmake/android.toolchain.cmake'),'-DANDROID_ABI=arm64-v8a','-DANDROID_PLATFORM=28','-DANDROID_STL=c++_static','-DCMAKE_BUILD_TYPE=RelWithDebInfo'],'build/configure.json',90)
    targets=['--target','ns4_boot_thread','ns4_stack_alias_tests'] if phase=='11z' and args.smoke else []
    checked(['cmake','--build',build,'-j2']+targets,'build/compile.json',180)
    checked([cxx,'--version'],'build/compiler.json');binary=build/'ns4_boot_thread';summary['binary_sha256']=digest(binary);summary['ndk']=(ndk/'source.properties').read_text()
    stage='ADB_DISCOVERY'
    try:_,device=detect_device(out,args.serial)
    except Exception as error:
      rec=json.loads((out/'adb-devices.json').read_text()) if (out/'adb-devices.json').exists() else {}
      raise StageFailure(classify_discovery(rec),str(error)) from error
    summary['device']=device;serial=device['serial'];remote='/data/local/tmp/ns4-'+phase+'/'+out.name;summary['remote_directory']=remote
    if getattr(args,'start_viewer',False):
      stage='VIEWER_PREFLIGHT'
      args.viewer_uid=None;args.viewer_port=0;args.viewer_token=''
      try:args.viewer_uid,args.viewer_port,args.viewer_token=start_viewer(serial,lambda argv,path:checked(argv,path,15,True))
      except (ValueError,subprocess.SubprocessError) as error:
        summary['viewer_preflight_error']=str(error)
        print('VIEWER_NOT_READY: continuar com snapshot privado',flush=True)
      summary['viewer_uid']=args.viewer_uid
      summary['viewer_port']=args.viewer_port
      if args.viewer_port:print('VIEWER_READY uid='+str(args.viewer_uid)+' transport=tcp-loopback port='+str(args.viewer_port),flush=True)
    if phase in ('11x','11y','11z'):
      stage='ROMFS_SOURCE'
      donor=HERE/'references/p5r'
      pin='c1ac91102749e2335971aaad658b70f20270feab'
      assert subprocess.check_output(['git','-C',donor,'rev-parse','HEAD'],text=True).strip()==pin
      importer=donor/'android/wonder/importer'
      server=out/'romfs-source'
      checked(['c++','-O2','-std=c++20','-I'+str(HERE/'include'),'-I'+str(importer),
               HERE/'tools/romfs_source.cpp',importer/'nxcrypto.cpp','-o',server],'host/romfs-source-build.json',90)
      private=ROOT/'private'
      origin=variant['origin_evidence']
      content=origin['program_content']
      cnmt=ROOT/origin['cnmt_path']
      assert digest(cnmt)==origin['cnmt_sha256']
      expected=content['expected_sha256']
      program=private/'package'/(content['content_id']+'.nca')
      token=secrets.token_hex(16)
      with (out/'host/romfs-source.stderr').open('wb') as err:
        source=subprocess.Popen([server,program,private/'original/prod.keys',private/'original/title.keys',
          cnmt,
          private/'package/01006cf00cf60000000000000000000a.tik',expected],
          stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,text=True)
      source.stdin.write(token+'\n');source.stdin.close()
      if not select.select([source.stdout],[],[],60)[0]:
        raise StageFailure('ROMFS_SOURCE_TIMEOUT','IVFC startup exceeded deadline')
      identity=source.stdout.readline().split()
      if len(identity)!=3:raise StageFailure('ROMFS_SOURCE_UNAVAILABLE','see host/romfs-source.stderr')
      port,size,header_hash=identity
      if getattr(args,'romfs_reference_run',None):
        stage='ROMFS_REFERENCE_REPLAY'
        try:
          summary['romfs_reference_replay']=replay_romfs_reference(args.romfs_reference_run,out,HERE/'build/host/ns4_romfs_trace_replay',port,token)
        except (ValueError,OSError,subprocess.SubprocessError) as error:
          raise StageFailure('ROMFS_REFERENCE_REPLAY_FAILED',str(error).replace(token,'<redacted>')) from error
        print('ROMFS_REFERENCE_REPLAY_PASS',json.dumps(summary['romfs_reference_replay']),flush=True)
        stage='ROMFS_SOURCE'
      if getattr(args,'romfs_asset_run',None):
        summary['previous_gpu_frontier']=audit_previous(args.romfs_asset_run)
        try:
          asset_index,asset_report=map_romfs_assets(args.romfs_asset_run,port,token,size,header_hash)
        except (ValueError,OSError,KeyError,TypeError) as error:
          asset_report={'status':'FAIL','error':str(error).replace(token,'<redacted>')}
        write(out/'host/romfs-assets-previous.json',asset_report)
        summary['romfs_asset_index']={'status':asset_report['status'],'file_count':asset_report.get('file_count')}
        print('ROMFS_ASSET_INDEX',summary['romfs_asset_index'],flush=True)
      checked(['adb','-s',serial,'reverse','--no-rebind','tcp:'+port,'tcp:'+port],
              'device/romfs-reverse.json',30,True)
      reverse_port=port
      summary['romfs_source']={'program_cnmt_sha256':expected,'data_level_size':int(size),
                              'header_sha256':header_hash,'donor':pin,'verified_ivfc':True}
    stage='ADB_DEPLOYMENT'
    checked(['adb','-s',serial,'shell','mkdir','-p',remote+'/exefs'],'device/mkdir.json',transport=True)
    for n,src,dst in [('binary',binary,remote+'/test'),('manifest',manifest,remote+'/modules.tsv')]+[(n,ROOT/r['path'],remote+'/exefs/'+n) for n,r in inputs.items()]:
      checked(['adb','-s',serial,'push',src,dst],f'device/push-{n}.json',90,True)
    checked(['adb','-s',serial,'shell','chmod','700',remote+'/test'],'device/chmod.json',transport=True)
    if getattr(args,'sample_progress',False):
      stage='NCE_SAMPLING_PREFLIGHT'
      probe=command(['adb','-s',serial,'shell','-T',('NS4_NVN_HOST_COMMANDS=1 ' if getattr(args,'nvn_host_commands',False) else '')+shlex.join([remote+'/test','--sampling-probe'])], out/'device/sampling-probe.json',timeout=30)
      gates=sampling_gates(probe)
      summary['preflight_gates']=gates
      aliases={'sampling_probe':'arm64_context','poll_backedge_probe':'poll_backedge',
               'nvn_observer_probe':'nvn_observer','nvn_live_resolution_probe':'nvn_live_resolution',
               'nvn_host_objects_probe':'nvn_host_objects','nvn_host_commands_probe':'nvn_host_commands',
               'nvn_state_getters_probe':'nvn_state_getters','nvn_private_clear_probe':'nvn_private_vulkan'}
      summary.update({key:gates[name]=='PASS' for key,name in aliases.items()})
      try: proof=json.loads(probe['stdout'])
      except (ValueError,TypeError): proof={}
      required=['arm64_context','poll_backedge']
      if nvn_inventory is not None:
        required+=['nvn_observer','nvn_live_resolution']
      if getattr(args,'nvn_host_objects',False):
        required+=['nvn_host_objects','nvn_original_getters']
      if getattr(args,'nvn_host_commands',False):
        required+=['nvn_host_commands','nvn_state_getters','nvn_submit','nvn_shader_capture','nvn_private_vulkan']
      failed=next((name for name in required if gates[name]!='PASS'),None)
      if failed:
        stage='PREFLIGHT_'+failed.upper()
        raise StageFailure(stage+'_FAILED',f'{failed}: {gates[failed]}; nenhum boot original')
      if probe['timeout'] or probe['returncode']!=0 or not isinstance(proof,dict) or proof.get('status')!='NCE_SAMPLING_PROBE_PASS':
        raise StageFailure('NCE_SAMPLING_PREFLIGHT_FAILED','preflight sem encerramento íntegro; nenhum boot original')
      print('NCE_PREFLIGHT',gates,flush=True)
    nvdrv_only=getattr(args,'nvdrv_only',False)
    if nvn_inventory is not None:
      # 1T v1 isolated resolver could not produce a valid receipt. Do not repeat it.
      # The actual initialized SDK is observed in the original boot instead.
      summary['nvn_resolver']={'status':'PREFLIGHT_ONLY' if nvdrv_only else 'LIVE_BOOT',
                               'requested':len(nvn_inventory['requested']),'resolved':None}
    if getattr(args,'start_viewer',False) and args.viewer_port:
      stage='VIEWER_AUTHENTICATION_PROBE'
      probe_shell=f'NS4_VIEWER_PORT={args.viewer_port} NS4_VIEWER_TOKEN={args.viewer_token} '+shlex.join([remote+'/test','--viewer-probe'])
      probe=command(['adb','-s',serial,'shell','-T',probe_shell],out/'viewer/session-probe.json',timeout=10,redact=(args.viewer_token,))
      summary['viewer_session_probe']='VIEWER_SESSION_PROBE_PASS' in probe['stdout'] and probe['returncode']==0 and not probe['timeout']
      if not summary['viewer_session_probe']:
        # Falha de transporte não deve impedir o progresso de NCE: snapshot privado.
        args.viewer_port=0
        print('VIEWER_SESSION_PROBE_FAILED: continuar com snapshot privado',flush=True)
      else:print('VIEWER_SESSION_PROBE_PASS (sem execução guest)',flush=True)
    if getattr(args,'vulkan_draw',False):
      artifacts=HERE/'build/phase11af/private-probes'
      for name,path in [('vertex',artifacts/'vertex-depth-trim.spv'),('fragment',artifacts/'fragment-trim.spv')]:
        checked(['adb','-s',serial,'push',path,remote+'/'+name+'.spv'],f'device/push-{name}-spv.json',30,True)
        checked(['adb','-s',serial,'shell','chmod','600',remote+'/'+name+'.spv'],f'device/chmod-{name}-spv.json',30,True)
      if getattr(args,'shader_cache',None):
        # Somente artefatos com checksum validado; mantém os SPIR-V 8074 intactos.
        try:
          pair_manifest,pair_files,keys=cached_artifacts(args.shader_cache)
        except (OSError,ValueError) as error:
          raise StageFailure('SHADER_CACHE_INVALID',str(error)) from error
        checked(['adb','-s',serial,'shell','mkdir','-p',remote+'/cache'],'device/mkdir-shader-cache.json',30,True)
        transfers=[(pair_manifest,remote+'/shader_pairs.v1')]+[(file,remote+'/cache/'+file.name) for file in pair_files]
        for i,(src,dst) in enumerate(transfers):
          checked(['adb','-s',serial,'push',src,dst],f'device/push-shader-cache-{i}.json',60,True)
          checked(['adb','-s',serial,'shell','chmod','600',dst],f'device/chmod-shader-cache-{i}.json',30,True)
        checks=checked(['adb','-s',serial,'shell','sha256sum']+[dst for _,dst in transfers],
                       'device/shader-cache-hashes.json',60,True)
        if not all(digest(src) in checks['stdout'] for src,_ in transfers):
          raise StageFailure('SHADER_CACHE_TRANSFER','SHA do cache no dispositivo difere da origem')
        summary['shader_cache']={'pairs':len(keys),'objects':len(pair_files),
                                  'manifest_sha256':digest(pair_manifest)}
    hashes=checked(['adb','-s',serial,'shell','sha256sum',remote+'/test']+[remote+'/exefs/'+n for n in inputs],'device/hashes.json',60,True)
    assert all(h in hashes['stdout'] for h in [digest(binary)]+[r['sha256'] for r in inputs.values()])
    properties=checked(['adb','-s',serial,'shell','getprop ro.product.model; getprop ro.board.platform; getprop ro.build.version.sdk; getconf PAGESIZE; head -1 /proc/meminfo'],'device/properties.json',30,True)
    summary['properties']=properties['stdout']
    if phase in ('11i','11j','11k','11m','11n','11p','11q','11r','11s','11t','11u','11v','11w','11x','11y','11z'):
      stage='ISOLATED_ANDROID_VM_EXPERIMENT'
      kernel=checked(['adb','-s',serial,'shell','uname','-a'],'device/alias-kernel.json',30,True);summary['alias_device_kernel']=kernel['stdout'].strip()
      probe=build/'ns4_stack_alias_tests';checked(['adb','-s',serial,'push',probe,remote+'/alias-probe'],'device/push-alias-probe.json',90,True)
      checked(['adb','-s',serial,'shell','chmod','700',remote+'/alias-probe'],'device/chmod-alias-probe.json',30,True)
      experiment=checked(['adb','-s',serial,'shell','timeout','30',remote+'/alias-probe'],'device/isolated-alias-probe.json',45,True)
      summary['isolated_alias_probe']=json.loads(experiment['stdout'].strip());assert summary['isolated_alias_probe']['status']=='PASS'
      if getattr(args,'capture_1y_family',False):
        try:
          summary['physical_dma_fixture']=verify_dma_alias_fixture(experiment)
        except ValueError as error:
          raise StageFailure('DMA_PREFLIGHT_BLOCKED',str(error)) from error
      summary['isolated_alias_probe_sha256']=digest(probe)
      if phase in ('11j','11k'):
        worker_probe=build/'ns4_worker_thread_tests';checked(['adb','-s',serial,'push',worker_probe,remote+'/worker-probe'],'device/push-worker-probe.json',90,True)
        checked(['adb','-s',serial,'shell','chmod','700',remote+'/worker-probe'],'device/chmod-worker-probe.json',30,True)
        trial=checked(['adb','-s',serial,'shell','timeout','30',remote+'/worker-probe'],'device/isolated-worker-probe.json',45,True)
        summary['isolated_worker_creation']=json.loads(trial['stdout'].strip());assert summary['isolated_worker_creation']['status']=='PASS'
        summary['isolated_worker_probe_sha256']=digest(worker_probe)
    if phase in ('11k','11l','11m','11n'):
      stage='NATIVE_TWO_CONTEXT_SAFETY'
      fixture=build/'ns4_two_context';checked(['adb','-s',serial,'push',fixture,remote+'/two-context'],'device/push-two-context.json',90,True)
      checked(['adb','-s',serial,'shell','chmod','700',remote+'/two-context'],'device/chmod-two-context.json',30,True)
      native=checked(['adb','-s',serial,'shell','timeout','20',remote+'/two-context'],'device/two-context.json',30,True)
      summary['two_context_fixture']=json.loads(native['stdout']);assert summary['two_context_fixture']['status']=='PASS_TWO_CONTEXT_NATIVE_NCE_FIXTURE'
      summary['two_context_fixture_sha256']=digest(fixture)
      summary['two_context_faults']=[]
      for context in (0,1,2):
        rec=command(['adb','-s',serial,'shell','timeout','15',remote+'/two-context',str(context)],out/f'device/two-context-failure-{context}.json',timeout=25)
        expected=139 if context<2 else 125
        assert rec['returncode']==expected and not rec['timeout'],rec
        if context<2:assert f'thread=0x{context+1:016x}' in rec['stderr'] and 'host_tls_restored_before_handler=1 host_x18_restored=1' in rec['stderr']
        else:assert 'NCE_TEARDOWN_NO_QUIESCENCE' in rec['stderr']
        summary['two_context_faults'].append({'context':context,'exit':expected,'classification':'CONTROLLED_FATAL_FIXTURE' if context<2 else 'UNRESPONSIVE_NATIVE_GUEST_PROCESS_STOP'})
    cases=[(base,s,p,'execute') for s in ('setup-entry','setup-return','thread-id') for p in ((0,) if s=='setup-entry' else (0,1)) for base in ('0x7000000000','0x7100000000')]
    if args.smoke:cases=[('0x7000000000','setup-entry',0,'execute'),('0x7000000000','setup-return',0,'execute')]
    faults={'missing-setup':('setup-entry','SETUP_REQUIRED_BINDING'),'bad-setup-binding':('setup-entry','LINK_READBACK'),'bad-condition-binding':('setup-entry','LINK_READBACK'),'bad-dynamic-this':('setup-entry','SETUP_THIS_BOUNDS'),'short-thread-view':('setup-entry','SETUP_THIS_BOUNDS'),'bad-setup-opcode':('setup-entry','SETUP_INSTRUCTION_AUTH'),'bad-setup-lr':('setup-entry','SETUP_ARGUMENTS'),'bad-object-effect':('setup-return','ORACLE_MISMATCH'),'bad-id-handle':('thread-id','THREAD_HANDLE'),'stale-id':('thread-id','THREAD_BINDING'),'missing-id':('thread-id','THREAD_ID_STATE'),'bad-id-result':('thread-id','THREAD_ID_RESULT'),'bad-id-register':('thread-id','THREAD_CONTINUATION'),'missing-id-store':('thread-id','THREAD_ID_STORE')}
    if phase=='11c7':
      cases=[(base,s,p,'execute') for s in ('impl-return','tlr-store') for p in (0,1) for base in ('0x7000000000','0x7100000000')]
      if args.smoke:cases=[('0x7000000000',getattr(args,'stage','impl-return'),0,'execute')]
      faults={mode:('tlr-store' if mode=='tlr-extra-store' else 'impl-return',code) for mode,code in {
        'tlr-missing':'TLR_BACKING','tlr-owner':'PROCESS_OWNER','tlr-stale':'THREAD_BINDING','tlr-base':'TLR_CONTEXT','tlr-field':'TLR_LOAD','tlr-mrs-reg':'TLR_SITE','tlr-original-load':'TLR_LOAD','tlr-logical-update':'TLR_FINAL','impl-return-frame':'TLR_RETURN_FRAME','tlr-extra-store':'TLR_THREADTYPE_STORE'}.items()}
    if phase=='11c8':
      cases=[(base,'sdk-progress',p,'execute') for p in (0,1) for base in ('0x7000000000','0x7100000000')]
      if args.smoke:cases=[('0x7000000000',getattr(args,'stage','threadmanager-return'),0,'execute')]
      faults={'contended-lock':('threadmanager-return','UNSUPPORTED_CONTENTION'),'bad-release':('threadmanager-return','LOCK_RELEASE')}
    if phase=='11d':
      cases=[(base,'sdk-accounted',p,'execute') for p in (0,1) for base in ('0x7000000000','0x7100000000')]
      if args.smoke:cases=cases[:1]
      if getattr(args,'rtld',False):cases=[('0x7000000000','rtld-entry',0,'execute')]
      faults={}
    if phase=='11d2':
      cases=[(base,'rtld-discover',0,'execute') for base in ('0x7000000000','0x7100000000')]
      if args.smoke:cases=cases[:1]
      else:cases.append(('0x7000000000','sdk-accounted',0,'execute'))
      faults={}
    if phase=='11d3':
      cases=[('0x7000000000','rtld-zero-body',0,'execute'),('0x7000000000','rtld-sparse',0,'execute')]
      if not args.smoke:cases.append(('0x7100000000','rtld-sparse',0,'execute'))
      if getattr(args,'sdk_regression',False):cases=[('0x7000000000','sdk-accounted',0,'execute')]
      faults={'zero-bad-caller':('rtld-sparse','ZERO_CALL_CONTEXT'),'zero-bad-continuation':('rtld-sparse','ZERO_CONTINUATION')}
    if phase=='11e':
      cases=[(base,'rtld-sdk',0,'execute') for base in ('0x7000000000','0x7100000000')]
      if args.smoke:cases=cases[:1]
      if getattr(args,'sdk_regression',False):cases=[('0x7000000000','sdk-accounted',0,'execute')]
      faults={'sdk-bad-preimage':('rtld-sdk','MODULE_TEXT_PREIMAGE'),'sdk-duplicate-sites':('rtld-sdk','MODULE_SITE_CONFLICT'),'rtld-host-binding':('rtld-sdk','RTLD_RELOCATION_PREIMAGE')}
    if phase=='11f':
      cases=[(base,'rtld-sm',0,'execute') for base in ('0x7000000000','0x7100000000')]
      if args.smoke:cases=cases[:1]
      if getattr(args,'sdk_regression',False):cases=[('0x7000000000','rtld-sdk',0,'execute')]
      faults={}
    if phase=='11g':
      cases=[(base,'rtld-resources',0,'execute') for base in ('0x7000000000','0x7100000000')]
      if args.smoke:cases=cases[:1]
      if getattr(args,'sdk_regression',False):cases=[('0x7000000000','rtld-sm',0,'execute')]
      faults={}
    if phase=='11h':
      cases=[(base,'rtld-applet',0,'execute') for base in ('0x7000000000','0x7100000000')]
      if args.smoke:cases=cases[:1]
      if getattr(args,'sdk_regression',False):cases=[('0x7000000000','rtld-resources',0,'execute')]
      faults={}
    if phase=='11i':
      cases=[(base,'rtld-alias',0,'execute') for base in ('0x7000000000','0x7100000000')]
      if args.smoke:cases=cases[:1]
      if getattr(args,'sdk_regression',False):cases=[('0x7000000000','rtld-applet',0,'execute')]
      faults={}
    if phase=='11j':
      cases=[(base,'rtld-thread',0,'execute') for base in ('0x7000000000','0x7100000000')]
      if args.smoke:cases=cases[:1]
      if getattr(args,'sdk_regression',False):cases=[('0x7000000000','rtld-alias',0,'execute')]
      faults={}
    if phase=='11k':
      cases=[(base,'rtld-native',0,'execute') for base in ('0x7000000000','0x7100000000')]
      if args.smoke:cases=cases[:1]
      if getattr(args,'sdk_regression',False):cases=[('0x7000000000','rtld-thread',0,'execute')]
      faults={}
    if phase in ('11l','11m','11n','11o','11p','11q','11r','11s','11t','11u','11v','11w','11x','11y','11z'):
      cases=[(base,'rtld-native',1,'execute') for base in ('0x7000000000','0x7100000000')]
      cases=cases[:1] if args.smoke else cases+[('0x7000000000','rtld-native',0,'execute')]
      faults={}
    if not args.smoke and not getattr(args,'sdk_regression',False):cases += [('0x7000000000',s,0,mode) for mode,(s,code) in faults.items()]
    if args.only_negative:
      cases=[c for c in cases if c[3] in args.only_negative]
      assert {c[3] for c in cases}==set(args.only_negative), 'negativo desconhecido'
    guest_timeout=getattr(args,'guest_timeout',90)
    capture_seconds=getattr(args,'capture_seconds',0)
    for i,(base,s,p,mode) in enumerate(cases):
      key=f'{i}-{base}-{s}-{p}-{mode}'
      # Uma tentativa guest; não há retry de execução nem troca automática de base.
      for attempt in range(8):
        attempt_key=key+f'-attempt{attempt}'
        stage='GUEST_LAUNCH_AND_EXECUTION'
        invocation=shlex.join(['timeout',str(guest_timeout),remote+'/test',remote+'/exefs',remote+'/modules.tsv',mode,base,s,str(p)]+(['multipage'] if phase in ('11n','11o','11p','11q','11r','11s','11t','11u','11v','11w','11x','11y','11z') else ['heap'] if phase=='11m' else ['query-view'] if phase in ('11d2','11d3','11e','11f','11g','11h','11i','11j','11k') and s=='sdk-accounted' else ['compact'] if phase in ('11c8','11d') and i>0 else [])+(['cache-mode'] if phase in ('11r','11s','11t','11u','11v','11w','11x','11y','11z') else [])+([port,token] if phase in ('11x','11y','11z') and p else []))
        shell=invocation+' > '+shlex.quote(remote+'/stdout')+' 2> '+shlex.quote(remote+'/stderr')+'; ns4_guest_rc=$?; printf "NS4_EXIT=%s\\n" "$ns4_guest_rc"'
        if capture_seconds and p:
          shell=f'NS4_CAPTURE_SECONDS={capture_seconds} '+shell
          if getattr(args,'sample_progress',False):shell='NS4_SAMPLE_PROGRESS=1 '+shell
        if p and (getattr(args,'start_viewer',False) or getattr(args,'viewer_uid',None)):
          checked(['adb','-s',serial,'shell','rm','-f',remote+'/vi-snapshot.rgba',remote+'/vi-snapshot.rgba.first-color'],f'android/{attempt_key}-snapshot-reset.json',10,True)
          shell=f'NS4_VI_SNAPSHOT={shlex.quote(remote+"/vi-snapshot.rgba")} '+shell
        if p and getattr(args,'start_viewer',False) and args.viewer_port:
          shell=f'NS4_VIEWER_PORT={args.viewer_port} NS4_VIEWER_TOKEN={args.viewer_token} '+shell
        if p and nvn_inventory is not None:
          shell='NS4_VK_PERSISTENT=1 '+shell
        if p and nvn_inventory is not None and not nvdrv_only:
          shell='NS4_NVN_TRACE=1 NS4_NVN_LIVE_RESOLVE=1 '+shell
          if getattr(args,'nvn_host_objects',False):shell='NS4_NVN_HOST_OBJECTS=1 '+shell
          if getattr(args,'nvn_host_commands',False):shell='NS4_NVN_HOST_COMMANDS=1 '+shell
        if p and getattr(args,'vulkan_draw',False):
          shell=f'NS4_VULKAN_DRAW_DIR={shlex.quote(remote)} '+shell
        if p and getattr(args,'gpu_single_pass',False):
          shell='NS4_GPU_SINGLE_PASS=1 '+shell
        if p and getattr(args,'profile_runtime',False):
          shell='NS4_PROFILE_RUNTIME=1 '+shell
        if p and getattr(args,'shader_probe',False):
          shell=f'NS4_SHADER_PROBE_DIR={shlex.quote(remote)} '+shell
          if getattr(args,'capture_1y_family',False):
            shell='NS4_GPU_BATCH_CAPTURE_1Y_FAMILY=1 '+shell
          if getattr(args,'capture_kickoff_words',0):
            shell=f'NS4_GPU_BATCH_CAPTURE_WORDS={int(args.capture_kickoff_words)} '+shell
        def launch_guest(shell):
          summary['execution_started']=True
          return command(['adb','-s',serial,'shell','-T',shell],out/f'android/{attempt_key}-launch.json',timeout=guest_timeout+20,redact=(getattr(args,'viewer_token',''),))
        if p and getattr(args,'auto_input',False):
          stage='AUTO_INPUT_SETUP'
          summary['input_mode']='scripted-test-only'
          with AutoPad(serial,remote,attempt_key,out/f'android/{attempt_key}-auto-input.json',
                       live_controls=getattr(args,'live_controls',False)) as pad:
            stage='GUEST_LAUNCH_AND_EXECUTION'
            launch=launch_guest(f'NS4_TEST_LIVE_PAD_PATH={shlex.quote(pad.path)} '+shell)
        else:
          launch=launch_guest(shell)
        if phase in ('11x','11y','11z') and p:
          launch['argv']=[part.replace(token,'<romfs-session-token>') for part in launch['argv']]
          write(out/f'android/{attempt_key}-launch.json',launch)
        stage='RESULT_RETRIEVAL'
        stdout=command(['adb','-s',serial,'exec-out','cat',remote+'/stdout'],out/f'android/{attempt_key}-stdout.json',timeout=45)
        stderr=command(['adb','-s',serial,'exec-out','cat',remote+'/stderr'],out/f'android/{attempt_key}-stderr.json',timeout=45)
        if p and getattr(args,'shader_probe',False) and not stderr['timeout'] and stderr['returncode']==0:
          try:summary.setdefault('gpu_frontier_captures',[]).extend(collect_gpu_frontier(stderr['stdout'],serial,remote,out,attempt_key,command))
          except (OSError,ValueError,subprocess.SubprocessError) as error:summary['gpu_capture_error']=str(error)
        # Preserve o snapshot real antes de classificar timeout/erro do guest.
        # Nunca considere ausência de snapshot um PASS ou uma falha do NCE.
        if p and (getattr(args,'start_viewer',False) or getattr(args,'viewer_uid',None)):
          snapshot=out/'android'/f'{attempt_key}-vi-snapshot.rgba'
          pulled=command(['adb','-s',serial,'pull',remote+'/vi-snapshot.rgba',snapshot],out/f'android/{attempt_key}-snapshot-pull.json',timeout=20)
          if not pulled['timeout'] and pulled['returncode']==0 and snapshot.is_file():
            summary.setdefault('vi_snapshots',[]).append({'case':attempt_key,'path':str(snapshot.relative_to(out)),'sha256':digest(snapshot)})
          else:
            snapshot.unlink(missing_ok=True)
          if 'VI_FIRST_COLOR_SNAPSHOT ' in stderr.get('stdout',''):
            candidate=out/'android'/f'{attempt_key}-vi-first-color.rgba'
            pulled=command(['adb','-s',serial,'pull',remote+'/vi-snapshot.rgba.first-color',candidate],
                           out/f'android/{attempt_key}-snapshot-first-color-pull.json',timeout=20)
            if not pulled['timeout'] and pulled['returncode']==0 and candidate.is_file():
              candidate.chmod(0o600)
              summary.setdefault('vi_snapshots',[]).append({'case':attempt_key,'kind':'first_nonblack_candidate',
                    'path':str(candidate.relative_to(out)),'sha256':digest(candidate)})
            else:
              candidate.unlink(missing_ok=True)
        if p and getattr(args,'start_viewer',False):
          command(['adb','-s',serial,'logcat','-d','-s','NS4Viewer:I'],out/f'android/{attempt_key}-viewer-log.json',timeout=15)
        if any(record['timeout'] or record['returncode']!=0 for record in (stdout,stderr)):
          raise StageFailure('EVIDENCE_INCOMPLETE','falha ao recuperar stdout/stderr; tentativas independentes preservadas')
        # Somente recusas explícitas de reserva ANTES do Engine são repetíveis.
        try:refusal=json.loads(stdout['stdout'])
        except ValueError:refusal={}
        refusal_frame=(refusal.get('status')=='REJECTED' and refusal.get('code') in ('FIXTURE_COLLISION','IMAGE_RESERVATION'))
        collision=(not launch['timeout'] and launch['returncode']==0 and
                   ((('NS4_EXIT=2' in launch['stdout']) and not stdout['stdout']) or
                    ('NS4_EXIT=0' in launch['stdout'] and refusal_frame)) and
                   'errno=17' in stderr['stdout'] and
                   any(code in stderr['stdout'] for code in ('FIXTURE_COLLISION','IMAGE_RESERVATION')))
        if collision:
          summary['setup_attempts'].append({'case':key,'attempt':attempt,'classification':'SETUP_MAPPING_COLLISION','guest_original_execution':False,'evidence':attempt_key})
          write(out/'progress.json',summary)
          if attempt==7:raise StageFailure('SETUP_MAPPING_COLLISION','recusa segura nas oito admissões; nenhuma instrução original nesta tentativa')
          continue
        stage='GUEST_EXIT_CLASSIFICATION'
        parse_exit(launch)
        break
      stage='RESULT_DECODING'
      try:row=json.loads(stdout['stdout'])
      except Exception as error:raise StageFailure('EVIDENCE_INCOMPLETE',str(error)) from error
      if asset_index is not None and mode=='execute' and p:
        try:asset_report=asset_index.report(guest_reads(row))
        except (ValueError,KeyError,TypeError) as error:asset_report={'status':'FAIL','error':str(error)}
        write(out/f'host/{attempt_key}-romfs-assets.json',asset_report)
      if s in ('rtld-alias','rtld-thread','rtld-native') and row.get('blocker')=='ALIAS_HOST_ADMISSION':
        summary['mapping_admission_failure']={'original_guest_executed':True,'pc':row['stop_pc'],'evidence':attempt_key}
        raise StageFailure('ALIAS_HOST_ADMISSION','MapMemory original encontrou VMA host; sem substituição e sem retry automático de guest')
      if mode!='execute' and mode!='bad-object-effect':
        assert row['status']=='REJECTED' and row['code']==faults[mode][1], row
        row['diagnostics']=[json.loads(line[len('NS4_DIAGNOSTIC '):]) for line in stderr['stdout'].splitlines() if line.startswith('NS4_DIAGNOSTIC ')]
        if phase=='11c8' and mode=='contended-lock':assert row['diagnostics'] and row['diagnostics'][-1]['svc_id']==0x1a
        summary['negatives'].append(row)
      else:
        stage='UNICORN_COMPARISON'
        try:
          compared=verify_ssl_boot(row,foreground=bool(p),nvdrv=phase in ('11p','11q','11r','11s','11t','11u','11v','11w','11x','11y','11z'),ctrl_gpu=phase in ('11q','11r','11s','11t','11u','11v','11w','11x','11y','11z'),cache_mode=phase in ('11r','11s','11t','11u','11v','11w','11x','11y','11z'),channel_bootstrap=phase in ('11s','11t','11u','11v','11w','11x','11y','11z'),gpu_completion=phase in ('11t','11u','11v','11w','11x','11y','11z'),verified_second_stream=phase in ('11u','11v','11w','11x','11y','11z'),verified_falcon_poll=phase=='11v',virtual_gr=phase in ('11w','11x','11y','11z')) if phase in ('11o','11p','11q','11r','11s','11t','11u','11v','11w','11x','11y','11z') else verify_multipage_boot(row,foreground=bool(p)) if phase=='11n' else verify_heap_boot(row,foreground=bool(p)) if phase=='11m' else verify_lifecycle_boot(row,foreground=bool(p)) if phase=='11l' else verify_native_boot(row,differential=(i==0)) if s=='rtld-native' else verify_worker_boot(row,differential=(i==0)) if s=='rtld-thread' else verify_alias_boot(row,differential=(i==0)) if s=='rtld-alias' else verify_applet_boot(row,differential=(i==0)) if s=='rtld-applet' else verify_resource_boot(row,differential=(i==0)) if s=='rtld-resources' else verify_sm_boot(row,differential=(i==0)) if s=='rtld-sm' else verify_rtld_sdk(row,differential=(i==0)) if s=='rtld-sdk' else verify_zero_body(row) if s=='rtld-zero-body' else verify_sparse_rtld(row,full=(i==1)) if s=='rtld-sparse' else verify_rtld_entry(row,full=(i==0)) if s in ('rtld-entry','rtld-discover') else validate_threadmanager_observation(row) if phase in ('11c8','11d','11d2') else None
          if s not in ('rtld-entry','rtld-discover','rtld-zero-body','rtld-sparse','rtld-sdk','rtld-sm','rtld-resources','rtld-applet','rtld-alias','rtld-thread','rtld-native') and (phase not in ('11c8','11d') or i==0):
            differential=oracle.compare(row)
            if phase in ('11c8','11d','11d2'):
              for redundant in ('trace','original_storage_writes','different_arena_offsets','original_instruction_count'):differential.pop(redundant,None)
              differential['scope']='Representative full final-state/shadow comparison; exclusive retries not matched instruction by instruction'
            compared={'functional':compared,'differential':differential,'status':differential['status']} if phase in ('11c8','11d','11d2') else differential
        except KeyError as error:
          raise StageFailure('EVIDENCE_INCOMPLETE',repr(error)) from error
        except Exception as error:
          if mode!='bad-object-effect':raise StageFailure('ORACLE_MISMATCH',repr(error)) from error
          if 'GLOBAL_PAGE_MISMATCH' not in str(error):raise StageFailure('NEGATIVE_WRONG_TARGET',repr(error)) from error
          summary['negatives'].append({'mode':mode,'status':'REJECTED','code':'ORACLE_MISMATCH','diagnostic':repr(error),'injection':'ThreadType+0x30 toggled after original return','evidence':key})
        else:
          if mode=='bad-object-effect':raise StageFailure('NEGATIVE_NOT_DETECTED',mode)
          write(out/f'oracle/{key}.json',compared);summary['android'].append({'base':base,'stage':s,'profile':p,'observation':row,'comparison':compared})
      write(out/'progress.json',summary);print('ANDROID_ORIGINAL',key,row['status'],'frontier='+str(row.get('blocker','')),flush=True)
    summary['status']='PASS_TARGETED_SDK_REGRESSION' if getattr(args,'sdk_regression',False) else 'ORIGINAL_VI_CHECKPOINT' if phase=='11z' else 'ORIGINAL_TIME_CHECKPOINT' if phase=='11y' else 'ORIGINAL_ROMFS_CHECKPOINT' if phase=='11x' else 'ORIGINAL_VIRTUAL_GR_PROGRESS' if phase=='11w' else 'ORIGINAL_FALCON_POLL_BLOCKED' if phase=='11v' else 'ORIGINAL_SECOND_GPU_WORKLOAD_BLOCKED' if phase=='11u' else 'ORIGINAL_GPU_WORKLOAD_PROGRESS' if phase=='11t' else 'ORIGINAL_NVDRV_CHANNEL_PROGRESS' if phase=='11s' else 'ORIGINAL_NVDRV_CACHE_MODE_PROGRESS' if phase=='11r' else 'ORIGINAL_NVDRV_CTRL_GPU_PROGRESS' if phase=='11q' else 'ORIGINAL_NVDRV_STARTUP_PROGRESS' if phase=='11p' else 'ORIGINAL_SSL_STARTUP_PROGRESS' if phase=='11o' else 'ORIGINAL_MULTIPAGE_STARTUP_PROGRESS' if phase=='11n' else 'ORIGINAL_HEAP_STARTUP_PROGRESS' if phase=='11m' else 'ORIGINAL_APPLET_STARTUP_PROGRESS' if phase=='11l' else 'CONTINUOUS_NATIVE_WORKER_STARTUP_PROGRESS' if phase=='11k' else 'PARTIAL_INITIALIZED_WORKER_STARTUP_PROGRESS' if phase=='11j' else 'CONTINUOUS_STACK_ALIAS_STARTUP_PROGRESS' if phase=='11i' else 'CONTINUOUS_APPLET_STARTUP_PROGRESS' if phase=='11h' else 'CONTINUOUS_RESOURCE_STARTUP_PROGRESS' if phase=='11g' else 'CONTINUOUS_ORIGINAL_SM_PROGRESS' if phase=='11f' else 'CONTINUOUS_RTLD_SDK_PROGRESS' if phase=='11e' else 'CONTINUOUS_RTLD_ZERO_PROGRESS' if phase=='11d3' else 'PARTIAL_RTLD_ENUMERATION_PROGRESS' if phase=='11d2' else 'PARTIAL_ORIGINAL_RTLD_EXECUTION' if getattr(args,'rtld',False) else 'PASS_CONTINUOUS_SDK_ACCOUNTING' if phase=='11d' else 'PASS_CONTINUOUS_THREADMANAGER_PATH' if phase=='11c8' else 'PASS_SELECTED_TLR_PATH' if phase=='11c7' and not args.only_negative and not args.smoke else 'SMOKE_IMPL_RETURN_PASS' if phase=='11c7' and args.smoke else 'PASS_FOCUSED_NEGATIVES' if args.only_negative else 'PASS_ORIGINAL_SETUP_RETURN' if args.smoke else 'PASS_MODELED_GETTHREADID'
 except Exception as error:
    summary['status']='PARTIAL';summary['error']=repr(error);summary['failure_stage']=stage;summary['failure_category']=getattr(error,'code','VALIDATION_FAILURE');print('PHASE11C6',summary['failure_category'],repr(error),flush=True)
 finally:
    if reverse_port is not None:
      subprocess.run(['adb','-s',serial,'reverse','--remove','tcp:'+reverse_port],
                     timeout=15,check=False,capture_output=True)
    if source is not None:
      source.terminate()
      try:source.wait(timeout=5)
      except subprocess.TimeoutExpired:
        source.kill()
        source.wait()
    summary['finished_utc']=dt.datetime.now(dt.timezone.utc).isoformat();write(out/'summary.json',summary)
 return summary['error'] is None
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',default=str(HERE/'reports/phase11c6'/dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')));p.add_argument('--ndk');p.add_argument('--serial');p.add_argument('--smoke',action='store_true');p.add_argument('--only-negative',action='append',default=[]);raise SystemExit(not run(p.parse_args()))
