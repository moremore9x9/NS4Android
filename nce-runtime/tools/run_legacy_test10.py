#!/usr/bin/env python3
"""Reexecuta o Teste10 byte-idêntico; outputs privados ficam apenas em reports/.

O runner muda somente build/transporte e observação externa. Não muda C++/assembly
nem transforma logs antigos em PASS desta sessão.
"""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[2]
HERE=ROOT/'nce-runtime'
SOURCE=HERE/'tests/legacy/test10/source'
SDK_SHA='8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1'
REMOTE_ROOT='/data/local/tmp/ns4-11a-legacy'


def digest(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for data in iter(lambda:stream.read(1<<20),b''):h.update(data)
    return h.hexdigest()

def write(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2,sort_keys=True)+'\n')

def command(argv,path,*,cwd=None,timeout=60,env=None,redact=()):
    started=time.monotonic();stamp=dt.datetime.now(dt.timezone.utc).isoformat()
    try:
        p=subprocess.run(list(map(str,argv)),cwd=cwd,env=env,capture_output=True,timeout=timeout)
        record={'argv':list(map(str,argv)),'cwd':str(cwd) if cwd else None,'started_utc':stamp,'elapsed_seconds':time.monotonic()-started,'returncode':p.returncode,'timeout':False,'stdout':p.stdout.decode(errors='replace'),'stderr':p.stderr.decode(errors='replace')}
    except subprocess.TimeoutExpired as error:
        record={'argv':list(map(str,argv)),'cwd':str(cwd) if cwd else None,'started_utc':stamp,'elapsed_seconds':time.monotonic()-started,'returncode':None,'timeout':True,'stdout':(error.stdout or b'').decode(errors='replace'),'stderr':(error.stderr or b'').decode(errors='replace')}
    for secret in redact:
        if secret:
            record['argv']=[part.replace(secret,'<session-token>') for part in record['argv']]
            for field in ('stdout','stderr'):record[field]=record[field].replace(secret,'<session-token>')
    write(path,record);return record

def require(record,stage):
    if record['returncode']!=0 or record['timeout']:raise RuntimeError(stage+' failed; see recorded command')

def verified_sources():
    manifest=json.loads((SOURCE.parent/'SOURCE_MANIFEST.json').read_text());before={}
    for name,entry in manifest['files'].items():
        original=Path(entry['source']);copy=SOURCE/name
        if not original.is_file() or digest(original)!=entry['sha256']:raise RuntimeError('Original baseline source changed: '+name)
        if not copy.is_file() or digest(copy)!=entry['sha256']:raise RuntimeError('Immutable baseline copy changed: '+name)
        before[str(original)]=entry['sha256'];before[str(copy)]=entry['sha256']
    return manifest,before

def detect_ndk(explicit):
    candidates=[Path(explicit)] if explicit else []
    if os.environ.get('ANDROID_NDK_HOME'):candidates.append(Path(os.environ['ANDROID_NDK_HOME']))
    candidates.append(Path.home()/'Android/Sdk/ndk/28.2.13676358')
    for p in candidates:
        binary=p/'toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang++'
        if binary.is_file():return p.resolve(),binary
    raise RuntimeError('NDK Android28 ARM64 not found in selected/configured locations')

def detect_device(output,explicit):
    r=command(['adb','devices','-l'],output/'adb-devices.json',timeout=15);require(r,'adb devices')
    devices=[]
    for line in r['stdout'].splitlines()[1:]:
        fields=line.split()
        if len(fields)>=2:devices.append({'serial':fields[0],'state':fields[1],'line':line})
    supported=[]
    for index,d in enumerate(devices):
        if d['state']!='device' or (explicit and explicit!=d['serial']):continue
        q=command(['adb','-s',d['serial'],'shell','getprop','ro.product.cpu.abilist'],output/f'adb-candidate-{index}.json',timeout=15)
        d['abi']=q['stdout'].strip()
        if q['returncode']==0 and 'arm64-v8a' in d['abi'].split(','):supported.append(d)
    if not supported:raise RuntimeError('No authorized ARM64 device; device states recorded')
    if len(supported)!=1:raise RuntimeError('Multiple authorized ARM64 devices; select --serial from recorded discovery')
    return devices,supported[0]

def observe(case,stdout):
    expected_id=0x1122334455667788 if case['priority']==44 else 0x99AABBCCDDEEFF00
    mode=case['mode'];wanted={'pre-tls':'entrada e 3 SVCs originais','post-tls':'MRS virtualizado','full-return':'ThreadManagerImpl ORIGINAL'}[mode]
    passes=re.findall(r'^PASS: (.*)$',stdout,re.M)
    initial=re.search(r'sdk_base=(0x[0-9a-fA-F]+) stack=(0x[0-9a-fA-F]+) \((VA exata|VA alternativa)\) page=(\d+); mode=([a-z-]+)',stdout)
    counters=re.search(r'SVC: QueryMemory=(\d+) GetThreadPriority=(\d+) GetThreadId=(\d+); TLS traps MRS=(\d+) MSR=(\d+); terminal=(\d+)',stdout)
    values=re.search(r'PageInfo=(\d+) priority=(\d+) id_output64=([0-9a-fA-F]+) object.handle=([0-9a-fA-F]+) object.threadId=([0-9a-fA-F]+)',stdout)
    tls=re.search(r'TLS host preservado=(SIM|NAO); virtual TPIDR=([0-9a-fA-F]+); TLR guards=(OK|FALHA); object guards=(OK|FALHA)',stdout)
    final=re.search(r'PC final (SDK\+([0-9a-fA-F]+)|landing_pad=([0-9a-fA-F]+)) SP=([0-9a-fA-F]+) LR=([0-9a-fA-F]+)',stdout)
    if not (initial and counters and values and tls and final):return {'valid':False,'reason':'Missing complete legacy observation fields'}
    sdk_base,stack=int(initial[1],16),int(initial[2],16);sp=int(final[4],16);lr=int(final[5],16)
    expected_counts=(1,1,1,0,0,1) if mode=='pre-tls' else (1,1,1,1,1,1)
    actual_counts=tuple(map(int,counters.groups()))
    expected_sp=stack+0x8000-(0 if mode=='full-return' else 0x70)
    pc_ok=(final[2] and int(final[2],16)==(0x3385d0 if mode=='pre-tls' else 0x3385dc)) if mode!='full-return' else bool(final[3] and int(final[3],16)==lr)
    good=(len(passes)==1 and passes[0].startswith(wanted) and initial[5]==mode and actual_counts==expected_counts and int(values[1])==0 and int(values[2])==case['priority'] and int(values[3],16)==expected_id and int(values[4],16)==0x20001 and int(values[5],16)==expected_id and tls[1]=='SIM' and tls[3]=='OK' and tls[4]=='OK' and sp==expected_sp and pc_ok)
    return {'valid':bool(good),'reason':None if good else 'Legacy contract mismatch','sdk_actual_mapping':f'0x{sdk_base:016x}','sdk_mapping_equals_guest_base_argument':sdk_base==int(case['guest_base'],16),'stack_actual_mapping':f'0x{stack:016x}','stack_exact_admission':initial[3]=='VA exata','page_size':int(initial[4]),'mode':mode,'counters':{'QueryMemory':actual_counts[0],'GetThreadPriority':actual_counts[1],'GetThreadId':actual_counts[2],'virtual_MRS':actual_counts[3],'virtual_MSR':actual_counts[4],'terminal':actual_counts[5]},'thread_id_64':f'0x{int(values[5],16):016x}','priority':int(values[2]),'handle':f'0x{int(values[4],16):08x}','host_TLS_preserved':tls[1]=='SIM','TLR_guards_intact':tls[3]=='OK','ThreadType_guards_intact':tls[4]=='OK','SP':f'0x{sp:016x}','LR':f'0x{lr:016x}','final_pc_sdk_offset':f'0x{int(final[2],16):x}' if final[2] else None,'final_pc_landing_pad':f'0x{int(final[3],16):016x}' if final[3] else None,'pass_line':passes[0] if passes else None}

def run(args):
    output=Path(args.output).resolve();output.mkdir(parents=True,exist_ok=False)
    summary={'schema':'ns4-phase11a-legacy-baseline/1','started_utc':dt.datetime.now(dt.timezone.utc).isoformat(),'status':'RUNNING','source_semantics_modified':False,'host_tests':[],'cases':[],'device':None,'sdk_sha256':None,'counts':{'PASS':0,'FAIL':0,'BLOCKED':0},'error':None,'observation_limits':['Legacy SDK mapping is mmap(nullptr), not selected by the guest-base argument.','Guest-base argument controls preferred call-memory only; legacy may use fallback mapping.','Original baseline captures selected GPR/SP/LR/PSTATE internally but does not expose complete SIMD/FP/X18 snapshots.','Host TLS equality and selected callee-saved sentinels are asserted; no instruction-by-instruction Unicorn equivalence is claimed.','SIGTRAP/BRK and siglongjmp are original baseline mechanisms; no integrated-runtime performance claim.']}
    before={};sdk=Path(args.sdk).resolve();work=output/'work';work.mkdir()
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1')
    try:
        manifest,before=verified_sources();summary['source_manifest_sha256']=digest(SOURCE.parent/'SOURCE_MANIFEST.json');summary['original_directory']=manifest['original_directory']
        for name in manifest['files']:shutil.copy2(SOURCE/name,work/name)
        sdk_sha=digest(sdk);summary['sdk_sha256']=sdk_sha
        if sdk_sha!=SDK_SHA:raise RuntimeError('SDK_SHA_MISMATCH; abort before generating/executing baseline')
        tests=[('relocation-unit-tests',[sys.executable,'-B',work/'test_offline.py']),('shell-syntax',['bash','-n',work/'run_android.sh']),('original-threadid-contract',[sys.executable,'-B',work/'inspect_threadid.py',sdk]),('pack-original-segments',[sys.executable,'-B',work/'pack_segments.py',sdk]),('original-relocation-manifest',[sys.executable,'-B',work/'build_reloc_manifest.py',sdk,work/'sdk_sections.bin'])]
        for name,argv in tests:
            r=command(argv,output/'host'/f'{name}.json',cwd=work,env=env,timeout=90);require(r,name);summary['host_tests'].append({'name':name,'status':'PASS','returncode':r['returncode']})
        ndk,cxx=detect_ndk(args.ndk);summary['ndk']=str(ndk)
        version=command([cxx,'--version'],output/'build/compiler.json');require(version,'compiler version');summary['compiler']=version['stdout'];summary['ndk_properties']=(ndk/'source.properties').read_text()
        binary=work/'ns4_nce_tls_return_android'
        flags=['-std=c++17','-O2','-Wall','-Wextra','-Werror','-fPIE','-pie','-fno-omit-frame-pointer','-static-libstdc++']
        build=command([cxx,*flags,'-o',binary,work/'tls_return_probe.cpp',work/'guest_entry.S'],output/'build/compile.json',cwd=work,timeout=120);require(build,'NDK build');summary['binary_sha256']=digest(binary);summary['build_flags']=flags
        elf=command([cxx.parent/'llvm-readelf','-h','-l','-d','-n',binary],output/'build/elf.json');require(elf,'ELF inspection')
        if 'AArch64' not in elf['stdout'] or 'libc++_shared.so' in elf['stdout']:raise RuntimeError('ELF ABI or dynamic dependency mismatch')
        summary['package_sha256']=digest(work/'sdk_sections.bin')
        summary['relocations']=json.loads((work/'relocation_manifest.json').read_text())
        if args.host_only:
            summary['status']='HOST_ONLY';summary['counts']['BLOCKED']=12;return summary
        devices,device=detect_device(output,args.serial);summary['discovered_devices']=devices;summary['device']=device
        serial=device['serial'];remote=REMOTE_ROOT+'/'+output.name
        props={}
        for name,argv in [('state',['get-state']),('api',['shell','getprop','ro.build.version.sdk']),('android',['shell','getprop','ro.build.version.release']),('machine',['shell','uname','-m']),('kernel',['shell','uname','-r']),('page',['shell','getconf','PAGE_SIZE']),('id',['shell','id'])]:
            r=command(['adb','-s',serial,*argv],output/'device'/f'{name}.json',timeout=15);require(r,'device '+name);props[name]=r['stdout'].strip()
        device['properties']=props;summary['remote_directory']=remote
        for name,argv in [('mkdir',['shell','mkdir','-p',remote]),('push-binary',['push',binary,remote+'/probe']),('push-package',['push',work/'sdk_sections.bin',remote+'/sdk_sections.bin']),('chmod',['shell','chmod','700',remote+'/probe']),('hash',['shell','sha256sum',remote+'/probe',remote+'/sdk_sections.bin'])]:
            r=command(['adb','-s',serial,*argv],output/'device'/f'{name}.json',timeout=60);require(r,'deploy '+name)
            if name=='hash' and (summary['binary_sha256'] not in r['stdout'] or summary['package_sha256'] not in r['stdout']):raise RuntimeError('Remote transport hash mismatch')
        for base in ('0x7000000000','0x7100000000'):
            for priority in (44,63):
                for mode in ('pre-tls','post-tls','full-return'):
                    case={'guest_base':base,'priority':priority,'mode':mode};name=f'{base}-priority{priority}-{mode}'
                    call=shlex.join([remote+'/probe',remote+'/sdk_sections.bin',mode,base,str(priority)])
                    script=call+'; ns4_case_rc=$?; printf "\\nNS4_LEGACY_REMOTE_EXIT=%d\\n" "$ns4_case_rc"; exit "$ns4_case_rc"'
                    r=command(['adb','-s',serial,'shell','-T',script],output/'cases'/f'{name}.json',timeout=45)
                    marker=re.findall(r'^NS4_LEGACY_REMOTE_EXIT=(\d+)\s*$',r['stdout'],re.M);observed=observe(case,r['stdout'])
                    good=r['returncode']==0 and not r['timeout'] and marker==['0'] and observed['valid']
                    case.update(status='PASS' if good else 'FAIL',returncode=r['returncode'],remote_exit=int(marker[0]) if len(marker)==1 else None,timeout=r['timeout'],observation=observed,evidence=f'cases/{name}.json')
                    summary['cases'].append(case);summary['counts'][case['status']]+=1;write(output/'progress.json',{'completed':len(summary['cases']),'counts':summary['counts']});print('LEGACY_CASE',name,case['status'],flush=True)
        summary['status']='PASS' if summary['counts']['PASS']==12 and summary['counts']['FAIL']==0 else 'FAIL'
    except Exception as error:
        summary['error']=repr(error);summary['status']='BLOCKED' if not summary['cases'] else 'FAIL';summary['counts']['BLOCKED']=12-len(summary['cases'])
    finally:
        changed=[name for name,h in before.items() if not Path(name).is_file() or digest(name)!=h]
        if sdk.is_file() and summary.get('sdk_sha256') and digest(sdk)!=summary['sdk_sha256']:changed.append(str(sdk))
        summary['source_inputs_changed']=changed
        if changed:summary['status']='FAIL';summary['error']='SOURCE_INTEGRITY_FAILED'
        summary['finished_utc']=dt.datetime.now(dt.timezone.utc).isoformat();write(output/'summary.json',summary)
    return summary

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=HERE/'reports/phase11a/baseline'/dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ'));p.add_argument('--sdk',type=Path,default=ROOT/'private/extracted/exefs/sdk');p.add_argument('--ndk');p.add_argument('--serial');p.add_argument('--host-only',action='store_true');args=p.parse_args();result=run(args);print(json.dumps({'status':result['status'],'counts':result['counts'],'error':result['error']},ensure_ascii=False));raise SystemExit(0 if result['status'] in ('PASS','HOST_ONLY') else 1)
