#!/usr/bin/env python3
"""Summarize a private 1R run, including real ARM64 PCs and wait snapshots."""
import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from nvn_runtime_probe import live_inventory


def fields(line):
    return dict(re.findall(r'([\w]+)=([^\s]+)', line))


def public_receipt(line):
    """O resumo transportável conserva a identidade e deixa bytes no log local."""
    if not line.startswith('NVN_HOST_PAYLOAD '):
        return line
    metadata, delimiter, payload = line.partition(' hex=')
    if not delimiter:
        return 'NVN_HOST_PAYLOAD invalid_receipt'
    try:
        data = bytes.fromhex(payload)
        if not data or len(data)>4096 or len(data)!=int(fields(metadata)['bytes']):
            raise ValueError('payload size')
    except (KeyError, ValueError):
        return metadata+' payload=INVALID'
    return metadata+' sha256='+hashlib.sha256(data).hexdigest()


def read_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as error:
        print(f'EVIDENCE_UNAVAILABLE {path.name}: {error}')
        return {}


def scaleform_evidence(obj):
    rows=obj.get('files',[])
    def tally(predicate,key):
        return sum(r.get(key,0) for r in rows if predicate(r.get('path','').lower()))
    return {'scope':obj.get('trace_scope','worker storage reads only')+'; absence is not proof of absence in containers or other paths',
            'shader_cache_bytes':tally(lambda p:p.endswith('/scaleform_cache/gfxshaders.cache'),'bytes'),
            'title_reads':tally(lambda p:p.endswith('/gametitle.gfx'),'reads'),
            'logo_reads':tally(lambda p:p.endswith('/logo_in.gfx'),'reads'),
            'menu_reads':tally(lambda p:p.endswith('/xcmn_menu.gfx'),'reads')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report_dir', type=Path)
    root = parser.parse_args().report_dir
    print('REPORT_DIR:', root)
    for p in sorted((root / 'android').glob('*-stderr.json')):
        print('\n==== RUNTIME', p.name, '====')
        lines = [public_receipt(line) for line in read_json(p).get('stdout', '').splitlines()]
        modules, bindings = [], {}
        for line in lines:
            f = fields(line)
            if line.startswith('NCE_SAMPLE_MODULE '):
                modules.append((int(f['text_start'],16), int(f['text_end'],16), int(f['base'],16), f['name']))
            elif line.startswith('NCE_SAMPLE_BIND '):
                bindings[int(f['id'],16)] = f['handle']
        counts = Counter()
        for line in lines:
            if line.startswith('NCE_LIVE_CONTEXT '):
                f = fields(line)
                try:
                    pc = int(f['pc'],16)
                    identity = int(f['id'],16)
                    symbol = next((f'{name}+0x{pc-base:x}' for start,end,base,name in modules if start <= pc < end), 'outside_guest_text')
                    print(line, f'handle={bindings.get(identity,"unknown")} location={symbol}')
                    counts['context_samples'] += 1
                except (KeyError, ValueError):
                    print('TRUNCATED_SAMPLE', line)
            elif line.startswith(('NVN_TRACE_', 'NVN_HOST_', 'NVN_LIVE_CALL ', 'NVN_LIVE_RESOLVE ', 'NVN_VK_', 'NCE_PROGRESS ', 'NCE_RENDER_', 'NCE_NV_PROGRESS ', 'NV_FENCE_', 'NCE_SAMPLE_', 'NCE_WAIT_', 'NCE_HOST_', 'NCE_FATAL_', 'NCE_SHARED_ALIAS_REVERSED', 'AM_CONTROLLER_', 'HID_LIVE_', 'VI_COLOR_COVERAGE', 'VI_VIEWER_', 'MAXWELL_NOTIFY_COMMIT', 'MAXWELL_ZCULL_VIRTUAL_COMMIT', 'MAXWELL_ZCULL_STATE_COMMIT', 'MAXWELL_2D_RECT_COMMIT', 'MAXWELL_DEPTH_COMMIT', 'MAXWELL_RESOURCE_CAPTURE', 'MAXWELL_BATCH_COMMIT', 'MAXWELL_DRAW_CAPTURE', 'MAXWELL_SHADER_PROFILE_MISS', 'WORKER_AUDIO_PROGRESS', 'WORKER_RUN_STOP', 'WORKER_BLOCKED', 'MAIN_NATIVE_STOP', 'IPC_BLOCKED', 'NCE_ALIAS_RETRY_BLOCKED', 'NCE_ALIAS_GUARD_REJECT', 'AUDOUT_PCM', 'AUDOUT_RELEASE')):
                print(line)
            elif line.startswith('WORKER_IPC '):
                counts['logged_worker_ipcs'] += 1
        if any(line.startswith('NVN_LIVE_RESOLVE ') for line in lines):
            donor_path=root/'host/nvn-donor-inventory.json'
            donors=read_json(donor_path) if donor_path.is_file() else {}
            inventory=live_inventory(lines,donors)
            print('NVN_LIVE_INVENTORY',json.dumps({k:v for k,v in inventory.items() if k!='functions'},sort_keys=True))
            for row in inventory['functions']:print('NVN_LIVE_FUNCTION',json.dumps(row,sort_keys=True))
        print('COUNTS (logged, not total IPCs):', dict(counts))
        print('\n==== LAST NON-AUDIO IPC / OTHER EVENTS ====')
        other = [line for line in lines if ('WORKER_IPC' in line and not re.search(r'handle=(30026|3002c)\b',line)) or re.search(r'ROMFS_|AUDREN_|RTLD_BLOCKED|HID_VIBRATION_|NVDRV_|PROCESS_SYNC', line)]
        print('\n'.join(other[-80:]))
    for p in sorted((root / 'android').glob('*-viewer-log.json')):
        print('\n==== VIEWER ====\n', read_json(p).get('stdout',''))
    for p in sorted((root / 'android').glob('*-auto-input.json')):
        print('\n==== SCRIPTED INPUT ====')
        print(json.dumps(read_json(p), indent=2))
    probe = root / 'device/sampling-probe.json'
    if probe.is_file():
        obj = read_json(probe)
        print('\n==== SAMPLING PREFLIGHT ====')
        for key in ('returncode','timeout','stdout','stderr'):
            value = obj.get(key)
            if key=='stderr' and isinstance(value,str):
                value='\n'.join(public_receipt(line) for line in value.splitlines())
            print(key, '=', value)
    for p in sorted((root / 'android').glob('*-stdout.json')):
        try:
            guest = json.loads(read_json(p).get('stdout',''))
            if not isinstance(guest,dict):
                continue
        except (ValueError,TypeError):
            continue
        print('\n==== GUEST ====')
        for key in ('blocker','blocker_svc','host_stop_origin','host_stop_worker','sdk_event_count','vi_last_queued','vi_last_consumed','fault'):
            print(key,'=',guest.get(key))
        for key in ('ipc_packets','native_workers','stack_aliases','gpu_retirements'):
            print(key,'=',len(guest.get(key,[])))
        print('ROMFS_TRANSPORT',json.dumps(guest.get('romfs_transport',{}),sort_keys=True))
        reads={}
        for entry in guest.get('worker_storage_reads',[]):
            thread=entry['thread'];row=reads.setdefault(thread,{'reads':0,'bytes':0,'contiguous':0,'last_end':None})
            row['reads']+=1;row['bytes']+=entry['size'];row['contiguous']+=row['last_end']==entry['offset'];row['last_end']=entry['offset']+entry['size']
        for thread,row in sorted(reads.items()):
            print('ROMFS_WORKER',hex(thread),json.dumps(row,sort_keys=True))
        for worker in guest.get('native_workers',[]):
            gpu=worker.get('gpu_completions',[])
            if gpu or worker.get('blocker'):
                print('WORKER_FRONTIER',json.dumps({'handle':worker.get('handle'),'blocker':worker.get('blocker'),'events':worker.get('instrumented_events'),'gpu_count':len(gpu),'gpu_tail':[ {k:v for k,v in entry.items() if k!='dma_copies'} for entry in gpu[-12:]]}))
    for p in sorted((root/'host').glob('*romfs-assets*.json')):
        obj=read_json(p)
        print('ROMFS_ASSET_MAP',p.name,json.dumps({k:v for k,v in obj.items() if k not in ('files','startup_name_candidates')},sort_keys=True))
        print('SCALEFORM_ASSET_EVIDENCE',p.name,json.dumps(scaleform_evidence(obj),sort_keys=True))
        for row in obj.get('files',[]):print('ROMFS_ASSET',json.dumps(row,ensure_ascii=True))
        for row in obj.get('startup_name_candidates',[]):print('ROMFS_STARTUP_NAME_CANDIDATE',json.dumps(row,ensure_ascii=True))
    reference_path = root / 'host/romfs-reference-replay.json'
    reference = read_json(reference_path) if reference_path.is_file() else {}
    if reference:print('ROMFS_REFERENCE_REPLAY',json.dumps(reference,sort_keys=True))
    for filename in ('nvn-inventory.json','nvn-resolver-receipt.json'):
        p=root/'host'/filename
        if p.is_file():
            data=read_json(p)
            if filename=='nvn-inventory.json':data={k:data.get(k) for k in ('literal_counts','game_names','requested','omitted','symbols')}
            print('NVN_HOST_EVIDENCE',filename,json.dumps(data,sort_keys=True))
    summary = read_json(root / 'summary.json')
    print('\n==== SUMMARY ====')
    for key in ('status','nvn_inventory','nvn_donors','nvn_resolver','nvn_observer_probe','nvn_live_resolution_probe','nvn_host_objects_probe','nvn_host_commands_probe','nvn_state_getters_probe','nvn_private_clear_probe','binary_sha256','sampling_probe','poll_backedge_probe','viewer_session_probe','romfs_reference_replay','romfs_asset_index','gpu_frontier_captures','previous_gpu_frontier','gpu_capture_error','execution_started','failure_stage','failure_category','error','vi_snapshots'):
        print(key,'=',summary.get(key))


if __name__ == '__main__':
    main()
