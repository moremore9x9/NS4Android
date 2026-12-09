#!/usr/bin/env python3
"""Resume a evidência VI/Maxwell já capturada; --preflight verifica a hipótese 8086."""
import argparse
import hashlib
import json
import struct
import re
import subprocess
from pathlib import Path


def emit(label, value):
    print(label, json.dumps(value, ensure_ascii=False, separators=(',', ':')))


def alias_frontier(row):
    def request(event):
        if not event or event.get('kind') != 0 or event.get('id') not in (4, 5):
            return None
        x = event.get('x', [])
        if len(x) < 3 or any(not isinstance(n, int) for n in x[:3]):
            return None
        return {'svc': event['id'], 'pc': event.get('pc'), 'destination': hex(x[0]),
                'source': hex(x[1]), 'size': hex(x[2])}
    def disjoint(first, second):
        if first is None or second is None:
            return None
        def ranges(req):
            size = int(req['size'], 16)
            return [(int(req[key], 16), size) for key in ('source', 'destination')]
        a, b = ranges(first), ranges(second)
        if any(not start or not size or start+size > 0xffffffffffffffff for start, size in a+b):
            return False
        return all(x+n <= y or y+m <= x for x,n in a for y,m in b)
    events = row.get('sdk_events', [])
    main = request(events[-1]) if events and events[-1].get('pc') == row.get('stop_pc') else None
    workers = []
    for w in row.get('native_workers', []):
        if w.get('blocker') != 'ALIAS_CONCURRENCY':
            continue
        tail = w.get('events', [])
        pending = request(tail[-1]) if tail else None
        workers.append({'handle': w.get('handle'), 'request': pending,
                        'disjoint_from_main': disjoint(main, pending),
                        'alias_changes': w.get('alias_changes', 0), 'last_alias_change': w.get('last_alias_change')})
    return {'main': main, 'workers': workers, 'host_restored': row.get('host_restored')}


def worker_service_frontiers(row):
    sessions = {s.get('handle'): s for s in row.get('ipc_sessions', [])}
    config = row.get('hid_configuration') or {}
    result = []
    for worker in row.get('native_workers', []):
        if worker.get('blocker') not in ('WORKER_IPC_SERVICE', 'WORKER_HID_UNSUPPORTED', 'HID_UNSUPPORTED_COMMAND', 'HID_CLIENT', 'APPLET_UNSUPPORTED_OPERATION', 'APPLET_UNSUPPORTED_GETTER') and not (worker.get('blocker') or '').startswith('APPLET_CONTROLLER_'):
            continue
        tail = worker.get('events', [])
        event = tail[-1] if tail else {}
        x = event.get('x', [])
        if event.get('kind') != 0 or event.get('id') != 0x21 or len(x) < 4:
            continue
        session = sessions.get(x[0], {})
        result.append({'worker':worker.get('handle'), 'starter_id':worker.get('starter_id'),
            'blocker':worker.get('blocker'), 'pc':event.get('pc'), 'session_handle':x[0],
            'command_hint_x3':x[3], 'session':{k:session.get(k) for k in ('kind','open','remote_closed','pid','domain_root')},
            'hid_configuration':config if config.get('server') == x[0] else None,
            'applet_objects':session.get('objects', []) if session.get('kind')==4 else [],
            'request_captured':False})
    return result


def preflight_1g_v2(row):
    if row.get('blocker') != 'ALIAS_CONCURRENCY' or not row.get('host_restored'):
        return False, 'captura não corresponde à contenção da 1G'
    for entry in worker_service_frontiers(row):
        s, c = entry['session'], entry['hid_configuration'] or {}
        if (entry['blocker']=='WORKER_IPC_SERVICE' and entry['command_hint_x3'] in (101,121)
            and s['kind']==19 and s['open'] is True and s['remote_closed'] is False and s['domain_root']==0
            and s['pid'] and c.get('pid')==s['pid'] and c.get('aruid') and c.get('revision')
            and isinstance(c.get('styles'), int) and not c['styles'] & ~0x1f):
            return True, 'sessão HID e configuração existentes confirmadas; comando apenas inferido de X3, ABI será validada no runtime'
    return False, 'não foi possível confirmar o worker, sessão HID e configuração'


def producer_payload(item):
    if item.get('output'):
        return None
    try:
        raw = bytes.fromhex(item['bytes'])
    except (KeyError, ValueError, TypeError):
        return None
    token = 'android.gui.IGraphicBufferProducer'.encode('utf-16-le')
    end = (8 + len(token) + 2 + 3) & ~3
    if len(raw) < 16 + end or struct.unpack_from('<4I', raw) != (len(raw)-16, 16, 0, len(raw)):
        return None
    if struct.unpack_from('<2I', raw, 16) != (0x100, len(token)//2):
        return None
    if raw[24:24+len(token)] != token or any(raw[24+len(token):16+end]):
        return None
    return raw[16+end:]


def binder_code(packet):
    # TransactParcelAuto: HIPC normal ou domínio, SFCI alinhado e 3 argumentos.
    # Só o recorte de evidência é decodificado, não um segundo runtime Binder.
    try:
        raw = bytes.fromhex(packet['bytes'])
    except (KeyError, ValueError, TypeError):
        return None
    if len(raw)!=256:
        return None
    w0,w1 = struct.unpack_from('<2I',raw)
    kind = w0&0xffff
    if kind not in (4,6) or w1>>31 or ((w1>>10)&15)!=3:
        return None
    if ((w0>>16)&15,(w0>>20)&15,(w0>>24)&15,w0>>28)!=(1,1,1,0):
        return None
    start = (8+8+12+12+15)&~15
    if raw[start:start+4]!=b'SFCI':
        if raw[start]!=1 or raw[start+16:start+20]!=b'SFCI':
            return None
        start+=16
    if struct.unpack_from('<I',raw,start+8)[0]!=3:
        return None
    version = struct.unpack_from('<I',raw,start+4)[0]
    binder,code,flags = struct.unpack_from('<3I',raw,start+16)
    return code if version==int(kind==6) and binder and not flags else None


def queue_request(item):
    raw = producer_payload(item)
    if raw is None or len(raw) != 96:
        return None
    p = struct.unpack('<24I', raw)
    # Mesmo perfil plano de QueueBuffer admitido pelo runtime/libnx.
    if (p[0] >= 16 or p[1:3] != (84, 0) or p[5] != 1 or
            any(p[6:12]) or p[12:16] != (8, 0, 1, 1) or
            p[18:] != (0xffffffff, 0)*3):
        return None
    return {'packet_index': item['packet'], 'slot': p[0], 'fence_id': p[16], 'threshold': p[17]}


def binder_queue_status(item):
    if not item.get('output'):
        return None
    try:
        raw = bytes.fromhex(item['bytes'])
    except (KeyError, ValueError, TypeError):
        return None
    if len(raw) != 36 or struct.unpack_from('<4I', raw) != (20, 16, 0, 36):
        return None
    return struct.unpack_from('<i', raw, 32)[0]


def registered_descriptor(item):
    raw = producer_payload(item)
    if raw is None or len(raw) != 16+0x16c:
        return None
    slot, present, size, reserved = struct.unpack_from('<4I', raw)
    if slot >= 16 or (present, size, reserved) != (1, 0x16c, 0):
        return None
    g = raw[16:]
    def u32(off): return struct.unpack_from('<I', g, off)[0]
    if u32(0) != 0x47424652 or u32(0x34) != 0xdaffcaff or u32(0x10) != 1:
        return None
    return {'slot': slot, 'nvmap': u32(0x2c), 'width': u32(4), 'height': u32(8),
            'pitch': u32(0x70), 'offset': u32(0x78), 'block_height_log2': u32(0x80),
            'span': struct.unpack_from('<Q', g, 0x94)[0]}


def preflight(row, queues, descriptors):
    packets = row['ipc_packets']
    if row.get('blocker') != 'VI_BUFFER_PROVENANCE' or row.get('fault'):
        return False, 'captura não é o smoke bloqueado em proveniência'
    batches = {b['packet_index']: b for b in row.get('gpu_retirements', [])}
    for i, before, after in ((8074, 26, 29), (8086, 29, 33)):
        b = batches.get(i, {})
        if (not b.get('draws') or (b.get('fence_id'), b.get('fence_before'), b.get('fence_after')) != (49, before, after)
                or i >= len(packets) or not packets[i].get('response') or packets[i].get('transport_result') != 0):
            return False, f'draw {i} não confirmado nesta captura'
    q = next((q for q in queues if q['packet_index'] == len(packets)-1), None)
    if not q or q['reply'] or q['fence_id'] != 49 or q.get('binder_status') is not None:
        return False, 'QueueBuffer bloqueado não corresponde ao syncpoint 49'
    b = batches[8086]
    if not b['fence_before'] < q['threshold'] < b['fence_after']:
        return False, 'não confirmado limiar interno ao lote 8086 (falha de igualdade exata)'
    last = max(batches, default=-1)
    if last != 8086:
        return False, 'última conclusão GPU não é 8086'
    layer = row.get('vi_layer') or {}
    slot = next((s for s in layer.get('slots', []) if s.get('slot') == q['slot']), {})
    if not slot.get('dequeued'):
        return False, 'slot não confirmado como Dequeued'
    d = descriptors.get(q['slot'])
    if not d or d['nvmap'] != slot.get('nvmap'):
        return False, 'descritor registrado não recuperado; não presumir geometria'
    def matches(record, key):
        return record.get(key) == d['nvmap'] and all(record.get(k) == d[k] for k in ('width', 'height', 'span'))
    b = batches[last]
    draws = [x for x in b['draws'] if matches(x, 'rt_nvmap')]
    if not draws or d['pitch'] != ((d['width']*4+63)&~63):
        return False, 'geometria/NVMap do draw não coincide com GraphicBuffer'
    clears = [x for x in b.get('color_clears', []) if matches(x, 'nvmap')]
    previous = next((x for x in queues if x['packet_index']==8075), None)
    if (not previous or not previous['reply'] or previous.get('transport')!=0 or
            previous.get('binder_status')!=0 or previous['fence_id']!=49 or
            previous['threshold']!=29 or previous.get('descriptor')!=d):
        return False, 'QueueBuffer 8075 não comprova o mesmo descritor'
    old_clears = [x for x in batches[8074].get('color_clears', []) if matches(x, 'nvmap')]
    if not any(c.get('cpu_va') and c.get('gpu_va') and c.get('format')==213 and
               c.get('canonical_final_sha256')==c.get('expected_sha256') and
               isinstance(c.get('expected_sha256'), str) and len(c['expected_sha256'])==64 and
               any(o.get('cpu_va')==c['cpu_va'] and o.get('gpu_va')==c['gpu_va'] for o in old_clears) and
               any(x.get('rt_gpu_va')==c['gpu_va'] and x.get('canonical_final_sha256')==c['expected_sha256'] for x in draws)
               for c in clears):
        return False, 'clear/draw e backing não comprovados em comparação com 8074'
    return True, (f'hipótese confirmada: fence solicitada 49:{q["threshold"]} dentro do lote '
                  f'49:{b["fence_before"]}→{b["fence_after"]}; clear e draw presentes; '
                  'mesmo descritor e backing do 8075; layout/CPU VA validados no runtime')


def preflight_1c(row, queues):
    # Evidência do boot ANTERIOR: não substitui o journal e os leases vivos.
    packets = row['ipc_packets']
    if row.get('blocker') != 'VI_BUFFER_PROVENANCE' or row.get('fault'):
        return False, 'fronteira não é VI_BUFFER_PROVENANCE sem fault'
    if not packets:
        return False, 'sem IPC capturado'
    q = next((q for q in queues if q['packet_index'] == len(packets)-1), None)
    batches = row.get('gpu_retirements', [])
    if not q or q['reply'] or q['binder_status'] is not None or not batches:
        return False, 'QueueBuffer pendente ou conclusão GPU não localizada'
    b = max(batches, key=lambda g: g['packet_index'])
    i = b['packet_index']
    if (i != q['packet_index']-1 or not packets[i].get('response') or
            packets[i].get('transport_result') != 0 or b.get('draws') or b.get('color_clears') or
            b['fence_id'] != q['fence_id'] or not b['fence_before'] < q['threshold'] <= b['fence_after']):
        return False, 'último lote não corresponde à descompressão sem draw/clear e à fence pendente'
    d = q.get('descriptor')
    layer = row.get('vi_layer') or {}
    slot = next((s for s in layer.get('slots', []) if s.get('slot') == q['slot']), {})
    if not d or not slot.get('dequeued') or slot.get('nvmap') != d['nvmap']:
        return False, 'descritor ou reserva do slot não demonstrado'
    for v in b.get('historical_decompressions', []):
        if not all(v.get(k) == d[k] for k in ('nvmap','offset','span','width','height')):
            continue
        if (v.get('layout') != d['block_height_log2'] << 4 or v.get('kind') not in (0xdb,0xfe) or
                d['pitch'] != ((d['width']*4+63)&~63) or not v.get('gpu_va') or not v.get('cpu_va') or
                not re.fullmatch(r'[0-9a-f]{64}', v.get('sha256','')) or
                v['gpu_va'] not in b.get('uncompressed_surfaces', [])):
            continue
        # O produtor pode mudar de canal/slot entre boots. Confirmar a
        # identidade pela view e a fence histórica, não pelo índice 8074.
        producers = [g for g in batches if g['packet_index'] < i and
                     (g['fence_id'],g['fence_after']) == (v['producer_fence'],v['producer_value'])]
        new_proof = any(all(c.get(k)==v[k] for k in ('gpu_va','cpu_va','offset','nvmap','span','width','height','kind','layout','producer_fence','producer_value','sha256'))
                        and c.get('observed_sha256')==v['sha256']
                        for g in producers for c in g.get('committed_color_views', []))
        if not new_proof and not any(all(c.get(k)==v[k] for k in ('gpu_va','cpu_va','nvmap','span','width','height','kind')) and
                   c.get('format')==0xd5 and c.get('channels')==15 and
                   c.get('rect')==[0,0,v['width'],v['height']] and
                   c.get('expected_sha256')==c.get('canonical_final_sha256')==v['sha256']
                   for g in producers for c in g.get('color_clears', [])):
            return False, 'produtor histórico canônico não demonstrado na captura main'
        if 'effects' not in b or 'dma_copies' not in b:
            return False, 'captura não contém inventário de escritas do lote'
        ranges = [(e['cpu_va'], e['width']) for e in b['effects']]
        ranges += [(e['destination_cpu'], e['row_bytes']*e['rows']) for e in b['dma_copies']]
        lo, hi = v['cpu_va'], v['cpu_va']+v['span']
        if any(size<=0 or (addr<hi and lo<addr+size) for addr,size in ranges):
            return False, 'escrita GPU observada sobre view histórica; não promover prova antiga'
        return True, (f'QueueBuffer {q["packet_index"]} corresponde à view do lote {i}; '
                      f'fence {q["fence_id"]}:{q["threshold"]}; produtor '
                      f'{v["producer_fence"]}:{v["producer_value"]}; {len(ranges)} faixas GPU disjuntas. '
                      'Saída ioctl, journal completo e mapping vivo serão revalidados no runtime.')
    return False, 'nenhuma prova histórica corresponde ao GraphicBuffer pendente'


def recover_adb(root):
    # Recuperação apenas de arquivos existentes. Não executar novamente o guest.
    if not re.fullmatch(r'smoke(?:-v[0-9]+)?-[0-9]{8}-[0-9]{6}', root.name):
        raise SystemExit('Nome de captura inesperado; usar o diretório original do smoke.')
    remote = '/data/local/tmp/ns4-11z/' + root.name
    launches = sorted((root/'android').glob('*-launch.json'))
    if len(launches)!=1:
        raise SystemExit('Recuperação automática exige exatamente um launch; verificar tentativa manualmente.')
    launch = json.loads(launches[0].read_text())
    argv = launch.get('argv', [])
    if len(argv)<4 or argv[0]!='adb' or argv[1]!='-s':
        raise SystemExit('Serial ADB não identificado no launch.')
    adb = ['adb','-s',argv[2]]
    recovery = root/'recovery'
    (recovery/'android').mkdir(parents=True, exist_ok=True)
    prefix = launches[0].name.removesuffix('-launch.json')
    for stream in ('stdout','stderr'):
        raw = recovery/(stream+'.raw')
        tmp = raw.with_suffix('.tmp')
        subprocess.run(adb+['pull',remote+'/'+stream,str(tmp)],check=True,timeout=180)
        tmp.replace(raw)
        content = raw.read_text()
        if stream=='stdout':
            row = json.loads(content)
            if not isinstance(row,dict) or 'ipc_packets' not in row:
                raise SystemExit('stdout remoto não é uma captura guest completa.')
        (recovery/'android'/f'{prefix}-{stream}.json').write_text(json.dumps({
            'stdout':content,'returncode':0,'timeout':False,'stderr':'', 'recovered':True}))
    print('ADB_RECOVERED',recovery)
    return recovery


def account_existence_request(packet, session):
    # Recorte exato de CMIF domínio, sem PID/handles/descritores (UID 16 B).
    # SessionKind::AccountApplication = 21 na baseline 1C v2.
    if not session or session.get('kind') != 21 or not session.get('open') or session.get('remote_closed'):
        return None
    try:
        b = bytes.fromhex(packet['bytes'])
        if len(b) != 256 or struct.unpack_from('<2I', b) != (6, 16):
            return None
        typ, obj, reserved0, reserved1 = struct.unpack_from('<4I', b, 16)
        if (typ, obj, reserved0, reserved1) != (0x00200001, session.get('domain_root'), 0, 0) or not obj:
            return None
        if struct.unpack_from('<4I', b, 32) != (0x49434653, 1, 1, 0):
            return None
        return struct.unpack_from('<2Q', b, 48)
    except (KeyError, ValueError, TypeError, struct.error):
        return None


def account_query_info(row, i):
    p = row['ipc_packets'][i]
    session = next((s for s in row.get('ipc_sessions', []) if s.get('handle') == p.get('handle')), None)
    uid = account_existence_request(p, session)
    if uid is None:
        return None
    launch = row.get('launch_parameter_read') or {}
    selected = (launch.get('uid_lo'), launch.get('uid_hi'))
    valid_selected = all(isinstance(w, int) and 0 <= w < 1 << 64 for w in selected) and any(selected)
    expected = int(any(uid) and uid == selected) if valid_selected else None
    reply = None
    try:
        b = bytes.fromhex(p.get('response') or '')
        if len(b) == 256 and struct.unpack_from('<2I', b) == (0, 11) and struct.unpack_from('<4I', b, 16) == (0,0,0,0) and struct.unpack_from('<4I', b, 32) == (0x4f434653,0,0,0):
            value = struct.unpack_from('<I', b, 48)[0]
            if value in (0,1): reply = value
    except (ValueError,TypeError,struct.error):
        pass
    return {'packet_index': i, 'handle': p.get('handle'), 'object': session.get('domain_root'),
            'registered': session.get('registered'), 'pid': session.get('pid'),
            'uid_matches_selected': bool(uid == selected) if valid_selected else None,
            'expected_exists': expected, 'exists': reply, 'reply': bool(p.get('response')),
            'transport': p.get('transport_result')}


def preflight_1d(row):
    if row.get('blocker') != 'ACCOUNT_UNSUPPORTED_COMMAND' or row.get('fault'):
        return False, 'captura não corresponde à fronteira ACC'
    packets = row.get('ipc_packets', [])
    if not packets:
        return False, 'captura sem IPC'
    q = account_query_info(row, len(packets)-1)
    if not q or q['reply'] or q['transport'] != 0xffffffff or not q['registered'] or not q['pid']:
        return False, 'último IPC não corresponde ao GetUserExistence raiz registrado, sem resposta'
    launch = row.get('launch_parameter_read') or {}
    if q['expected_exists'] is None or launch.get('offset') != 0 or launch.get('size') != 0x88:
        return False, 'UID e leitura integral do parâmetro AM não comprovados'
    payload = struct.pack('<IIQQ', 0xc79497ca, 1, launch['uid_lo'], launch['uid_hi']) + bytes(0x88-24)
    if hashlib.sha256(payload).hexdigest() != launch.get('sha256'):
        return False, 'hash do parâmetro AM não corresponde ao perfil selecionado'
    vi = row.get('vi_last_consumed') or {}
    if vi.get('sequence',0) < 9 or not vi.get('historical_decompression') or not row.get('host_restored'):
        return False, 'aquisição VI histórica ou restauração host não confirmada'
    return True, (f"IPC {q['packet_index']}: acc:u0 GetUserExistence, UID 16 bytes, raiz registrada; "
                  f"perfil AM verificado; resposta local esperada={q['expected_exists']}. "
                  'Binding e geração serão revalidados no runtime.')


def save_mount_info(row, i):
    p = row['ipc_packets'][i]
    sessions = row.get('ipc_sessions', [])
    session = next((x for x in sessions if x.get('handle') == p.get('handle')), {})
    if session.get('kind') != 9:
        return None
    try:
        b = bytes.fromhex(p['bytes'])
        if len(b) != 256 or struct.unpack_from('<2I', b) != (6,30) or struct.unpack_from('<4I',b,32)!=(0x49434653,1,51,0):
            return None
        tag,obj,r0,r1 = struct.unpack_from('<4I',b,16)
        if tag != 0x00580001 or r0 or r1 or not obj:
            return None
        space,title,lo,hi,system,flags,r2,r3,r4=struct.unpack_from('<9Q',b,48)
        launch=row.get('launch_parameter_read') or {}
        # Clones FSP guardam o domínio na raiz; dump histórico não serializa o link.
        roots=[x for x in sessions if x.get('kind')==9 and x.get('registered') and x.get('domain_root')==obj and x.get('pid')==session.get('pid')]
        result=out=None
        reply=bytes.fromhex(p.get('response') or '')
        if len(reply)==256 and struct.unpack_from('<I',reply,32)[0]==0x4f434653:
            result=struct.unpack_from('<I',reply,40)[0]
            if struct.unpack_from('<I',reply,16)[0]==1:out=struct.unpack_from('<I',reply,48)[0]
        return {'packet_index':i,'object':obj,'space':space,'application_id':hex(title),'uid_matches_selected':bool(lo or hi) and (lo,hi)==(launch.get('uid_lo'),launch.get('uid_hi')),'system_save_id':hex(system),'type_rank_index_padding':hex(flags),'reserved_zero':not any((r2,r3,r4)),'session_open':bool(session.get('open')) and not session.get('remote_closed'),'registered_root_candidates':len(roots),'reply':bool(reply),'transport':p.get('transport_result'),'service_result':result,'filesystem_object':out}
    except (ValueError,TypeError,KeyError,struct.error):
        return None


def preflight_1f(row):
    if row.get('blocker')!='FSP_UNSUPPORTED_COMMAND' or row.get('fault') or not row.get('ipc_packets'):
        return False,'captura não corresponde à fronteira FSP'
    q=save_mount_info(row,len(row['ipc_packets'])-1)
    if not q or q['reply'] or q['transport']!=0xffffffff or not q['session_open'] or not q['registered_root_candidates']:
        return False,'pedido de montagem ou raiz FSP divergente'
    if q['space']!=1 or q['application_id'] not in ('0x0','0x1006cf00cf60000') or not q['uid_matches_selected'] or q['system_save_id']!='0x0' or q['type_rank_index_padding']!='0x1' or not q['reserved_zero']:
        return False,'SaveDataAttribute fora do perfil local; ver FSP_SAVE_QUERY'
    if not row.get('host_restored'):
        return False,'contexto host não restaurado'
    return True,'OpenSaveDataFileSystem: User/Account, UID selecionado; vínculo do clone e diretório serão validados no runtime'


def audio_open_info(row):
    # ABI legada realmente observada: PID, copy CurrentProcess, 1 A + 1 B.
    packets=row.get('ipc_packets',[])
    if not packets:return None
    p=packets[-1]
    session=next((x for x in row.get('ipc_sessions',[]) if x.get('handle')==p.get('handle')), {})
    try:
        b=bytes.fromhex(p['bytes'])
        if len(b)!=256 or struct.unpack_from('<3I',b)!=(0x01100006,0x8000000c,3):return None
        if struct.unpack_from('<I',b,20)[0]!=0xffff8001:return None
        if struct.unpack_from('<4I',b,48)!=(0x49434653,1,1,0):return None
        rate,word,aruid=struct.unpack_from('<IIQ',b,64)
        low,high=word&0xffff,word>>16
        effective_rate=rate or 48000
        effective_channels=low or high or 2
        valid=8000<=effective_rate<=192000 and 1<=effective_channels<=8
        return {'packet_index':len(packets)-1,'session_kind':session.get('kind'),'session_open':bool(session.get('open')) and not session.get('remote_closed'),'pid':session.get('pid'),'domain_root':session.get('domain_root'),'requested_rate':rate,'channel_word':hex(word),'low16':low,'high16':high,'channel_layout':'low16' if low else 'legacy_high16' if high else 'default','aruid':aruid,'effective_rate':effective_rate,'effective_channels':effective_channels,'format_in_diagnostic_profile':valid,'name_captured':False,'reply':bool(p.get('response')),'transport':p.get('transport_result')}
    except (ValueError,TypeError,KeyError,struct.error):return None


def preflight_1h_v2(row):
    q=audio_open_info(row)
    if row.get('blocker')!='AUDOUT_FORMAT' or row.get('fault') or not row.get('host_restored') or not q:
        return False,'captura não corresponde ao OpenAudioOut legado bloqueado'
    if q['session_kind']!=22 or not q['session_open'] or not q['pid'] or q['domain_root'] or q['reply'] or q['transport']!=0xffffffff or q['aruid']!=1:
        return False,'sessão, ARUID ou resposta divergente'
    if not q['format_in_diagnostic_profile']:
        return False,'formato fora do perfil diagnóstico; ver AUDOUT_OPEN_QUERY'
    return True,'argumentos PCM no perfil diagnóstico; nome apontado pelo descritor A será validado no runtime'


def report(root, require_preflight=False, require_preflight_1c=False, require_preflight_1d=False, require_preflight_1f=False, require_preflight_1g_v2=False, require_preflight_1h_v2=False):
    paths = sorted((root/'android').glob('*-stdout.json'))
    if not paths:
        raise SystemExit(f'Sem stdout capturado em {root}/android')
    count = 0
    preflight_results = []
    for path in paths:
        try:
            obj = json.loads(path.read_text())
            row = json.loads(obj['stdout']) if isinstance(obj.get('stdout'), str) else obj
        except (ValueError, TypeError, KeyError):
            continue
        if not isinstance(row, dict) or 'ipc_packets' not in row:
            continue
        count += 1
        packets = row['ipc_packets']
        print('\nBOOT', path.name)
        emit('FRONTEIRA', {'blocker': row.get('blocker'), 'fault': row.get('fault'),
                          'pc': row.get('stop_pc'), 'packet_count': len(packets),
                          'last_packet_index': len(packets)-1, 'sdk_events': row.get('sdk_event_count')})
        if row.get('blocker') == 'ALIAS_CONCURRENCY' or any(w.get('blocker') == 'ALIAS_CONCURRENCY' for w in row.get('native_workers', [])):
            emit('ALIAS_FRONTIER', alias_frontier(row))
        for entry in worker_service_frontiers(row):
            emit('WORKER_SERVICE_FRONTIER', entry)
        for w in row.get('native_workers', []):
            if w.get('hid_queries'):
                emit('WORKER_HID_SUMMARY', {k:w.get(k) for k in ('handle','starter_id','hid_queries','last_hid_command','last_hid_value','blocker','guest_exit_observed','joined_guest_handles')})
            elif w.get('joined_guest_handles'):
                emit('WORKER_JOIN', {k:w.get(k) for k in ('handle','joined_guest_handles','closed_guest_handles','blocker')})

        for batch in row.get('gpu_retirements', []):
            if not batch.get('draws') and batch.get('packet_index', -1) < 8074:
                continue
            i = batch.get('packet_index', -1)
            pkt = packets[i] if 0 <= i < len(packets) else {}
            summary = {k: batch.get(k) for k in ('packet_index','fd','fence_id','fence_before','fence_after','words','methods','sha256','draws','depth_writes','color_clears','uncompressed_surfaces','local_decompressions','committed_color_views','historical_decompressions')}
            summary.update(reply=bool(pkt.get('response')), transport=pkt.get('transport_result'))
            emit('GPU', summary)
            for d in batch.get('draws', []):
                planned, observed = d.get('journal_final_sha256'), d.get('canonical_final_sha256')
                if planned is not None:
                    emit('JOURNAL_CHECK', {'packet_index': i, 'match': isinstance(planned,str) and len(planned)==64 and planned == observed})
            for v in batch.get('committed_color_views', []):
                emit('COLOR_PROOF_CHECK', {'packet_index': i, 'gpu_va': v.get('gpu_va'), 'match': isinstance(v.get('sha256'),str) and len(v['sha256'])==64 and v['sha256']==v.get('observed_sha256')})
            for z in batch.get('depth_writes', []):
                planned, observed = z.get('journal_final_sha256'), z.get('canonical_final_sha256')
                emit('DEPTH_JOURNAL_CHECK', {'packet_index': i, 'match': isinstance(planned,str) and len(planned)==64 and planned == observed, 'changed_pixels': z.get('changed_pixels'), 'operation': z.get('operation','draw')})
        buffers = row.get('vi_buffers', [])
        outputs = {}
        for item in buffers:
            status = binder_queue_status(item)
            if status is not None:
                outputs.setdefault(item['packet'], []).append(status)
        descriptors = {}
        queues = []
        for item in buffers:
            i = item.get('packet', -1)
            pkt = packets[i] if 0 <= i < len(packets) else {}
            code = binder_code(pkt)
            d = registered_descriptor(item) if code == 14 else None
            if d and pkt.get('response') and pkt.get('transport_result') == 0:
                descriptors[d['slot']] = d
            # Registro removido: payload exato de SetPreallocatedBuffer(slot,0).
            raw = producer_payload(item)
            if code == 14 and raw is not None and len(raw)==8 and struct.unpack_from('<I',raw,4)[0]==0 and pkt.get('response') and pkt.get('transport_result')==0:
                # Só interpretar remoção se esta transação tiver resposta status-only.
                if any(b.get('packet')==i and b.get('output') and len(b.get('bytes',''))==40 for b in buffers):
                    descriptors.pop(struct.unpack_from('<I',raw)[0],None)
            if i < 8074:
                continue
            q = queue_request(item) if code == 7 else None
            if q:
                statuses = outputs.get(i, [])
                q.update(reply=bool(pkt.get('response')), transport=pkt.get('transport_result'),
                         binder_status=statuses[0] if len(statuses)==1 else None,
                         descriptor=descriptors.get(q['slot']))
                queues.append(q)
                emit('QUEUE', q)
        for key in ('vi_layer','vi_last_queued','vi_last_consumed'):
            emit(key.upper(), row.get(key))
        for i in range(len(packets)):
            q = account_query_info(row, i)
            if q is not None:
                emit('ACCOUNT_QUERY', q)
        for i in range(len(packets)):
            p = packets[i]
            session = next((s for s in row.get('ipc_sessions', []) if s.get('handle') == p.get('handle')), {})
            if session.get('kind') != 4:
                continue
            try:
                b = bytes.fromhex(p['bytes'])
                if len(b)!=256 or struct.unpack_from('<2I',b)!=(6,16) or struct.unpack_from('<4I',b,32)!=(0x49434653,1,20,0):
                    continue
                tag, obj, r0, r1 = struct.unpack_from('<4I',b,16)
                if (tag,r0,r1)!=(0x00200001,0,0) or not any(o.get('id')==obj and o.get('kind')==8 for o in session.get('objects',[])):
                    continue
                launch = row.get('launch_parameter_read') or {}
                uid_match=struct.unpack_from('<2Q',b,48)==(launch.get('uid_lo'),launch.get('uid_hi'))
                reply=bytes.fromhex(p.get('response') or '')
                result=additional=None
                if len(reply)>=56 and struct.unpack_from('<I',reply,32)[0]==0x4f434653:
                    result=struct.unpack_from('<I',reply,40)[0]
                    additional=struct.unpack_from('<Q',reply,48)[0]
                emit('SAVE_QUERY',{'packet_index':i,'object':obj,'uid_matches_selected':uid_match,'reply':bool(reply),'transport':p.get('transport_result'),'service_result':result,'additional_bytes':additional})
            except (KeyError,ValueError,TypeError,struct.error):
                continue
        for i in range(len(packets)):
            mount=save_mount_info(row,i)
            if mount is not None:emit('FSP_SAVE_QUERY',mount)
        if packets and (row.get('blocker') or '').startswith(('APPLET_','FSP_','AUDOUT_','AUDREN_','SM_')):
            p = packets[-1]
            session = next((s for s in row.get('ipc_sessions', []) if s.get('handle') == p.get('handle')), {})
            emit('SERVICE_FRONTIER',{'packet_index':len(packets)-1,'handle':p.get('handle'),'request_prefix_hex':(p.get('bytes') or '')[:256 if (row.get('blocker') or '').startswith('AUDREN_') else 128], 'session':{k:session.get(k) for k in ('kind','open','pid','domain_root','objects')}})
        if (row.get('blocker') or '').startswith('AUDOUT_'):
            info=audio_open_info(row)
            if info is not None:emit('AUDOUT_OPEN_QUERY',info)
        if row.get('blocker') == 'ACCOUNT_UNSUPPORTED_COMMAND' and packets:
            p = packets[-1]
            session = next((s for s in row.get('ipc_sessions', []) if s.get('handle') == p.get('handle')), {})
            launch = row.get('launch_parameter_read') or {}
            # Só cabeçalho/payload curto do IPC bloqueado; nunca stack, NSO ou chaves.
            emit('ACCOUNT_FRONTIER', {'packet_index': len(packets)-1, 'handle': p.get('handle'),
                 'request_prefix_hex': (p.get('bytes') or '')[:128],
                 'session': {k: session.get(k) for k in ('kind','open','registered','remote_closed','pid','domain_root')},
                 'launch_read': {k: launch.get(k) for k in ('offset','size','sha256')},
                 'host_restored': row.get('host_restored')})
        if require_preflight or require_preflight_1c or require_preflight_1d or require_preflight_1f or require_preflight_1g_v2 or require_preflight_1h_v2:
            ok, reason = preflight_1h_v2(row) if require_preflight_1h_v2 else preflight_1g_v2(row) if require_preflight_1g_v2 else preflight_1f(row) if require_preflight_1f else preflight_1d(row) if require_preflight_1d else preflight_1c(row, queues) if require_preflight_1c else preflight(row, queues, descriptors)
            preflight_results.append(ok)
            emit('PREFLIGHT', {'ok':ok,'reason':reason})
        for i in range(max(0, len(packets)-3), len(packets)):
            pkt = packets[i]
            emit('IPC_TAIL', {'packet_index': i, 'handle': pkt.get('handle'), 'pc': pkt.get('pc'),
                              'reply': bool(pkt.get('response')), 'transport': pkt.get('transport_result')})
        err = path.with_name(path.name.replace('-stdout.json','-stderr.json'))
        if err.is_file():
            try:
                for line in json.loads(err.read_text()).get('stdout','').splitlines():
                    if line.startswith(('IPC_BLOCKED','MAIN_NATIVE_STOP','MAXWELL_VK_','MAXWELL_SHADER_CACHE_HIT','VI_VIEWER_',
                                        'NCE_ALIAS_DURING_NV_RETRY','NVDRV_RETRY_PEER','WORKER_RUN_STOP',
                                        'NCE_ALIAS_DURING_ALIAS_RETRY','NCE_ALIAS_RETRY_','ALIAS_BLOCKED',
                                        'WORKER_HID_','WORKER_AM_','WORKER_IPC_BLOCKED','WORKER_IPC_SESSION',
                                        'VI_HISTORICAL_CONSUMED','AM_SAVE_ENSURED','FSP_SAVE_MOUNTED','AM_CONTROLLER_','AUDOUT_','AUDREN_','WORKER_AUDOUT_')):
                        print(line)
            except (ValueError, TypeError):
                pass
    if not count:
        raise SystemExit('Nenhum stdout guest JSON legível encontrado.')
    if (require_preflight or require_preflight_1c or require_preflight_1d or require_preflight_1f or require_preflight_1g_v2 or require_preflight_1h_v2) and not any(preflight_results):
        raise SystemExit('PREFLIGHT inconclusivo/divergente: não iniciar novo boot automaticamente.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--preflight', action='store_true')
    group.add_argument('--preflight-1c', action='store_true')
    group.add_argument('--preflight-1d', action='store_true')
    group.add_argument('--preflight-1f', action='store_true')
    group.add_argument('--preflight-1g-v2', action='store_true')
    group.add_argument('--preflight-1h-v2', action='store_true')
    parser.add_argument('--recover-adb', action='store_true', help='recupera stdout/stderr remoto sem novo boot')
    args = parser.parse_args()
    root = recover_adb(args.run) if args.recover_adb else args.run
    report(root, args.preflight, args.preflight_1c, args.preflight_1d, args.preflight_1f, args.preflight_1g_v2, args.preflight_1h_v2)
