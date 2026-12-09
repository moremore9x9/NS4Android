"""Authenticated NVN inventory and optional isolated original resolver receipt.
No donor function is executed or treated as ABI compatible by name alone.
"""
import hashlib
import re
import subprocess
from pathlib import Path

NAME = re.compile(r'nvn[A-Z][A-Za-z0-9]{3,123}\Z')
MODULES = {'main','sdk','rtld','subsdk0','subsdk1','subsdk2'}
PINS = {'p5r':'c1ac91102749e2335971aaad658b70f20270feab',
        'p4g':'3b4ce9e07542b0d20f04b27909f3fc5cce445793'}
CORE = ('nvnBootstrapLoader','nvnDeviceGetProcAddress','nvnDeviceInitialize',
        'nvnMemoryPoolInitialize','nvnCommandBufferInitialize','nvnProgramSetShaders',
        'nvnQueueInitialize','nvnQueueSubmitCommands','nvnQueuePresentTexture')


PREFLIGHT_GATES = (
    'arm64_context', 'poll_backedge', 'nvn_observer', 'nvn_live_resolution',
    'nvn_host_objects', 'nvn_original_getters', 'nvn_host_commands',
    'nvn_state_getters', 'nvn_submit', 'nvn_shader_capture', 'nvn_private_vulkan',
)

def sampling_gates(record):
    """Preserva os recibos anteriores à primeira falha."""
    states = dict.fromkeys(PREFLIGHT_GATES, 'NOT_RUN')
    active = None
    for line in record.get('stderr', '').splitlines():
        fields = line.split()
        if len(fields) != 3 or fields[0] != 'NCE_PREFLIGHT' or fields[1] not in states:
            continue
        _, name, state = fields
        if state == 'BEGIN' and active is None and states[name] == 'NOT_RUN':
            active = name
        elif state == 'PASS' and name == active:
            states[name] = state
            active = None
        elif state == 'NOT_APPLICABLE' and active is None and states[name] == 'NOT_RUN':
            states[name] = state
        else:
            states[name] = 'FAIL'
    if active is not None:
        states[active] = 'FAIL'
    return states

def parse_inventory(stdout):
    if stdout.splitlines().count('NVN_INVENTORY_PASS') != 1:
        raise ValueError('missing authenticated inventory terminator')
    by_module={m:set() for m in MODULES};symbols=[]
    for line in stdout.splitlines():
        fields=line.split()
        if fields and fields[0] in ('NVN_LITERAL','NVN_SYMBOL'):
            if len(fields)!=(3 if fields[0]=='NVN_LITERAL' else 6) or fields[1] not in MODULES or not NAME.fullmatch(fields[2]):
                raise ValueError('invalid inventory row')
            if fields[0]=='NVN_LITERAL':by_module[fields[1]].add(fields[2])
            else:symbols.append({'module':fields[1],'name':fields[2],'section':int(fields[3]),'offset':int(fields[4]),'size':int(fields[5])})
    names=set().union(*by_module.values())
    game=set().union(*(v for k,v in by_module.items() if k!='sdk'))
    ordered=list(dict.fromkeys([n for n in CORE if n in names]+sorted(game)+sorted(names-game)))
    return {'literal_counts':{k:len(v) for k,v in sorted(by_module.items())},'names':sorted(names),'game_names':sorted(game),'symbols':symbols,'requested':ordered[:1024],'omitted':max(0,len(ordered)-1024)}


def parse_resolver(record,requested):
    if record.get('timeout') or record.get('returncode')!=0:
        return {'status':'UNAVAILABLE','reason':'isolated SDK did not return normally','resolved':{} }
    done=[];results={};seen=set();allowed=set(requested)
    try:
        for line in record['stdout'].splitlines():
            f=line.split()
            if f and f[0]=='NVN_RESOLVER_DONE':done.append(f)
            if f and f[0] in ('NVN_RESOLVED','NVN_UNRESOLVED'):
                if len(f)!=(3 if f[0]=='NVN_RESOLVED' else 2) or f[1] not in allowed or f[1] in seen:raise ValueError()
                seen.add(f[1])
                if f[0]=='NVN_RESOLVED':
                    off=int(f[2])
                    if not (0<=off<2**32 and off%4==0):raise ValueError()
                    results[f[1]]=off
        if done!=[['NVN_RESOLVER_DONE',f'total={len(requested)}',f'resolved={len(results)}']] or seen!=allowed:raise ValueError()
    except (ValueError,AssertionError,KeyError):return {'status':'UNAVAILABLE','reason':'invalid or incomplete resolver receipt','resolved':{}}
    return {'status':'PASS','resolved':results,'unresolved':sorted(allowed-set(results))}


def donor_inventory(root,game_names):
    out={}
    for name,pin in PINS.items():
        repo=Path(root)/name
        try:
            def git(*args):return subprocess.check_output(['git','-C',str(repo),*args],stderr=subprocess.DEVNULL,text=True,timeout=20)
            revision=git('rev-parse','HEAD').strip()
            if revision!=pin or git('status','--porcelain','--untracked-files=no').strip():
                out[name]={'status':'UNVERIFIED','revision':revision};continue
            paths=[p for p in git('ls-files').splitlines() if p.startswith('runtime/') and p.endswith(('.cpp','.hpp','.h','.c'))]
            registrations={}
            for p in paths:
                src=(repo/p).read_text(errors='replace')
                for proc in re.findall(r'\bNX_HLE\s*\(\s*"(nvn[A-Z][A-Za-z0-9]+)"',src):
                    registrations.setdefault(proc,[]).append(p)
            out[name]={'status':'PINNED_SOURCE_INVENTORY','revision':revision,'runtime_files':len(paths),'registrations':len(registrations),'game_literal_matches':sorted(set(game_names)&registrations.keys()),'registration_files':registrations,'graphics_paths':[p for p in paths if '/nvn/' in p]}
        except (OSError,subprocess.SubprocessError):out[name]={'status':'UNAVAILABLE'}
    return out


def live_inventory(lines, donors):
    """Aggregate only observed real resolver returns/calls, not literal coverage.
    Aliases are reported by name at resolution and by first name at dispatch.
    Counts are lower bounds because the entry trace is sampled.
    """
    resolved={}; calls={}; invalid=0
    for line in lines:
        if not line.startswith(('NVN_LIVE_RESOLVE ','NVN_LIVE_CALL ')):continue
        f=dict(re.findall(r'(\w+)=([^\s]+)',line));name=f.get('name','')
        if not NAME.fullmatch(name):continue
        try:
            if line.startswith('NVN_LIVE_RESOLVE '):
                if f['valid'] not in ('0','1') or f['wrapped'] not in ('0','1'):raise ValueError()
                if f['valid']=='0':invalid+=1;continue
                off=int(f['offset'],16);real=int(f['original'],16)
                if off<0 or off>=2**32 or off%4 or real<off:raise ValueError()
                row=resolved.setdefault(name,{'offsets':set(),'wrapped':False,'returns':0})
                row['offsets'].add(off);row['wrapped']|=f['wrapped']=='1';row['returns']+=1
            else:
                n=int(f['calls']);pc=int(f['pc'],16)
                if n<=0:raise ValueError()
                row=calls.setdefault(name,{})
                row[pc]=max(row.get(pc,0),n)
        except (KeyError,ValueError):invalid+=1
    out=[]
    for name in sorted(set(resolved)|set(calls)):
        row=resolved.get(name,{'offsets':set(),'wrapped':False,'returns':0})
        files={key:donor.get('registration_files',{}).get(name,[]) for key,donor in donors.items() if donor.get('status')=='PINNED_SOURCE_INVENTORY'}
        out.append({'name':name,'offsets':sorted(row['offsets']),'wrapped':row['wrapped'],'returns':row['returns'],'logged_call_lower_bound':sum(calls.get(name,{}).values()),'donor_files':files})
    return {'scope':'actual resolver returns and sampled entry calls; names do not prove ABI compatibility','resolved_names':len(resolved),'called_names':len(calls),'invalid_rows':invalid,'functions':out}


def queue_lineage(lines):
    """Liga KickoffPb à pilha síncrona observada no executor da mesma thread."""
    scopes, kickoffs = {}, []
    for line in lines:
        kind, sep, fields = line.partition(' ')
        if not sep or kind not in {'NVN_QUEUE_ENTER', 'NVN_QUEUE_KICKOFF', 'NVN_QUEUE_RETURN'}:
            continue
        data = dict(item.split('=',1) for item in fields.split() if '=' in item)
        try:
            token = int(data['scope'])
            key = (data['thread'], data['queue'], data['api'])
        except (KeyError, ValueError):
            continue
        if kind=='NVN_QUEUE_ENTER':
            if token and token not in scopes:
                scopes[token]={'identity':key,'returned':False,'valid':True}
        elif kind=='NVN_QUEUE_RETURN':
            record=scopes.get(token)
            if record:
                record['valid'] &= record['identity']==key and not record['returned']
                record['returned']=True
        else:
            record=scopes.get(token)
            linked=bool(record and record['identity']==key and
                        record['valid'] and not record['returned'])
            kickoffs.append({**data,'scope':token,
                'lineage':'SYNCHRONOUS_NATIVE_API' if linked else 'UNOBSERVED_SCOPE'})
    return {'kickoffs':kickoffs,'scopes':scopes}


def draw_workloads(lines, references):
    """Extrai listas e vincula submissões pelo digest do vetor de handles.

    references contém (handle, geração) da mesma execução. Os hashes dos
    snapshots registram identidade, sem carregar os bytes do jogo.
    """
    if len(references) > 16 or len(set(references)) != len(references):
        raise ValueError('Seleção de workloads inválida')
    workloads = {key: {'handle': key[0], 'generation': key[1], 'operations': []}
                 for key in references}
    generations = {}
    by_digest = {}
    live_generations = {}
    for handle, generation in workloads:
        live_generations[handle] = None
        if generation in generations:
            raise ValueError('Geração de lista ambígua')
        generations[generation] = workloads[(handle, generation)]
        digest = hashlib.sha256(handle.to_bytes(8, 'little')).hexdigest()
        by_digest.setdefault(digest, []).append(workloads[(handle, generation)])
    active_submit = None
    queues = {}
    for line in lines:
        kind, _, fields = line.partition(' ')
        if kind not in {'NVN_HOST_COMMAND_LIST', 'NVN_HOST_COMMAND_OP',
                        'NVN_HOST_PAYLOAD', 'NVN_HOST_COMMAND_SUBMIT'}:
            continue
        data = {}
        for name, value in re.findall(r'(\w+)=([^\s]*)', fields):
            data.setdefault(name, value)
        if kind in {'NVN_HOST_COMMAND_LIST', 'NVN_HOST_COMMAND_OP'}:
            key = (int(data['handle'],16), int(data['generation']))
            if kind == 'NVN_HOST_COMMAND_LIST' and key[0] in live_generations:
                live_generations[key[0]] = key[1]
            row = workloads.get(key)
            if row is None:
                continue
            if kind == 'NVN_HOST_COMMAND_LIST':
                if 'command_buffer' in row:
                    raise ValueError('Geração repetida')
                row.update(command_buffer=int(data['cb'],16), count=int(data['commands']),
                           capture_complete=data['capture_complete']=='1')
            else:
                index = int(data['index'])
                if index != len(row['operations']) or index >= 16384:
                    raise ValueError('Ordem ou limite de operações inválido')
                args = data['args'].strip(',').split(',')
                if len(args) != 8:
                    raise ValueError('Registro de argumentos inválido')
                row['operations'].append({'index': index, 'name': data['name'],
                          'decoded': data['decoded']=='1' and data['read_failed']=='0',
                          'args': [int(value,16) for value in args], 'snapshots': []})
        elif kind == 'NVN_HOST_PAYLOAD':
            payload_size = int(data['bytes'])
            digest = data.get('sha256')
            if digest is None:
                payload = bytes.fromhex(data['hex'])
                if len(payload) != payload_size:
                    raise ValueError('Tamanho do snapshot divergente')
                digest = hashlib.sha256(payload).hexdigest()
            if not re.fullmatch(r'[0-9a-f]{64}', digest):
                raise ValueError('Digest de snapshot inválido')
            if data['scope'] == 'list':
                row = generations.get(int(data['key'],16))
                if row is not None:
                    index = int(data['index'])
                    snapshots = row['operations'][index]['snapshots']
                    if len(snapshots) >= 64:
                        raise ValueError('Limite de snapshots excedido')
                    snapshots.append({'argument': int(data['arg']), 'bytes': payload_size,
                                      'sha256': digest})
            elif data['scope'] == 'submit':
                active_submit = (int(data['key'],16), digest) if payload_size==8 else None
        elif active_submit is not None:
            ordinal, digest = active_submit
            active_submit = None
            queue = int(data['queue'],16)
            prefix = queues.setdefault(queue, [])
            candidates = [row for row in by_digest.get(digest, [])
                          if live_generations[row['handle']] == row['generation']]
            if len(candidates)==1 and data['handles']=='1' and data['known']=='1':
                row = candidates[0]
                if 'command_buffer' in row and int(data['commands']) == row['count']:
                    if 'submit' in row:
                        raise ValueError('Múltiplas submissões da lista selecionada')
                    row['submit'] = {'ordinal': ordinal, 'queue': queue,
                                     'handles_sha256': digest, 'draws': int(data['draws']),
                                     'prior_observed_single_handle_submits': prefix.copy()}
            if len(prefix) < 4096:
                prefix.append(ordinal)
    for row in workloads.values():
        row['operation_receipt_complete'] = (
            row.get('capture_complete',False) and len(row['operations'])==row.get('count')
            and all(op['decoded'] for op in row['operations']))
    return list(workloads.values())
