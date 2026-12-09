"""Recover only new blocked pushbuffers and observed shader misses, locally.
No credentials, source payload or proprietary code embedded in text reports.
"""
import hashlib
import json
import re
import struct
from collections import defaultdict
from pathlib import Path

CAPTURE=re.compile(r'^MAXWELL_RESOURCE_CAPTURE label=([a-z0-9-]+) va=([0-9]+) sha256=([0-9a-f]{64}) bytes=([0-9]+)$')
MISS=re.compile(r'^MAXWELL_SHADER_PROFILE_MISS vs=([0-9a-f]{64}) fs=([0-9a-f]{64}) ')
BATCH_CAPTURE_LIMIT=160*1024**2
DMA_ALIAS_STREAM='8c57990ccb2e8efabc2d960c58e7a7504cc2234bce6bea8613b1504140aa4c6e'
DMA_ALIAS_RECEIPT=re.compile(
    r'^MAXWELL_PARTIAL_DMA_COMMIT stream=([0-9a-f]{64}) dst=([0-9a-f]+) '
    r'row_bytes=(\d+) rows=(\d+) span=(\d+) fence=(\d+:\d+) '
    r'expected_sha256=([0-9a-f]{64}) guest_commit=1$')


def verify_dma_alias_fixture(experiment):
    if type(experiment.get('returncode')) is not int or experiment['returncode']!=0 or experiment.get('timeout'):
        raise ValueError('fixture DMA não concluiu com exit 0')

    def unique_object(items):
        result={}
        for key,value in items:
            if key in result:
                raise ValueError('chave duplicada no recibo da fixture DMA')
            result[key]=value
        return result

    output=json.loads(experiment['stdout'],object_pairs_hook=unique_object)
    flags=('source_read_write_faults','rollback','unmap_reversal','shared_heap_backing')
    if (not isinstance(output,dict) or output.get('status')!='PASS' or
            type(output.get('checks')) is not int or output['checks']<905 or
            output.get('strategy')!='MODELED_EXCLUSIVE_ACCESS_EQUIVALENT' or
            any(output.get(flag) is not True for flag in flags)):
        raise ValueError('recibo de alias/rollback da fixture DMA inválido')

    # Oracle independente para o footprint de 64 x 4 da fixture antiga.
    source=bytes((y*17+x)&255 for y in range(16) for x in range(128))
    tiled=bytearray([0xa5])*512
    sectors=((0,32,256,288),(16,48,272,304),(64,96,320,352),(80,112,336,368))
    for row,offsets in enumerate(sectors):
        for column,offset in enumerate(offsets):
            start=row*64+column*16
            tiled[offset:offset+16]=source[start:start+16]
    digest=hashlib.sha256(tiled).hexdigest()
    matching=[]
    for line in experiment['stderr'].splitlines():
        if not line.startswith('MAXWELL_PARTIAL_DMA_COMMIT '):
            continue
        match=DMA_ALIAS_RECEIPT.fullmatch(line)
        if not match:
            raise ValueError('linha de commit da fixture DMA inválida')
        if match[1]==DMA_ALIAS_STREAM:
            matching.append(match.groups())
    if matching!=[(DMA_ALIAS_STREAM,'400020800','64','4','512','48:17',digest)]:
        raise ValueError('commit canônico da fixture DMA ausente, ambíguo ou divergente')
    return {'stream_sha256':DMA_ALIAS_STREAM,'expected_sha256':digest,'fence':'48:17',
            'returncode':0,'scope':'isolated_android_fixture'}


def frontier_records(log):
    """Return the last actual shader miss and only its associated small probes.

    Explicit BEGIN markers isolate new runs; older logs use the matching
    vertex receipt as the boundary. Never substitute a CBUF from another draw.
    """
    block=[]; last=None
    for line in log.splitlines():
        if line.startswith('MAXWELL_FRONTIER_BEGIN '):
            block=[]
        m=CAPTURE.fullmatch(line)
        if m:
            label,va,sha,size=m.groups(); size=int(size)
            if label=='draw-vertexb':block=[]
            if (label in ('draw-vertexb','draw-fragment') or re.fullmatch(r'cb-prefix-[04]-[0-9]+',label)) and len(va)<=20 and 0<size<=4096:
                block.append((label,va,sha,size))
                if len(block)>64:block=block[-64:]
        m=MISS.match(line)
        if m:
            vs,fs=m.groups(); by_label={row[0]:row for row in block}
            if (by_label.get('draw-vertexb',(None,None,None))[2]==vs and by_label.get('draw-fragment',(None,None,None))[2]==fs and
                    all(row==by_label[row[0]] for row in block)):
                last=(line,list(by_label.values()))
            else:last=(line,[])
            block=[]
    return last


def selected(log):
    records={};misses=set()
    for line in log.splitlines():
        m=CAPTURE.fullmatch(line)
        if m:
            label,va,sha,size=m.groups();size=int(size)
            limit=BATCH_CAPTURE_LIMIT if label=='kickoff-batch' else 2*1024**2+(0x880 if label=="nvn-shader-stage" else 0)
            if len(va)<=20 and 0<size<=limit and len(label)<=40:
                records[label,va,sha]=(label,va,sha,size)
        m=MISS.match(line)
        if m:misses.update(m.groups())
    original=[r for r in records.values() if r[0] in ('blocked-pushbuffer','blocked-channel-state','blocked-gpfifo-entries') or
            (r[0] in ('draw-vertexb','draw-fragment') and r[2] in misses)][:32]
    stages=[];total=0
    for r in records.values():
        if r[0]=="nvn-shader-stage" and len(stages)<64 and total+r[3]<=16*1024**2:
            stages.append(r);total+=r[3]
    frontier=frontier_records(log)
    # Prioritize the actual last miss including its CBUF1 prefixes; bounded to
    # 64 small records. Dedup by full receipt, not VA (which may be recycled).
    # UI profile rejection occurs before MAXWELL_SHADER_PROFILE_MISS.
    # Select the exact stage receipts of the terminal unsupported draw, not
    # an earlier shader or an arbitrary probe with the same GPU address.
    ui=[]
    stops=[line for line in log.splitlines() if line.startswith('WORKER_IPC_BLOCKED ') or line.startswith('MAIN_IPC_BLOCKED ')]
    if stops and 'par de shader sem perfil de UI' in stops[-1]:
        for stage,va,n,h in re.findall(r'\bshader([15])=([0-9a-f]+):[0-9a-f]+:[0-9a-f]+:([0-9a-f]+):([0-9a-f]{64})\b',stops[-1]):
            size=int(n,16)
            if 80<=size<=0x4000:
                label='shader-'+stage; address=str(int(va,16))
                ui.append(records.get((label,address,h),(label,address,h,size)))
    rows=[r for r in records.values() if r[0]=='kickoff-batch'][:1]+ui+original+(frontier[1] if frontier else [])+stages
    return list(dict.fromkeys(rows))


def inventory(raw):
    # Original concatenated GPFIFO words; packet framing can cross entries.
    if len(raw)%4 or len(raw)>0x80000*4:raise ValueError('invalid pushbuffer size')
    words=struct.unpack('<'+'I'*(len(raw)//4),raw)
    methods=defaultdict(lambda:[0,None,None])
    pending=0;kind=0;sub=0;method=0
    rectangle_sequence=[];rectangle_count=0
    zcull_sequence=[];zcull_count=0
    def emit(sub,method,value):
        nonlocal rectangle_count,zcull_count
        if sub==0 and method in (0xbe,0xbf,0xdb,0xdc,0x1f8,0x1f9,0x1fa,0x1fb,0x1fc,0x1fd,0x4b2,0x519,0x540,0x54c,0x564,0x656):
            zcull_count+=1
            if len(zcull_sequence)<256:zcull_sequence.append([hex(method),hex(value)])
        if sub==3 and (0x80<=method<=0x89 or method in (0x9b,0xa0,0xa1,0xa2,0xa3,0xa4,0xa7,0xab,0xae,0xb5,0xb7,0xba,0x150,0x160,0x161,0x180,0x181,0x182,0x183)):
            rectangle_count+=1
            if len(rectangle_sequence)<128:rectangle_sequence.append([hex(method),hex(value)])
        row=methods[sub,method];row[0]+=1
        if row[1] is None:row[1]=value
        row[2]=value
    for word in words:
        if pending:
            emit(sub,method,word);pending-=1
            if kind in (1,5):method+=1
            if kind==5:kind=3
            continue
        if not word:continue
        kind=word>>29;field=(word>>16)&0x1fff;sub=(word>>13)&7;method=word&0x1fff
        if kind==4:emit(sub,method,field);continue
        if kind not in (1,3,5):raise ValueError('unknown packet type')
        if method+(max(0,field-1) if kind==1 else int(kind==5 and field>1))>0x1fff:raise ValueError('method out of range')
        pending=field
    if pending:raise ValueError('truncated packet')
    return {'words':len(words),'methods':sum(x[0] for x in methods.values()),'unique_methods':len(methods),
            'inventory':[{ 'subchannel':key[0],'method':hex(key[1]),'count':row[0],
                           'first':hex(row[1]),'last':hex(row[2])} for key,row in sorted(methods.items())[:2048]],
            'rectangle_sequence':rectangle_sequence,'rectangle_sequence_truncated':rectangle_count>128,
            'zcull_sequence':zcull_sequence,'zcull_sequence_truncated':zcull_count>256,
            'truncated':len(methods)>2048,'scope':'raw packet methods, inherited classes and MME expansions not inferred'}


def collect(log, serial, remote, out, attempt, command):
    result=[]
    folder=Path(out)/'private-captures'/attempt
    for label,va,sha,size in selected(log):
        name=f'{label}-{va}-{sha}.bin'
        folder.mkdir(mode=0o700,parents=True,exist_ok=True)
        path=folder/name
        r=command(['adb','-s',serial,'pull',remote+'/'+name,path],Path(out)/'android'/f'{attempt}-capture-{name}.json',timeout=30)
        valid=(not r.get('timeout') and r.get('returncode')==0 and path.is_file() and path.stat().st_size==size)
        if valid:
            with path.open('rb') as stream:
                valid=hashlib.file_digest(stream,'sha256').hexdigest()==sha
        if not valid:path.unlink(missing_ok=True)
        else:path.chmod(0o600)
        receipt={'label':label,'sha256':sha,'bytes':size,'status':'VERIFIED' if valid else 'UNAVAILABLE',
                 'path':str(path.relative_to(out)) if valid else None}
        if valid and label=='blocked-pushbuffer':
            try:receipt['packet_inventory']=inventory(path.read_bytes())
            except ValueError as error:receipt['inventory_error']=str(error)
        if valid and label=='blocked-channel-state':
            try:
                obj=json.loads(path.read_bytes())
                if obj.get('schema')!=1 or obj.get('initial_profile')!=1 or len(obj['classes'])!=8:
                    raise ValueError('invalid channel-state schema')
                if not re.fullmatch(r'[0-9a-f]{64}',obj['batch_sha256']):raise ValueError('invalid batch hash')
                receipt['channel_state_summary']={'batch_sha256':obj['batch_sha256'],'fd':obj['fd'],'fence':obj['fence'],
                    'registers':len(obj['registers']),'shadow':len(obj['shadow']),'mme_code_words':len(obj['mme_code']),
                    'mme_entries':len(obj['mme_start']),'initial_profile':obj['initial_profile']}
            except (ValueError,TypeError,KeyError,AttributeError) as error:receipt['state_error']=str(error)
        if valid and label=="nvn-shader-stage":
            try:
                from nvn_shader_stage import extract
                receipt["nvn_stage"]=extract(path,folder/"nvn-stages")
            except (ValueError,OSError) as error:receipt["stage_error"]=str(error)
        result.append(receipt)
    batches={r['sha256'] for r in result if r['label']=='blocked-pushbuffer' and r['status']=='VERIFIED'}
    for r in result:
        if 'channel_state_summary' in r:r['paired_batch_verified']=r['channel_state_summary']['batch_sha256'] in batches
    return result


def audit_previous(run_dir):
    root=Path(run_dir).resolve()
    captures=(root/'private-captures').resolve()
    result=[]
    try:
        records=json.loads((root/'summary.json').read_text()).get('gpu_frontier_captures',[])
        if not isinstance(records,list):raise ValueError('invalid receipts')
    except (OSError,ValueError,TypeError,AttributeError) as error:
        return [{'status':'UNAVAILABLE','reason':str(error)}]
    for receipt in records[:32]:
        if not isinstance(receipt,dict) or receipt.get('label')!='blocked-pushbuffer':continue
        row={'sha256':receipt.get('sha256'),'status':'UNAVAILABLE'}
        try:
            if receipt.get('status')!='VERIFIED':raise ValueError('capture not verified')
            path=(root/receipt['path']).resolve()
            if not captures.is_relative_to(root) or not path.is_relative_to(captures):raise ValueError('capture outside private directory')
            size=receipt['bytes']
            if not isinstance(size,int) or not 0<size<=0x80000*4 or path.stat().st_size!=size:raise ValueError('size mismatch')
            raw=path.read_bytes()
            if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=receipt['sha256']:raise ValueError('hash mismatch')
            row.update(status='VERIFIED',packet_inventory=inventory(raw))
        except (OSError,ValueError,TypeError,KeyError) as error:row['reason']=str(error)
        result.append(row)
    return result or [{'status':'UNAVAILABLE','reason':'no blocked pushbuffer receipt'}]
