#!/usr/bin/env python3
"""Prepare only the two authenticated straight-line Maxwell programs of 8086.
Requires local translation ZIP and SPIRV-Tools; no game boot or generated guest data.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zipfile

from register_shader_pair import register, original_shaders, inspect_spirv

ORIGINAL = {
    'vertex': 'c9660d471073c4100ed36acecde53b0b1e428571222dc8475b881958fd5010e4',
    'fragment': '74aedbd71402661a680fcd0e8e97afe55e74100234585ae997e0614730969b7a',
}
TRANSLATED = {
    'vertex': '554536a0289ad4fc3c183ae48524d512a1c6b283756cdc1cfca543c32871f7b4',
    'fragment': 'd991d3182ea66b8102e82ae78b8901ecb7391c3c26eced4068bac317f8d02e6b',
}
LAYOUT = 's12-a0_38400000_o0'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def straight_line(code, stage):
    """Focal audit, not a general SASS decoder. Reject every unrecognized opcode.
    0x50-byte SPH, scheduling word every 0x20 from +0x50; three instructions.
    For the authenticated windows: ALD/AST, FMUL_C, FFMA_CR, MOV_C and EXIT.
    All constant buffer instruction operands use slot 8 (bits 34..38).
    No BRX, CALL, branch or c[1] use before unconditional EXIT.
    """
    if len(code) != 4048 or sha(code) != ORIGINAL[stage]:
        raise ValueError(f'{stage}: janela Maxwell não autenticada')
    counts = {}
    for off in range(0x58, len(code)-7, 8):
        if (off-0x50) % 0x20 == 0:
            continue
        w, = struct.unpack_from('<Q', code, off)
        if w == 0xe30000000007000f:
            if off != {'vertex':0x158,'fragment':0x80}[stage]:
                raise ValueError('EXIT fora da posição observada')
            return {'exit':hex(off), 'instructions':counts, 'cbuf1':'not_used_by_this_exact_program'}
        hi=w>>48
        if hi & 0xfff8 == 0xefd8:
            name='ALD'
        elif hi & 0xfff8 == 0xeff0:
            name='AST'
        elif hi & 0xfff8 == 0x4c68:
            name='FMUL_C'
        elif hi & 0xff80 == 0x4980:
            name='FFMA_CR'
        elif hi & 0xfff8 == 0x4c98:
            name='MOV_C'
        else:
            raise ValueError(f'{stage}: opcode não auditado {hi:#x} em {off:#x}')
        if name in {'FMUL_C','FFMA_CR','MOV_C'} and (w>>34)&31 != 8:
            raise ValueError(f'{stage}: CBUF diferente de 8 em {off:#x}')
        counts[name]=counts.get(name,0)+1
    raise ValueError(f'{stage}: EXIT incondicional ausente')


def instructions(blob):
    if len(blob)%4 or len(blob)<20:
        raise ValueError('SPIR-V truncado')
    words=list(struct.unpack('<'+'I'*(len(blob)//4),blob))
    if words[0]!=0x07230203 or words[1]!=0x00010300 or words[4]!=0:
        raise ValueError('SPIR-V não é a versão 1.3 observada')
    ops=[]
    i=5
    while i<len(words):
        n,op=words[i]>>16,words[i]&0xffff
        if not n or i+n>len(words):
            raise ValueError('instrução truncada')
        ops.append((op,words[i+1:i+n]));i+=n
    return words[:5],ops


def encode(header,ops):
    words=list(header)
    for op,args in ops:
        words.append(((len(args)+1)<<16)|op);words.extend(args)
    return struct.pack('<'+'I'*len(words),*words)


def adapt(blob,stage):
    # Hash pins the complete translated module, including the IDs inspected.
    # Never apply the following instruction edit to an arbitrary module.
    if sha(blob)!=TRANSLATED[stage]:
        raise ValueError(f'{stage}: SPIR-V não é o módulo exato do probe enviado')
    h,ops=instructions(blob)
    # support_buffer id 13 has only OpName, two OpDecorate and OpVariable.
    # Remove those declarations; the struct/types can remain unused.
    removed=[];out=[]
    for op,a in ops:
        if ((op in (5,71) and a[0]==13) or (op==59 and a[1]==13)):
            removed.append((op,a));continue
        out.append((op,a))
    if sorted(op for op,_ in removed)!=[5,59,71,71]:
        raise ValueError('declarações do support_buffer divergentes')
    if stage=='vertex':
        # Existing pointers to gl_PerVertex.Position.w and .z, respectively.
        if (65,[44,64,29,47,53]) not in out or (65,[44,83,29,47,51]) not in out:
            raise ValueError('ponteiros de posição divergentes')
        if h[3]!=134 or sum(op==54 for op,a in out)!=1 or sum(op==253 for op,a in out)!=1:
            raise ValueError('fluxo VertexB divergente')
        # z_vk = 0.5*z_maxwell + 0.5*w, same convention as 11AF.
        # Add constant before function; loads/mul/add/store before return.
        fixed=[]
        for op,a in out:
            if op==54: fixed.append((43,[4,134,0x3f000000]))
            if op==253:
                fixed.extend([(61,[4,135,83]),(61,[4,136,64]),
                              (133,[4,137,135,134]),(133,[4,138,136,134]),
                              (129,[4,139,137,138]),(62,[83,139])])
            fixed.append((op,a))
        h[3]=140;out=fixed
    result=encode(h,out)
    bindings=inspect_spirv(result,'vertexb' if stage=='vertex' else 'fragment')
    expected=[(0,9 if stage=='vertex' else 27)]
    if bindings!=expected:
        raise ValueError(f'{stage}: recursos divergentes: {bindings}')
    return result


def prepare(root,translation,out):
    root=Path(root).resolve(); out=Path(out).resolve()
    capture=root/'private/shader8086/capture8086.manifest.json'
    originals=original_shaders(capture)
    if tuple(originals)!=(ORIGINAL['vertex'],ORIGINAL['fragment']):
        raise ValueError('captura não corresponde ao par 8086')
    items=json.loads(capture.read_text())['shaders']
    source={('vertex' if row['stage']=='vertexb' else row['stage']):capture.parent/row['filename'] for row in items}
    proof={stage:straight_line(source[stage].read_bytes(),stage) for stage in ORIGINAL}
    with zipfile.ZipFile(translation) as z, tempfile.TemporaryDirectory(prefix='ns4-8086-') as tmp:
        tmp=Path(tmp); paths={}
        for stage in ORIGINAL:
            name=f'8086-{stage}.trim.spv'
            if z.getinfo(name).file_size>65536:
                raise ValueError('módulo fora do limite')
            blob=z.read(name)
            path=tmp/(stage+'.spv');path.write_bytes(adapt(blob,stage))
            # real spirv-val is called by register before publication.
            paths[stage]=path
        result=register(capture,out,LAYOUT,paths['vertex'],paths['fragment'])
    print('AUDITORIA MAXWELL:',json.dumps(proof,indent=2))
    print('CACHE 8086:',json.dumps(result,indent=2))
    print('VertexB: clip Z corrigido; CBUF8 bindings 9/27, sem textura.')
    return result


def report(run):
    run=Path(run)
    # Prefer actual guest evidence even if historical oracle fails afterwards.
    summary=run/'summary.json'
    if summary.is_file():
        d=json.loads(summary.read_text());print('RUNNER:',d.get('status'),d.get('failure_stage'),d.get('error'))
    paths=sorted((run/'android').glob('*-stdout.json'))
    if not paths:
        print('Sem stdout guest; consulte o estágio do runner acima.')
    for path in paths:
        doc=json.loads(path.read_text())
        try: row=json.loads(doc['stdout'])
        except (ValueError,KeyError,TypeError): continue
        retires=row.get('gpu_retirements',[]); packets=row.get('ipc_packets',[])
        print(path.name,'blocker=',row.get('blocker'),'fault=',row.get('fault'),'pc=',row.get('stop_pc'),'packets=',len(packets))
        for batch in retires:
            if batch.get('draws'):
                index=batch.get('packet_index');pkt=packets[index] if isinstance(index,int) and index<len(packets) else {}
                print('DRAW_RETIREMENT',json.dumps({k:batch.get(k) for k in ('packet_index','fence_id','fence_before','fence_after','words','methods','sha256','draws')}), 'transport=',pkt.get('transport_result'),'reply=',bool(pkt.get('response')))
        detail=row.get('gpu_submission_detail','')
        if detail: print('FRONTEIRA:',detail)
        err=path.with_name(path.name.replace('-stdout.json','-stderr.json'))
        if err.is_file():
            for line in json.loads(err.read_text()).get('stdout','').splitlines():
                if line.startswith(('MAXWELL_VK_','MAXWELL_SHADER_CACHE_HIT')):print(line)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=Path.cwd())
    p.add_argument('--translation',type=Path)
    p.add_argument('--out',type=Path)
    p.add_argument('--report',type=Path)
    a=p.parse_args()
    if a.report:
        report(a.report)
    else:
        if not a.translation or not a.out:p.error('--translation e --out são obrigatórios')
        prepare(a.root,a.translation,a.out)

if __name__=='__main__':
    try:main()
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError,zipfile.BadZipFile) as e:
        sys.exit('ERRO: '+str(e))
