"""Split authenticated NVN stage capture for the Persona shader harness.
Control is reconstructed from observed fields, not an original full dump.
No translation or cache admission is implied by extraction.
"""
import hashlib
import struct
from pathlib import Path

CONTROL_SIZE=0x880

def split(raw):
    if not CONTROL_SIZE<len(raw)<=CONTROL_SIZE+2*1024**2:
        raise ValueError('stage size')
    ctrl,code=raw[:CONTROL_SIZE],raw[CONTROL_SIZE:]
    if struct.unpack_from('<I',ctrl)[0]!=0x98761234:
        raise ValueError('control magic')
    program,constant,offset,size,start=struct.unpack_from('<5I',ctrl,0x6f8)
    if size!=len(code) or not 0<program<=size-start or start>=size or offset>size or constant>size-offset:
        raise ValueError('control bounds')
    return ctrl,code

def bn_vn_graphics_stage(data):
    """Recupera o único estágio gráfico do envelope BNVN observado no NS4."""
    if len(data) < 0x60 or data[:4] != b'BNVN' or len(data) > 2*1024**2:
        raise ValueError('BNVN header')
    name_floor, table = struct.unpack_from('<2I', data, 0x54)
    if not 0x60 <= table <= name_floor <= len(data) or table+16+CONTROL_SIZE > name_floor:
        raise ValueError('BNVN offsets')
    ctrl = data[table+16:table+16+CONTROL_SIZE]
    if ctrl[:4] != b'\x34\x12\x76\x98':
        raise ValueError('BNVN control table')
    program, _, _, size, start = struct.unpack_from('<5I',ctrl,0x6f8)
    if start != 0x30 or program < 0x50:
        raise ValueError('BNVN envelope sem SPH gráfico reconhecido')
    marker = b'\x78\x56\x34\x12'+bytes(0x2c)
    candidates = []
    for offset in range((table+16+CONTROL_SIZE+7)&~7, name_floor-size+1, 8):
        if data[offset:offset+0x30] != marker:
            continue
        code = data[offset:offset+size]
        try:
            split(ctrl+code)
        except ValueError:
            continue
        stage = (struct.unpack_from('<I',code,start)[0]>>10)&15
        if stage in (1,5):
            candidates.append((ctrl,code,'vertex' if stage==1 else 'fragment'))
    if len(candidates) != 1:
        raise ValueError('BNVN code pair absent or ambiguous')
    return candidates[0]

def program_digest(ctrl, code):
    """Identidade do programa a partir do SPH, sem o envelope ou padding."""
    split(ctrl+code)
    size, _, _, _, entry = struct.unpack_from('<5I',ctrl,0x6f8)
    return hashlib.sha256(code[entry:entry+size]).hexdigest()


def extract(path,folder):
    ctrl,code=split(Path(path).read_bytes())
    identity=hashlib.sha256(ctrl+code).hexdigest()
    folder=Path(folder);folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    for prefix,raw in [('ctrl',ctrl),('code',code)]:
        dest=folder/f'{prefix}_{identity}.bin';dest.write_bytes(raw);dest.chmod(0o600)
    return {'identity':identity,'donor_shader_key':hashlib.sha1(code).hexdigest()[:16],'code_sha256':hashlib.sha256(code).hexdigest(),'program_sha256':program_digest(ctrl,code),'code_bytes':len(code),'control':'reconstructed_fields_only','code_file':f'nvn-stages/code_{identity}.bin','control_file':f'nvn-stages/ctrl_{identity}.bin','translation':'NOT_RUN'}


def translation_identity(ctrl, code, *, stage, translator_sha256, target, state):
    """A chave inclui estado de tradução e perfil do driver escolhido pelo produtor."""
    import json
    split(ctrl+code)
    if stage not in {'vertex','fragment','compute'} or target not in {
        'vulkan1.1', 'vulkan1.1spv1.4', 'vulkan1.2'
    }:
        raise ValueError('translation stage or target')
    if len(translator_sha256)!=64 or any(c not in '0123456789abcdef' for c in translator_sha256):
        raise ValueError('translator identity')
    if not isinstance(state,dict) or not state:
        raise ValueError('translation configuration')
    key = {
        'schema':'ns4-nvn-spirv/1', 'stage':stage, 'target':target,
        'entry':struct.unpack_from('<I',ctrl,0x708)[0],
        'translator_sha256':translator_sha256, 'state':state,
        'code_sha256':hashlib.sha256(code).hexdigest(),
        'control_sha256':hashlib.sha256(ctrl).hexdigest(),
    }
    return hashlib.sha256(json.dumps(key,sort_keys=True,separators=(',',':')).encode()).hexdigest(),key


def load_translation(folder, ctrl, code, **profile):
    import json
    identity, fields = translation_identity(ctrl,code,**profile)
    folder = Path(folder)
    manifest = folder/f'{identity}.json'
    if not manifest.is_file():
        return None
    receipt = json.loads(manifest.read_text())
    if not isinstance(receipt,dict) or receipt.get('identity')!=fields:
        raise ValueError('SPIR-V cache identity mismatch')
    module = folder/f'{identity}.spv'
    if not 20 <= module.stat().st_size <= 16*1024**2:
        raise ValueError('SPIR-V cache size')
    binary = module.read_bytes()
    if hashlib.sha256(binary).hexdigest()!=receipt.get('module_sha256'):
        raise ValueError('SPIR-V cache checksum mismatch')
    return module


def store_translation(folder, ctrl, code, module, *, validator='spirv-val', **profile):
    import json
    import os
    import subprocess
    import tempfile
    identity, fields = translation_identity(ctrl,code,**profile)
    folder = Path(folder)
    folder.mkdir(parents=True,mode=0o700,exist_ok=True)
    module = Path(module)
    if not 20 <= module.stat().st_size <= 16*1024**2:
        raise ValueError('SPIR-V cache size')
    binary = module.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    previous = load_translation(folder,ctrl,code,**profile)
    if previous is not None:
        if hashlib.sha256(previous.read_bytes()).hexdigest()!=digest:
            raise ValueError('translation identity already has different output')
        return previous
    # Valida as mesmas sequências de bytes que serão publicadas.
    with tempfile.NamedTemporaryFile(dir=folder) as tmp:
        tmp.write(binary)
        tmp.flush()
        subprocess.run([validator,'--target-env',profile['target'],tmp.name],check=True,timeout=30)
    def publish(suffix, content):
        with tempfile.NamedTemporaryFile(dir=folder,delete=False) as f:
            path = Path(f.name)
            f.write(content)
        try:
            os.link(path,folder/f'{identity}.{suffix}')
        except FileExistsError:
            if (folder/f'{identity}.{suffix}').read_bytes()!=content:
                raise ValueError('concurrent translation output differs')
        finally:
            path.unlink()
    publish('spv',binary)
    publish('json',(json.dumps({'identity':fields,'module_sha256':digest},sort_keys=True)+'\n').encode())
    return load_translation(folder,ctrl,code,**profile)


def bound_graphics_stage(folder, ctrl, code, **profile):
    """Carrega uma variante autenticada e confere a interface gráfica declarada."""
    import subprocess
    module=load_translation(folder,ctrl,code,**profile)
    if module is None:
        return None
    stage=profile.get('stage')
    execution_model={'vertex':0,'fragment':4}.get(stage)
    _,_,_,_,entry=struct.unpack_from('<5I',ctrl,0x6f8)
    if execution_model is None or entry+4>len(code):
        raise ValueError('graphics stage or SPH range')
    sph=(struct.unpack_from('<I',code,entry)[0]>>10)&15
    if sph!={'vertex':1,'fragment':5}[stage]:
        raise ValueError('original stage mismatch')
    raw=module.read_bytes()
    if len(raw)<20 or len(raw)%4:
        raise ValueError('SPIR-V layout')
    words=struct.unpack(f'<{len(raw)//4}I',raw)
    if words[0]!=0x07230203 or words[1]>0x10300:
        raise ValueError('SPIR-V exceeds core Vulkan 1.1')
    decorations={}
    entries=[]
    pos=5
    while pos<len(words):
        count,opcode=words[pos]>>16,words[pos]&0xffff
        if not count or count>len(words)-pos:
            raise ValueError('SPIR-V instruction range')
        op=words[pos:pos+count]
        if opcode==15 and count>=4:
            entries.append((op[1],struct.pack(f'<{count-3}I',*op[3:]).split(b'\0',1)[0]))
        if opcode==71 and count==4 and op[2] in (33,34):
            decorations.setdefault(op[1],{})[op[2]]=op[3]
        pos+=count
    if entries!=[(execution_model,b'main')]:
        raise ValueError('SPIR-V entry mismatch')
    subprocess.run(['spirv-val','--target-env','vulkan1.1',str(module)],check=True,timeout=30)
    return {'module':module,'sha256':hashlib.sha256(raw).hexdigest(),
            'declared_bindings':sorted((d[34],d[33]) for d in decorations.values() if 33 in d and 34 in d)}
