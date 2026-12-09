#!/usr/bin/env python3
"""Registra traduções Ryubing no cache Vulkan NS4, verificando original + SPIR-V.

Não traduz shaders por conta própria. A versão oficial do harness P5R/Ryubing
exige o code.bin e uma seção ctrl.bin válida para o estado gráfico.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

HEADER = 'NS4_SHADER_PAIRS_V1'
INDEXED_PROFILES = {
    'indexed-atlas': {
        'lengths': (720, 208),
        'maxwell': (
            '41e22d5c3525b50ee83eb1d9fe741aae3b8e58513d5cb7d420a478619c43c497',
            '7b71627a554d6ccc486051ab35f27b1f2664f8dc0fadb7c09b47519f5b3ba69a',
        ),
        'spirv': (
            '5eaf1968e2c3ce97aefc13316b40ece472bb8fe6f0e5d5207d8d8814153da9b0',
            'fcc13ad7606c9926feb7e737f786a8fb07a56395b62ebc3ab3a42ec5a8d4ad34',
        ),
        'layout': 's8-a0_31e00000_o0-a1_11400001_o4',
        'resources': [[(0,2),(0,3)],[(2,128)]],
    },
    'indexed-static': {
        'lengths': (464, 336),
        'maxwell': (
            'fcf5c49fdd912b888fc24ab64a338efd004bf850d7e2526bc7d360e33b38d621',
            'dac5702b3e6a3527f8c19930421359d699b6c406b90baa475a8ae735d42cf8cd',
        ),
        'spirv': (
            '0c0f56c8f0126fa321ec0ca1ff0038a8cfa6c430b124aee07a01c1de3c1cbada',
            'b2ef396f499c3bc3c26c84391fbab20583df3f491da14b377540d5e1fd58e0d0',
        ),
        'layout': 's16-a0_38800000_o0-a1_38800001_o8',
        'resources': [[(0,3)],[(2,128)]],
    },
    'indexed-help': {
        'lengths': (336, 208),
        'maxwell': (
            '1c0c7c9d75056b061f36a91a4b7621ad97f4e7495f0a04ab9ddc7e549da8afeb',
            '81bb8a6c8cace1df9606637d9263630384163eb43ba9f95afc9cdb5e4e67138d',
        ),
        'spirv': (
            'd9e01aa71847489131771b4b3e4e3ddabf913881b5ff3850b35f2f4bf46784f0',
            '0f6f7e1c078d3b4c304e889c60f5e2e1449f4ce7581b0668a29d72c8407cf22e',
        ),
        'layout': 's16-a0_38800000_o0-a1_38800001_o8',
        'resources': [[(0,3)],[(2,128)]],
    },
    'indexed-packed-static': {
        'lengths': (464, 208),
        'maxwell': (
            'f7249af84e6f17571f59f9c68c44aec38abc9a77fbc0d68a0aeecd75455f430d',
            '7b71627a554d6ccc486051ab35f27b1f2664f8dc0fadb7c09b47519f5b3ba69a',
        ),
        'spirv': (
            '855ee38be40837511e1ce084877a01637768a19cdceed453f5410d2e2b48a8b6',
            'fcc13ad7606c9926feb7e737f786a8fb07a56395b62ebc3ab3a42ec5a8d4ad34',
        ),
        'layout': 's8-a0_31e00000_o0-a1_11400001_o4',
        'resources': [[(0,3)],[(2,128)]],
    },
    'indexed-packed-matrix': {
        'lengths': (656, 336),
        'maxwell': (
            'a53fa87233f05c5972767314a0edf70a27e98dffc621b051ea41fd5aec5ff3db',
            '6b0df1ded02acd24fb68f1180fd6a98132fbccda3f0d8d1dd6818bcfd36c6926',
        ),
        'spirv': (
            '5b9797f7acca7fe005037242d0006fa3ad07e92910239671c4f256a2c817d803',
            '1b3666d4b80d6e351dbab6e0ecd37e6e0c0fbdaf2ee0414837f0cc385bf0dc3a',
        ),
        'layout': 's8-a0_31e00000_o0-a1_11400001_o4',
        'resources': [[(0,3)],[(2,128)]],
    },
    'indexed-position-color-uv': {
        'lengths': (464, 272),
        'maxwell': (
            '42a666e0b5e128e7608cc6523131a77db1e1115d2ca54d5a71858e9cc2c9c4f2',
            '17b19a72c2158f223d5ac51bf4f5a57f3a1e974fcc534fb2802d132b21ef161e',
        ),
        'spirv': (
            'e09360d1a8eab20c7af09465318f4ef9091b2d4ac5aca2caa3dbf665bbef7200',
            'a770965b06010fbe4673e871fb696d2262588230168effb6aa5fcb3ce9660689',
        ),
        'layout': 's20-a0_38800000_o0-a1_11400001_o8-a2_38800002_o12',
        'resources': [[(0,3)],[(2,128)]],
    },
    'indexed-scaled': {
        'lengths': (464, 208),
        'maxwell': (
            '13572c8c333d77bc1284a6d5b4bc29a8ad89de94a5c49b876889506788478a11',
            '81bb8a6c8cace1df9606637d9263630384163eb43ba9f95afc9cdb5e4e67138d',
        ),
        'spirv': (
            '3e83875280b9a03e8c96972dcf32d3be6c37ab95da03892ca21e04fef93577bf',
            '0f6f7e1c078d3b4c304e889c60f5e2e1449f4ce7581b0668a29d72c8407cf22e',
        ),
        'layout': 's20-a0_38800000_o0-a1_38800001_o8-a2_29400002_o16',
        'resources': [[(0,3)],[(2,128)]],
    },
    'ui-row-transform': {
        'lengths': (656, 208),
        'maxwell': (
            '924af15ab294e77c6a7dd208564ee2842be39704f463dada54fdabcf5f8385a5',
            '81bb8a6c8cace1df9606637d9263630384163eb43ba9f95afc9cdb5e4e67138d',
        ),
        'spirv': (
            '3f5011af18a4deb5f98c8d11da5d23df6525844ed13895dffa5b34bc383212f9',
            '0f6f7e1c078d3b4c304e889c60f5e2e1449f4ce7581b0668a29d72c8407cf22e',
        ),
        'layout': 's8-a0_31e00000_o0-a1_29400001_o4',
        'resources': [[(0,3)],[(2,128)]],
    },
    'ui-dual-row-transform': {
        'lengths': (1104, 400),
        'maxwell': (
            'b32afc158ea005bb573823597b75ee529b58aebe3d4a8c1838aa1a1025b47d91',
            'cbfc4e234e3db2e3e10e4c1c08d8d45eaba3cd362fa751a4c081a5c8dfa913b6',
        ),
        'spirv': (
            'c946da06f58927ad13f0fe43ab98c6af829fe350ae18463aa0ba8bb6c07d1cc2',
            '4554ede26d6ea7dd00c5ff8e78430b755ee0104dbada2b211d0b596c612e97cd',
        ),
        'layout': 's8-a0_31e00000_o0-a1_29400001_o4',
        'resources': [[(0,3)],[(2,128),(2,129)]],
    },
    'ui-filter': {
        'lengths': (848, 656),
        'maxwell': (
            '2217584564d2f64e6c4aded3ad8433fcf80e42651f51c99a90ed7f9003343e43',
            '2b780a2bb5c26b00d2f3ae4f1a17f0b797c79affbbecc5529f8f3a6df33bb2b3',
        ),
        'spirv': (
            'e8af96d4056f518a770bbfcf46adf1d1e7047fc09761ffe197f91a06891ebf3a',
            '90d14109d9a58a756be31f4601df80ace80ea0c31cce6764ced2154a15c888e8',
        ),
        'layout': 's8-a0_31e00000_o0-a1_29400001_o4',
        'resources': [[(0,3)],[(0,21),(2,128)]],
    },
    'ui-composite': {
        'lengths': (848, 784),
        'maxwell': (
            '2217584564d2f64e6c4aded3ad8433fcf80e42651f51c99a90ed7f9003343e43',
            '4ae12cf4c7f649f103f917832bafae6812d5c9fa596b4d4bf1d8323e1466ba8a',
        ),
        'spirv': (
            'e8af96d4056f518a770bbfcf46adf1d1e7047fc09761ffe197f91a06891ebf3a',
            '140576ddb61e7858ab751e12c12cb96ea3841dda4e844cfcfc4a6ed6fe56994b',
        ),
        'layout': 's8-a0_31e00000_o0-a1_29400001_o4',
        'resources': [[(0,3)],[(0,21),(2,128),(2,129)]],
    },
    'ui-texture': {
        'lengths': (848, 400),
        'maxwell': (
            '2217584564d2f64e6c4aded3ad8433fcf80e42651f51c99a90ed7f9003343e43',
            'ba0f805b045e39de7efd41ee660e4d5b1b666bfac1f5bd29278ab8b441d15f4e',
        ),
        'spirv': (
            'e8af96d4056f518a770bbfcf46adf1d1e7047fc09761ffe197f91a06891ebf3a',
            '2d44bb8f93ffedb108a74cf05683ac121b2070b44b2ca68f8f0b8edb565559cd',
        ),
        'layout': 's8-a0_31e00000_o0-a1_29400001_o4',
        'resources': [[(0,3)],[(2,128)]],
    },
}
SHA = re.compile(r'^[0-9a-f]{64}$')
LAYOUT = re.compile(r'^s[1-9][0-9]*(?:-a(?:[0-9]|1[0-5])_[0-9a-f]{8}_o[0-9]+)+$')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inspect_spirv(data, stage, indexed=False):
    if len(data) < 20 or len(data) % 4 or len(data) > 2 * 1024 * 1024:
        raise ValueError(f'{stage}: tamanho SPIR-V inválido')
    words = struct.unpack('<' + 'I' * (len(data)//4), data)
    if words[0] != 0x07230203 or (words[1] >> 16) != 1 or words[3] == 0 or words[4] != 0:
        raise ValueError(f'{stage}: cabeçalho SPIR-V inválido')
    required = 0 if stage == 'vertexb' else 4
    entries = []
    decorations = {}
    i = 5
    while i < len(words):
        width, opcode = words[i] >> 16, words[i] & 0xffff
        if width == 0 or i + width > len(words):
            raise ValueError(f'{stage}: instrução truncada no word {i}')
        if opcode == 15:  # OpEntryPoint
            if width < 4:
                raise ValueError(f'{stage}: OpEntryPoint incompleto')
            entries.append(words[i + 1])
        if opcode == 71 and width >= 4:  # OpDecorate
            target, kind, value = words[i + 1: i + 4]
            if kind in (33, 34):  # Binding / DescriptorSet
                decorations.setdefault(target, {})[kind] = value
        i += width
    if required not in entries:
        raise ValueError(f'{stage}: ExecutionModel incompatível ({entries})')
    resource_pairs = { (d[34], d[33]) for d in decorations.values() if 34 in d and 33 in d }
    allowed = {(0,4),(0,9)} if stage == "vertexb" else {(0,22),(0,27),(2,128)}
    if indexed:
        allowed = {(0,2),(0,3)} if stage == 'vertexb' else {(0,21),(2,128),(2,129)}
    unsupported = resource_pairs - allowed
    if unsupported:
        raise ValueError(f'{stage}: bindings sem implementação Vulkan: {sorted(unsupported)}')
    return sorted(resource_pairs)


def original_shaders(capture_path):
    capture_path = Path(capture_path)
    doc = json.loads(capture_path.read_text(encoding='utf-8'))
    source = (doc.get('phase'), doc.get('frontier'))
    phase, frontier = source
    indexed = phase == '1W' or (phase == '1Z' and frontier in {
        'indexed-scaled', 'indexed-packed-matrix', 'indexed-position-color-uv',
        'ui-row-transform', 'ui-dual-row-transform',
    })
    profile = INDEXED_PROFILES.get(frontier) if indexed else None
    if profile:
        lengths = profile['lengths']
    elif source == ('11AG', 8086):
        lengths = (4048, 4048)
    else:
        raise ValueError('manifesto não identifica um perfil autenticado')
    by_stage = {row['stage']: row for row in doc['shaders']}
    if set(by_stage) != {'vertexb', 'fragment'}:
        raise ValueError('captura exige apenas VertexB e fragment')
    hashes = []
    for stage, length in zip(('vertexb','fragment'), lengths):
        item = by_stage[stage]
        name = item['filename']
        if Path(name).name != name or '/' in name or '\\' in name:
            raise ValueError('nome de arquivo original inválido')
        raw = (capture_path.parent / name).read_bytes()
        sha = digest(raw)
        if len(raw) != length or not SHA.fullmatch(item['sha256']) or sha != item['sha256']:
            raise ValueError(f'{stage}: SHA ou tamanho Maxwell divergente')
        sph_type = (int.from_bytes(raw[:4], 'little') >> 10) & 0xf
        if sph_type != (1 if stage == 'vertexb' else 5):
            raise ValueError(f'{stage}: SPH do código original não corresponde ao estágio')
        hashes.append(sha)
    if profile and tuple(hashes) != profile['maxwell']:
        raise ValueError('programas divergentes do draw indexado')
    return tuple(hashes)


def register(capture, directory, layout, vertex_spv, fragment_spv, validator='spirv-val'):
    orig = original_shaders(capture)
    if not LAYOUT.fullmatch(layout) or len(layout) > 240:
        raise ValueError('layout não é uma chave do contrato C++ (s12-a0_38400000_o0)')
    if not shutil.which(validator):
        raise ValueError(f'{validator} indisponível; sem validação não registrar shaders')
    profile = next((p for p in INDEXED_PROFILES.values() if p['maxwell'] == orig), None)
    data = []
    resources = []
    for stage, file in [('vertexb', vertex_spv),('fragment',fragment_spv)]:
        b = Path(file).read_bytes()
        resources.append(inspect_spirv(b,stage,profile is not None))
        result = subprocess.run([validator,'--target-env','vulkan1.1',str(file)],
                                text=True,capture_output=True,check=False)
        if result.returncode:
            raise ValueError(f'{stage}: spirv-val recusou: {(result.stderr+result.stdout)[:800]}')
        data.append(b)
    digest_vs, digest_fs = map(digest,data)
    # Focal profile: the only newly admitted program pair has audited CBUF8 and clip Z.
    if orig == ("c9660d471073c4100ed36acecde53b0b1e428571222dc8475b881958fd5010e4",
                "74aedbd71402661a680fcd0e8e97afe55e74100234585ae997e0614730969b7a"):
        if (layout != "s12-a0_38400000_o0" or resources != [[(0,9)],[(0,27)]] or
            (digest_vs,digest_fs) != ("3ce8e771a31a28ae6f504f2e9305c5e57dfd260ffcb157fafd93354ae6528068",
                                     "46431241037bc6e11bf9a70b5e741cddad5fcbef6b3b113f2ecfc3b4323cc728")):
            raise ValueError("perfil 8086 exige prepare_8086_cache.py e correção de clip Z")
    if profile and (
        layout != profile['layout'] or resources != profile['resources'] or
        (digest_vs,digest_fs) != profile['spirv']
    ):
        raise ValueError('perfil indexado exige layout, bindings e clip Z auditados')
    directory = Path(directory)
    manifest = directory / 'shader_pairs.v1'
    rows = []
    if manifest.exists():
        rows = manifest.read_text(encoding='ascii').splitlines()
        if not rows or rows[0] != HEADER:
            raise ValueError('catálogo anterior incompatível; não sobrescrever')
    else:
        rows = [HEADER]
    entry = f'{orig[0]} {orig[1]} {layout} {digest_vs} {digest_fs}'
    identity = (orig[0],orig[1],layout)
    for row in rows[1:]:
        fields = row.split()
        if len(fields) == 5 and tuple(fields[:3]) == identity:
            if row != entry:
                raise ValueError('chave já possui SPIR-V diferente; preserve o anterior')
            break
    else:
        rows.append(entry)
    # Só publica depois de autenticar os originais, validar estágios,
    # bindings e passar no validador SPIR-V para Vulkan 1.1.
    (directory / 'cache').mkdir(parents=True,exist_ok=True)
    for sha, blob in ((digest_vs,data[0]),(digest_fs,data[1])):
        dst=directory/'cache'/(sha+'.spv')
        if dst.exists() and digest(dst.read_bytes())!=sha:
            raise ValueError('objeto de cache existente adulterado')
        if not dst.exists():
            tmp=dst.with_suffix('.spv.tmp')
            tmp.write_bytes(blob)
            tmp.replace(dst)
    tmp=manifest.with_suffix('.v1.tmp')
    tmp.write_text('\n'.join(rows)+'\n',encoding='ascii')
    tmp.replace(manifest)
    return {'original':orig,'spirv':(digest_vs,digest_fs),'layout':layout,'resources':resources,'cache':str(directory)}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--capture',required=True,type=Path)
    p.add_argument('--root',required=True,type=Path,help='diretório que será NS4_VULKAN_DRAW_DIR')
    p.add_argument('--layout',required=True)
    p.add_argument('--vertex-spv',required=True,type=Path)
    p.add_argument('--fragment-spv',required=True,type=Path)
    p.add_argument('--spirv-val',default='spirv-val')
    a=p.parse_args()
    try:
        info=register(a.capture,a.root,a.layout,a.vertex_spv,a.fragment_spv,a.spirv_val)
    except (ValueError,OSError,KeyError,TypeError) as e:
        p.exit(2,f'RECUSADO: {e}\n')
    print('CACHE VALIDADO:',json.dumps(info,indent=2,ensure_ascii=False))

if __name__=='__main__':
    main()
