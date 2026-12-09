"""Valida objetos SPIR-V e seleciona apenas arquivos autenticados para ADB."""
import hashlib
from pathlib import Path
import re

SHA=re.compile(r'^[0-9a-f]{64}$')
LAYOUT=re.compile(r'^s[1-9][0-9]*(?:-a(?:[0-9]|1[0-5])_[0-9a-f]{8}_o[0-9]+)+$')


def cached_artifacts(directory):
    directory=Path(directory)
    manifest=directory/'shader_pairs.v1'
    lines=manifest.read_text(encoding='ascii').splitlines()
    if not lines or lines[0]!='NS4_SHADER_PAIRS_V1':
        raise ValueError('cabeçalho shader_pairs.v1 inválido')
    keys=set()
    files={}
    for line in lines[1:]:
        if not line or line.startswith('#'):
            continue
        parts=line.split()
        if len(parts)!=5 or not all(SHA.fullmatch(x) for x in (parts[0],parts[1],parts[3],parts[4])) or not LAYOUT.fullmatch(parts[2]) or len(parts[2])>240:
            raise ValueError('entrada de cache malformada')
        key=tuple(parts[:3])
        if key in keys:
            raise ValueError('identidade duplicada no catálogo')
        keys.add(key)
        if len(keys)>64:
            raise ValueError('catálogo excede 64 pares para deploy focal')
        for sha in parts[3:]:
            item=directory/'cache'/(sha+'.spv')
            raw=item.read_bytes()
            if not 20<=len(raw)<=2*1024*1024 or len(raw)%4 or hashlib.sha256(raw).hexdigest()!=sha:
                raise ValueError('SPIR-V sem tamanho ou SHA corretos: '+item.name)
            files[sha]=item
    if not keys:
        raise ValueError('catálogo de shaders vazio')
    return manifest,sorted(files.values()),sorted(keys)
