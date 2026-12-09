#!/usr/bin/env python3
"""Empacota localmente as secoes do SDK original para prova NCE; nao publica NSO."""
import ctypes
import ctypes.util
import hashlib
import json
import struct
import sys
from pathlib import Path

SDK_SHA='8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1'
ROOT=Path(__file__).resolve().parent

def read32(src, off): return struct.unpack_from('<I', src, off)[0]
def section(src, bit, hdr, compressed_at, name):
    fileoff, memoff, nbytes = struct.unpack_from('<III', src, hdr)
    if memoff+ nbytes>0x1000000 or nbytes>0x1000000 or fileoff>len(src):
        raise ValueError(f'{name}: invalido {memoff:08x}/{nbytes:08x}')
    if read32(src,0xc)&(1<<bit):
        compressed=read32(src,compressed_at)
        buf=src[fileoff:fileoff+compressed]
        if len(buf)!=compressed: raise ValueError('blob comprimido truncado')
        libname=ctypes.util.find_library('lz4')
        if not libname: raise ValueError('liblz4 nao disponivel')
        lz=ctypes.CDLL(libname)
        lz.LZ4_decompress_safe.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_int]
        lz.LZ4_decompress_safe.restype=ctypes.c_int
        inp=ctypes.create_string_buffer(buf,len(buf))
        out=ctypes.create_string_buffer(nbytes)
        ret=lz.LZ4_decompress_safe(inp,out,len(buf),nbytes)
        if ret!=nbytes: raise ValueError(f'{name}: LZ4 retornou {ret}, esperado {nbytes}')
        payload=out.raw
    else:
        payload=src[fileoff:fileoff+nbytes]
        if len(payload)!=nbytes: raise ValueError(f'{name}: truncado')
    return memoff,payload

def branch_to(site, instr):
    if instr>>26!=0b100101: raise ValueError(f'BL inesperado {site:x}: {instr:08x}')
    imm=instr&0x03ffffff
    if imm&(1<<25): imm-=1<<26
    return site+imm*4

def main():
    src=Path(sys.argv[1]).read_bytes()
    if src[:4]!=b'NSO0' or hashlib.sha256(src).hexdigest()!=SDK_SHA:
        raise ValueError('SDK nao corresponde ao NSO original esperado')
    sec=[section(src,bit,off,comp,name) for bit,off,comp,name in ((0,0x10,0x60,'text'),(1,0x20,0x64,'rodata'),(2,0x30,0x68,'data'))]
    bss=read32(src,0x3c)
    if sec[-1][0]+len(sec[-1][1])+bss>0x1000000:
        raise ValueError('BSS fora da janela reservada')
    textbase,text=sec[0]
    def blob(pc,n):
        at=pc-textbase
        if at<0 or at+n>len(text): raise ValueError(f'offset SDK+{pc:x} ausente da text')
        return text[at:at+n]
    for site,target in ((0x338564,0x389814),(0x338584,0x389864),(0x3385a8,0x537530)):
        dest=branch_to(site,struct.unpack('<I',blob(site,4))[0])
        if dest!=target: raise ValueError(f'BL {site:x} -> {dest:x}, esperado {target:x}')
    wrappers={0x389814:'e10f1ff8c10000d4e20340f9410000b9ff430091c0035fd6',
              0x389864:'e00f1ff8810100d4e20340f9410000b9ff430091c0035fd6'}
    for at,hexbytes in wrappers.items():
        if blob(at,24)!=bytes.fromhex(hexbytes):raise ValueError(f'Wrapper {at:x} alterado')
    required=[(0x333fb0,0xe8,'SetupThreadObjectUnsafe'),(0x5226c0,4,'memset entrada'),
              (0x339f10,4,'criticalsection'),(0x536930,16,'initializer PLT'),
              (0x537530,16,'Setup PLT')]
    for pc,n,name in required:
        blob(pc,n)
        print(f'  {name}: SDK+{pc:06x}, {n} bytes disponiveis')
    payload=b'NS4PCK01'+struct.pack('<II',3,bss)
    for offset,segment in sec: payload+=struct.pack('<II',offset,len(segment))
    for _,segment in sec:payload+=segment
    path=ROOT/'sdk_sections.bin'
    path.write_bytes(payload)
    manifest={'sdk_sha256':SDK_SHA,'source':'NSO local do usuario',
              'sections':[{'offset':hex(offset),'size':len(blob),'sha256':hashlib.sha256(blob).hexdigest()}
                          for offset,blob in sec],
              'bss_size':bss,'package_sha256':hashlib.sha256(payload).hexdigest(),
              'patches':'privados: 2 SVC->BRK, helper PLT+536930->BRK, retorno do caller+3385AC->BRK'}
    (ROOT/'original_sections_manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(f'OK: SDK original validado. Pacote local {path.stat().st_size} bytes; BSS={bss} bytes')
    print('Atenção: sdk_sections.bin contém código proprietário extraído localmente; não compartilhar.')
if __name__=='__main__':main()
