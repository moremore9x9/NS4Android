#!/usr/bin/env python3
"""Verifica offline o wrapper GetThreadId e as instrucoes de TLS do SDK real.

O fail-closed evita executar um ABI inferido se bytes originais divergirem.
"""
from __future__ import annotations
import hashlib
import json
import struct
import sys
from pathlib import Path
from pack_segments import SDK_SHA, section

SDK_DEFAULT=Path.home()/'Project-NS4Android/private/extracted/exefs/sdk'
GET_ID=0x38997C
CALL=0x3385BC
TLS_READ=0x3385D0
TLS_WRITE=0x3385D8

def main():
    src=Path(sys.argv[1] if len(sys.argv)>1 else SDK_DEFAULT)
    b=src.read_bytes()
    sha=hashlib.sha256(b).hexdigest()
    if sha!=SDK_SHA or b[:4]!=b'NSO0':
        raise RuntimeError(f'NSO original/SHA incorreto: {sha}')
    off,text=section(b,0,0x10,0x60,'text')
    def u32(at):
        if at<off or at+4>off+len(text):raise ValueError(f'Offset fora de .text {at:#x}')
        return struct.unpack_from('<I',text,at-off)[0]
    words=[u32(GET_ID+i*4) for i in range(6)]
    print('=== Wrapper original GetThreadId SDK+38997c ===')
    for i,w in enumerate(words):print(f'  SDK+{GET_ID+i*4:06x} {w:08x}')
    # ABI esperado para a wrapper Nintendo: STR X0, [SP,#-16]!;
    # SVC#25; LDR X2,[SP]; STR X1,[X2]; ADD SP,#16; RET.
    expected=[0xF81F0FE0,0xD4000001|(0x25<<5),0xF94003E2,
              0xF9000041,0x910043FF,0xD65F03C0]
    if words!=expected:
        raise RuntimeError('Wrapper GetThreadId difere do contrato esperado. NCE10 ABORTADO com seguranca; encaminhe estes words antes de executar Android.')
    bl=u32(CALL)
    if bl & 0xFC000000 != 0x94000000:raise RuntimeError('Caller nao contem BL original')
    imm=bl & 0x3FFFFFF
    if imm & (1<<25):imm-=1<<26
    dest=CALL+4*imm
    if dest!=GET_ID:raise RuntimeError(f'BL+3385bc leva a {dest:#x}, esperado {GET_ID:#x}')
    exact={0x338540:0xD101C3FF,0x3385C0:0xB9000BE0,
           0x3385C8:0xF9400BE8,0x3385CC:0xF900DE68,
           TLS_READ:0xD53BD068,TLS_WRITE:0xD51BD048}
    for at,w in exact.items():
        if u32(at)!=w:raise RuntimeError(f'Instrucao critica divergiu SDK+{at:06x}: {u32(at):08x}!= {w:08x}')
    print(f'  SVC #0x25 autenticado em SDK+{GET_ID+4:06x}')
    print(f'  STR X1,[X2] (64 bits) autenticado em SDK+{GET_ID+12:06x}')
    print(f'  BL original SDK+{CALL:06x} -> SDK+{GET_ID:06x}')
    print('  MRS TPIDRRO_EL0 e MSR TPIDR_EL0 autenticados: serao impedidos por BRK privado.')
    Path(__file__).with_name('threadid_validation.json').write_text(json.dumps({
        'sdk_sha256':sha,
        'svc':hex(GET_ID+4),
        'caller_bl':hex(CALL),
        'wrapper_words':[f'{w:08x}' for w in words],
        'tls_guest_mrs':hex(TLS_READ),
        'tls_guest_msr':hex(TLS_WRITE),
        'note':'Verificacao offline; nao prova alcance dinamico nem HLE autentico.'
    },indent=2)+'\n')
    print('OK: wrapper e fronteira TLS validados estaticamente.')

if __name__=='__main__':
    try:main()
    except Exception as exc:
        print(f'ERRO SAFE STOP GetThreadId: {exc}',file=sys.stderr)
        sys.exit(2)
