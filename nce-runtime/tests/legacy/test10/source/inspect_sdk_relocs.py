#!/usr/bin/env python3
"""Diagnostico offline: inspeção das relocações originais do sdk sem modificar o NSO.

Não fabrica destinos para imports indefinidos. Executar no Manjaro, sem Codex.
"""
from __future__ import annotations
import hashlib
import struct
import sys
from pathlib import Path
from pack_segments import SDK_SHA, section

SLOTS = [0xC344D0, 0xC3AC90]
INTERESTING = [0x333FB0, 0x5226C0, 0x522050, 0x339F10, 0x536930, 0x537530]
SENTINEL = 0x522050


def u32(buf, p): return struct.unpack_from('<I', buf, p)[0]
def u64(buf, p): return struct.unpack_from('<Q', buf, p)[0]
def s32(buf, p): return struct.unpack_from('<i', buf, p)[0]
def sign(v, n): return v - (1 << n) if v & (1 << (n - 1)) else v


def unpack_nso(path):
    src = Path(path).read_bytes()
    sha = hashlib.sha256(src).hexdigest()
    if sha != SDK_SHA:
        raise ValueError(f'SDK SHA divergente: {sha}')
    sec = [section(src, bit, off, z, name) for bit, off, z, name in
           ((0, 0x10, 0x60, 'text'), (1, 0x20, 0x64, 'rodata'), (2, 0x30, 0x68, 'data'))]
    bss = u32(src, 0x3C)
    mem = bytearray(0x1000000)
    for off, data in sec:
        mem[off:off+len(data)] = data
    return mem, sec, bss


def decode_a64(pc, word):
    if word & 0xFC000000 == 0x94000000:
        imm=sign(word&0x3FFFFFF,26)*4
        return f'BL SDK+0x{pc+imm:06x}'
    if word & 0xFC000000 == 0x14000000:
        imm=sign(word&0x3FFFFFF,26)*4
        return f'B SDK+0x{pc+imm:06x}'
    if word & 0x9F000000 == 0x90000000:
        immhi=(word>>5)&0x7ffff; immlo=(word>>29)&3
        delta=sign((immhi<<2)|immlo,21)<<12
        return f'ADRP x{word&31}, SDK-page+0x{((pc&~4095)+delta):x}'
    if word & 0xFFC00000 == 0xF9400000:
        return f'LDR x{word&31}, [x{(word>>5)&31}, #{((word>>10)&0xfff)*8:#x}]'
    if word & 0xFFC00000 == 0xF9000000:
        return f'STR x{word&31}, [x{(word>>5)&31}, #{((word>>10)&0xfff)*8:#x}]'
    if word & 0xFFFFFC1F == 0xD61F0000:
        return f'BR x{(word>>5)&31}'
    if word & 0xFFFFFC1F == 0xD63F0000:
        return f'BLR x{(word>>5)&31}'
    if word & 0xFFFFFC1F == 0xD65F0000:
        return f'RET x{(word>>5)&31}'
    return '(consulte llvm-objdump/Capstone se necessario)'


def get_dynamic(mem, text):
    # MOD0 contém um offset relativo para a tabela dinâmica. Só aceitar dados plausíveis.
    candidates=[]
    pos=0
    while pos<min(0x10000,len(text)):
        hit=text.find(b'MOD0',pos,min(0x10000,len(text)))
        if hit<0: break
        pos=hit+1
        for dynamic in (hit+s32(mem,hit+4),):
            if dynamic<0 or dynamic+16*3>=len(mem):continue
            tag=u64(mem,dynamic)
            if tag>0x7fffffff and tag not in (0x6ffffef5,):continue
            tags={}
            valid=False
            for i in range(256):
                at=dynamic+i*16
                if at+16>len(mem):break
                dtag,val=struct.unpack_from('<QQ',mem,at)
                if dtag==0:
                    valid=True;break
                if dtag>0x7fffffffffffffff:break
                tags[dtag]=val
            if valid and any(x in tags for x in (5,6,7,23)):
                candidates.append((hit,dynamic,tags))
    return candidates


def dynstr(mem, p, cap=300):
    if p>=len(mem):return '[OOB]'
    end=mem.find(b'\0',p,min(p+cap,len(mem)))
    if end<0:return '[NO_NUL]'
    return mem[p:end].decode('utf-8','replace')


def dump_relocs(mem, dynamic, target=None):
    mod0, dynamic_offset, tags=dynamic
    # ELF DT: SYMTAB=6, STRTAB=5, SYMENT=11, RELA=7, RELASZ=8, RELAENT=9,
    # JMPREL=23, PLTRELSZ=2, PLTREL=20
    print(f'  MOD0=0x{mod0:x} .dynamic=0x{dynamic_offset:x}; DT_SYMTAB={tags.get(6)} DT_STRTAB={tags.get(5)}')
    symtab=tags.get(6); strtab=tags.get(5); syment=tags.get(11,24)
    spans=[]
    if 7 in tags and 8 in tags:spans.append(('DT_RELA',tags[7],tags[8],tags.get(9,24)))
    if 23 in tags and 2 in tags:spans.append(('DT_JMPREL',tags[23],tags[2],tags.get(9,24)))
    seen=set(); entries=[]
    for label,base,size,ent in spans:
        if ent !=24 or size>0x200000 or size%ent or base+size>len(mem):
            print(f'  {label}: dados fora de intervalo ou entry size invalido: 0x{base:x}, size={size}, ent={ent}')
            continue
        for off in range(base,base+size,ent):
            r_offset,r_info,r_addend=struct.unpack_from('<QQq',mem,off)
            if off in seen:continue
            seen.add(off)
            type_=r_info&0xffffffff; index=r_info>>32
            if r_offset>=len(mem):continue
            name='[UNKNOWN]'; value=None;shndx=None
            if symtab is not None and strtab is not None and syment==24 and index<200000:
                symoff=symtab+index*24
                if symoff+24<=len(mem):
                    name_off,info,other,shndx,value,symsize=struct.unpack_from('<IBBHQQ',mem,symoff)
                    name=dynstr(mem,strtab+name_off)
            entries.append((r_offset,type_,index,name,value,shndx,r_addend,label))
    return entries


def main():
    path=sys.argv[1] if len(sys.argv)>1 else str(Path.home()/'Project-NS4Android/private/extracted/exefs/sdk')
    slot = int(sys.argv[2],0) if len(sys.argv)>2 else None
    mem,sections,bss=unpack_nso(path)
    print('OK: SDK original e SHA verificados.')
    print('Seções:', ', '.join(f'[{p:#x},{p+len(b):#x})' for p,b in sections), 'BSS',hex(bss))
    print('Palavras originais importantes:')
    for pc in INTERESTING:
        print(f'  SDK+0x{pc:06x}: {mem[pc:pc+32].hex(" ")}')
        for i in range(0,16,4):
            at=pc+i; word=u32(mem,at)
            print(f'     +{i:02x}: {word:08x}  {decode_a64(at,word)}')
    print('GOT originais:')
    for p in SLOTS+([slot] if slot is not None and slot not in SLOTS else []):
        if p<0 or p+8>len(mem):continue
        print(f'  SDK+0x{p:06x} = 0x{u64(mem,p):016x}')
    candidates=get_dynamic(mem,sections[0][1])
    print('MOD0/.dynamic encontrados:',len(candidates))
    if not candidates:
        print('ALERTA: parser MOD0 nao encontrou a tabela dinamica; nao invente relocações.')
        print('Se tiver o offset GOT no diagnostico NCE, reporte esse valor e as 32 palavras ao redor.')
        return
    entries=dump_relocs(mem,candidates[0],slot)
    print('Relocations parsed:',len(entries))
    selected=[e for e in entries if (slot is not None and e[0]==slot) or e[0] in SLOTS or
              (e[1]==1026 and e[3].lower() in ('memset','memcpy','bzero'))]
    for r_offset,type_,index,name,value,shndx,addend,label in selected[:75]:
        original=u64(mem,r_offset)
        state='DEFINED' if shndx not in (None,0) else 'UNDEFINED_IMPORT'
        print(f'  {label}: GOT=SDK+0x{r_offset:06x} type={type_} sym={index} '
              f'name={name!r} value={value} shndx={shndx} {state} addend={addend} raw=0x{original:x}')
    if slot is not None and not any(e[0]==slot for e in entries):
        print(f'ALERTA: nao encontrei registro RELA com r_offset=SDK+0x{slot:x}.')
    matches=[e for e in entries if e[1]==1026 and u64(mem,e[0])==SENTINEL]
    print(f'JUMP_SLOT com valor original 0x{SENTINEL:x}: {len(matches)} (apenas metadados, sem aplicar).')
    if not selected:
        print('Nenhuma relocacao selecionada; revise o trace e o enderecamento do MOD0.')

if __name__=='__main__':
    try: main()
    except Exception as exc:
        print(f'ERRO: {exc}',file=sys.stderr)
        raise SystemExit(2)
