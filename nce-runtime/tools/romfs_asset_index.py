"""Identify authentic RomFS file ranges; no extraction and no asset payload export.
ABI: libnx romfs_dev.h (b156b4774fb2df7b93402169509266da7547fc4c).
Uses the existing authenticated IVFC loopback protocol, no new crypto.
"""
import bisect
import hashlib
import json
import socket
import struct
from pathlib import Path

TITLE = 0x01006CF00CF60000
NONE = 0xffffffff
LIMIT = 16 << 20
TABLE_LIMIT = 32 << 20


def exact(sock, size):
    result = bytearray()
    while len(result) < size:
        data = sock.recv(min(size-len(result), 1 << 20))
        if not data:
            raise ValueError('short RomFS response')
        result.extend(data)
    return bytes(result)


class Source:
    def __init__(self, port, token, size):
        self.sock = socket.create_connection(('127.0.0.1', int(port)), timeout=20)
        self.size = int(size)
        try:
            self.sock.sendall(token.encode('ascii'))
            if struct.unpack('<QQ', exact(self.sock, 16)) != (TITLE, self.size):
                raise ValueError('RomFS identity mismatch')
        except BaseException:
            self.sock.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.sock.close()

    def read(self, offset, size):
        if not 0 <= offset <= self.size or not 0 <= size <= self.size-offset or size > TABLE_LIMIT:
            raise ValueError('RomFS read outside bounded range')
        chunks = []
        while size:
            count = min(size, LIMIT)
            self.sock.sendall(struct.pack('<QQ', offset, count))
            if struct.unpack('<Q', exact(self.sock, 8))[0] != count:
                raise ValueError('verified RomFS source refused metadata range')
            chunks.append(exact(self.sock, count))
            offset += count
            size -= count
        return b''.join(chunks)


def candidate(path):
    lower = path.lower()
    if any(x in lower for x in ('title', 'logo', 'opening', 'mode_select', 'modeselect', 'menu', 'copyright', 'splash')):
        return 'startup_ui_name_candidate'
    if 'shader' in lower or lower.endswith(('.nsh', '.spv', '.nvn')):
        return 'shader_name_candidate'
    if lower.endswith(('.cpk', '.pac')):
        return 'container_name_candidate'
    if lower.endswith('.xfbin'):
        return 'xfbin_name_candidate'
    if lower.endswith(('.gfx', '.swf')):
        return 'ui_name_candidate'
    return 'unclassified'


def signature(data):
    for prefix, label in ((b'NUCC', 'NUCC'), (b'CPK ', 'CRI CPK'), (b'@UTF', 'CRI UTF'),
                          (b'DDS ', 'DDS'), (b'NUT ', 'NUT'), (b'FWS', 'SWF'),
                          (b'CWS', 'SWF compressed'), (b'GFX', 'GFX'), (b'\x89PNG', 'PNG'),
                          (b'BNTX', 'BNTX'), (b'BNSH', 'BNSH')):
        if data.startswith(prefix):
            return label
    return 'unidentified'


class Index:
    def __init__(self, read, size, header_hash):
        header = read(0, 0x50)
        if hashlib.sha256(header).hexdigest() != header_hash:
            raise ValueError('RomFS header hash mismatch')
        h, dh, dhs, d, ds, fh, fhs, f, fs, start = struct.unpack('<10Q', header)
        if h != 0x50 or not h <= start <= dh <= size:
            raise ValueError('invalid RomFS data geometry')
        previous = start
        for off, length in ((dh,dhs),(d,ds),(fh,fhs),(f,fs)):
            if off < previous or off > size or length > size-off or length > TABLE_LIMIT:
                raise ValueError('invalid RomFS metadata geometry')
            previous = off+length
        dirs, files = read(d, ds), read(f, fs)
        self.data_start, self.data_end, self.size = start, dh, size
        self.files = []
        self.magic = {}
        visited_dirs, visited_files = set(), set()

        def entry(table, off, fmt, fixed, allow_empty=False):
            if off == NONE or off % 4 or off > len(table)-fixed:
                raise ValueError('invalid RomFS entry pointer')
            values = struct.unpack_from(fmt, table, off)
            length = values[-1]
            if length > 4096 or length > len(table)-off-fixed:
                raise ValueError('invalid RomFS name length')
            name = table[off+fixed:off+fixed+length].decode('utf-8', errors='strict')
            if (not name and not allow_empty) or name in ('.','..') or '/' in name or '\x00' in name:
                raise ValueError('invalid RomFS name')
            return values, name

        def directory(off, parent, base, depth):
            if off in visited_dirs or depth > 128 or len(visited_dirs) >= 1000000:
                raise ValueError('cyclic or oversized RomFS directory tree')
            visited_dirs.add(off)
            (p,sibling,child,first_file,_,_), name = entry(dirs, off, '<6I', 24, off==0)
            if (off != 0 and p != parent) or (off == 0 and (name or sibling != NONE)):
                raise ValueError('RomFS directory parent mismatch')
            path = base + '/' + name if name else base
            current = first_file
            while current != NONE:
                if current in visited_files or len(visited_files) >= 1000000:
                    raise ValueError('cyclic or oversized RomFS file list')
                visited_files.add(current)
                (p,next_file,relative,length,_,_), filename = entry(files,current,'<IIQQII',32)
                if p != off or relative > dh-start or length > dh-start-relative:
                    raise ValueError('RomFS file outside data area or parent mismatch')
                self.files.append((start+relative,start+relative+length,path+'/'+filename))
                current=next_file
            while child != NONE:
                child=directory(child,off,path,depth+1)
            return sibling

        directory(0, 0, '', 0)
        self.files.sort()
        self.nonempty=[row for row in self.files if row[0]!=row[1]]
        if any(a[1] > b[0] for a,b in zip(self.nonempty,self.nonempty[1:])):
            raise ValueError('overlapping RomFS files: ambiguous attribution')
        self.starts=[row[0] for row in self.nonempty]

    def report(self, reads, read=None):
        rows={}
        thread_totals={}
        for record in reads:
            offset,size,thread=(record[k] for k in ('offset','size','thread'))
            if any(type(x) is not int for x in (offset,size,thread)) or not 0<=offset<=self.size or not 0<=size<=self.size-offset:
                raise ValueError('invalid recorded RomFS range')
            total=thread_totals.setdefault(thread,{'reads':0,'bytes':0,'matched_bytes':0,'unmatched_bytes':0})
            total['reads']+=1;total['bytes']+=size
            end=offset+size
            pos=max(0,bisect.bisect_right(self.starts,offset)-1)
            while size and pos<len(self.nonempty):
                lo,hi,path=self.nonempty[pos]
                if lo>=end:break
                a,b=max(lo,offset),min(hi,end)
                if a<b:
                    key=(thread,path,lo,hi)
                    row=rows.setdefault(key,{'thread':hex(thread),'path':path,'file_offset':lo,'file_size':hi-lo,'reads':0,'bytes':0,'first_relative':a-lo,'last_relative_end':b-lo,'name_hint':candidate(path)})
                    row['reads']+=1;row['bytes']+=b-a
                    row['first_relative']=min(row['first_relative'],a-lo)
                    row['last_relative_end']=max(row['last_relative_end'],b-lo)
                    total['matched_bytes']+=b-a
                pos+=1
        for total in thread_totals.values():total['unmatched_bytes']=total['bytes']-total['matched_bytes']
        ordered=sorted(rows.values(),key=lambda r:(r['thread'],-r['bytes'],r['path']))
        # Peek only at bounded matched-file headers, not arbitrary asset extraction.
        for row in ordered:
            off=row['file_offset']
            if read is not None and off not in self.magic and len(self.magic)<128:
                self.magic[off]=signature(read(off,min(16,row['file_size'])))
            row['signature']=self.magic.get(off,'not_inspected')
        hints=[{'path':p,'offset':a,'size':b-a} for a,b,p in self.files if candidate(p)=='startup_ui_name_candidate']
        return {'status':'PASS','file_count':len(self.files),'threads':{hex(k):v for k,v in sorted(thread_totals.items())},
                'files':ordered,'startup_name_candidates_count':len(hints),'startup_name_candidates':hints[:128],
                'trace_scope':'main and worker storage reads' if MAIN_THREAD_ID in thread_totals else 'worker storage reads only',
                'scope':'RomFS outer files only; CPK inner names and scene identity are not inferred'}


MAIN_THREAD_ID=0x1122334455667788


def guest_reads(guest):
    main=guest.get('storage_reads',[])
    workers=guest.get('worker_storage_reads',[])
    if not isinstance(main,list) or not isinstance(workers,list) or len(main)+len(workers)>100000:
        raise ValueError('invalid bounded guest storage trace')
    return [{**row,'thread':MAIN_THREAD_ID} for row in main]+workers


def previous_reads(previous):
    matches=[]
    for path in sorted((Path(previous)/'android').glob('*-stdout.json')):
        try:rows=guest_reads(json.loads(json.loads(path.read_text())['stdout']))
        except (ValueError,KeyError,TypeError,AttributeError):continue
        if rows:matches.append(rows)
    if len(matches)!=1 or len(matches[0])>100000:raise ValueError('expected one bounded previous trace')
    return matches[0]


def run(previous, port, token, size, header_hash):
    with Source(port,token,size) as source:
        index=Index(source.read,int(size),header_hash)
        report=index.report(previous_reads(previous),source.read)
    return index, report
