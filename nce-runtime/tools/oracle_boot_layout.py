"""Oracle original 11C-3; modelo de serviço e efeitos de instrumentação separados."""
import gzip
import hashlib
import json
import struct
import sys
from pathlib import Path
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'experiments/runtime_integration'))
from nso_inventory import SparseNso
import unicorn as u
from unicorn import arm64_const as a
WORDS = ((0x0123456789abcdef,0xfedcba9876543210,0x80000001deadbeef,0x7ff01234a5c3d297),
         (0xffff000000000001,0x00000001ffffffff,0x12340000fedcba98,0xfffffff100000007))


class OriginalOracle:
    def __init__(self):
        self.m = SparseNso(ROOT / 'private/extracted/exefs/sdk', False)
    def bindings(self, row):
        assert row['status'] == 'AUTHENTICATED' and row['destination'] == 0xccc500
    def historical_rng(self, profile):
        folder = ROOT / 'experiments/test_results/sdk-rng-v4-8/verified-v3'
        with gzip.open(folder / 'originals.jsonl.gz', 'rt') as stream:
            for record in map(json.loads, stream):
                if record['id'] != f'caller-gb7000000000-v{profile}':
                    continue
                for page in record['original']['snapshot']['memory']:
                    if int(page['address'],16) == 0x704accc000:
                        blob = page['final_bytes'];data = (folder / blob['blob']).read_bytes()
                        assert hashlib.sha256(data).hexdigest() == blob['sha256']
                        return data[0x1c:0x2c]
        raise AssertionError('Estado histórico TinyMt não encontrado')
    def historical_storage(self, stage,profile,gb):
        folder=ROOT/'experiments/test_results/sdk-layout-v4-9/verified-v4'
        wanted=f'{stage}-gb{gb:x}-v{profile}'
        with gzip.open(folder/'originals.jsonl.gz','rt') as stream:
            for record in map(json.loads,stream):
                if record['id']!=wanted:continue
                for page in record['original']['snapshot']['memory']:
                    if int(page['address'],16)==gb+0x4accc000:
                        blob=page['final_bytes'];data=(folder/blob['blob']).read_bytes()
                        assert hashlib.sha256(data).hexdigest()==blob['sha256']
                        return data[0x18:0x408]
        raise AssertionError('Storage histórico 4.9 ausente')
    def compare(self, row, fault_hazard=False):
        m = self.m;b = row['base'];stack = row['stack'];stage = row['stage'];profile = row.get('profile',0)
        stop = b + {'entry':0x33a0d0,'pre':0x3899b0,'first':0x33a10c,'second':0x33a128,'return':0x339d0c,'first-memory':0x339d20,'regions':0x339d78}[stage]
        uc = u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
        pages = (0x336000,0x339000,0x33a000,0x389000,0x3a8000,0x536000,0x537000,0x53b000,0xc33000,0xc34000,0xc36000,0xc3a000,0xccc000)
        for off in pages:
            uc.mem_map(b+off,4096);uc.mem_write(b+off,m.read(off,4096))
        wanted = {0xc3ac90,0xc3ac10,0xc344d8,0xc34508,0xc33ec8}
        if stage in ('return','first-memory','regions'):wanted |= {0xc34540,0xc367c8}
        if stage=='regions':wanted|={0xc34510,0xc34518,0xc34520}
        relocated = []
        for tag,sz in ((7,8),(23,2)):
            for off,info,addend in struct.iter_unpack('<QQq',m.read(m.tag(tag),m.tag(sz))):
                if off in wanted:
                    symbol = m.symbols[info>>32]
                    assert info&0xffffffff in (1025,1026) and addend == 0 and symbol['section']
                    value = b + int(symbol['value'],16)
                    uc.mem_write(b+off,struct.pack('<Q',value));relocated.append([hex(off),hex(value),symbol['name']])
        assert len(relocated) == len(wanted)
        uc.mem_map(stack,65536);uc.mem_write(stack,b'\xcc'*65536)
        shadow = bytearray(b'\xcc'*65536)
        for i in range(31):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0xcafe000000000000+i)
        for i,value in {0:0x20001,1:stack+0x1000,18:0x1818181818181818,30:row['initial_lr']}.items():uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),value)
        uc.reg_write(a.UC_ARM64_REG_SP,stack+0x8000)
        for i in range(32):uc.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),((0x8877665544330000+i)<<64)|(0x1122334455660000+i))
        states = {'NZCV':0xa0000000,'FPCR':0x400000,'FPSR':0x08000001,'TPIDR_EL0':0x1122334455667788,'TPIDRRO_EL0':0x8877665544332211}
        for k,value in states.items():uc.reg_write(getattr(a,'UC_ARM64_REG_'+k),value)
        trace=[];writes=[];events=[];gates=[];seed_reads=[];wrapper_stores=[];returns=[];dirty=bytearray(65536)
        def regs():return [uc.reg_read(getattr(a,f'UC_ARM64_REG_X{i}')) for i in range(31)]
        def gate(kind):
            x=regs();sp=uc.reg_read(a.UC_ARM64_REG_SP);off=sp-stack-32
            assert 0<=off<=65536-32
            data=struct.pack('<4Q',x[0],x[1],x[16],x[17]);shadow[off:off+32]=data
            dirty[off:off+32]=b'\x01'*32
            if fault_hazard and kind=='SVC' and len(events)==2:dirty[off+32]=1
            gates.append({'kind':kind,'offset':off,'bytes':data.hex()})
        def code(uc,pc,size,_):
            trace.append(hex(pc))
            if pc in (b+0x33a13c,b+0x3a8a30,b+0x339f14,b+0x3899c0):returns.append({'pc':hex(pc),'lr':hex(uc.reg_read(a.UC_ARM64_REG_X30))})
            if pc == b+0x3899b0:
                assert stage not in ('entry','pre')
                x=regs();sp=uc.reg_read(a.UC_ARM64_REG_SP)
                sequence=len(events);expected_types=[0xb,0xb,0xc,0xc,0xd,0xe,0xe,0xf]
                assert sequence<len(expected_types) and x[1]==expected_types[sequence] and x[2]==(0 if sequence<2 else 0xffff8001) and x[3]==(sequence+2 if sequence<2 else 0)
                gate('SVC')
                event={'pc':pc,'sp':sp,'x':[format(v,'x') for v in x],'served':True,'next':pc+4}
                # Contrato histórico corroborado; o wrapper faz a store posteriormente.
                values={0xc:0x8000000,0xd:0x7ff8000000,0xe:row['base']-0x4a000000-0x100000000,0xf:0x80000000}
                value=WORDS[profile][x[3]] if x[1]==0xb else values[x[1]]
                uc.reg_write(a.UC_ARM64_REG_X0,0);uc.reg_write(a.UC_ARM64_REG_X1,value)
                for i in range(2,18):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0)
                uc.reg_write(a.UC_ARM64_REG_PC,pc+4);event['out']=[format(v,'x') for v in regs()];events.append(event)
        def write(uc,access,addr,size,value,_):
            pc=uc.reg_read(a.UC_ARM64_REG_PC);writes.append([pc,addr,size,value])
            if stack<=addr and addr+size<=stack+65536:
                assert size<=8
                dirty[addr-stack:addr-stack+size]=b'\0'*size
                shadow[addr-stack:addr-stack+size]=(value & ((1<<(size*8))-1)).to_bytes(size,'little')
            if pc==b+0x3899b8:wrapper_stores.append({'pc':hex(pc),'address':hex(addr),'size':size,'value':hex(value & ((1<<64)-1))})
        def read(uc,access,addr,size,value,_):
            pc=uc.reg_read(a.UC_ARM64_REG_PC)
            if stack<=addr and addr+size<=stack+65536:
                if any(dirty[addr-stack:addr-stack+size]):raise AssertionError(f'SCRATCH_READ_HAZARD pc={pc:#x} address={addr:#x}')
                original=bytes(uc.mem_read(addr,size));instrumented=bytes(shadow[addr-stack:addr-stack+size])
                assert original==instrumented, f'Scratch observável em {pc:#x}: {addr:#x}'
                if b+0x3a8a60<=pc<b+0x3a8c60 and stack+0x7ec0<=addr<stack+0x7ed0:seed_reads.append([hex(pc),hex(addr),size])
        uc.hook_add(u.UC_HOOK_CODE,code);uc.hook_add(u.UC_HOOK_MEM_WRITE,write);uc.hook_add(u.UC_HOOK_MEM_READ,read)
        uc.emu_start(b+0x339af0,stop,count=20000)
        assert uc.reg_read(a.UC_ARM64_REG_PC)==row['stop_pc']==stop
        assert [*regs(),uc.reg_read(a.UC_ARM64_REG_SP)] == [int(v,16) for v in row['x']]
        assert [uc.reg_read(getattr(a,f'UC_ARM64_REG_Q{i}')) for i in range(32)] == [int(v,16) for v in row['v']]
        for k,key in [('NZCV','nzcv'),('FPCR','fpcr'),('FPSR','fpsr'),('TPIDR_EL0','tpidr'),('TPIDRRO_EL0','tpidrro')]:assert uc.reg_read(getattr(a,'UC_ARM64_REG_'+k))==row[key]
        if stage=='pre':events.append({'pc':stop,'sp':uc.reg_read(a.UC_ARM64_REG_SP),'x':[format(v,'x') for v in regs()],'served':False})
        assert events==row.get('svc_events',[]), 'Pedido/resposta NCE diferente do oracle'
        gate('SVC_STOP' if stage=='pre' else 'CHECKPOINT')
        native=bytes.fromhex(row['arena']);original=bytes(uc.mem_read(stack,65536));assert native==bytes(shadow),'Efeitos de instrumentação não explicados'
        global_page=bytes(uc.mem_read(b+0xccc000,4096));assert global_page==bytes.fromhex(row['global_page'])
        assert row['before']==0 and row['after']==0x20001 and global_page[0x500:0x508]==struct.pack('<Q',0x20001)
        if stage in ('first','second','return','first-memory','regions'):
            n=1 if stage=='first' else 2
            assert len(wrapper_stores)==(3 if stage=='first-memory' else 8 if stage=='regions' else n)
            for i,store in enumerate(wrapper_stores[:2]):assert int(store['address'],16)==stack+0x7ec0+i*8 and int(store['value'],16)==WORDS[profile][i+2]
        rng_state=global_page[0x1c:0x2c]
        storage=global_page[0x18:0x408]
        allocator_fields=[]
        if stage=='regions':
            gb=b-0x4a000000
            for offset,start,end in ((0x18,0x8000000,1<<39),(0x40,gb-0x100000000,gb-0x80000000)):
                fields=struct.unpack_from('<3Q',storage,offset+8)
                expected=(start>>12,(end>>12)+4,4)
                assert fields==expected
                allocator_fields.append({'object_offset':hex(offset),'fields':list(fields)})
        assert bytes.fromhex(row['storage'])==global_page[0x18:0x408]
        assert storage==self.historical_storage(stage,profile,b-0x4a000000)
        assert not any(hex(b+pc) in trace for pc in (0x339dc8,0x339e54,0x339ee4))
        if stage in ('return','first-memory','regions'):
            assert {'pc':hex(b+0x33a13c),'lr':hex(b+0x339cfc)} in returns
            assert rng_state==self.historical_rng(profile) and seed_reads
            covered=set()
            for _,addr,size in seed_reads:covered.update(range(int(addr,16)-stack-0x7ec0,int(addr,16)-stack-0x7ec0+size))
            assert set(range(16))<=covered
        return {'status':'DIFFERENTIAL_PASS_WITH_DECLARED_GATE_SCRATCH','stage':stage,'storage_1008_bytes_match':True,'historical_4_9_storage_1008_match':True,'strict_scratch_read_hazards':0,'allocator_fields':allocator_fields,'original_instruction_count':len(trace),'trace':trace,'relocations':relocated,'svc_events':events,'wrapper_stores':wrapper_stores,'seed_reads':seed_reads,'returns':returns,'rng_state':rng_state.hex(),'historical_rng_state_match':stage in ('return','first-memory','regions'),'gates':gates,'instrumentation_not_observed_by_original_reads':True,'full_arena_equivalence':native==original,'different_arena_offsets':[i for i,(x,y) in enumerate(zip(native,original)) if x!=y],'registers_fp_simd_tls_match':True}
