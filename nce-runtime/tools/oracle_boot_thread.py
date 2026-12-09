"""Oracle original 11C-5; serviços modelados e instrumentação separados."""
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


def expected_accounting():
    code=0
    for name in ('rtld','main','sdk','subsdk0','subsdk1','subsdk2'):
        module=SparseNso(ROOT/'private/extracted/exefs'/name,False)
        pages=set()
        for segment in module.segments:
            if segment['size']:pages.update(range(segment['offset']//4096,(segment['end']+4095)//4096))
        code+=len(pages)*4096
    return {'used':code,'total':0x80000000,'code':code,'normal':0,'main_stack':0,
            'resource_free':0x80000000-code,'maximum':0x200000000,'secure':0,
            'secure_non_default':0,'provenance':'MODELED_PROCESS_RESOURCE_BUDGET'}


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
        stop = b + {'entry':0x33a0d0,'pre':0x3899b0,'first':0x33a10c,'second':0x33a128,'return':0x339d0c,'first-memory':0x339d20,'regions':0x339d78,'pre-query':0x389818,'query':0x338574,'priority':0x3385a8,'setup-entry':0x333fb0,'setup-return':0x3385bc,'thread-id':0x3385d0,'impl-return':0x3349b0,'tlr-store':0x3349e4,'threadmanager-return':0x339d7c,'sdk-progress':0x3899b0,'sdk-accounted':0x389818}[stage]
        completion=stage in ('threadmanager-return','sdk-progress','sdk-accounted')
        tls_path=stage in ('impl-return','tlr-store','threadmanager-return','sdk-progress','sdk-accounted')
        setup_path = stage in ('setup-entry','setup-return','thread-id','impl-return','tlr-store','threadmanager-return','sdk-progress','sdk-accounted')
        accounting=expected_accounting() if stage=='sdk-accounted' else None
        if accounting:assert row['accounting']==accounting
        uc = u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
        pages = (0x333000,0x334000,0x336000,0x338000,0x339000,0x33a000,0x389000,0x3a8000,0x536000,0x537000,0x53b000,0xc33000,0xc34000,0xc36000,0xc3a000,0xccc000,0x50a000,0x522000,0xc29000,0x9ee000,0x32e000,0x330000,0x337000,0x532000,0x533000,0x52b000,0xc2e000,0xc32000)
        for off in pages:
            uc.mem_map(b+off,4096);uc.mem_write(b+off,m.read(off,4096))
        wanted = {0xc3ac90,0xc3ac10,0xc344d8,0xc34508,0xc33ec8}
        if stage in ('return','first-memory','regions','pre-query','query','priority','setup-entry','setup-return','thread-id','impl-return','tlr-store','threadmanager-return','sdk-progress','sdk-accounted'):wanted |= {0xc34540,0xc367c8}
        if stage in ('regions','pre-query','query','priority','setup-entry','setup-return','thread-id','impl-return','tlr-store','threadmanager-return','sdk-progress','sdk-accounted'):wanted|={0xc34510,0xc34518,0xc34520}
        wanted|={0xc34528,0xc34458}
        if setup_path:wanted|={0xc344d0,0xc29d98,0xc33ed0}
        if completion:wanted|={0xc33ed8,0xc33ee8}
        if stage in ('sdk-progress','sdk-accounted'):wanted|={0xc34530,0xc34538,0xc2e480,0xc344a8,0xc32548,0xc33f10}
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
        tlr_page=0x08020000;tlr=tlr_page+0x200;thread_pointer=tlr+0x2000
        expected_tlr=bytearray(512);expected_tlr[0x1f0:0x1f8]=struct.pack('<Q',thread_pointer)
        if tls_path:
            assert row['tlr_base']==tlr and row['thread_pointer']==thread_pointer
            assert bytes.fromhex(row['initial_tlr'])==bytes(expected_tlr)
            page=bytearray(b'\xa5'*4096);page[0x200:0x400]=expected_tlr
            uc.mem_map(tlr_page,4096);uc.mem_write(tlr_page,bytes(page))

        for i in range(31):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0xcafe000000000000+i)
        for i,value in {0:0x20001,1:stack+0x1000,18:0x1818181818181818,30:row['initial_lr']}.items():uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),value)
        uc.reg_write(a.UC_ARM64_REG_SP,stack+0x8000)
        for i in range(32):uc.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),((0x8877665544330000+i)<<64)|(0x1122334455660000+i))
        states = {'NZCV':0xa0000000,'FPCR':0x400000,'FPSR':0x08000001,'TPIDR_EL0':0x1122334455667788,'TPIDRRO_EL0':0x8877665544332211}
        if tls_path:states['TPIDR_EL0']=0;states['TPIDRRO_EL0']=tlr
        for k,value in states.items():uc.reg_write(getattr(a,'UC_ARM64_REG_'+k),value)
        trace=[];writes=[];events=[];gates=[];seed_reads=[];wrapper_stores=[];returns=[];dirty=bytearray(65536);query_proof={};service_writes=[];page_stores=[];priority_stores=[];id_stores=[];setup_entry={};nested_entries=[];tls_events=[];tlr_dirty=bytearray(4096);tlr_reads=[];tlr_writes=[];thread_pointer_reads=[]
        def regs():return [uc.reg_read(getattr(a,f'UC_ARM64_REG_X{i}')) for i in range(31)]
        def gate(kind):
            x=regs();sp=uc.reg_read(a.UC_ARM64_REG_SP);off=sp-stack-32
            assert 0<=off<=65536-32
            data=struct.pack('<4Q',x[0],x[1],x[16],x[17]);shadow[off:off+32]=data
            dirty[off:off+32]=b'\x01'*32
            if fault_hazard is True and kind=='SVC6':dirty[off+32]=1
            gates.append({'kind':kind,'offset':off,'bytes':data.hex()})
        def code(uc,pc,size,_):
            trace.append(hex(pc))
            if pc in (b+0x33a13c,b+0x3a8a30,b+0x339f14,b+0x3899c0,b+0x389828,b+0x389878,b+0x334094,b+0x50a4a4,b+0x339914,b+0x389990,b+0x3385ec,b+0x339fc8,b+0x33a084,b+0x334d54,b+0x336a3c,b+0x339dc4):returns.append({'pc':hex(pc),'lr':hex(uc.reg_read(a.UC_ARM64_REG_X30))})
            if tls_path and pc in (b+0x3385d0,b+0x3385d8,b+0x3349dc,b+0x339f40,b+0x33a02c):
                read_site=pc!=b+0x3385d8;x=regs()
                assert read_site or x[8]==thread_pointer
                event={'pc':pc,'kind':'MRS' if read_site else 'MSR','reg':8,'x8':x[8],'sp':uc.reg_read(a.UC_ARM64_REG_SP),'tpidr':uc.reg_read(a.UC_ARM64_REG_TPIDR_EL0),'tpidrro':uc.reg_read(a.UC_ARM64_REG_TPIDRRO_EL0)}
                tls_events.append(event);gate('TLS_MRS' if read_site else 'TLS_MSR')
                # Unicorn executa os words MRS/MSR originais usando seus sysregs virtuais.
            if pc in (b+0x5226c0,b+0x50a370,b+0x536920,b+0x339f10,b+0x536930,b+0x339910):
                if setup_entry:nested_entries.append({'pc':hex(pc),'x0':hex(uc.reg_read(a.UC_ARM64_REG_X0)),'lr':hex(uc.reg_read(a.UC_ARM64_REG_X30))})
            if pc==b+0x333fb0:
                x=regs();address=x[0]
                assert b+0xccc018<=address and address+448<=b+0xccc408
                assert x[1:6]==[0,0,stack,65536,16] and x[30]==b+0x3385ac
                setup_entry.update({'x':list(map(hex,x)),'sp':hex(uc.reg_read(a.UC_ARM64_REG_SP)),'this':address,'before':bytes(uc.mem_read(address,448)).hex()})
            if pc==b+0x389980:
                assert stage in ('thread-id','impl-return','tlr-store','threadmanager-return','sdk-progress','sdk-accounted')
                x=regs();sp=uc.reg_read(a.UC_ARM64_REG_SP)
                assert x[1]==0x20001 and x[0]==stack+0x7e70 and x[30]==b+0x3385c0
                gate('SVC25');event={'pc':pc,'sp':sp,'x':[format(v,'x') for v in x],'served':True,'next':pc+4}
                uc.reg_write(a.UC_ARM64_REG_X0,0);uc.reg_write(a.UC_ARM64_REG_X1,0x1122334455667788)
                for i in range(2,18):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0)
                uc.reg_write(a.UC_ARM64_REG_PC,pc+4);event['out']=[format(v,'x') for v in regs()];events.append(event)
            if pc==b+0x389818:
                if stage=='sdk-accounted' and len(events)==15:
                    assert regs()[2]==stack+0x1000 and regs()[30]==b+0x339b40
                    uc.emu_stop();return
                assert stage in ('query','priority','setup-entry','setup-return','thread-id','impl-return','tlr-store','threadmanager-return','sdk-progress','sdk-accounted')
                x=regs();sp=uc.reg_read(a.UC_ARM64_REG_SP);mi=x[0];pi=struct.unpack('<Q',uc.mem_read(sp,8))[0]
                assert x[2]==stack+0x7ec0 and mi==stack+0x7e78 and pi==stack+0x7ea8 and sp==stack+0x7e50 and x[30]==b+0x338568
                query_proof.update({'query':x[2],'memory_info_destination':mi,'page_info_destination':pi,'original_before':bytes(uc.mem_read(mi,40)).hex(),'shadow_before':bytes(shadow[mi-stack:mi-stack+40]).hex(),'original_page_before':struct.unpack('<I',uc.mem_read(pi,4))[0],'shadow_page_before':int.from_bytes(shadow[pi-stack:pi-stack+4],'little')})
                gate('SVC6');event={'pc':pc,'sp':sp,'x':[format(v,'x') for v in x],'served':True,'next':pc+4}
                data=struct.pack('<QQIIIIII',stack,65536,4,0,3,0,0,0)
                uc.mem_write(mi,data);shadow[mi-stack:mi-stack+40]=data;dirty[mi-stack:mi-stack+40]=b'\0'*40
                service_writes.append({'category':'MODELED_MEMORYINFO40','address':hex(mi),'size':40,'bytes':data.hex()})
                uc.reg_write(a.UC_ARM64_REG_X0,0);uc.reg_write(a.UC_ARM64_REG_X1,0)
                for i in range(2,18):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0)
                uc.reg_write(a.UC_ARM64_REG_PC,pc+4);event['out']=[format(v,'x') for v in regs()];events.append(event)
            if pc==b+0x389868:
                assert stage in ('priority','setup-entry','setup-return','thread-id','impl-return','tlr-store','threadmanager-return','sdk-progress','sdk-accounted')
                x=regs();sp=uc.reg_read(a.UC_ARM64_REG_SP);assert x[1]==0x20001 and struct.unpack('<Q',uc.mem_read(b+0xccc500,8))[0]==0x20001
                gate('SVC0C');event={'pc':pc,'sp':sp,'x':[format(v,'x') for v in x],'served':True,'next':pc+4}
                uc.reg_write(a.UC_ARM64_REG_X0,0);uc.reg_write(a.UC_ARM64_REG_X1,44)
                for i in range(2,18):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0)
                uc.reg_write(a.UC_ARM64_REG_PC,pc+4);event['out']=[format(v,'x') for v in regs()];events.append(event)
            if pc == b+0x3899b0:
                if stage=='sdk-progress' and regs()[1]==0x16:
                    assert len(events)==13 and regs()[30]==b+0x337ce8
                    uc.emu_stop();return
                assert stage not in ('entry','pre')
                x=regs();sp=uc.reg_read(a.UC_ARM64_REG_SP)
                sequence=len(events);expected_types={i:v for i,v in enumerate([0xb,0xb,0xc,0xc,0xd,0xe,0xe,0xf])}
                if completion:expected_types.update({11:2,12:3})
                if stage=='sdk-accounted':expected_types.update({13:0x16,14:0x15})
                assert sequence in expected_types and x[1]==expected_types[sequence] and x[2]==(0 if sequence<2 else 0xffff8001) and x[3]==(sequence+2 if sequence<2 else 0)
                gate('SVC')
                event={'pc':pc,'sp':sp,'x':[format(v,'x') for v in x],'served':True,'next':pc+4}
                # Contrato histórico corroborado; o wrapper faz a store posteriormente.
                values={2:0x2000000000,3:0x1000000000,0xc:0x8000000,0xd:0x7ff8000000,0xe:row['base']-0x4a000000-0x100000000,0xf:0x80000000}
                if stage=='sdk-accounted':values.update({0x16:accounting['used'],0x15:accounting['total']})
                value=WORDS[profile][x[3]] if x[1]==0xb else values[x[1]]
                uc.reg_write(a.UC_ARM64_REG_X0,0);uc.reg_write(a.UC_ARM64_REG_X1,value)
                for i in range(2,18):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0)
                uc.reg_write(a.UC_ARM64_REG_PC,pc+4);event['out']=[format(v,'x') for v in regs()];events.append(event)
        def write(uc,access,addr,size,value,_):
            pc=uc.reg_read(a.UC_ARM64_REG_PC)
            if tls_path and tlr<=addr and addr+size<=tlr+512:
                tlr_dirty[addr-tlr_page:addr-tlr_page+size]=b'\0'*size
                tlr_writes.append({'pc':hex(pc),'address':hex(addr),'size':size,'value':hex(value)})
            writes.append([pc,addr,size,value])
            if stack<=addr and addr+size<=stack+65536:
                assert size<=8
                dirty[addr-stack:addr-stack+size]=b'\0'*size
                shadow[addr-stack:addr-stack+size]=(value & ((1<<(size*8))-1)).to_bytes(size,'little')
            if pc==b+0x389820:page_stores.append({'pc':hex(pc),'address':hex(addr),'size':size,'value':value})
            if pc==b+0x389988:id_stores.append({'pc':hex(pc),'address':hex(addr),'size':size,'value':value})
            if pc==b+0x389870:priority_stores.append({'pc':hex(pc),'address':hex(addr),'size':size,'value':value})
            if pc==b+0x3899b8:wrapper_stores.append({'pc':hex(pc),'address':hex(addr),'size':size,'value':hex(value & ((1<<64)-1))})
        def read(uc,access,addr,size,value,_):
            pc=uc.reg_read(a.UC_ARM64_REG_PC)
            if tls_path and tlr<=addr and addr+size<=tlr+512:
                if fault_hazard=='tlr':tlr_dirty[addr-tlr_page]=1
                assert not any(tlr_dirty[addr-tlr_page:addr-tlr_page+size]), 'SCRATCH_READ_HAZARD_TLR'
                tlr_reads.append({'pc':hex(pc),'address':hex(addr),'size':size,'value':bytes(uc.mem_read(addr,size)).hex()})
            if tls_path and thread_pointer<=addr<thread_pointer+16:thread_pointer_reads.append(hex(pc));raise AssertionError('UNEXPECTED_THREAD_POINTER_DEREFERENCE')
            if stack+0x1000<=addr<stack+0x1010:raise AssertionError('UNKNOWN_STARTUP_BUFFER_READ')
            if stack<=addr and addr+size<=stack+65536:
                if fault_hazard=='setup' and pc==b+0x334090:dirty[addr-stack]=1
                if any(dirty[addr-stack:addr-stack+size]):raise AssertionError(f'SCRATCH_READ_HAZARD pc={pc:#x} address={addr:#x}')
                original=bytes(uc.mem_read(addr,size));instrumented=bytes(shadow[addr-stack:addr-stack+size])
                assert original==instrumented, f'Scratch observável em {pc:#x}: {addr:#x}'
                if b+0x3a8a60<=pc<b+0x3a8c60 and stack+0x7ec0<=addr<stack+0x7ed0:seed_reads.append([hex(pc),hex(addr),size])
        uc.hook_add(u.UC_HOOK_CODE,code);uc.hook_add(u.UC_HOOK_MEM_WRITE,write);uc.hook_add(u.UC_HOOK_MEM_READ,read)
        uc.emu_start(b+0x339af0,0 if stage in ("sdk-progress","sdk-accounted") else stop,count=20000)
        assert uc.reg_read(a.UC_ARM64_REG_PC)==row['stop_pc']==stop
        assert [*regs(),uc.reg_read(a.UC_ARM64_REG_SP)] == [int(v,16) for v in row['x']]
        assert [uc.reg_read(getattr(a,f'UC_ARM64_REG_Q{i}')) for i in range(32)] == [int(v,16) for v in row['v']]
        for k,key in [('NZCV','nzcv'),('FPCR','fpcr'),('FPSR','fpsr'),('TPIDR_EL0','tpidr'),('TPIDRRO_EL0','tpidrro')]:assert uc.reg_read(getattr(a,'UC_ARM64_REG_'+k))==row[key]
        if stage=='pre':events.append({'pc':stop,'sp':uc.reg_read(a.UC_ARM64_REG_SP),'x':[format(v,'x') for v in regs()],'served':False})
        if stage=='pre-query':events.append({'pc':stop,'sp':uc.reg_read(a.UC_ARM64_REG_SP),'x':[format(v,'x') for v in regs()],'served':False})
        if stage in ('sdk-progress','sdk-accounted'):events.append({'pc':stop,'sp':uc.reg_read(a.UC_ARM64_REG_SP),'x':[format(v,'x') for v in regs()],'served':False})
        assert events==row.get('svc_events',[]), 'Pedido/resposta NCE diferente do oracle'
        gate('SVC_STOP' if stage in ('pre','pre-query','sdk-progress','sdk-accounted') else 'CHECKPOINT')
        native=bytes.fromhex(row['arena']);original=bytes(uc.mem_read(stack,65536));assert native==bytes(shadow),'Efeitos de instrumentação não explicados'
        global_page=bytes(uc.mem_read(b+0xccc000,4096));assert global_page==bytes.fromhex(row['global_page']), 'GLOBAL_PAGE_MISMATCH'
        assert row['before']==0 and row['after']==0x20001 and global_page[0x500:0x508]==struct.pack('<Q',0x20001)
        assert len(wrapper_stores)==(12 if stage=="sdk-accounted" else 10 if stage=="sdk-progress" else 8)
        assert global_page[0x1c:0x2c]==self.historical_rng(profile)
        historical=self.historical_storage('regions',profile,b-0x4a000000)
        if not setup_path or stage=='setup-entry':assert global_page[0x18:0x408]==historical
        elif stage not in ('tlr-store','threadmanager-return','sdk-progress','sdk-accounted'):assert global_page[0x18:0x88]==historical[:0x70] and global_page[0x248:0x408]==historical[0x230:]
        else:assert global_page[0x18:0x80]==historical[:0x68]
        assert bytes.fromhex(row['storage'])==global_page[0x18:0x408]
        assert row['query']==stack+0x7ec0 and row['mi_address']==stack+0x7e78 and row['pi_address']==stack+0x7ea8
        if stage=='pre-query':
            assert row['mi_before']==bytes(shadow[0x7e78:0x7ea0]).hex()
            assert row['pi_before']==int.from_bytes(shadow[0x7ea8:0x7eac],'little')
            query_proof={'original_before':bytes(uc.mem_read(stack+0x7e78,40)).hex(),'shadow_before':row['mi_before'],'original_page_before':struct.unpack('<I',uc.mem_read(stack+0x7ea8,4))[0],'shadow_page_before':row['pi_before']}
        else:
            assert row['mi_before']==query_proof['shadow_before'] and row['pi_before']==query_proof['shadow_page_before']
            assert row['pi_after']==row['pi_before']
            assert row['mi_after']==service_writes[0]['bytes']==bytes(uc.mem_read(stack+0x7e78,40)).hex()
            assert page_stores==[{'pc':hex(b+0x389820),'address':hex(stack+0x7ea8),'size':4,'value':0}]
            if not completion:assert struct.unpack('<I',uc.mem_read(stack+0x7ea8,4))[0]==0
            assert {'pc':hex(b+0x389828),'lr':hex(b+0x338568)} in returns
            if stage in ('priority','setup-entry','setup-return','thread-id','impl-return','tlr-store','threadmanager-return','sdk-progress','sdk-accounted'):
                assert priority_stores==[{'pc':hex(b+0x389870),'address':hex(stack+0x7eac),'size':4,'value':44}]
                assert {'pc':hex(b+0x389878),'lr':hex(b+0x338588)} in returns
                if stage in ('priority','setup-entry'):assert uc.reg_read(a.UC_ARM64_REG_X3)==stack and uc.reg_read(a.UC_ARM64_REG_X4)==65536 and uc.reg_read(a.UC_ARM64_REG_X5)==16
        if stage=='setup-entry':
            # O checkpoint para antes do primeiro opcode; captura dinâmica original.
            setup_entry.update({'x':list(map(hex,regs())),'sp':hex(uc.reg_read(a.UC_ARM64_REG_SP)),'this':regs()[0],'before':bytes(uc.mem_read(regs()[0],448)).hex()})
        if setup_path:
            address=setup_entry['this'];assert row['thread_this']==address
            assert bytes.fromhex(row['thread_view'])==bytes(uc.mem_read(address,448))
            if stage!='setup-entry':
                assert {'pc':hex(b+0x334094),'lr':hex(b+0x3385ac)} in returns
                assert {int(r['pc'],16)-b for r in nested_entries}>={0x5226c0,0x50a370,0x536920,0x339f10,0x536930,0x339910}
                assert struct.unpack('<I',uc.mem_read(address+0x1b0,4))[0]==0x20001
            if stage in ('thread-id','impl-return','tlr-store','threadmanager-return','sdk-progress','sdk-accounted'):
                assert id_stores==[{'pc':hex(b+0x389988),'address':hex(stack+0x7e70),'size':8,'value':0x1122334455667788}]
                assert {'pc':hex(b+0x389990),'lr':hex(b+0x3385c0)} in returns
                assert struct.unpack('<Q',uc.mem_read(address+0x1b8,8))[0]==0x1122334455667788
        if tls_path:
            assert row['restored'] is True, 'HOST_CONTEXT_RESTORATION'
            assert tls_events==row['tls_events'], 'TLS_EVENTS_MISMATCH'
            expected_page=bytearray(b'\xa5'*4096);expected_page[0x200:0x400]=expected_tlr
            if stage in ('tlr-store','threadmanager-return','sdk-progress','sdk-accounted'):expected_page[0x3f8:0x400]=struct.pack('<Q',setup_entry['this'])
            assert bytes(uc.mem_read(tlr_page,4096))==bytes.fromhex(row['tlr_page'])==bytes(expected_page), 'TLR_MEMORY_MISMATCH'
            assert tlr_reads[:1]==[{'pc':hex(b+0x3385d4),'address':hex(tlr+0x1f0),'size':8,'value':struct.pack('<Q',thread_pointer).hex()}]
            assert tlr_writes==([{'pc':hex(b+0x3349e0),'address':hex(tlr+0x1f8),'size':8,'value':hex(setup_entry['this'])}] if stage in ('tlr-store','threadmanager-return','sdk-progress','sdk-accounted') else [])
            assert {'pc':hex(b+0x3385ec),'lr':hex(b+0x3349b0)} in returns
        storage_writes=[{'pc':hex(pc),'offset':hex(addr-(b+0xccc018)),'size':size} for pc,addr,size,_ in writes if b+0xccc018<=addr and addr+size<=b+0xccc408]
        rng_state=global_page[0x1c:0x2c];allocator_fields=[]
        return {'status':'DIFFERENTIAL_PASS_WITH_DECLARED_GATE_SCRATCH','stage':stage,'query_proof':query_proof,'service_writes':service_writes,'page_stores':page_stores,'priority_stores':priority_stores,'original_storage_writes':storage_writes,'storage_1008_bytes_match':True,'historical_4_9_storage_1008_match':not setup_path or stage=='setup-entry','threadtype_448_match':bool(setup_path),'tls_events':tls_events,'tlr_reads':tlr_reads,'tlr_writes':tlr_writes,'thread_pointer_dereferences':thread_pointer_reads,'logical_tlr_512_and_backing_page_match':bool(tls_path),'setup_entry':setup_entry,'nested_setup_entries':nested_entries,'thread_id_stores':id_stores,'strict_scratch_read_hazards':0,'allocator_fields':allocator_fields,'original_instruction_count':len(trace),'trace':trace,'relocations':relocated,'svc_events':events,'wrapper_stores':wrapper_stores,'seed_reads':seed_reads,'returns':returns,'rng_state':rng_state.hex(),'historical_rng_state_match':True,'gates':gates,'instrumentation_not_observed_by_original_reads':True,'full_arena_equivalence':native==original,'different_arena_offsets':[i for i,(x,y) in enumerate(zip(native,original)) if x!=y],'registers_fp_simd_tls_match':True}

def validate_threadmanager_observation(row):
    """Invariantes funcionais finais; não equivale a replay instrucional de cada cenário."""
    assert row['status']=='CHECKPOINT' and row['restored'] is True
    b=row['base'];stage=row['stage'];storage=bytes.fromhex(row['storage']);page=bytes.fromhex(row['tlr_page'])
    assert len(storage)==1008 and len(page)==4096
    node=int.from_bytes(page[0x3f8:0x400],'little');assert node==row['thread_this']
    start=b+0xccc018;assert start<=node and node+448<=start+1008
    def word(address,width=8):
        offset=address-start;assert 0<=offset<=1008-width
        return int.from_bytes(storage[offset:offset+width],'little')
    manager=node-8;head=manager+0x1d0;lock=manager+0x1c8
    assert row['lock']=={'address':lock,'before':0,'held':0x20001,'final':0,'enter_seen':True,'leave_seen':True}
    assert word(node)==word(node+8)==head and word(head)==word(head+8)==node
    assert word(manager+0x1e8,4)==1 and word(manager+0x1e0)==65536
    assert storage[manager+0x188-start:manager+0x188-start+11]==b'MainThread\0'
    assert word(node+0x1a0)==node+0x180 and word(node+0x1b0,4)==0x20001 and word(node+0x1b8)==0x1122334455667788
    expected=bytearray(b'\xa5'*4096);expected[0x200:0x400]=b'\0'*512
    expected[0x3f0:0x3f8]=(0x08022200).to_bytes(8,'little');expected[0x3f8:0x400]=node.to_bytes(8,'little')
    assert page==bytes(expected) and row['tpidr']==0x08022200 and row['tpidrro']==0x08020200
    assert row['x'][18]=='c' and int(row['x'][22],16)==row['stack']+0x1000
    expected_vectors=['0'*32]+[f'{0x8877665544330000+i:016x}{0x1122334455660000+i:016x}' for i in range(1,32)]
    assert row['v']==expected_vectors and row['fpcr']==0x400000 and row['fpsr']==0x08000001
    assert row['nzcv']==0x60000000  # CMP original de Leave: igualdade; retries não mudam o resultado.
    assert int(row['x'][31],16)==row['stack']+(0x7f30 if stage=='sdk-accounted' else 0x7f00) and int(row['x'][29],16)==row['stack']+(0x7ff0 if stage=='sdk-accounted' else 0x7f30)
    assert all(int(row['x'][i],16)==0xcafe000000000000+i for i in (20,21,23,24,25,26,27,28))
    assert [r['pc']-b for r in row['tls_events']]==[0x3385d0,0x3385d8,0x3349dc,0x339f40,0x33a02c]
    if stage=='threadmanager-return':assert row['stop_pc']==row['lr']==b+0x339d7c
    elif stage=='sdk-accounted':
        account=expected_accounting();assert row['accounting']==account
        assert row['stop_pc']==b+0x389818 and row['lr']==b+0x339b40
        assert row['saved_caller_lr']==row['initial_lr']
        assert len(row['svc_events'])==16
        for rec,selector in zip(row['svc_events'][13:15],(0x16,0x15)):
            assert rec['served'] and int(rec['x'][1],16)==selector
            assert int(rec['out'][0],16)==0 and int(rec['out'][1],16)==account['used' if selector==0x16 else 'total']
            assert all(int(v,16)==0 for v in rec['out'][2:18]) and rec['out'][18:]==rec['x'][18:]
        last=row['svc_events'][-1];assert not last['served'] and last['pc']==b+0x389818
        assert int(last['x'][2],16)==row['stack']+0x1000
        assert int(last['x'][0],16)==row['stack']+0x7f88 and int(last['x'][1],16)==row['stack']+0x7f80
    else:
        assert stage=='sdk-progress' and row['stop_pc']==b+0x3899b0 and row['lr']==b+0x337ce8
        assert row['saved_caller_lr']==b+0x339b30
        assert word(start+0x3a0)==0x2000000000 and word(start+0x3a8)==0x1000000000
        assert word(start+0x388)==word(start+0x390)==start+0x388 and word(start+0x398)==0
        assert storage[0x3b0]==1 and word(start+0x3e0)==0
        tail=row['svc_events'][-3:];assert len(row['svc_events'])==14
        for rec,selector,value in zip(tail,(2,3,0x16),(0x2000000000,0x1000000000,None)):
            assert int(rec['x'][1],16)==selector and int(rec['x'][2],16)==0xffff8001 and int(rec['x'][3],16)==0
            if value is None:assert not rec['served']
            else:
                assert rec['served'] and int(rec['out'][0],16)==0 and int(rec['out'][1],16)==value
                assert all(int(x,16)==0 for x in rec['out'][2:18]) and rec['out'][18:]==rec['x'][18:]
    return {'status':'FUNCTIONAL_NATIVE_PASS','scope':'Final lock/list/metadata/ThreadType/storage/TLR and original control-flow contracts, not full instruction equivalence','lock_lifecycle':'0→boot_handle→0 via original instructions','list':'one node plus sentinel, expected circular topology','node':hex(node),'lock':hex(lock),'threadmanager_return':True,'osresource_return':stage in ('sdk-progress','sdk-accounted'),'blocked_service':'QueryMemory opaque bootstrap input' if stage=='sdk-accounted' else 'GetInfo0x16' if stage=='sdk-progress' else None,'exclusive_retry_count_compared':False}


def verify_rtld_entry(row, full=True, main_gate=False):
    """Prefixo original rtld; primeira SVC não recebe resposta nem inicia o SDK."""
    discover=row['stage']=='rtld-discover' or main_gate
    assert row['status']==('CONTINUOUS_RTLD_ZERO_PROGRESS' if main_gate else 'PARTIAL_RTLD_ENUMERATION_PROGRESS' if discover else 'PARTIAL_ORIGINAL_RTLD_EXECUTION')
    assert row['host_restored'] and row['response_supplied']==discover
    m=SparseNso(ROOT/'private/extracted/exefs/rtld',False);b=row['base'];stack=row['stack']
    assert m.image_size==0x4000
    if not main_gate:assert row['stop_pc']==b+(0x538 if discover else 0x16e8)
    gb=stack-0x2f0000000
    main=SparseNso(ROOT/'private/extracted/exefs/main',False) if discover else None
    if discover:
        assert row['candidate']==gb and row['bss_begin']==gb+main.mod_fields['bss_start']
        assert row['bss_size']==main.mod_fields['bss_end']-main.mod_fields['bss_start']>64<<20
        if not main_gate:assert not row['module_object_initialized'] and len(row['queries'])==2
        expected=[(0,0,gb,0,0),(gb,gb,(main.segments[0]['end']+4095)&~4095,3,5)]
        for event,(query,base,size,kind,permission) in zip(row['queries'],expected):
            assert event['address']==query and event['mi']==struct.pack('<QQIIIIII',base,size,kind,0,permission,0,0,0).hex()
            assert event['destination']==stack+0x7f78 and event['page_destination']==stack+0x7f70
        if not main_gate:assert int(row['x'][21],16)==gb and int(row['x'][23],16)==gb+main.mod0
        if not full:return {'status':'FUNCTIONAL_RTLD_ENUMERATION_PASS','module':'main header recognized; object initialization blocked','bss_clear_executed':False,'query_roundtrips':2,'full_differential':False}

    assert row['bootstrap_pointer']==b+0x4000
    if not main_gate:assert row['start_slot']==stack-0x2f0000000+0x4a000000+0x29d9e0
    uc=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM);uc.mem_map(b,0x4000)
    for seg in m.segments:uc.mem_write(b+seg['offset'],seg['content'])
    if not main_gate:uc.mem_write(b+0x3170,struct.pack('<Q',row['start_slot']))
    uc.mem_map(stack,65536);uc.mem_write(stack,b'\xcc'*65536)
    if main_gate:
        for seg in main.segments:
            start=seg['offset']&~4095;end=(seg['end']+4095)&~4095
            uc.mem_map(gb+start,end-start);uc.mem_write(gb+seg['offset'],seg['content'])
        def lazy_bss(uc,access,addr,size,value,_):
            assert gb+main.bss_start<=addr and addr+size<=gb+main.bss_end,'ORACLE_UNSUPPORTED_ADDRESS'
            low=addr&~4095;high=(addr+size+4095)&~4095
            uc.mem_map(low,high-low);return True
        uc.hook_add(u.UC_HOOK_MEM_UNMAPPED,lazy_bss)
    elif discover:uc.mem_map(gb,4096);uc.mem_write(gb,main.read(0,4096))
    for i in range(31):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0xcafe000000000000+i)
    for i in range(32):uc.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),((0x8877665544330000+i)<<64)|(0x1122334455660000+i))
    for reg,val in [('X0',0),('X1',0x20001),('X18',0x1818181818181818),('X30',row['initial_lr']),('SP',stack+0x8000),('NZCV',0xa0000000),('FPCR',0x400000),('FPSR',0x08000001),('TPIDR_EL0',0x1122334455667788),('TPIDRRO_EL0',0x8877665544332211)]:uc.reg_write(getattr(a,'UC_ARM64_REG_'+reg),val)
    visited=[];dirty=bytearray(65536);shadow=bytearray(b'\xcc'*65536);events=[];page_stores=[]
    def gate(uc):
        offset=uc.reg_read(a.UC_ARM64_REG_SP)-stack-32
        assert 0<=offset<=65536-32
        shadow[offset:offset+32]=struct.pack('<4Q',*[uc.reg_read(getattr(a,f'UC_ARM64_REG_X{i}')) for i in (0,1,16,17)])
        dirty[offset:offset+32]=b'\x01'*32
    def write(uc,access,addr,size,value,_):
        if stack<=addr and addr+size<=stack+65536:
            assert size<=8
            offset=addr-stack;shadow[offset:offset+size]=(value&((1<<(size*8))-1)).to_bytes(size,'little');dirty[offset:offset+size]=b'\0'*size
        if uc.reg_read(a.UC_ARM64_REG_PC)==b+0x16f0:page_stores.append((addr,size,value))
    def read(uc,access,addr,size,value,_):
        if stack<=addr and addr+size<=stack+65536:
            assert not any(dirty[addr-stack:addr-stack+size]),f'SCRATCH_READ_HAZARD_RTLD {addr:#x}'
            assert bytes(uc.mem_read(addr,size))==bytes(shadow[addr-stack:addr-stack+size])
    def stop(uc,pc,size,_):
        if main_gate and pc==b+0x1810 and uc.reg_read(a.UC_ARM64_REG_X2)==0x474d1a20:
            values=[uc.reg_read(getattr(a,f'UC_ARM64_REG_X{i}')) for i in range(31)]+[uc.reg_read(a.UC_ARM64_REG_SP)]
            assert values==[int(v,16) for v in row['zero_before_x']]
            gate(uc);p=values[0];n=values[2]
            for i,value in enumerate([0,p+n-8,8,0,p+n+56,0,24,p+24,24],8):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),value)
            uc.reg_write(a.UC_ARM64_REG_Q0,0);uc.reg_write(a.UC_ARM64_REG_NZCV,0x60000000)
            uc.reg_write(a.UC_ARM64_REG_PC,b+0x1944);return
        if pc in (b,b+0x2e0,b+0x440,b+0x16e8):visited.append(hex(pc-b))
        if pc==b+0x538 and discover and not main_gate:
            gate(uc);uc.emu_stop();return
        if pc==b+0x16e8:
            if not discover:uc.emu_stop();return
            if main_gate and len(events)==2:
                gate(uc);uc.emu_stop();return
            assert len(events)<2
            native=row['queries'][len(events)]
            sp=uc.reg_read(a.UC_ARM64_REG_SP);mi=uc.reg_read(a.UC_ARM64_REG_X0);query=uc.reg_read(a.UC_ARM64_REG_X2)
            pi=int.from_bytes(uc.mem_read(sp,8),'little')
            assert (query,mi,pi,sp,uc.reg_read(a.UC_ARM64_REG_X30))==(native['address'],native['destination'],native['page_destination'],native['sp'],native['lr'])
            gate(uc)
            data=struct.pack('<QQIIIIII',*expected[len(events)][1:4],0,expected[len(events)][4],0,0,0)
            uc.mem_write(mi,data);shadow[mi-stack:mi-stack+40]=data;dirty[mi-stack:mi-stack+40]=b'\0'*40
            uc.reg_write(a.UC_ARM64_REG_X0,0);uc.reg_write(a.UC_ARM64_REG_X1,0)
            for i in range(2,18):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0)
            uc.reg_write(a.UC_ARM64_REG_PC,pc+4);events.append(native)

    uc.hook_add(u.UC_HOOK_CODE,stop)
    if discover:uc.hook_add(u.UC_HOOK_MEM_WRITE,write);uc.hook_add(u.UC_HOOK_MEM_READ,read)
    uc.emu_start(b,0,count=20000000 if main_gate else 20000)
    if main_gate:
        assert uc.reg_read(a.UC_ARM64_REG_PC)==b+0x16e8 and row['main_constructed']
        values=[uc.reg_read(getattr(a,f'UC_ARM64_REG_X{i}')) for i in range(31)]+[uc.reg_read(a.UC_ARM64_REG_SP)]
        assert values==[int(v,16) for v in row['main_x']]
        assert [uc.reg_read(getattr(a,f'UC_ARM64_REG_Q{i}')) for i in range(32)]==[int(v,16) for v in row['main_v']]
        for reg,key in [('NZCV','main_nzcv'),('FPCR','main_fpcr'),('FPSR','main_fpsr'),('TPIDR_EL0','main_tpidr'),('TPIDRRO_EL0','main_tpidrro')]:assert uc.reg_read(getattr(a,'UC_ARM64_REG_'+reg))==row[key]
        assert bytes(uc.mem_read(gb+main.mod_fields['module_object'],208)).hex()==row['main_snapshot']
        assert bytes(shadow).hex()==row['main_arena'],'MAIN_GATE_SCRATCH_MISMATCH'
        return {'status':'DIFFERENTIAL_ORIGINAL_MAIN_OBJECT_PASS_WITH_MODELED_ZERO','scope':'Fresh original rtld→main construction and original RELATIVE loop; modeled large zero only','main_object_208_match':True,'cpu_fp_simd_tls_match':True,'arena_shadow_match':True,'strict_scratch_read_hazards':0,'original_large_fill_executed':False}
    assert uc.reg_read(a.UC_ARM64_REG_PC)==row['stop_pc']
    regs=[uc.reg_read(getattr(a,f'UC_ARM64_REG_X{i}')) for i in range(31)]+[uc.reg_read(a.UC_ARM64_REG_SP)]
    assert regs==[int(v,16) for v in row['x']]
    assert [uc.reg_read(getattr(a,f'UC_ARM64_REG_Q{i}')) for i in range(32)]==[int(v,16) for v in row['v']]
    for reg,key in [('NZCV','nzcv'),('FPCR','fpcr'),('FPSR','fpsr'),('TPIDR_EL0','tpidr'),('TPIDRRO_EL0','tpidrro')]:assert uc.reg_read(getattr(a,'UC_ARM64_REG_'+reg))==row[key]
    assert uc.mem_read(b+0x31a8,8)==struct.pack('<Q',b+0x4000)
    assert row['lr']==b+0x4dc
    if discover:
        assert len(events)==2 and page_stores==[(stack+0x7f70,4,0)]*2
        assert bytes.fromhex(row['arena'])==bytes(shadow),'RTLD_GATE_SHADOW_MISMATCH'
        assert bytes.fromhex(row['rtld_data'])==bytes(uc.mem_read(b+0x3000,4096)),'RTLD_MODULE_OBJECT_MISMATCH'
        return {'status':'DIFFERENTIAL_RTLD_ENUMERATION_PASS','scope':'Registers/SIMD/status/logicalTLS, RTLD data4KiB, complete arena with declared scratch','strict_scratch_read_hazards':0,'query_roundtrips':2,'original_pageinfo_stores':len(page_stores),'main_mod0_recognized':True,'main_module_object_initialized':False,'bss_clear_executed':False,'stop':'rtld+538 before original BSS memset','self_relocation':'original RELATIVE loop','handoff_to_sdk':False}
    assert regs[2]==0
    return {'status':'DIFFERENTIAL_RTLD_PREFIX_PASS','scope':'Original prefix registers/status/self-RELATIVE; not full memory equivalence','visited':visited,'svc':'QueryMemory06 address0 UNANSWERED','self_relocation':'original rtld stores base+4000 into31A8','launch_inputs':'MODELED_HORIZON_LAUNCH_INPUTS','handoff_to_sdk':False,'bootstrap_buffer_accessed':False}


def verify_zero_body(row):
    assert row['status']=='ORIGINAL_MEMSET_BODY_EXECUTED'
    module=SparseNso(ROOT/'private/extracted/exefs/rtld',False);b=row['base'];stack=row['stack']
    for case in row['cases']:
        uc=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM);uc.mem_map(b,0x4000)
        for segment in module.segments:uc.mem_write(b+segment['offset'],segment['content'])
        uc.mem_map(stack,65536);uc.mem_write(stack,b'\xa5'*65536)
        for i in range(31):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0xcafe000000000000+i)
        for i in range(32):uc.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),((0x8877665544330000+i)<<64)|(0x1122334455660000+i))
        for reg,value in [('X0',case['address']),('X1',0),('X2',case['length']),('X18',0x1818181818181818),('X30',row['initial_lr']),('SP',stack+0x8000),('NZCV',0xa0000000)]:uc.reg_write(getattr(a,'UC_ARM64_REG_'+reg),value)
        uc.emu_start(b+0x1810,row['initial_lr'],count=100000)
        values=[uc.reg_read(getattr(a,f'UC_ARM64_REG_X{i}')) for i in range(31)]+[uc.reg_read(a.UC_ARM64_REG_SP)]
        assert values==[int(v,16) for v in case['x']]
        assert uc.reg_read(a.UC_ARM64_REG_NZCV)==case['nzcv']
        assert uc.reg_read(a.UC_ARM64_REG_Q0)==case['v0_lo']+(case['v0_hi']<<64)
        observed=bytes(uc.mem_read(stack+0x2000-16,len(bytes.fromhex(case['memory']))));assert observed.hex()==case['memory']
        offset=case['address']-(stack+0x2000-16);expected=bytearray(b'\xa5'*len(observed));expected[offset:offset+case['length']]=b'\0'*case['length'];assert observed==bytes(expected)
        if case['length']>=0x120 and case['length']%128==32 and case['address']%4096==0:
            p=case['address'];n=case['length'];assert values[8:17]==[0,p+n-8,8,0,p+n+56,0,24,p+24,24] and case['nzcv']==0x60000000
    return {'status':'DIFFERENTIAL_BOUNDED_ORIGINAL_FILL_PASS','cases':len(row['cases']),'full_large_body_executed':False,'scope':'GPR/SP/LR/NZCV/V0/target bytes/canaries; V1–V31/FP/TLS preserved natively'}

def verify_sparse_rtld(row, full=False):
    assert row['status']=='CONTINUOUS_RTLD_ZERO_PROGRESS' and row['zero_fastpath'] and row['host_restored']
    b=row['base'];gb=row['stack']-0x2f0000000
    before=[int(v,16) for v in row['zero_before_x']];after=[int(v,16) for v in row['zero_after_x']]
    assert before[0]==gb+0x23e5000 and before[1]==0 and before[2]==0x474d1a20 and before[30]==b+0x53c
    p=before[0];expected=before[:];expected[8:17]=[0,p+before[2]-8,8,0,p+before[2]+56,0,24,p+24,24];assert after==expected
    assert row['zero_resident_before']==row['zero_resident_after']
    if row['main_constructed']:
        data=bytes.fromhex(row['main_snapshot']);main=SparseNso(ROOT/'private/extracted/exefs/main',False)
        assert int.from_bytes(data[0x20:0x28],'little')==gb
        assert int.from_bytes(data[0x28:0x30],'little')==gb+main.mod_fields['dynamic']
        assert [int.from_bytes(data[i:i+8],'little') for i in (0,8)]==[b+0x32b0,b+0x3290]
    records=row.get('module_objects',[]);nodes={r['object']:r for r in records}
    for record in records:
        module=SparseNso(ROOT/'private/extracted/exefs'/record['name'],False);data=bytes.fromhex(record['bytes'])
        assert record['object']==record['base']+module.mod_fields['module_object']
        assert int.from_bytes(data[32:40],'little')==record['base']
        assert int.from_bytes(data[40:48],'little')==record['base']+module.mod_fields['dynamic']
    head=b+0x3290;rtld_data=bytes.fromhex(row['rtld_data']);next_node=int.from_bytes(rtld_data[0x290:0x298],'little');previous=head;seen=[]
    while next_node!=head:
        assert next_node in nodes and next_node not in seen and len(seen)<6
        data=bytes.fromhex(nodes[next_node]['bytes']);assert int.from_bytes(data[8:16],'little')==previous
        seen.append(next_node);previous=next_node;next_node=int.from_bytes(data[:8],'little')
    assert len(seen)==6 and int.from_bytes(rtld_data[0x298:0x2a0],'little')==previous
    handoff=row['blocker']=='ORIGINAL_SDK_START_ENTRY'
    if handoff:
        assert row['stop_pc']==gb+0x4a000000+0x29d9e0 and row['lr']==b+0xc0
        assert [int(v,16) for v in row['x'][:4]]==[0x20001,b+0x4000,b+0x16a0,b+0x7b0]
        assert row['start_slot']==row['stop_pc']
    progress={'module_objects':6,'original_module_list_valid':True,'original_rtld_sdk_handoff_entry':handoff,'sdk_body_executed':row.get('stage') in ('rtld-sdk','rtld-sm'),'final_memory_scope':'functional object/list/arguments; not full final memory equivalence'}
    if full and row['main_constructed']:
        result=verify_rtld_entry(row,main_gate=True);result['continuous_progress']=progress;return result
    return {'status':'FUNCTIONAL_MODELED_ZERO_RTLD_PASS','zero_mode':'MODELED_SEMANTIC_ZERO_FASTPATH','main_constructed':row['main_constructed'],'blocker':row['blocker'],'blocker_pc':'SDK+29D9E0' if handoff else 'rtld+'+hex(row['stop_pc']-b),'large_original_body_executed':False,'full_differential':False,'continuous_progress':progress}


def verify_rtld_sdk(row, differential=False, continued=False):
    """Validação seletiva: cadeia por frames originais e um roundtrip independente."""
    modules=verify_sparse_rtld(row,False)
    assert row['stage'] in (('rtld-sm','rtld-resources','rtld-applet','rtld-alias') if continued else ('rtld-sdk',)) and row['sdk_sites_prepared'] and row['host_restored']
    gb=row['stack']-0x2f0000000;sdk=gb+0x4a000000;rtld=row['base'];stack=row['stack']
    assert row['start_slot']==sdk+0x29d9e0
    events=row['sdk_events'];first=events[0]
    assert first['pc']==sdk+0x3899b0 and first['lr']==sdk+0x33a108
    assert first['x'][1:4]==[0xb,0,2]
    arena=bytes.fromhex(row['first_sdk_arena']);frames=[];fp=first['x'][29];seen=set()
    while stack<=fp<=stack+65536-16 and fp%16==0 and fp not in seen and len(frames)<12:
        seen.add(fp);saved,lr=struct.unpack_from('<QQ',arena,fp-stack);frames.append({'fp':fp,'saved_fp':saved,'lr':lr});fp=saved
    nnos=next(f for f in frames if f['lr']==sdk+0x29da10)
    assert any(f['lr']==rtld+0xc0 for f in frames)
    # Estes quatro valores foram preservados pelo prologue nnos, depois dos MOVs originais de Start.
    start_args=struct.unpack_from('<QQQQ',arena,nnos['fp']-0x20-stack)
    assert start_args==(0x20001,rtld+0x4000,rtld+0x16a0,rtld+0x7b0)
    result={'status':'PASS_ORIGINAL_RTLD_START_TO_NNOS_ENTRY','gate_a':'PASS_INTEGRATED_SDK_NCE_COVERAGE',
            'original_call_chain_frames':frames,'start_arguments_from_original_saved_registers':list(start_args),
            'first_sdk_instruction_executed':True,'first_sdk_instruction':'SDK+29D9E0 STP X22,X21,[SP,#-48]!',
            'module_objects_valid':modules['continuous_progress']['original_module_list_valid'],
            'host_prelinked_sdk_bindings':0,'sdk_events':len(events),'frontier':'SDK+'+hex(row['stop_pc']-sdk),
            'scope':'Frames originais, argumentos, objetos/lista e contratos de serviço; não replay integral rtld+SDK.'}
    final_arena=bytes.fromhex(row['arena']);fp=int(row['x'][29],16);final_frames=[];seen=set()
    while stack<=fp<=stack+65536-16 and fp%16==0 and fp not in seen and len(final_frames)<12:
        seen.add(fp);saved,lr=struct.unpack_from('<QQ',final_arena,fp-stack);final_frames.append({'fp':fp,'saved_fp':saved,'lr':lr});fp=saved
    # Callback X2 original só é chamado após o RET de nnosInitialize, em Start+30.
    callback_flag=struct.unpack_from('<I',bytes.fromhex(row['rtld_data']))[0]
    assert callback_flag==1 and any(f['lr'] in ([sdk+0x29da1c,sdk+0x29da20] if continued else [sdk+0x29da1c]) for f in final_frames)
    assert not any(f['lr']==sdk+0x29da10 for f in final_frames)
    assert row['sdk_original_bindings']==[sdk+0x4cbcd8,sdk+0x339af0] and row['boot_global']==0x20001
    if not continued:
        assert row['blocker']=='UNSUPPORTED_SDK_BOUNDARY' and row['stop_pc']==sdk+0x389940 and row['blocker_svc']==0x1f
        assert events[-1]['id']==0x1f and events[-1]['x'][1]==sdk+0xa83e49
    assert SparseNso(ROOT/'private/extracted/exefs/sdk',False).read(0xa83e49,4)==b'sm:\0'
    memory=row['sdk_query_memory'];assert (len(memory)>=2 if row['stage'] in ('rtld-applet','rtld-alias') else len(memory)==2) and memory[1]['address']==rtld+0x4000
    mi=bytes.fromhex(memory[1]['memory_info']);assert struct.unpack_from('<I',mi,24)[0]==0
    assert struct.unpack_from('<I',mi,16)[0]==0 # Free no modelo controlado, não estado Switch observado.
    tlr=bytes.fromhex(row['tlr_bytes']);storage=bytes.fromhex(row['sdk_storage']);thread=sdk+0xccc088
    assert struct.unpack_from('<Q',tlr,0x1f0)[0]==row['thread_pointer']
    assert struct.unpack_from('<Q',tlr,0x1f8)[0]==thread
    assert row['tpidrro']==row['guest_tlr'] and row['tpidr']==row['thread_pointer']
    assert struct.unpack_from('<I',storage,0x70+0x1b0)[0]==0x20001
    assert struct.unpack_from('<Q',storage,0x70+0x1b8)[0]==0x1122334455667788
    result.update({'gate_c':'PASS_ORIGINAL_NNOS_RETURN','bootstrap_fallback':'PASS_ORIGINAL_BOOTSTRAP_FALLBACK_PROGRESS',
                   'original_callback_rtld_16a0_executed':True,'callback_flag':callback_flag,'final_original_frames':final_frames,
                   'next_dependency':'ConnectToNamedPort(sm:), SVC1F SDK+389940 caller SDK+369BA0; nenhuma resposta fornecida.',
                   'tls_provenance':'MODELED_BOOTSTRAP_TLR_INPUT; produtor original ThreadPointer desconhecido.',
                   'guest_thread_fields_valid':True,'full_final_memory_equivalence':False})
    if not differential:return result
    assert len(events)>1 and events[1]['pc']==sdk+0x3899b0
    second=events[1];machine=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    module=SparseNso(ROOT/'private/extracted/exefs/sdk',False)
    # Somente as duas regiões de código usadas pelo wrapper e caller RNG.
    for off in (0x389000,0x33a000):machine.mem_map(sdk+off,4096);machine.mem_write(sdk+off,module.read(off,4096))
    machine.mem_map(stack,65536);machine.mem_write(stack,arena)
    regs=[getattr(a,f'UC_ARM64_REG_X{i}') for i in range(31)]
    for reg,val in zip(regs,first['x']):machine.reg_write(reg,val)
    machine.reg_write(a.UC_ARM64_REG_SP,first['sp']);machine.reg_write(a.UC_ARM64_REG_NZCV,first['nzcv'])
    machine.reg_write(a.UC_ARM64_REG_FPCR,first['fpcr']);machine.reg_write(a.UC_ARM64_REG_FPSR,first['fpsr'])
    for i,val in enumerate(first['v']):machine.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),int(val,16))
    # ABI Mesosphere independente: Result0, entropy X1, X2–X17 zero; nenhum output direto em memória.
    machine.reg_write(regs[0],0);machine.reg_write(regs[1],WORDS[0][2])
    for reg in regs[2:18]:machine.reg_write(reg,0)
    dirty=set(range(first['sp']-32,first['sp']));hazards=[];writes=[]
    def read_hook(uc,access,address,size,value,opaque):
        if any(x in dirty for x in range(address,address+size)):
            hazards.append({'pc':uc.reg_read(a.UC_ARM64_REG_PC),'address':address,'size':size});uc.emu_stop()
    def write_hook(uc,access,address,size,value,opaque):
        dirty.difference_update(range(address,address+size));writes.append((address,size))
    machine.hook_add(u.UC_HOOK_MEM_READ,read_hook);machine.hook_add(u.UC_HOOK_MEM_WRITE,write_hook)
    machine.emu_start(first['pc']+4,second['pc'],count=100)
    assert not hazards and machine.reg_read(a.UC_ARM64_REG_PC)==second['pc']
    assert [machine.reg_read(v) for v in regs]==second['x']
    assert machine.reg_read(a.UC_ARM64_REG_SP)==second['sp']
    assert machine.reg_read(a.UC_ARM64_REG_NZCV)==second['nzcv']
    for i,val in enumerate(second['v']):assert machine.reg_read(getattr(a,f'UC_ARM64_REG_Q{i}'))==int(val,16)
    for reg,key in [(a.UC_ARM64_REG_FPCR,'fpcr'),(a.UC_ARM64_REG_FPSR,'fpsr')]:assert machine.reg_read(reg)==second[key]
    observed=bytes.fromhex(row['second_sdk_arena']);expected=bytes(machine.mem_read(stack,65536))
    dirty.update(range(second['sp']-32,second['sp']))
    assert all(x==y or stack+i in dirty for i,(x,y) in enumerate(zip(expected,observed)))
    assert (first['x'][0],8) in writes # STR X1,[X2] do wrapper original.
    result['differential']={'status':'PASS_TARGETED_GETINFO_WRAPPER_AND_CALLER','gpr_sp_nzcv_simd_fp_match':True,
       'original_output_store':True,'strict_scratch_read_hazards':0,'arena_match_outside_explicit_instrumentation_shadow':True,
       'scope':'Primeiro SVC→wrapper original→caller RNG→segundo SVC; não memória final completa.'}
    return result


def verify_sm_boot(row,differential=False,resource_continuation=False):
    """IPC modelado: consumo original e replay limitado de wrappers/parser SDK."""
    base=verify_rtld_sdk(row,False,continued=True)
    gb=row['stack']-0x2f0000000;sdk=gb+0x4a000000
    packets=row['ipc_packets'];assert len(packets)>=4 if resource_continuation else len(packets)==4
    packets=packets[:4]
    requests=[bytes.fromhex(p['bytes']) for p in packets];responses=[bytes.fromhex(p['response']) for p in packets]
    sm,lm,logger=0x30001,0x30002,0x30003
    assert [p['handle'] for p in packets]==[sm,sm,lm,lm]
    assert [p['transport_result'] for p in packets]==[0,0,0,0xf601]
    assert struct.unpack_from('<II',requests[0])==(6,0x8000000a)
    assert struct.unpack_from('<4I',requests[0],32)==(0x49434653,1,0,0)
    assert struct.unpack_from('<II',requests[1])==(6,10) and requests[1][32:40]==b'lm\0\0\0\0\0\0'
    assert struct.unpack_from('<4I',requests[1],16)==(0x49434653,1,1,0)
    assert struct.unpack_from('<4I',requests[2],32)==(0x49434653,1,0,0)
    assert struct.unpack_from('<II',requests[3])==(2,0)
    assert struct.unpack_from('<II',responses[0])==(0,6)
    for i,handle in [(1,lm),(2,logger)]:
        assert struct.unpack_from('<4I',responses[i])==(0,0x80000004,0x20,handle)
    for response in responses[:3]:assert struct.unpack_from('<4I',response,16)==(0x4f434653,0,0,0)
    assert responses[3]==requests[3] # Close não fabrica SFCO: servidor encerra a sessão.
    sessions={p['handle']:p for p in row['ipc_sessions']}
    assert sessions[sm]['open'] and sessions[sm]['registered'] and sessions[sm]['pid']==4096
    assert not sessions[lm]['open'] and sessions[lm]['remote_closed']
    assert sessions[logger]['open'] and sessions[logger]['kind']==2 and sessions[logger]['pid']==4096
    assert row['connect_consumed_handle']==sm
    assert row['ipc_parser_binding']==sdk+0x182110 # readback nativo da definição weak realmente selecionada
    service_state=bytes.fromhex(row['lm_state']);logger_stores=[]
    for off in range(12,len(service_state)-28,4):
        if struct.unpack_from('<I',service_state,off)[0]!=logger:continue
        if struct.unpack_from('<H',service_state,off-4)[0]==1 and struct.unpack_from('<I',service_state,off+12)[0]==1:
            logger_stores.append(sdk+0xc047a0+off)
    assert logger_stores,'store original ILogger handle não encontrada'
    assert row['signal_keys'] and (sdk+0xc1a6cc in row['signal_keys'] if resource_continuation else all(k==sdk+0xc1a6cc for k in row['signal_keys']))
    events=row['sdk_events'];last=events[-1]
    final_lrs=[f['lr'] for f in base['final_original_frames']]
    if not resource_continuation:
        assert row['blocker']=='PROCESS_SELECTOR' and row['stop_pc']==sdk+0x3899b0
        assert last['x'][1:4]==[0x10,0xffff8001,0] and last['lr']==sdk+0x336aac
        assert sdk+0x29d970 in final_lrs and sdk+0x29da1c in final_lrs
    assert any(e['id']==0x16 and e['x'][0]==lm for e in events)
    prefix_events=events[:-1] if row['stage']=='rtld-alias' and events[-1]['id']==8 and row['stop_pc']==events[-1]['pc'] else events
    assert not any(e['kind']==0 and e['id'] in (8,0x1c,0x18) for e in prefix_events)
    base.update({'status':'PASS_AUTHENTIC_SM_BOOTSTRAP','gate_a':'PASS_AUTHENTIC_SM_SESSION_AND_TRANSPORT',
      'gate_b':'PASS_AUTHENTIC_SM_BOOTSTRAP','gate_c':'PASS_FIRST_CONCRETE_SERVICE_OPERATION',
      'additional_milestones':['PASS_CONTINUOUS_ORIGINAL_SDK_PROGRESS'],'nninit_sdk_module_return':False,'nninit_startup_entry':False,
      'protocol':'HIPC6/CMIF1; HIPC2 Close; não TIPC/domains',
      'sm_commands':['RegisterClient0 SendPid','GetServiceHandle1 lm'],
      'lm_commands':['OpenLogger0 SendPid','HIPC Close root lm','SVC16 CloseHandle root lm'],
      'logger_handle_original_stores':logger_stores,'next_dependency':'GetInfo0x10 TotalSystemResourceSize; nenhum resultado fornecido.',
      'full_final_memory_equivalence':False})
    if not differential:return base
    module=SparseNso(ROOT/'private/extracted/exefs/sdk',True)
    from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def registers(machine,event):
        regs=[getattr(a,f'UC_ARM64_REG_X{i}') for i in range(31)]
        for reg,value in zip(regs,event['x']):machine.reg_write(reg,value)
        machine.reg_write(a.UC_ARM64_REG_SP,event['sp']);machine.reg_write(a.UC_ARM64_REG_NZCV,event['nzcv'])
        for reg,key in [(a.UC_ARM64_REG_FPCR,'fpcr'),(a.UC_ARM64_REG_FPSR,'fpsr')]:machine.reg_write(reg,event[key])
        for i,value in enumerate(event['v']):machine.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),int(value,16))
        return regs
    def machine_for(event,blob,address):
        uc=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
        text=module.segments[0];length=(text['size']+4095)&~4095
        uc.mem_map(sdk+text['offset'],length);uc.mem_write(sdk+text['offset'],module.read(text['offset'],text['size']))
        lo=address&~4095;hi=(address+len(blob)+4095)&~4095;uc.mem_map(lo,hi-lo);uc.mem_write(address,blob)
        registers(uc,event);return uc
    connect=next(e for e in events if e['kind']==0 and e['id']==0x1f)
    uc=machine_for(connect,bytes.fromhex(row['connect_stack']),connect['sp']-32)
    uc.reg_write(a.UC_ARM64_REG_X0,0);uc.reg_write(a.UC_ARM64_REG_X1,sm)
    for i in range(2,18):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0)
    dirty=set(range(connect['sp']-32,connect['sp']));hazards=[]
    def read_hook(uc,access,address,size,value,opaque):
        if any(p in dirty for p in range(address,address+size)):hazards.append((uc.reg_read(a.UC_ARM64_REG_PC),address,size));uc.emu_stop()
    def write_hook(uc,access,address,size,value,opaque):dirty.difference_update(range(address,address+size))
    uc.hook_add(u.UC_HOOK_MEM_READ,read_hook);uc.hook_add(u.UC_HOOK_MEM_WRITE,write_hook)
    uc.emu_start(connect['pc']+4,connect['lr'],count=30)
    assert not hazards and uc.reg_read(a.UC_ARM64_REG_PC)==connect['lr']
    assert struct.unpack('<I',uc.mem_read(row['connect_output'],4))[0]==row['connect_consumed_handle']
    assert uc.reg_read(a.UC_ARM64_REG_SP)==connect['sp']+16
    # Segundo recorte: SendSyncRequest, conversão Result e parser RegisterClient originais.
    event=next(e for e in events if e['kind']==0 and e['id']==0x21)
    uc=machine_for(event,bytes.fromhex(packets[0]['stack']),event['sp']-32)
    tlr=row['guest_tlr'];uc.mem_map(tlr&~4095,4096);uc.mem_write(tlr,bytes.fromhex(row['tlr_bytes']));uc.mem_write(tlr,responses[0])
    uc.reg_write(a.UC_ARM64_REG_X0,0)
    for i in range(1,18):uc.reg_write(getattr(a,f'UC_ARM64_REG_X{i}'),0)
    ins=list(decoder.disasm(module.read(0x523ed0,16),0x523ed0))
    slot=int(ins[0].op_str.split('#')[1],16)+int(ins[1].op_str.split('#')[1].split(']')[0],16)
    relocation=next(r for r in module.relocations if int(r['offset'],16)==slot)
    symbol=module.symbols[relocation['symbol_index']];target=int(symbol['value'],16)
    assert symbol['section'] and symbol['type']==2 and symbol['binding'] in (1,2)
    uc.mem_map((sdk+slot)&~4095,4096);uc.mem_write(sdk+slot,struct.pack('<Q',sdk+target))
    lookup=0xa38000;assert not any(lookup<=int(r['offset'],16)<lookup+4096 for r in module.relocations)
    uc.mem_map(sdk+lookup,4096);uc.mem_write(sdk+lookup,module.read(lookup,4096))
    stack=bytes.fromhex(packets[0]['stack']);stop=struct.unpack_from('<Q',stack,32+16+0xa8)[0]
    dirty=set(range(event['sp']-32,event['sp']));hazards.clear();reads=[]
    def parser_read(uc,access,address,size,value,opaque):
        read_hook(uc,access,address,size,value,opaque)
        if tlr<=address<tlr+256:reads.append((address,size))
    uc.hook_add(u.UC_HOOK_MEM_READ,parser_read);uc.hook_add(u.UC_HOOK_MEM_WRITE,write_hook)
    invalid_accesses=[]
    def invalid_read(uc,access,address,size,value,opaque):
        invalid_accesses.append((uc.reg_read(a.UC_ARM64_REG_PC),address,size));return False
    uc.hook_add(u.UC_HOOK_MEM_INVALID,invalid_read)
    try:uc.emu_start(event['pc']+4,stop,count=3000)
    except u.UcError as error:raise AssertionError({'pc':hex(uc.reg_read(a.UC_ARM64_REG_PC)),'invalid':invalid_accesses,'cause':str(error)}) from error
    assert not hazards and uc.reg_read(a.UC_ARM64_REG_PC)==stop and uc.reg_read(a.UC_ARM64_REG_X0)==0
    assert (tlr+16,4) in reads and (tlr+24,4) in reads
    assert bytes(uc.mem_read(tlr,256))==responses[0]
    assert uc.reg_read(a.UC_ARM64_REG_X18)==int(row['x'][18],16)==0
    base['ipc_differential']={'status':'PASS_ORIGINAL_CONNECT_WRAPPER_AND_SM_RESPONSE_PARSER',
      'native_connect_store_match':True,'registerclient_sfco_and_result_original_reads':True,'original_parser_guest_x18_match':True,
      'strict_scratch_read_hazards':0,'response_buffer_unchanged_by_parser':True,
      'scope':'Wrappers, conversão de Result e parser RegisterClient originais; resposta SM modelada, não SM Nintendo nem startup completo.',
      'oracle_parser_provider':{'symbol':symbol['name'],'sdk_offset':hex(target),'binding':'original SDK metadata only in oracle; native binding checked separately'}}
    return base


def verify_resource_boot(row,differential=False):
    """Recorte GetInfo10; o restante do boot mantém validação funcional explícita."""
    base=verify_sm_boot(row,False,resource_continuation=True)
    gb=row['stack']-0x2f0000000;sdk=gb+0x4a000000
    assert row['stage']=='rtld-resources' and row['resource_profile']=={
      'kind':1,'npdm_declared':0x2000000,'creation_pages':0,'secure':0,'code':0x59a1000,'resource_free':0x80000000-0x59a1000}
    replies=row['resource_replies'];prior=[r for r in replies if r['selector'] in (0x15,0x16)]
    assert [(r['selector'],r['value']) for r in prior]==[(0x16,0x59a1000),(0x15,0x80000000)]
    system=next(r for r in replies if r['selector']==0x10)
    assert system['value']==0 and system['handle']==0xffff8001 and system['subtype']==0 and system['lr']==sdk+0x336aac
    assert replies.index(system)>max(replies.index(r) for r in prior)
    assert not any(r['selector']==0x11 for r in replies)
    assert row['system_consumed'] and row['system_output_after']==0 and row['system_cache_before']==row['system_cache_after']==0
    assert row['system_after_pc']==sdk+0x330ff0 and row['system_after_lr']==sdk+0x336ad8
    packets=row['ipc_packets'];assert len(packets)==9
    for index,name in [(4,b'apm\0\0\0\0\0'),(5,b'appletOE')]:
        packet=packets[index];raw=bytes.fromhex(packet['bytes']);after=bytes.fromhex(packet['response'])
        assert packet['handle']==0x30001 and raw[32:40]==name
        assert struct.unpack_from('<I',raw,24)[0]==1 and struct.unpack_from('<II',after,8)==(0x20,0x30000+index)
    controls=[bytes.fromhex(packets[i]['bytes']) for i in (6,7)]
    assert [struct.unpack_from('<I',b,24)[0] for b in controls]==[3,0]
    assert all(struct.unpack_from('<II',b)==(7,8) for b in controls)
    assert [struct.unpack_from('<I',bytes.fromhex(packets[i]['response']),32)[0] for i in (6,7)]==[0,1]
    packet=packets[-1];raw=bytes.fromhex(packet['bytes'])
    assert packet['handle']==0x30005 and packet['response']=='' and packet['transport_result']==0xffffffff
    assert struct.unpack_from('<III',raw)==(6,0x8000000e,3) and struct.unpack_from('<I',raw,20)[0]==0xffff8001
    assert struct.unpack_from('<4I',raw,32)==(0x180001,1,0,0) and struct.unpack_from('<4I',raw,48)==(0x49434653,1,0,0)
    sessions={s['handle']:s for s in row['ipc_sessions']}
    assert sessions[0x30004]['kind']==3 and sessions[0x30004]['open']
    assert sessions[0x30005]['kind']==4 and sessions[0x30005]['open'] and sessions[0x30005]['domain_root']==1
    assert row['blocker']=='IPC_UNSUPPORTED_SERVICE' and row['stop_pc']==sdk+0x389954
    assert row['nninit_startup_binding']==sdk+0x522050
    assert sdk+0x29d974 in [f['lr'] for f in base['final_original_frames']]
    result={'status':'PASS_COHERENT_SYSTEM_RESOURCE_GETINFO','gate_a':'PASS_COHERENT_SYSTEM_RESOURCE_GETINFO',
      'gate_b':'PARTIAL_ORIGINAL_NNINIT_SDK_MODULE','gate_c':'BLOCKED_NEW_SERVICE_DEPENDENCY',
      'resource_policy':'MODELED_SHARED_DEFAULT_APPLICATION_RESOURCE_PARAMETERS; declared NPDM32MiB not forwarded',
      'earlier_15_16_unchanged':True,'system11_observed':False,'original_wrapper_store_and_caller_consumption':True,
      'system_pool_pointer_unchanged_by_original_zero_branch':True,'new_sessions':['apm','appletOE'],
      'apm_commands_observed':False,'applet_controls_consumed':['QueryPointerBufferSize3','ConvertCurrentObjectToDomain0'],
      'next_request':'appletOE OpenApplicationProxy0, domain root1, SendPid and copy CurrentProcess',
      'proxy_reply_supplied':False,'nninit_sdk_module_return':False,'nninit_startup_entry':False,'nnMain_entry':False,
      'guest_host_context_preserved':row['host_restored'],'full_memory_equivalence':False}
    if not differential:return result
    event=next(e for e in row['sdk_events'] if e['kind']==0 and e['id']==0x29 and e['x'][1]==0x10)
    module=SparseNso(ROOT/'private/extracted/exefs/sdk',False);machine=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    for off in (0x389000,0x336000):machine.mem_map(sdk+off,4096);machine.mem_write(sdk+off,module.read(off,4096))
    address=event['sp']-32;lo=address&~4095;hi=(address+512+4095)&~4095;machine.mem_map(lo,hi-lo)
    machine.mem_write(address,bytes.fromhex(row['system_stack']))
    regs=[getattr(a,f'UC_ARM64_REG_X{i}') for i in range(31)]
    for reg,value in zip(regs,event['x']):machine.reg_write(reg,value)
    machine.reg_write(a.UC_ARM64_REG_SP,event['sp']);machine.reg_write(a.UC_ARM64_REG_NZCV,event['nzcv'])
    for i,value in enumerate(event['v']):machine.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),int(value,16))
    for reg,key in [(a.UC_ARM64_REG_FPCR,'fpcr'),(a.UC_ARM64_REG_FPSR,'fpsr')]:machine.reg_write(reg,event[key])
    # Contrato modelado, não oracle do kernel: resposta default-app por processo.
    for reg in regs[:18]:machine.reg_write(reg,0)
    dirty=set(range(event['sp']-32,event['sp']));hazards=[];writes=[];pcs=[]
    def read(uc,access,address,size,value,opaque):
        if any(i in dirty for i in range(address,address+size)):hazards.append((uc.reg_read(a.UC_ARM64_REG_PC),address,size));uc.emu_stop()
    def write(uc,access,address,size,value,opaque):
        dirty.difference_update(range(address,address+size));writes.append((uc.reg_read(a.UC_ARM64_REG_PC),address,size))
    machine.hook_add(u.UC_HOOK_MEM_READ,read);machine.hook_add(u.UC_HOOK_MEM_WRITE,write)
    machine.hook_add(u.UC_HOOK_CODE,lambda uc,pc,size,data:pcs.append(pc))
    machine.emu_start(event['pc']+4,sdk+0x336ad4,count=100)
    assert not hazards and machine.reg_read(a.UC_ARM64_REG_PC)==sdk+0x336ad4
    assert (sdk+0x3899b8,row['system_output'],8) in writes
    assert struct.unpack('<Q',machine.mem_read(row['system_output'],8))[0]==row['system_output_after']
    assert sdk+0x336ab4 in pcs and sdk+0x336ad0 in pcs and sdk+0x336ab8 not in pcs
    assert machine.reg_read(a.UC_ARM64_REG_SP)==event['sp']+16 and machine.reg_read(a.UC_ARM64_REG_X18)==event['x'][18]
    for i,value in enumerate(event['v']):assert machine.reg_read(getattr(a,f'UC_ARM64_REG_Q{i}'))==int(value,16)
    for reg,key in [(a.UC_ARM64_REG_FPCR,'fpcr'),(a.UC_ARM64_REG_FPSR,'fpsr')]:assert machine.reg_read(reg)==event[key]
    result['differential']={'status':'PASS_ORIGINAL_SYSTEM_RESOURCE_WRAPPER_AND_CONSUMER',
       'original_store':'SDK3899B8 STR X1 eight bytes','native_output_match':True,'original_cbz_zero_branch':True,
       'strict_scratch_read_hazards':0,'simd_fp_x18_preserved':True,
       'scope':'SVC29 continuation→RET336AAC→Result/value checks→336AD4; model response0 not independent Nintendo kernel accounting.'}
    return result

def verify_applet_boot(row,differential=False,alias_continuation=False):
    """Contratos observados de domínio/aplicação, mantendo o prefixo aceito."""
    base=verify_sm_boot(row,False,resource_continuation=True)
    sdk=row['stack']-0x2f0000000+0x4a000000;packets=row['ipc_packets']
    assert row['stage'] in (('rtld-applet','rtld-alias') if alias_continuation else ('rtld-applet',)) and row['host_restored'] and len(packets)==20
    sequence=[(1,0,2),(2,20,3),(2,11,4),(2,0,5),(2,1,6),(2,2,7),(7,1,None),
              (2,3,8),(2,4,9),(2,1000,10),(6,91,None),(3,130,None)]
    for i,(object_id,command,output_id) in enumerate(sequence,8):
        packet=packets[i];raw=bytes.fromhex(packet['bytes']);reply=bytes.fromhex(packet['response'])
        start=32 if i==8 else 16
        assert packet['handle']==0x30005 and packet['transport_result']==0
        assert struct.unpack_from('<I',raw,start+4)[0]==object_id
        assert struct.unpack_from('<4I',raw,start+16)==(0x49434653,1,command,0)
        assert struct.unpack_from('<I',reply,32)[0]==0x4f434653 and struct.unpack_from('<I',reply,40)[0]==0
        if output_id:
            assert struct.unpack_from('<II',reply)==(0,11)
            assert struct.unpack_from('<4I',reply,16)==(1,0,0,0) and struct.unpack_from('<I',reply,48)[0]==output_id
        elif object_id==7:
            assert struct.unpack_from('<II',reply)==(0,12) and struct.unpack_from('<4I',reply,16)==(0,0,0,0)
            assert struct.unpack_from('<Q',reply,48)[0]==row['application_aruid']==1
        else:
            assert struct.unpack_from('<4I',reply)==(0,0x80000008,2,0x30006+(i-18))
            assert struct.unpack_from('<4I',reply,16)==(0,0,0,0)
    first=bytes.fromhex(packets[8]['bytes'])
    assert struct.unpack_from('<III',first)==(6,0x8000000e,3) and struct.unpack_from('<I',first,20)[0]==0xffff8001
    assert struct.unpack_from('<Q',first,64)[0]==0
    sessions={s['handle']:s for s in row['ipc_sessions']}
    objects=sessions[0x30005]['objects'];assert [(o['id'],o['parent'],o['kind']) for o in objects]==[
      (2,1,0),(3,2,8),(4,2,7),(5,2,1),(6,2,2),(7,2,3),(8,2,4),(9,2,5),(10,2,9)]
    assert all(o['open'] for o in objects) and sessions[0x30005]['domain_root']==1
    assert len(sessions)==5 and sessions[0x30003]['open'] and sessions[0x30004]['open'] and not sessions[0x30002]['open']
    assert row['guest_aruid_cache']==row['application_aruid']==1
    assert row['readable_applet_events']==[{'handle':0x30006,'kind':0,'open':True,'signaled':False},{'handle':0x30007,'kind':1,'open':True,'signaled':False}]
    assert row['suspension_epoch']==0
    assert row['resource_profile']=={'kind':1,'npdm_declared':0x2000000,'creation_pages':0,'secure':0,'code':0x59a1000,'resource_free':0x80000000-0x59a1000}
    assert [(r['selector'],r['value']) for r in row['resource_replies'] if r['selector'] in (0x15,0x16,0x10,0)]==[(0x16,0x59a1000),(0x15,0x80000000),(0x10,0),(0,7)]
    if not alias_continuation:assert row['blocker']=='UNSUPPORTED_SDK_BOUNDARY' and row['blocker_svc']==4 and row['stop_pc']==sdk+0x389804 and row['lr']==sdk+0x338650
    event=next(e for e in row['sdk_events'] if e['kind']==0 and e['id']==4);dst,src,length=event['x'][:3]
    assert src==sdk+0xccb000 and length==4096 and dst%4096==0
    gb=row['stack']-0x2f0000000;assert gb-0x100000000<=dst<gb-0x80000000
    assert (len(row['sdk_query_memory'])>=3 if alias_continuation else len(row['sdk_query_memory'])==3)
    memory=row['sdk_query_memory'][2];address,size,kind,attr,perm=struct.unpack_from('<QQIII',bytes.fromhex(memory['memory_info']))
    assert kind==attr==perm==0 and address<=memory['address']<address+size and address<=dst<dst+length<=address+size
    assert any(e['kind']==3 and e['pc']==sdk+0x332600 for e in row['sdk_events'])
    assert not any(e['kind']==0 and e['id'] in (8,9,0x18,0x1c) for e in (row['sdk_events'][:-1] if alias_continuation else row['sdk_events']))
    assert sdk+0x29d974 in [f['lr'] for f in base['final_original_frames']]
    assert row['nninit_startup_binding']==sdk+0x522050
    result={'status':'PARTIAL_ORIGINAL_NNINIT_SDK_MODULE','gate_a':'PASS_AUTHENTIC_OPENAPPLICATIONPROXY_DOMAIN_RESPONSE',
      'gate_b':'PASS_COHERENT_APPLET_INITIALIZATION_PROGRESS','gate_c':'PARTIAL_ORIGINAL_NNINIT_SDK_MODULE',
      'original_domain_id_consumption':True,'aruid_guest_cache':1,'aruid_provenance':'MODELED_PROCESS_OWNED_APPLET_RESOURCE_ID_ALLOCATION',
      'source_backed_core_mask':7,'events':'copied readable handles; active launch/no suspension or GPU-error producer transition; both unsignaled',
      'map_memory_pending':{'destination':dst,'source':src,'size':length,'reply_supplied':False},
      'next_dependency':'MapAliasStack for RegisterSystemWorkerHandler in SetupGpuErrorHandler; checked memory transfer/permissions/QueryMemory and later worker lifecycle.',
      'nninit_sdk_module_return':False,'nninit_startup_entry':False,'application_initializers':False,'nnMain_entry':False,
      'final_original_frames':base['final_original_frames'],'host_restored':True,'full_memory_equivalence':False}
    if differential:result['differential']=applet_consumer_differential(row)
    return result

def applet_consumer_differential(row):
    """Recorte original da resposta domínio; não implementa AM nem replay do boot."""
    sdk=row['stack']-0x2f0000000+0x4a000000;packet=row['ipc_packets'][8]
    event=[e for e in row['sdk_events'] if e['kind']==0 and e['id']==0x21][8]
    module=SparseNso(ROOT/'private/extracted/exefs/sdk',True)
    machine=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM);mapped=set();bindings=[]
    def page(address,data):
        address&=~4095
        if address not in mapped:machine.mem_map(address,4096);mapped.add(address)
        machine.mem_write(address,data)
    text=module.segments[0]
    machine.mem_map(sdk+text['offset'],(text['size']+4095)&~4095)
    machine.mem_write(sdk+text['offset'],module.read(text['offset'],text['size']))
    mapped.update(range(sdk+text['offset'],sdk+text['offset']+((text['size']+4095)&~4095),4096))
    stack_address=event['sp']-32;blob=bytes.fromhex(packet['stack'])
    for address in range(stack_address&~4095,(stack_address+len(blob)+4095)&~4095,4096):page(address,b'\0'*4096)
    machine.mem_write(stack_address,blob)
    tlr=row['guest_tlr'];page(tlr&~4095,b'\0'*4096);machine.mem_write(tlr,bytes.fromhex(packet['response']))
    regs=[getattr(a,f'UC_ARM64_REG_X{i}') for i in range(31)]
    for reg,value in zip(regs,event['x']):machine.reg_write(reg,value)
    machine.reg_write(a.UC_ARM64_REG_SP,event['sp']);machine.reg_write(a.UC_ARM64_REG_NZCV,event['nzcv'])
    for i,value in enumerate(event['v']):machine.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),int(value,16))
    for reg,key in [(a.UC_ARM64_REG_FPCR,'fpcr'),(a.UC_ARM64_REG_FPSR,'fpsr')]:machine.reg_write(reg,event[key])
    for reg in regs[:18]:machine.reg_write(reg,0)
    dirty=set(range(event['sp']-32,event['sp']));hazards=[];writes=[];reads=[];invalid=[];pcs=[]
    def read(uc,access,address,size,value,opaque):
        if any(p in dirty for p in range(address,address+size)):hazards.append((uc.reg_read(a.UC_ARM64_REG_PC),address,size));uc.emu_stop()
        if tlr<=address<tlr+256:reads.append((address,size))
    def write(uc,access,address,size,value,opaque):
        dirty.difference_update(range(address,address+size));writes.append((uc.reg_read(a.UC_ARM64_REG_PC)-sdk,address,size,value))
    def missing(uc,access,address,size,value,opaque):
        target_address=address-sdk;off=target_address&~4095
        segment=module.segments[1]
        slots=[r for r in module.relocations if off<=int(r['offset'],16)<off+4096 and r['type']==1026]
        if slots:
            page(sdk+off,module.read(off,4096))
            for r in slots:
                sym=module.symbols[r['symbol_index']]
                if sym['section'] and sym['type']==2:
                    machine.mem_write(sdk+int(r['offset'],16),struct.pack('<Q',sdk+int(sym['value'],16)));
                    if target_address==int(r['offset'],16):bindings.append(sym['name'])
            return True
        if (segment['offset']<=address-sdk and address-sdk+size<=segment['end']):
            page(sdk+off,module.read(off,4096))
            for r in module.relocations:
                target=int(r['offset'],16)
                if off<=target<off+4096 and r['type']==1027:
                    machine.mem_write(sdk+target,struct.pack('<Q',sdk+int(r['addend'])))
            return True
        invalid.append((uc.reg_read(a.UC_ARM64_REG_PC)-sdk,address,size));return False
    machine.hook_add(u.UC_HOOK_MEM_READ,read);machine.hook_add(u.UC_HOOK_MEM_WRITE,write);machine.hook_add(u.UC_HOOK_MEM_INVALID,missing)
    machine.hook_add(u.UC_HOOK_CODE,lambda uc,pc,size,data:pcs.append(pc-sdk))
    error=None
    try:machine.emu_start(event['pc']+4,sdk+0x58414,count=3000)
    except u.UcError as exc:error=str(exc)
    stores=[x for x in writes if x[2]==4 and x[3]==2]
    assert error is None and not invalid and not hazards and stores
    assert machine.reg_read(a.UC_ARM64_REG_PC)==sdk+0x58414
    assert (tlr+48,4) in reads and bytes(machine.mem_read(tlr,256))==bytes.fromhex(packet['response'])
    next_request=bytes.fromhex(row['ipc_packets'][9]['bytes'])
    assert struct.unpack_from('<I',next_request,20)[0]==2
    assert machine.reg_read(a.UC_ARM64_REG_X18)==event['x'][18]==0
    return {'status':'PASS_ORIGINAL_DOMAIN_ID_PARSER','original_object_id_stores':stores,
      'native_next_request_object_id':2,'original_id_store_pc':'SDK+0x182288',
      'strict_scratch_read_hazards':0,'original_response_unchanged':True,'guest_x18_match':True,
      'scope':'SVC21 wrapper/Result/parser HIPC e extração STR W do ID2; para antes do callback de MemoryResource SDK58414. Reply AM modelado; não replay do allocator/AM ou equivalência global.',
      'oracle_local_bindings':bindings}


def verify_alias_boot(row,differential=False):
    prefix=verify_applet_boot(row,False,alias_continuation=True)
    sdk=row['stack']-0x2f0000000+0x4a000000
    assert row['stage']=='rtld-alias' and len(row['stack_aliases'])==1 and row['host_restored']
    alias=row['stack_aliases'][0]
    assert alias['original_hash']==alias['destination_hash'] and alias['neighbors_unchanged']
    assert alias['source_can_alias'] and alias['active_at_frontier'] and alias['source_host_at_frontier']=='---p'
    assert alias['destination_guard_host']==['unmapped','unmapped']
    assert alias['initial_zero_confirmed'] and alias['changed_bytes_after_original_continuation']==5
    assert struct.unpack_from('<Q',bytes.fromhex(alias['final_stack_tail64']),32)[0]==sdk+0x334450
    assert alias['states']==[4,1,0,11,0,3] and alias['source_host']=='---p' and alias['destination_host']=='rw-p'
    assert row['blocker']=='UNSUPPORTED_SDK_BOUNDARY' and row['blocker_svc']==8 and row['stop_pc']==sdk+0x389838 and row['lr']==sdk+0x3387d8
    assert len(row['sdk_query_memory'])==5
    before,after=row['sdk_query_memory'][3:]
    bbase,bsize,btype,battr,bperm=struct.unpack_from('<QQIII',bytes.fromhex(before['memory_info']))
    abase,asize,atype,aattr,aperm=struct.unpack_from('<QQIII',bytes.fromhex(after['memory_info']))
    assert btype==battr==bperm==atype==aattr==aperm==0
    assert bbase+bsize==alias['destination'] and abase==alias['destination']+4096
    request=row['sdk_events'][-1]
    assert request['x'][1]==sdk+0x338930 and request['x'][2]==sdk+0xcca000
    assert request['x'][3]==alias['destination']+4096-32 and request['x'][4:6]==[28,2]
    obj=row['worker_thread_argument'];assert obj['address']==request['x'][2]
    assert obj['alias_flag']==1 and obj['original_stack']==alias['source'] and obj['alias_stack']==alias['destination'] and obj['stack_size']==4096
    assert len(bytes.fromhex(obj['bytes']))==448
    result={'status':'PARTIAL_SYSTEM_WORKER_INITIALIZATION','gate_a':'PASS_AUTHENTIC_STACK_ALIAS_MAPPING',
      'gate_b':'PARTIAL_SYSTEM_WORKER_INITIALIZATION','gate_c':'PARTIAL_ORIGINAL_NNINIT_SDK_MODULE',
      'prefix_11h_preserved':True,'original_map_alias_stack_return':True,'source_protected':True,
      'strategy':'MODELED_EXCLUSIVE_ACCESS_EQUIVALENT','physical_alias_claim':False,
      'pending_create_thread':{'entry':request['x'][1],'argument':request['x'][2],'stack_top':request['x'][3],'priority':28,'virtual_core':2,'result_supplied':False,'handle_supplied':False},
      'worker_created':False,'worker_started':False,'nninit_sdk_module_return':False,'nninit_startup_entry':False,'nnMain_entry':False,
      'final_original_frames':prefix['final_original_frames'],'full_memory_equivalence':False}
    if differential:
      event=next(e for e in row['sdk_events'] if e['kind']==0 and e['id']==4)
      module=SparseNso(ROOT/'private/extracted/exefs/sdk',False);uc=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
      for off in (0x389000,0x338000,0x334000):uc.mem_map(sdk+off,4096);uc.mem_write(sdk+off,module.read(off,4096))
      blob=bytes.fromhex(alias['stack']);address=event['sp']-32;lo=address&~4095;end=(address+512+4095)&~4095
      uc.mem_map(lo,end-lo);uc.mem_write(address,blob)
      regs=[getattr(a,f'UC_ARM64_REG_X{i}') for i in range(31)]
      for reg,val in zip(regs,event['x']):uc.reg_write(reg,val)
      uc.reg_write(a.UC_ARM64_REG_SP,event['sp']);uc.reg_write(a.UC_ARM64_REG_NZCV,event['nzcv'])
      for reg,key in [(a.UC_ARM64_REG_FPCR,'fpcr'),(a.UC_ARM64_REG_FPSR,'fpsr')]:uc.reg_write(reg,event[key])
      for i,val in enumerate(event['v']):uc.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),int(val,16))
      for reg in regs[:18]:uc.reg_write(reg,0)
      dirty=set(range(event['sp']-32,event['sp']));hazards=[];pcs=[]
      def read(uc,access,address,size,value,opaque):
        if any(p in dirty for p in range(address,address+size)):hazards.append((address,size));uc.emu_stop()
      uc.hook_add(u.UC_HOOK_MEM_READ,read);uc.hook_add(u.UC_HOOK_CODE,lambda uc,pc,size,data:pcs.append(pc))
      stop=struct.unpack_from('<Q',blob,32+0x88)[0]
      uc.emu_start(event['pc']+4,stop,count=100)
      assert not hazards and uc.reg_read(a.UC_ARM64_REG_PC)==stop and uc.reg_read(a.UC_ARM64_REG_SP)==event['sp']+0x90
      assert sdk+0x338650 in pcs and sdk+0x3386ec in pcs and sdk+0x338654 not in pcs
      assert uc.reg_read(a.UC_ARM64_REG_X0)==1
      uc.emu_start(stop,sdk+0x334178,count=1)
      assert uc.reg_read(a.UC_ARM64_REG_PC)==sdk+0x334178 and sdk+0x334174 in pcs and sdk+0x3341a0 not in pcs
      assert uc.reg_read(a.UC_ARM64_REG_X18)==event['x'][18]
      for i,val in enumerate(event['v']):assert uc.reg_read(getattr(a,f'UC_ARM64_REG_Q{i}'))==int(val,16)
      for reg,key in [(a.UC_ARM64_REG_FPCR,'fpcr'),(a.UC_ARM64_REG_FPSR,'fpsr')]:assert uc.reg_read(reg)==event[key]
      result['differential']={'status':'PASS_ORIGINAL_MAPMEMORY_WRAPPER_AND_MAPALIASSTACK_RETURN','original_success_cbz':True,'original_caller_tbz_true':True,'original_return_destination':stop,'sp_restored':True,'guest_x18_simd_fp_preserved':True,'strict_scratch_read_hazards':0,'scope':'SVC04 return profile modelado → RET original → CBZ338650 → epílogo/RET real; backing Android validado separadamente, não kernel Nintendo.'}
    return result


def verify_worker_boot(row,differential=False):
    """Prefixo11I e criação parada; não emula scheduler ou kernel Horizon."""
    import copy
    sdk=row['stack']-0x2f0000000+0x4a000000
    event=next(e for e in row['sdk_events'] if e['kind']==0 and e['id']==8)
    prefix=copy.deepcopy(row);prefix['stage']='rtld-alias'
    prefix['sdk_events']=row['sdk_events'][:row['sdk_events'].index(event)+1]
    prefix['blocker']='UNSUPPORTED_SDK_BOUNDARY';prefix['blocker_svc']=8;prefix['stop_pc']=event['pc'];prefix['lr']=event['x'][30]
    prior=verify_alias_boot(prefix,False)
    assert row['stage']=='rtld-thread' and row['create_consumed'] and len(row['worker_threads'])==1
    worker=row['worker_threads'][0];obj=row['worker_thread_argument']
    assert worker['state']=='Initialized' and worker['handle']==0x40001 and worker['id']==0x100000000
    assert worker['tlr']==row['guest_tlr']+512 and bytes.fromhex(worker['tlr_bytes'])==bytes(512)
    context=bytes.fromhex(worker['initial_context_bytes']);assert len(context)==832
    registers=struct.unpack_from('<32Q',context)
    assert registers[0]==sdk+0xcca000 and registers[31]==event['x'][3] and registers[18]&1 and registers[30]==0
    assert all(value==0 for i,value in enumerate(registers) if i not in (0,18,31))
    assert context[256:776]==bytes(520)
    fpcr,fpsr,tp,ro,pc=struct.unpack_from('<5Q',context,776)
    assert fpcr==event['fpcr'] and fpsr==event['fpsr'] and tp==0 and ro==worker['tlr'] and pc==sdk+0x338930
    assert worker['priority']==28 and worker['core']==2
    assert obj['guest_handle_field']==worker['handle'] and obj['guest_id_field']==worker['id']
    assert row['blocker']=='BLOCKED_PER_THREAD_NCE_EXECUTION' and row['blocker_svc']==9
    assert row['sdk_events'][-1]['x'][0]==worker['handle']
    result={'gate_a':'PASS_AUTHENTIC_INITIALIZED_WORKER_THREAD','gate_b':'BLOCKED_PER_THREAD_NCE_EXECUTION','gate_c':'PARTIAL_ORIGINAL_NNINIT_SDK_MODULE',
      'original_handle_store':True,'original_thread_id_store':True,'start_thread_observed':True,'start_result_supplied':False,'worker_original_instructions_executed':False,
      'worker_initialized':True,'nninit_sdk_module_return':False,'nninit_startup_entry':False,'nnMain_entry':False,'full_memory_equivalence':False,'prefix_11i_preserved':prior['prefix_11h_preserved']}
    if differential:
      module=SparseNso(ROOT/'private/extracted/exefs/sdk',False);uc=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
      for off in (0x389000,0x338000):uc.mem_map(sdk+off,4096);uc.mem_write(sdk+off,module.read(off,4096))
      address=event['sp']-32;blob=bytes.fromhex(row['create_stack']);low=address&~4095;end=(address+len(blob)+4095)&~4095
      uc.mem_map(low,end-low);uc.mem_write(address,blob)
      regs=[getattr(a,f'UC_ARM64_REG_X{i}') for i in range(31)]
      for reg,value in zip(regs,event['x']):uc.reg_write(reg,value)
      for reg in regs[:18]:uc.reg_write(reg,0)
      uc.reg_write(a.UC_ARM64_REG_X1,worker['handle']);uc.reg_write(a.UC_ARM64_REG_SP,event['sp']);uc.reg_write(a.UC_ARM64_REG_NZCV,event['nzcv'])
      for i,value in enumerate(event['v']):uc.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),int(value,16))
      for reg,key in [(a.UC_ARM64_REG_FPCR,'fpcr'),(a.UC_ARM64_REG_FPSR,'fpsr')]:uc.reg_write(reg,event[key])
      dirty=set(range(event['sp']-32,event['sp']));hazards=[];pcs=[];writes=[]
      def read(machine,access,address,size,value,opaque):
        if any(p in dirty for p in range(address,address+size)):hazards.append((address,size));machine.emu_stop()
      uc.hook_add(u.UC_HOOK_MEM_READ,read);uc.hook_add(u.UC_HOOK_CODE,lambda machine,pc,size,data:pcs.append(pc))
      uc.hook_add(u.UC_HOOK_MEM_WRITE,lambda machine,access,address,size,value,data:writes.append((machine.reg_read(a.UC_ARM64_REG_PC),address,size,value)))
      uc.emu_start(event['pc']+4,sdk+0x338848,count=20)
      assert uc.reg_read(a.UC_ARM64_REG_PC)==sdk+0x338848 and uc.reg_read(a.UC_ARM64_REG_SP)==event['sp']+16 and not hazards
      assert (sdk+0x389840,row['create_output'],4,worker['handle']) in writes
      assert sdk+0x3387d8 in pcs and sdk+0x3387dc not in pcs
      for i,value in enumerate(event['v']):assert uc.reg_read(getattr(a,f'UC_ARM64_REG_Q{i}'))==int(value,16)
      assert uc.reg_read(a.UC_ARM64_REG_X18)==event['x'][18] and uc.reg_read(a.UC_ARM64_REG_NZCV)==event['nzcv']
      for reg,key in [(a.UC_ARM64_REG_FPCR,'fpcr'),(a.UC_ARM64_REG_FPSR,'fpsr')]:assert uc.reg_read(reg)==event[key]
      # O erro não publica handle kernel; o wrapper guest ainda escreve W1=0 (perfil modelado).
      uc.mem_write(address,blob)
      for reg,value in zip(regs,event['x']):uc.reg_write(reg,value)
      for reg in regs[:18]:uc.reg_write(reg,0)
      uc.reg_write(a.UC_ARM64_REG_X0,(112<<9)|1);uc.reg_write(a.UC_ARM64_REG_SP,event['sp'])
      writes.clear();uc.emu_start(event['pc']+4,sdk+0x3387dc,count=20)
      assert (sdk+0x389840,row['create_output'],4,0) in writes and uc.reg_read(a.UC_ARM64_REG_PC)==sdk+0x3387dc and not hazards
      result['differential']={'modeled_failure_unconditional_guest_store':True,'status':'PASS_ORIGINAL_CREATETHREAD_STORE_AND_RESULT_BRANCH','original_store_pc':'SDK+0x389840','store_width':4,'caller_cbz_pc':'SDK+0x3387D8','target':'SDK+0x338848','strict_scratch_read_hazards':0,'scope':'Wrapper original com Result/handle modelados, RET e CBZ; não kernel/scheduler ou equivalência global.'}
    return result


def verify_native_boot(row,differential=False):
    """Validação funcional de streams nativos; não oracle de interleavings/kernel."""
    assert row['stage']=='rtld-native' and row['start_replied'] and row['start_consumed'] and row['host_restored']
    assert len(row['native_workers'])==1 and row['native_workers'][0]['joined']
    worker=row['native_workers'][0];assert worker['first_original_executed'] and worker['host_restored']
    sdk=row['stack']-0x2f0000000+0x4a000000
    first=bytes.fromhex(worker['first_context']);initial=bytes.fromhex(row['worker_threads'][0]['initial_context_bytes'])
    x=struct.unpack_from('<32Q',first);seed=struct.unpack_from('<32Q',initial)
    assert struct.unpack_from('<Q',first,808)[0]==sdk+0x33893c and x[31]==seed[31]-32 and x[29]==x[31]+16 and x[30]==0 and x[0]==sdk+0xcca000
    assert struct.unpack_from('<Q',bytes.fromhex(row['tlr_bytes']),0x1f8)[0]==sdk+0xccc088
    alias=row['stack_aliases'][0];assert alias['source_host_at_frontier']=='---p' and alias['active_at_frontier'] and alias['source_can_alias'] and alias['states']==[4,1,0,11,0,3]
    assert row['application_aruid']==row['guest_aruid_cache']==1 and not any(e['signaled'] for e in row['readable_applet_events'])
    assert row['resource_profile']['creation_pages']==0
    assert row['create_consumed'] and row['worker_threads'][0]['id']==0x100000000
    assert row['worker_thread_argument']['guest_handle_field']==0x40001 and row['worker_thread_argument']['guest_id_field']==0x100000000
    assert row['worker_threads'][0]['tlr']==0x08020400 and seed[18]&1
    worker_tlr=bytes.fromhex(row['worker_threads'][0]['tlr_bytes'])
    assert struct.unpack_from('<Q',worker_tlr,0x110)[0]==struct.unpack_from('<Q',worker_tlr,0x1f0)[0]==0
    assert struct.unpack_from('<Q',worker_tlr,0x1f8)[0]==sdk+0xcca000
    assert worker['blocker']=='WAITING_UNSIGNALED_APPLET_EVENT' and worker['wait_handles']==[0x30007] and worker['wait_timeout']==-1
    assert row['blocker']=='BLOCKED_APPLICATION_MESSAGE_PRODUCER' and row['stop_pc']==sdk+0x389900 and row['lr']==sdk+0x339498
    assert len(row['ipc_packets'])==21 and row['readable_applet_events'][-1]=={'handle':0x30008,'kind':2,'open':True,'signaled':False}
    assert row['nninit_startup_binding']==sdk+0x522050
    # Projeção declarada do prefixo: usa snapshot REAL anterior a CreateThread, não normaliza final concorrente.
    import copy
    event=next(e for e in row['sdk_events'] if e['kind']==0 and e['id']==8)
    prefix=copy.deepcopy(row);prefix.update(stage='rtld-alias',stop_pc=event['pc'],lr=event['lr'],blocker='UNSUPPORTED_SDK_BOUNDARY',blocker_svc=8)
    prefix['sdk_events']=row['sdk_events'][:row['sdk_events'].index(event)+1]
    prefix['ipc_packets']=row['ipc_packets'][:20];prefix['readable_applet_events']=row['readable_applet_events'][:2]
    arena=bytearray.fromhex(row['arena']);off=event['sp']-row['stack']-32
    arena[off:off+512]=bytes.fromhex(row['create_stack']);prefix['arena']=arena.hex()
    prefix['x']=[hex(v) for v in event['x']];prefix['nzcv']=event['nzcv']
    verify_applet_boot(prefix,False,alias_continuation=True)
    detail={}
    if differential:
        module=SparseNso(ROOT/'private/extracted/exefs/sdk',False)
        regs=[getattr(a,f'UC_ARM64_REG_X{i}') for i in range(31)]
        def install(machine,values,sp,vectors,flags,fpcr,fpsr):
            for reg,value in zip(regs,values):machine.reg_write(reg,value)
            machine.reg_write(a.UC_ARM64_REG_SP,sp);machine.reg_write(a.UC_ARM64_REG_NZCV,flags)
            machine.reg_write(a.UC_ARM64_REG_FPCR,fpcr);machine.reg_write(a.UC_ARM64_REG_FPSR,fpsr)
            for i,value in enumerate(vectors):machine.reg_write(getattr(a,f'UC_ARM64_REG_Q{i}'),value)
        def page(machine,address,data):
            low=address&~4095;end=(address+len(data)+4095)&~4095
            machine.mem_map(low,end-low);machine.mem_write(address,data)
        start=next(e for e in row['sdk_events'] if e['kind']==0 and e['id']==9)
        assert start['pc']==sdk+0x38984c and start['lr']==sdk+0x3389c4 and start['x'][0]==0x40001
        machine=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
        for offcode in (0x389000,0x338000):page(machine,sdk+offcode,module.read(offcode,4096))
        blob=bytes.fromhex(row['start_stack']);page(machine,start['sp']-32,blob)
        values=start['x'].copy();values[:18]=[0]*18
        install(machine,values,start['sp'],[int(v,16) for v in start['v']],start['nzcv'],start['fpcr'],start['fpsr'])
        dirty=set(range(start['sp']-32,start['sp']));hazards=[];writes=[];pcs=[]
        def read(uc,access,address,size,value,data):
            if any(p in dirty for p in range(address,address+size)):hazards.append((address,size));uc.emu_stop()
        machine.hook_add(u.UC_HOOK_MEM_READ,read)
        machine.hook_add(u.UC_HOOK_MEM_WRITE,lambda uc,access,address,size,value,data:writes.append((uc.reg_read(a.UC_ARM64_REG_PC),address,size,value)))
        machine.hook_add(u.UC_HOOK_CODE,lambda uc,pc,size,data:pcs.append(pc))
        target=struct.unpack_from('<Q',blob,32+24)[0]
        machine.emu_start(start['pc']+4,target,count=12)
        assert machine.reg_read(a.UC_ARM64_REG_PC)==target and machine.reg_read(a.UC_ARM64_REG_SP)==start['sp']+32 and not hazards
        assert (sdk+0x3389c4,start['sp']+8,4,0) in writes and sdk+0x3389c8 in pcs and sdk+0x3389d8 not in pcs
        for i in range(18,29):assert machine.reg_read(regs[i])==start['x'][i]
        assert machine.reg_read(a.UC_ARM64_REG_NZCV)==start['nzcv']
        for i,v in enumerate(start['v']):assert machine.reg_read(getattr(a,f'UC_ARM64_REG_Q{i}'))==int(v,16)
        assert machine.reg_read(a.UC_ARM64_REG_FPCR)==start['fpcr'] and machine.reg_read(a.UC_ARM64_REG_FPSR)==start['fpsr']
        # Prefixo worker observado ANTES do primeiro MRS; só três instruções, nenhum kernel/scheduler Python.
        machine=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM);page(machine,sdk+0x338000,module.read(0x338000,4096))
        page(machine,seed[31]-32,bytes.fromhex(worker['initial_stack64']))
        vectors=[int.from_bytes(initial[256+i*16:272+i*16],'little') for i in range(32)]
        flags=sum(initial[768+i]<<(31-i) for i in range(4));fpcr,fpsr,tp,ro=struct.unpack_from('<4Q',initial,776)
        install(machine,seed,seed[31],vectors,flags,fpcr,fpsr)
        machine.reg_write(a.UC_ARM64_REG_TPIDR_EL0,tp);machine.reg_write(a.UC_ARM64_REG_TPIDRRO_EL0,ro)
        machine.emu_start(sdk+0x338930,sdk+0x33893c,count=3)
        assert machine.reg_read(a.UC_ARM64_REG_PC)==sdk+0x33893c
        for i in range(31):assert machine.reg_read(regs[i])==x[i]
        assert machine.reg_read(a.UC_ARM64_REG_SP)==x[31]
        assert bytes(machine.mem_read(x[31],64))==bytes.fromhex(worker['first_stack64'])
        for i in range(32):assert machine.reg_read(getattr(a,f'UC_ARM64_REG_Q{i}'))==vectors[i]
        assert machine.reg_read(a.UC_ARM64_REG_TPIDR_EL0)==tp and machine.reg_read(a.UC_ARM64_REG_TPIDRRO_EL0)==ro
        assert struct.unpack_from('<4Q',first,776)==(fpcr,fpsr,tp,ro)
        assert machine.reg_read(a.UC_ARM64_REG_NZCV)==flags==sum(first[768+i]<<(31-i) for i in range(4))
        assert first[256:768]==initial[256:768]
        detail={'status':'PASS_SELECTIVE_ORIGINAL_STARTTHREAD_AND_WORKER_PROLOGUE','start_original_store_width':4,'start_success_branch':True,'caller_return':hex(target),'worker_instructions':3,'worker_lr_zero':True,'strict_scratch_read_hazards':0,
          'scope':'Pre-step SVC09 e stack worker real antes do release; snapshots locais, sem prova de interleavings ou equivalência global. Result0 modelado; nenhum estado SDK escrito pelo oracle.'}
    return {'gate_a':'PASS_TWO_CONTEXT_NATIVE_NCE_FIXTURE','gate_b':'PASS_AUTHENTIC_STARTTHREAD_AND_ORIGINAL_WORKER_EXECUTION','gate_c':'PARTIAL_ORIGINAL_NNINIT_SDK_MODULE',
      'worker_first_original_instruction_executed':True,'initial_lr_zero_preserved':True,'main_start_result_consumed':True,'worker_joined':True,'host_restored_both':True,'full_memory_equivalence':False,'worker_blocker':worker['blocker'],'main_blocker':row['blocker'],'prefix_11h_preserved':True,'differential':detail}


def verify_lifecycle_boot(row, foreground, continued=False):
    assert row['stage'] == 'rtld-native' and row['host_restored'] and row['start_consumed']
    worker, *additional = row['native_workers']
    assert continued or not additional
    assert all(w['joined'] and w['first_original_executed'] and w['host_restored'] for w in [worker, *additional])
    assert worker['wait_handles'] == [0x30007] and worker['wait_timeout'] == -1
    assert not worker['guest_exit_observed']
    assert next(e for e in row['readable_applet_events'] if e['handle'] == 0x30007)['signaled'] is False
    assert row['stack_aliases'][0]['source_host_at_frontier']=='---p'
    assert row['activation_epoch'] == int(foreground)
    if not foreground:
        return verify_native_boot(row)
    assert row['message_wait_replies'] == 1 and row['pending_messages'] == 0
    sdk = row['stack'] - 0x2f0000000 + 0x4a000000
    wait = next(e for e in row['sdk_events'] if e['id'] == 0x18 and e['lr'] == sdk + 0x339498)
    assert wait['x'][2:4] == [1, 0xffffffffffffffff]
    packet = row['ipc_packets'][21]
    request = bytes.fromhex(packet['bytes'])
    at = request.index(b'SFCI')
    assert packet['handle'] == 0x30005 and struct.unpack_from('<I', request, at+8)[0] == 1
    assert struct.unpack_from('<I', request, at-12)[0] == 5 and packet['transport_result'] == 0
    assert struct.unpack_from('<I', bytes.fromhex(packet['response']), 40)[0] == 0
    assert struct.unpack_from('<I', bytes.fromhex(packet['response']), 48)[0] == 15
    focus = row['ipc_packets'][22]
    content = bytes.fromhex(focus['bytes'])
    at = content.index(b'SFCI')
    assert focus['handle'] == 0x30005 and struct.unpack_from('<I', content, at+8)[0] == 9
    assert focus['transport_result'] == 0 and bytes.fromhex(focus['response'])[48] == 1
    # AcquireForegroundRights só aparece depois que o guest consumiu o foco.
    foreground_packet = row['ipc_packets'][23]
    content = bytes.fromhex(foreground_packet['bytes'])
    at = content.index(b'SFCI')
    assert struct.unpack_from('<I', content, at+8)[0] == 10
    assert struct.unpack_from('<I', content, at-12)[0] == 7
    assert foreground_packet['transport_result'] == 0
    assert not next(e for e in row['readable_applet_events'] if e['handle'] == 0x30008)['signaled']
    if continued:
        return
    heap = row['sdk_events'][-1]
    assert heap['pc'] == row['stop_pc'] == sdk + 0x3897e0
    assert heap['lr'] == row['lr'] == sdk + 0x3396a8 and heap['id'] == 1
    assert heap['x'][1] == 0x7a400000
    guest_base = sdk - 0x4a000000
    assert row['nninit_startup_binding'] == guest_base + 0xf28ef0
    memory = bytes.fromhex(row['arena'])
    frame = int(row['x'][29],16)
    chain = []
    while len(chain) < 16 and 0 <= frame - row['stack'] <= len(memory)-16:
        previous, lr = struct.unpack_from('<QQ', memory, frame-row['stack'])
        chain.append(lr)
        if previous <= frame:
            break
        frame = previous
    assert guest_base + 0xf28f2c in chain and sdk + 0x29da20 in chain
    return {'path': 'B1', 'original_receive_message': True, 'main_progress': True,
            'gpu_worker_wait_preserved': True, 'nninit_sdk_module_return': True,
            'nninit_startup_entry': True, 'nnMain': 'NOT_OBSERVED',
            'frontier': 'SetHeapSize', 'frame_lrs': [hex(lr) for lr in chain]}


def verify_heap_boot(row, foreground):
    verify_lifecycle_boot(row, foreground, continued=foreground)
    h=row['heap']
    if not foreground:
        assert h['size']==0 and not h['reply']
        return {'control_pending_before_heap':True}
    assert h['result']==0 and h['base']==h['reply'] and h['size']==0x7a400000
    assert h['used']==0x7fda1000 and h['remaining']==0x25f000
    assert (h['type'],h['permission'],h['tail_type'])==(5,3,0)
    assert h['next_pc'] and h['consumed_x1']==h['base'] and h['initial_resident_samples']==0
    bases={m['name']:m['base'] for m in row['module_objects']}
    frames=h['initializer_frames']
    initialized=bases['subsdk2']+0x154 in frames and bases['sdk']+0x51cb9c in frames
    assert initialized
    replies=row['resource_replies']
    assert any(r['selector']==0x16 and r['value']==0x7fda1000 for r in replies)
    return {'heap_consumed':True,'post_wrapper_pc':hex(h['next_pc']),'frontier':row['blocker'],
            'original_application_initializer':initialized}



def verify_multipage_boot(row, foreground):
    result = verify_heap_boot(row, foreground)
    if not foreground:
        assert len(row['stack_aliases']) == 1 and not row['alias_post_pc']
        return result
    base = next(m['base'] for m in row['module_objects'] if m['name'] == 'main')
    sdk = next(m['base'] for m in row['module_objects'] if m['name'] == 'sdk')
    earlier, alias = row['stack_aliases'][:2]
    assert earlier['size'] == 0x1000
    assert (alias['source'], alias['destination'], alias['size']) == (base+0x35ae000, base-0xc499c000, 0x4000)
    event = next(e for e in row['sdk_events'] if e['id']==4 and e['x'][:3]==[alias['destination'],alias['source'],alias['size']])
    assert (event['pc'], event['lr']) == (sdk+0x389804, sdk+0x338650)
    assert alias['states'] == [4,1,0,11,0,3] and alias['source_can_alias'] and alias['neighbors_unchanged']
    assert alias['source_host_at_frontier'] == alias['source_host']=='---p' and alias['destination_host']=='rw-p'
    assert alias['initial_zero_confirmed'] and alias['original_hash'] == alias['destination_hash']
    assert alias['active_at_frontier'] and alias['changed_bytes_after_original_continuation'] > 0
    assert (row['alias_post_pc'], row['alias_post_lr']) == (sdk+0x389818, sdk+0x3368d0)
    assert len(row['native_workers']) >= 2 and row['native_workers'][1]['first_original_executed']
    return {**result, 'alias_consumed': True, 'post_alias_pc': hex(row['alias_post_pc']),
            'post_alias_lr': hex(row['alias_post_lr']), 'additional_worker_original': True}

def verify_ssl_boot(row, foreground, nvdrv=False, ctrl_gpu=False, cache_mode=False, channel_bootstrap=False, gpu_completion=False,
                    verified_second_stream=False, verified_falcon_poll=False, virtual_gr=False):
    proof = verify_multipage_boot(row, foreground)
    packets = row['ipc_packets']
    service_name = b'ssl\0\0\0\0\0'
    acquired = [p for p in packets if p['handle'] == 0x30001 and bytes.fromhex(p['bytes'])[32:40] == service_name]
    if not foreground:
        assert not acquired
        return proof
    acquire, = acquired
    response = bytes.fromhex(acquire['response'])
    assert acquire['transport_result'] == 0
    words, special, handle, magic, version, result, token = struct.unpack_from('<7I',response,4)
    assert (words,special,magic,version,result,token)==(0x80000004,32,0x4f434653,0,0,0)
    commands = [p for p in packets[packets.index(acquire)+1:] if p['handle']==handle]
    assert commands and bytes.fromhex(commands[0]['bytes'])[:2] == b'\x07\0'
    assert struct.unpack_from('<I',bytes.fromhex(commands[0]['bytes']),24)[0]==3
    assert commands[0]['transport_result']==0 and struct.unpack_from('<H',bytes.fromhex(commands[0]['response']),32)[0]==0
    assert [struct.unpack_from('<I',bytes.fromhex(p['bytes']),24)[0] for p in commands]==[3,0,2]
    assert all(p['transport_result']==0 and struct.unpack_from('<I',bytes.fromhex(p['response']),24)[0]==0 for p in commands)
    assert struct.unpack_from('<I',bytes.fromhex(commands[1]['response']),32)[0]==1
    clone = struct.unpack_from('<I',bytes.fromhex(commands[2]['response']),12)[0]
    version, = [p for p in packets if p['handle']==clone]
    assert struct.unpack_from('<5I',bytes.fromhex(version['bytes']),32)==(0x49434653,1,5,0,3)
    assert version['transport_result']==0 and struct.unpack_from('<I',bytes.fromhex(version['response']),40)[0]==0
    main_base=next(m['base'] for m in row['module_objects'] if m['name']=='main')
    sdk=next(m['base'] for m in row['module_objects'] if m['name']=='sdk')
    assert (row['nnmain_call_pc'],row['nnmain_caller_lr'])==(main_base+0x931cbc,sdk+0x29da2c)
    assert row['transfer_size']==0x800000 and row['transfer_handle']
    nv_acquire, nv_init, *continuation = packets[packets.index(version)+1:]
    assert nv_acquire['handle']==0x30001 and bytes.fromhex(nv_acquire['bytes'])[32:40]==b'nvdrv\0\0\0'
    assert nv_acquire['transport_result']==0
    assert nv_init['handle']==struct.unpack_from('<I',bytes.fromhex(nv_acquire['response']),12)[0]
    assert struct.unpack_from('<5I',bytes.fromhex(nv_init['bytes']))==(6,0x80000009,4,0xffff8001,row['transfer_handle'])
    assert struct.unpack_from('<5I',bytes.fromhex(nv_init['bytes']),32)==(0x49434653,1,3,0,row['transfer_size'])
    if nvdrv:
        assert nv_init['transport_result']==0
        assert struct.unpack_from('<7I',bytes.fromhex(nv_init['response']),4)==(6,0,0,0x4f434653,0,0,0)
        assert row['nv_init_post_pc'] and row['nv_init_post_lr']
        transfer, = [t for t in row['transfer_objects'] if t['handle']==row['transfer_handle']]
        assert transfer['handle']==row['transfer_handle'] and transfer['service_references']==1
        assert transfer['host_permissions']=='---s'
        assert transfer['owner']==0x4e5334 and transfer['generation']==1 and not transfer['guest_open']
        assert row['nv_init_post_pc']==sdk+0x3898ec and row['nv_init_post_lr']==sdk+0x332de8
        close=next(e for e in row['sdk_events'] if e['pc']==row['nv_init_post_pc'] and e['x'][0]==row['transfer_handle'])
        assert close['id']==0x16
        nv_clone, aruid, finish, opened, *progress = continuation
        word=lambda p,offset:struct.unpack_from('<I',bytes.fromhex(p['bytes']),offset)[0]
        assert [word(p,o) for p,o in [(nv_clone,24),(aruid,40),(finish,24),(opened,40)]]==[4,8,13,0]
        assert [word(p,o) for p,o in [(nv_clone,32),(aruid,48),(finish,32)]]==[1,1,1]
        assert all(p['transport_result']==0 and struct.unpack_from('<I',bytes.fromhex(p['response']),24)[0]==0
                   for p in (nv_clone,aruid,finish))
        assert word(opened,0)==0x100006 and word(opened,8)==20
        if ctrl_gpu:
            result=bytes.fromhex(opened['response'])
            assert opened['transport_result']==0 and struct.unpack_from('<4I',result,24)==(0,0,1,0)
            assert len(progress)>=2
            ioctl=progress[1]
            assert word(ioctl,72)==12 and word(ioctl,80)==1 and word(ioctl,84)==0xc0b04705
            assert ioctl['transport_result']==0 and struct.unpack_from('<I',bytes.fromhex(ioctl['response']),32)[0]==0
            assert opened['nv_path']=='/dev/nvhost-ctrl-gpu'
            primary,extra = [bytes.fromhex(a) for a in ioctl['nv_mapped_outputs']]
            assert len(primary)==0xb0 and len(extra)==0xa0 and primary[16:]==extra
            assert struct.unpack_from('<4I',extra)==(0x120,0xb,0xa1,1)
            paths=[p['nv_path'] for p in progress if p['nv_path']]
            assert paths[:3]==['/dev/nvhost-as-gpu','/dev/nvhost-ctrl','/dev/nvmap']
            if cache_mode:
                trace=row['cache_mode']
                assert (trace['pc'],trace['lr'],trace['result'],trace['attribute'])==(sdk+0x3897fc,sdk+0x3398b0,0,8)
                assert (trace['next_pc'],trace['next_lr'])==(sdk+0x367640,sdk+0x3d2578)
                assert trace['args']==[0x40008a0000,0x10000,8,8]
                param=next(p for p in progress if word(p,68)==0xc00c0109)
                assert param['transport_result']==0
                assert any(bytes.fromhex(o)==struct.pack('<3I',1,1,0x10000) for o in param['nv_mapped_outputs'])
                mapping=next(p for p in progress if word(p,68)==0xc0284106)
                assert mapping['transport_result']==0
                parsed=struct.unpack('<4I3Q',bytes.fromhex(mapping['nv_mapped_outputs'][0]))
                assert parsed==(0,0,1,0x10000,0,0,0x400000000)
                assert (paths[3:5] if virtual_gr else paths[3:])==(['/dev/nvhost-gpu','/dev/nvhost-ctrl'] if gpu_completion else ['/dev/nvhost-gpu'])
                channel=next(p for p in progress if p['nv_path']=='/dev/nvhost-gpu')
                assert channel['transport_result']==0 and struct.unpack_from('<4I',bytes.fromhex(channel['response']),24)==(0,0,5,0)
                for opcode,argument in ((0x40044101,5),(0x40044801,4)):
                    binding=next(p for p in progress if word(p,68)==opcode)
                    assert binding['transport_result']==0 and binding['nv_mapped_inputs']==[struct.pack('<I',argument).hex()]
                    assert struct.unpack_from('<I',bytes.fromhex(binding['response']),32)[0]==0
                allocation=next(p for p in progress if word(p,68)==0xc020481a)
                assert (allocation['pc'],allocation['lr'],allocation['handle'],word(allocation,64))==(sdk+0x389954,sdk+0x367684,0x3000d,5)
                assert allocation['nv_mapped_inputs']==[struct.pack('<8I',0x1000,0x100,0,0,0,0,0,0).hex()]
                if channel_bootstrap:
                    assert allocation['transport_result']==0
                    assert struct.unpack_from('<I',bytes.fromhex(allocation['response']),32)[0]==0
                    assert allocation['nv_mapped_outputs']==[struct.pack('<8I',0x1000,0x100,0,48,0,0,0,0).hex()]
                    context=next(p for p in progress[progress.index(allocation)+1:] if word(p,68)==0xc0104809)
                    assert context['transport_result']==0 and struct.unpack_from('<I',bytes.fromhex(context['response']),32)[0]==0
                    if gpu_completion:
                        done=row['gpu_retirements'][0]
                        p=packets[done['packet_index']]
                        assert (p['pc'],p['lr'],p['handle'],word(p,72),word(p,80),word(p,84))==(sdk+0x389954,sdk+0x367684,0x3000e,11,5,0xc018481b)
                        assert (done['words'],done['methods'],done['fence_id'],done['fence_before'],done['fence_after'])==(560,155,48,0,2)
                        assert done['sha256']=='89393a1f4d1c741a05fa0a7ce31e1645e6aad6515c96376228b53b782689e492'
                        assert p['transport_result']==0 and struct.unpack_from('<2I',bytes.fromhex(p['response']),24)==(0,0)
                        assert struct.unpack_from('<I',bytes.fromhex(p['response']),32)[0]==0
                        assert p['nv_mapped_inputs']==[struct.pack('<6I',0,0,1,6,0,0).hex(),struct.pack('<Q',0x8c00400010000).hex()]
                        assert p['nv_mapped_outputs']==[struct.pack('<6I',0,0,1,0,48,2).hex()]
                        assert [(e['nvmap'],e['width'],e['after']) for e in done['effects']]==[(6,16,x) for x in (0xaaaaaaaa,0x11111111,0x11111111,0x11111111,0)]+[(5,4,x) for x in (1,2,3,0)]
                        wait=next(p for p in packets[done['packet_index']+1:] if word(p,68)==0xc010001e)
                        assert wait['transport_result']==0 and wait['nv_mapped_inputs']==[struct.pack('<4I',48,2,0xffffffff,0).hex()]
                        assert wait['nv_mapped_outputs']==[struct.pack('<4I',48,2,0xffffffff,2).hex()]
                        assert all(e['final_value']==(3 if e['gpu_va']==0x400050aa0 else e['after']) for e in done['effects'])
                        if virtual_gr:
                            heap_aliases=[a for a in row['stack_aliases'][2:] if a['svc']==4 and a['states'][0]==5]
                            assert heap_aliases
                            alias=heap_aliases[0]
                            assert alias['size']==0x10000 and alias['states']==[5,1,0,11,0,3]
                            assert alias['source_host']=='---s' and alias['destination_host']=='rw-s'
                            assert alias['source_can_alias'] and alias['neighbors_unchanged']
                            assert alias['original_hash']==alias['destination_hash']
                            assert alias['post_pc']==sdk+0x389818 and alias['post_lr']==sdk+0x3368d0
                            assert any(e['id']==4 and e['x'][:3]==[alias['destination'],alias['source'],alias['size']]
                                       for e in row['sdk_events'])
                            second=row['gpu_retirements'][1]
                            p=packets[second['packet_index']]
                            assert (p['pc'],p['lr'],p['handle'],word(p,72),word(p,80),word(p,84))==(sdk+0x389954,sdk+0x367684,0x3000e,11,5,0xc018481b)
                            assert (second['words'],second['methods'],second['fence_id'],second['fence_before'],second['fence_after'])==(12330,10229,48,2,4)
                            assert second['sha256']=='03ded2d625ee142db1672b94c54928697093032aa2fa41e6d8fde167ad49a430'
                            assert p['transport_result']==0 and struct.unpack_from('<3I',bytes.fromhex(p['response']),24)==(0,0,0)
                            assert p['nv_mapped_outputs']==[struct.pack('<6I',0,0,5,0,48,4).hex()]
                            assert len(second['gr_writes'])==24 and sum(g['deferred'] for g in second['gr_writes'])==23
                            expected={12:6372,18:64,5:3}
                            assert len(second['effects'])==sum(expected.values())
                            assert all(e['width']==4 for e in second['effects'])
                            assert {n:sum(e['nvmap']==n for e in second['effects']) for n in expected}==expected
                            assert [(e['gpu_va'],e['after'],e['final_value']) for e in second['effects'] if e['nvmap']==5]==[
                                (0x400050aa0,4,5),(0x400050aa0,5,5),(0x400050b20,0,0)]
                            second_wait=next(p for p in packets[second['packet_index']+1:] if word(p,68)==0xc010001e)
                            assert second_wait['transport_result']==0
                            assert second_wait['nv_mapped_inputs']==[struct.pack('<4I',48,4,0xffffffff,0).hex()]
                            assert second_wait['nv_mapped_outputs']==[struct.pack('<4I',48,4,0xffffffff,4).hex()]
                        else:
                            assert len(row['gpu_retirements'])==1 and row['blocker']=='NVDRV_FALCON_BACKEND'
                            last=packets[-1]
                            assert not last['response'] and last['nv_mapped_inputs'][0]==struct.pack('<6I',0,0,5,6,0,0).hex()
                            assert 'packet=a0030e4e subchannel=0 class=b197 method=8c4 register=418800' in row['gpu_submission_detail']
                            if verified_second_stream:
                                detail=row['gpu_submission_detail']
                                assert 'mailbox=0 write_value=1 mask=1 scratch_d1a=0 macro=39 start=0x56d' in detail
                                assert 'words=12330 methods=10229 sha256=03ded2d625ee142db1672b94c54928697093032aa2fa41e6d8fde167ad49a430' in detail
                            if verified_falcon_poll:
                                assert 'call_pc=0x573 read_pc=0x578 read_method=0xd00' in row['gpu_submission_detail']

                    else:
                        last=progress[-1]
                        assert row['blocker']=='NVDRV_PUSHBUFFER_BACKEND' and not last['response']
                        assert (last['pc'],last['lr'],last['handle'],word(last,72),word(last,80),word(last,84))==(sdk+0x389954,sdk+0x367684,0x3000e,11,5,0xc018481b)
                        assert last['nv_mapped_inputs']==[struct.pack('<6I',0,0,1,6,0,0).hex(),struct.pack('<Q',0x8c00400010000).hex()]
                        detail=row['gpu_submission_detail']
                        assert 'syncpoint=30:0' in detail and 'gpu_va=400010000 nvmap=2 cpu_va=40008b0000 words=230' in detail
                        assert 'unsupported_word=141 packet=8000054d subchannel=0 class=b197 method=54d value=0' in detail
                else:
                    assert allocation is progress[-1] and row['blocker']=='NVDRV_GPFIFO_BACKEND' and not allocation['response']
            else:
                assert row['blocker']=='NVDRV_GPU_BACKING_CACHE_MODE'
                terminal=row['sdk_events'][-1]
                assert (terminal['id'],terminal['pc'],terminal['lr'])==(3,sdk+0x3897fc,sdk+0x3398b0)
                assert terminal['x'][:4]==[0x40008a0000,0x10000,8,8]
                registered, = progress[-1]['nv_mapped_outputs']
                assert struct.unpack_from('<Q',bytes.fromhex(registered),24)[0]==terminal['x'][0]

        else:
            assert not progress and row['blocker']=='NVDRV_DEVICE_BACKEND' and row['blocked_device']=='/dev/nvhost-ctrl-gpu'
            assert not opened['response']

    else:
        assert not continuation and not nv_init['response'] and row['blocker']=='HIPC_SPECIAL_HEADER'
    return {**proof,'ssl_handle':hex(handle),'ssl_clone':hex(clone),
            'first_ssl_ipc_pc':hex(commands[0]['pc']),'first_ssl_ipc_lr':hex(commands[0]['lr']),
            'ssl_bootstrap_consumed':True,'nnmain_original_call_pc':hex(row['nnmain_call_pc']),
            'nvdrv_initialize_pending':not nvdrv}
