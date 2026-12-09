#!/usr/bin/env python3
import hashlib
import json
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from romfs_asset_index import Index, run, TITLE, NONE, exact, guest_reads, MAIN_THREAD_ID
from collect_gpu_frontier import selected, collect, inventory, audit_previous, frontier_records, verify_dma_alias_fixture


class DmaAliasFixtureTest(unittest.TestCase):
    def test_identifies_legacy_commit_among_distinct_narrow_mips(self):
        correct='5d911b98ed4ef52b6623055103e675e0ac670502604673176146c8ab13d1407b'
        legacy=('MAXWELL_PARTIAL_DMA_COMMIT '
                'stream=8c57990ccb2e8efabc2d960c58e7a7504cc2234bce6bea8613b1504140aa4c6e '
                f'dst=400020800 row_bytes=64 rows=4 span=512 fence=48:17 expected_sha256={correct} guest_commit=1')
        narrow=legacy.replace('8c57990ccb2e8efabc2d960c58e7a7504cc2234bce6bea8613b1504140aa4c6e','a'*64).replace(
            'row_bytes=64 rows=4','row_bytes=32 rows=2')
        fixture={'status':'PASS','checks':909,'strategy':'MODELED_EXCLUSIVE_ACCESS_EQUIVALENT',
                 'source_read_write_faults':True,'rollback':True,'unmap_reversal':True,'shared_heap_backing':True}
        ready={'stdout':json.dumps(fixture),'stderr':legacy+'\n'+narrow+'\n','timeout':False,'returncode':0}
        self.assertEqual(verify_dma_alias_fixture(ready)['expected_sha256'],correct)
        for invalid in (
                {'returncode':2}, {'timeout':True}, {'stderr':legacy+'\n'+legacy},
                {'stderr':legacy.replace('55103','530103')},
                {'stderr':legacy.replace('row_bytes=64','row_bytes=32')},
                {'stdout':'{"status":"PASS","status":"PASS"}'},
                {'stdout':json.dumps(dict(fixture,rollback=False))}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                verify_dma_alias_fixture(dict(ready,**invalid))
from report_intermediate1r import scaleform_evidence


def fixture():
    data=bytearray(1024)
    start=0x80
    data[start:start+16]=b'NUCC'+b'\x00'*12
    data[start+32:start+48]=b'CPK '+b'\x00'*12
    name=b'data'
    dirs=struct.pack('<6I',0,NONE,24,NONE,NONE,0)+struct.pack('<6I',0,NONE,NONE,0,NONE,len(name))+name
    def item(parent,sibling,off,size,name):
        name=name.encode();return struct.pack('<IIQQII',parent,sibling,off,size,NONE,len(name))+name+b'\x00'*((-len(name))%4)
    first=item(24,48,0,16,'title.xfbin')
    assert len(first)==44
    first=item(24,len(first),0,16,'title.xfbin')
    files=first+item(24,NONE,32,16,'pack.cpk')
    dh=0x100;d=dh+4;fh=d+len(dirs);f=fh+4
    data[:0x50]=struct.pack('<10Q',0x50,dh,4,d,len(dirs),fh,4,f,len(files),start)
    data[d:d+len(dirs)]=dirs;data[f:f+len(files)]=files
    return data,d,f,start


class Tests(unittest.TestCase):
    def test_index_and_crossing(self):
        data,d,f,start=fixture()
        read=lambda a,n:bytes(data[a:a+n])
        h=hashlib.sha256(data[:80]).hexdigest()
        index=Index(read,len(data),h)
        rows=[{'thread':7,'offset':start+12,'size':24},{'thread':7,'offset':0,'size':80}]
        r=index.report(rows,read)
        self.assertEqual(r['file_count'],2)
        self.assertEqual(r['threads']['0x7'],{'reads':2,'bytes':104,'matched_bytes':8,'unmatched_bytes':96})
        self.assertEqual({x['path']:x['signature'] for x in r['files']},{'/data/title.xfbin':'NUCC','/data/pack.cpk':'CRI CPK'})
        self.assertEqual(r['startup_name_candidates_count'],1)
        self.assertEqual(index.report(rows)['files'],r['files'])
        with self.assertRaisesRegex(ValueError,'header hash'):Index(read,len(data),'0'*64)
        struct.pack_into('<I',data,d+24+4,24) # directory sibling loop
        with self.assertRaisesRegex(ValueError,'cyclic'):Index(read,len(data),h)

    def test_invalid_range_and_overlap(self):
        data,d,f,start=fixture();read=lambda a,n:bytes(data[a:a+n]);h=hashlib.sha256(data[:80]).hexdigest()
        index=Index(read,len(data),h)
        with self.assertRaisesRegex(ValueError,'invalid recorded'):index.report([{'thread':1,'offset':1000,'size':25}])
        struct.pack_into('<Q',data,f+44+8,8)
        with self.assertRaisesRegex(ValueError,'overlapping'):Index(read,len(data),h)

    def test_protocol(self):
        data,d,f,start=fixture();token='a'*32;errors=[]
        with tempfile.TemporaryDirectory() as tmp,socket.socket() as server:
            root=Path(tmp);android=root/'android';android.mkdir()
            (android/'run-stdout.json').write_text(json.dumps({'stdout':json.dumps({'worker_storage_reads':[{'thread':0x100000003,'offset':start,'size':16}]})}))
            server.bind(('127.0.0.1',0));server.listen();server.settimeout(5)
            def serve():
                try:
                    conn,_=server.accept()
                    with conn:
                        conn.settimeout(5)
                        assert exact(conn,32)==token.encode();conn.sendall(struct.pack('<QQ',TITLE,len(data)))
                        while True:
                            lead=conn.recv(1)
                            if not lead:break
                            off,size=struct.unpack('<QQ',lead+exact(conn,15));assert off+size<=len(data)
                            conn.sendall(struct.pack('<Q',size)+data[off:off+size])
                except Exception as e:errors.append(str(e))
            t=threading.Thread(target=serve);t.start()
            index,r=run(root,server.getsockname()[1],token,len(data),hashlib.sha256(data[:80]).hexdigest())
            t.join(6);self.assertFalse(t.is_alive());self.assertFalse(errors)
            self.assertEqual(r['files'][0]['path'],'/data/title.xfbin')
            self.assertNotIn(token,json.dumps(r))

    def test_inventory(self):
        words=(0x20030041,5,0xa04b0020,1,0x80000040)
        result=inventory(struct.pack('<5I',*words))
        self.assertEqual(result['words'],5)
        self.assertEqual(result['methods'],4)
        self.assertEqual(result['inventory'][-1]['method'],'0x43')
        self.assertEqual(result['inventory'][-1]['last'],'0x1')
        with self.assertRaisesRegex(ValueError,'truncated'):inventory(struct.pack('<5I',*words[:4],0x20010040))
        self.assertEqual(inventory(bytes(262629*4))['words'],262629)
        with self.assertRaisesRegex(ValueError,'invalid pushbuffer size'):
            inventory(bytes((0x80000+1)*4))

    def test_previous_and_scaleform(self):
        raw=struct.pack('<5I',0x20046180,0,0,1120,630)
        self.assertEqual(inventory(raw)['rectangle_sequence'],[['0x180','0x0'],['0x181','0x0'],['0x182','0x460'],['0x183','0x276']])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);folder=root/'private-captures';folder.mkdir();path=folder/'batch.bin';path.write_bytes(raw)
            receipt={'label':'blocked-pushbuffer','status':'VERIFIED','path':'private-captures/batch.bin','bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
            def save(): (root/'summary.json').write_text(json.dumps({'gpu_frontier_captures':[receipt]}))
            save();self.assertEqual(audit_previous(root)[0]['status'],'VERIFIED')
            path.write_bytes(b'\0'*len(raw));self.assertIn('hash mismatch',audit_previous(root)[0]['reason'])
            receipt['path']='summary.json';save();self.assertIn('outside',audit_previous(root)[0]['reason'])
        evidence=scaleform_evidence({'files':[{'path':'/data/scaleform_cache/GFxShaders.cache','bytes':12,'reads':2},{'path':'/data/ui/gametitle.gfx','bytes':4,'reads':1}]})
        self.assertEqual((evidence['shader_cache_bytes'],evidence['title_reads'],evidence['logo_reads']),(12,1,0))

    def test_main_and_worker_asset_trace(self):
        data,d,f,start=fixture();read=lambda a,n:bytes(data[a:a+n])
        idx=Index(read,len(data),hashlib.sha256(data[:80]).hexdigest())
        guest={'storage_reads':[{'packet':4,'offset':start,'size':16}],
               'worker_storage_reads':[{'thread':7,'offset':start+32,'size':16}]}
        rows=guest_reads(guest);self.assertEqual(rows[0]['thread'],MAIN_THREAD_ID)
        self.assertNotIn('thread',guest['storage_reads'][0])
        result=idx.report(rows,read)
        self.assertEqual(result['trace_scope'],'main and worker storage reads')
        self.assertEqual(result['threads'][hex(MAIN_THREAD_ID)]['matched_bytes'],16)
        self.assertEqual(scaleform_evidence(result)['scope'].split(';')[0],'main and worker storage reads')

    def test_zcull_inventory(self):
        words=[0x200401fa,5,0xa0d10000,5,0xa0d20000,0x80000519]
        words.extend(0x80000000|m for m in range(0x700,0x700+300))
        result=inventory(struct.pack('<'+'I'*len(words),*words))
        self.assertFalse(result['truncated']);self.assertEqual(result['unique_methods'],305)
        self.assertEqual(result['zcull_sequence'],[['0x1fa','0x5'],['0x1fb','0xa0d10000'],['0x1fc','0x5'],['0x1fd','0xa0d20000'],['0x519','0x0']])

    def test_channel_snapshot_pairing(self):
        raw=struct.pack('<I',0x80000040);sha=hashlib.sha256(raw).hexdigest()
        state={'schema':1,'initial_profile':1,'batch_sha256':sha,'fd':10,'fence':10,
               'classes':[0xb197]+[0]*7,'registers':[[0xb197,0x36b,0x1b02]],'shadow':[],
               'mme_code':[[1,0x10]],'mme_start':[[0,1]],'mme_code_cursor':2,'mme_start_cursor':1}
        binary=json.dumps(state).encode();digest=hashlib.sha256(binary).hexdigest()
        log=(f'MAXWELL_RESOURCE_CAPTURE label=blocked-pushbuffer va=4096 sha256={sha} bytes={len(raw)}\n'
             f'MAXWELL_RESOURCE_CAPTURE label=blocked-channel-state va=4096 sha256={digest} bytes={len(binary)}\n')
        with tempfile.TemporaryDirectory() as tmp:
            def pull(argv,record,timeout):
                Path(argv[-1]).write_bytes(binary if 'blocked-channel-state' in str(argv[-1]) else raw)
                return {'returncode':0,'timeout':False}
            receipts=collect(log,'fixture','/fixture',Path(tmp),'test',pull)
            self.assertEqual(len(receipts),2)
            self.assertTrue(receipts[1]['paired_batch_verified'])
            self.assertEqual(receipts[1]['channel_state_summary']['mme_code_words'],1)
            self.assertNotIn('mme_code',receipts[1]['channel_state_summary'])
            self.assertEqual((Path(tmp)/receipts[1]['path']).stat().st_mode&0o777,0o600)
            r=collect(log.splitlines()[1],'fixture','/fixture',Path(tmp),'test2',pull)
            self.assertFalse(r[0]['paired_batch_verified'])

    def test_frontier_cbuf_selection(self):
        def rec(label,va,h,n=32):
            return f'MAXWELL_RESOURCE_CAPTURE label={label} va={va} sha256={h*64} bytes={n}'
        miss=lambda a,b:f'MAXWELL_SHADER_PROFILE_MISS vs={a*64} fs={b*64} va=100 target=1120x630'
        log='\n'.join([rec('draw-vertexb',1,'a'),rec('draw-fragment',2,'b'),rec('cb-prefix-0-1',3,'c'),miss('a','b'),
            'MAXWELL_FRONTIER_BEGIN',rec('draw-vertexb',10,'d'),rec('draw-fragment',11,'e'),
            rec('cb-prefix-0-1',12,'f'),rec('cb-prefix-4-1',13,'1'),rec('cb-prefix-4-1',13,'1'),miss('d','e')])
        rows=selected(log);self.assertIn(('cb-prefix-0-1','12','f'*64,32),rows)
        self.assertIn(('cb-prefix-4-1','13','1'*64,32),rows)
        self.assertNotIn(('cb-prefix-0-1','3','c'*64,32),rows)
        self.assertEqual(len(frontier_records(log)[1]),4)
        self.assertEqual(frontier_records(log+'\n'+miss('2','3'))[1],[])

    def test_private_capture(self):
        data=b'push';sha=hashlib.sha256(data).hexdigest()
        log=f'MAXWELL_RESOURCE_CAPTURE label=blocked-pushbuffer va=4096 sha256={sha} bytes=4\nMAXWELL_RESOURCE_CAPTURE label=draw-vertexb va=4096 sha256={sha} bytes=4\n'
        self.assertEqual(len(selected(log)),1)
        self.assertEqual(selected(log.replace('blocked-pushbuffer','blocked-gpfifo-entries'))[0][0],
                         'blocked-gpfifo-entries')
        with tempfile.TemporaryDirectory() as tmp:
            def pull(argv,record,timeout):Path(argv[-1]).write_bytes(data);return {'returncode':0,'timeout':False}
            r=collect(log,'fixture','/fixture',Path(tmp),'test',pull)
            self.assertEqual(r[0]['status'],'VERIFIED')
            self.assertEqual((Path(tmp)/r[0]['path']).stat().st_mode&0o777,0o600)
            def wrong(argv,record,timeout):Path(argv[-1]).write_bytes(b'bad!');return {'returncode':0,'timeout':False}
            r=collect(log,'fixture','/fixture',Path(tmp),'test',wrong)
            self.assertEqual(r[0]['status'],'UNAVAILABLE')

if __name__=='__main__':unittest.main()
