#!/usr/bin/env python3
"""Synthetic loopback replay, including hash rejection (no private files)."""
import hashlib
import json
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from romfs_reference_replay import replay

BIN = Path(sys.argv.pop(1)).resolve()

class Tests(unittest.TestCase):
    def test_replay(self):
        token = 'a'*32
        data = bytes(range(256))*4096
        def exact(conn, size):
            result = bytearray()
            while len(result)<size:
                chunk=conn.recv(size-len(result))
                if not chunk:
                    if not result:return None
                    raise ValueError('short packet')
                result.extend(chunk)
            return result
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as server:
            root=Path(tmp);android=root/'previous/android';android.mkdir(parents=True)
            file=android/'fixture-stdout.json'
            rows=[{'offset':i*1024,'size':1024,'sha256':hashlib.sha256(data[i*1024:(i+1)*1024]).hexdigest()} for i in range(32)]
            def write():file.write_text(json.dumps({'stdout':json.dumps({'worker_storage_reads':rows})}))
            write();server.bind(('127.0.0.1',0));server.listen();server.settimeout(10)
            errors=[]
            def serve():
                try:
                    for _ in range(2):
                        conn,_=server.accept()
                        with conn:
                            conn.settimeout(5)
                            assert exact(conn,32)==token.encode()
                            conn.sendall(struct.pack('<QQ',0x01006cf00cf60000,len(data)))
                            while (request:=exact(conn,16)) is not None:
                                offset,size=struct.unpack('<QQ',request)
                                assert offset+size<=len(data)
                                conn.sendall(struct.pack('<Q',size)+data[offset:offset+size])
                except Exception as err:errors.append(str(err))
            thread=threading.Thread(target=serve,daemon=True);thread.start()
            port=server.getsockname()[1]
            result=replay(root/'previous',root/'pass',BIN,port,token)
            self.assertEqual(result['verified_reads'],32)
            self.assertEqual(result['verified_bytes'],32768)
            self.assertLess(result['network_requests'],5)
            rows[-1]['sha256']='0'*64;write()
            with self.assertRaisesRegex(ValueError,'read/hash mismatch'):
                replay(root/'previous',root/'fail',BIN,port,token)
            failure=(root/'fail/host/romfs-reference-replay.json').read_text()
            self.assertEqual(json.loads(failure)['status'],'FAIL')
            self.assertNotIn(token,failure)
            thread.join(10);self.assertFalse(thread.is_alive());self.assertEqual(errors,[])
            (android/'duplicate-stdout.json').write_text(file.read_text())
            with self.assertRaisesRegex(ValueError,'expected one previous guest trace'):
                replay(root/'previous',root/'ambiguous',BIN,port,token)

if __name__=='__main__':unittest.main()
