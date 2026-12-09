#!/usr/bin/env python3
import hashlib
import unittest
from nvn_runtime_probe import parse_inventory, parse_resolver, donor_inventory, live_inventory, sampling_gates, queue_lineage, draw_workloads
from pathlib import Path
import tempfile

class TestNvn(unittest.TestCase):
    def test_inventory(self):
        r=parse_inventory('NVN_LITERAL main nvnQueueInitialize\nNVN_LITERAL sdk nvnDeviceInitialize\nNVN_SYMBOL sdk nvnBootstrapLoader 1 128 8\nNVN_INVENTORY_PASS\n')
        self.assertEqual(r['game_names'],['nvnQueueInitialize']);self.assertEqual(r['symbols'][0]['offset'],128)
        self.assertEqual(r['requested'],['nvnDeviceInitialize','nvnQueueInitialize'])
    def test_invalid_inventory(self):
        for s in ('','NVN_LITERAL fake nvnQueueInitialize\nNVN_INVENTORY_PASS','NVN_LITERAL sdk nvn_bad\nNVN_INVENTORY_PASS'):
            with self.assertRaises(ValueError):parse_inventory(s)
    def test_resolver_complete(self):
        s='NVN_RESOLVED nvnQueueInitialize 128\nNVN_UNRESOLVED nvnDeviceInitialize\nNVN_RESOLVER_DONE total=2 resolved=1\n'
        r=parse_resolver({'stdout':s,'returncode':0},['nvnQueueInitialize','nvnDeviceInitialize']);self.assertEqual(r['resolved'],{'nvnQueueInitialize':128})
        self.assertEqual(r['status'],'PASS')
    def test_resolver_reject(self):
        s='NVN_RESOLVED nvnQueueInitialize 128\nNVN_RESOLVER_DONE total=1 resolved=1\n';req=['nvnQueueInitialize']
        for r in ({'stdout':s,'returncode':1},{'stdout':s,'returncode':0,'timeout':True},{'stdout':s.replace('128','129'),'returncode':0},{'stdout':s.replace('total=1','total=2'),'returncode':0},{'stdout':s+s,'returncode':0}):
            self.assertEqual(parse_resolver(r,req)['resolved'],{})
    def test_live_inventory(self):
        r=live_inventory(['NVN_LIVE_RESOLVE name=nvnDeviceInitialize original=704a1234 offset=1234 valid=1 wrapped=1 caller=7000 thread=1',
          'NVN_LIVE_CALL name=nvnDeviceInitialize calls=4 pc=704a1234',
          'NVN_LIVE_CALL name=nvnDeviceInitialize calls=8 pc=704a1234',
          'NVN_LIVE_RESOLVE name=nvnDeviceInitialize original=0 offset=0 valid=0 wrapped=0'],
          {'p5r':{'status':'PINNED_SOURCE_INVENTORY','registration_files':{'nvnDeviceInitialize':['runtime/src/nvn/nvn_device.cpp']}}})
        self.assertEqual((r['resolved_names'],r['called_names'],r['invalid_rows']),(1,1,1))
        self.assertEqual(r['functions'][0]['logged_call_lower_bound'],8)
        self.assertEqual(r['functions'][0]['offsets'],[0x1234])
        self.assertTrue(r['functions'][0]['wrapped'])
        self.assertEqual(r['functions'][0]['donor_files']['p5r'],['runtime/src/nvn/nvn_device.cpp'])

    def test_preflight_preserves_earlier_receipts(self):
        trace = '\n'.join((
            'NCE_PREFLIGHT arm64_context BEGIN', 'NCE_PREFLIGHT arm64_context PASS',
            'NCE_PREFLIGHT nvn_state_getters BEGIN', 'assertion details',
        ))
        states = sampling_gates({'stderr': trace, 'returncode': 2})
        self.assertEqual(states['arm64_context'], 'PASS')
        self.assertEqual(states['nvn_state_getters'], 'FAIL')
        self.assertEqual(states['nvn_submit'], 'NOT_RUN')
        self.assertEqual(sampling_gates({'stderr': 'NCE_PREFLIGHT nvn_private_vulkan NOT_APPLICABLE'})[
            'nvn_private_vulkan'], 'NOT_APPLICABLE')

    def test_queue_lineage_uses_thread_and_dynamic_scope(self):
        call='scope=4 api=nvnQueueFlush queue=1000 thread=5'
        lines=[f'NVN_QUEUE_ENTER {call}', f'NVN_QUEUE_KICKOFF {call} fd=10',
               f'NVN_QUEUE_KICKOFF {call.replace("thread=5","thread=6")} fd=10',
               f'NVN_QUEUE_RETURN {call}', f'NVN_QUEUE_KICKOFF {call} fd=10']
        result=queue_lineage(lines)
        self.assertEqual([x['lineage'] for x in result['kickoffs']],
                         ['SYNCHRONOUS_NATIVE_API','UNOBSERVED_SCOPE','UNOBSERVED_SCOPE'])
        self.assertTrue(result['scopes'][4]['returned'])

    def test_missing_donor(self):
        with tempfile.TemporaryDirectory() as d:self.assertEqual(donor_inventory(Path(d),[])['p5r']['status'],'UNAVAILABLE')

    def test_draw_workloads_resolve_handle_digest_and_generation(self):
        digest = hashlib.sha256((0x234).to_bytes(8,'little')).hexdigest()
        recorded = 'NVN_HOST_COMMAND_LIST handle=234 cb=1000 generation=2 commands=1 capture_complete=1'
        command = ('NVN_HOST_COMMAND_OP handle=234 generation=2 index=0 name=nvnCommandBufferDrawArrays '
                   'decoded=1 read_failed=0 args=1000,4,0,6,0,0,0,0,')
        payload = f'NVN_HOST_PAYLOAD scope=submit key=a index=0 arg=2 bytes=8 sha256={digest}'
        submit = 'NVN_HOST_COMMAND_SUBMIT queue=1008 handles=1 known=1 commands=1 draws=1'
        reference = [(0x234,2)]
        receipt, = draw_workloads([recorded, payload, submit, command], reference)
        self.assertTrue(receipt['operation_receipt_complete'])
        self.assertEqual(receipt['submit']['ordinal'], 10)
        self.assertEqual(receipt['operations'][0]['args'][1:4], [4,0,6])
        stale, = draw_workloads([recorded, command, recorded.replace('generation=2','generation=3'),
                                 payload, submit], reference)
        self.assertNotIn('submit', stale)

if __name__=='__main__':unittest.main()
