#!/usr/bin/env python3
"""Host unit tests for deterministic input and offline window selection."""
import unittest
import json
import os
import tempfile
import time
from pathlib import Path
from unittest.mock import patch
from auto_test_pad import ScriptedPad, AutoPad
from inspect_intermediate1r_loop import collect, windows

class Tests(unittest.TestCase):
    def test_actions(self):
        p=ScriptedPad()
        def sample(t):return list(map(int,p.sample(t,int(t*1e9)).split()[1:]))
        self.assertEqual(sample(1)[1:4],[0,0,0])
        p.observe('AM_CONTROLLER_POP object=14',2,2_000_000_000)
        p.observe('AM_CONTROLLER_INPUT_ARMED object=25 id=0',3,3_000_000_000)
        p.observe('AM_CONTROLLER_INPUT_ARMED object=25 id=0',4,4_000_000_000)
        self.assertEqual(sample(4)[1:4],[3_000_000_000,1,0])
        p.observe('AM_CONTROLLER_COMPLETED object=25 outcome=live_selected action_seq=9',4,4_000_000_000)
        p.observe('AM_CONTROLLER_POP object=25',4,4_000_000_000)
        self.assertEqual(sample(5)[3],0)
        p.observe('AM_CONTROLLER_COMPLETED object=25 outcome=live_selected action_seq=3000000000',6,6_000_000_000)
        p.observe('VI_COLOR_COVERAGE seq=12',6,6_000_000_000)
        p.observe('AM_CONTROLLER_POP object=25',6,6_000_000_000)
        self.assertEqual(sample(6.4)[3],0)
        self.assertEqual(sample(6.5)[3],1)
        self.assertEqual(sample(7)[3],0)
        self.assertEqual(sample(11.5)[3],1024)
        self.assertEqual(sample(12)[3],0)
        self.assertEqual(sample(30)[3],0)
        self.assertEqual([e['event'] for e in p.events],['scripted_confirm','confirmation_acknowledged','selected_response_popped','scripted_A','scripted_plus'])

    def test_progress_suppresses_plus(self):
        p=ScriptedPad();p.observe('AM_CONTROLLER_INPUT_ARMED object=25',1,1)
        p.observe('AM_CONTROLLER_COMPLETED object=25 outcome=live_selected action_seq=1',2,2)
        p.observe('AM_CONTROLLER_POP object=25',2,2);p.sample(3,3)
        p.observe('VI_COLOR_COVERAGE seq=13',4,4)
        self.assertEqual(p.sample(9,9).split()[4],'0')

    def test_language_probe_requires_new_frame_for_ack(self):
        pad=ScriptedPad()
        pad.observe('VI_COLOR_COVERAGE seq=51 rgb_nonzero=45516',9,9)
        self.assertEqual(pad.language_candidate,0)
        pad.observe('MAXWELL_BATCH_COMMIT draws=12 private_bytes=62118060',9,9)
        pad.observe('VI_COLOR_COVERAGE seq=52 rgb_nonzero=49071',10,10)
        self.assertEqual(pad.language_candidate,52)
        pad.observe_language((52,'a'*64,'English'),10)
        self.assertEqual(pad.sample(12,12).split()[4],str(1<<15))
        pad.observe('HID_LIVE_BUTTONS buttons=8000',12,12)
        self.assertFalse(pad.language_changed)
        self.assertEqual(pad.sample(13.1,14).split()[4],'0')
        pad.observe_language((52,'a'*64,'Français'),14)
        self.assertFalse(pad.language_changed)
        pad.observe_language((53,'b'*64,'Français'),15)
        self.assertTrue(pad.language_changed)
        self.assertEqual(pad.events[-1]['rgba_sha256'],'b'*64)

    def test_language_confirmation_spans_slow_frames(self):
        pad = ScriptedPad(language_confirm=True)
        pad.observe_language((52, 'a'*64, 'English'), 10)
        self.assertEqual(pad.events[-1]['event'], 'language_test_A')
        pad.observe('HID_LIVE_BUTTONS buttons=1', 13, 13)
        pad.observe_language((53, 'b'*64, 'English'), 26)
        self.assertEqual(pad.sample(26, 26).split()[4], '1')
        self.assertEqual(pad.sample(38, 38).split()[4], '0')
        self.assertFalse(pad.language_changed)

    def test_language_waits_for_single_pass_commit(self):
        pad = ScriptedPad(language_confirm=True)
        pad.observe('MAXWELL_LIVE_SINGLE_PASS draws=12 words=5855 guest_commit=0', 8, 8)
        pad.observe('VI_COLOR_COVERAGE seq=51 rgb_nonzero=49071', 9, 9)
        self.assertEqual(pad.language_candidate, 0)
        pad.observe('MAXWELL_LIVE_SINGLE_PASS draws=12 words=5855 guest_commit=1', 10, 10)
        pad.observe('VI_COLOR_COVERAGE seq=52 rgb_nonzero=49071', 11, 11)
        self.assertEqual(pad.language_candidate, 52)
        self.assertEqual(pad.sample(11, 11).split()[4], '0')
        pad.observe_language((52, 'a'*64, 'English'), 12)
        self.assertEqual(pad.sample(12, 12).split()[4], '1')

    def test_manual_press_is_bounded_and_not_replayed(self):
        pad = ScriptedPad()
        pad.manual_press(1, 1 << 16, 500, 1)
        self.assertFalse(pad.events)
        pad.manual_press(1, 1, 500, 1)
        self.assertEqual(pad.sample(1.2, 1).split()[4], '1')
        pad.manual_press(1, 1, 500, 2)
        self.assertEqual(pad.sample(2, 2).split()[4], '0')
        self.assertEqual(len(pad.events), 1)
        pad.manual_press(2, 1 << 15, 500, 2)
        self.assertEqual(pad.sample(2.2, 3).split()[4], '32768')

    def test_bridge_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); adb=root/'adb'
            adb.write_text('#!/bin/sh\nexec /bin/sh -c "$5"\n');adb.chmod(0o700)
            remote=root/'remote';remote.mkdir(); report=root/'report.json'
            def wait_for(predicate):
                end=time.monotonic()+5
                while time.monotonic()<end:
                    if predicate():return
                    time.sleep(.05)
                self.fail('mock bridge did not progress')
            with patch.dict(os.environ,{'PATH':str(root)+os.pathsep+os.environ['PATH']}):
                with AutoPad('mock',str(remote),'one',report) as pad:
                    state=Path(pad.path)
                    self.assertEqual(state.stat().st_mode & 0o777,0o600)
                    self.assertEqual(state.read_text().split()[2:5],['0','0','0'])
                    def event(line):
                        with (remote/'stderr').open('a') as f:f.write(line+'\n')
                    event('AM_CONTROLLER_INPUT_ARMED object=25 id=0 style=FullKey')
                    wait_for(lambda:state.read_text().split()[3]=='1')
                    seq=state.read_text().split()[2]
                    event('AM_CONTROLLER_COMPLETED object=25 outcome=live_selected players=1 result=0 action_seq='+seq)
                    event('AM_CONTROLLER_POP object=25 storage=33 bytes=12')
                    wait_for(lambda:state.read_text().split()[4]=='1')
                    wait_for(lambda:state.read_text().split()[4]=='0')
                self.assertFalse(Path(pad.directory).exists())
                result=json.loads(report.read_text())
                self.assertTrue(result['selected_ack'] and result['selected_pop'])
                self.assertEqual(result['errors'],[])

    def test_static_windows(self):
        base,end,ss,ws=collect(['NCE_SAMPLE_MODULE name=main base=7000000000 text_start=7000000000 text_end=7001319960',
            'NCE_SAMPLE_BIND id=123 handle=20001',
            'NCE_LIVE_CONTEXT id=123 pc=70012dbcf0 lr=7000eeca54',
            'NCE_LIVE_CONTEXT id=123 pc=70012dbcf8 lr=7000eeca54'])
        self.assertEqual(base,0x7000000000)
        self.assertEqual(end-base,0x1319960)
        pc,lr,w=windows(ss,0,end-base)
        self.assertEqual(len(w),2)
        self.assertTrue(w[0][0]<=0xeeca50<w[0][1])
        self.assertTrue(w[1][0]<=0x12dbcf8<w[1][1])
        self.assertEqual(sum(pc.values()),2)

if __name__=='__main__':unittest.main()
