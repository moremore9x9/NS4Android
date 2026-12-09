#!/usr/bin/env python3
"""Falhas de descoberta não podem virar execução guest nem negativos originais."""
import argparse,contextlib,io,json,sys,tempfile
from pathlib import Path
from unittest.mock import patch
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(HERE/'tools'))
import run_phase11c6 as runner

def main():
    count=0
    def check(ok):
        nonlocal count
        count+=1
        assert ok
    check(runner.classify_discovery({'timeout':True})=='ADB_DISCOVERY_TIMEOUT')
    check(runner.classify_discovery({'timeout':False})=='ADB_DEVICE_UNAVAILABLE')
    for record,wanted in [({'timeout':True,'returncode':None,'stdout':''},'ADB_TRANSPORT_FAILURE'),({'timeout':False,'returncode':0,'stdout':'NS4_EXIT=124\n'},'GUEST_TIMEOUT'),({'timeout':False,'returncode':0,'stdout':'NS4_EXIT=139\n'},'GUEST_CRASH'),({'timeout':False,'returncode':0,'stdout':'NS4_EXIT=127\n'},'GUEST_LAUNCH_FAILURE'),({'timeout':False,'returncode':0,'stdout':'partial'},'EVIDENCE_INCOMPLETE')]:
        try:runner.parse_exit(record)
        except runner.StageFailure as e:check(e.code==wanted)
        else:raise AssertionError('Erro aceito')
    # Injeção apenas no transporte simulado. Nenhum subprocesso guest é iniciado.
    with tempfile.TemporaryDirectory(prefix='transport-',dir=HERE/'reports/phase11c6') as tmp:
        out=Path(tmp)/'attempt'
        def fake_command(argv,path,**kwargs):
            stdout=''
            if len(argv)>3 and str(argv[3])=='audit':stdout=json.dumps({'status':'AUTHENTICATED','destination':0xccc500})
            rec={'returncode':0,'timeout':False,'stdout':stdout,'stderr':'','argv':list(map(str,argv))};runner.write(path,rec);return rec
        def timeout_discovery(folder,serial):
            runner.write(folder/'adb-devices.json',{'timeout':True,'returncode':None,'stdout':'','stderr':'injected discovery timeout'})
            raise RuntimeError('timeout de descoberta simulado')
        with patch.object(runner,'command',fake_command),patch.object(runner,'detect_device',timeout_discovery),contextlib.redirect_stdout(io.StringIO()):
            okay=runner.run(argparse.Namespace(output=str(out),ndk=None,serial=None,smoke=True,only_negative=[]))
        result=json.loads((out/'summary.json').read_text())
        check(not okay and result['failure_category']=='ADB_DISCOVERY_TIMEOUT')
        check(result['failure_stage']=='ADB_DISCOVERY' and not result['execution_started'])
        check(result['android']==[] and result['negatives']==[])
    print('TRANSPORT_CLASSIFICATION_PASS checks='+str(count))
if __name__=='__main__':main()
