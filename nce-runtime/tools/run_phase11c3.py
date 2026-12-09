#!/usr/bin/env python3
"""Gate A e Gate B originais via NCE; cada limite usa uma execução nova."""
import argparse
import datetime as dt
import json
from pathlib import Path
import shlex
import sys
sys.dont_write_bytecode = True
from run_legacy_test10 import ROOT, command, detect_device, detect_ndk, digest, require, write
from oracle_boot_rng import OriginalOracle
HERE = ROOT / 'nce-runtime'


def run(args):
    out = Path(args.output).resolve(); out.mkdir(parents=True, exist_ok=False)
    summary = {'schema': 'ns4-phase11c3-execution/1', 'host': [], 'android': [], 'negatives': [], 'error': None}
    try:
        variant_path = HERE / 'variant_manifest.json'
        assert digest(variant_path) == json.loads((HERE / 'reports/phase11a/summary.json').read_text())['variant_sha256']
        variant = json.loads(variant_path.read_text()); names = ['main', 'sdk', 'rtld', 'subsdk0', 'subsdk1', 'subsdk2']
        inputs = {name: variant['modules'][name] for name in names}; inputs['main.npdm'] = variant['npdm']
        for name, rec in inputs.items():
            assert digest(ROOT / rec['path']) == rec['sha256'], name
        manifest = out / 'modules.tsv'
        manifest.write_text(''.join(name + ' ' + inputs[name]['sha256'] + '\n' for name in names) + '@npdm ' + inputs['main.npdm']['sha256'] + '\n')
        build = HERE / 'build/host'
        for name, argv in [('configure', ['cmake', '-S', HERE, '-B', build, '-DCMAKE_BUILD_TYPE=Debug']),
                           ('build', ['cmake', '--build', build, '-j2']),
                           ('ctest', ['ctest', '--test-dir', build, '--output-on-failure'])]:
            require(command(argv, out / 'host' / f'{name}.json', timeout=180), name)
        oracle = OriginalOracle()
        for base in ('0x7000000000', '0x7100000000'):
            result = command([build / 'ns4_boot_rng', ROOT / 'private/extracted/exefs', manifest, 'audit', base], out / 'host' / f'audit-{base}.json', timeout=90)
            require(result, 'host original audit')
            row = json.loads(result['stdout']); oracle.bindings(row)
            summary['host'].append(row); print('REAL_LINK_HOST', base, row['status'], flush=True)
        ndk, cxx = detect_ndk(args.ndk); build = HERE / 'build/android'
        config = ['cmake', '-S', HERE, '-B', build, '-DCMAKE_TOOLCHAIN_FILE=' + str(ndk / 'build/cmake/android.toolchain.cmake'),
                  '-DANDROID_ABI=arm64-v8a', '-DANDROID_PLATFORM=28', '-DANDROID_STL=c++_static', '-DCMAKE_BUILD_TYPE=RelWithDebInfo']
        require(command(config, out / 'build/configure.json', timeout=90), 'NDK configure')
        require(command(['cmake', '--build', build, '-j2'], out / 'build/compile.json', timeout=180), 'NDK compile')
        require(command([cxx, '--version'], out / 'build/compiler.json'), 'compiler')
        binary = build / 'ns4_boot_rng'; summary['binary_sha256'] = digest(binary)
        summary['ndk'] = (ndk / 'source.properties').read_text()
        _, device = detect_device(out, args.serial); summary['device'] = device; serial = device['serial']
        remote = '/data/local/tmp/ns4-11c1/' + out.name; summary['remote_directory'] = remote
        require(command(['adb', '-s', serial, 'shell', 'mkdir', '-p', remote + '/exefs'], out / 'device/mkdir.json'), 'mkdir')
        for name, src, dst in [('binary', binary, remote + '/test'), ('manifest', manifest, remote + '/modules.tsv')] + [
            (name, ROOT / rec['path'], remote + '/exefs/' + name) for name, rec in inputs.items()]:
            require(command(['adb', '-s', serial, 'push', src, dst], out / 'device' / f'push-{name}.json', timeout=90), 'push ' + name)
        require(command(['adb', '-s', serial, 'shell', 'chmod', '700', remote + '/test'], out / 'device/chmod.json'), 'chmod')
        hashes = command(['adb', '-s', serial, 'shell', 'sha256sum', remote + '/test'] + [remote + '/exefs/' + name for name in inputs], out / 'device/hashes.json'); require(hashes, 'transport')
        assert all(h in hashes['stdout'] for h in [digest(binary)] + [v['sha256'] for v in inputs.values()])
        cases = [(base,(stage,profile)) for stage in ('entry','pre','first','second','return') for profile in ((0,) if stage in ('entry','pre') else (0,1)) for base in ('0x7000000000','0x7100000000')]
        if args.smoke: cases = [x for x in cases if x[1]==('first',0)][:1]
        negatives=[] if args.smoke else [('0x7000000000',(m,0)) for m in ('missing','bad-rng','bad-object','bad-opcode','bad-selector','bad-subtype','bad-svc','bad-result','bad-output','bad-resume','bad-scratch','missing-store','bad-context','bad-checkpoint','bad-range')]
        for base, pattern in cases+negatives:
            value,profile=pattern; mode='execute' if value in ('entry','pre','first','second','return') else value; value=value if mode=='execute' else 'first'
            name = f'{base}-{pattern}'
            for attempt in range(8):
                invocation = shlex.join(['timeout', '90', remote + '/test', remote + '/exefs', remote + '/modules.tsv', mode, base, str(value), str(profile)])
                result = command(['adb', '-s', serial, 'shell', '-T', invocation], out / 'android' / f'{name}-attempt{attempt}.json', timeout=110)
                diagnostic = result['stderr'] + result['stdout']
                collision = 'errno=17' in diagnostic and any(s in diagnostic for s in ('IMAGE_RESERVATION', 'FIXTURE_COLLISION'))
                if not collision: break
            require(result, 'original Android ' + name)
            row = json.loads(result['stdout'])
            if mode != 'execute':
                assert row['status'] == 'REJECTED'
                expected={'missing':'LINK_EMPTY_PLAN','bad-rng':'LINK_READBACK','bad-object':'LINK_READBACK','bad-opcode':'INSTRUCTION_AUTH','bad-selector':'ENTROPY_SELECTOR','bad-subtype':'ENTROPY_SUBTYPE','bad-svc':'ENTROPY_SVC','bad-result':'ENTROPY_RESULT','bad-output':'ENTROPY_CONTINUATION','bad-resume':'ENTROPY_CONTINUATION','bad-scratch':'SERVICE_MEMORY_EFFECT','missing-store':'WRAPPER_STORE','bad-context':'CONTEXT_MISMATCH','bad-checkpoint':'IMAGE_ACCESS','bad-range':'BRANCH_RANGE'}
                assert row['code'] == expected[mode], row
                summary['negatives'].append(row)
            else:
                assert row['status'] == 'CHECKPOINT'
                compared = oracle.compare(row)
                write(out / 'oracle' / f'{name}.json', compared)
                summary['android'].append({'base': base, 'pattern': pattern, 'attempts': attempt + 1, 'observation': row, 'comparison': compared})
            write(out / 'progress.json', summary)
            print('ANDROID_ORIGINAL', name, row['status'], flush=True)
        summary['status'] = 'SMOKE_PASS' if args.smoke else 'PASS_ORIGINAL_RNG_RETURN'
    except Exception as error:
        summary['status'] = 'PARTIAL'; summary['error'] = repr(error); print('PHASE11C3', repr(error), flush=True)
    finally:
        summary['finished_utc'] = dt.datetime.now(dt.timezone.utc).isoformat(); write(out / 'summary.json', summary)
    return summary['error'] is None


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', default=str(HERE / 'reports/phase11c3/runs' / dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')))
    p.add_argument('--ndk'); p.add_argument('--serial'); p.add_argument('--smoke', action='store_true')
    raise SystemExit(not run(p.parse_args()))
