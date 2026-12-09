#!/usr/bin/env python3
"""Regressão host do parser/RELA e encoders; não executa ARM64 no x86."""
import argparse
import datetime as dt
from pathlib import Path
import sys

sys.dont_write_bytecode = True
from run_legacy_test10 import ROOT, SDK_SHA, command, digest, require, write

HERE = ROOT / 'nce-runtime'


def run(args):
    out = Path(args.output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    build = Path(args.build).resolve()
    sdk = Path(args.sdk).resolve()
    report = {'schema': 'ns4-phase11a-host/1', 'sdk_sha256': digest(sdk), 'steps': []}
    try:
        if report['sdk_sha256'] != SDK_SHA:
            raise RuntimeError('SDK_SHA_MISMATCH')
        config = ['cmake', '-S', HERE, '-B', build, '-DCMAKE_BUILD_TYPE=Debug']
        if args.sanitize:
            config.extend(['-DCMAKE_CXX_COMPILER=clang++',
                           '-DCMAKE_CXX_FLAGS=-fsanitize=address,undefined -fno-omit-frame-pointer',
                           '-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined'])
        steps = [
            ('configure', config),
            ('build', ['cmake', '--build', build, '-j2']),
            ('ctest', ['ctest', '--test-dir', build, '--output-on-failure']),
            ('private-sdk', [build / 'ns4_nso_tests', sdk]),
            ('encoding', [build / 'ns4_encoding_tests']),
        ]
        for name, argv in steps:
            result = command(argv, out / f'{name}.json', timeout=180)
            require(result, name)
            report['steps'].append({'name': name, 'status': 'PASS', 'evidence': f'{name}.json'})
        report['status'] = 'PASS'
    except Exception as error:
        report['status'] = 'FAIL'
        report['error'] = repr(error)
    write(out / 'summary.json', report)
    print(report['status'], out)
    return report['status'] == 'PASS'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', default=str(ROOT / 'private/extracted/exefs/sdk'))
    parser.add_argument('--build', default=str(HERE / 'build/host'))
    parser.add_argument('--output', default=str(HERE / 'reports/phase11a/host' /
                        dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')))
    parser.add_argument('--sanitize', action='store_true')
    raise SystemExit(not run(parser.parse_args()))
