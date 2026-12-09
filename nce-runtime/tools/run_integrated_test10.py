#!/usr/bin/env python3
"""Compila e mede a API NCE integrada, sem incorporar NSO ao executável."""
import argparse
import datetime as dt
import json
from pathlib import Path
import shlex
import sys

sys.dont_write_bytecode = True
from run_legacy_test10 import (
    ROOT, SDK_SHA, command, detect_device, detect_ndk, digest, require, write,
)

HERE = ROOT / 'nce-runtime'


def source_hashes():
    paths = [HERE / 'CMakeLists.txt']
    for directory in ('src', 'include', 'tests/integration', 'tests/host'):
        paths.extend(p for p in (HERE / directory).rglob('*') if p.is_file())
    return {str(p.relative_to(HERE)): digest(p) for p in sorted(paths)}


def child(serial, remote, mode, gb, priority, output, name):
    """Só colisões EEXIST comprovadas admitem nova execução na mesma base."""
    invocation = shlex.join([
        'timeout', '30', remote + '/test', remote + '/sdk', mode, gb, str(priority),
    ])
    script = invocation + '; ns4_rc=$?; printf "\\nNS4_NCE_EXIT=%d\\n" "$ns4_rc"; exit "$ns4_rc"'
    attempts = []
    for index in range(8):
        evidence = f'{name}-attempt{index}.json'
        result = command(['adb', '-s', serial, 'shell', '-T', script],
                         output / evidence, timeout=45)
        attempts.append({'attempt': index, 'returncode': result['returncode'],
                         'evidence': evidence})
        diagnostic = result['stdout'] + result['stderr']
        collision = (result['returncode'] == 2 and 'errno=17' in diagnostic and
                     any(code in diagnostic for code in
                         ('code=ADDRESS_SPACE', 'code=IMAGE_RESERVATION')))
        if not collision:
            break
    write(output / f'{name}.json', result)
    return result, attempts


def run(args):
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    summary = {
        'schema': 'ns4-phase11a-integrated/2',
        'started_utc': dt.datetime.now(dt.timezone.utc).isoformat(),
        'cases': [], 'extra_tests': [], 'negative_tests': [], 'error': None,
        'counts': {'PASS': 0, 'FAIL': 0, 'BLOCKED': 0},
        'observation_scope': 'Contrato Teste10 normalizado; contexto completo e negativos separados. Sem equivalência Unicorn ou startup.',
        'deadlines_seconds': {'remote_child': 30, 'adb_collection': 45},
    }
    try:
        sdk = Path(args.sdk).resolve()
        summary['sdk_sha256'] = digest(sdk)
        if summary['sdk_sha256'] != SDK_SHA:
            raise RuntimeError('SDK_SHA_MISMATCH: abortado antes do build/guest')
        summary['source_sha256'] = source_hashes()
        ndk, cxx = detect_ndk(args.ndk)
        summary['ndk'] = str(ndk)
        summary['ndk_properties'] = (ndk / 'source.properties').read_text()
        build = Path(args.build).resolve()
        if not args.no_build:
            configuration = [
                'cmake', '-S', HERE, '-B', build,
                '-DCMAKE_TOOLCHAIN_FILE=' + str(ndk / 'build/cmake/android.toolchain.cmake'),
                '-DANDROID_ABI=arm64-v8a', '-DANDROID_PLATFORM=28',
                '-DANDROID_STL=c++_static', '-DCMAKE_BUILD_TYPE=RelWithDebInfo',
            ]
            require(command(configuration, output / 'build/configure.json', timeout=90), 'configure')
            require(command(['cmake', '--build', build, '-j2'],
                            output / 'build/compile.json', timeout=180), 'compile')
        require(command([cxx, '--version'], output / 'build/compiler.json'), 'compiler')
        binary = build / 'ns4_nce_test10'
        summary['binary_sha256'] = digest(binary)
        summary['optimization'] = 'RelWithDebInfo: -O2 -g -DNDEBUG'
        require(command([cxx.parent / 'llvm-readelf', '-h', '-l', '-d', '-n', binary],
                        output / 'build/elf.json'), 'ELF')
        _, device = detect_device(output, args.serial)
        summary['device'] = device
        serial = device['serial']
        remote = '/data/local/tmp/ns4-11a-integrated/' + output.name
        summary['remote_directory'] = remote
        actions = [
            ('mkdir', ['shell', 'mkdir', '-p', remote]),
            ('push-binary', ['push', binary, remote + '/test']),
            ('push-sdk', ['push', sdk, remote + '/sdk']),
            ('chmod', ['shell', 'chmod', '700', remote + '/test']),
            ('hash', ['shell', 'sha256sum', remote + '/test', remote + '/sdk']),
            ('api', ['shell', 'getprop', 'ro.build.version.sdk']),
            ('page', ['shell', 'getconf', 'PAGE_SIZE']),
            ('timeout-command', ['shell', 'command -v timeout']),
        ]
        for name, argv in actions:
            result = command(['adb', '-s', serial, *argv],
                             output / 'device' / f'{name}.json', timeout=60)
            require(result, name)
            if name == 'hash' and (summary['binary_sha256'] not in result['stdout'] or
                                   SDK_SHA not in result['stdout']):
                raise RuntimeError('TRANSPORT_HASH')
        matrix = [(gb, p, mode) for gb in ('0x7000000000', '0x7100000000')
                  for p in (44, 63) for mode in ('pre-tls', 'post-tls', 'full-return')]
        if args.smoke:
            matrix = matrix[:1]
        for gb, priority, mode in matrix:
            name = f'{gb}-p{priority}-{mode}'
            result, attempts = child(serial, remote, mode, gb, priority,
                                     output / 'cases', name)
            frames = [json.loads(line) for line in result['stdout'].splitlines()
                      if line.startswith('{')]
            good = (result['returncode'] == 0 and not result['timeout'] and len(frames) == 1
                    and frames[0].get('status') == 'PASS'
                    and frames[0].get('api') == 'load_nso/MappedImage/Engine.execute'
                    and 'NS4_NCE_EXIT=0' in result['stdout'])
            row = {'attempts': attempts, 'mode': mode, 'guest_base': gb,
                   'priority': priority, 'status': 'PASS' if good else 'FAIL',
                   'observation': frames[0] if frames else None,
                   'evidence': f'cases/{name}.json'}
            summary['cases'].append(row)
            summary['counts'][row['status']] += 1
            write(output / 'progress.json', summary)
            print('INTEGRATED', name, row['status'], flush=True)
            if not good:
                raise RuntimeError('NCE_CASE_FAILURE ' + name)
        if not args.smoke:
            extras = [('0x7000000000', 'context-roundtrip'),
                      ('0x7100000000', 'context-roundtrip'),
                      ('0x7000000000', 'missing-import'),
                      ('0x7000000000', 'unsupported-svc'),
                      ('0x7000000000', 'fatal-write')]
            for gb, mode in extras:
                name = f'{mode}-{gb}'
                result, attempts = child(serial, remote, mode, gb, 44, output / 'extra', name)
                if mode == 'fatal-write':
                    diagnostic = result['stdout'] + result['stderr']
                    good = (result['returncode'] == 139 and not result['timeout']
                            and 'NCE_FATAL signal=11' in diagnostic
                            and f'pc=0x{int(gb, 16) + 0x4a339f20:016x}' in diagnostic
                            and 'addr=0x0000000000000000' in diagnostic
                            and 'host_tls_restored_before_handler=1' in diagnostic)
                else:
                    good = (result['returncode'] == 0 and not result['timeout']
                            and ('PASS ' + mode) in result['stdout'])
                row = {'name': mode, 'guest_base': gb, 'status': 'PASS' if good else 'FAIL',
                       'attempts': attempts, 'evidence': f'extra/{name}.json'}
                category = 'extra_tests' if mode == 'context-roundtrip' else 'negative_tests'
                summary[category].append(row)
                print('EXTRA', mode, gb, row['status'], flush=True)
                if not good:
                    raise RuntimeError('EXTRA_FAILURE ' + mode)
        if source_hashes() != summary['source_sha256']:
            raise RuntimeError('SOURCE_CHANGED_DURING_RUN')
        summary['status'] = 'SMOKE_PASS' if args.smoke else 'PASS'
    except Exception as error:
        summary['error'] = repr(error)
        summary['status'] = 'FAIL'
        print('INTEGRATED_ERROR', repr(error), flush=True)
    finally:
        summary['finished_utc'] = dt.datetime.now(dt.timezone.utc).isoformat()
        write(output / 'summary.json', summary)
    return summary['error'] is None


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default=str(HERE / 'reports/phase11a/integrated' /
                        dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')))
    parser.add_argument('--sdk', default=str(ROOT / 'private/extracted/exefs/sdk'))
    parser.add_argument('--build', default=str(HERE / 'build/android'))
    parser.add_argument('--ndk')
    parser.add_argument('--serial')
    parser.add_argument('--smoke', action='store_true')
    parser.add_argument('--no-build', action='store_true')
    raise SystemExit(not run(parser.parse_args()))
