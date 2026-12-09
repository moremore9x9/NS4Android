#!/usr/bin/env python3
"""Autentica a variante, inventaria e mapeia; não liga nem executa módulos."""
import argparse
import datetime as dt
import json
from pathlib import Path
import shlex
import struct
import sys

sys.dont_write_bytecode = True
from run_legacy_test10 import ROOT, command, detect_device, detect_ndk, digest, require, write
HERE = ROOT / 'nce-runtime'


def run(args):
    out = Path(args.output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    summary = {'schema': 'ns4-phase11b1-execution/1', 'started_utc': dt.datetime.now(dt.timezone.utc).isoformat(),
               'host': [], 'android': [], 'error': None, 'guest_execution': False, 'linking': False}
    try:
        approved = json.loads((HERE / 'reports/phase11a/summary.json').read_text())
        variant_path = HERE / 'variant_manifest.json'
        if digest(variant_path) != approved['variant_sha256']:
            raise RuntimeError('APPROVED_VARIANT_CHANGED')
        variant = json.loads(variant_path.read_text())
        assert variant['title_id'] == '01006CF00CF60000' and variant['origin'] == 'BASE_APPLICATION_CNMT_VERSION_0'
        cnmt = ROOT / variant['origin_evidence']['cnmt_path']
        assert digest(cnmt) == variant['origin_evidence']['cnmt_sha256']
        assert struct.unpack_from('<QI', cnmt.read_bytes()) == (0x01006cf00cf60000, 0)
        names = ['main', 'sdk', 'rtld', 'subsdk0', 'subsdk1', 'subsdk2']
        records = {name: variant['modules'][name] for name in names}
        records['main.npdm'] = variant['npdm']
        for name, record in records.items():
            if digest(ROOT / record['path']) != record['sha256']:
                raise RuntimeError('INPUT_SHA_MISMATCH ' + name)
        manifest = out / 'modules.tsv'
        manifest.write_text(''.join(name + ' ' + records[name]['sha256'] + '\n' for name in names)
                            + '@npdm ' + records['main.npdm']['sha256'] + '\n')
        summary['authenticated'] = {name: rec['sha256'] for name, rec in records.items()}
        build = HERE / 'build/host'
        for name, argv in [
            ('configure', ['cmake', '-S', HERE, '-B', build, '-DCMAKE_BUILD_TYPE=Debug']),
            ('compile', ['cmake', '--build', build, '-j2']),
            ('ctest', ['ctest', '--test-dir', build, '--output-on-failure']),
        ]:
            require(command(argv, out / 'host' / f'{name}.json', timeout=180), name)
        binary = build / 'ns4_map_modules'
        exefs = ROOT / 'private/extracted/exefs'
        result = command([binary, exefs, manifest, 'inventory'], out / 'host/inventory-command.json', timeout=90)
        require(result, 'inventory')
        inventory = json.loads(result['stdout'])
        assert len(inventory['modules']) == 6
        assert sum(m['relocation_count'] for m in inventory['modules']) == 482982
        write(out / 'inventory.json', inventory)
        for gb in ('0x7000000000', '0x7100000000'):
            result = command([binary, exefs, manifest, 'map', gb], out / 'host' / f'map-{gb}.json', timeout=90)
            require(result, 'host map ' + gb)
            row = json.loads(result['stdout'])
            assert row['status'] == 'PASS'
            summary['host'].append(row)
            print('HOST SIX-MODULE MAP', gb, row['status'], flush=True)
        ndk, cxx = detect_ndk(args.ndk)
        android_build = HERE / 'build/android'
        configuration = ['cmake', '-S', HERE, '-B', android_build,
                         '-DCMAKE_TOOLCHAIN_FILE=' + str(ndk / 'build/cmake/android.toolchain.cmake'),
                         '-DANDROID_ABI=arm64-v8a', '-DANDROID_PLATFORM=28', '-DANDROID_STL=c++_static',
                         '-DCMAKE_BUILD_TYPE=RelWithDebInfo']
        require(command(configuration, out / 'android-build/configure.json', timeout=90), 'android configure')
        require(command(['cmake', '--build', android_build, '-j2'], out / 'android-build/compile.json', timeout=180), 'android compile')
        require(command([cxx, '--version'], out / 'android-build/compiler.json'), 'compiler')
        summary['ndk'] = (ndk / 'source.properties').read_text()
        binary = android_build / 'ns4_map_modules'
        summary['android_binary_sha256'] = digest(binary)
        _, device = detect_device(out, args.serial)
        summary['device'] = device
        serial = device['serial']
        remote = '/data/local/tmp/ns4-11b1/' + out.name
        summary['remote_directory'] = remote
        require(command(['adb', '-s', serial, 'shell', 'mkdir', '-p', remote + '/exefs'], out / 'device/mkdir.json'), 'mkdir')
        for name, local, destination in [('binary', binary, remote + '/map'), ('manifest', manifest, remote + '/modules.tsv')] + [
            (name, ROOT / record['path'], remote + '/exefs/' + name) for name, record in records.items()
        ]:
            require(command(['adb', '-s', serial, 'push', local, destination], out / 'device' / f'push-{name}.json', timeout=90), 'push ' + name)
        require(command(['adb', '-s', serial, 'shell', 'chmod', '700', remote + '/map'], out / 'device/chmod.json'), 'chmod')
        result = command(['adb', '-s', serial, 'shell', 'sha256sum', remote + '/map', remote + '/modules.tsv'] + [remote + '/exefs/' + name for name in records], out / 'device/hashes.json')
        require(result, 'transport hashes')
        assert all(h in result['stdout'] for h in [digest(binary), digest(manifest)] + list(summary['authenticated'].values()))
        for gb in ('0x7000000000', '0x7100000000'):
            # Admissão: só repetir colisão real EEXIST, sem mudar base ou forçar MAP_FIXED.
            for attempt in range(8):
                invocation = shlex.join(['timeout', '90', remote + '/map', remote + '/exefs', remote + '/modules.tsv', 'map', gb])
                result = command(['adb', '-s', serial, 'shell', '-T', invocation], out / 'android' / f'map-{gb}-attempt{attempt}.json', timeout=110)
                rows = [json.loads(line) for line in result['stdout'].splitlines() if line.startswith('{')]
                row = rows[0] if len(rows) == 1 else None
                failures = [m for m in row.get('modules', []) if m['status'] == 'BLOCKED'] if row else []
                collision = result['returncode'] == 3 and failures and all(m['error_code'] == 'IMAGE_RESERVATION' and 'errno=17' in m['diagnostic'] for m in failures)
                if not collision:
                    break
            summary['android'].append({'guest_base': gb, 'attempts': attempt + 1, 'returncode': result['returncode'], 'observation': row})
            write(out / 'progress.json', summary)
            require(result, 'android map ' + gb)
            assert row['status'] == 'PASS' and len(row['modules']) == 6
            print('ANDROID SIX-MODULE MAP', gb, row['status'], flush=True)
        summary['status'] = 'PASS'
    except Exception as error:
        summary['error'] = repr(error)
        summary['status'] = 'BLOCKED'
        print('PHASE11B1', repr(error), flush=True)
    finally:
        summary['finished_utc'] = dt.datetime.now(dt.timezone.utc).isoformat()
        write(out / 'summary.json', summary)
    return summary['error'] is None


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default=str(HERE / 'reports/phase11b1/runs' / dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')))
    parser.add_argument('--serial')
    parser.add_argument('--ndk')
    raise SystemExit(not run(parser.parse_args()))
