#!/usr/bin/env python3
"""Inventário offline: símbolos de áudio do SDK autenticado e imports da main.
Não demonstra que uma chamada foi alcançada; não instala HLE nem modifica NSOs.
Reutiliza o coletor 1I v2, já validado sobre estes módulos pelo usuário.
"""
import argparse
import hashlib
import json
from pathlib import Path
import runpy

# Exatos símbolos DFC do P5R c1ac911, hle_audio.cpp. Não reaplicar offsets.
DFC = (
    '_ZN2nn5audio32CreateAudioRendererManagerByHipcEv',
    '_ZN2nn5audio17OpenAudioRendererEPNS0_19AudioRendererHandleEPNS_2os11SystemEventERKNS0_22AudioRendererParameterEPvm',
    '_ZN2nn5audio3dsp20CommandListProcessor7ProcessEv',
    '_ZN2nn5audio6server17AudioRenderSystem6UpdateEPvmS3_mPKvm',
)

def relevant(name):
    return 'nn5audio' in name and any(t in name for t in (
        'AudioRenderer', 'AudioRenderSystem', 'AudioDevice', 'AudioOutputDevice',
        'CommandListProcessor', 'ExecuteRendering', 'DirectFunctionCall', 'ByDfc', 'ByHipc'))

def emit(label, value):
    print(label, json.dumps(value, ensure_ascii=False, separators=(',', ':')))

def inventory(sdk, main):
    defs = {s['name'] for s in sdk.syms if s['section'] and s['type'] == 2}
    emit('AUDREN_DFC_SYMBOLS', {name: name in defs for name in DFC})
    for sym in sdk.syms:
        if sym['section'] and sym['type'] == 2 and relevant(sym['name']):
            emit('AUDREN_SDK_SYMBOL', {k: sym[k] for k in ('name', 'value', 'size')})
    for slot, rel in sorted(main.relas.items()):
        sym = rel['symbol']
        if rel['type'] == 1026 and not sym['section'] and relevant(sym['name']):
            emit('AUDREN_MAIN_IMPORT', {'slot': hex(slot), 'name': sym['name']})
    emit('AUDREN_PREFLIGHT', {'ok': True, 'dfc_named_candidates': sum(n in defs for n in DFC),
         'runtime_path_proven': False, 'note': 'inventário estático; não confirma compatibilidade de layout/DFC'})

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--collector', type=Path, required=True)
    ap.add_argument('--root', type=Path, default=Path.cwd())
    args = ap.parse_args()
    c = runpy.run_path(str(args.collector))
    images = {}
    for name in ('sdk', 'main'):
        path = args.root / 'private/extracted/exefs' / name
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != c[name.upper() + '_SHA']:
            raise SystemExit(f'{name}: hash não corresponde à variante autenticada')
        images[name] = c['Image'](name, raw)
        emit('AUDREN_VERIFIED', {'module': name, 'sha256': digest})
    inventory(images['sdk'], images['main'])

if __name__ == '__main__':
    main()
