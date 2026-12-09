#!/usr/bin/env python3
"""Auditoria não destrutiva: metadados de NSOs locais, nunca suas seções."""
import argparse, hashlib, json, pathlib, re
from datetime import datetime, timezone
NAMES = ('rtld','sdk','main','subsdk0','subsdk1','subsdk2','main.npdm')
EXPECTED_SDK='8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1'

def filehash(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--project',required=True);ap.add_argument('--out',required=True)
    args=ap.parse_args();root=pathlib.Path(args.project);exefs=root/'private/extracted/exefs'
    data={'generated_utc':datetime.now(timezone.utc).isoformat(),'project':str(root),'files':{},'warnings':[],'observations':{'sdk_verified_test10_relocations':31881,'sdk_deferred_imports_test10':16,'main_bss_phase8_estimate_bytes':1196237276}}
    for name in NAMES:
        p=exefs/name
        if not p.is_file():data['warnings'].append('Falta arquivo ExeFS: '+name);continue
        info={'name':name,'size_bytes':p.stat().st_size,'sha256':filehash(p)}
        if name=='sdk':
            info['expected_sha256']=EXPECTED_SDK
            info['sha_matches_expected']=info['sha256']==EXPECTED_SDK
            if not info['sha_matches_expected']:data['warnings'].append('SDK diferente dos 10 testes: abortar execução baseada em offsets antigos!')
        data['files'][name]=info
    pkg=root/'private/package'
    data['package_inventory']=[{'name':p.name,'size_bytes':p.stat().st_size} for p in sorted(pkg.iterdir()) if p.is_file()] if pkg.is_dir() else []
    data['warnings'].extend(['Não deduzir links intermodulares apenas por igualdade de nomes de símbolos.', 'Não carregar BSS de main na memória física de uma só vez: reservar VA e comprometer sob demanda.', 'Não compartilhar NSO, NCA, NPDM, chaves ou seções extraídas.'])
    out=pathlib.Path(args.out);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('SDK íntegro:',data['files'].get('sdk',{}).get('sha_matches_expected'))
    print('NSOs/NPDM encontrados:',', '.join(data['files']))
    print('Relatório:',out)
    if not data['files'].get('sdk',{}).get('sha_matches_expected'):raise SystemExit(3)
if __name__=='__main__':main()
