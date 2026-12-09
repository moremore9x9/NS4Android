#!/usr/bin/env python3
"""Índice de caminhos de referências públicas (não afirma equivalência funcional)."""
import argparse, json, pathlib, subprocess
from datetime import datetime,timezone
CATEGORIES={
'nce_loader':['nce','loader','nso','module'],
'relocations':['reloc','symbol','dynamic','plt'],
'patcher_cpu':['patch','trampoline','svc','aarch64','thread_context','tls'],
'horizon_services':['hle','horizon','kernel','service','ipc'],
'graphics':['nvn','vulkan','shader'],
'android':['gradle','android','jni','cmake'],
'filesystem':['filesystem','romfs','vfs','game_image'],
}
VALID_EXT={'.h','.hpp','.c','.cc','.cpp','.S','.s','.py','.md','.txt','.cmake','.gradle','.kt','.java'}
MAX_MATCHES=35

def audit_repo(name,root):
    if not (root/'.git').is_dir():return {'present':False,'hint':'rode bootstrap.sh --clone'}
    rev=subprocess.run(['git','-C',str(root),'rev-parse','HEAD'],capture_output=True,text=True,check=False).stdout.strip()
    tree={}
    for p in root.rglob('*'):
        if not p.is_file() or '.git' in p.parts or p.suffix.lower() not in VALID_EXT:continue
        if p.stat().st_size>2_000_000:continue
        rel=p.relative_to(root).as_posix()
        lower=rel.lower()
        for category, needles in CATEGORIES.items():
            if any(x in lower for x in needles):
                tree.setdefault(category,[]).append(rel)
    return {'present':True,'commit':rev,'matched_paths':{k:sorted(v)[:MAX_MATCHES] for k,v in tree.items()},'counts':{k:len(v) for k,v in tree.items()}}

def main():
    p=argparse.ArgumentParser();p.add_argument('--refs',required=True);p.add_argument('--out',required=True)
    args=p.parse_args();folder=pathlib.Path(args.refs)
    data={'generated_utc':datetime.now(timezone.utc).isoformat(),'warnings':['Caminhos sugeridos por nomes; inspecione assinaturas, licenças, fluxos de chamada e testes antes de reutilizar código.','Não misturar diretamente objetos de runtime de duas linhagens diferentes.'], 'repos':{x:audit_repo(x,folder/x) for x in ('p4g','p5r','botw','totk')}}
    dest=pathlib.Path(args.out);dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    for n,record in data['repos'].items():print(f'{n:5} present={record["present"]} commit={record.get("commit", "")} nce_candidates={record.get("counts",{}).get("nce_loader",0)}')
    print('Relatório:',dest)
if __name__=='__main__':main()
