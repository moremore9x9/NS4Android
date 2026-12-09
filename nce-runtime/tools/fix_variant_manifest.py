#!/usr/bin/env python3
"""Fixa a variante existente por hashes/NPDM/CNMT; nunca abre keys ou tickets."""
from pathlib import Path
import argparse,hashlib,json,struct
ROOT=Path(__file__).resolve().parents[2]
NCE=ROOT/'nce-runtime'
SDK_SHA='8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1'
NAMES=('rtld','sdk','main','subsdk0','subsdk1','subsdk2')
def digest(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def main(output):
    base=ROOT/'private/extracted/exefs';pair_path=ROOT/'experiments/test_results/sdk-layout-v4-9/program-nca-pairing.json';pair=json.loads(pair_path.read_text())
    cnmt_path=ROOT/'private/metadata/cnmt/Application_01006cf00cf60000.cnmt';cnmt=cnmt_path.read_bytes()
    if len(cnmt)<0x20:raise ValueError('CNMT truncado')
    title,version=struct.unpack_from('<QI',cnmt);kind=cnmt[0xc];extended,count=struct.unpack_from('<HH',cnmt,0xe)
    if title!=0x01006cf00cf60000 or version!=0 or kind!=0x80:raise ValueError('Variante nao e Application/base esperada; nao selecionar update')
    if digest(cnmt_path)!=pair['cnmt_sha256']:raise ValueError('CNMT atual difere do pairing existente')
    content=[]
    for i in range(count):
        offset=0x20+extended+i*0x38;r=cnmt[offset:offset+0x38]
        if len(r)!=0x38:raise ValueError('CNMT content truncado')
        if r[54]==1:content.append({'content_id':r[32:48].hex(),'expected_sha256':r[:32].hex(),'size':int.from_bytes(r[48:54],'little')})
    if len(content)!=1 or content[0]['content_id']!=pair['cnmt_content_id'] or content[0]['expected_sha256']!=pair['cnmt_expected_nca_sha256']:raise ValueError('ProgramNCA CNMT/pairing divergem')
    raw=(base/'main.npdm').read_bytes()
    if raw[:4]!=b'META':raise ValueError('NPDM META invalido')
    aci,size=struct.unpack_from('<II',raw,0x70)
    if aci+size>len(raw) or raw[aci:aci+4]!=b'ACI0':raise ValueError('ACI0 invalido')
    program=struct.unpack_from('<Q',raw,aci+0x10)[0]
    if program!=title:raise ValueError('ProgramID NPDM difere do CNMT')
    if digest(base/'main.npdm')!=pair['members']['main.npdm']['member_sha256']:raise ValueError('NPDM nao corresponde ao ProgramNCA pareado')
    modules={}
    for name in NAMES:
        p=base/name;h=digest(p);old=pair['members'][name]
        if h!=old['member_sha256'] or not old['equal']:raise ValueError(name+': hash/pareamento diferente')
        if name=='sdk' and h!=SDK_SHA:raise ValueError('SDK_SHA_MISMATCH abortar')
        inventory_path=ROOT/'experiments/test_results/runtime-integration-v4'/('inventory-'+name+'.json');inventory=json.loads(inventory_path.read_text())
        if inventory['sha256']!=h:raise ValueError(name+': inventario nao pertence a mesma variante')
        modules[name]={'path':str(p.relative_to(ROOT)),'sha256':h,'size':p.stat().st_size,'origin':'BASE_APPLICATION_VERSION_0','program_nca_member':old['program_nca_member'],'dependency_names_from_historical_same_hash_inventory':inventory['needed'],'dependency_evidence':'HISTORICAL_INVENTORY_HASH_MATCH; not multimodule-link proof; main/subsdk1 require11Breaudit','inventory_sha256':digest(inventory_path)}
    result={'schema':'ns4-nce-variant/11A','variant_id':'01006cf00cf60000-application-v0-sdk8d20111b','title_id':f'{title:016X}','origin':'BASE_APPLICATION_CNMT_VERSION_0','display_version':'NOT_PARSED_NOT_ASSUMED','automatic_update_selection':False,'update_1_3_0':'EXCLUDED; another variant requires its own manifests,hashes,offsets','sdk_required_sha256':SDK_SHA,'modules':modules,'npdm':{'path':str((base/'main.npdm').relative_to(ROOT)),'sha256':digest(base/'main.npdm'),'program_id':f'{program:016X}','aarch64':bool(raw[0xc]&1),'address_space_type':(raw[0xc]>>1)&7,'main_thread_priority':raw[0xe],'main_thread_stack_size':struct.unpack_from('<I',raw,0x1c)[0]},'origin_evidence':{'cnmt_path':str(cnmt_path.relative_to(ROOT)),'cnmt_sha256':digest(cnmt_path),'cnmt_content_type':'Application','cnmt_version':version,'program_content':content[0],'historical_pairing_report':str(pair_path.relative_to(ROOT)),'historical_pairing_report_sha256':digest(pair_path),'historical_pairing_status':pair['status'],'current_exefs_all_match_paired_program_members':True,'full_program_nca_hash_recomputed_this_session':False,'keys_or_tickets_opened_this_tool':False},'limits':['Historical per-member NCA pairing reused and matched to current CNMT/ExifFS; 13GiB NCA not decrypted or rehashed in11A.','Dependency strings are pinned audit evidence, not proof of provider ordering or final runtime compatibility.','No ROMFS readiness, constructors, multimodule execution or game startup is established.']}
    output=Path(output);output.parent.mkdir(parents=True,exist_ok=True)
    if output.exists():
        previous=json.loads(output.read_text())
        if previous!=result:raise ValueError('Manifesto existente diverge: criar variante distinta, nao sobrescrever')
    output.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n');print('VARIANT_PINNED',result['variant_id'])
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,default=NCE/'variant_manifest.json');args=parser.parse_args();main(args.output)
