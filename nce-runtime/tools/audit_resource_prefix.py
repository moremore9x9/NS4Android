#!/usr/bin/env python3
"""Reconstitui evidência estática 11C-2 sem modificar os NSOs."""
import json
import struct
import sys
from pathlib import Path
sys.dont_write_bytecode = True
from run_legacy_test10 import ROOT, digest, write
sys.path.insert(0, str(ROOT / 'experiments/runtime_integration'))
from nso_inventory import SparseNso
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM


def audit(output):
    variant = json.loads((ROOT / 'nce-runtime/variant_manifest.json').read_text())
    for item in list(variant['modules'].values()) + [variant['npdm']]:
        assert digest(ROOT / item['path']) == item['sha256']
    sdk = SparseNso(ROOT / variant['modules']['sdk']['path'], False)
    rtld = SparseNso(ROOT / variant['modules']['rtld']['path'], False)
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    decoder.detail = True
    def decode(module, start, size):
        return [{'pc': hex(i.address), 'bytes': i.bytes.hex(), 'instruction': i.mnemonic + ' ' + i.op_str}
                for i in decoder.disasm(module.read(start, size), start)]
    def relocations(module, wanted):
        found = []
        for tag, size in ((7, 8), (23, 2)):
            if not module.tag(size):
                continue
            for index, (offset, info, addend) in enumerate(struct.iter_unpack('<QQq', module.read(module.tag(tag), module.tag(size)))):
                if offset in wanted:
                    found.append({'record': hex(module.tag(tag)+24*index), 'offset': hex(offset), 'info': hex(info),
                                  'type': info & 0xffffffff, 'addend': addend, 'symbol': module.symbols[info >> 32],
                                  'preimage': module.read(offset, 8).hex()})
        assert len(found) == len(wanted)
        return found
    records = relocations(sdk, {0xc3ac90, 0xc3ac10, 0xc344d8, 0xc34508})
    expected = {0xc3ac90:(1025,0xccc500),0xc3ac10:(1025,0xccc018),0xc344d8:(1026,0x339ce0),0xc34508:(1026,0x33a0d0)}
    for record in records:
        typ, value = expected[int(record['offset'],16)]
        assert record['type'] == typ and record['addend'] == 0 and int(record['symbol']['value'],16) == value
    boot_arg = relocations(rtld, {0x31a8})[0]
    assert boot_arg['type'] == 1027 and boot_arg['addend'] == rtld.image_size == 0x4000
    instructions = sum([decode(sdk,start,size) for start,size in ((0x339af0,0x90),(0x339ce0,0x1c),(0x537540,0x10),(0x29d9e0,0x30))],[])
    caller_bindings = []
    for module, pc in ((sdk,0x531a80),(sdk,0x531a50),(rtld,0x19e0)):
        insns = list(decoder.disasm(module.read(pc,16),pc))
        assert [x.mnemonic for x in insns] == ['adrp','ldr','add','br']
        slot = insns[0].operands[1].imm + insns[1].operands[1].mem.disp
        record = relocations(module,{slot})[0]
        assert record['type']==1026 and record['addend']==0
        providers = [sym for sym in sdk.symbols if sym['name']==record['symbol']['name'] and sym['section']]
        assert len(providers)==1
        caller_bindings.append({'plt':hex(pc),'module':'sdk' if module is sdk else 'rtld','relocation':record,'sdk_definition':providers[0]})
    assert int(caller_bindings[0]['sdk_definition']['value'],16)==0x339af0
    assert int(caller_bindings[2]['sdk_definition']['value'],16)==0x29d9e0
    assert sdk.read(0x4cbcd8,4)==bytes.fromhex('c0035fd6')
    result = {'classification':'STATIC_VERIFIED_NOT_EXECUTED', 'sdk_sha256':digest(ROOT / variant['modules']['sdk']['path']),
              'instructions':instructions,'relocations':records,'selected_relocation_offsets':['0xc3ac90','0xc3ac10','0xc344d8'],
              'caller_bindings':caller_bindings,'init_libc0_body':decode(sdk,0x4cbcd8,4),'rtld_start_call_static':decode(rtld,0x88,0x40),'rtld_x1_slot':boot_arg,
              'x1':{'classification':'STATIC_POINTER_PROVENANCE_PARTIAL_CONTENTS_UNKNOWN',
                    'pointer_value':'base rtld + 0x4000 após a relocação RELATIVE original',
                    'boundary':'aponta exatamente após a imagem lógica NSO; backing, conteúdo, produtor e vida útil não demonstrados',
                    'forwarding':'rtld LDR X1 em90; Start salva X1 emX21 e restaura em29DA08; nnosInitialize salva X1 emX22 em339B20',
                    'later_uses':decode(sdk,0x339b30,0x30),
                    'selected_path':'nenhum dereference de X1/X22 antes dos limites selecionados; fixture usa ponteiro opaco mapeado'},
              'body_stop':'0x339cf8 antes do BL5375A0 original','body_scope':'somente preparação do frame e captura de this; sem alteração do objeto ou retorno do construtor',
              'body_call_dependency':{'call':'0x339cf8','plt':'0x5375a0','slot':'0xc34508','target':'0x33a0d0','status':'UNEXECUTED_REQUIRES_NCE_RNG_AND_SVC_SUPPORT'},
              'reference_policy':{'nxdevxz_commit':'fae75246c844fcb71ed27dbbe9f2a296fd9c778e','code_copied':False}}
    write(output, result)
    print('STATIC_AUTHENTICATION_PASS')


if __name__ == '__main__':
    audit(Path(sys.argv[1]))
