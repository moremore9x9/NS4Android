#include "nce/sparse_zero.hpp"
namespace ns4::nce {
void rtld_zero_return_state(Context &c) {
  auto p=c.x[0],n=c.x[2];
  if(c.x[1] || (p&4095) || n<0x120 || (n&127)!=32 || p>UINT64_MAX-n || p+n>UINT64_MAX-56)
    throw Error("ZERO_STATE_PROFILE","rtld",c.pc,"perfil alinhado/zero 128*k+32 não comprovado");
  c.x[8]=0;c.x[9]=p+n-8;c.x[10]=8;c.x[11]=0;c.x[12]=p+n+56;
  c.x[13]=0;c.x[14]=24;c.x[15]=p+24;c.x[16]=24;
  c.v[0]={0,0};c.set_nzcv(0x60000000);
}
SparseZeroEvidence complete_main_zero(const ProcessLayout &layout,uint64_t owner,
                                      ModuleAddressSpace &space,uint64_t generation,
                                      Context &c,const Site &s) {
  validate_process_layout(layout,owner);
  if(!generation || generation!=space.generation())throw Error("ZERO_GENERATION","main",0,"imagem desmontada");
  size_t mi=space.modules().size(),ri=mi;
  for(size_t i=0;i<space.modules().size();++i){if(space.modules()[i].name=="main")mi=i;if(space.modules()[i].name=="rtld")ri=i;}
  if(mi>=space.modules().size() || ri>=space.modules().size())throw Error("ZERO_MODULE","main",0,"módulos ausentes");
  const auto &m=space.modules()[mi];
  if(m.sha256!="596d5db51ccc0b108c183f8b63358be7d4ff1b138a8e26ac360cffedd1925050" ||
      space.modules()[ri].sha256!="bc52eeaae18053433a64caeeed0c12b63fd29fbde635346d732203ec41f585f0")
    throw Error("ZERO_VARIANT","main",0,"somente variante base autenticada");
  auto b=space.plan()[mi].guest_base,rb=space.plan()[ri].guest_base;
  if(s.kind!=SiteKind::SemanticZero || s.pc!=rb+0x1810 || c.pc!=s.pc ||
      s.original!=0xb40009a2 || s.semantic_return_pc!=rb+0x1944 || c.x[30]!=rb+0x53c)
    throw Error("ZERO_CALL_CONTEXT","rtld",c.pc,"callee, caller ou RET divergente");
  if(m.mod0_bss_begin!=0x23e5000 || m.mod0_bss_end!=0x498b6a20 ||
      c.x[0]!=b+m.mod0_bss_begin || c.x[2]!=0x474d1a20 || c.x[1] ||
      c.x[21]!=b || c.x[23]!=b+m.mod0)
    throw Error("ZERO_ARGUMENTS","main",c.pc,"range/objeto não deriva do MOD0 autenticado");
  const auto state=query_process_memory(layout,owner,c.x[0]);
  if(state.type!=4 || state.permission!=3 || c.x[0]<state.base || c.x[2]>state.size ||
      c.x[0]-state.base>state.size-c.x[2])throw Error("ZERO_MEMORY_STATE","main",c.x[0],"exige CodeData/RW proprietário");
  auto next=c;rtld_zero_return_state(next);next.pc=s.semantic_return_pc;
  auto *image=space.image(mi);SparseZeroEvidence result;
  result.resident_before=image->mod0_bss_resident_pages();
  image->consume_pristine_mod0_bss(m.mod0_bss_begin,c.x[2]);
  result.resident_after=image->mod0_bss_resident_pages();
  if(result.resident_after!=result.resident_before)throw Error("ZERO_RESIDENCY","main",c.x[0],"fast-path comprometeu páginas");
  c=next;return result;
}
}
