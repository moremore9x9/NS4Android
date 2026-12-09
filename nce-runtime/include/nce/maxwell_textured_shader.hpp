#pragma once
#include <array>
#include <string_view>
#include <span>
#include <vector>
#include <stdexcept>
#include <cstdint>
#include <algorithm>
#include <initializer_list>
namespace ns4::nce {
// Local, explicitly authenticated variants. No default aliases and no
// per-stage wildcard: the complete observed pair must match. Raw hashes
// remain in VulkanDrawInput and in replay snapshot equality.
struct MaxwellPairAlias {
  std::array<std::string_view,2> observed,canonical;
};
#include "nce/maxwell_1y_local_aliases.inc"
constexpr std::array<std::string_view,2> canonical_maxwell_pair(std::string_view vs,std::string_view fs,
    std::span<const MaxwellPairAlias> aliases=maxwell_1y_local_aliases) noexcept {
  const std::array<std::string_view,2> raw{vs,fs};
  for(const auto &alias:aliases)if(alias.observed==raw)return alias.canonical;
  return raw;
}
// ABI compartilhada CBUF3 + handle word 8. Identidades exatas da captura 1Y.
struct MaxwellTexturedShader {
  std::array<std::string_view,2> maxwell,spirv;
  uint32_t vertex_bytes,fragment_bytes;
  bool private_candidate;
  uint32_t sampler_count=1;
};
inline constexpr MaxwellTexturedShader textured_8074{{
  "7eb3e97d6867674872f35d10ba2a5f6a093adac42189a04b8c85ef40b8da6c4b",
  "4e7cab21a3919c9a2d461741c35de9bf198e021b077bb6823547f5761f907898"},{
  "df961633c81c0be12e969979985236632cbd9a5c8e75de77bfa2c96c08b8bed9",
  "f812ca3e08c6ddcac97d39db268afffdb4096d4c06d716cb302967fe5338152f"},96,100,false};
inline constexpr MaxwellTexturedShader textured_strip{{
  "2ceb6576c58f1cab9d860bb6aa04311dfd8a7990fce4b386b053ae18d711dede",
  textured_8074.maxwell[1]},{
  "8208f9854855d9f53df55b1c705e4f96a63097e4bfb454aee9db3fd9771eaade",
  textured_8074.spirv[1]},96,100,false};
inline constexpr MaxwellTexturedShader textured_1y_unpack{{
  "7d8f7f1062f225ba214ae33a91babb8ccccdcea92ab5ad012355178e2342b602",
  "c8bbd029789924e450bee17f5177ef7f5ca1375df3115cb9c8d11ff6f39b6834"},{
  "c0cfa6a29ee202abe553c2a04f527c24ed532f5fef146bbe1ee6cf090188e02a",
  "1309689fff448b24b3f6e9f95dddd59f930d3523ef167b7bbd7cccdd71bb1b39"},72,0,true};
// Same authenticated vertex module as the depth-unpack pair, new fragment ABI.
inline constexpr MaxwellTexturedShader textured_1y_dual{{
  "e8450c7361559f5fdf08d484a3ed27be09571b5f2ea561afd660d2bab1fa44cb",
  "46f2c421179fc758baf516e5311a90c64833e797ac2ead05f9ddd4ed498a331f"},{
  "c0cfa6a29ee202abe553c2a04f527c24ed532f5fef146bbe1ee6cf090188e02a",
  "37a71ee0e9bde1aedc910486cf93a6e9838f9f670a9e7249d64d70f39e43d9c9"},72,0,true,2};
// Draw 11, discovered by the isolated MME inventory in v10. Prefix sizes
// are bounded by actual binding reads; SPIR-V audit checks every static access.
inline constexpr uint32_t post_vertex_bytes=256,post_fragment1_bytes=2816,post_fragment3_bytes=256;
inline constexpr MaxwellTexturedShader textured_1y_post{{
  "49025d553288207b2106bb360fdddc94cbbbd028168c9cb504551dcf852431a4",
  "396f1d79e37480cebaa220ac66669556138ffdb944a963af4b5848f2e4bce435"},{
  "d9a4f9418a7348aaf3feaf397df965ef3795697e96e0afabd113658a2af23dbb",
  "2c812350dc212e151066bc81d73acd12c2507850e2d1e2b2dba00c3df610f8f5"},post_vertex_bytes,post_fragment3_bytes,true};
// Synthetic identity never returned by the planner.
inline constexpr std::string_view post_fixture_vs="44719b5277f944a784344c14c2606bb00d477caf25a8752a6a04b42e923fe566";
inline constexpr std::string_view post_fixture_fs="9ae3363e9a70f76e0c290ede6fb15420ef991405b97fca97de507731b1c0d93a";
constexpr bool is_post_fixture(std::string_view a,std::string_view b) noexcept {return a==post_fixture_vs && b==post_fixture_fs;}
inline constexpr std::array<uint32_t,1> post_texture_words{8};
// Exact same subresource only, not a general feedback-loop authorization.
constexpr bool private_feedback_snapshot(bool private_dual,uint64_t src,uint64_t dst,uint64_t src_span,uint64_t dst_span,
    uint32_t tw,uint32_t th,uint32_t w,uint32_t h,uint32_t shift,uint32_t rt_shift,bool rgba_identity) noexcept {
  return private_dual && rgba_identity && src==dst && src_span==dst_span && src_span && tw==w && th==h && shift==rt_shift;
}
inline constexpr std::array<uint32_t,2> dual_texture_words{8,10};
// Test-only identity: the vertex module is shared, the fragment is generated
// locally with a pixel oracle. Never returned by find_textured_shader().
inline constexpr std::string_view dual_fixture_fragment="3ed77c7d72a61da7ef7b832cbc52e8d45b34e8c3151edb091b5414b6d08288e2";
constexpr bool is_dual_fixture(std::string_view vs,std::string_view fs) noexcept {
  return vs==textured_1y_dual.maxwell[0] && fs==dual_fixture_fragment;
}
inline constexpr std::string_view textured_float2_layout="s16-a0_38800000_o0-a1_38800001_o8";
inline constexpr std::string_view textured_strip_layout="s36-a0_38400000_o0-a1_38800001_o12-a2_38200002_o20";
constexpr const MaxwellTexturedShader *find_textured_shader(std::string_view vs,std::string_view fs) {
  const auto pair=canonical_maxwell_pair(vs,fs);
  for(auto *p:{&textured_8074,&textured_strip,&textured_1y_unpack,&textured_1y_dual,&textured_1y_post})if(p->maxwell==pair)return p;
  return nullptr;
}
// Live policy is scoped to the observed ordered shader sequence.
constexpr bool maxwell_1y_batch_shape(uint32_t words,uint32_t methods) noexcept {
  return words==5855 && methods==4886;
}
// Candidate family envelope: word count is not a shader identity. A live
// transaction must still match all twelve ordered profiles and resource guards.
constexpr bool maxwell_1y_live_envelope(uint32_t words,uint32_t methods) noexcept {
  return words>=5700 && words<=6100 && methods>=4700 && methods<=5100 && methods<=words;
}
constexpr unsigned maxwell_1y_reference_draws(uint32_t words,uint32_t methods,bool single_pass_enabled) noexcept {
  if(maxwell_1y_live_envelope(words,methods))return 12;
  // A referência só recupera a composição com strip quando a mesma
  // solicitação também pertence ao caminho single-pass. A contagem delimita
  // o orçamento: o planner ainda exige o par e os recursos de todo ordinal.
  if(single_pass_enabled && words==6277 && methods==5251)return 13;
  return 0;
}
constexpr bool maxwell_1y_textured_ordinal(size_t ordinal,std::string_view vs,std::string_view fs) noexcept {
  if(ordinal==13)return canonical_maxwell_pair(vs,fs)==textured_strip.maxwell;
  const auto *expected=ordinal==5?&textured_1y_unpack:ordinal==7?&textured_1y_dual:ordinal==11?&textured_1y_post:&textured_8074;
  return ordinal>=1 && ordinal<=12 && ordinal!=6 && canonical_maxwell_pair(vs,fs)==expected->maxwell;
}
// Chamador autentica SHA-256 ORIGINAL contra textured_1y_unpack antes de chamar.
// Transformações exatas, auditadas sobre o assembly anexado; não são um otimizador genérico.
// SPIR-V 1.3: IDs numéricos são os do módulo original. Qualquer divergência recusa.
inline std::vector<uint32_t> normalize_1y_unpack_spirv(std::span<const uint32_t> in,bool fragment,bool integer_texture=false) {
  const auto bad=[](){throw std::runtime_error("1Y SPIR-V shape mismatch");};
  if(in.size()!=(fragment?455u:851u) || in[0]!=0x07230203 || in[1]!=0x10300 ||
     in[3]!=(fragment?76u:137u) || in[4] || (!fragment && integer_texture))bad();
  std::vector<uint32_t> out(in.begin(),in.begin()+5);
  uint32_t f=0,u=0,v4f=0,ptr=0;unsigned fn=0,ret=0,cap=0,ext=0,zstore=0,wstore=0;
  unsigned img=0,sample=0,extract=0,loads=0,copies=0,local=0;
  const uint32_t base=in[3];
  auto emit=[&](uint32_t op,std::initializer_list<uint32_t> a){out.push_back(uint32_t(a.size()+1)<<16|op);out.insert(out.end(),a);};
  for(size_t i=5;i<in.size();) {
    const auto n=in[i]>>16,op=in[i]&0xffff;
    if(!n || n>in.size()-i)bad();
    auto w=in.subspan(i,n);i+=n;
    if(op==17) {
      if(n!=2)bad();
      // Nenhuma operação subgroup, gather, image-buffer, draw-parameters ou interlock no corpo auditado.
      if(w[1]==1){++cap;}
      else if(w[1]==25 || w[1]==46 || w[1]==47 || w[1]==50 || w[1]==62 || w[1]==64 || w[1]==65 || w[1]==4427 || w[1]==5378)continue;
      else bad();
    }
    if(op==10) {
      if(!fragment || n<2)bad();
      const auto *s=reinterpret_cast<const char*>(w.data()+1);
      const auto size=(n-1)*4;
      constexpr std::string_view expected="SPV_EXT_fragment_shader_interlock";
      if(size<expected.size()+1 || std::string_view(s,expected.size())!=expected || s[expected.size()]!=0)bad();
      ++ext;continue;
    }
    if(op==5364 || op==5365 || (op==16 && n>=3 && w[2]>=5366 && w[2]<=5371))bad();
    if(op==22 && n==3 && w[2]==32)f=w[1];
    if(op==21 && n==4 && w[2]==32 && w[3]==0)u=w[1];
    if(op==23 && n==4 && w[2]==f && w[3]==4)v4f=w[1];
    if(!fragment && op==54) {if(++fn!=1 || !f)bad();emit(43,{f,base,0x3f000000});}
    if(!fragment && op==62 && n==3) {
      if(w[1]==79 && w[2]==92)++zstore;
      if(w[1]==105 && w[2]==106)++wstore;
    }
    if(fragment && integer_texture) {
      if(op==25) { // OpTypeImage: sampled type uint, real TIC must be R32_UINT.
        if(++img!=1 || n!=9 || w[2]!=f || w[3]!=1 || !u || !v4f)bad();
        emit(23,{base,u,4});out.insert(out.end(),w.begin(),w.end());out[out.size()-n+2]=u;continue;
      }
      if(op==32 && n==4 && w[2]==7 && w[3]==f) {if(ptr)bad();ptr=w[1];emit(32,{ptr,7,u});continue;}
      if(op==59 && n>=4 && w[2]==31) {if(w[1]!=ptr || w[3]!=7)bad();++local;}
      if(op==87) {if(++sample!=1 || n<5 || w[1]!=v4f || w[2]!=42)bad();out.insert(out.end(),w.begin(),w.end());out[out.size()-n+1]=base;continue;}
      if(op==81 && n==5 && w[2]==43) {if(w[1]!=f || w[3]!=42 || w[4]!=0)bad();++extract;emit(81,{u,43,42,0});continue;}
      if(op==61 && n==4 && w[3]==31) {if(w[1]!=f)bad();++loads;emit(61,{u,w[2],31});continue;}
      if(op==124 && n==4 && w[1]==u && (w[2]==55 || w[2]==63 || w[2]==71)) {++copies;emit(83,{u,w[2],w[3]});continue;}
    }
    if(op==253) {
      ++ret;
      if(!fragment) { // Maxwell [-w,w] -> Vulkan [0,w], exactly once.
        if(zstore!=1 || wstore!=1 || n!=1)bad();
        emit(129,{f,base+1,92,106});emit(133,{f,base+2,base+1,base});emit(62,{79,base+2});
      }
    }
    out.insert(out.end(),w.begin(),w.end());
  }
  if(cap!=1 || ret!=1 || (!fragment && (fn!=1 || ext)) || (fragment && ext!=1))bad();
  if(integer_texture && (img!=1 || sample!=1 || extract!=1 || local!=1 || loads!=4 || copies!=3 || !ptr))bad();
  if(!fragment)out[3]=base+3;else if(integer_texture)out[3]=base+1;
  return out;
}
} // namespace ns4::nce
