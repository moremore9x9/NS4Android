#pragma once
#include <array>
#include <string_view>
#include <span>
#include <vector>
#include <map>
#include <set>
#include <optional>
#include <stdexcept>
#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include "nce/maxwell_textured_shader.hpp"
namespace ns4::nce {
// Exact original windows and local donor translation observed in 1Y v7.
inline constexpr std::array<std::string_view,2> mrt_maxwell{
 "ecef372b920cc473016417222602774e78a2cce778e1e706a3c05ac8e229be33",
 "ce59e00eaf6938cf27cc6d93a812ee34fbe8d04325b880b7ab8f6eb1c52ec4e9"};
inline constexpr std::array<std::string_view,2> mrt_spirv{
 "64ef1a38bf9a3c68d8561680e0c7b969f7c09b0d98c7100ef81d8865b68dbf2d",
 "bf196955f8fdcd28ac095e730988a5b538dafddee3bcdefcfdcc771d9acffcba"};
inline constexpr std::array<uint32_t,4> mrt_texture_words{12,10,8,14};
// Test-only shader identities; never admitted by plan_gpu_effects.
inline constexpr std::array<std::string_view,2> mrt_fixture_ids{
 "44719b5277f944a784344c14c2606bb00d477caf25a8752a6a04b42e923fe566",
 "d2a9c7de9a472ce5a474245abd6d69ce4c284912b43e9e5a505597b3a7aa5dfa"};
constexpr bool is_mrt_fixture(std::string_view a,std::string_view b) noexcept {return a==mrt_fixture_ids[0] && b==mrt_fixture_ids[1];}
inline constexpr uint32_t mrt_vertex_bytes=256,mrt_fragment_bytes=1536;
constexpr bool is_mrt_pair(std::string_view a,std::string_view b) noexcept {return canonical_maxwell_pair(a,b)==mrt_maxwell;}
// This bounded audit is NOT a translator. Caller authenticates exact raw SHA
// and validates the normalized binary with SPIRV-Tools before private use.
// Accept only statically bounded scalar CBUF accesses, float sampled 2D,
// float4 output locations 0/1, and an ordinary single-entry vertex program.
inline std::vector<uint32_t> normalize_1y_mrt_spirv(std::span<const uint32_t> in,bool fragment,bool dual_fragment=false,bool post=false) {
 const auto bad=[](const char *s){throw std::runtime_error(s);};
 if(dual_fragment && (!fragment || post))bad("dual fragment only");
 if(in.size()<5 || in.size()>8192 || in[0]!=0x07230203 || in[1]!=0x10300 || !in[3] || in[3]>65536 || in[4])bad("MRT SPIR-V header");
 std::vector<std::span<const uint32_t>> ins;
 for(size_t i=5;i<in.size();) {auto n=in[i]>>16;if(!n || n>in.size()-i)bad("MRT SPIR-V instruction");ins.push_back(in.subspan(i,n));i+=n;}
 std::map<uint32_t,uint32_t> sets,bindings,locations,constants;
 std::map<uint32_t,std::span<const uint32_t>> types,vars;
 std::set<uint32_t> builtins,position_structs,descriptor_ids,cbids,texids;
 uint32_t entry=0,f32=0,output_float_ptr=0,position_var=0;unsigned fn_count=0;
 for(auto w:ins) {const auto op=w[0]&65535;
   if(op==15) {if(w.size()<5 || entry || w[1]!=(fragment?4u:0u))bad("MRT entry point");entry=w[2];}
   if(op==22 && w.size()==3 && w[2]==32)f32=w[1];
   if(op>=19 && op<=39 && w.size()>=2)types.emplace(w[1],w);
   if(op==43 && w.size()==4)constants.emplace(w[2],w[3]);
   if(op==59 && w.size()>=4)vars.emplace(w[2],w);
   if(op==71 && w.size()==4) {
     auto &m=w[2]==34?sets:w[2]==33?bindings:locations;
     if(w[2]==34 || w[2]==33 || w[2]==30)m.emplace(w[1],w[3]);
     if(w[2]==11)builtins.insert(w[3]);
   }
   if(op==72 && w.size()==5 && w[3]==11 && w[4]==0 && w[2]==0)position_structs.insert(w[1]);
   if(op==54)++fn_count;
   // No subgroup/interlock/atomic/store-image or pointer arithmetic in this
   // profile. Memory effects remain confined to local/output variables.
   if((op>=333 && op<=366) || (op>=227 && op<=242) || op==99 || op==5364 || op==5365 || op==67 || op==70)
     bad("MRT unsupported SPIR-V operation");
 }
 if(!entry || !f32 || (!fragment && fn_count!=1))bad("MRT entry/function structure");
 auto type=[&](uint32_t id){auto it=types.find(id);if(it==types.end())bad("MRT type missing");return it->second;};
 auto opof=[](auto w){return w[0]&65535u;};
 auto pointee=[&](uint32_t id){auto w=type(id);if(opof(w)!=32 || w.size()!=4)bad("MRT pointer type");return w[3];};
 auto float4=[&](uint32_t id){auto t=type(id);return opof(t)==23 && t.size()==4 && t[2]==f32 && t[3]==4;};
 std::set<uint32_t> actual_tex,actual_outputs,actual_inputs,actual_cb;
 unsigned cbuf_count=0;
 for(auto [id,v]:vars) {
   if(v[3]==1 && locations.contains(id))actual_inputs.insert(locations.at(id));
   if(v[3]==3 && locations.contains(id)) {
     if(!float4(pointee(v[1])))bad("MRT output type");
     actual_outputs.insert(locations.at(id));
   }
   if(v[3]==3 && position_structs.contains(pointee(v[1]))) {if(position_var)bad("MRT duplicate position");position_var=id;}
   if(v[3]!=0 && v[3]!=2) {if(v[3]!=1 && v[3]!=3 && v[3]!=6 && v[3]!=7)bad("MRT unsupported storage class");continue;}
   if(!sets.contains(id) || !bindings.contains(id))bad("MRT undecorated descriptor");
   const auto set=sets.at(id),binding=bindings.at(id);descriptor_ids.insert(id);
   if(v[3]==2 && set==0 && binding==0)continue; // support buffer must be UNUSED below
   if(!dual_fragment && v[3]==2 && set==0 && (binding==(fragment?20u:4u) || (post && fragment && binding==22))) {
     auto st=type(pointee(v[1]));if(opof(st)!=30 || st.size()!=3)bad("MRT CBUF struct");
     auto arr=type(st[2]);if(opof(arr)!=28 || arr.size()!=4 || !float4(arr[2]))bad("MRT CBUF array type");
     bool stride=false,offset=false;
     for(auto w:ins) {
       if(opof(w)==71 && w.size()==4 && w[1]==st[2] && w[2]==6 && w[3]==16)stride=true;
       if(opof(w)==72 && w.size()==5 && w[1]==st[1] && w[2]==0 && w[3]==35 && w[4]==0)offset=true;
     }
     if(!stride || !offset)bad("MRT CBUF layout");
     if (!actual_cb.insert(binding).second) {
       bad("duplicate CBUF binding");
     }
     cbids.insert(id);
     ++cbuf_count;
     continue;
   }
   if(fragment && v[3]==0 && set==2 && binding>=128 && binding<=(post?128u:dual_fragment?129u:131u)) {
     auto st=type(pointee(v[1]));if(opof(st)!=27 || st.size()!=3)bad("MRT sampled image type");
     auto im=type(st[2]);if(opof(im)!=25 || im.size()!=9 || im[2]!=f32 || im[3]!=1 || im[4]!=0 || im[5]!=0 || im[6]!=0 || im[7]!=1 || im[8]!=0)bad("MRT float 2D image shape");
     if(!actual_tex.insert(binding).second)bad("MRT duplicate texture");
     texids.insert(id);continue;
   }
   bad("MRT unexpected descriptor");
 }
 const auto expected_tex=post?std::set<uint32_t>{128}:dual_fragment?std::set<uint32_t>{128,129}:std::set<uint32_t>{128,129,130,131};
 const auto expected_out=(dual_fragment || post)?std::set<uint32_t>{0}:std::set<uint32_t>{0,1};
 if(cbuf_count!=(dual_fragment?0u:post && fragment?2u:1u) || (fragment && (actual_tex!=expected_tex || actual_outputs!=expected_out)) ||
    (!fragment && (!actual_tex.empty() || actual_inputs!=std::set<uint32_t>{0,1} || !position_var)))bad("MRT reflection mismatch");
 // Track every direct descriptor memory access. No dynamic UBO indexing,
 // whole-block loads, support-buffer reads or chained pointer escapes.
 std::set<uint32_t> cbptrs,used_tex;
 unsigned cb_accesses=0;std::set<uint32_t> used_cb;
 for(auto w:ins) {
   auto op=opof(w);
   if((op==65 || op==66) && w.size()>=4) {
     const auto root=w[3];
     if(cbptrs.contains(root))bad("MRT chained CBUF pointer");
     if(!descriptor_ids.contains(root))continue;
     if(!cbids.contains(root) || w.size()!=7 || !constants.contains(w[4]) || constants.at(w[4])!=0 || !constants.contains(w[5]) || !constants.contains(w[6]))bad("MRT unproven CBUF access");
     auto ptr=type(w[1]);if(opof(ptr)!=32 || ptr.size()!=4 || ptr[2]!=2 || ptr[3]!=f32)bad("MRT CBUF scalar access");
     const auto vec=constants.at(w[5]),component=constants.at(w[6]);
     const auto bound=post?(fragment?(bindings.at(root)==20?post_fragment1_bytes:post_fragment3_bytes):post_vertex_bytes):(fragment?mrt_fragment_bytes:mrt_vertex_bytes);
     if(component>3 || uint64_t(vec)*16+uint64_t(component)*4+4>bound)bad("MRT CBUF bound");
     cbptrs.insert(w[2]);used_cb.insert(root);++cb_accesses;
   }
   if(op==61 && w.size()>=4 && descriptor_ids.contains(w[3])) {
     if(!texids.contains(w[3]))bad("MRT descriptor whole load");
     used_tex.insert(w[3]);
   }
   if(op==62 && w.size()>=3 && (cbptrs.contains(w[1]) || descriptor_ids.contains(w[1])))bad("MRT descriptor store");
   if(op==57 || op==83 || op==245 || op==169) { // function calls and pointer-producing merge/copy forbidden for descriptor pointers
     for(size_t i=3;i<w.size();++i)if(cbptrs.contains(w[i]) || descriptor_ids.contains(w[i]))bad("MRT descriptor pointer escape");
   }
 }
 if(!dual_fragment && !cb_accesses)bad("MRT no CBUF consumption");
 if(post && used_cb!=cbids)bad("post CBUF unused");
 if((dual_fragment || post) && used_tex!=texids)bad("dual fragment unused texture");
 // Identify Position.z/w scalar pointer and integer indices from actual module.
 uint32_t izero=0,itwo=0,ithree=0;
 for(auto [id,t]:types)if(opof(t)==32 && t.size()==4 && t[2]==3 && t[3]==f32)output_float_ptr=id;
 for(auto w:ins)if(opof(w)==43 && w.size()==4) {
   auto t=type(w[1]);if(opof(t)==21 && t.size()==4 && t[2]==32) {
     if(w[3]==0)izero=w[2];
     if(w[3]==2)itwo=w[2];
     if(w[3]==3)ithree=w[2];
   }
 }
 if(!fragment && (!output_float_ptr || !izero || !itwo || !ithree))bad("MRT Position access types");
 std::vector<uint32_t> out(in.begin(),in.begin()+5);uint32_t next=in[3],half=0;unsigned returns=0;
 auto emit=[&](uint32_t op,std::initializer_list<uint32_t> a){out.push_back(uint32_t(a.size()+1)<<16|op);out.insert(out.end(),a);};
 for(auto w:ins) {const auto op=opof(w);
   if(op==17) {
     if(w.size()!=2)bad("MRT capability");
     // Same unused donor capabilities seen in v6. Explicitly reject their
     // operations above. ImageQuery/Gather retained for actual shader usage.
     if(w[1]==25 && std::none_of(ins.begin(),ins.end(),[&](auto x){return opof(x)==96 || opof(x)==97;}))continue;
     if(w[1]==61 || w[1]==62 || w[1]==64 || w[1]==65 || w[1]==66 || w[1]==5378)continue;
     if(w[1]==4427 && !builtins.contains(4424) && !builtins.contains(4425) && !builtins.contains(4426))continue;
     if(w[1]!=0 && w[1]!=1 && w[1]!=25 && w[1]!=46 && w[1]!=47 && w[1]!=50 && w[1]!=4427)bad("MRT unsupported capability");
   }
   if(op==10) {
     const auto *s=reinterpret_cast<const char*>(w.data()+1);auto n=(w.size()-1)*4;
     constexpr std::string_view ext="SPV_EXT_fragment_shader_interlock";
     if(n>ext.size() && std::string_view(s,ext.size())==ext && s[ext.size()]==0)continue;
     bad("MRT unsupported extension");
   }
   if(op==16 && w.size()>=3 && w[2]>=5366 && w[2]<=5371)bad("MRT interlock execution mode");
   if(!fragment && op==54) {half=next++;emit(43,{f32,half,0x3f000000});}
   if(!fragment && op==253) {
     // Current Maxwell viewport state is [-w,w] with scaleZ/translateZ=.5;
     // preserve original x/y/w and transform z exactly once at return.
     if(!half)bad("MRT Position return");
     ++returns;
     const auto zp=next++,wp=next++,z=next++,wv=next++,sum=next++,res=next++;
     emit(65,{output_float_ptr,zp,position_var,izero,itwo});emit(65,{output_float_ptr,wp,position_var,izero,ithree});
     emit(61,{f32,z,zp});emit(61,{f32,wv,wp});emit(129,{f32,sum,z,wv});emit(133,{f32,res,sum,half});emit(62,{zp,res});
   }
   out.insert(out.end(),w.begin(),w.end());
 }
 if(!fragment && !returns)bad("MRT Position missing return");
 out[3]=next;return out;
}
} // namespace ns4::nce
