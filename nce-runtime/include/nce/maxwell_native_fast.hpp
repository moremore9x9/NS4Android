#pragma once
#include "nce/maxwell_depth.hpp"
#include "nce/maxwell_bc3.hpp"
#include <algorithm>
#include <bit>
#include <optional>
#include <array>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <span>
#include <stdexcept>
#include <vector>
#include <cstdint>
namespace ns4::nce {
inline bool native_fast_enabled(){static const bool enabled=!std::getenv("NS4_NATIVE_REFERENCE_SURFACES");return enabled;}
template<class Mapping> const Mapping *native_find_mapping(std::span<const Mapping> list,uint64_t va,uint64_t size){
 for(const auto &m:list)if(size<=m.size && va>=m.address && va-m.address<=m.size-size)return &m;
 return nullptr;
}
template<class Map> const Map *native_find_map(std::span<const Map> list,uint32_t id){for(const auto &m:list)if(m.id==id)return &m;return nullptr;}
// Índice local ao snapshot; não guarda ponteiros guest, nem muda a regra de
// primeira associação. Se há overlap/overflow, usa exatamente a busca anterior.
template<class Mapping,class Map> class NativeGpuIndex {
 std::span<const Mapping> mappings_;std::span<const Map> maps_;
 std::vector<const Mapping*> sorted_;std::vector<const Map*> ids_;bool disjoint_=false,fast_=false;
public:
 NativeGpuIndex(std::span<const Mapping> mappings,std::span<const Map> maps,bool fast):mappings_(mappings),maps_(maps),fast_(fast){
  if(!fast)return;
  for(const auto &m:mappings)sorted_.push_back(&m);
  std::stable_sort(sorted_.begin(),sorted_.end(),[](auto a,auto b){return a->address<b->address;});
  disjoint_=true;uint64_t end=0;
  for(auto m:sorted_){if(!m->size || m->size>UINT64_MAX-m->address || m->address<end){disjoint_=false;break;}end=m->address+m->size;}
  for(const auto &m:maps)ids_.push_back(&m);
  std::stable_sort(ids_.begin(),ids_.end(),[](auto a,auto b){return a->id<b->id;});
 }
 const Mapping *mapping(uint64_t va,uint64_t size) const {
  if(!disjoint_ || !size)return native_find_mapping(mappings_,va,size);
  auto it=std::upper_bound(sorted_.begin(),sorted_.end(),va,[](auto v,auto m){return v<m->address;});
  if(it==sorted_.begin())return nullptr;
  const auto *m=*--it;return size<=m->size && va-m->address<=m->size-size?m:nullptr;
 }
 const Map *map(uint32_t id) const {
  if(!fast_)return native_find_map(maps_,id);
  auto it=std::lower_bound(ids_.begin(),ids_.end(),id,[](auto m,auto v){return m->id<v;});return it!=ids_.end() && (*it)->id==id?*it:nullptr;
 }
};
// Mesma fórmula de switch2pc; elevar termos invariantes por linha e GOB,
// como a otimização deswizzle do Swap2-Native. Não copia padding.
inline constexpr size_t native_gob_row(uint32_t y,uint32_t pitch,uint32_t shift){
 return size_t(y>>(3+shift))*size_t(pitch/64)*(512u<<shift)+size_t((y>>3)&((1u<<shift)-1))*512u+((y&7u)>>1)*64u+(y&1u)*16u;
}
inline constexpr size_t native_gob_x(uint32_t x,uint32_t shift){return size_t(x>>6)*(512u<<shift)+((x&32u)?256u:0u)+((x&16u)?32u:0u)+(x&15u);}
inline bool native_detile(std::span<const uint8_t> tiled,std::span<uint8_t> linear,uint32_t w,uint32_t h,uint32_t pitch,uint32_t shift,uint32_t texel){
 if(!w || !h || w>4096 || h>4096 || shift>5 || (texel!=1 && texel!=2 && texel!=4) || pitch<w*texel || pitch%64 || linear.size()!=uint64_t(w)*h*texel)return false;
 const uint32_t row=w*texel;
 if(maxwell_gob_offset(row-1,h-1,pitch,1u<<shift)>=tiled.size())return false;
 for(uint32_t y=0;y<h;++y){const auto *s=tiled.data()+native_gob_row(y,pitch,shift);auto *d=linear.data()+size_t(y)*row;uint32_t x=0;
  for(;x+64<=row;x+=64){const auto *g=s+size_t(x>>6)*(512u<<shift);std::memcpy(d+x,g,16);std::memcpy(d+x+16,g+32,16);std::memcpy(d+x+32,g+256,16);std::memcpy(d+x+48,g+288,16);}
  for(;x+16<=row;x+=16)std::memcpy(d+x,s+native_gob_x(x,shift),16);
  if(x<row)std::memcpy(d+x,s+native_gob_x(x,shift),row-x);
 }return true;
}
inline uint32_t native_direct_blit(std::span<const uint8_t> src,std::span<uint8_t> dst,uint32_t sp,uint32_t sl,uint32_t dp,uint32_t dl,uint32_t sx,uint32_t sy,uint32_t dx,uint32_t dy,uint32_t w,uint32_t h){
 // Caller already validated geometry, ranges, no overlap and equal sector alignment.
 uint32_t changed=0;
 for(uint32_t y=0;y<h;++y){const auto *s=src.data()+native_gob_row(sy+y,sp,sl);auto *d=dst.data()+native_gob_row(dy+y,dp,dl);
  for(uint32_t x=0;x<w;){const uint32_t n=std::min(w-x,4u-((dx+x)&3u));const auto *a=s+native_gob_x((sx+x)*4,sl);auto *b=d+native_gob_x((dx+x)*4,dl);
   if(std::memcmp(a,b,n*4)==0){x+=n;continue;}
   if(n==4){std::array<uint32_t,4> aa{},bb{};std::memcpy(aa.data(),a,16);std::memcpy(bb.data(),b,16);for(unsigned i=0;i<4;++i)changed+=aa[i]!=bb[i];std::memcpy(b,a,16);}
   else {for(uint32_t i=0;i<n;++i){uint32_t aa,bb;std::memcpy(&aa,a+4*i,4);std::memcpy(&bb,b+4*i,4);changed+=aa!=bb;std::memcpy(b+4*i,&aa,4);}}
   x+=n;
  }
 }return changed;
}
// BC1/BC3 já decodificados pelo código adaptado de Ryubing. O cache só retém
// uma transformação pura; igualdade de TODOS os bytes antes de reutilizar.
inline std::vector<uint8_t> native_bc_texture(std::span<const uint8_t> raw,uint32_t w,uint32_t h,uint32_t pitch,uint32_t gh,uint32_t block){
 using Key=std::array<uint32_t,5>;struct Entry{Key key;std::vector<uint8_t> raw,rgba;};
 static thread_local std::vector<Entry> cache;static thread_local size_t used=0;static thread_local uint64_t hits=0;
 constexpr size_t cap=8u*1024u*1024u;
 if(!w || !h || w>4096 || h>4096 || (block!=8 && block!=16) || !gh || gh>32 || (gh&(gh-1)) || pitch%64 || pitch<((w+3)/4)*block || maxwell_gob_offset(((w+3)/4)*block-1,(h+3)/4-1,pitch,gh)>=raw.size())throw std::runtime_error("BC geometry");
 Key key{w,h,pitch,gh,block};
 for(auto it=cache.rbegin();it!=cache.rend();++it)if(it->key==key && it->raw.size()==raw.size() && std::memcmp(it->raw.data(),raw.data(),raw.size())==0){if(++hits==1)std::fprintf(stderr,"NS4_NATIVE_BC_FIRST_HIT bytes=%zu\n",raw.size());return it->rgba;}
 std::vector<uint8_t> rgba(uint64_t(w)*h*4);
 for(uint32_t y=0;y<(h+3)/4;++y)for(uint32_t x=0;x<(w+3)/4;++x){const auto offset=maxwell_gob_offset(x*block,y,pitch,gh);std::array<uint8_t,16> bytes{};std::memcpy(bytes.data(),raw.data()+offset,block);
  const auto pixels=block==8?decode_bc_color_block(std::span(bytes).first<8>(),false):decode_bc3_block(bytes);
  const auto count=std::min(4u,w-x*4)*4;
  for(uint32_t row=0;row<std::min(4u,h-y*4);++row)std::memcpy(rgba.data()+(uint64_t(y*4+row)*w+x*4)*4,pixels.data()+row*16,count);
 }
 const auto charge=raw.size()+rgba.size();if(charge<=cap){while(!cache.empty() && (used>cap-charge || cache.size()>=16)){used-=cache.front().raw.size()+cache.front().rgba.size();cache.erase(cache.begin());}cache.push_back({key,{raw.begin(),raw.end()},rgba});used+=charge;}
 return rgba;
}
// AArch64 e o host de validação são little-endian. memcpy evita acesso desalinhado.
inline uint32_t native_word(const uint8_t *p){uint32_t v;std::memcpy(&v,p,4);return v;}
inline void native_put_word(uint8_t *p,uint32_t v){std::memcpy(p,&v,4);}
inline std::optional<DepthReadback> native_depth_readback(const DepthGeometry &g,
 std::span<const uint8_t> tiled,std::span<const uint8_t> before,std::span<const uint8_t> stencil,
 std::span<const uint8_t> after,std::span<const uint8_t> after_stencil,const std::array<uint32_t,4> &rect,
 bool depth_write,uint8_t stencil_mask){
 const auto geometry=DepthGeometry::make(g.width,g.height,g.shift);
 if(!geometry || g.pitch!=geometry->pitch || g.span!=geometry->span || tiled.size()!=g.span)return {};
 const size_t pixels=size_t(g.width)*g.height;
 if(before.size()!=pixels*4 || after.size()!=pixels*4 || stencil.size()!=pixels || after_stencil.size()!=pixels ||
 !rect[2] || !rect[3] || rect[0]>=g.width || rect[1]>=g.height || rect[2]>g.width-rect[0] || rect[3]>g.height-rect[1])return {};
 DepthReadback out{{tiled.begin(),tiled.end()},0};
 for(uint32_t y=0;y<g.height;++y){
  const auto row=native_gob_row(y,g.pitch,g.shift);const size_t base=size_t(y)*g.width;
  for(uint32_t x=0;x<g.width;x+=4){const auto at=row+native_gob_x(x*4,g.shift);
   for(uint32_t j=0;j<std::min(4u,g.width-x);++j){const size_t i=base+x+j,offset=at+j*4;
    if(offset>tiled.size()-4 || ((after_stencil[i]^stencil[i])&~stencil_mask))return {};
    const auto old=native_word(before.data()+i*4)&0xffffffu,now=native_word(after.data()+i*4)&0xffffffu;
    if(native_word(tiled.data()+offset)!=((old<<8)|stencil[i]) || (now!=old && !depth_write))return {};
    if(now==old && after_stencil[i]==stencil[i])continue;
    if(x+j<rect[0] || y<rect[1] || x+j>=rect[0]+rect[2] || y>=rect[1]+rect[3])return {};
    native_put_word(out.bytes.data()+offset,(now<<8)|after_stencil[i]);++out.changed_pixels;
   }
  }
 }return out;
}
} // namespace ns4::nce
