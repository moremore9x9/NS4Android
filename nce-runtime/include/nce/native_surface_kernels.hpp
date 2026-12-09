#pragma once
#include "nce/maxwell_native_fast.hpp"
#include "nce/maxwell_texture_view.hpp"
#if defined(__aarch64__)
#include <arm_neon.h>
#endif
namespace ns4::nce {
inline bool native_kernels_enabled(){static const bool enabled=native_fast_enabled() && !std::getenv("NS4_NATIVE_REFERENCE_KERNELS");return enabled;}
// Layout GOB do switch2pc já empregado pelo runtime. Um retângulo de GOBs
// completos ocupa bytes contíguos: trabalhar sobre esses blocos sem detile.
// Bordas e padding continuam tratados como setores individuais.
inline uint32_t native_masked_words(uint8_t *p,size_t n,uint32_t mask,uint32_t value){
 uint32_t changed=0;size_t i=0;value&=mask;
#if defined(__aarch64__)
 auto m=vdupq_n_u32(mask),v=vdupq_n_u32(value);uint32x4_t sum=vdupq_n_u32(0);
 for(;i+4<=n;i+=4){const auto old=vreinterpretq_u32_u8(vld1q_u8(p+4*i));const auto next=vorrq_u32(vbicq_u32(old,m),v);sum=vaddq_u32(sum,vshrq_n_u32(vmvnq_u32(vceqq_u32(old,next)),31));vst1q_u8(p+4*i,vreinterpretq_u8_u32(next));}changed=vaddvq_u32(sum);
#endif
 for(;i<n;++i){auto old=native_word(p+4*i),next=(old&~mask)|value;changed+=old!=next;native_put_word(p+4*i,next);}return changed;
}
inline uint32_t native_copy_words(const uint8_t *src,uint8_t *dst,size_t n){
 if(!n || std::memcmp(src,dst,n*4)==0)return 0;
 uint32_t changed=0;size_t i=0;
#if defined(__aarch64__)
 uint32x4_t sum=vdupq_n_u32(0);
 for(;i+4<=n;i+=4){const auto a=vreinterpretq_u32_u8(vld1q_u8(src+4*i)),b=vreinterpretq_u32_u8(vld1q_u8(dst+4*i));sum=vaddq_u32(sum,vshrq_n_u32(vmvnq_u32(vceqq_u32(a,b)),31));vst1q_u8(dst+4*i,vreinterpretq_u8_u32(a));}changed=vaddvq_u32(sum);
#endif
 for(;i<n;++i){const auto a=native_word(src+4*i);changed+=a!=native_word(dst+4*i);native_put_word(dst+4*i,a);}return changed;
}
// Pré-condição validada nos callers: geometria DepthGeometry, retângulo dentro
// da superfície e buffer canônico completo. Não escrever pixels de padding.
inline uint32_t native_masked_rect(std::span<uint8_t> bytes,const DepthGeometry &g,uint32_t x0,uint32_t y0,uint32_t x1,uint32_t y1,uint32_t mask,uint32_t value){
 uint32_t changed=0;const auto rows=8u<<g.shift;
 for(uint32_t y=y0;y<y1;){
  if(x0==0 && x1*4==g.pitch && y%rows==0 && y1-y>=rows){const auto blocks=(y1-y)/rows;const auto size=size_t(blocks)*rows*g.pitch;changed+=native_masked_words(bytes.data()+size_t(y)*g.pitch,size/4,mask,value);y+=blocks*rows;continue;}
  const auto row=native_gob_row(y,g.pitch,g.shift);
  for(uint32_t x=x0;x<x1;){const auto n=std::min(x1-x,4u-(x&3u));changed+=native_masked_words(bytes.data()+row+native_gob_x(x*4,g.shift),n,mask,value);x+=n;}++y;
 }return changed;
}
inline std::optional<DepthReadback> native_depth_clear(const DepthGeometry &g,std::span<const uint8_t> tiled,const std::array<uint32_t,4> &r,std::optional<uint32_t> depth,uint8_t stencil,uint8_t stencil_mask){
 const auto expected=DepthGeometry::make(g.width,g.height,g.shift);
 if(!expected || expected->pitch!=g.pitch || expected->span!=g.span || tiled.size()!=g.span || (depth && *depth>0xffffffu) || r[0]>g.width || r[1]>g.height || r[2]>g.width-r[0] || r[3]>g.height-r[1])return {};
 DepthReadback out{{tiled.begin(),tiled.end()},0};const auto mask=(depth?0xffffff00u:0u)|stencil_mask;
 out.changed_pixels=native_masked_rect(out.bytes,g,r[0],r[1],r[0]+r[2],r[1]+r[3],mask,(depth.value_or(0)<<8)|stencil);return out;
}
inline uint32_t native_aligned_blit(std::span<const uint8_t> src,std::span<uint8_t> dst,const DepthGeometry &s,const DepthGeometry &d,uint32_t sx,uint32_t sy,uint32_t dx,uint32_t dy,uint32_t w,uint32_t h){
 if(s.pitch!=d.pitch || s.shift!=d.shift || sx || dx || w*4!=s.pitch || sy%(8u<<s.shift) || dy%(8u<<d.shift))return native_direct_blit(src,dst,s.pitch,s.shift,d.pitch,d.shift,sx,sy,dx,dy,w,h);
 const auto rows=8u<<s.shift;const auto full=(h/rows)*rows;const auto words=size_t(full)*s.pitch/4;
 auto changed=native_copy_words(src.data()+size_t(sy)*s.pitch,dst.data()+size_t(dy)*d.pitch,words);
 if(full<h)changed+=native_direct_blit(src,dst,s.pitch,s.shift,d.pitch,d.shift,0,sy+full,0,dy+full,w,h-full);
 return changed;
}
// switch2pc blit_rows semantics: signed unit steps, transparent border.
// Precompute X source/destination offsets once, not per pixel per row.
// For four aligned texels use contiguous sectors, including flipped rows.
// Preserve padding and exact changed-pixel count.
inline uint32_t native_signed_blit(std::span<const uint8_t> src,std::span<uint8_t> dst,
 const DepthGeometry &s,const DepthGeometry &d,int32_t sx,int32_t sy,int32_t du,int32_t dv,
 uint32_t dx,uint32_t dy,uint32_t w,uint32_t h){
 struct Sector {size_t out;std::array<size_t,4> in{};uint32_t n;bool forward,reverse;};
 constexpr size_t absent=SIZE_MAX;
 std::vector<Sector> sectors;sectors.reserve((w+6)/4);
 for(uint32_t x=0;x<w;){
  const auto n=std::min(w-x,4u-((dx+x)&3u));Sector z{native_gob_x((dx+x)*4,d.shift),{},n,true,true};
  for(uint32_t j=0;j<n;++j){const auto u=int64_t(sx)+int64_t(x+j)*du;z.in[j]=u>=0 && u<s.width?native_gob_x(uint32_t(u)*4,s.shift):absent;
   if(z.in[j]==absent){z.forward=z.reverse=false;}else if(j){z.forward=z.forward && z.in[j]==z.in[0]+4*j;z.reverse=z.reverse && z.in[0]>=4*j && z.in[j]==z.in[0]-4*j;}}
  sectors.push_back(z);x+=n;
 }
 uint32_t changed=0;
 for(uint32_t y=0;y<h;++y){const auto v=int64_t(sy)+int64_t(y)*dv;const bool valid=v>=0 && v<s.height;
  const auto *in=valid?src.data()+native_gob_row(uint32_t(v),s.pitch,s.shift):nullptr;
  auto *out=dst.data()+native_gob_row(dy+y,d.pitch,d.shift);
  for(const auto &z:sectors){auto *o=out+z.out;
   if(!valid){changed+=native_masked_words(o,z.n,UINT32_MAX,0);continue;}
   if(z.forward){changed+=native_copy_words(in+z.in[0],o,z.n);continue;}
#if defined(__aarch64__)
   if(z.reverse && z.n==4){const auto a=vreinterpretq_u32_u8(vld1q_u8(in+z.in[3]));const auto q=vrev64q_u32(a);const auto reversed=vextq_u32(q,q,2);const auto old=vreinterpretq_u32_u8(vld1q_u8(o));changed+=vaddvq_u32(vshrq_n_u32(vmvnq_u32(vceqq_u32(reversed,old)),31));vst1q_u8(o,vreinterpretq_u8_u32(reversed));continue;}
#endif
   for(uint32_t j=0;j<z.n;++j){const auto value=z.in[j]==absent?0:native_word(in+z.in[j]);changed+=native_word(o+4*j)!=value;native_put_word(o+4*j,value);}
  }
 }return changed;
}
// Validate every modified byte against the write mask and scissor. Unchanged
// rows do not need a second walk. Partial sectors retain padding.
inline std::optional<uint32_t> native_color_readback(std::span<uint8_t> staged,std::span<const uint8_t> before,std::span<const uint8_t> after,const DepthGeometry &g,const std::array<uint32_t,4> &r,uint32_t channel_mask,bool rg16){
 const auto expected=DepthGeometry::make(g.width,g.height,g.shift);
 if(!expected || expected->pitch!=g.pitch || expected->span!=g.span || staged.size()!=g.span || before.size()!=size_t(g.width)*g.height*4 || after.size()!=before.size() || r[0]>r[2] || r[1]>r[3] || r[2]>g.width || r[3]>g.height)return {};
 uint32_t allowed=0;for(unsigned b=0;b<4;++b)if(channel_mask&(1u<<(rg16?b/2:b)))allowed|=0xffu<<(8*b);
 uint32_t changed=0;const auto row_bytes=size_t(g.width)*4;
 for(uint32_t y=0;y<g.height;++y){const auto *a=before.data()+size_t(y)*row_bytes,*b=after.data()+size_t(y)*row_bytes;if(std::memcmp(a,b,row_bytes)==0)continue;const auto row=native_gob_row(y,g.pitch,g.shift);
  for(uint32_t x=0;x<g.width;x+=4){const auto n=std::min(4u,g.width-x);if(std::memcmp(a+4*x,b+4*x,n*4)==0)continue;
   auto *out=staged.data()+row+native_gob_x(x*4,g.shift);
   for(uint32_t j=0;j<n;++j){const auto diff=native_word(a+4*(x+j))^native_word(b+4*(x+j));if(!diff)continue;if((diff&~allowed)||x+j<r[0]||x+j>=r[2]||y<r[1]||y>=r[3])return {};
    auto bits=diff;bits|=bits>>4;bits|=bits>>2;bits|=bits>>1;changed+=std::popcount(bits&0x01010101u);native_put_word(out+4*j,native_word(b+4*(x+j)));}
  }
 }return changed;
}
inline void native_unpack_zeta(std::span<uint8_t> depth,std::span<uint8_t> stencil){
 size_t i=0;
#if defined(__aarch64__)
 for(;i+16<=stencil.size();i+=16){auto data=vld4q_u8(depth.data()+4*i);vst1q_u8(stencil.data()+i,data.val[0]);data.val[0]=data.val[1];data.val[1]=data.val[2];data.val[2]=data.val[3];data.val[3]=vdupq_n_u8(0);vst4q_u8(depth.data()+4*i,data);}
#endif
 for(;i<stencil.size();++i){const auto packed=native_word(depth.data()+4*i);stencil[i]=uint8_t(packed);native_put_word(depth.data()+4*i,packed>>8);}
}
inline bool native_sample_aspect(std::span<uint8_t> bytes,MaxwellSampleAspect aspect){if(bytes.size()%4)return false;if(aspect==MaxwellSampleAspect::Color)return true;for(size_t i=0;i<bytes.size();i+=4)native_put_word(bytes.data()+i,maxwell_z24_sample_word(native_word(bytes.data()+i),aspect));return true;}
// Retirada ordenada: comparar o payload inteiro e blocos antes dos DWORDs.
// A guarda do caller garante memória válida e não sobreposta ao payload privado.
// Sem alocação e sem reordenar os efeitos/relatórios do journal.
inline size_t native_publish_delta(std::span<uint8_t> dst,std::span<const uint8_t> src) noexcept {
 size_t changed=0;
 // Pré-condição: preflight validou dimensões e alinhamento.
 if(src.empty() || std::memcmp(dst.data(),src.data(),src.size())==0)return 0;
 constexpr size_t block=256;
 for(size_t i=0;i<src.size();){
  const auto n=std::min(block,src.size()-i);
  if(std::memcmp(dst.data()+i,src.data()+i,n)!=0){
   for(size_t j=i;j<i+n;j+=4){const auto word=native_word(src.data()+j);if(native_word(dst.data()+j)!=word){native_put_word(dst.data()+j,word);++changed;}}
  }
  i+=n;
 }
 return changed;
}
// Sem alterações de depth/stencil, ainda provar o backing canônico de TODOS
// os texels. Não aceitar apenas samples==0, nem dispensar máscaras/scissor.
inline std::optional<DepthReadback> native_verified_zeta_readback(const DepthGeometry &g,
 std::span<const uint8_t> tiled,std::span<const uint8_t> before,std::span<const uint8_t> stencil,
 std::span<const uint8_t> after,std::span<const uint8_t> after_stencil,const std::array<uint32_t,4> &rect,
 bool depth_write,uint8_t stencil_mask){
 const auto expected=DepthGeometry::make(g.width,g.height,g.shift);
 const size_t pixels=size_t(g.width)*g.height;
 if(!expected || expected->pitch!=g.pitch || expected->span!=g.span || tiled.size()!=g.span ||
    before.size()!=pixels*4 || after.size()!=pixels*4 || stencil.size()!=pixels || after_stencil.size()!=pixels ||
    !rect[2] || !rect[3] || rect[0]>=g.width || rect[1]>=g.height || rect[2]>g.width-rect[0] || rect[3]>g.height-rect[1])return {};
 if(std::memcmp(before.data(),after.data(),before.size()) || std::memcmp(stencil.data(),after_stencil.data(),stencil.size()))
  return native_depth_readback(g,tiled,before,stencil,after,after_stencil,rect,depth_write,stencil_mask);
 for(uint32_t y=0;y<g.height;++y){
  const auto row=native_gob_row(y,g.pitch,g.shift);const auto base=size_t(y)*g.width;
  for(uint32_t x=0;x<g.width;x+=4){
   const auto offset=row+native_gob_x(x*4,g.shift);const auto n=std::min(4u,g.width-x);const auto i=base+x;
   if(offset>tiled.size() || n*4>tiled.size()-offset)return {};
#if defined(__aarch64__)
   if(n==4){
    const auto z=vreinterpretq_u32_u8(vld1q_u8(before.data()+i*4));
    const uint32_t st[4]{stencil[i],stencil[i+1],stencil[i+2],stencil[i+3]};
    const auto packed=vorrq_u32(vshlq_n_u32(z,8),vld1q_u32(st));
    const auto actual=vreinterpretq_u32_u8(vld1q_u8(tiled.data()+offset));
    if(vminvq_u32(vceqq_u32(packed,actual))!=UINT32_MAX)return {};
    continue;
   }
#endif
   for(uint32_t j=0;j<n;++j)if(native_word(tiled.data()+offset+j*4)!=((native_word(before.data()+4*(i+j))<<8)|stencil[i+j]))return {};
  }
 }
 return DepthReadback{{tiled.begin(),tiled.end()},0};
}
} // namespace ns4::nce
