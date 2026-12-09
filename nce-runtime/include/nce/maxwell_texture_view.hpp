#pragma once

#include "nce/vulkan_draw.hpp"
#include <bit>

namespace ns4::nce {

enum class MaxwellSampleAspect { Color, Z24Depth, S8Stencil };

struct MaxwellTextureView {
  VulkanTextureView view;
  uint8_t block_bytes=0;
  MaxwellSampleAspect aspect=MaxwellSampleAspect::Color;
};

// Ryubing Image/FormatTable.cs, TextureDescriptor.cs e TextureComponent.cs.
// Formato/componente de armazenamento e seleção de canais são independentes.
constexpr std::optional<MaxwellTextureView> maxwell_sampled_texture_view(uint32_t word) noexcept {
  VulkanTextureView view;
  const auto format=word&0x8007ffffu;
  // Ryujinx FormatTable: Z24S8 R=UINT (stencil), G=UNORM (depth).
  // O perfil focal lê o aspecto replicado em RGB; não reinterpretar os 32 bits.
  if(format==0x24a29 || format==0x48a29) {
    const auto channel=(word>>19)&7;
    if((channel!=2 && channel!=3) || ((word>>22)&7)!=channel ||
       ((word>>25)&7)!=channel || ((word>>28)&7)!=7)return {};
    view.format=channel==3?VulkanTextureFormat::R32Float:VulkanTextureFormat::R32Uint;
    view.components={VulkanTextureComponent::Identity,VulkanTextureComponent::Red,
                     VulkanTextureComponent::Red,VulkanTextureComponent::One};
    return MaxwellTextureView{view,0,channel==3?MaxwellSampleAspect::Z24Depth:MaxwellSampleAspect::S8Stencil};
  }
  switch(format) {
    case 0x24908: case 0x24924: case 0x24926: break; // A8B8G8R8, BC1 e BC3 UNORM.
    case 0x24915: view.format=VulkanTextureFormat::Rgb565;break; // B5G6R5 UNORM.
    case 0x2491d: view.format=VulkanTextureFormat::R8;break; // R8 UNORM, inclusive swizzle R→A.
    case 0x7ff8c: view.format=VulkanTextureFormat::Rg16Float;break; // R16G16 FLOAT (Maxwell TIC).
    case 0x7ff8f: view.format=VulkanTextureFormat::R32Float;break;
    case 0x4920f: view.format=VulkanTextureFormat::R32Uint;break;
    default:return {};
  }
  using C=VulkanTextureComponent;
  constexpr std::array swizzle{C::Zero,C::Identity,C::Red,C::Green,C::Blue,C::Alpha,C::One,C::One};
  constexpr std::array identity{C::Red,C::Green,C::Blue,C::Alpha};
  for(unsigned i=0;i<4;++i) {
    const uint32_t selector=(word>>(19+3*i))&7;
    if(selector==1)return {}; // Código reservado, sem fallback.
    if(swizzle[selector]!=identity[i])view.components[i]=swizzle[selector];
  }
  return MaxwellTextureView{view,uint8_t(format==0x24924?8:format==0x24926?16:0)};
}
// Z24S8 canônico do journal: high24=depth, low8=stencil. UNORM convertido
// para binary32; double evita arredondamento intermediário antes de float.
constexpr uint32_t maxwell_z24_sample_word(uint32_t packed,MaxwellSampleAspect aspect) noexcept {
  return aspect==MaxwellSampleAspect::Z24Depth?
      std::bit_cast<uint32_t>(static_cast<float>(double(packed>>8)/16777215.0)):
      aspect==MaxwellSampleAspect::S8Stencil?(packed&255u):packed;
}
inline bool maxwell_materialize_sample_aspect(std::span<uint8_t> linear,MaxwellSampleAspect aspect) noexcept {
  if(linear.size()%4)return false;
  if(aspect==MaxwellSampleAspect::Color)return true;
  for(size_t i=0;i<linear.size();i+=4) {
    uint32_t packed=0;
    for(unsigned j=0;j<4;++j)packed|=uint32_t(linear[i+j])<<(8*j);
    const auto sample=maxwell_z24_sample_word(packed,aspect);
    for(unsigned j=0;j<4;++j)linear[i+j]=uint8_t(sample>>(8*j));
  }
  return true;
}
// Ryubing SamplerDescriptor: filtros básicos em Word1. A seleção entre
// níveis (mipmap) é validada, com um único nível disponível nesta rota.
constexpr bool maxwell_single_mip_filters(uint32_t word,VulkanTextureView &view) noexcept {
  const auto mag=word&3,min=(word>>4)&3,mip=(word>>6)&3;
  if(!mag || mag>2 || !min || min>2 || !mip)return false;
  view.nearest_min=min==1;
  view.nearest_mag=mag==1;
  return true;
}

// 2D sampled images consume U/V only. W is decoded separately and never
// participates in the address of a 2D, non-array view. Keep the historical
// restrictions for the remaining sampler bits (including compare/aniso).
constexpr bool maxwell_2d_clamp_sampler(uint32_t word,bool allow_clamp_w) noexcept {
  const auto w=(word>>6)&7u;
  return (word&0x70023fu)==0x12u && (w==0u || (allow_clamp_w && w==2u));
}
struct MaxwellMrtSampleDescriptor {
  MaxwellTextureView texture;
  uint32_t width,height,shift,pitch,rows;
  uint64_t address,span;
};
// A bounded, reusable decoder for the existing private float 2D MRT ABI.
// No fallback for array/cube, additional mip levels, integer sampling or
// comparison. Keep the existing geometry limits and texture formats.
constexpr std::optional<MaxwellMrtSampleDescriptor> maxwell_mrt_sample_descriptor(
    const std::array<uint32_t,8> &tic,const std::array<uint32_t,8> &tsc) noexcept {
  auto t=maxwell_sampled_texture_view(tic[0]);
  if(!t || t->view.format==VulkanTextureFormat::R32Uint ||
     !maxwell_single_mip_filters(tsc[1],t->view) || !maxwell_2d_clamp_sampler(tsc[0],true) ||
     (tsc[1]&0x0cu) || ((tic[2]>>21)&7)!=3 || tic[3]>>28 ||
     ((tic[4]>>22)&0x1f)!=2 || (tic[7]&0xffu) || (tic[3]&0x1dc7u) ||
     (tic[5]&0xbfff0000u)!=0x80000000u)return {};
  if(t->aspect!=MaxwellSampleAspect::Color &&
     (tsc[0]!=0x26012 || tsc[1]!=0x351 || tsc[2]!=0xf00000 ||
      !t->view.nearest_min || !t->view.nearest_mag))return {};
  const uint32_t w=(tic[4]&0xffff)+1,h=(tic[5]&0xffff)+1;
  uint32_t shift=(tic[3]>>3)&7;
  if(shift>5 || w>4096 || h>4096 || uint64_t(w)*h>0x200000)return {};
  const uint32_t rows=t->block_bytes?(h+3)/4:h;
  const uint32_t pitch=((t->block_bytes?((w+3)/4)*t->block_bytes:w*t->view.texel_bytes())+63)&~63u;
  while(shift && rows<=(4u<<shift))--shift;
  const uint32_t alignment=8u<<shift;
  const uint64_t span=uint64_t(pitch)*((rows+alignment-1)&~(alignment-1));
  if(span>0x800000)return {};
  return MaxwellMrtSampleDescriptor{*t,w,h,shift,pitch,rows,
      (uint64_t(tic[2]&0xffff)<<32)|tic[1],span};
}

} // namespace ns4::nce
