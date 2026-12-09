#pragma once
#include <span>
#include <cstdint>
#include <bit>
#include <cmath>
#include <algorithm>
#include <limits>
namespace ns4::nce {
// Os índices do atlas são trunc(fma(seletor UNORM, escala, offset)).
inline bool atlas_dynamic_range(std::span<const uint8_t> cb1,size_t cb2_size,size_t words,
                                float selector_low=0.0f,float selector_high=1.0f) {
  if((words!=5 && words!=7)||cb1.size()!=words*4||!cb2_size||cb2_size>0x10000||cb2_size%4)return false;
  auto val=[&](size_t i){uint32_t w=0;for(unsigned j=0;j<4;++j)w|=uint32_t(cb1[4*i+j])<<(8*j);return std::bit_cast<float>(w);};
  const auto scale=val(0);
  if(!std::isfinite(scale))return false;
  for(size_t i=1;i<words;++i){
    const auto offset=val(i);
    const auto start=std::fma(selector_low,scale,offset),end=std::fma(selector_high,scale,offset);
    if(!std::isfinite(start)||!std::isfinite(end))return false;
    // GLSL Fma admite a precisão de FMul/FAdd. Cobrir ambos os
    // arredondamentos, inclusive quando escala e offset se cancelam.
    const double slack=2.0*std::numeric_limits<float>::epsilon()*
                       (std::abs(double(scale))+std::abs(double(offset)));
    const auto low=double(std::min(start,end))-slack,high=double(std::max(start,end))+slack;
    if(low<=-1 || high>=4096 || uint64_t(std::max(0.0,high))*16+64>cb2_size)return false;
  }
  return true;
}

// Perfil Atlas2 certificado: stride 8, location 1 RGBA8_UNORM em +4.
// O shader usa z (+6) e os índices u16 do draw, sem base vertex.
inline bool atlas2_indexed_range(std::span<const uint8_t> cb1,size_t cb2_size,
                                 std::span<const uint8_t> vertices,std::span<const uint8_t> indices) {
  if(indices.empty() || indices.size()%2 || vertices.size()%8)return false;
  uint8_t low=255,high=0;
  for(size_t i=0;i<indices.size();i+=2) {
    const size_t vertex=unsigned(indices[i])|(unsigned(indices[i+1])<<8);
    if(vertex>=vertices.size()/8)return false;
    const auto selector=vertices[vertex*8+6];
    low=std::min(low,selector);
    high=std::max(high,selector);
  }
  // A conversão UNORM pode arredondar para qualquer float adjacente.
  return atlas_dynamic_range(cb1,cb2_size,7,
                             std::nextafter(float(low)/255.0f,0.0f),
                             std::nextafter(float(high)/255.0f,1.0f));
}
} // namespace ns4::nce
