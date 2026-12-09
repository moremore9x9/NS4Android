#pragma once

#include <array>
#include <cstdint>
#include <span>

namespace ns4::nce {

// Paleta UNORM de BCnDecoder no Ryubing (MIT), compartilhada por BC1 e BC3.
inline std::array<uint8_t,64> decode_bc_color_block(std::span<const uint8_t,8> block,bool four_colors) {
  const std::array endpoints{unsigned(block[0])|(unsigned(block[1])<<8),
                             unsigned(block[2])|(unsigned(block[3])<<8)};
  const bool transparent=!four_colors && endpoints[0]<=endpoints[1];
  std::array<std::array<unsigned,3>,4> rgb{};
  for(unsigned i=0;i<2;++i) {
    const unsigned word=endpoints[i];
    const unsigned r=word>>11,g=(word>>5)&63,b=word&31;
    rgb[i]={(r<<3)|(r>>2),(g<<2)|(g>>4),(b<<3)|(b>>2)};
  }
  for(unsigned c=0;c<3;++c) {
    rgb[2][c]=transparent?(rgb[0][c]+rgb[1][c])/2:(2*rgb[0][c]+rgb[1][c])/3;
    if(!transparent)rgb[3][c]=(rgb[0][c]+2*rgb[1][c])/3;
  }
  std::array<uint8_t,64> pixels{};
  for(unsigned i=0;i<16;++i) {
    const auto index=(block[4+i/4]>>(2*(i%4)))&3;
    const auto &color=rgb[index];
    for(unsigned c=0;c<3;++c)pixels[4*i+c]=uint8_t(color[c]);
    pixels[4*i+3]=transparent && index==3?0:255;
  }
  return pixels;
}

inline std::array<uint8_t,64> decode_bc3_block(std::span<const uint8_t,16> block) {
  std::array<unsigned,8> alpha{block[0],block[1]};
  const unsigned divisor=alpha[0]>alpha[1]?7:5;
  for(unsigned i=1;i<divisor;++i)
    alpha[i+1]=((divisor-i)*alpha[0]+i*alpha[1])/divisor;
  if(divisor==5)alpha[7]=255;
  uint64_t alpha_indices=0;
  for(unsigned i=0;i<6;++i)alpha_indices|=uint64_t(block[2+i])<<(8*i);
  auto pixels=decode_bc_color_block(block.last<8>(),true);
  for(unsigned i=0;i<16;++i)pixels[4*i+3]=uint8_t(alpha[(alpha_indices>>(3*i))&7]);
  return pixels;
}

} // namespace ns4::nce
