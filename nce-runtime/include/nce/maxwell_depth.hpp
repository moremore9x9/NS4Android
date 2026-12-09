#pragma once
#include <array>
#include <bit>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>
#include <cstddef>
#include <cstring>
#include <algorithm>
#include <cmath>

namespace ns4::nce {
// B197 SET_DEPTH_TEST_FUNC: D3D and GL encodings. switch2pc gpu_draw.c (MIT).
// Vulkan compare order: NEVER, LESS, EQUAL, LE, GREATER, NE, GE, ALWAYS.
constexpr std::optional<uint32_t> maxwell_depth_compare(uint32_t value) noexcept {
  if(value>=1 && value<=8)return value-1;
  if(value>=0x200 && value<=0x207)return value-0x200;
  return {};
}
// switch2pc (MIT), gpu_draw.c::bind_depth/raster_triangle, and P5R
// nvn_pipeline.cpp: depth test/write depend on an actual attachment.
// This is effective draw state, never a mutation of Maxwell registers.
// The current no-Zeta profile remains restricted to stencil disabled.
struct MaxwellEffectiveDepth {
  uint32_t compare;
  bool write;
};
constexpr std::optional<MaxwellEffectiveDepth> maxwell_effective_depth(
    uint32_t zeta_select,uint32_t compare,bool write,bool stencil) noexcept {
  if(zeta_select>1 || compare>7 || (!zeta_select && stencil))return {};
  return MaxwellEffectiveDepth{zeta_select?compare:7u,zeta_select && write};
}
// clb197 usa os valores D3D 1..8 ou as constantes OpenGL. A ordem do
// resultado é a de VkStencilOp (KEEP, ZERO, REPLACE, CLAMP, INVERT, WRAP).
constexpr std::optional<uint32_t> maxwell_stencil_op(uint32_t value) noexcept {
  if(value>=1 && value<=8)return value-1;
  switch(value) {
    case 0x1e00:return 0;
    case 0:return 1;
    case 0x1e01:return 2;
    case 0x1e02:return 3;
    case 0x1e03:return 4;
    case 0x150a:return 5;
    case 0x8507:return 6;
    case 0x8508:return 7;
    default:return {};
  }
}
// NVIDIA clb197.h: SET_ZCULL_DIR_FORMAT (0x0dbc / 0x36f).
// deko3d engine_3d.def calls this ZcullClearDepth; its bool naming is
// narrower than the documented enumerations. The NS4 canonical model
// (11AB) has no physical hierarchical ZCull rejection: configuration is
// persistent state, NOT a clear of depth/stencil pixels or metadata.
constexpr bool maxwell_zcull_config_register(uint32_t method) noexcept {
  return method==0x36a || method==0x36e || method==0x36f || (method>=0x1fa && method<=0x1fd) || method==0xbe || method==0xbf || method==0xdb || method==0xdc;
}
constexpr bool maxwell_zcull_config_valid(uint32_t method,uint32_t value) noexcept {
  switch(method) {
    case 0x1fa: case 0x1fc: return value<=0xff;
    case 0x1fb: case 0x1fd: return true;
    case 0xbe: return !(value&0xf0000000u) && ((value>>24)<=12 || (value>>24)==15);
    case 0xbf: return value<=1;
    case 0xdb: return !(value&~0xff1u);
    case 0xdc: return !(value&~0x71u) && ((value>>4)&7)<=3;
    case 0x36a: return !(value&~0x31u); // SET_ZCULL_SERIALIZATION: enable + applied.
    case 0x36e: return value<=1;       // SET_ZT_MARK: IEEE_CLEAN.
    case 0x36f: return (value&0xffffu)<=1 && (value>>16)<=3; // ZDIR + ZFORMAT.
    default: return false;
  }
}
// Only observed neutral startup state; the draw consumer remains restricted.
constexpr bool maxwell_startup_state_register(uint32_t m) noexcept {
  if((m>=0xc9 && m<=0xce) || (m>=0x5c0 && m<=0x5df))return true;
  switch(m){
    case 0x81: case 0x287: case 0x36d: case 0x373: case 0x3e4: case 0x3ee:
    case 0x3f5: case 0x44e: case 0x44f: case 0x47c: case 0x4b5: case 0x4c4:
    case 0x4c5: case 0x4ea: case 0x4ec: case 0x4ed: case 0x55c: case 0x56e:
    case 0x596: case 0x59b: case 0x5a0: case 0x5a2: case 0x5a3: case 0x5e7: case 0x650: case 0x980:return true;
    default:return false;
  }
}
constexpr bool maxwell_startup_state_valid(uint32_t m,uint32_t v) noexcept {
  if(m>=0xc9 && m<=0xce)return v==0x3f800000;
  if(m>=0x5c0 && m<=0x5df)return v==0xffffffff;
  switch(m){
    case 0x81:return v<=19 || v==31;
    case 0x373:return v==3;
    case 0x3ee:return v==0 || v==2 || v==4 || v==5 || v==6;
    case 0x44e:return v<=1;
    case 0x4b5:return v==0x1d01;
    case 0x4c5:return v==0x207;
    case 0x4ec: case 0x4ed:return v==0x3f800000;
    case 0x5a0:return v==0xffff00;
    case 0x980:return v==1;
    default:return maxwell_startup_state_register(m) && v==0;
  }
}
// B197 SET_ZT_SIZE_C: array size one (bit 16) or third dimension one.
// Both have one slice when the third dimension is one and layer offset zero.
constexpr bool maxwell_single_zeta_layer(uint32_t size_c,uint32_t layer) noexcept {
  return (size_c==1 || size_c==0x10001) && layer==0;
}
// CT_SELECT maps output positions to physical targets. Only an authenticated
// full RGBA output at target zero is implemented, not arbitrary MRT shaders.
constexpr bool maxwell_single_output(uint32_t selection,uint32_t omap) noexcept {
  const auto count=selection&15u;
  if(!count || count>8 || (selection>>28) || omap!=0xfu)return false;
  if(count==1)return true; // Historical single-target routing.
  if(((selection>>4)&7)!=0)return false;
  for(uint32_t i=1;i<count;++i)if(((selection>>(4+3*i))&7)==0)return false;
  return true;
}
// Map full RGBA output n to physical CT index n's selected slot. No
// sparse/partial SPH outputs, aliasing targets, or out-of-range selectors.
constexpr std::optional<std::array<uint32_t,2>> maxwell_two_outputs(uint32_t selection,uint32_t omap) noexcept {
  const auto count=selection&15u;
  if(count<2 || count>8 || selection>>28 || omap!=0xffu)return {};
  const auto a=(selection>>4)&7u,b=(selection>>7)&7u;
  if(a==b)return {};
  return std::array<uint32_t,2>{a,b};
}
// NVB197_SET_CT_WRITE: um bit de habilitação a cada nibble.
constexpr std::optional<uint32_t> maxwell_color_write_mask(uint32_t state) noexcept {
  if(state&~0x1111u)return std::nullopt;
  return (state&1u)|((state>>3)&2u)|((state>>6)&4u)|((state>>9)&8u);
}
// The attachment format (B197 ZT_FORMAT=0x14), not the GMMU kind,
// selects the canonical Z24S8 texel interpretation. switch2pc (MIT),
// gpu_draw.c::bind_depth/depth_read/depth_write, uses format + geometry.
// libnx NvKind_C32_2CRA=0xdb: observed already in 11AA (NVMap26 Z24S8),
// 11AB canonical DB->FE model, and again at draw 8131.
// Accept it only in the validated Z24S8 block-linear profile; no physical
// Tegra compression tags are generated or decoded by this software journal.
constexpr bool maxwell_z24s8_kind(uint8_t kind) noexcept {
  return kind==0x46 || kind==0x47 || kind==0x4c || kind==0x51 || kind==0x56 || kind==0xdb || kind==0xfe;
}
// Same GOB formula as the existing VI/color path (switch2pc, MIT).
constexpr uint64_t maxwell_gob_offset(uint32_t x,uint32_t y,uint32_t pitch,uint32_t block_height) noexcept {
  return ((uint64_t(y/8/block_height)*(pitch/64)+x/64)*block_height+
          (y/8)%block_height)*512+
         (x%64)/32*256+(y%8)/2*64+(x%32)/16*32+(y%2)*16+x%16;
}
// Perfil do clear RG16F. Admite zero e valores binários16 normais exatos.
constexpr std::optional<uint16_t> maxwell_exact_half(uint32_t raw) noexcept {
  const uint32_t sign=(raw>>16)&0x8000;
  if(!(raw&0x7fffffffu))return uint16_t(sign);
  const uint32_t exponent=(raw>>23)&0xff;
  if(exponent<113 || exponent>142 || (raw&0x1fff))return {};
  return uint16_t(sign|((exponent-112)<<10)|((raw>>13)&0x3ff));
}
inline bool maxwell_detile_texels(std::span<const uint8_t> tiled,std::span<uint8_t> linear,
                                uint32_t width,uint32_t height,uint32_t pitch,uint32_t shift,
                                uint32_t texel_bytes=4) {
  if(!width || !height || width>4096 || height>4096 || shift>5 ||
     (texel_bytes!=1 && texel_bytes!=2 && texel_bytes!=4) || pitch<width*texel_bytes || pitch%64 ||
     linear.size()!=uint64_t(width)*height*texel_bytes)return false;
  const uint32_t row=width*texel_bytes,height_gobs=1u<<shift;
  // A fórmula GOB é monótona para cada coordenada isolada. O último byte
  // inclui o grupo final completo, inclusive quando a largura não é múltiplo de quatro pixels.
  if(maxwell_gob_offset(row-1,height-1,pitch,height_gobs)>=tiled.size())return false;
  const uint32_t complete=row&~15u;
  for(uint32_t y=0;y<height;++y) {
    auto *output=linear.data()+size_t(y)*row;
    for(uint32_t x=0;x<complete;x+=16)
      std::memcpy(output+x,tiled.data()+maxwell_gob_offset(x,y,pitch,height_gobs),16);
    if(complete!=row)
      std::memcpy(output+complete,tiled.data()+maxwell_gob_offset(complete,y,pitch,height_gobs),row-complete);
  }
  return true;
}
struct DepthGeometry {
  uint32_t width,height,shift,pitch,span;
  static constexpr std::optional<DepthGeometry> make(uint32_t w,uint32_t h,uint32_t shift) noexcept {
    if(!w || !h || w>4096 || h>4096 || shift>5)return {};
    const uint32_t pitch=(w*4+63)&~63u, rows=8u<<shift;
    const uint64_t span=uint64_t(pitch)*((h+rows-1)&~(rows-1));
    if(span>0x800000)return {};
    return DepthGeometry{w,h,shift,pitch,uint32_t(span)};
  }
};
struct DepthReadback {std::vector<uint8_t> bytes;uint32_t changed_pixels=0;};
inline uint32_t maxwell_depth_word(const uint8_t *bytes) noexcept {
  if constexpr(std::endian::native==std::endian::little) {
    uint32_t word;
    std::memcpy(&word,bytes,sizeof(word));
    return word;
  }
  return uint32_t(bytes[0])|(uint32_t(bytes[1])<<8)|(uint32_t(bytes[2])<<16)|(uint32_t(bytes[3])<<24);
}
inline void maxwell_store_depth_word(uint8_t *bytes,uint32_t word) noexcept {
  if constexpr(std::endian::native==std::endian::little)std::memcpy(bytes,&word,sizeof(word));
  else for(unsigned b=0;b<4;++b)bytes[b]=uint8_t(word>>(8*b));
}
// switch2pc gpu_draw.c::depth_quantize / gpu_clear_depth_stencil (MIT).
// Unlike a backing-wide fill, only visible texels of the selected rectangle
// change. Stencil write mask comes from B197 SET_STENCIL_MASK, not FUNC_MASK.
inline std::optional<uint32_t> quantize_z24(float depth) noexcept {
  if(!std::isfinite(depth))return {};
  return uint32_t(double(std::clamp(depth,0.0f,1.0f))*16777215.0+0.5);
}
inline std::optional<DepthReadback> stage_depth_clear(const DepthGeometry &g,
    std::span<const uint8_t> tiled,const std::array<uint32_t,4> &rect,
    std::optional<uint32_t> depth,uint8_t stencil,uint8_t stencil_mask) {
  const auto geometry=DepthGeometry::make(g.width,g.height,g.shift);
  if(!geometry || geometry->pitch!=g.pitch || geometry->span!=g.span || tiled.size()!=g.span ||
     (depth && *depth>0xffffffu) || rect[0]>g.width || rect[1]>g.height ||
     rect[2]>g.width-rect[0] || rect[3]>g.height-rect[1])return {};
  DepthReadback result{{tiled.begin(),tiled.end()},0};
  const uint32_t mask=(depth?0xffffff00u:0u)|stencil_mask;
  const uint32_t replacement=((depth.value_or(0)<<8)|stencil)&mask;
  const uint32_t end_x=rect[0]+rect[2];
  for(uint32_t y=rect[1];y<rect[1]+rect[3];++y)for(uint32_t x=rect[0];x<end_x;) {
    // Quatro texels do mesmo setor GOB são contíguos.
    auto at=maxwell_gob_offset(x*4,y,g.pitch,1u<<g.shift);
    const uint32_t end=std::min(end_x,(x|3u)+1);
    if(at+(end-x)*4>tiled.size())return {};
    for(;x<end;++x,at+=4) {
      const auto old=maxwell_depth_word(tiled.data()+at);
      const auto value=(old&~mask)|replacement;
      if(old==value)continue;
      maxwell_store_depth_word(result.bytes.data()+at,value);
      ++result.changed_pixels;
    }
  }
  return result;
}

// Vulkan X8_D24_UNORM_PACK32 -> canonical Maxwell Z24S8: depth is high24,
// stencil low8. Preserve unwritable bits, GOB padding and texels outside scissor.
// Validation and retile are private; a failed readback cannot mutate guest RAM.
inline std::optional<DepthReadback> stage_depth_readback(const DepthGeometry &g,
    std::span<const uint8_t> tiled,std::span<const uint8_t> before,
    std::span<const uint8_t> stencil,std::span<const uint8_t> after,
    std::span<const uint8_t> after_stencil,const std::array<uint32_t,4> &rect,
    bool depth_write=true,uint8_t stencil_write_mask=0) {
  const auto geometry=DepthGeometry::make(g.width,g.height,g.shift);
  if(!geometry || g.pitch!=geometry->pitch || g.span!=geometry->span || tiled.size()!=g.span)return {};
  const size_t pixels=size_t(g.width)*g.height;
  if(before.size()!=pixels*4 || after.size()!=pixels*4 || stencil.size()!=pixels || after_stencil.size()!=pixels ||
     !rect[2] || !rect[3] || rect[0]>=g.width || rect[1]>=g.height ||
     rect[2]>g.width-rect[0] || rect[3]>g.height-rect[1])return {};
  DepthReadback out{{tiled.begin(),tiled.end()},0};
  for(uint32_t y=0;y<g.height;++y)for(uint32_t sector=0;sector<g.width;sector+=4) {
    auto at=maxwell_gob_offset(sector*4,y,g.pitch,1u<<g.shift);
    const uint32_t end=std::min(g.width,sector+4);
    if(at+(end-sector)*4>tiled.size())return {};
    size_t i=size_t(y)*g.width+sector;
    for(uint32_t x=sector;x<end;++x,++i,at+=4) {
      if((after_stencil[i]^stencil[i])&~stencil_write_mask)return {};
      const auto old=maxwell_depth_word(before.data()+i*4)&0xffffffu;
      const auto now=maxwell_depth_word(after.data()+i*4)&0xffffffu;
      if(maxwell_depth_word(tiled.data()+at)!=((old<<8)|stencil[i]))return {};
      if(now!=old && !depth_write)return {};
      if(now==old && after_stencil[i]==stencil[i])continue;
      if(x<rect[0] || y<rect[1] || x>=rect[0]+rect[2] || y>=rect[1]+rect[3])return {};
      maxwell_store_depth_word(out.bytes.data()+at,(now<<8)|after_stencil[i]);
      ++out.changed_pixels;
    }
  }
  return out;
}
} // namespace ns4::nce
