#include "nce/maxwell_depth.hpp"
#include <cassert>
#include <cstdio>
#include <limits>
using namespace ns4::nce;
namespace {
void put(std::vector<uint8_t>& b,size_t i,uint32_t v) {
  for(unsigned n=0;n<4;++n)b.at(i+n)=uint8_t(v>>(8*n));
}
}
int main() {
  for(uint32_t shift:{0u,1u,4u,5u})for(uint32_t texel_bytes:{1u,2u,4u}) {
    constexpr uint32_t width=21,height=19;
    const uint32_t stride=width*texel_bytes,pitch=(stride+63)&~63u,rows=8u<<shift;
    std::vector<uint8_t> tiled(pitch*((height+rows-1)&~(rows-1))),visible(stride*height),expected=visible;
    for(size_t i=0;i<tiled.size();++i)tiled[i]=uint8_t((i^(i>>8))*37);
    for(uint32_t y=0;y<height;++y)for(uint32_t x=0;x<stride;++x)
      expected[size_t(y)*stride+x]=tiled[maxwell_gob_offset(x,y,pitch,1u<<shift)];
    assert(maxwell_detile_texels(tiled,visible,width,height,pitch,shift,texel_bytes));
    assert(visible==expected);
    const auto last=maxwell_gob_offset(stride-1,height-1,pitch,1u<<shift);
    std::fill(visible.begin(),visible.end(),0x51);
    assert(!maxwell_detile_texels(std::span(tiled).first(last),visible,width,height,pitch,shift,texel_bytes));
    assert(std::all_of(visible.begin(),visible.end(),[](auto v){return v==0x51;}));
  }
  for(uint32_t i=0;i<8;++i) {
    assert(maxwell_depth_compare(i+1)==i);
    assert(maxwell_depth_compare(i+0x200)==i);
  }
  assert(!maxwell_depth_compare(0) && !maxwell_depth_compare(9));
  // 1Y v3, quinto END: ZT_SELECT=0, DEPTH_TEST=1, WRITE=1, FUNC=4.
  // The effective Vulkan input has no depth attachment; the raw state is
  // preserved for the next draw that re-enables Zeta.
  for(uint32_t cmp=0;cmp<8;++cmp)for(bool write:{false,true}) {
    const auto off=maxwell_effective_depth(0,cmp,write,false);
    assert(off && off->compare==7 && !off->write);
    const auto on=maxwell_effective_depth(1,cmp,write,false);
    assert(on && on->compare==cmp && on->write==write);
    const auto stencil=maxwell_effective_depth(1,cmp,write,true);
    assert(stencil && stencil->compare==cmp && stencil->write==write);
    assert(!maxwell_effective_depth(0,cmp,write,true));
  }
  assert(!maxwell_effective_depth(2,3,true,false));
  assert(!maxwell_effective_depth(0,8,true,false));
  // Captured packet 8134: 0x36f, value 0x00010000. All eight documented
  // direction/format combinations, and rejection of reserved values.
  assert(maxwell_zcull_config_valid(0x36f,0x10000));
  for(uint32_t format=0;format<4;++format)for(uint32_t dir=0;dir<2;++dir)
    assert(maxwell_zcull_config_valid(0x36f,(format<<16)|dir));
  for(uint32_t bit=0;bit<32;++bit)if(bit!=0 && bit!=16 && bit!=17)
    assert(!maxwell_zcull_config_valid(0x36f,1u<<bit));
  for(uint32_t v=0;v<256;++v) {
    assert(maxwell_zcull_config_valid(0x36a,v)==((v&~0x31u)==0));
    assert(maxwell_zcull_config_valid(0x36e,v)==(v<=1));
  }
  for(uint32_t m:{0x36au,0x36eu,0x36fu})assert(maxwell_zcull_config_register(m));
  for(uint32_t m:{0x364u,0x368u,0x4b2u,0x519u,0x540u,0x674u}) {
    assert(!maxwell_zcull_config_register(m));
    assert(!maxwell_zcull_config_valid(m,0));
  }

  assert(maxwell_single_zeta_layer(1,0) && maxwell_single_zeta_layer(0x10001,0));
  assert(!maxwell_single_zeta_layer(0x10002,0) && !maxwell_single_zeta_layer(1,1));
  assert(maxwell_zcull_config_valid(0x1fa,5) && !maxwell_zcull_config_valid(0x1fa,0x100));
  assert(maxwell_zcull_config_valid(0xbe,0x0800b000) && !maxwell_zcull_config_valid(0xbe,0x0e00b000));
  assert(maxwell_startup_state_valid(0x3ee,0) && maxwell_startup_state_valid(0x3ee,5));
  assert(!maxwell_startup_state_valid(0x3ee,1) && !maxwell_startup_state_valid(0x56e,1));
  assert(maxwell_single_output(0xfac6888,0xf));
  assert(maxwell_single_output(1,0xf));
  assert(!maxwell_single_output(0xfac6888,0xff));
  assert(!maxwell_single_output(8,0xf));
  assert(!maxwell_single_output(9,0xf));
  assert(!maxwell_single_output(0xfac6898,0xf));
  // Original draw 8131 uses C32_2CRA in the GMMU and Z24S8 in ZT_FORMAT.
  // Keep other unobserved kinds (including MSAA and linear) fail-closed.
  for(unsigned kind=0;kind<256;++kind) {
    const bool expected=kind==0x46 || kind==0x47 || kind==0x4c ||
                        kind==0x51 || kind==0x56 || kind==0xdb || kind==0xfe;
    assert(maxwell_z24s8_kind(uint8_t(kind))==expected);
  }
  assert(!DepthGeometry::make(0,630,4) && !DepthGeometry::make(4096,4096,4));
  const auto g=*DepthGeometry::make(1120,630,4);
  assert(g.pitch==4480 && g.span==2867200);
  const size_t pixels=size_t(g.width)*g.height;
  std::vector<uint8_t> tiled(g.span,0xa5),before(pixels*4),stencil(pixels);
  for(uint32_t y=0;y<g.height;++y)for(uint32_t x=0;x<g.width;++x) {
    const size_t i=size_t(y)*g.width+x;
    const uint32_t z=uint32_t(i*13)&0xffffff;
    stencil[i]=uint8_t(i);
    put(before,i*4,z);
    put(tiled,maxwell_gob_offset(x*4,y,g.pitch,1u<<g.shift),(z<<8)|stencil[i]);
  }
  const std::array<uint32_t,4> rect{17,29,600,400};
  const size_t i=29*g.width+17,j=428*g.width+616;
  auto after=before,expected=tiled;
  put(after,i*4,0xfaabcdef); // high 8 bits not defined by depth-only Vulkan copies.
  put(after,j*4,0x00812345);
  put(expected,maxwell_gob_offset(17*4,29,g.pitch,16),(0xabcdefu<<8)|stencil[i]);
  put(expected,maxwell_gob_offset(616*4,428,g.pitch,16),(0x812345u<<8)|stencil[j]);
  const auto result=stage_depth_readback(g,tiled,before,stencil,after,stencil,rect);
  assert(result && result->changed_pixels==2 && result->bytes==expected);
  const auto unchanged=stage_depth_readback(g,tiled,before,stencil,before,stencil,rect);
  assert(unchanged && !unchanged->changed_pixels && unchanged->bytes==tiled);
  auto invalid=after;put(invalid,0,1);
  assert(!stage_depth_readback(g,tiled,before,stencil,invalid,stencil,rect));
  auto wrong_stencil=stencil;wrong_stencil[i]^=1;
  assert(!stage_depth_readback(g,tiled,before,stencil,after,wrong_stencil,rect));
  assert(maxwell_stencil_op(1)==0 && maxwell_stencil_op(7)==6 &&
         maxwell_stencil_op(0x8507)==6 && !maxwell_stencil_op(9));
  auto stencil_expected=tiled;
  stencil_expected[maxwell_gob_offset(17*4,29,g.pitch,16)]^=1;
  const auto stencil_only=stage_depth_readback(g,tiled,before,stencil,before,wrong_stencil,rect,false,1);
  assert(stencil_only && stencil_only->changed_pixels==1 && stencil_only->bytes==stencil_expected);
  assert(!stage_depth_readback(g,tiled,before,stencil,after,wrong_stencil,rect,false,1));
  assert(!stage_depth_readback(g,tiled,before,stencil,before,wrong_stencil,rect,false,2));
  wrong_stencil[0]^=1;
  assert(!stage_depth_readback(g,tiled,before,stencil,before,wrong_stencil,rect,false,1));
  auto wrong_backing=tiled;wrong_backing[0]^=1;
  assert(!stage_depth_readback(g,wrong_backing,before,stencil,after,stencil,rect));
  auto bad_geometry=g;bad_geometry.pitch+=64;
  assert(!stage_depth_readback(bad_geometry,tiled,before,stencil,after,stencil,rect));
  assert(!stage_depth_readback(g,tiled,before,stencil,std::span(after).first(after.size()-1),stencil,rect));
  assert(!stage_depth_readback(g,tiled,before,stencil,after,stencil,{0,0,1121,630}));
  // Explicit Z/S clear, not CLEAR_ZCULL_REGION. Quantization at 1.0 must
  // not overflow into stencil, and padding remains untouched.
  assert(quantize_z24(0.0f)==0 && quantize_z24(1.0f)==0xffffffu);
  assert(quantize_z24(0.5f)==0x800000u && quantize_z24(-1.0f)==0 && quantize_z24(2.0f)==0xffffffu);
  assert(!quantize_z24(std::numeric_limits<float>::quiet_NaN()));
  const auto at=maxwell_gob_offset(17*4,29,g.pitch,16);
  const auto pixel=uint32_t(i*13)&0xffffffu;
  auto cleared=tiled;put(cleared,at,(0xffffffu<<8)|stencil[i]);
  const auto zonly=stage_depth_clear(g,tiled,{17,29,1,1},0xffffffu,0,0);
  assert(zonly && zonly->changed_pixels==1 && zonly->bytes==cleared);
  put(cleared,at,(pixel<<8)|((stencil[i]&0xf0u)|5u));
  const auto sonly=stage_depth_clear(g,tiled,{17,29,1,1},{},0xa5,0x0f);
  assert(sonly && sonly->bytes==cleared);
  const auto zs=stage_depth_clear(g,tiled,{17,29,1,1},0xffffffu,0x55,0xff);
  put(cleared,at,0xffffff55u);assert(zs && zs->bytes==cleared);
  assert(!stage_depth_clear(g,tiled,{0,0,1121,630},0,0,0xff));
  assert(!stage_depth_clear(g,tiled,{0,0,1,1},0x1000000,0,0xff));
  const auto noop=stage_depth_clear(g,tiled,{0,0,0,0},0,0,0xff);
  assert(noop && !noop->changed_pixels && noop->bytes==tiled);
  const auto tail=*DepthGeometry::make(19,9,1);
  const std::vector<uint8_t> padded(tail.span,0x5a);
  auto expected_tail=padded;
  for(uint32_t y=6;y<9;++y)for(uint32_t x=3;x<19;++x)
    put(expected_tail,maxwell_gob_offset(x*4,y,tail.pitch,2),0x5460785b);
  const auto across=stage_depth_clear(tail,padded,{3,6,16,3},0x546078u,0x0b,0x0f);
  assert(across && across->changed_pixels==48 && across->bytes==expected_tail);
  std::puts("maxwell_depth_contract PASS: real-size GOB, Z24S8, MRT route, rejected invalid readbacks");
}
