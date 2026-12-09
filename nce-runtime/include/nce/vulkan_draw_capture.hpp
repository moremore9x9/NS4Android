#pragma once
// Captura privada, sem endereços guest, para replay do MESMO perfil Vulkan.
#include "nce/vulkan_draw.hpp"
#include "nce/maxwell_textured_shader.hpp"
#include <bit>
#include <cmath>
#include <stdexcept>
#include <algorithm>
#include <string_view>

namespace ns4::nce {
inline constexpr size_t draw_capture_limit=64u*1024u*1024u;
inline bool capture_digest_valid(const std::string &s) {
  return s.size()==64 && std::all_of(s.begin(),s.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');});
}
inline std::vector<uint8_t> encode_draw_capture(const VulkanDrawInput &in) {
  std::vector<uint8_t> out{'N','S','4','D','R','A','W','1'};
  if(in.color_write_mask>15)throw std::runtime_error("draw color mask");
  if(in.additive_destination && in.profile!=VulkanDrawProfile::IndexedTextured)
    throw std::runtime_error("draw additive profile");
  if(in.profile==VulkanDrawProfile::MultiTextureMrt)out.back()='A';
  else if(!in.color2.empty() || in.color2_write_mask || in.color2_rg16f || in.extra_textures!=std::array<VulkanDrawInput::ExtraTexture,2>{})throw std::runtime_error("MRT payload without profile");
  else if(find_textured_shader(in.shader_windows_sha256[0],in.shader_windows_sha256[1])==&textured_1y_post || is_post_fixture(in.shader_windows_sha256[0],in.shader_windows_sha256[1]))out.back()='9';
  else if(in.triangle_strip || in.texture_views!=std::array<VulkanTextureView,2>{} || (in.profile==VulkanDrawProfile::TexturedCbuf3 && (in.texture2_width || in.texture2_height || !in.texture2.empty())))out.back()='9';
  else if(in.stencil_test)out.back()='6';
  else if(in.profile==VulkanDrawProfile::CompositedUi || in.color_source_one || in.alpha_source_one)out.back()='5';
  else if(in.profile==VulkanDrawProfile::IndexedTextured)out.back()=in.additive_destination?'4':'3';
  else if(in.color_write_mask!=15)out.back()='2';
  const auto put=[&](uint32_t n){for(unsigned i=0;i<4;++i)out.push_back(uint8_t(n>>(8*i)));};
  const auto bytes=[&](std::span<const uint8_t> b){
    if(out.size()>draw_capture_limit-4 || b.size()>draw_capture_limit-out.size()-4)throw std::runtime_error("draw capture cap");
    put(uint32_t(b.size()));out.insert(out.end(),b.begin(),b.end());
  };
  for(auto n:{uint32_t(in.profile),in.width,in.height,in.texture_width,in.texture_height,in.first,in.count,
              in.depth_width,in.depth_height,in.depth_compare,uint32_t(in.depth_write),in.vertex_stride})put(n);
  for(auto f:in.viewport){if(!std::isfinite(f))throw std::runtime_error("draw viewport");put(std::bit_cast<uint32_t>(f));}
  for(auto n:in.scissor)put(n);
  for(auto &s:in.shader_windows_sha256){if(!capture_digest_valid(s))throw std::runtime_error("draw shader digest");out.insert(out.end(),s.begin(),s.end());}
  if(in.vertex_attributes.size()>16)throw std::runtime_error("draw attributes");
  put(uint32_t(in.vertex_attributes.size()));
  for(auto &a:in.vertex_attributes){put(a.location);put(a.maxwell_format);put(a.offset);}
  for(auto *v:{&in.vertices,&in.vertex_constants,&in.fragment_constants,&in.texture,&in.color,&in.depth,&in.stencil})bytes(*v);
  if(out[7]!='1') {
    if(out.size()>draw_capture_limit-4)throw std::runtime_error("draw capture cap");
    put(in.color_write_mask);
  }
  if(out[7]>='3') {
    bytes(in.indices);
    bytes(in.vertex_constants2);
  }
  if(out[7]>='5') {
    put(uint32_t(in.color_source_one)|(uint32_t(in.alpha_source_one)<<1)|(uint32_t(in.additive_destination)<<2)|
        (uint32_t(in.triangle_strip)<<3));
    put(in.texture2_width);put(in.texture2_height);
    bytes(in.texture2);
  }
  if(out[7]>='9') {
    for(const auto &view:in.texture_views) {
      if(!view.valid())throw std::runtime_error("draw texture view");
      put(uint32_t(view.format));
      for(auto channel:view.components)put(uint32_t(channel));
      put(uint32_t(view.nearest_min)|(uint32_t(view.nearest_mag)<<1));
    }
    put(uint32_t(in.stencil_test.has_value()));
  }
  if(in.stencil_test) {
    put(uint32_t(in.stencil_test->clockwise));
    for(const auto &face:in.stencil_test->faces) {
      if(!face.valid())throw std::runtime_error("draw stencil state");
      for(auto value:{face.fail,face.pass,face.depth_fail,face.compare,face.compare_mask,face.write_mask,face.reference})
        put(value);
    }
  }
  if(out[7]=='A') {
    if(in.color2_write_mask>15 || in.color2.size()!=in.color.size())throw std::runtime_error("MRT capture geometry");
    put(in.color2_write_mask);put(in.color2_rg16f);bytes(in.color2);
    for(const auto &t:in.extra_textures){
      if(!t.view.valid() || !t.width || !t.height || t.width>4096 || t.height>4096 ||
         uint64_t(t.width)*t.height*t.view.texel_bytes()!=t.bytes.size())throw std::runtime_error("MRT texture geometry");
      put(t.width);put(t.height);put(uint32_t(t.view.format));
      for(auto c:t.view.components)put(uint32_t(c));
      put(uint32_t(t.view.nearest_min)|(uint32_t(t.view.nearest_mag)<<1));bytes(t.bytes);
    }
  }
  if(out.size()>draw_capture_limit)throw std::runtime_error("draw capture cap");
  return out;
}
inline VulkanDrawInput decode_draw_capture(std::span<const uint8_t> data) {
  constexpr std::string_view magic="NS4DRAW";
  if(data.size()<=magic.size() || data.size()>draw_capture_limit || !std::equal(magic.begin(),magic.end(),data.begin()) ||
     (data[7]!='A' && (data[7]<'1' || data[7]>'9')))throw std::runtime_error("draw capture header");
  size_t pos=magic.size()+1;
  const auto take=[&](size_t n){if(n>data.size()-pos)throw std::runtime_error("draw capture truncated");auto r=data.subspan(pos,n);pos+=n;return r;};
  const auto get=[&]{auto b=take(4);return uint32_t(b[0])|(uint32_t(b[1])<<8)|(uint32_t(b[2])<<16)|(uint32_t(b[3])<<24);};
  VulkanDrawInput in;
  const auto profile=get();
  if(profile>uint32_t(data[7]=='A'?VulkanDrawProfile::MultiTextureMrt:data[7]>='5'?VulkanDrawProfile::CompositedUi:
                     data[7]>='3'?VulkanDrawProfile::IndexedTextured:VulkanDrawProfile::SolidCbuf8))
    throw std::runtime_error("draw profile");
  in.profile=VulkanDrawProfile(profile);
  if((data[7]=='A')!=(in.profile==VulkanDrawProfile::MultiTextureMrt))throw std::runtime_error("MRT version/profile");
  for(auto *n:{&in.width,&in.height,&in.texture_width,&in.texture_height,&in.first,&in.count,&in.depth_width,&in.depth_height,&in.depth_compare})*n=get();
  const auto write=get();if(write>1)throw std::runtime_error("draw depth write");in.depth_write=bool(write);in.vertex_stride=get();
  for(auto &f:in.viewport){f=std::bit_cast<float>(get());if(!std::isfinite(f))throw std::runtime_error("draw viewport");}
  for(auto &n:in.scissor)n=get();
  for(auto &s:in.shader_windows_sha256){auto b=take(64);s.assign(b.begin(),b.end());if(!capture_digest_valid(s))throw std::runtime_error("draw digest");}
  const auto count=get();if(count>16)throw std::runtime_error("draw attributes");
  for(unsigned i=0;i<count;++i)in.vertex_attributes.push_back({get(),get(),get()});
  for(auto *v:{&in.vertices,&in.vertex_constants,&in.fragment_constants,&in.texture,&in.color,&in.depth,&in.stencil}){auto b=take(get());v->assign(b.begin(),b.end());}
  if(data[7]!='1')in.color_write_mask=get();
  if(data[7]>='3') {
    in.additive_destination=data[7]=='4';
    if(data[7]<'6' && in.profile!=VulkanDrawProfile::IndexedTextured && in.profile!=VulkanDrawProfile::CompositedUi)
      throw std::runtime_error("draw UI profile");
    for(auto *v:{&in.indices,&in.vertex_constants2}){auto b=take(get());v->assign(b.begin(),b.end());}
  }
  if(data[7]>='5') {
    const auto blend=get();
    if(blend&~(data[7]>='9'?15u:7u))throw std::runtime_error("draw flags");
    in.color_source_one=blend&1;in.alpha_source_one=blend&2;in.additive_destination=blend&4;
    in.triangle_strip=blend&8;
    in.texture2_width=get();in.texture2_height=get();
    const auto texture=take(get());in.texture2.assign(texture.begin(),texture.end());
  }
  if(data[7]=='7') {
    using C=VulkanTextureComponent;
    in.texture_views[0]={VulkanTextureFormat::Rgb565,{C::Blue,C::Identity,C::Red,C::One}};
  }
  if(data[7]>='8') {
    for(auto &view:in.texture_views) {
      const auto format=get();
      const bool ui=in.profile==VulkanDrawProfile::IndexedTextured || in.profile==VulkanDrawProfile::CompositedUi;
      const bool r8=data[7]=='9' && ui && format==uint32_t(VulkanTextureFormat::R8);
      if(!r8 && format>uint32_t((data[7]=='A' || (data[7]=='9' && in.profile==VulkanDrawProfile::TexturedCbuf3 && (find_textured_shader(in.shader_windows_sha256[0],in.shader_windows_sha256[1])==&textured_1y_post || find_textured_shader(in.shader_windows_sha256[0],in.shader_windows_sha256[1])==&textured_1y_dual || is_post_fixture(in.shader_windows_sha256[0],in.shader_windows_sha256[1]) || is_dual_fixture(in.shader_windows_sha256[0],in.shader_windows_sha256[1]))))?VulkanTextureFormat::Rg16Float:VulkanTextureFormat::R32Uint))throw std::runtime_error("draw texture format");
      view.format=VulkanTextureFormat(format);
      for(auto &component:view.components) {
        const auto selector=get();
        if(selector>uint32_t(VulkanTextureComponent::Alpha))throw std::runtime_error("draw texture swizzle");
        component=VulkanTextureComponent(selector);
      }
      if(data[7]>='9') {
        const auto filters=get();
        if(filters>3)throw std::runtime_error("draw sampler filter");
        view.nearest_min=filters&1;
        view.nearest_mag=filters&2;
      }
    }
  }
  const auto stencil=data[7]>='7'?get():uint32_t(data[7]=='6');
  if(stencil>1)throw std::runtime_error("draw stencil flag");
  if(stencil) {
    const auto clockwise=get();
    if(clockwise>1)throw std::runtime_error("draw stencil orientation");
    VulkanStencilState state{{},bool(clockwise)};
    for(auto &face:state.faces) {
      face={get(),get(),get(),get(),get(),get(),get()};
      if(!face.valid())throw std::runtime_error("draw stencil state");
    }
    in.stencil_test=state;
  }
  if(data[7]=='A') {
    in.color2_write_mask=get();const auto half=get();
    if(in.color2_write_mask>15 || half>1)throw std::runtime_error("MRT mask/format");
    in.color2_rg16f=half;
    auto c=take(get());in.color2.assign(c.begin(),c.end());
    if(in.color2.size()!=in.color.size())throw std::runtime_error("MRT color size");
    for(auto &t:in.extra_textures) {
      t.width=get();t.height=get();const auto format=get();
      if(format>uint32_t(VulkanTextureFormat::Rg16Float))throw std::runtime_error("MRT texture format");
      t.view.format=VulkanTextureFormat(format);
      for(auto &sel:t.view.components){const auto value=get();if(value>uint32_t(VulkanTextureComponent::Alpha))throw std::runtime_error("MRT swizzle");sel=VulkanTextureComponent(value);}
      const auto filters=get();if(filters>3)throw std::runtime_error("MRT filters");
      t.view.nearest_min=filters&1;t.view.nearest_mag=filters&2;
      auto b=take(get());
      if(!t.view.valid() || !t.width || !t.height || t.width>4096 || t.height>4096 ||
         uint64_t(t.width)*t.height*t.view.texel_bytes()!=b.size())throw std::runtime_error("MRT texture size");
      t.bytes.assign(b.begin(),b.end());
    }
  }
  if(pos!=data.size())throw std::runtime_error("draw trailing bytes");
  // O executor mantém as validações específicas do perfil/attachments.
  // Aqui limitar a aritmética do input de arquivo antes de chegar ao driver.
  if(!in.width || !in.height || in.width>4096 || in.height>4096 ||
     in.texture_width>4096 || in.texture_height>4096 || in.texture2_width>4096 || in.texture2_height>4096 || in.depth_width>4096 || in.depth_height>4096 ||
     !in.vertex_stride || in.vertex_stride>1024 || !in.count ||
     uint64_t(in.first)+in.count>UINT32_MAX || in.depth_compare>7 || in.color_write_mask>15 ||
     uint64_t(in.scissor[0])+in.scissor[2]>in.width || uint64_t(in.scissor[1])+in.scissor[3]>in.height)
    throw std::runtime_error("draw capture geometry");
  return in;
}
} // namespace ns4::nce
