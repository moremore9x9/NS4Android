#pragma once
#include "nce/vulkan_draw.hpp"
#include <bit>

namespace ns4::nce {
// Identidade exata de estado estático; não inclui ponteiros, padding C++,
// conteúdo dos UBOs ou identidade dos buffers. A criação usa estes estados.
inline std::vector<uint32_t> native_pipeline_key(const VulkanDrawInput &in,
    std::span<const uint32_t> vs,std::span<const uint32_t> fs,
    uint32_t vertex_binding,uint32_t secondary_binding,uint32_t uniform_count,
    uint32_t texture_count,bool post,bool ui,bool has_depth,bool mrt,uint32_t second_format) {
  // O limite contém o custo da comparação e memória das chaves.
  if(vs.size()>32768 || fs.size()>32768 || vs.size()+fs.size()>65500 || in.vertex_attributes.size()>32)return {};
  std::vector<uint32_t> key{1,uint32_t(in.profile),in.width,in.height,vertex_binding,secondary_binding,
    uniform_count,texture_count,uint32_t(post),uint32_t(ui),uint32_t(has_depth),uint32_t(mrt),second_format,
    in.vertex_stride,uint32_t(in.triangle_strip),in.depth_compare,uint32_t(in.depth_write),
    uint32_t(in.zeta_write()),in.color_write_mask,in.color2_write_mask,uint32_t(in.additive_destination),
    uint32_t(in.color_source_one),uint32_t(in.alpha_source_one),uint32_t(in.stencil_test.has_value())};
  key.push_back(uint32_t(in.ui_blend_factors.has_value()));
  if(in.ui_blend_factors)for(auto f:*in.ui_blend_factors)key.push_back(f);
  if(in.stencil_test) {
    key.push_back(uint32_t(in.stencil_test->clockwise));
    for(const auto &f:in.stencil_test->faces)
      key.insert(key.end(),{f.fail,f.pass,f.depth_fail,f.compare,f.compare_mask,f.write_mask,f.reference});
  }
  for(float v:in.viewport)key.push_back(std::bit_cast<uint32_t>(v));
  key.insert(key.end(),in.scissor.begin(),in.scissor.end());
  key.push_back(uint32_t(in.vertex_attributes.size()));
  for(const auto &a:in.vertex_attributes)key.insert(key.end(),{a.location,a.maxwell_format,a.offset});
  key.push_back(uint32_t(vs.size()));key.insert(key.end(),vs.begin(),vs.end());
  key.push_back(uint32_t(fs.size()));key.insert(key.end(),fs.begin(),fs.end());
  return key;
}
} // namespace ns4::nce
