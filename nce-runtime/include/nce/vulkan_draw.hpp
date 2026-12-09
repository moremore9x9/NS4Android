#pragma once

#include "nce/shader_cache.hpp"
#include "nce/nvn_commands.hpp"
#include "nce/maxwell_ui_blend.hpp"
#include <array>
#include <string>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace ns4::nce {

enum class VulkanDrawProfile : uint8_t { TexturedCbuf3, SolidCbuf8, IndexedTextured, CompositedUi, MultiTextureMrt };
enum class VulkanTextureFormat : uint8_t { Rgba8, Rgb565, R32Float, R32Uint, Rg16Float, R8 };
enum class VulkanTextureComponent : uint8_t { Identity, Zero, One, Red, Green, Blue, Alpha };
struct VulkanTextureView {
  VulkanTextureFormat format=VulkanTextureFormat::Rgba8;
  std::array<VulkanTextureComponent,4> components{};
  bool nearest_min=false,nearest_mag=false;
  constexpr bool valid() const noexcept {
    if(format>VulkanTextureFormat::R8)return false;
    for(const auto value:components)
      if(value>VulkanTextureComponent::Alpha)return false;
    return true;
  }
  constexpr uint32_t texel_bytes() const noexcept {
    if(format==VulkanTextureFormat::R8)return 1;
    return format==VulkanTextureFormat::Rgb565?2:4;
  }
  bool operator==(const VulkanTextureView &) const = default;
};
struct VulkanStencilFace {
  uint32_t fail,pass,depth_fail,compare,compare_mask,write_mask,reference;
  bool valid() const noexcept {
    return fail<=7 && pass<=7 && depth_fail<=7 && compare<=7 &&
           compare_mask<=255 && write_mask<=255 && reference<=255;
  }
  uint32_t writable_bits() const noexcept {return (fail || pass || depth_fail)?write_mask:0;}
  bool operator==(const VulkanStencilFace &) const = default;
};
struct VulkanStencilState {
  std::array<VulkanStencilFace,2> faces;
  bool clockwise;
  uint8_t write_mask() const noexcept {
    return uint8_t(faces[0].writable_bits()|faces[1].writable_bits());
  }
  bool operator==(const VulkanStencilState &) const = default;
};

// Dados privados do preflight. Nenhum ponteiro para a memória do guest sai do journal.
struct VulkanDrawInput {
  VulkanDrawProfile profile=VulkanDrawProfile::TexturedCbuf3;
  uint32_t width=0,height=0,texture_width=0,texture_height=0,first=0,count=0;
  uint32_t depth_width=0,depth_height=0,texture2_width=0,texture2_height=0;
  uint32_t depth_compare=7; // VK_COMPARE_OP_ALWAYS, old baseline
  uint32_t color_write_mask=15;
  bool depth_write=false;
  bool triangle_strip=false;
  std::optional<VulkanStencilState> stencil_test;
  std::array<VulkanTextureView,2> texture_views{};
  bool additive_destination=false;
  bool color_source_one=false,alpha_source_one=false;
  std::optional<MaxwellBlendFactors> ui_blend_factors{};
  std::array<float,6> viewport{};
  std::array<uint32_t,4> scissor{};
  // Proveniência GMMU autenticada do par; participa do replay transacional.
  std::array<std::string,2> shader_windows_sha256{};
  uint32_t vertex_stride=0;
  std::vector<VulkanVertexAttribute> vertex_attributes;
  std::vector<uint8_t> vertices,vertex_constants,fragment_constants,texture,color,depth,stencil;
  std::vector<uint8_t> indices,vertex_constants2,texture2;
  // Optional extra resources are only populated for a separately authenticated
  // private MRT profile. Existing capture versions and legacy descriptors stay intact.
  struct ExtraTexture {
    uint32_t width=0,height=0;
    VulkanTextureView view{};
    std::vector<uint8_t> bytes;
    bool operator==(const ExtraTexture &) const = default;
  };
  std::array<ExtraTexture,2> extra_textures{};
  std::vector<uint8_t> color2;
  uint32_t color2_write_mask=0;
  bool color2_rg16f=false;
  bool zeta_write() const noexcept {return depth_write || (stencil_test && stencil_test->write_mask());}
  bool operator==(const VulkanDrawInput &) const = default;
};
struct VulkanDrawOutput {
  std::vector<uint8_t> color;
  uint64_t samples=0;
  bool precise=false;
  std::vector<uint8_t> depth{},stencil{},color2{}; // Readback when the draw can update either Zeta aspect.
};

#ifdef __ANDROID__
// Private high-level NVN operation: no guest writes, no native fence.
bool execute_nvn_private_clear(const NvnClearWork&);
VulkanDrawOutput execute_vulkan_draw(const VulkanDrawInput &,std::span<const uint32_t> vs,
                                     std::span<const uint32_t> fs);
#endif

} // namespace ns4::nce
