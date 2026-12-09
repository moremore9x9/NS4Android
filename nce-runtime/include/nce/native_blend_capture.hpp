#pragma once
#include "nce/vulkan_draw_capture.hpp"
namespace ns4::nce {
// Envelope independente: os formatos NS4DRAW1..A continuam byte a byte.
inline std::vector<uint8_t> encode_native_draw_capture(const VulkanDrawInput &in){
 if(!in.ui_blend_factors)return encode_draw_capture(in);
 if(!valid_blend_factors(*in.ui_blend_factors) || (in.profile!=VulkanDrawProfile::IndexedTextured && in.profile!=VulkanDrawProfile::CompositedUi) || in.color_source_one || in.alpha_source_one || in.additive_destination)throw std::runtime_error("explicit blend capture");
 auto legacy=in;legacy.ui_blend_factors.reset();auto bytes=encode_draw_capture(legacy);
 if(bytes.size()>draw_capture_limit-12)throw std::runtime_error("blend capture cap");
 std::vector<uint8_t> out{'N','S','4','B','L','N','D','1'};out.insert(out.end(),in.ui_blend_factors->begin(),in.ui_blend_factors->end());out.insert(out.end(),bytes.begin(),bytes.end());return out;
}
inline VulkanDrawInput decode_native_draw_capture(std::span<const uint8_t> data){
 constexpr std::string_view magic="NS4BLND1";
 if(data.size()<8 || !std::equal(magic.begin(),magic.end(),data.begin()))return decode_draw_capture(data);
 if(data.size()<12 || data.size()>draw_capture_limit)throw std::runtime_error("blend capture header");
 MaxwellBlendFactors f{data[8],data[9],data[10],data[11]};if(!valid_blend_factors(f))throw std::runtime_error("blend capture factors");
 auto in=decode_draw_capture(data.subspan(12));
 if((in.profile!=VulkanDrawProfile::IndexedTextured && in.profile!=VulkanDrawProfile::CompositedUi) || in.color_source_one || in.alpha_source_one || in.additive_destination)throw std::runtime_error("blend capture profile");
 in.ui_blend_factors=f;return in;
}
} // namespace ns4::nce
