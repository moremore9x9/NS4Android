#pragma once
#include <array>
#include <cstdint>
#include <optional>
namespace ns4::nce {
// Estado ADD normalizado: ZERO, ONE, SRC_ALPHA, ONE_MINUS_SRC_ALPHA.
// clb197: RGB e alfa têm bancos distintos. StateUpdater::UpdateBlendState
// (Ryubing MIT) fornece ambos os coeficientes ao backend, inclusive no banco comum.
using MaxwellBlendFactors=std::array<uint8_t,4>;
inline constexpr bool valid_blend_factors(const MaxwellBlendFactors &f) {
  for(auto v:f)if(v>3)return false;
  return true;
}
struct MaxwellUiBlend {
  bool color_one=false,alpha_one=false,destination_one=false;
  std::optional<MaxwellBlendFactors> explicit_factors{};
  bool operator==(const MaxwellUiBlend &) const = default;
};
inline constexpr bool maxwell_ui_add(std::optional<uint32_t> v) {return v==0x8006u || v==1u;}
inline constexpr std::optional<uint8_t> maxwell_ui_factor(std::optional<uint32_t> v) {
  if(v==0x4000u || v==1u)return 0;
  if(v==0x4001u || v==2u)return 1;
  if(v==0x4302u || v==5u)return 2;
  if(v==0x4303u || v==6u)return 3;
  return std::nullopt;
}
template<class Reg> std::optional<MaxwellUiBlend> maxwell_ui_blend(Reg reg,uint32_t rt) {
  const auto independent=reg(0x4b9u);
  if(rt>=8 || !independent || *independent>1)return std::nullopt;
  const auto base=*independent?0x780u+rt*8u:0x4cfu;
  const auto op=reg(base+1),src=reg(base+2),dst=reg(base+3),alpha_op=reg(base+4),alpha_src=reg(base+5),alpha_dst=reg(*independent?base+6:base+7);
  const auto separate=reg(base);
  if(separate && *separate>1)return std::nullopt;
  // Preserve o resultado histórico exato dos perfis globais já certificados.
  if(!*independent && op==0x8006u && alpha_op==0x8006u &&
     (src==0x4302u || src==0x4001u) && (dst==0x4303u || dst==0x4001u) &&
     (alpha_src==0x4302u || alpha_src==0x4001u) && alpha_dst==dst)
    return MaxwellUiBlend{src==0x4001u,alpha_src==0x4001u,dst==0x4001u};
  const auto cs=maxwell_ui_factor(src),cd=maxwell_ui_factor(dst);
  if(!maxwell_ui_add(op) || !cs || !cd)return std::nullopt;
  // Ausência do seletor: mesmo contrato de StateUpdater, que fornece os
  // coeficientes alpha retidos separadamente. Não presume reset de hardware.
  const auto as=separate==0u?cs:maxwell_ui_factor(alpha_src);
  const auto ad=separate==0u?cd:maxwell_ui_factor(alpha_dst);
  if(!as || !ad || (separate!=0u && !maxwell_ui_add(alpha_op)))return std::nullopt;
  if((*cs==1 || *cs==2) && (*as==1 || *as==2) && (*cd==1 || *cd==3) && *ad==*cd)
    return MaxwellUiBlend{*cs==1,*as==1,*cd==1};
  return MaxwellUiBlend{false,false,false,MaxwellBlendFactors{*cs,*cd,*as,*ad}};
}
} // namespace ns4::nce
