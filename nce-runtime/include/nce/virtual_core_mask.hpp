#pragma once
#include <bit>
#include <cstdint>

namespace ns4::nce {
// Modelo de afinidade guest; não modifica o escalonamento físico Android.
struct VirtualCoreMaskReply {
  uint32_t result;
  int32_t preferred;
  uint64_t mask;
};
constexpr VirtualCoreMaskReply plan_virtual_core_mask(int32_t requested,uint64_t mask,
    uint64_t permitted,int32_t process_ideal,int32_t previous) noexcept {
  const auto invalid_core=VirtualCoreMaskReply{(113u<<9)|1,previous,0};
  const auto invalid_combination=VirtualCoreMaskReply{(116u<<9)|1,previous,0};
  if(requested==-2) {
    if(process_ideal<0 || process_ideal>=64)return invalid_core;
    requested=process_ideal;mask=uint64_t(1)<<requested;
  }
  if(mask&~permitted)return invalid_core;
  if(!mask)return invalid_combination;
  if(requested==-3) {
    // NoUpdate exige que o core preferido anterior pertença à nova máscara.
    if(previous<0 || previous>=64 || !(mask&(uint64_t(1)<<previous)))return invalid_combination;
    requested=previous;
  }
  if(requested < -1 || requested>=64)return invalid_core;
  if(requested>=0 && !(mask&(uint64_t(1)<<requested)))return invalid_combination;
  return {0,requested,mask};
}
// Escolha determinística de um core permitido quando não há preferência (-1).
// 64 indica estado inválido, nunca um core real.
constexpr unsigned virtual_current_core(int32_t preferred,uint64_t mask) noexcept {
  if(!mask)return 64;
  if(preferred==-1)return unsigned(std::bit_width(mask)-1);
  if(preferred<0 || preferred>=64 || !(mask&(uint64_t(1)<<preferred)))return 64;
  return unsigned(preferred);
}
template<class State> constexpr bool can_set_virtual_core_mask(State state) noexcept {
  return state==State::Initialized || state==State::Runnable || state==State::Running || state==State::Waiting;
}
} // namespace ns4::nce
