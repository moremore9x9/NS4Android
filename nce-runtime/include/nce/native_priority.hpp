#pragma once
#include "nce/context.hpp"
#include "nce/engine.hpp"
#include <cstdint>
namespace ns4::nce {
inline constexpr uint32_t native_priority_result(int32_t priority,uint32_t capability) noexcept {
    return priority<0 || priority>63 || unsigned(priority)<((capability>>10)&63) || unsigned(priority)>((capability>>4)&63) ? (112u<<9)|1u : 0u;
}
inline constexpr bool native_set_priority_abi(const Context &c,const Site &s) noexcept {
    return s.kind==SiteKind::Svc && s.id==0xd && s.original==0xd40001a1 && c.pc==s.pc && !(s.pc&3) && s.pc<=UINT64_MAX-4;
}
inline void native_set_priority_reply(Context &c,const Site &s,uint32_t result) noexcept {
    for(unsigned i=0;i<18;++i)c.x[i]=0;
    c.x[0]=result;c.pc=s.pc+4;
}
}
