#include "nce/virtual_core_mask.hpp"
using namespace ns4::nce;
namespace {
constexpr uint64_t permitted=0xf;
constexpr auto invalid_core=(113u<<9)|1;
constexpr auto invalid_combination=(116u<<9)|1;
enum class State {Initialized,LaunchPreparing,Runnable,Running,Waiting,Exited,HostStopped};
static_assert(can_set_virtual_core_mask(State::Initialized));
static_assert(can_set_virtual_core_mask(State::Runnable));
static_assert(can_set_virtual_core_mask(State::Running));
static_assert(can_set_virtual_core_mask(State::Waiting));
static_assert(!can_set_virtual_core_mask(State::LaunchPreparing));
static_assert(!can_set_virtual_core_mask(State::Exited));
static_assert(!can_set_virtual_core_mask(State::HostStopped));
constexpr auto a=plan_virtual_core_mask(1,6,permitted,2,0);
static_assert(a.result==0 && a.preferred==1 && a.mask==6 && virtual_current_core(a.preferred,a.mask)==1);
constexpr auto b=plan_virtual_core_mask(-2,~uint64_t(0),permitted,2,1);
static_assert(b.result==0 && b.preferred==2 && b.mask==4);
constexpr auto c=plan_virtual_core_mask(-1,0xa,permitted,2,1);
static_assert(c.result==0 && c.preferred==-1 && c.mask==0xa && virtual_current_core(c.preferred,c.mask)==3);
constexpr auto d=plan_virtual_core_mask(-3,6,permitted,2,1);
static_assert(d.result==0 && d.preferred==1 && d.mask==6);
static_assert(plan_virtual_core_mask(-3,4,permitted,2,1).result==invalid_combination);
static_assert(plan_virtual_core_mask(-3,4,permitted,2,-1).result==invalid_combination);
static_assert(plan_virtual_core_mask(0,0x10,permitted,2,1).result==invalid_core);
static_assert(plan_virtual_core_mask(4,1,permitted,2,1).result==invalid_combination);
static_assert(plan_virtual_core_mask(1,0,permitted,2,1).result==invalid_combination);
static_assert(plan_virtual_core_mask(64,1,permitted,2,1).result==invalid_core);
static_assert(plan_virtual_core_mask(-4,1,permitted,2,1).result==invalid_core);
static_assert(plan_virtual_core_mask(-2,1,permitted,64,1).result==invalid_core);
static_assert(plan_virtual_core_mask(-2,1,permitted,4,1).result==invalid_core);
static_assert(virtual_current_core(-1,0)==64);
static_assert(virtual_current_core(64,1)==64);
static_assert(virtual_current_core(2,1)==64);
static_assert(virtual_current_core(-1,1ull<<63)==63);
}
int main(){
  // Testa todas as combinações de máscara pequena no caminho de consulta.
  for(uint64_t mask=1;mask<=permitted;++mask) {
    for(int32_t core=-3;core<5;++core) {
      const auto plan=plan_virtual_core_mask(core,mask,permitted,2,1);
      if(!plan.result) {
        auto actual=virtual_current_core(plan.preferred,plan.mask);
        if(actual>=64 || !(plan.mask&(1ull<<actual)) || (plan.mask&~permitted))return 1;
      }
    }
  }
}
