#pragma once
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <sched.h>
#include <span>
namespace ns4::nce {
// Host-only scheduling, independent of the guest's virtual core/priority.
inline uint64_t native_cpu_metric(unsigned cpu,const char *name) noexcept {
  char path[160];std::snprintf(path,sizeof(path),"/sys/devices/system/cpu/cpu%u/%s",cpu,name);
  FILE *f=std::fopen(path,"r");if(!f)return 0;
  unsigned long long value=0;const bool ok=std::fscanf(f,"%llu",&value)==1;std::fclose(f);return ok?value:0;
}
inline cpu_set_t native_fast_mask(const cpu_set_t &allowed,std::span<const uint64_t> weights) noexcept {
  cpu_set_t chosen;CPU_ZERO(&chosen);uint64_t maximum=0,minimum=UINT64_MAX;
  for(size_t i=0;i<weights.size() && i<CPU_SETSIZE;++i)if(CPU_ISSET(i,&allowed)){
    if(!weights[i])return allowed;
    maximum=std::max(maximum,weights[i]);minimum=std::min(minimum,weights[i]);
  }
  // Unknown/homogeneous topology: leave scheduler alone. Only use the fastest cluster.
  if(!maximum || minimum==maximum)return allowed;
  for(size_t i=0;i<weights.size() && i<CPU_SETSIZE;++i)if(CPU_ISSET(i,&allowed) && weights[i]==maximum)CPU_SET(i,&chosen);
  for(size_t i=weights.size();i<CPU_SETSIZE;++i)if(CPU_ISSET(i,&allowed))return allowed;
  return CPU_COUNT(&chosen)?chosen:allowed;
}
class NativeFastCoreScope {
 cpu_set_t before_{};bool active_=false;
public:
 explicit NativeFastCoreScope(bool enabled=true) noexcept {
  if(!enabled || std::getenv("NS4_NATIVE_REFERENCE_SCHEDULE") || !std::getenv("NS4_NATIVE_FAST_CORES"))return;
  if(sched_getaffinity(0,sizeof(before_),&before_))return;
  // Descoberta única, restrita ao cpuset disponível. Se mudar, fail closed.
  static const auto weights=[&] {
    std::array<uint64_t,CPU_SETSIZE> result{};
    bool complete=true;
    for(unsigned i=0;i<result.size();++i)if(CPU_ISSET(i,&before_)){
      result[i]=native_cpu_metric(i,"cpu_capacity");if(!result[i])complete=false;
    }
    if(!complete)for(unsigned i=0;i<result.size();++i)if(CPU_ISSET(i,&before_))result[i]=native_cpu_metric(i,"cpufreq/cpuinfo_max_freq");
    return result;
  }();
  const auto &effective=weights;
  const auto selected=native_fast_mask(before_,effective);
  if(CPU_EQUAL(&selected,&before_))return;
  if(!sched_setaffinity(0,sizeof(selected),&selected)){
    active_=true;
    static thread_local bool logged=false;
    if(!logged){logged=true;std::fprintf(stderr,"NS4_FAST_CORE_SCOPE before=%d selected=%d\n",CPU_COUNT(&before_),CPU_COUNT(&selected));}
  }
 }
 ~NativeFastCoreScope(){if(active_ && sched_setaffinity(0,sizeof(before_),&before_))std::fprintf(stderr,"NS4_FAST_CORE_RESTORE_FAILED\n");}
 NativeFastCoreScope(const NativeFastCoreScope&)=delete;
 NativeFastCoreScope& operator=(const NativeFastCoreScope&)=delete;
};
}
