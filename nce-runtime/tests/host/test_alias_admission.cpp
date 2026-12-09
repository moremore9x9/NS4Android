#include "nce/host_retry_boundary.hpp"
#include <array>
#include <chrono>
#include <thread>
using namespace ns4::nce;
int main(){
  constexpr uint64_t source=0x4006bd0000,destination=0x6f3708d000,size=0x4000;
  const std::array<HostRetryRange,4> protected_ranges{{
    {0x72ef610000,0xa00000},{0x72e0000000,0x10000},
    {0x4006a2e000,0x6000},{0x6f23520000,0x10000}
  }};
  if(!alias_map_disjoint(source,destination,size,protected_ranges))return 1;
  if(alias_map_disjoint(source,source+0x1000,size,protected_ranges))return 2;
  for(const auto &p:protected_ranges){
    if(alias_map_disjoint(p.address,destination,size,protected_ranges))return 3;
    if(alias_map_disjoint(source,p.address,size,protected_ranges))return 4;
  }
  if(alias_map_disjoint(UINT64_MAX-1,destination,size,protected_ranges) ||
     alias_map_disjoint(source,destination,0,protected_ranges))return 5;
  const std::array<HostRetryRange,1> unknown{{{0,0}}};
  if(alias_map_disjoint(source,destination,size,unknown))return 6;
  struct Alias {uint64_t owner,generation,identity,source,destination,size;unsigned thread_users;};
  std::array<Alias,1> aliases{{{77,1,1,source,destination,size,1}}};
  if(alias_registry_disjoint(4,77,1,source,destination,size,aliases) ||
     alias_registry_disjoint(5,77,1,source,destination,size,aliases))return 9;
  aliases[0].thread_users=0;
  if(!alias_registry_disjoint(5,77,1,source,destination,size,aliases) ||
     alias_registry_disjoint(5,77,1,source,destination,size/2,aliases) ||
     alias_registry_disjoint(5,77,2,source,destination,size,aliases) ||
     alias_registry_disjoint(5,77,1,source+0x1000,destination,size,aliases) ||
     !alias_registry_disjoint(4,77,1,source+size,destination+size,size,aliases))return 10;
  std::mutex process,other;
  HostMutexAdmission admission;
  std::atomic<bool> entered{false};
  std::unique_lock lock(process);
  std::unique_lock wrong(other);
  if(admission.blocks_guest(lock,process))return 7;
  std::thread peer([&]{auto held=admission.acquire(process,0x704a389804);entered=true;});
  const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
  while(!admission.waiting() && std::chrono::steady_clock::now()<deadline)std::this_thread::yield();
  const bool proof=admission.blocks_guest(lock,process) && !admission.blocks_guest(wrong,process) && !admission.blocks_guest(wrong,other) && !entered.load() &&
    alias_map_disjoint(source,destination,size,protected_ranges);
  lock.unlock();peer.join();
  if(!proof || !entered || admission.waiting() || admission.blocks_guest(lock,process))return 8;
  return 0;
}
