// Teste de concorrência com memória real e espera Horizon modelada.
#include "nce/process_sync.hpp"
#include "nce/process_layout.hpp"
#include "nce/host_retry_boundary.hpp"
#include <array>
#include <atomic>
#include <chrono>
#include <thread>
using namespace ns4::nce;
int main(){
  Module module;module.name="sync_alias_fixture";module.image_end=0x3000;
  for(size_t i=0;i<3;++i){module.segments[i].offset=i*0x1000;module.segments[i].permissions=std::array<uint32_t,3>{5,1,3}[i];module.segments[i].bytes.resize(0x1000);}
  module.header_zero_fill_begin=module.header_zero_fill_end=0x3000;
  LayoutOptions options;options.guest_base=0x7000000000ull;
  ModuleAddressSpace space({module},options);if(!space.map_all())return 1;
  ProcessMetadata meta;meta.address_bits=39;meta.address_space_type=3;
  auto layout=fixture_process_layout(77,options.guest_base,meta,space.plan());bind_module_query_view(layout,space);
  constexpr uint64_t heap=0x4000000000ull;bind_heap_region(layout,space,heap);
  if(!space.install_heap(space.generation(),heap,layout.heap_capacity,0x200000))return 2;
  constexpr uint64_t address=heap,key=heap+0x1000,source=heap+0x4000,size=0x4000;
  const uint64_t destination=layout.stack_start+0x100000;
  auto word=[&](uint64_t addr){return const_cast<uint32_t*>(static_cast<const uint32_t*>(space.resolve(addr,4)));};
  auto write=[&](uint64_t addr,uint32_t v){__atomic_store_n(word(addr),v,__ATOMIC_RELEASE);};
  auto read=[&](uint64_t addr){return __atomic_load_n(word(addr),__ATOMIC_ACQUIRE);};
  constexpr uint32_t caller=0x40001,owner=0x40002;
  ProcessSynchronization sync(layout,space,63);sync.register_thread(caller,28);sync.register_thread(owner,28);
  write(address,caller);write(key,0);write(source,0x12345678);
  SyncReply reply{};std::atomic<bool> finished{false};
  std::jthread peer([&]{reply=sync.wait_key(caller,address,key,caller,5000000000ll);finished=true;});
  const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
  while(!sync.waiters() && std::chrono::steady_clock::now()<deadline)std::this_thread::yield();
  const std::array<uint32_t,1> handles{{caller}};
  const std::array<uint32_t,1> absent{{0x40003}};
  bool ok=sync.waiters()==1 && read(key)==1 && !finished;
  const auto observed=sync.try_observe_waiters();
  ok=ok && observed && observed->size()==1 && observed->front().caller==caller &&
     observed->front().address==address && observed->front().key==key &&
     !observed->front().wake && !observed->front().stop && read(key)==1;

  // A chave original precisa continuar protegida depois de Signal/CV->mutex.
  write(address,owner);sync.signal(key,1);
  ParkedWorkersFailure failure;
  bool rejected_commit=false;
  const auto forbidden=[&]{rejected_commit=true;};
  ok=ok && !sync.with_parked_workers(handles,key,destination,0x1000,forbidden,&failure) &&
       failure.reason==ParkedWorkersReason::WaitWordOverlap && failure.handle==caller && failure.address==key &&
       !sync.with_parked_workers({},key,destination,0x1000,forbidden,&failure) &&
       failure.reason==ParkedWorkersReason::WaitWordOverlap &&
       !sync.with_parked_workers(absent,source,destination,size,forbidden,&failure) &&
       failure.reason==ParkedWorkersReason::MissingWaiter && failure.handle==absent[0] &&
       !sync.with_parked_workers(handles,source,source,size,forbidden,&failure) &&
       failure.reason==ParkedWorkersReason::UnstableWaiter && failure.handle==caller &&
       !sync.with_parked_workers(handles,source,destination,0,forbidden,&failure) &&
       failure.reason==ParkedWorkersReason::InvalidRange && !rejected_commit;
  const std::array<HostRetryRange,2> gpu_ranges{{{key-16,4},{key+16,4}}};
  const std::array<HostRetryRange,1> key_range{{{key,4}}};
  bool gpu_commit=false;
  ok=ok && !sync.with_parked_workers({},key-16,key-16,36,forbidden,&failure) &&
       failure.reason==ParkedWorkersReason::WaitWordOverlap &&
       !sync.with_parked_workers(handles,key_range,forbidden,&failure) &&
       failure.reason==ParkedWorkersReason::WaitWordOverlap &&
       !sync.with_parked_workers(absent,gpu_ranges,forbidden,&failure) &&
       failure.reason==ParkedWorkersReason::MissingWaiter &&
       sync.with_parked_workers(handles,gpu_ranges,[&]{gpu_commit=!finished;},&failure) &&
       gpu_commit && !rejected_commit;
  bool mapped=false,unmapped=false;
  try {
    ok=ok && sync.with_parked_workers(handles,source,destination,size,[&]{
      if(finished)return;
      map_process_stack(layout,space,77,destination,source,size,true);
      mapped=read(destination)==0x12345678 && alias_host_permissions(source)=="---s";
      write(destination,0x87654321);
    });
    // A main ausente da lista de waiters não impede uma inversão real de
    // páginas disjuntas; a chave ativa continua protegida pela guarda.
    auto *unrelated=word(heap+0x8000);
    std::jthread running([&](std::stop_token stop){while(!stop.stop_requested())__atomic_fetch_add(unrelated,1,__ATOMIC_RELAXED);});
    if(mapped)ok=ok && sync.with_parked_workers({},source,destination,size,[&]{
      unmap_process_stack(layout,space,77,destination,source,size,true);
      unmapped=read(source)==0x87654321 && alias_host_permissions(destination)=="unmapped";
    });
    running.request_stop();running.join();
  } catch(...) {sync.stop_host_waits();peer.join();throw;}
  sync.unlock(owner,address);peer.join();
  if(!ok || !mapped || !unmapped || reply.result || reply.host_stop || !finished || sync.waiters() || read(key))return 3;
  finished=false;
  gpu_commit=false;
  const auto expiry=std::chrono::steady_clock::now()+std::chrono::milliseconds(250);
  std::jthread timed([&]{
    const auto remaining=std::chrono::duration_cast<std::chrono::nanoseconds>(expiry-std::chrono::steady_clock::now());
    reply=sync.wait_unsignaled(caller,std::max<int64_t>(1,remaining.count()));
    finished=true;
  });
  while(!sync.waiters() && !finished)std::this_thread::yield();
  const auto held=sync.with_parked_workers(handles,gpu_ranges,[&]{
    std::this_thread::sleep_until(expiry+std::chrono::milliseconds(15));
    gpu_commit=!finished;
  },&failure);
  timed.join();
  if(!held || !gpu_commit || !finished || reply.result!=((117<<9)|1) || reply.host_stop)return 10;
  // O sincronizador comporta main + 62 workers sem mudar seu limite interno.
  for(uint32_t i=0;i<61;++i)sync.register_thread(0x40100+i,28);
  bool full=false;
  try {sync.register_thread(0x40200,28);}catch(const Error &e){full=e.code=="SYNC_CAPACITY";}
  if(!full)return 4;
  for(uint32_t i=0;i<61;++i)sync.unregister_thread(0x40100+i);
  // Ultrapassar o antigo limite 32 de aliases reais sem perder a inversão.
  constexpr unsigned count=33;constexpr uint64_t step=0x1000;
  for(unsigned i=0;i<count;++i){
    const auto src=heap+0x10000+i*step,dst=destination+0x10000+i*step;
    write(src,i+1);map_process_stack(layout,space,77,dst,src,step,true);
    if(read(dst)!=i+1 || alias_host_permissions(src)!="---s")return 5;
  }
  if(space.stack_aliases().size()!=count)return 6;
  for(unsigned i=0;i<count;++i){
    const auto src=heap+0x10000+i*step,dst=destination+0x10000+i*step;
    unmap_process_stack(layout,space,77,dst,src,step,true);
    if(read(src)!=i+1)return 7;
  }
  if(!space.stack_aliases().empty())return 8;
  sync.stop_host_waits();
  if(sync.with_parked_workers({},source,destination,size,forbidden,&failure) ||
     failure.reason!=ParkedWorkersReason::Stopping || rejected_commit)return 9;
  return 0;
}
