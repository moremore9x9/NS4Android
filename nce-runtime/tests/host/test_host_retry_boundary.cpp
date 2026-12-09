#include "nce/host_retry_boundary.hpp"
#include "nce/main_stack_geometry.hpp"
#include <array>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <thread>
using namespace ns4::nce;
static void check(bool value,const char *message){if(!value){std::cerr<<message<<'\n';std::exit(1);}}
int main(){
  std::mutex mutex;
  std::unique_lock lock(mutex);
  HostRetryBoundary main,worker;
  const std::array<HostRetryRange,3> ranges{{{0x10000,0x1000},{0x20000,0x1000},{0x30000,0x1000}}};
  check(!main.permits_alias(0x40000,0x50000,0x1000),"inactive main must not be exempt");
  std::thread peer([&]{
    std::unique_lock other(mutex);
    check(main.active(),"main must be suspended under same mutex");
    check(main.permits_alias(0x40000,0x50000,0x1000),"disjoint worker alias");
    check(!main.permits_alias(0x10000,0x50000,0x1000),"main stack protected");
    check(!main.permits_alias(0x40000,0x20000,0x1000),"TLR protected");
    check(!main.permits_alias(0x2f800,0x50000,0x1000),"IPC partial overlap rejected");
    check(main.permits_alias(0x31000,0x50000,0x1000),"adjacent allowed");
    check(!main.permits_alias(0,0x50000,0x1000),"null rejected");
    check(!main.permits_alias(UINT64_MAX-7,0x50000,16),"overflow rejected");
    check(!main.permits_alias(0x40000,0x50000,0),"zero length rejected");
  });
  main.pause(lock,ranges,[&]{peer.join();});
  check(lock.owns_lock() && !main.active(),"clear before resuming guest");
  worker.pause(lock,{},[&]{std::unique_lock other(mutex);check(worker.active(),"worker alias pending");
    check(!worker.permits_alias(0x40000,0x50000,0x1000),"pending marker alone never exempts a thread");});
  check(lock.owns_lock() && !worker.active(),"worker marker cleared");
  try{main.pause(lock,ranges,[]{throw 42;});check(false,"exception expected");}
  catch(int n){check(n==42 && lock.owns_lock() && !main.active(),"exception rollback of marker");}
  // Um pedido não é uma prova; a thread precisa entrar no callback e estacionar.
  HostAliasRendezvous rendezvous;
  std::atomic<bool> returned{false};
  std::thread callback_peer;
  {
    HostAliasRendezvous::Request request(rendezvous,lock,0x4000f);
    check(rendezvous.owner()==0x4000f && !main.active(),"request alone is not quiescence");
    callback_peer=std::thread([&]{
      std::unique_lock other(mutex);
      rendezvous.park(other,0x20001,main,ranges,[]{return false;});
      check(other.owns_lock() && !main.active(),"callback released under process lock");
      returned=true;
    });
    const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    while(!main.active() && std::chrono::steady_clock::now()<until){
      lock.unlock();std::this_thread::yield();lock.lock();
    }
    check(main.active() && !returned,"main parked at authentic callback");
    check(main.permits_alias(0x40000,0x50000,4096),"disjoint alias admitted during rendezvous");
    check(!main.permits_alias(0x30000,0x50000,4096),"protected range remains denied");
    {HostAliasRendezvous::Request competing(rendezvous,lock,0x40010);check(rendezvous.owner()==0x4000f,"first request preserved");}
  }
  lock.unlock();callback_peer.join();lock.lock();
  check(returned && !main.active() && !rendezvous.owner(),"rendezvous released");
  try{main.during(lock,ranges,[]{throw 17;});check(false,"exception expected");}
  catch(int n){check(n==17 && lock.owns_lock() && !main.active(),"CV boundary rollback");}
  const std::array<HostRetryRange,1> invalid{{{UINT64_MAX-7,16}}};
  main.pause(lock,invalid,[&]{std::unique_lock other(mutex);check(!main.permits_alias(0x40000,0x50000,0x1000),"malformed protected range denied");});
  // Duas operações de alias host suspensas. A main e o worker só podem
  // dispensar a espera do outro quando ambas as regiões são disjuntas.
  const std::array<HostRetryRange,4> main_alias_ranges{{
    {0x100000,0x10000},{0x200000,0x10000},{0x10000,0x10000},{0x30000,0x10000}}};
  const std::array<HostRetryRange,6> worker_alias_ranges{{
    {0x300000,0x10000},{0x400000,0x10000},{0x500000,0x10000},{0x600000,0x10000},
    {0x10000,0x10000},{0x30000,0x10000}}};
  std::atomic<bool> worker_paused{false},main_done{false};
  std::thread alias_peer([&]{
    std::unique_lock other(mutex);
    check(main.permits_alias(0x300000,0x400000,0x10000),"worker disjoint from pending main");
    check(!main.permits_alias(0x208000,0x400000,0x10000),"worker source overlaps main destination");
    check(!main.permits_alias(0x300000,0x108000,0x10000),"worker destination overlaps main source");
    worker.pause(other,worker_alias_ranges,[&]{
      worker_paused.store(true,std::memory_order_release);
      while(!main_done.load(std::memory_order_acquire))std::this_thread::yield();
    });
    check(!worker.active() && other.owns_lock(),"worker revalidates only after mutex acquisition");
  });
  main.pause(lock,main_alias_ranges,[&]{
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    while(!worker_paused.load(std::memory_order_acquire) && std::chrono::steady_clock::now()<deadline)
      std::this_thread::yield();
    check(worker_paused.load(std::memory_order_acquire),"worker reached retry pause");
  });
  check(worker.permits_alias(0x100000,0x200000,0x10000),"main disjoint from pending worker");
  check(!worker.permits_alias(0x400000,0x200000,0x10000),"main source overlaps worker destination");
  check(!worker.permits_alias(0x100000,0x300000,0x10000),"main destination overlaps worker source");
  check(!worker.permits_alias(0x500000,0x200000,0x10000),"borrowed stack source protected");
  check(!worker.permits_alias(0x100000,0x600000,0x10000),"live stack destination protected");
  check(!worker.permits_alias(0x100000,0x30000,0x10000),"TLR protected during mutual retry");
  main_done.store(true,std::memory_order_release);
  lock.unlock();alias_peer.join();lock.lock();
  check(!main.active() && !worker.active(),"both retry boundaries retired");
  HostGpuSubmissionGate gpu;
  {
    HostGpuSubmissionGate::Lease main_submit(gpu,lock,0x20001);
    check(bool(main_submit) && gpu.owner()==0x20001,"exclusive GPU submission acquired");
    main.pause(lock,ranges,[&]{std::unique_lock other(mutex);HostGpuSubmissionGate::Lease peer_submit(gpu,other,0x40004);
      check(!peer_submit && gpu.owner()==0x20001,"private replay cannot be overtaken");});
  }
  check(!gpu.owner(),"GPU lease retired under process mutex");
  try{HostGpuSubmissionGate::Lease peer_submit(gpu,lock,0x40004);check(bool(peer_submit),"worker acquires GPU lease");throw 13;}
  catch(int n){check(n==13 && !gpu.owner(),"GPU lease rollback");}
  // Two legitimate NVDRV callers: the second is not a RenderThread. It
  // cannot overtake the first while private GPU work is running unlocked.
  std::atomic<bool> first_ready{false},second_waiting{false},first_retired{false};
  lock.unlock();
  std::thread first([&]{
    std::unique_lock hold(mutex);
    {
      HostGpuSubmissionGate::Lease lease(gpu,hold,0x40004);
      check(bool(lease),"first GPU caller");
      first_ready.store(true,std::memory_order_release);
      hold.unlock();
      const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(2);
      while(!second_waiting.load(std::memory_order_acquire) && std::chrono::steady_clock::now()<end)std::this_thread::yield();
      hold.lock();
      check(second_waiting.load(std::memory_order_acquire) && worker.active(),"second caller published host wait boundary");
      check(gpu.owner()==0x40004,"first lease held across private submit");
      first_retired.store(true,std::memory_order_release);
    }
  });
  std::thread second([&]{
    const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    while(!first_ready.load(std::memory_order_acquire) && std::chrono::steady_clock::now()<end)std::this_thread::yield();
    std::unique_lock hold(mutex);
    check(gpu.owner()==0x40004,"second caller cannot overtake");
    worker.during(hold,ranges,[&]{
      second_waiting.store(true,std::memory_order_release);
      check(gpu.wait_available(hold,0x40014,end,[]{return false;}),"second waits for retirement");
      check(first_retired.load(std::memory_order_acquire),"second only admitted after first retirement");
      HostGpuSubmissionGate::Lease lease(gpu,hold,0x40014);
      check(bool(lease) && gpu.owner()==0x40014,"ordinary worker acquires same gate");
    });
  });
  first.join();second.join();lock.lock();
  check(!gpu.owner() && !worker.active(),"queued leases and wait boundaries retired");
  {
    HostGpuSubmissionGate::Lease lease(gpu,lock,0x40004);
    check(!gpu.wait_available(lock,0x40014,std::chrono::steady_clock::now(),[]{return false;}),"busy deadline never fakes retirement");
    check(!gpu.wait_available(lock,0x40014,std::chrono::steady_clock::now()+std::chrono::seconds(1),[]{return true;}),"stopped caller not admitted");
    check(gpu.owner()==0x40004,"timeout and stop preserve owner");
  }
  // O observador detém o mesmo mutex: o callback ainda não pode acessar guest.
  HostMutexAdmission admission;
  std::atomic<bool> accessed{false};
  check(!admission.waiting(),"initial admission inactive");
  std::thread callback([&]{
    auto held=admission.acquire(mutex,0x1234);
    check(held.owns_lock() && !admission.waiting(),"marker cleared before guest access");
    accessed.store(true,std::memory_order_release);
  });
  const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(2);
  while(!admission.waiting() && std::chrono::steady_clock::now()<until)std::this_thread::yield();
  check(admission.waiting() && admission.last_site()==0x1234,"real callback awaiting process mutex");
  check(!accessed.load(std::memory_order_acquire),"callback must not access guest while observer holds mutex");
  lock.unlock();callback.join();lock.lock();
  check(!admission.waiting() && accessed.load(std::memory_order_acquire),"admission resumed only after mutex release");
  for(uint64_t gb:{0x7000000000ull,0x7100000000ull}) {
    const auto legacy=main_stack_geometry(gb,65536),large=main_stack_geometry(gb,0xa00000);
    check(legacy && large && large->size==0xa00000,"NPDM stack geometry");
    check(large->initial_sp==legacy->initial_sp && large->snapshot_base==legacy->base,"legacy addresses unchanged");
    check(large->base+large->size==legacy->base+legacy->size,"unchanged top guard");
    check(large->contains(legacy->base-0x5d0,4),"observed fault destination now inside arena");
    check(!large->contains(large->base-1,1) && !large->contains(large->base+large->size-2,4),"guard bounds");
    check(!large->contains(large->base,0) && !large->contains(large->base,UINT64_MAX),"invalid spans");
    const std::array<HostRetryRange,1> expanded{{{large->base,large->size}}};
    main.pause(lock,expanded,[&]{std::unique_lock other(mutex);
      check(!main.permits_alias(large->base,0x40000,4096),"expanded lower stack protected");
      check(!main.permits_alias(0x40000,legacy->base-4096,4096),"former guard now protected as stack");
      check(main.permits_alias(0x40000,0x50000,4096),"disjoint alias unchanged");
    });
  }
  check(!main_stack_geometry(0x7000000001ull,0xa00000) &&
        !main_stack_geometry(0x7000000000ull,0) &&
        !main_stack_geometry(0x7000000000ull,0xa00001) &&
        !main_stack_geometry(0x7000000000ull,0x4001000) &&
        !main_stack_geometry(UINT64_MAX,65536),"invalid stack metadata rejected");
  std::cout<<"PASS host_retry_boundary_contract\n";
}
