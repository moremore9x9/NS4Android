#include "nce/host_stop_origin.hpp"
#include <array>
#include <atomic>
#include <cstring>
#include <thread>
using namespace ns4::nce;
int main() {
  // Probes históricos não perdem suas proteções; capture armada é necessária.
  if(worker_event_budget_exceeded(256,false,false) || !worker_event_budget_exceeded(257,false,false) ||
     !worker_event_budget_exceeded(257,false,true) || worker_event_budget_exceeded(1048576,true,false) ||
     !worker_event_budget_exceeded(1048577,true,false) || worker_event_budget_exceeded(1048577,true,true) ||
     worker_event_budget_exceeded(UINT64_MAX,true,true))return 8;
  HostStopOrigin capture;
  if(capture.snapshot() || capture.request(HostStopReason::None) || capture.snapshot())return 1;
  if(!capture.request(HostStopReason::CaptureDeadline))return 2;
  if(capture.request(HostStopReason::WorkerBudget,0x40004))return 3;
  const auto deadline=capture.snapshot();
  if(deadline.reason!=HostStopReason::CaptureDeadline || deadline.worker ||
     std::strcmp(host_stop_name(deadline.reason),"HOST_CAPTURE_DEADLINE"))return 4;
  HostStopOrigin worker;
  if(!worker.request(HostStopReason::WorkerBudget,0x40004) ||
      worker.request(HostStopReason::CaptureDeadline))return 5;
  const auto budget=worker.snapshot();
  if(budget.reason!=HostStopReason::WorkerBudget || budget.worker!=0x40004 ||
     std::strcmp(host_stop_name(budget.reason),"WORKER_EXECUTION_BUDGET"))return 6;
  for(unsigned round=0;round<128;++round) {
    HostStopOrigin origin;std::atomic<bool> start=false;std::atomic<unsigned> wins=0;
    const std::array<HostStopSnapshot,3> contenders{{
      {HostStopReason::WorkerError,0x40001},
      {HostStopReason::WorkerUnsupported,0x40002},
      {HostStopReason::CaptureDeadline,0}}};
    std::array<std::jthread,3> threads;
    for(size_t i=0;i<threads.size();++i)threads[i]=std::jthread([&,i]{
      while(!start.load(std::memory_order_acquire))std::this_thread::yield();
      if(origin.request(contenders[i].reason,contenders[i].worker))++wins;
    });
    start.store(true,std::memory_order_release);
    for(auto &thread:threads)thread.join();
    const auto first=origin.snapshot();bool matched=false;
    for(const auto &c:contenders)if(first.reason==c.reason && first.worker==c.worker)matched=true;
    if(wins!=1 || !matched)return 7;
  }
  return 0;
}
