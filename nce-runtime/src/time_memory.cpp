#include "nce/time_memory.hpp"
#include "nce/nso.hpp"
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <linux/memfd.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <unistd.h>

namespace ns4::nce {
namespace {
constexpr int64_t billion=1000000000;
int64_t narrow(__int128 value) {
  if(value<INT64_MIN || value>INT64_MAX)
    throw Error("TIME_OVERFLOW","time:u",0,"conversão de tempo fora de s64");
  return static_cast<int64_t>(value);
}
int64_t ticks_ns(uint64_t tick) {
  return narrow(static_cast<__int128>(tick)*billion/kGuestTickFrequency);
}
TimeSharedPage snapshot(uint64_t owner,uint64_t generation,uint64_t tick,int64_t utc) {
  // Layout e preenchimento dos dois slots a partir de switch2pc (MIT), sem publicador periódico.
  TimeSharedPage page{};
  const ClockSourceId id{owner^tick,generation^uint64_t(getpid())};
  const SteadyClockSnapshot steady{-ticks_ns(tick),id};
  const SystemClockSnapshot local{utc,0,id};
  page.steady.values.fill(steady);
  page.local.values.fill(local);
  page.network.values.fill(local); // Âncora local; sem prova de sincronização remota.
  return page;
}
}
uint64_t guest_tick() {
#ifdef __aarch64__
  uint64_t count,frequency;
  asm volatile("mrs %0,cntvct_el0" : "=r"(count));
  asm volatile("mrs %0,cntfrq_el0" : "=r"(frequency));
  if(!frequency)throw Error("COUNTER_FREQUENCY","nce",0,"CNTFRQ zero");
  return static_cast<unsigned __int128>(count)*kGuestTickFrequency/frequency;
#else
  const auto ns=std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
  return static_cast<__int128>(ns)*kGuestTickFrequency/billion;
#endif
}
int64_t steady_seconds(const SteadyClockSnapshot &steady,uint64_t tick) {
  return narrow((static_cast<__int128>(steady.base_time_ns)+ticks_ns(tick))/billion);
}
int64_t read_time_snapshot(const TimeSharedPage &page,uint64_t tick) {
  if(page.steady.counter || page.local.counter)
    throw Error("TIME_COUNTER","time:u",0,"snapshot imutável exige contador zero");
  const auto &steady=page.steady.values[0];
  const auto &local=page.local.values[0];
  if(steady.source!=local.source)
    throw Error("TIME_SOURCE_ID","time:u",0,"fontes de relógio diferentes");
  return narrow(static_cast<__int128>(steady_seconds(steady,tick))+local.offset_seconds);
}
SharedMemoryBacking::SharedMemoryBacking(uint64_t owner_,uint64_t generation_,size_t size_,
                                         const char *name,std::span<const uint8_t> initial)
    :owner(owner_),generation(generation_),size(size_) {
  const int fd=syscall(SYS_memfd_create,name,MFD_CLOEXEC|MFD_ALLOW_SEALING);
  if(fd<0)throw Error("SHARED_BACKING","process",0,"memfd indisponível");
  const auto reject=[&]{
    close(fd);
    if(fd_>=0)close(fd_);
    throw Error("SHARED_BACKING","process",0,"publicação de memfd falhou");
  };
  if(ftruncate(fd,size))reject();
  if(!initial.empty()) {
    ssize_t written;
    do {written=pwrite(fd,initial.data(),initial.size(),0);} while(written<0 && errno==EINTR);
    if(written!=static_cast<ssize_t>(initial.size()))reject();
  }
  const auto seals=F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL|(initial.empty()?0:F_SEAL_WRITE);
  if(fcntl(fd,F_ADD_SEALS,seals)<0)reject();
  // Um fd O_RDONLY também impede o guest de elevar as permissões da projeção.
  char path[64];
  std::snprintf(path,sizeof(path),"/proc/self/fd/%d",fd);
  fd_=open(path,O_RDONLY|O_CLOEXEC);
  if(fd_<0)reject();
  if(initial.empty()) {
    auto *mapped=mmap(nullptr,size,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    if(mapped==MAP_FAILED)reject();
    producer_=mapped;
  }
  close(fd);
}
std::shared_ptr<SharedMemoryBacking> SharedMemoryBacking::create(uint64_t owner,uint64_t generation,
    size_t size,const char *name,std::span<const uint8_t> initial) {
  if(!owner || !generation || !size || size%kSharedPageSize || (!initial.empty() && initial.size()!=size))
    throw Error("SHARED_OWNER","process",size,"owner, geração ou tamanho inválidos");
  return std::shared_ptr<SharedMemoryBacking>(new SharedMemoryBacking(owner,generation,size,name,initial));
}
SharedMemoryBacking::~SharedMemoryBacking() {
  if(producer_)munmap(producer_,size);
  close(fd_);
}
TimeSharedMemory::TimeSharedMemory(uint64_t owner_,uint64_t generation_)
    :owner(owner_),generation(generation_),anchor_tick(guest_tick()),
     anchor_utc(std::chrono::duration_cast<std::chrono::seconds>(
         std::chrono::system_clock::now().time_since_epoch()).count()),
     page(snapshot(owner,generation,anchor_tick,anchor_utc)),
     backing(SharedMemoryBacking::create(owner,generation,sizeof(page),"ns4-time",
                                        {reinterpret_cast<const uint8_t *>(&page),sizeof(page)})) {}
std::shared_ptr<const TimeSharedMemory> TimeSharedMemory::create(uint64_t owner,uint64_t generation) {
  if(!owner || !generation)throw Error("SHARED_OWNER","time:u",0,"processo ou geração inválido");
  return std::shared_ptr<const TimeSharedMemory>(new TimeSharedMemory(owner,generation));
}
}
