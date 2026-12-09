#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace ns4::nce {
inline constexpr uint64_t kGuestTickFrequency=19200000; // Frequência já exposta pelo NCE.
inline constexpr size_t kSharedPageSize=4096;
uint64_t guest_tick();

using ClockSourceId=std::array<uint64_t,2>;
struct SteadyClockSnapshot {int64_t base_time_ns;ClockSourceId source;};
struct SystemClockSnapshot {int64_t offset_seconds,time_point_seconds;ClockSourceId source;};
template<class T> struct ClockSlots {uint32_t counter,padding;std::array<T,2> values;};
struct TimeSharedPage {
  ClockSlots<SteadyClockSnapshot> steady;
  ClockSlots<SystemClockSnapshot> local,network;
  ClockSlots<uint8_t> correction;
  std::array<uint8_t,kSharedPageSize-0xd8> padding;
};
static_assert(sizeof(SteadyClockSnapshot)==24 && sizeof(SystemClockSnapshot)==32);
static_assert(offsetof(TimeSharedPage,steady)==0 && offsetof(TimeSharedPage,local)==0x38 &&
              offsetof(TimeSharedPage,network)==0x80 && offsetof(TimeSharedPage,correction)==0xc8);
static_assert(offsetof(ClockSlots<uint8_t>,values)==8 && sizeof(TimeSharedPage)==kSharedPageSize);
int64_t steady_seconds(const SteadyClockSnapshot &,uint64_t tick);
int64_t read_time_snapshot(const TimeSharedPage &,uint64_t tick);
class SharedMemoryBacking {
  int fd_=-1;
  void *producer_=nullptr;
  SharedMemoryBacking(uint64_t,uint64_t,size_t,const char *,std::span<const uint8_t>);
public:
  const uint64_t owner,generation;
  const size_t size;
  static std::shared_ptr<SharedMemoryBacking> create(uint64_t,uint64_t,size_t,const char *,
                                                    std::span<const uint8_t> initial={});
  ~SharedMemoryBacking();
  int fd() const {return fd_;}
  std::span<uint8_t> producer() {return {static_cast<uint8_t *>(producer_),producer_?size:0};}
  SharedMemoryBacking(const SharedMemoryBacking &)=delete;
};
class TimeSharedMemory {
  TimeSharedMemory(uint64_t owner,uint64_t generation);
public:
  const uint64_t owner,generation,anchor_tick;
  const int64_t anchor_utc;
  const TimeSharedPage page;
  const std::shared_ptr<const SharedMemoryBacking> backing;
  static std::shared_ptr<const TimeSharedMemory> create(uint64_t owner,uint64_t generation);
  TimeSharedMemory(const TimeSharedMemory &)=delete;
};
}
