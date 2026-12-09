#pragma once
#include "thread_memory.hpp"
#include <memory>
#include <atomic>
namespace ns4::nce {
// Limites explícitos do launch controlado; não derivam de RAM/IDs Android.
enum class WorkerState { Initialized,LaunchPreparing,Runnable,Running,Waiting,Exited,HostStopped };
enum class TlrKernelProfile { LegacyZero,MesosphereHandle110 };
enum class CreationFault { None,AfterTlr,AfterContext,BeforeHandle };
struct WorkerTlrPool;
struct WorkerThread {
  WorkerThread()=default;
  WorkerThread(const WorkerThread&)=delete;
  WorkerThread &operator=(const WorkerThread&)=delete;
  uint64_t owner=0,generation=0,id=0,tlr=0,alias_identity=0,affinity=0;
  uint32_t handle=0;int priority=0,core=0;
  std::atomic<WorkerState> state{WorkerState::Initialized};
  std::atomic<bool> termination_requested{false},guest_exit_observed{false};
  bool handle_open=true;
  Context initial{},current{};
  ~WorkerThread();
private:
  friend class ProcessThreads;
  std::shared_ptr<WorkerTlrPool> pool_;
  ModuleAddressSpace *space_=nullptr;
  unsigned slot_=0;
};
// Namespace tipado 0x40001..0x4FFFF, separado de main0x20001 e IPC0x30001...
// Somente criação parada: nenhuma chamada deste registry inicia execução guest.
class ProcessThreads {
  const ProcessLayout &layout_;
  ModuleAddressSpace &space_;
  MainThreadBinding main_;
  std::shared_ptr<WorkerTlrPool> pool_;
  std::vector<std::shared_ptr<WorkerThread>> workers_;
  uint32_t next_handle_=0x40001;
  uint64_t next_id_=0x100000000ull;
  unsigned capacity_;
  TlrKernelProfile profile_;
  unsigned main_core_;
  uint64_t main_affinity_;
  EntropyReply create_validated(uint64_t owner,const Context &,CreationFault,bool inherit_fp_status);
public:
  ProcessThreads(const ProcessLayout &,ModuleAddressSpace &,const MainThreadBinding &,
                 GuestWriteView,unsigned capacity=6,TlrKernelProfile=TlrKernelProfile::LegacyZero);
  ~ProcessThreads();
  ProcessThreads(const ProcessThreads&)=delete;
  EntropyReply create(uint64_t owner,const MainThreadBinding &caller,const Context &,const Site &,CreationFault=CreationFault::None);
  EntropyReply create(uint64_t owner,const WorkerThread &caller,uint64_t executor_id,const Context &,const Site &,CreationFault=CreationFault::None);
  std::shared_ptr<WorkerThread> resolve(uint64_t owner,uint32_t handle) const;
  void close(uint64_t owner,uint32_t handle);
  void complete_exit(WorkerThread &);
  uint32_t set_core_mask(uint64_t owner,const Context &,const Site &);
  EntropyReply begin_start(uint64_t owner,const Context &,const Site &);
  void commit_start(const std::shared_ptr<WorkerThread>&);
  void rollback_start(const std::shared_ptr<WorkerThread>&);
  const auto &workers() const {return workers_;}
  unsigned allocated_slots() const;
  unsigned main_core() const {return main_core_;}
  uint64_t main_affinity() const {return main_affinity_;}
};
void apply_create_thread_reply(Context &,const Site &,EntropyReply);
void apply_core_mask_reply(Context &,const Site &,uint32_t);
} // namespace ns4::nce
