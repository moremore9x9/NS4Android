#pragma once
#include "process_layout.hpp"
#include <functional>
#include <mutex>
#include <memory>
#include <span>
#include <optional>
#include <vector>
namespace ns4::nce {
struct HostRetryRange;
struct SyncWaitObservation {uint32_t caller,owner,tag;uint64_t address,key;int priority;bool wake,stop,infinite,unsignaled,refresh;};
struct SyncReply {uint32_t result=0;bool host_stop=false;};
// Evidência da recusa sob o mutex do sincronizador; nunca autoriza um commit.
enum class ParkedWorkersReason { None, Stopping, InvalidRange, WaitWordOverlap, MissingWaiter, StoppedWaiter, UnstableWaiter };
struct ParkedWorkersFailure {
  ParkedWorkersReason reason=ParkedWorkersReason::None;
  uint32_t handle=0;
  uint64_t address=0;
};
inline const char *parked_workers_reason_name(ParkedWorkersReason reason) noexcept {
  switch(reason) {
    case ParkedWorkersReason::None:return "NONE";
    case ParkedWorkersReason::Stopping:return "SYNC_STOPPING";
    case ParkedWorkersReason::InvalidRange:return "INVALID_RANGE";
    case ParkedWorkersReason::WaitWordOverlap:return "WAIT_WORD_OVERLAP";
    case ParkedWorkersReason::MissingWaiter:return "MISSING_WAITER";
    case ParkedWorkersReason::StoppedWaiter:return "STOPPED_WAITER";
    case ParkedWorkersReason::UnstableWaiter:return "UNSTABLE_WAITER";
  }
  return "UNKNOWN";
}
// Filas por processo adaptadas de P5R kernel.cpp block/wake/unlock_mutex/ArbitrateLock.
// Namespace de handles continua no registry; aqui só identidade/tag e prioridade de wait.
class ProcessSynchronization {
  struct Impl;std::unique_ptr<Impl> impl_;
public:
  ProcessSynchronization(const ProcessLayout &,ModuleAddressSpace &,unsigned thread_capacity=7);
  ~ProcessSynchronization();
  void register_thread(uint32_t handle,int priority);
  void unregister_thread(uint32_t handle);
  bool update_thread_priority(uint32_t handle,int priority);
  SyncReply lock(uint32_t caller,uint32_t owner,uint64_t address,uint32_t tag,std::function<void()> registered={});
  uint32_t unlock(uint32_t caller,uint64_t address);
  void signal(uint64_t key,int32_t count);
  SyncReply wait_key(uint32_t caller,uint64_t mutex,uint64_t key,uint32_t tag,int64_t timeout);
  // Somente eventos tipados sem produtor no perfil atual; stop host não é Result guest.
  SyncReply wait_unsignaled(uint32_t caller,int64_t timeout,std::function<void()> registered={});
  SyncReply wait_thread_deadline(uint32_t caller,uint64_t deadline_ns,int64_t timeout,
                                 std::function<void()> registered={});
  // O mesmo lock protege o predicado e a publicação da fila pelo serviço AM.
  SyncReply wait_applet_message(std::unique_lock<std::mutex> &,const std::function<bool()> &,int64_t timeout);
  void notify_applet_message();
  void stop_applet_waits(std::unique_lock<std::mutex> &);
  void stop_host_waits();
  // O chamador mantém o lock do processo e não reentra no sincronizador.
  bool with_parked_workers(std::span<const uint32_t>,uint64_t source,uint64_t destination,
                           uint64_t size,const std::function<void()> &,ParkedWorkersFailure *failure=nullptr);
  // Publicação síncrona sob os dois mutexes. As faixas não podem tocar
  // os words de nenhum waiter, inclusive os que já tenham sido sinalizados.
  bool with_parked_workers(std::span<const uint32_t>,std::span<const HostRetryRange>,
                           const std::function<void()> &,ParkedWorkersFailure *failure=nullptr);
  size_t waiters() const;
  // Diagnostic only: never blocks or reads the guest wait word.
  std::optional<std::vector<SyncWaitObservation>> try_observe_waiters() const;
private:
  bool with_parked_ranges(std::span<const uint32_t>,std::span<const HostRetryRange>,bool alias,
                          const std::function<void()> &,ParkedWorkersFailure *);
};
void apply_wait_result(Context &,const Site &,uint32_t result,uint32_t index);
void apply_sync_result(Context &,const Site &,uint32_t result);
}
