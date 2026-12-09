#pragma once
#include <atomic>
#include <cstdint>

namespace ns4::nce {
// Motivo exclusivamente host: não constitui resultado SVC nem saída Horizon.
// Nos probes finitos conserva-se o limite histórico. No perfil original
// multipage, somente uma captura explicitamente limitada por relógio autoriza
// workers de longa duração (P5R kernel.cpp::thread_main, MIT, c1ac911...).
// Não altera a contagem, os limites de trace nem o timeout do runner.
inline bool worker_event_budget_exceeded(uint64_t events,bool multipage,bool capture_armed) noexcept {
  return !(multipage && capture_armed) && events>(multipage?1048576u:256u);
}
enum class HostStopReason : uint32_t { None, CaptureDeadline, WorkerBudget, WorkerError, WorkerUnsupported, AppRequested };
struct HostStopSnapshot {
  HostStopReason reason=HostStopReason::None;
  uint32_t worker=0;
  explicit operator bool() const noexcept {return reason!=HostStopReason::None;}
};
inline const char *host_stop_name(HostStopReason reason) noexcept {
  switch(reason) {
    case HostStopReason::CaptureDeadline:return "HOST_CAPTURE_DEADLINE";
    case HostStopReason::WorkerBudget:return "WORKER_EXECUTION_BUDGET";
    case HostStopReason::WorkerError:return "WORKER_RUN_HOST_STOP";
    case HostStopReason::WorkerUnsupported:return "WORKER_UNSUPPORTED_HOST_STOP";
    case HostStopReason::AppRequested:return "HOST_APP_STOP";
    case HostStopReason::None:return "NONE";
  }
  return "UNKNOWN";
}
// Publicar o motivo e a identidade juntos, antes de acordar as esperas.
// O primeiro solicitante vence; o teardown não registra uma nova causa.
class HostStopOrigin {
  std::atomic<uint64_t> first_{0};
public:
  bool request(HostStopReason reason,uint32_t worker=0) noexcept {
    if(reason==HostStopReason::None)return false;
    uint64_t expected=0;
    const auto value=(uint64_t(worker)<<32)|uint32_t(reason);
    return first_.compare_exchange_strong(expected,value,std::memory_order_acq_rel,std::memory_order_acquire);
  }
  HostStopSnapshot snapshot() const noexcept {
    const auto value=first_.load(std::memory_order_acquire);
    return {static_cast<HostStopReason>(uint32_t(value)),uint32_t(value>>32)};
  }
};
} // namespace ns4::nce
