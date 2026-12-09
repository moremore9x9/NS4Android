#pragma once
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <exception>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <span>
#include <stdexcept>
#include <utility>

namespace ns4::nce {
struct HostRetryRange {
  uint64_t address=0,size=0;
  bool valid() const {return address && size && size<=UINT64_MAX-address;}
  bool disjoint(const HostRetryRange &other) const {
    return valid() && other.valid() &&
      (address+size<=other.address || other.address+other.size<=address);
  }
};
// Um novo alias nunca pode tocar ranges já comprometidos com outro executor.
// A prova geométrica não substitui a validação de VMAs nem a guarda de waits.
inline bool alias_map_disjoint(uint64_t source,uint64_t destination,uint64_t size,
                              std::span<const HostRetryRange> protected_ranges) {
  const HostRetryRange src{source,size},dst{destination,size};
  return src.disjoint(dst) && std::all_of(protected_ranges.begin(),protected_ranges.end(),[&](const auto &range){
    return src.disjoint(range) && dst.disjoint(range);
  });
}
// A inversão só dispensa a guarda de admissão para um par exato sem
// thread_users. Todos os demais aliases continuam protegidos (duas VAs).
template<class Aliases>
bool alias_registry_disjoint(unsigned svc,uint64_t owner,uint64_t generation,
    uint64_t source,uint64_t destination,uint64_t size,const Aliases &aliases) {
  if((svc!=4 && svc!=5) || !owner || !generation || !size ||
      ((source|destination|size)&4095u) || !HostRetryRange{source,size}.disjoint({destination,size}))return false;
  bool exact=false;
  for(const auto &a:aliases) {
    if(a.owner!=owner || a.generation!=generation || !a.identity)return false;
    if(svc==5 && a.source==source && a.destination==destination && a.size==size) {
      if(a.thread_users || exact)return false;
      exact=true;continue;
    }
    const HostRetryRange src{source,size},dst{destination,size};
    if(!src.disjoint({a.source,a.size}) || !src.disjoint({a.destination,a.size}) ||
       !dst.disjoint({a.source,a.size}) || !dst.disjoint({a.destination,a.size}))return false;
  }
  return svc==4 || exact;
}
// Estado exclusivamente host, observado sob o mesmo process_mutex.
// Não muda o estado Horizon da thread e não autoriza acesso ao guest.
class HostRetryBoundary {
  bool active_=false;
  std::span<const HostRetryRange> protected_{};
public:
  bool active() const {return active_;}
  bool permits_alias(uint64_t source,uint64_t destination,uint64_t size) const {
    if(!active_ || protected_.empty())return false;
    const HostRetryRange src{source,size},dst{destination,size};
    return std::all_of(protected_.begin(),protected_.end(),[&](const auto &range){
      return src.disjoint(range) && dst.disjoint(range);
    });
  }
  // A operação pode soltar/reobter este mutex (CV ou I/O privado).
  // O observador só consulta o marcador com o mesmo mutex adquirido.
  // Nunca publicar um marcador para código que toca backing guest sem lock.
  template<class Operation>
  decltype(auto) during(std::unique_lock<std::mutex> &lock,std::span<const HostRetryRange> ranges,Operation &&operation) {
    if(!lock.owns_lock() || active_)throw std::logic_error("invalid host wait boundary");
    protected_=ranges;active_=true;
    struct Reset {
      HostRetryBoundary &boundary;std::unique_lock<std::mutex> &lock;
      ~Reset(){if(!lock.owns_lock())std::terminate();boundary.active_=false;boundary.protected_={};}
    } reset{*this,lock};
    return std::forward<Operation>(operation)();
  }
  template<class Pause>
  void pause(std::unique_lock<std::mutex> &lock,std::span<const HostRetryRange> ranges,Pause &&wait) {
    during(lock,ranges,[&]{
      lock.unlock();
      try {std::forward<Pause>(wait)();}
      catch(...) {lock.lock();throw;}
      lock.lock();
    });
  }
};
// Rendezvous cooperativo: pedido NÃO equivale a prova de quiescência.
// Cada peer só se torna elegível ao entrar num callback host protegido pelo
// process_mutex. Não suspende sinais, não pula instruções e não estaciona
// executores ainda em guest. A lease é retirada sob o mesmo mutex.
class HostAliasRendezvous {
  uint32_t owner_=0;
  std::condition_variable cv_;
public:
  class Request {
    HostAliasRendezvous &gate_;
    std::unique_lock<std::mutex> &lock_;
    uint32_t caller_=0;
  public:
    Request(HostAliasRendezvous &gate,std::unique_lock<std::mutex> &lock,uint32_t caller)
      :gate_(gate),lock_(lock) {
      if(!lock.owns_lock() || !caller)throw std::logic_error("invalid alias rendezvous");
      if(!gate_.owner_){gate_.owner_=caller;caller_=caller;}
    }
    Request(const Request&)=delete;
    ~Request(){if(caller_){if(!lock_.owns_lock() || gate_.owner_!=caller_)std::terminate();gate_.owner_=0;gate_.cv_.notify_all();}}
  };
  uint32_t owner()const noexcept {return owner_;} // process_mutex held
  template<class Stopped>
  void park(std::unique_lock<std::mutex> &lock,uint32_t caller,HostRetryBoundary &boundary,
            std::span<const HostRetryRange> ranges,Stopped &&stopped) {
    if(!lock.owns_lock())throw std::logic_error("alias rendezvous without lock");
    if(!owner_ || owner_==caller || stopped())return;
    boundary.during(lock,ranges,[&]{
      while(owner_ && owner_!=caller && !stopped())
        cv_.wait_for(lock,std::chrono::milliseconds(5));
    });
  }
};
// Exclusive GPU submission across private replay. All observers own the
// same process mutex; the lease remains published while Vulkan runs unlocked.
class HostGpuSubmissionGate {
  uint32_t owner_=0;
  std::condition_variable cv_;
public:
  uint32_t owner()const noexcept{return owner_;}
  // Wait only while the caller is at an authenticated host IPC boundary.
  // The observer holds the same process_mutex. A wait is not GPU completion.
  template<class Stopped>
  bool wait_available(std::unique_lock<std::mutex> &lock,uint32_t caller,
                      std::chrono::steady_clock::time_point deadline,Stopped &&stopped) {
    if(!lock.owns_lock() || !caller || owner_==caller)throw std::logic_error("invalid GPU gate wait");
    while(owner_ && !stopped()) {
      const auto now=std::chrono::steady_clock::now();
      if(now>=deadline)return false;
      cv_.wait_until(lock,std::min(deadline,now+std::chrono::milliseconds(5)));
    }
    return !stopped() && !owner_;
  }
  class Lease {
    HostGpuSubmissionGate &gate_;std::unique_lock<std::mutex> &lock_;uint32_t owner_=0;
  public:
    Lease(HostGpuSubmissionGate &gate,std::unique_lock<std::mutex> &lock,uint32_t caller):gate_(gate),lock_(lock){
      if(!lock.owns_lock() || !caller)throw std::logic_error("invalid GPU submission gate");
      if(!gate_.owner_){gate_.owner_=caller;owner_=caller;}
    }
    Lease(const Lease&)=delete;
    explicit operator bool()const noexcept{return owner_!=0;}
    ~Lease(){if(owner_){if(!lock_.owns_lock() || gate_.owner_!=owner_)std::terminate();gate_.owner_=0;gate_.cv_.notify_all();}}
  };
};
// Admissão host ao mutex do processo. O marcador só permanece ativo
// enquanto a thread está impedida de ultrapassar a aquisição do mutex.
// Consultar com o MESMO mutex adquirido pelo observador; não é um wait Horizon.
class HostMutexAdmission {
  std::atomic<bool> waiting_{false};
  std::atomic<const std::mutex*> mutex_{nullptr};
  std::atomic<uint64_t> site_{0};
public:
  bool waiting() const noexcept {return waiting_.load(std::memory_order_acquire);}
  uint64_t last_site() const noexcept {return site_.load(std::memory_order_relaxed);}
  // Só há prova de exclusão enquanto o observador possui o MESMO mutex.
  bool blocks_guest(const std::unique_lock<std::mutex> &observer,const std::mutex &process_mutex) const noexcept {
    return observer.owns_lock() && observer.mutex()==&process_mutex && waiting() &&
      mutex_.load(std::memory_order_acquire)==&process_mutex;
  }
  std::unique_lock<std::mutex> acquire(std::mutex &mutex,uint64_t site=0) {
    mutex_.store(&mutex,std::memory_order_relaxed);
    site_.store(site,std::memory_order_relaxed);
    waiting_.store(true,std::memory_order_release);
    try {
      std::unique_lock lock(mutex);
      // Limpar ANTES de qualquer acesso guest sob este mutex.
      waiting_.store(false,std::memory_order_release);
      return lock;
    } catch(...) {
      waiting_.store(false,std::memory_order_release);
      throw;
    }
  }
};
} // namespace ns4::nce
