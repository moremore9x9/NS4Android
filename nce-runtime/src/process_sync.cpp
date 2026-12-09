// Adaptado de Brandon04Gonzalez/p5r-android kernel.cpp3afe5bcb, MIT.
// Copyright2026 BelmanteGu/Brandon; licença third_party/notices/P4G-MIT.txt.
// NS4: validação de backing/geração, filas bounded, tags tipadas e stop host sem Result guest.
#include "nce/process_sync.hpp"
#include "nce/host_retry_boundary.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <vector>
namespace ns4::nce {
namespace {constexpr uint32_t mask=0x40000000;uint32_t rc(unsigned n){return (n<<9)|1;}}
struct ProcessSynchronization::Impl {
  const ProcessLayout &layout;ModuleAddressSpace &space;uint64_t generation;
  mutable std::mutex mutex;bool stopping=false;
  struct Identity {uint32_t tag=0;int priority=0;};std::vector<Identity> identities;
  struct Waiter {uint32_t caller=0,owner=0,tag=0;uint64_t address=0,key=0,cleanup_key=0;uint32_t *mutex_word=nullptr;int priority=0;bool wake=false,stop=false,infinite=false,unsignaled=false,refresh=false;std::condition_variable cv;};
  std::vector<Waiter*> active;
  std::condition_variable message_cv;
  std::atomic<bool> message_stop{false}; // Cancelamento host independente do mutex de IPC.
  Impl(const ProcessLayout &l,ModuleAddressSpace&s,unsigned capacity):layout(l),space(s),generation(s.generation()) {
    if(!capacity || capacity>64)throw Error("SYNC_CAPACITY","sync",capacity,"capacidade de threads fora do limite");
    identities.resize(capacity);
    active.reserve(capacity);
  }
  uint32_t *word(uint64_t address){
    validate_process_layout(layout,layout.owner);
    if(generation!=space.generation() || layout.query_generation!=generation || layout.query_current_generation!=generation)throw Error("SYNC_GENERATION","sync",address,"processo expirado");
    auto r=query_process_memory(layout,layout.owner,address);
    if((address&3) || r.permission!=3 || r.attribute || address<r.base || r.size<4 || address-r.base>r.size-4)throw Error("SYNC_ADDRESS","sync",address,"word4 RW proprietária exigida");
    return const_cast<uint32_t*>(static_cast<const uint32_t*>(space.resolve(address,4)));
  }
  const Identity *identity(uint32_t tag){for(const auto&i:identities)if(i.tag==tag)return &i;return nullptr;}
  static uint32_t load(uint32_t*p){return __atomic_load_n(p,__ATOMIC_ACQUIRE);}
  static void store(uint32_t*p,uint32_t value){__atomic_store_n(p,value,__ATOMIC_RELEASE);}
  void unlock_owned(uint32_t caller,uint64_t address,uint32_t *p){
    Waiter *next=nullptr;for(auto w:active)if(!w->wake && !w->stop && !w->key && w->address==address && w->owner==caller && (!next || w->priority<next->priority))next=w;
    if(!next){store(p,0);return;}
    bool more=false;for(auto w:active)if(w!=next && !w->wake && !w->stop && !w->key && w->address==address && w->owner==caller){w->owner=next->tag;more=true;}
    store(p,next->tag|(more?mask:0));next->wake=true;next->cv.notify_one();
  }
};
ProcessSynchronization::ProcessSynchronization(const ProcessLayout&l,ModuleAddressSpace&s,unsigned capacity)
    :impl_(std::make_unique<Impl>(l,s,capacity)){}
ProcessSynchronization::~ProcessSynchronization(){if(!impl_->active.empty())std::terminate();}
void ProcessSynchronization::register_thread(uint32_t tag,int priority){
  auto &p=*impl_;
  std::lock_guard lock(p.mutex);
  if(!tag || tag>=mask || priority<0 || priority>63)
    throw Error("SYNC_THREAD","sync",tag,"tag/prioridade inválida");
  if(const auto existing=p.identity(tag)){
    if(existing->priority!=priority)throw Error("SYNC_THREAD","sync",tag,"identidade conflitante");
    return;
  }
  const auto slot=std::find_if(p.identities.begin(),p.identities.end(),[](const auto &i){return !i.tag;});
  if(slot==p.identities.end())throw Error("SYNC_CAPACITY","sync",tag,"registro de identidades cheio");
  *slot={tag,priority};
}
bool ProcessSynchronization::update_thread_priority(uint32_t tag,int priority){
  auto &p=*impl_;std::lock_guard lock(p.mutex);
  if(!tag || priority<0 || priority>63 || p.stopping)return false;
  auto i=std::find_if(p.identities.begin(),p.identities.end(),[&](const auto &entry){return entry.tag==tag;});
  if(i==p.identities.end())return false;
  i->priority=priority;
  for(auto *w:p.active)if(w->caller==tag)w->priority=priority;
  return true;
}
void ProcessSynchronization::unregister_thread(uint32_t tag){
  auto &p=*impl_;
  std::lock_guard lock(p.mutex);
  const auto slot=std::find_if(p.identities.begin(),p.identities.end(),[&](const auto &i){return i.tag==tag;});
  if(!tag || slot==p.identities.end() ||
     std::any_of(p.active.begin(),p.active.end(),[&](const auto *w){return w->caller==tag;}))
    throw Error("SYNC_THREAD","sync",tag,"identidade ausente ou ainda em espera");
  *slot={};
}
SyncReply ProcessSynchronization::lock(uint32_t caller,uint32_t owner,uint64_t address,uint32_t tag,std::function<void()> registered){
  auto &p=*impl_;std::unique_lock lock(p.mutex);auto word=p.word(address);
  if(p.stopping)return {0,true};
  if(caller!=tag || !p.identity(caller))return {rc(114),false};
  if(Impl::load(word)!=(owner|mask))return {};
  if(!p.identity(owner))return {rc(114),false};
  if(p.active.size()>=p.identities.size())return {rc(103),false};
  Impl::Waiter w;w.caller=caller;w.owner=owner;w.tag=tag;w.address=address;w.priority=p.identity(caller)->priority;
  p.active.push_back(&w);if(registered)registered();
  w.cv.wait(lock,[&]{return w.wake || w.stop;});p.active.erase(std::find(p.active.begin(),p.active.end(),&w));return {0,w.stop};
}
uint32_t ProcessSynchronization::unlock(uint32_t caller,uint64_t address){auto &p=*impl_;std::lock_guard lock(p.mutex);auto word=p.word(address);if(!p.identity(caller))return rc(114);p.unlock_owned(caller,address,word);return 0;}
// Publicação antes de liberar o mutex e transferência CV→mutex adaptadas de
// P5R kernel.cpp::svc_wait_process_wide_key / svc_signal_process_wide_key
// em 6a0a13b9af5df3b5dc45d9d5b61bad7f78e3df4e (MIT).
SyncReply ProcessSynchronization::wait_key(uint32_t caller,uint64_t address,uint64_t key,uint32_t tag,int64_t timeout){
  auto &p=*impl_;
  if(address==key)return {rc(102),false};
  std::unique_lock lock(p.mutex);
  auto mutex_word=p.word(address),key_word=p.word(key);
  if(p.stopping)return {0,true};
  if(caller!=tag || !p.identity(caller))return {rc(114),false};
  if((Impl::load(mutex_word)&~mask)!=caller)return {rc(125),false};
  if(p.active.size()>=p.identities.size())return {rc(103),false};
  Impl::Waiter w;
  w.caller=caller;w.tag=tag;w.address=address;w.key=key;w.cleanup_key=key;w.mutex_word=mutex_word;w.priority=p.identity(caller)->priority;
  w.infinite=timeout<0;
  p.active.push_back(&w);
  Impl::store(key_word,1);
  p.unlock_owned(caller,address,mutex_word);
  auto ready=[&]{return w.wake || w.stop;};
  if(timeout<0)w.cv.wait(lock,ready);
  else if(timeout>0)w.cv.wait_for(lock,std::chrono::nanoseconds(timeout),ready);
  p.active.erase(std::find(p.active.begin(),p.active.end(),&w));
  if(std::none_of(p.active.begin(),p.active.end(),[&](auto other){return other->key==key;}))
    Impl::store(key_word,0);
  return {w.wake?0:rc(117),w.stop};
}
void ProcessSynchronization::signal(uint64_t key,int32_t count){
  auto &p=*impl_;
  key&=~uint64_t(3);
  std::lock_guard lock(p.mutex);
  auto key_word=p.word(key);
  if(count==0)count=-1;
  while(!p.stopping && count!=0){
    Impl::Waiter *next=nullptr;
    for(auto w:p.active)
      if(w->key==key && (!next || w->priority<next->priority))next=w;
    if(!next)break;
    next->key=0;
    auto current=Impl::load(next->mutex_word);
    while(!__atomic_compare_exchange_n(next->mutex_word,&current,current?current|mask:next->tag,
        false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)){}
    if(current)next->owner=current&~mask;
    else {next->wake=true;next->cv.notify_one();}
    if(count>0)--count;
  }
  Impl::store(key_word,std::any_of(p.active.begin(),p.active.end(),[&](auto w){return w->key==key;})?1:0);
}
SyncReply ProcessSynchronization::wait_unsignaled(uint32_t caller,int64_t timeout,std::function<void()> registered){
  auto&p=*impl_;std::unique_lock lock(p.mutex);
  if(p.stopping)return {0,true};
  if(!p.identity(caller))return {rc(114),false};
  if(!timeout)return {rc(117),false};
  if(p.active.size()>=p.identities.size())return {rc(103),false};
  Impl::Waiter w;w.caller=caller;w.priority=p.identity(caller)->priority;
  w.infinite=timeout<0;w.unsignaled=true;
  p.active.push_back(&w);if(registered)registered();
  if(timeout<0)w.cv.wait(lock,[&]{return w.stop;});
  else w.cv.wait_for(lock,std::chrono::nanoseconds(timeout),[&]{return w.stop;});
  p.active.erase(std::find(p.active.begin(),p.active.end(),&w));return {rc(117),w.stop};
}
SyncReply ProcessSynchronization::wait_applet_message(std::unique_lock<std::mutex> &lock,
    const std::function<bool()> &ready,int64_t timeout) {
  auto &p=*impl_;
  // O predicado de serviço continua protegido pelo mutex de IPC. Stop host
  // não espera por esse mutex: a fatia limita uma notificação perdida entre
  // o teste atômico e o park. Nunca retorna timeout de fatia ao guest.
  using Clock=std::chrono::steady_clock;
  const auto started=Clock::now();
  for(;;) {
    if(p.message_stop.load(std::memory_order_acquire))return {0,true};
    if(ready())return {};
    const auto elapsed=std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-started).count();
    if(timeout>=0 && elapsed>=timeout)return {rc(117),false};
    const auto slice=timeout<0?50000000ll:std::min<int64_t>(50000000ll,timeout-elapsed);
    p.message_cv.wait_for(lock,std::chrono::nanoseconds(slice),[&]{return p.message_stop.load(std::memory_order_acquire) || ready();});
  }
}
SyncReply ProcessSynchronization::wait_thread_deadline(uint32_t caller,uint64_t deadline_ns,int64_t timeout,
                                                       std::function<void()> registered) {
  auto &p=*impl_;
  std::unique_lock lock(p.mutex);
  if(p.stopping)return {0,true};
  if(!p.identity(caller) || !deadline_ns || deadline_ns>INT64_MAX)return {rc(114),false};
  using Clock=std::chrono::steady_clock;
  const auto now=Clock::now();
  const auto refresh=Clock::time_point(std::chrono::duration_cast<Clock::duration>(std::chrono::nanoseconds(deadline_ns)));
  if(refresh<=now)return {};
  if(!timeout)return {rc(117),false};
  if(p.active.size()>=p.identities.size())return {rc(103),false};
  const auto expires=timeout>0 && std::chrono::nanoseconds(timeout)<refresh-now;
  const auto until=expires?now+std::chrono::nanoseconds(timeout):refresh;
  Impl::Waiter w;
  w.caller=caller;w.refresh=true;
  p.active.push_back(&w);
  if(registered)registered();
  w.cv.wait_until(lock,until,[&]{return w.stop;});
  p.active.erase(std::find(p.active.begin(),p.active.end(),&w));
  return {expires?rc(117):0,w.stop};
}
void ProcessSynchronization::notify_applet_message(){impl_->message_cv.notify_all();}
void ProcessSynchronization::stop_applet_waits(std::unique_lock<std::mutex> &lock){
  if(!lock.owns_lock()) std::terminate();
  impl_->message_stop.store(true,std::memory_order_release);
  notify_applet_message();
}
void apply_wait_result(Context &c,const Site &s,uint32_t result,uint32_t index) {
  if(s.kind!=SiteKind::Svc || c.pc!=s.pc || s.id!=0x18 || s.original!=0xd4000301u)
    throw Error("SYNC_SVC_ABI","sync",s.pc,"WaitSynchronization inválido");
  for(unsigned i=0;i<18;++i)c.x[i]=0;
  c.x[0]=result;c.x[1]=index;c.pc=s.pc+4;
}
void ProcessSynchronization::stop_host_waits(){
  auto &p=*impl_;
  p.message_stop.store(true,std::memory_order_release);
  p.message_cv.notify_all();
  std::lock_guard lock(p.mutex);p.stopping=true;
  for(auto w:p.active){w->stop=true;w->cv.notify_one();}
}
size_t ProcessSynchronization::waiters()const{auto&p=*impl_;std::lock_guard lock(p.mutex);return p.active.size();}
std::optional<std::vector<SyncWaitObservation>> ProcessSynchronization::try_observe_waiters()const{
  auto &p=*impl_;std::unique_lock lock(p.mutex,std::try_to_lock);
  if(!lock.owns_lock())return std::nullopt;
  std::vector<SyncWaitObservation> result;result.reserve(p.active.size());
  for(const auto *w:p.active)result.push_back({w->caller,w->owner,w->tag,w->address,w->key,w->priority,w->wake,w->stop,w->infinite,w->unsignaled,w->refresh});
  return result;
}
bool ProcessSynchronization::with_parked_workers(std::span<const uint32_t> workers,uint64_t source,
    uint64_t destination,uint64_t size,const std::function<void()> &map,ParkedWorkersFailure *failure) {
  const HostRetryRange ranges[]={{source,size},{destination,size}};
  return with_parked_ranges(workers,ranges,source==destination,map,failure);
}
bool ProcessSynchronization::with_parked_workers(std::span<const uint32_t> workers,
    std::span<const HostRetryRange> ranges,const std::function<void()> &map,ParkedWorkersFailure *failure) {
  return with_parked_ranges(workers,ranges,false,map,failure);
}
bool ProcessSynchronization::with_parked_ranges(std::span<const uint32_t> workers,
    std::span<const HostRetryRange> ranges,bool stable_only,const std::function<void()> &map,ParkedWorkersFailure *failure) {
  auto &p=*impl_;
  std::lock_guard lock(p.mutex);
  if(failure)*failure={};
  const auto reject=[&](ParkedWorkersReason reason,uint32_t handle=0,uint64_t address=0){
    if(failure)*failure={reason,handle,address};
    return false;
  };
  if(p.stopping)return reject(ParkedWorkersReason::Stopping);
  if(ranges.empty() || std::any_of(ranges.begin(),ranges.end(),[](const auto &range){return !range.valid();}))
    return reject(ParkedWorkersReason::InvalidRange);
  const auto overlaps=[&](uint64_t word){
    return word && std::any_of(ranges.begin(),ranges.end(),[&](const auto &range) {
      return word<range.address+range.size && range.address<word+4;
    });
  };
  // Alias e commit síncrono por faixas usam a mesma prova de exclusão.
  // O waiter registrado precisa readquirir este mutex para sair do CV,
  // inclusive depois de timeout ou sinal (P5R g_k/block).
  // Proteger também waiters dispensados pela admissão externa; key pode
  // virar zero quando Signal transfere o waiter para a fila do mutex, mas
  // wait_key ainda usa o ponteiro key_word na limpeza.
  for(const auto *w:p.active)
    for(const auto word:{w->address,w->key,w->cleanup_key})
      if(overlaps(word))return reject(ParkedWorkersReason::WaitWordOverlap,w->caller,word);
  for(const auto handle:workers) {
    const auto it=std::find_if(p.active.begin(),p.active.end(),[&](const auto *w){return w->caller==handle;});
    if(it==p.active.end())return reject(ParkedWorkersReason::MissingWaiter,handle);
    const auto &w=**it;
    if(w.stop)return reject(ParkedWorkersReason::StoppedWaiter,handle);
    if(stable_only && ((!w.refresh && (!w.infinite || (!w.unsignaled && !w.key))) || w.wake))
      return reject(ParkedWorkersReason::UnstableWaiter,handle);
  }
  map();
  return true;
}
void apply_sync_result(Context &c,const Site&s,uint32_t result){if(s.kind!=SiteKind::Svc || c.pc!=s.pc || (s.id!=0x1a && s.id!=0x1b && s.id!=0x1c && s.id!=0x1d) || s.original!=(0xd4000001u|(s.id<<5)))throw Error("SYNC_SVC_ABI","sync",s.pc,"opcode/contexto inválido");for(unsigned i=0;i<18;++i)c.x[i]=0;
  c.x[0]=result;c.pc=s.pc+4;}
}
