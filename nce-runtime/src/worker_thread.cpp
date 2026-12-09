#include "nce/worker_thread.hpp"
#include "nce/virtual_core_mask.hpp"
#include <cstdio>
#include <algorithm>
#include <cstring>
namespace ns4::nce {
namespace {
constexpr uint32_t result(unsigned description){return (description<<9)|1;}
void require(bool yes,const char *code){if(!yes)throw Error(code,"thread",0,"contrato de criação parada");}
void svc(const Context &c,const Site &s){require(s.kind==SiteKind::Svc && s.id==8 && s.original==0xd4000101 && c.pc==s.pc,"THREAD_CREATE_ABI");}
}
struct WorkerTlrPool {
  GuestWriteView view;
  std::vector<uint8_t> used;
  std::vector<std::array<uint8_t,512>> previous;
  unsigned allocated() const {return unsigned(std::count(used.begin()+2,used.end(),true));}
  unsigned acquire(){for(unsigned i=2;i<used.size();++i)if(!used[i]){memcpy(previous[i].data(),view.bytes.data()+i*512,512);memset(view.bytes.data()+i*512,0,512);used[i]=true;return i;}throw std::bad_alloc();}
  void release(unsigned i){require(i>=2 && i<used.size() && used[i],"THREAD_TLR_SLOT");memcpy(view.bytes.data()+i*512,previous[i].data(),512);used[i]=false;}
};
WorkerThread::~WorkerThread(){
  // Referências externas não podem sobreviver ao address-space/TLR do processo.
  if(space_)space_->release_stack(owner,generation,alias_identity);
  if(pool_)pool_->release(slot_);
}
ProcessThreads::ProcessThreads(const ProcessLayout &l,ModuleAddressSpace &s,const MainThreadBinding &m,GuestWriteView v,unsigned capacity,TlrKernelProfile profile)
 :layout_(l),space_(s),main_(m),capacity_(capacity),profile_(profile),main_core_(l.ideal_core),main_affinity_(0){
  validate_guest_tlr(l,m,v);(void)process_core_mask(l,m.owner);require(l.query_source==&s && l.query_generation==s.generation() && m.generation==s.generation() && l.accounting.current_generation==s.generation(),"THREAD_PROCESS_GENERATION");
  require(main_core_<64 && (process_core_mask(l,m.owner)&(1ull<<main_core_)),"THREAD_MAIN_CORE");
  main_affinity_=1ull<<main_core_;
  require(capacity && capacity<=v.bytes.size()/512-2,"THREAD_COUNT_PROFILE");
  pool_=std::make_shared<WorkerTlrPool>();pool_->view=v;
  pool_->used.resize(capacity+2);pool_->previous.resize(capacity+2);
  workers_.reserve(capacity);
}
ProcessThreads::~ProcessThreads(){workers_.clear();}
unsigned ProcessThreads::allocated_slots() const{return pool_->allocated();}
std::shared_ptr<WorkerThread> ProcessThreads::resolve(uint64_t owner,uint32_t handle) const {
  validate_process_layout(layout_,owner);
  require(owner==main_.owner && layout_.query_generation==space_.generation() && layout_.query_current_generation==space_.generation(),"THREAD_PROCESS_GENERATION");
  for(const auto &t:workers_)if(t->handle==handle && t->handle_open){require(t->owner==owner && t->generation==space_.generation(),"THREAD_PROCESS_GENERATION");return t;}
  throw Error("THREAD_HANDLE","thread",handle,"handle não é worker aberto deste processo");
}
void ProcessThreads::close(uint64_t owner,uint32_t handle){
  auto t=resolve(owner,handle);
  t->handle_open=false;
  if(t->state==WorkerState::Exited && t->pool_){
    t->pool_->release(t->slot_);
    t->pool_.reset();
  }
  workers_.erase(std::find(workers_.begin(),workers_.end(),t));
}
void ProcessThreads::complete_exit(WorkerThread &t){
  require(t.owner==layout_.owner && t.generation==space_.generation() &&
          t.space_==&space_ && t.pool_==pool_ && t.state==WorkerState::Running &&
          t.guest_exit_observed,"THREAD_EXIT_STATE");
  space_.release_stack(t.owner,t.generation,t.alias_identity);
  t.space_=nullptr;
  if(!t.handle_open){
    t.pool_->release(t.slot_);
    t.pool_.reset();
  }
  t.state=WorkerState::Exited;
}
EntropyReply ProcessThreads::begin_start(uint64_t owner,const Context &c,const Site &s){
  require(c.pc==s.pc && s.kind==SiteKind::Svc && s.id==9 && s.original==0xd4000121,"THREAD_START_ABI");
  if(c.x[0]!=uint32_t(c.x[0]))return {result(114),0};
  std::shared_ptr<WorkerThread> t;
  try{t=resolve(owner,uint32_t(c.x[0]));}catch(const Error&e){if(e.code=="THREAD_HANDLE")return {result(114),0};throw;}
  if(t->termination_requested)return {result(59),0};
  auto expected=WorkerState::Initialized;
  if(!t->state.compare_exchange_strong(expected,WorkerState::LaunchPreparing))return {result(125),0};
  return {0,t->handle};
}
void ProcessThreads::commit_start(const std::shared_ptr<WorkerThread> &t){
  require(t && t->owner==layout_.owner && t->generation==space_.generation(),"THREAD_PROCESS_GENERATION");
  auto expected=WorkerState::LaunchPreparing;require(t->state.compare_exchange_strong(expected,WorkerState::Runnable),"THREAD_START_STATE");
}
void ProcessThreads::rollback_start(const std::shared_ptr<WorkerThread> &t){
  require(t && t->owner==layout_.owner && t->generation==space_.generation(),"THREAD_PROCESS_GENERATION");
  auto expected=WorkerState::LaunchPreparing;require(t->state.compare_exchange_strong(expected,WorkerState::Initialized),"THREAD_START_STATE");
}
uint32_t ProcessThreads::set_core_mask(uint64_t owner,const Context &c,const Site &s){
  require(c.pc==s.pc && s.kind==SiteKind::Svc && s.id==15 && s.original==0xd40001e1,"THREAD_CORE_ABI");
  auto handle=uint32_t(c.x[0]);
  const bool is_main=handle==main_.handle || handle==0xffff8000u;
  std::shared_ptr<WorkerThread> t;
  if(is_main) {
    validate_process_layout(layout_,owner);
    require(owner==main_.owner && layout_.query_generation==space_.generation() &&
            layout_.query_current_generation==space_.generation() &&
            main_.generation==space_.generation(),"THREAD_PROCESS_GENERATION");
  } else {
    try{t=resolve(owner,handle);}catch(const Error &e){if(e.code=="THREAD_HANDLE")return result(114);throw;}
    const auto state=t->state.load();
    if(!can_set_virtual_core_mask(state)) {
      std::fprintf(stderr,"THREAD_CORE_STATE_UNSUPPORTED handle=%x state=%u pc=%llx lr=%llx requested=%d mask=%llx\n",
        handle,unsigned(state),(unsigned long long)c.pc,(unsigned long long)c.x[30],
        int32_t(c.x[1]),(unsigned long long)c.x[2]);
      require(false,"THREAD_EXECUTION_UNSUPPORTED");
    }
  }
  // Chamadores serializam a atualização e as consultas com process_mutex.
  const int32_t previous=is_main?int32_t(main_core_):int32_t(t->core);
  const uint64_t old_mask=is_main?uint64_t(main_affinity_):uint64_t(t->affinity);
  const auto plan=plan_virtual_core_mask(int32_t(c.x[1]),c.x[2],
      process_core_mask(layout_,owner),int32_t(layout_.ideal_core),previous);
  if(!plan.result) {
    if(is_main){main_core_=unsigned(plan.preferred);main_affinity_=plan.mask;}
    else {t->core=plan.preferred;t->affinity=plan.mask;}
  }
  std::fprintf(stderr,"THREAD_CORE_MASK handle=%x target_state=%d pc=%llx lr=%llx requested=%d mask=%llx previous=%d previous_mask=%llx preferred=%d effective_mask=%llx result=%x\n",
      handle,is_main?-1:int(t->state.load()),(unsigned long long)c.pc,(unsigned long long)c.x[30],
      int32_t(c.x[1]),(unsigned long long)c.x[2],previous,(unsigned long long)old_mask,
      plan.result?previous:plan.preferred,(unsigned long long)(plan.result?old_mask:plan.mask),plan.result);
  return plan.result;
}
EntropyReply ProcessThreads::create(uint64_t owner,const MainThreadBinding &caller,const Context &c,const Site &s,CreationFault fault){
  svc(c,s);validate_process_layout(layout_,owner);
  require(owner==main_.owner && caller.owner==owner && caller.valid && caller.identity==main_.identity && caller.current_identity==main_.identity && caller.generation==caller.current_generation && caller.generation==main_.generation,"THREAD_CALLER");
  require(layout_.query_source==&space_ && layout_.query_generation==space_.generation() && layout_.query_current_generation==space_.generation(),"THREAD_PROCESS_GENERATION");
  require(c.tpidrro==main_.guest_tlr,"THREAD_CURRENT_TLR");
  validate_guest_tlr(layout_,caller,pool_->view);
  return create_validated(owner,c,fault,true);
}
EntropyReply ProcessThreads::create(uint64_t owner,const WorkerThread &caller,uint64_t executor_id,const Context &c,const Site &s,CreationFault fault){
  svc(c,s);
  validate_process_layout(layout_,owner);
  require(layout_.query_source==&space_ && layout_.query_generation==space_.generation() &&
          layout_.query_current_generation==space_.generation(),"THREAD_PROCESS_GENERATION");
  // Identidade de execução e slot do chamador pertencem ao registry existente.
  require(owner==main_.owner && caller.owner==owner && caller.generation==space_.generation() &&
          executor_id && executor_id==caller.id && caller.state==WorkerState::Running &&
          caller.pool_==pool_ && caller.space_==&space_,"THREAD_CALLER");
  require(caller.slot_>=2 && caller.slot_<pool_->used.size() && pool_->used[caller.slot_] &&
          caller.tlr==pool_->view.base+caller.slot_*512 && c.tpidrro==caller.tlr,"THREAD_CURRENT_TLR");
  return create_validated(owner,c,fault,false);
}
EntropyReply ProcessThreads::create_validated(uint64_t owner,const Context &c,CreationFault fault,bool inherit_fp_status){
  auto fail=[](unsigned code){return EntropyReply{result(code),0};};
  int priority=int32_t(c.x[4]),core=int32_t(c.x[5]);auto cap=layout_.core_priority_capability;
  if(core==-2)core=layout_.ideal_core; // IdealCoreUseProcessValue, META autenticado.
  unsigned min_priority=(cap>>10)&63,max_priority=(cap>>4)&63;
  if(priority<0 || priority>63 || unsigned(priority)<min_priority || unsigned(priority)>max_priority)return fail(112);
  if(core<0 || core>=64 || !(process_core_mask(layout_,owner)&(1ull<<core)))return fail(113);
  if(workers_.size()>=capacity_ || pool_->allocated()>=capacity_)return fail(132);
  if(next_handle_>=0x50000 || !next_id_ || next_id_==UINT64_MAX)return fail(105);
  uint64_t pc=c.x[1],sp=c.x[3];
  if((pc&3) || (sp&15))return fail(102);
  auto entry=query_process_memory(layout_,owner,pc);bool sdk_entry=false;
  for(size_t i=0;i<space_.modules().size();++i)if(space_.modules()[i].name=="sdk"){
    const auto &text=space_.modules()[i].segments[0];auto base=space_.plan()[i].guest_base+text.offset;
    sdk_entry=space_.image(i) && space_.image(i)->sealed() && pc>=base && pc-base+4<=text.bytes.size();
  }
  if(!sdk_entry || entry.permission!=5)return fail(102);
  const StackAlias *alias=nullptr;
  for(const auto &a:space_.stack_aliases())if(sp>=a.destination+32 && sp<a.destination+a.size && a.owner==owner && a.generation==space_.generation() && !a.thread_users)alias=&a;
  if(!alias)return fail(106);
  auto stack=query_process_memory(layout_,owner,sp);if(stack.type!=11 || stack.permission!=3 || alias_host_permissions(alias->source)!=(space_.shared_heap_range(alias->source,alias->size)?"---s":"---p") || alias_host_permissions(alias->destination)!=(space_.shared_heap_range(alias->source,alias->size)?"rw-s":"rw-p"))return fail(106);
  // Argumento é opaco no ABI Horizon; aqui só exigimos backing RW para o slice SDK selecionado.
  auto arg=query_process_memory(layout_,owner,c.x[2]);if(arg.permission!=3 || c.x[2]>=uint64_t(1)<<39)return fail(102);
  try {
    auto t=std::make_shared<WorkerThread>();t->owner=owner;t->generation=space_.generation();
    auto slot=pool_->acquire();t->slot_=slot;t->pool_=pool_;t->tlr=pool_->view.base+slot*512;
    if(fault==CreationFault::AfterTlr)return fail(104);
    t->handle=next_handle_;t->id=next_id_;t->priority=priority;t->core=core;t->affinity=1ull<<core;
    t->initial.pc=pc;t->initial.x[0]=c.x[2];t->initial.x[31]=sp;t->initial.tpidrro=t->tlr;
    // Mesosphere zera GPR/LR/TPIDR/NZCV/SIMD; X18 recebe CFI randômico odd.
    // Seed determinística controlada substitui somente essa entropia, nunca chamada de Nintendo-observada.
    t->initial.x[18]=(0x4e53435448524541ull^t->id)|1;
    if(inherit_fp_status){t->initial.fpcr=c.fpcr;t->initial.fpsr=c.fpsr;} // Perfil original de bootstrap da main.
    t->current=t->initial;
    if(fault==CreationFault::AfterContext)return fail(103);
    t->alias_identity=alias->identity;space_.retain_stack(owner,t->generation,t->alias_identity);t->space_=&space_;
    if(fault==CreationFault::BeforeHandle)return fail(105);
    if(profile_==TlrKernelProfile::MesosphereHandle110)memcpy(pool_->view.bytes.data()+slot*512+0x110,&t->handle,4);
    workers_.push_back(t); // Capacidade reservada; ponto único de publicação, sem código guest ativo.
    ++next_handle_;++next_id_;return {0,t->handle};
  }catch(const std::bad_alloc&){return fail(104);}
}
void apply_create_thread_reply(Context &c,const Site&s,EntropyReply r){
  svc(c,s);require((!r.result && r.value>=0x40001 && r.value<0x50000) || (r.result && !r.value),"THREAD_CREATE_RESULT");
  // W1=0 no erro é política controlada explícita; o wrapper original ainda fará STR W1.
  for(unsigned i=0;i<18;++i)c.x[i]=0;
  c.x[0]=r.result;c.x[1]=uint32_t(r.value);c.pc=s.pc+4;
}
void apply_core_mask_reply(Context &c,const Site&s,uint32_t result){
  require(c.pc==s.pc && s.kind==SiteKind::Svc && s.id==15 && s.original==0xd40001e1,"THREAD_CORE_ABI");
  for(unsigned i=0;i<18;++i)c.x[i]=0;
  c.x[0]=result;c.pc=s.pc+4;
}
} // namespace ns4::nce
