// Contratos de criação parada; não executa código do jogo nem pthread guest.
#include "nce/worker_thread.hpp"
#include "nce/process_sync.hpp"
#include <thread>
#include <future>
#include <cstring>
#include <algorithm>
#include <type_traits>
static_assert(!std::is_copy_constructible_v<ns4::nce::WorkerThread>);
#include <iostream>
#include <sys/mman.h>
using namespace ns4::nce;
namespace {
unsigned checks=0;
void check(bool b){++checks;if(!b)throw std::runtime_error("worker check="+std::to_string(checks));}
template<class F>void reject(const char *code,F f){try{f();}catch(const Error&e){check(e.code==code);return;}throw std::runtime_error("recusa ausente");}
}
int main(){
 Module m;m.name="sdk";m.image_end=m.header_zero_fill_end=0xc000;m.header_zero_fill_begin=0x3000;
 for(unsigned i=0;i<3;++i){m.segments[i].offset=i*4096;m.segments[i].permissions=i==0?5:i==1?1:3;m.segments[i].bytes.resize(4096);}
 LayoutOptions options;options.guest_base=0x5000000000;ModuleAddressSpace space({m},options);
 if(!space.map_all()){for(auto&r:space.results())if(r.diagnostic.find("errno=17")!=std::string::npos){std::cout<<"FIXTURE_COLLISION errno17\n";return 77;}return 1;}
 struct Page {uint8_t *p=nullptr;~Page(){if(p)munmap(p,8192);}} page;
 void *mapping=mmap(reinterpret_cast<void*>(0x08020000),8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);check(mapping!=MAP_FAILED && mapping==reinterpret_cast<void*>(0x08020000));page.p=static_cast<uint8_t*>(mapping);memset(page.p,0xa5,8192);memset(page.p+512,0,512);
 ProcessMetadata meta;meta.sha256="synthetic-worker-fixture";meta.address_bits=39;meta.address_space_type=3;meta.kernel_capabilities={0x020073b7};
 auto l=fixture_process_layout(7,options.guest_base,meta,space.plan());l.kernel_map_start=0x08000000;l.kernel_map_size=0x1000000000;
 l.auxiliary.push_back({"modeled-tlr-page",0x0801f000,0x08023000});
 l.memory_regions.push_back({7,0x08020000,8192,12,0,3,0,0,false,true});bind_module_query_view(l,space);l.accounting.owner=7;l.accounting.generation=l.accounting.current_generation=1;bind_process_core_capability(l,meta);
 MainThreadBinding main;main.owner=7;main.identity=main.current_identity=99;main.handle=0x20001;main.modeled_id=0x1122334455667788;main.type=1;main.initial_priority=main.effective_priority=44;main.generation=main.current_generation=1;main.valid=main.fixture_initial_main_thread=main.fixture_thread_id=main.modeled_bootstrap_tlr=true;main.guest_tlr=0x08020200;main.thread_pointer=0x08022200;
 GuestWriteView view{7,0x08020000,std::span<uint8_t>(page.p,8192)};initialize_guest_tlr(l,main,view);std::array<uint8_t,4096> original{};memcpy(original.data(),page.p,4096);
 auto base=space.plan()[0].guest_base,src=base+0x2000,dst=l.stack_start+0x100000;
 map_process_stack(l,space,7,dst,src,4096,true);
 Context c;c.pc=base+8;c.tpidrro=main.guest_tlr;c.x[1]=base;c.x[2]=base+0x3000;c.x[3]=dst+0xfe0;c.x[4]=28;c.x[5]=2;c.x[18]=0xabcdef;c.fpcr=0x400000;c.fpsr=0x10;for(auto &v:c.v)v={7,9};
 Context before=c;Site site{SiteKind::Svc,c.pc,8,0,0xd4000101,{}};
 {
 ProcessThreads threads(l,space,main,view,1);
 for(auto fault:{CreationFault::AfterTlr,CreationFault::AfterContext,CreationFault::BeforeHandle}){auto r=threads.create(7,main,c,site,fault);check(r.result && !r.value);check(threads.workers().empty() && !threads.allocated_slots());check(!memcmp(original.data(),page.p,4096) && !space.stack_aliases()[0].thread_users);}
 auto bad=c;bad.x[4]=27;check(threads.create(7,main,bad,site).result==((112u<<9)|1));bad=c;bad.x[5]=3;check(threads.create(7,main,bad,site).result==((113u<<9)|1));bad=c;bad.x[1]=base+4096;check(threads.create(7,main,bad,site).result);bad=c;bad.x[1]++;check(threads.create(7,main,bad,site).result);bad=c;bad.x[3]++;check(threads.create(7,main,bad,site).result);bad=c;bad.x[3]=src+0xfe0;check(threads.create(7,main,bad,site).result);
 reject("PROCESS_OWNER",[&]{threads.create(8,main,c,site);});auto caller=main;caller.current_generation++;reject("THREAD_CALLER",[&]{threads.create(7,caller,c,site);});bad=c;bad.tpidrro+=512;reject("THREAD_CURRENT_TLR",[&]{threads.create(7,main,bad,site);});
 auto r=threads.create(7,main,c,site);check(!r.result && r.value==0x40001);auto t=threads.resolve(7,uint32_t(r.value));
 check(t->state==WorkerState::Initialized && t->id!=r.value && t->id!=main.modeled_id && t->id!=4096 && t->id!=1);check(t->tlr==0x08020400 && t->initial.tpidrro==t->tlr && !t->initial.tpidr);
 check(t->initial.pc==base && t->initial.x[0]==c.x[2] && t->initial.x[31]==c.x[3] && !t->initial.x[30] && t->initial.x[18]!=c.x[18] && (t->initial.x[18]&1));
 check(t->initial.fpcr==c.fpcr && t->initial.fpsr==c.fpsr && !t->initial.nzcv());check(std::all_of(std::begin(t->initial.v),std::end(t->initial.v),[](auto v){return !v.lo && !v.hi;}));
 check(std::all_of(page.p+1024,page.p+1536,[](uint8_t b){return b==0;}));
 check(!memcmp(original.data(),page.p,1024) && !memcmp(original.data()+1536,page.p+1536,4096-1536));check(!memcmp(&before,&c,sizeof(c)));
 auto full=threads.create(7,main,c,site);check(full.result==((132u<<9)|1));
 reject("THREAD_HANDLE",[&]{threads.resolve(7,0x30001);});reject("THREAD_HANDLE",[&]{threads.resolve(7,0x20001);});
 reject("ALIAS_IN_USE",[&]{unmap_process_stack(l,space,7,dst,src,4096,true);});reject("ALIAS_IN_USE",[&]{space.clear();});
 auto saved_generation=l.query_current_generation;l.query_current_generation++;
 reject("THREAD_PROCESS_GENERATION",[&]{threads.resolve(7,uint32_t(r.value));});l.query_current_generation=saved_generation;
 Context mask{};mask.pc=c.pc+4;mask.x[0]=r.value;mask.x[1]=2;mask.x[2]=4;Site ms{SiteKind::Svc,mask.pc,15,0,0xd40001e1,{}};
 check(threads.set_core_mask(7,mask,ms)==0 && t->affinity==4);mask.x[2]=8;check(threads.set_core_mask(7,mask,ms)==((113u<<9)|1));mask.x[2]=1;check(threads.set_core_mask(7,mask,ms)==((116u<<9)|1));mask.x[0]=0x30001;check(threads.set_core_mask(7,mask,ms)==((114u<<9)|1));
 mask.x[0]=main.handle;mask.x[1]=1;mask.x[2]=3;
 check(!threads.set_core_mask(7,mask,ms) && threads.main_core()==1 && threads.main_affinity()==3 && t->affinity==4);
 mask.x[2]=1;check(threads.set_core_mask(7,mask,ms)==((116u<<9)|1) && threads.main_affinity()==3);
 // Filas donor adaptadas: publicação antes do wake, transferência, timeout e cancel host.
 {
 ProcessSynchronization sync(l,space);sync.register_thread(main.handle,44);sync.register_thread(t->handle,28);
 auto address=base+0x4000;auto word=const_cast<uint32_t*>(static_cast<const uint32_t*>(space.resolve(address,4)));
 __atomic_store_n(word,main.handle|0x40000000u,__ATOMIC_RELEASE);
 std::promise<void> published;SyncReply waited;std::thread waiter([&]{waited=sync.lock(t->handle,main.handle,address,t->handle,[&]{published.set_value();});});
 published.get_future().wait();check(sync.waiters()==1);check(!sync.unlock(main.handle,address));waiter.join();check(!waited.result && !waited.host_stop && __atomic_load_n(word,__ATOMIC_ACQUIRE)==t->handle && !sync.waiters());
 check(!sync.unlock(t->handle,address) && !*word);
 check(sync.lock(t->handle,main.handle,address,t->handle).result==0);
 reject("SYNC_ADDRESS",[&]{sync.unlock(main.handle,address+1);});
 check(sync.wait_unsignaled(t->handle,0).result==0xea01);check(sync.wait_unsignaled(t->handle,1000).result==0xea01 && !sync.waiters());
 // O guest produtor pode adquirir o mutex antes de consultar a flag.
 const auto key=address+4;
 auto key_word=word+1;
 __atomic_store_n(word,main.handle,__ATOMIC_RELEASE);
 std::thread cv_waiter([&]{waited=sync.wait_key(main.handle,address,key,main.handle,1000000000);});
 const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(750);
 while(__atomic_load_n(word,__ATOMIC_ACQUIRE)!=0 && std::chrono::steady_clock::now()<deadline)
   std::this_thread::yield();
 uint32_t expected=0;
 const bool flag=__atomic_load_n(key_word,__ATOMIC_ACQUIRE)==1;
 const bool owns=__atomic_compare_exchange_n(word,&expected,t->handle,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
 sync.signal(key,1);
 const bool pending=sync.waiters()==1 && __atomic_load_n(word,__ATOMIC_ACQUIRE)==(t->handle|0x40000000u);
 if(owns)sync.unlock(t->handle,address);
 cv_waiter.join();
 check(flag && owns && pending && !waited.result && !waited.host_stop);
 check(!sync.waiters() && *key_word==0 && *word==main.handle);
 check(sync.wait_key(main.handle,address,key,main.handle,0).result==0xea01 && !*word && !*key_word);
 const std::array<uint32_t,1> parked_handles{main.handle};
 bool ran=false;
 auto mapping=[&]{ran=true;};
 check(!sync.with_parked_workers(parked_handles,address+8,address+16,4,mapping) && !ran);
 __atomic_store_n(word,main.handle,__ATOMIC_RELEASE);
 std::thread infinite_waiter([&]{waited=sync.wait_key(main.handle,address,key,main.handle,-1);});
 const auto park_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(1);
 while(!sync.waiters() && std::chrono::steady_clock::now()<park_deadline)
   std::this_thread::yield();
 const bool overlap=sync.with_parked_workers(parked_handles,key,address+16,4,mapping);
 const bool disjoint=sync.with_parked_workers(parked_handles,address+8,address+16,4,mapping);
 if(disjoint)sync.signal(key,1);else sync.stop_host_waits();
 infinite_waiter.join();
 check(!overlap && disjoint && ran && !waited.result && !waited.host_stop);
 check(!sync.with_parked_workers(parked_handles,address+8,address+16,4,mapping));
 std::mutex ipc_lock;
 bool message_ready=false;
 std::promise<void> checking;
 std::thread applet_waiter([&]{
   std::unique_lock lock(ipc_lock);
   bool announced=false;
   waited=sync.wait_applet_message(lock,[&]{
     if(!announced){checking.set_value();announced=true;}
     return message_ready;
   },1000000000);
 });
 checking.get_future().wait();
 {
   std::unique_lock lock(ipc_lock);
   message_ready=true;
   sync.notify_applet_message();
 }
 applet_waiter.join();check(!waited.result && !waited.host_stop);
 {
   std::unique_lock lock(ipc_lock);
   check(!sync.wait_applet_message(lock,[&]{return message_ready;},0).result);
   check(message_ready);
   message_ready=false;
   check(sync.wait_applet_message(lock,[&]{return message_ready;},0).result==0xea01);
 }
 // Cancelamento simultâneo de espera kernel e CV de serviço sem adquirir IPC mutex.
 std::promise<void> parked,cv_parked;
 SyncReply cv_reply{};
 std::thread waiting([&]{waited=sync.wait_unsignaled(t->handle,-1,[&]{parked.set_value();});});
 std::thread service([&]{std::unique_lock lock(ipc_lock);bool announced=false;
   cv_reply=sync.wait_applet_message(lock,[&]{if(!announced){announced=true;cv_parked.set_value();}return false;},-1);
 });
 parked.get_future().wait();cv_parked.get_future().wait();
 {std::unique_lock lock(ipc_lock);check(sync.waiters()==1);sync.stop_host_waits();}
 waiting.join();service.join();check(waited.host_stop && cv_reply.host_stop && !sync.waiters());
 }
 Context reply=c;apply_create_thread_reply(reply,site,r);check(reply.x[0]==0 && reply.x[1]==r.value && reply.x[18]==c.x[18] && reply.pc==c.pc+4);
 Context failure=c;apply_create_thread_reply(failure,site,{(112u<<9)|1,0});check(failure.x[0] && failure.x[1]==0 && failure.pc==c.pc+4);
 Context start{};start.pc=c.pc+8;start.x[0]=r.value;Site ss{SiteKind::Svc,start.pc,9,0,0xd4000121,{}};
 auto invalid=start;invalid.x[0]=0x30001;check(threads.begin_start(7,invalid,ss).result==((114u<<9)|1));
 t->termination_requested=true;check(threads.begin_start(7,start,ss).result==((59u<<9)|1));t->termination_requested=false;
 check(!threads.begin_start(7,start,ss).result && t->state==WorkerState::LaunchPreparing);check(threads.begin_start(7,start,ss).result==((125u<<9)|1));threads.rollback_start(t);check(t->state==WorkerState::Initialized);
 check(!threads.begin_start(7,start,ss).result);threads.commit_start(t);check(t->state==WorkerState::Runnable);// Somente teste de transição, não execução guest.
 threads.close(7,uint32_t(r.value));reject("THREAD_HANDLE",[&]{threads.resolve(7,uint32_t(r.value));});check(threads.allocated_slots()==1 && space.stack_aliases()[0].thread_users==1 && t->state==WorkerState::Runnable);t->state=WorkerState::HostStopped;t.reset();check(!threads.allocated_slots() && !space.stack_aliases()[0].thread_users);check(!memcmp(original.data(),page.p,4096));
 }
 {
 ProcessThreads recent(l,space,main,view,1,TlrKernelProfile::MesosphereHandle110);auto r=recent.create(7,main,c,site);uint32_t stored=0;memcpy(&stored,page.p+1024+0x110,4);check(stored==r.value);uint64_t user=1;memcpy(&user,page.p+1024+0x1f0,8);check(user==0);recent.close(7,uint32_t(r.value));
 }
 {
 ProcessThreads duplicate(l,space,main,view,2);auto first=duplicate.create(7,main,c,site);auto second=duplicate.create(7,main,c,site);check(!first.result && second.result==((106u<<9)|1) && duplicate.workers().size()==1);duplicate.close(7,uint32_t(first.value));
 }
 unmap_process_stack(l,space,7,dst,src,4096,true);
 {
 ProcessThreads full(l,space,main,view);auto request=c;request.x[2]=base+0xa000;
 for(unsigned i=0;i<7;++i)map_process_stack(l,space,7,dst+i*8192,src+i*4096,4096,true);
 {
   ProcessThreads registry(l,space,main,view,4);
   auto parent_request=request;
   auto first=registry.create(7,main,parent_request,site);
   parent_request.x[3]+=8192;
   auto second=registry.create(7,main,parent_request,site);
   auto parent=registry.resolve(7,uint32_t(first.value));
   auto peer=registry.resolve(7,uint32_t(second.value));
   auto child_request=parent_request;child_request.tpidrro=parent->tlr;child_request.x[3]+=8192;
   reject("THREAD_CALLER",[&]{registry.create(7,*parent,parent->id,child_request,site);});
   parent->state=peer->state=WorkerState::Running;
   reject("THREAD_CALLER",[&]{registry.create(7,*parent,peer->id,child_request,site);});
   auto bad=child_request;bad.tpidrro=peer->tlr;
   reject("THREAD_CURRENT_TLR",[&]{registry.create(7,*parent,parent->id,bad,site);});
   reject("PROCESS_OWNER",[&]{registry.create(8,*parent,parent->id,child_request,site);});
   ++l.query_current_generation;
   reject("THREAD_PROCESS_GENERATION",[&]{registry.create(7,*parent,parent->id,child_request,site);});
   --l.query_current_generation;
   check(registry.create(7,*parent,parent->id,child_request,site,CreationFault::BeforeHandle).result &&
         registry.allocated_slots()==2 && !space.stack_aliases()[2].thread_users);
   auto peer_request=child_request;peer_request.tpidrro=peer->tlr;peer_request.x[3]+=8192;
   std::mutex dispatch;
   const auto submit=[&](const WorkerThread &caller,Context frame){
     std::lock_guard lock(dispatch);
     return registry.create(7,caller,caller.id,frame,site);
   };
   auto pending=std::async(std::launch::async,submit,std::cref(*parent),child_request);
   const auto other=submit(*peer,peer_request);
   const auto created=pending.get();
   check(!created.result && !other.result && created.value!=other.value);
   const auto child=registry.resolve(7,uint32_t(created.value));
   check(child->state==WorkerState::Initialized && child->tlr!=parent->tlr &&
         child->initial.x[0]==child_request.x[2] && child->initial.x[31]==child_request.x[3] &&
         !child->initial.fpcr && !child->initial.fpsr);
   apply_create_thread_reply(child_request,site,created);
   check(!child_request.x[0] && child_request.x[1]==created.value &&
         child_request.tpidrro==parent->tlr && alias_host_permissions(src+8192)=="---p");
   reject("THREAD_EXIT_STATE",[&]{registry.complete_exit(*child);});
   auto started=child_request;started.pc+=4;started.x[0]=child->handle;
   Site start_call{SiteKind::Svc,started.pc,9,0,0xd4000121,{}};
   check(!registry.begin_start(7,started,start_call).result);
   registry.commit_start(child);
   child->state=WorkerState::Running;
   reject("THREAD_EXIT_STATE",[&]{registry.complete_exit(*child);});
   child->guest_exit_observed=true;
   registry.complete_exit(*child);
   check(child->state==WorkerState::Exited && child->guest_exit_observed &&
         space.stack_aliases()[2].thread_users==0 && registry.allocated_slots()==4);
   registry.close(7,child->handle);
   check(!child->handle_open && registry.allocated_slots()==3);
 }
 for(unsigned i=0;i<6;++i){request.x[3]=dst+i*8192+0xfe0;auto r=full.create(7,main,request,site);check(!r.result && full.resolve(7,uint32_t(r.value))->tlr==0x08020400+i*512);}
 request.x[3]=dst+6*8192+0xfe0;check(full.create(7,main,request,site).result==((132u<<9)|1) && full.allocated_slots()==6);
 while(!full.workers().empty())full.close(7,full.workers().back()->handle);
 check(!full.allocated_slots());
 ProcessThreads expanded(l,space,main,view,7);
 ProcessSynchronization expanded_sync(l,space,8);
 expanded_sync.register_thread(main.handle,main.effective_priority);
 for(unsigned i=0;i<7;++i) {
   request.x[3]=dst+i*8192+0xfe0;
   auto created=expanded.create(7,main,request,site);
   check(!created.result && expanded.resolve(7,uint32_t(created.value))->tlr==0x08020400+i*512);
   expanded_sync.register_thread(uint32_t(created.value),int(request.x[4]));
 }
 reject("SYNC_CAPACITY",[&]{expanded_sync.register_thread(0x50000,44);});
 const auto closed_handle=expanded.workers().front()->handle;
 expanded_sync.unregister_thread(closed_handle);
 check(expanded_sync.wait_unsignaled(closed_handle,0).result==((114u<<9)|1));
 expanded_sync.register_thread(0x50000,44);
 check(expanded_sync.wait_unsignaled(0x50000,0).result==0xea01);
 reject("SYNC_CAPACITY",[&]{expanded_sync.register_thread(0x50001,44);});
 check(expanded.allocated_slots()==7 && page.p[4096]==0 && page.p[4096+512]==0xa5);
 const auto timed_worker=expanded.workers().back()->handle;
 const auto lease_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
 const auto deadline_ns=std::chrono::duration_cast<std::chrono::nanoseconds>(lease_deadline.time_since_epoch()).count();
 std::promise<void> parked;
 auto started=parked.get_future();
 auto timer=std::async(std::launch::async,[&]{
   return expanded_sync.wait_thread_deadline(timed_worker,uint64_t(deadline_ns),-1,[&]{parked.set_value();});
 });
 started.wait();
 bool lease_allowed=false;
 check(expanded_sync.with_parked_workers(std::span(&timed_worker,1),src,dst,4096,[&]{lease_allowed=true;}));
 expanded_sync.stop_host_waits();
 check(lease_allowed && timer.get().host_stop && !expanded_sync.waiters());
 while(!expanded.workers().empty())expanded.close(7,expanded.workers().back()->handle);
 check(!expanded.allocated_slots() && page.p[4096]==0xa5);
 for(unsigned i=0;i<7;++i)unmap_process_stack(l,space,7,dst+i*8192,src+i*4096,4096,true);
 }
 check(!memcmp(original.data(),page.p,4096));
 space.clear();check(space.map_all());auto recreated=fixture_process_layout(7,options.guest_base,meta,space.plan());recreated.kernel_map_start=l.kernel_map_start;recreated.kernel_map_size=l.kernel_map_size;recreated.auxiliary=l.auxiliary;recreated.memory_regions=l.memory_regions;recreated.accounting.owner=7;recreated.accounting.generation=recreated.accounting.current_generation=space.generation();bind_module_query_view(recreated,space);bind_process_core_capability(recreated,meta);
 auto new_main=main;new_main.generation=new_main.current_generation=space.generation();map_process_stack(recreated,space,7,dst,src,4096,true);
 {ProcessThreads fresh(recreated,space,new_main,view);check(!fresh.allocated_slots() && fresh.workers().empty());reject("THREAD_HANDLE",[&]{fresh.resolve(7,0x40001);});}
 unmap_process_stack(recreated,space,7,dst,src,4096,true);check(!memcmp(original.data(),page.p,4096));
 std::cout<<"{\"status\":\"PASS\",\"checks\":"<<checks<<",\"worker_executed\":false,\"rollback\":true,\"independent_tlr_context\":true}\n";
}
