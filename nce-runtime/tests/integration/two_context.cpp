// Fixture nativa isolada; usa o Engine/launcher de produção, não código do jogo.
#include "nce/engine.hpp"
#include "nce/native_task.hpp"
#include <algorithm>
#include <atomic>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <csignal>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <sys/mman.h>
using namespace ns4::nce;
namespace {
volatile sig_atomic_t host_signals=0;
void host_signal(int){host_signals=1;}
void check(bool value){if(!value)throw std::runtime_error("TWO_CONTEXT_CONTRACT");}
uint64_t tp(){uint64_t x;asm volatile("mrs %0,tpidr_el0":"=r"(x));return x;}
uint64_t x18(){uint64_t x;asm volatile("mov %0,x18":"=r"(x));return x;}
std::array<uint64_t,2> fp(){std::array<uint64_t,2>x;asm volatile("mrs %0,fpcr":"=r"(x[0]));asm volatile("mrs %0,fpsr":"=r"(x[1]));return x;}
struct Memory {uint8_t *base;Memory(){base=static_cast<uint8_t*>(mmap(nullptr,4*65536,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));check(base!=MAP_FAILED);}~Memory(){munmap(base,4*65536);}};
struct Shared {std::mutex mutex;std::condition_variable cv;bool parked=false,wake=false;unsigned callbacks[2]{};int fault=-1;};
struct Binding {Shared *shared;unsigned index;uint64_t host_tp,host_x18,tlr,initial_tp,next_tp;std::array<uint64_t,2> host_fp;MappedImage *image;uint64_t block=0;};
bool dispatch(void *raw,Engine &e,Context &c,const Site &s){
 auto &b=*static_cast<Binding*>(raw);auto &all=*b.shared;
 if(!b.block)b.block=e.execution_token();check(b.block==e.execution_token());
 check(e.current_identity()==b.index+1 && tp()==b.host_tp && x18()==b.host_x18 && fp()==b.host_fp);
 if(s.kind!=SiteKind::Svc)return false;
 check(c.x[18]==(s.id==0x73?0x27:0x180+b.index));
 check(c.x[16]==0x1616+b.index && c.x[17]==0x1717+b.index && c.nzcv()==0xa0000000);
 for(unsigned i=0;i<32;++i)check(c.v[i].lo==0x1000+b.index*256+i && c.v[i].hi==0x2000+b.index*256+i);
 ++all.callbacks[b.index];
 if(s.id==0x70){
   std::unique_lock lock(all.mutex);
   if(b.index){all.parked=true;all.cv.notify_all();check(all.cv.wait_for(lock,std::chrono::seconds(3),[&]{return all.wake;}));}
   else check(all.cv.wait_for(lock,std::chrono::seconds(3),[&]{return all.parked;}));
 }else if(s.id==0x71){
   if(!b.index){
     bool rejected=false;try{Context nested=c;e.execute_at(nested,*b.image,64,nullptr,nullptr,99);}catch(const Error &error){rejected=error.code=="EXECUTION_REENTRANCY";}check(rejected && e.current_identity()==1);
     rejected=false;try{e.restore_checkpoints();}catch(const Error &error){rejected=error.code=="CHECKPOINT_ACTIVE";}check(rejected);
     rejected=false;try{e.prepare_entry(*b.image,128);}catch(const Error &error){rejected=error.code=="EXECUTION_ENTRY";}check(rejected);
   }
   check(__atomic_load_n(reinterpret_cast<uint32_t*>(c.x[0]),__ATOMIC_ACQUIRE)==1);
   if(b.index)check(__atomic_load_n(reinterpret_cast<uint32_t*>(c.x[0]-4),__ATOMIC_ACQUIRE)==1);
   std::lock_guard lock(all.mutex);if(!b.index){all.wake=true;all.cv.notify_all();}
 }else if(s.id==0x72){check(c.x[12]==b.tlr && c.x[13]==b.initial_tp && c.tpidr==b.next_tp);}
 else if(s.id==0x73){check(c.x[18]==0x27);if(b.index){check(c.x[30]==0);e.stop_checkpoint();return true;}}
 else throw std::runtime_error("UNSUPPORTED_FIXTURE_SVC");
 c.pc=s.pc+4;return true;
}
}
int main(int argc,char **argv){
 try {
  struct sigaction old_signal{};old_signal.sa_handler=host_signal;sigemptyset(&old_signal.sa_mask);check(!sigaction(SIGTRAP,&old_signal,nullptr));
  int fault=argc>1?atoi(argv[1]):-1;Module m;m.name="two-context";m.image_end=m.header_zero_fill_end=0x3000;m.header_zero_fill_begin=0x3000;
  for(unsigned i=0;i<3;++i){m.segments[i].offset=i*4096;m.segments[i].permissions=i==0?5:i==1?1:3;m.segments[i].bytes.resize(4096);}
  const uint32_t body[]={0xd4000e01,0x52800028,0x889ffc08,0xd4000e21,0xd53bd06c,0xd53bd04d,0xd51bd04e,0xd4000e41,0xd28004f2,0xd4000e61,0xd65f03c0};
  memcpy(m.segments[0].bytes.data(),body,sizeof body);memcpy(m.segments[0].bytes.data()+64,body,sizeof body);
  // Fault explícito depois do primeiro trap. LR do fixture é retorno controlado; não worker11J.
  if(fault>=0){uint32_t bad=fault==2?0x14000000:0xf9400010;memcpy(m.segments[0].bytes.data()+(fault==2?1:fault)*64+4,&bad,4);}
  MappedImage image(m,0x5200000000,Engine::kStubReserve);Engine engine(image,RelocationSummary{},true);engine.prepare_entry(image,64);engine.seal();
  Memory mem;Shared shared;shared.fault=fault;std::array<Context,2> c;std::array<Binding,2>b;
  for(unsigned i=0;i<2;++i){auto &ctx=c[i];ctx.x[0]=reinterpret_cast<uintptr_t>(image.writable_data(0x2000+i*4,4));ctx.x[18]=0x180+i;ctx.x[16]=0x1616+i;ctx.x[17]=0x1717+i;ctx.x[31]=reinterpret_cast<uintptr_t>(mem.base)+65536*(i+1)-64;ctx.x[30]=i?0:engine.return_address();ctx.tpidr=0x12000+i*512;ctx.tpidrro=reinterpret_cast<uintptr_t>(mem.base)+131072+i*512;ctx.x[14]=0x16000+i*512;ctx.set_nzcv(0xa0000000);ctx.fpcr=i?0x800000:0x400000;ctx.fpsr=i?0x8000000:0x10;for(unsigned j=0;j<32;++j)ctx.v[j]={0x1000+i*256+j,0x2000+i*256+j};b[i]={&shared,i,0,0,ctx.tpidrro,ctx.tpidr,ctx.x[14],{},&image,0};}
  auto run=[&](unsigned i){b[i].host_tp=tp();b[i].host_x18=x18();b[i].host_fp=fp();
    if(fault==int(i))c[i].x[0]=0;
    check(engine.execute_at(c[i],image,i*64,dispatch,&b[i],i+1)==(i?RunStatus::Checkpoint:RunStatus::Returned));
    check(tp()==b[i].host_tp && x18()==b[i].host_x18 && fp()==b[i].host_fp && c[i].x[18]==0x27 && c[i].tpidr==b[i].next_tp);
  };
  unsigned failed_launches=0;
  for(auto f:{LaunchFault::Create,LaunchFault::Initialize,LaunchFault::BeforeRelease}){NativeTask task;bool entered=false;check(!task.prepare([&]{entered=true;},f));check(task.join_for() && !entered);++failed_launches;}
  NativeTask worker;check(worker.prepare([&]{run(1);}));bool duplicate=false;try{worker.prepare([]{});}catch(...){duplicate=true;}check(duplicate);worker.release();run(0);check(worker.join_for());check(worker.error().empty());
  check(b[0].block && b[1].block && b[0].block!=b[1].block);
  auto hosttp=tp(),hostx=x18();check(!raise(SIGTRAP) && host_signals==1 && tp()==hosttp && x18()==hostx);
  check(shared.callbacks[0]==4 && shared.callbacks[1]==4);
  check(*static_cast<const uint32_t*>(image.at(0x2000,4))==1 && *static_cast<const uint32_t*>(image.at(0x2004,4))==1);
  printf("{\"status\":\"PASS_TWO_CONTEXT_NATIVE_NCE_FIXTURE\",\"contexts\":2,\"blocks_distinct\":true,\"lr_zero_preserved\":true,\"reentrant_rejected\":true,\"callbacks\":[%u,%u],\"host_signal_chain\":true,\"host_restore\":true,\"park_wake\":true,\"shared_release_acquire\":true,\"launch_failure_checks\":%u,\"duplicate_rejected\":true,\"immutable_published_code\":true}\n",shared.callbacks[0],shared.callbacks[1],failed_launches);
 }catch(const std::exception &e){fprintf(stderr,"TWO_CONTEXT_FAILED %s\n",e.what());return 1;}
}
