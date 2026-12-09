#include "nce/fault.hpp"
#include "nce/nso.hpp"
#include <csignal>
#include <array>
#include <atomic>
#include <cstdio>
#include <pthread.h>
#include <sys/syscall.h>
#include <time.h>
#include <cstdint>
#include <mutex>
#include <memory>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>
#if defined(__aarch64__)
extern "C" void ns4_nce_signal_entry(int,siginfo_t*,void*);
extern "C" void ns4_nce_sample_entry(int,siginfo_t*,void*);
namespace {
struct sigaction previous_actions[NSIG]{};
std::atomic<uint64_t> guest_samples{0},host_samples{0},guest_pc{0},host_pc{0};
static_assert(std::atomic<uint64_t>::is_always_lock_free);
// Raw syscalls: do not modify interrupted libc errno or take a stdio lock.
long sample_syscall(long number,long a=0,long b=0,long c=0) noexcept {
  register long x0 asm("x0")=a;register long x1 asm("x1")=b;
  register long x2 asm("x2")=c;register long x8 asm("x8")=number;
  asm volatile("svc #0" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x8) : "memory","cc");
  return x0;
}
}
extern "C" void ns4_nce_sample_context(int,siginfo_t*,void *data,uintptr_t active,uint64_t interrupted_tp) noexcept {
  if(!active || !data)return;
  const auto &m=static_cast<ucontext_t*>(data)->uc_mcontext;
  const auto field=[&](size_t offset){return __atomic_load_n(reinterpret_cast<const uint64_t*>(active+offset),__ATOMIC_RELAXED);};
  const bool guest=interrupted_tp==active;
  char text[1536];unsigned n=0;
  auto put=[&](const char *s){while(*s)text[n++]=*s++;};
  auto hex=[&](uint64_t x){for(int i=15;i>=0;--i)text[n++]="0123456789abcdef"[(x>>(i*4))&15];};
  put("NCE_LIVE_CONTEXT id=");hex(field(0x188));put(" tid=");hex(uint64_t(sample_syscall(SYS_gettid)));
  put(" pc=");hex(m.pc);put(" sp=");hex(m.sp);put(" lr=");hex(m.regs[30]);
  put(" tp=");hex(interrupted_tp);put(" guest_tp=");text[n++]=guest?'1':'0';
  put(" last_callback=");hex(field(0x190));put(" entered=");hex(field(0x198));put(" completed=");hex(field(0x1a0));
  for(unsigned i=0;i<30;++i){put(" x");text[n++]=char('0'+i/10);text[n++]=char('0'+i%10);put("=");hex(m.regs[i]);}
  text[n++]='\n';
  sample_syscall(SYS_write,STDERR_FILENO,reinterpret_cast<long>(text),n);
  (guest?guest_pc:host_pc).store(m.pc,std::memory_order_relaxed);
  (guest?guest_samples:host_samples).fetch_add(1,std::memory_order_release);
}
extern "C" void ns4_nce_signal_fatal(int sig,siginfo_t *info,void *data,uintptr_t active) {
  if(!active && sig>0 && sig<NSIG){
    const auto &old=previous_actions[sig];
    if(old.sa_handler==SIG_IGN)return;
    if(old.sa_handler==SIG_DFL){sigaction(sig,&old,nullptr);raise(sig);return;}
    if(old.sa_flags&SA_RESETHAND){struct sigaction reset{};reset.sa_handler=SIG_DFL;sigemptyset(&reset.sa_mask);sigaction(sig,&reset,nullptr);}
    if(old.sa_flags&SA_SIGINFO)old.sa_sigaction(sig,info,data);else old.sa_handler(sig);
    return;
  }
  // Somente syscalls/write e stack local; nenhum TLS C++, malloc ou lock assíncrono.
  char text[768];unsigned n=0;
  auto put=[&](const char *s){while(*s)text[n++]=*s++;};
  auto hex=[&](uint64_t x){for(int i=15;i>=0;--i)text[n++]="0123456789abcdef"[(x>>(i*4))&15];};
  uint64_t tp,x18;asm volatile("mrs %0,tpidr_el0":"=r"(tp));asm volatile("mov %0,x18":"=r"(x18));
  auto c=static_cast<ucontext_t*>(data);bool t=false,x=false;
  if(active){t=tp==*reinterpret_cast<const uint64_t*>(active+0x108);x=x18==*reinterpret_cast<const uint64_t*>(active+0x130);}
  put("NCE_FATAL signal=");text[n++]='0'+sig/10;text[n++]='0'+sig%10;
  put(" pc=0x");hex(c?c->uc_mcontext.pc:0);put(" addr=0x");hex(info?reinterpret_cast<uintptr_t>(info->si_addr):0);
  put(" thread=0x");hex(active?*reinterpret_cast<const uint64_t*>(active+0x188):0);
  put(" host_tls_restored_before_handler=");text[n++]=t?'1':'0';put(" host_x18_restored=");text[n++]=x?'1':'0';text[n++]='\n';
  // Registradores da instrução interrompida, não os registradores host restaurados.
  // Nunca dereferenciar endereços guest aqui (inclusive PC/LR/SP).
  if(c){
    put("NCE_FATAL_CONTEXT sp=0x");hex(c->uc_mcontext.sp);
    put(" lr=0x");hex(c->uc_mcontext.regs[30]);
    put(" fp=0x");hex(c->uc_mcontext.regs[29]);
    put(" x0=0x");hex(c->uc_mcontext.regs[0]);
    put(" x1=0x");hex(c->uc_mcontext.regs[1]);
    put(" x2=0x");hex(c->uc_mcontext.regs[2]);
    put(" x10=0x");hex(c->uc_mcontext.regs[10]);
    put(" x11=0x");hex(c->uc_mcontext.regs[11]);
    put(" x12=0x");hex(c->uc_mcontext.regs[12]);
    put(" si_code=0x");hex(info?uint32_t(info->si_code):0);text[n++]='\n';
    put("NCE_FATAL_CALLEE_SAVED");
    for(unsigned i=19;i<=28;++i){put(" x");text[n++]=char('0'+i/10);text[n++]=char('0'+i%10);put("=0x");hex(c->uc_mcontext.regs[i]);}
    text[n++]='\n';
  }
  write(STDERR_FILENO,text,n);_exit(128+sig);
}
namespace ns4::nce {
namespace {
// Header da altstack por host thread; assembly encontra pelo SP alinhado64KiB.
struct SignalStack {
  void *mapping=nullptr;uint64_t *header=nullptr;stack_t old{};
  SignalStack(){
    mapping=mmap(nullptr,3*65536,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(mapping==MAP_FAILED)throw Error("SIGNAL_STACK","nce",0,"mmap");
    auto aligned=(reinterpret_cast<uintptr_t>(mapping)+2*65536-1)&~uintptr_t(65535);
    if(mprotect(reinterpret_cast<void*>(aligned),65536,PROT_READ|PROT_WRITE))std::terminate();
    header=reinterpret_cast<uint64_t*>(aligned);header[0]=0x4e43455349475354ull;header[1]=0;
    stack_t st{};st.ss_sp=reinterpret_cast<void*>(aligned+64);st.ss_size=65536-64;
    if(sigaltstack(&st,&old)){munmap(mapping,3*65536);mapping=nullptr;throw Error("SIGNAL_STACK","nce",0,"sigaltstack");}
  }
  ~SignalStack(){if(header[1])std::terminate();sigaltstack(&old,nullptr);munmap(mapping,3*65536);}
};
thread_local std::unique_ptr<SignalStack> signal_stack;
std::once_flag installed,sample_installed;
std::atomic<bool> sampling_enabled{false};
std::mutex sample_registry_mutex;
struct SampleTarget {pthread_t thread{};uint64_t identity=0;bool active=false;};
std::array<SampleTarget,128> sample_targets{};
thread_local size_t sample_slot=sample_targets.size();
}
void install_fatal_handlers(){
  if(!signal_stack)signal_stack=std::make_unique<SignalStack>();
  std::call_once(installed,[]{struct sigaction sa{};sa.sa_sigaction=ns4_nce_signal_entry;sa.sa_flags=SA_SIGINFO|SA_ONSTACK;sigemptyset(&sa.sa_mask);sigaddset(&sa.sa_mask,SIGUSR2);
    for(int s:{SIGSEGV,SIGBUS,SIGILL,SIGTRAP,SIGABRT}){
      // Snapshot publicado antes da troca; sinais fora de NCE mantêm o handler anterior.
      if(sigaction(s,nullptr,&previous_actions[s]) || sigaction(s,&sa,nullptr))throw Error("SIGNAL_HANDLER","nce",0,"sigaction");
    }});
}
void enable_execution_sampling(){
  std::call_once(sample_installed,[]{
    struct sigaction previous{},sa{};
    sigset_t mask{};
    if(sigaction(SIGUSR2,nullptr,&previous) || previous.sa_handler!=SIG_DFL ||
       pthread_sigmask(SIG_SETMASK,nullptr,&mask) || sigismember(&mask,SIGUSR2))
      throw Error("SAMPLE_SIGNAL_CONFLICT","nce",SIGUSR2,"SIGUSR2 ocupado/bloqueado");
    sa.sa_sigaction=ns4_nce_sample_entry;sa.sa_flags=SA_SIGINFO|SA_ONSTACK|SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if(sigaction(SIGUSR2,&sa,nullptr))throw Error("SAMPLE_SIGNAL","nce",SIGUSR2,"sigaction");
    sampling_enabled.store(true,std::memory_order_release);
  });
}
void sample_active_executions(){
  // Registry serializes lifetime of pthread_t, never guest state or IPC.
  std::lock_guard lock(sample_registry_mutex);
  for(const auto &target:sample_targets)if(target.active){
    clockid_t clock{};timespec cpu{};
    const bool timed=!pthread_getcpuclockid(target.thread,&clock) && !clock_gettime(clock,&cpu);
    const int rc=pthread_kill(target.thread,SIGUSR2);
    char line[256];const int n=std::snprintf(line,sizeof(line),"NCE_SAMPLE_REQUEST id=%llx cpu_ns=%llu cpu_valid=%u signal_result=%d\n",
      static_cast<unsigned long long>(target.identity),
      static_cast<unsigned long long>(timed?uint64_t(cpu.tv_sec)*1000000000ull+cpu.tv_nsec:0),unsigned(timed),rc);
    if(n>0 && size_t(n)<sizeof(line)) (void)::write(STDERR_FILENO,line,size_t(n));
  }
}
uint64_t execution_sample_count(bool guest){return (guest?guest_samples:host_samples).load(std::memory_order_acquire);}
uint64_t execution_last_sample_pc(bool guest){return (guest?guest_pc:host_pc).load(std::memory_order_relaxed);}
void bind_fatal_execution(uintptr_t tp){
  if(!signal_stack)std::terminate();
  if(!tp && sample_slot!=sample_targets.size()){
    // Stop new requests before retiring the execution block; drain a pending
    // sampling signal while the alternate stack is still registered.
    sigset_t mask{},old{};sigemptyset(&mask);sigaddset(&mask,SIGUSR2);
    if(pthread_sigmask(SIG_BLOCK,&mask,&old))std::terminate();
    {
      std::lock_guard lock(sample_registry_mutex);sample_targets[sample_slot]={};sample_slot=sample_targets.size();
      __atomic_store_n(signal_stack->header+1,uint64_t(0),__ATOMIC_RELEASE);
    }
    timespec zero{};while(sigtimedwait(&mask,nullptr,&zero)==SIGUSR2){}
    if(pthread_sigmask(SIG_SETMASK,&old,nullptr))std::terminate();
    return;
  }
  __atomic_store_n(signal_stack->header+1,uint64_t(tp),__ATOMIC_RELEASE);
  if(tp && sampling_enabled.load(std::memory_order_acquire)){
    std::lock_guard lock(sample_registry_mutex);
    for(size_t i=0;i<sample_targets.size();++i)if(!sample_targets[i].active){
      sample_targets[i]={pthread_self(),*reinterpret_cast<const uint64_t*>(tp+0x188),true};sample_slot=i;return;
    }
    throw Error("SAMPLE_CAPACITY","nce",0,"registry de amostragem cheio");
  }
}
}
#else
namespace ns4::nce {void install_fatal_handlers(){} void bind_fatal_execution(uintptr_t){} }
#endif
