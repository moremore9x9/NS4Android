// Teste 10: ThreadManagerImpl original completo, com MRS/MSR guest virtualizados
// em traps privados e RET ORIGINAL para uma landing pad RX de diagnostico.
// Nenhum acesso real ao TLS guest e permitido no TLS do Android.
// Todos os patches ocorrem apenas na imagem privada do SDK em memoria.
#include <array>
#include <cerrno>
#include <cinttypes>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <setjmp.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>
#include <vector>

#if defined(__aarch64__)
extern "C" [[noreturn]] void ns4_guest_entry(void*, void*, const void*);
namespace {
constexpr std::size_t kImageSpan=0x01000000;
constexpr std::size_t kCaller=0x338540, kQuery=0x389814, kPriority=0x389864;
constexpr std::size_t kThreadId=0x38997C, kThreadIdSvc=kThreadId+4;
constexpr std::size_t kPreTls=0x3385D0, kUnsafeTlsWrite=0x3385D8;
constexpr std::size_t kPostTls=0x3385DC, kGuestReturn=0x3385EC;
constexpr std::size_t kGotGlobal=0xC3AC90, kGlobal=0xCCC500, kGotCtor=0xC344D0;
constexpr std::size_t kCtor=0x333FB0, kObject=0xCCC088;
constexpr std::size_t kUnknownPlt=0x536930, kGotHelper=0xC33ED0;
constexpr std::uint32_t kHandle=0x20001;
constexpr std::size_t kCallSize=0x10000;
constexpr std::uint32_t kBrkBase=0xD4200000u;
constexpr std::uint32_t kBrkQuery=kBrkBase|(0x0A06u<<5);
constexpr std::uint32_t kBrkPriority=kBrkBase|(0x0A0Cu<<5);
constexpr std::uint32_t kBrkThreadId=kBrkBase|(0x0A25u<<5);
constexpr std::uint32_t kBrkPostTls=kBrkBase|(0x0A34u<<5);
constexpr std::uint32_t kBrkGuestReturn=kBrkBase|(0x0A35u<<5);
constexpr std::uint32_t kBrkPreTls=kBrkBase|(0x0A32u<<5);
constexpr std::uint32_t kBrkUnsafeTls=kBrkBase|(0x0A33u<<5);
constexpr std::uint32_t kExpectedMRS=0xD53BD068u;
constexpr std::uint32_t kExpectedMSR=0xD51BD048u;
constexpr std::uint32_t kExpectedSvcGetId=0xD4000001u|(0x25u<<5);
struct MemoryInfo{std::uint64_t base,size;std::uint32_t type,attr,perm,ipc,device,padding;};
static_assert(sizeof(MemoryInfo)==40,"MemoryInfo incorrecto");
struct GuestSeed{std::uint64_t x0,x1,return_pc;};
static_assert(sizeof(GuestSeed)==24,"GuestSeed layout invalido");
struct GuestStop{std::uint64_t regs[31],sp,pc,pstate;};
struct Section{std::uint32_t off,n;};
static sigjmp_buf gJump;
static volatile sig_atomic_t gStage=-1,gQueryTraps=0,gPriorityTraps=0,gIdTraps=0,gTerminalTraps=0;
static volatile sig_atomic_t gVirtualReadTraps=0,gVirtualWriteTraps=0;
static volatile std::uintptr_t gVirtualTpidr=0;
static volatile sig_atomic_t gPageAtPriority=-1,gPriorityBefore=-1,gInfoCorrectAtPriority=0;
static std::uintptr_t gQueryPC=0,gPriorityPC=0,gIdPC=0,gPreTlsPC=0,gUnsafeTlsPC=0,gPostTlsPC=0,gReturnPadPC=0;
static std::uintptr_t gGuestTlr=0,gExpectedGuestTls=0;
static std::uintptr_t gTlrSlot=0;
static std::uintptr_t gInfoPtr=0,gPagePtr=0,gPriorityPtr=0,gIdPtr=0,gQueryAddress=0,gExpectedSP=0;
static std::uint8_t gExpectedInfo[40]{};
static GuestStop gStop{};
static std::uintptr_t gImageBase=0;
enum class Mode{PreTls,PostTls,FullReturn};
static Mode gMode=Mode::PreTls;
static volatile sig_atomic_t gPriorityWanted=44;
static std::uint64_t gExpectedId=0;
static std::uintptr_t gExpectedObject=0;
static std::uint32_t gInitialStoredHandle=0;
static volatile sig_atomic_t gStoreIdAtTrap=0,gStoredHandleAtTrap=0;
[[noreturn]] void fail_signal(int sig,std::uintptr_t pc,std::uintptr_t address){
    char message[220]{};
    // Fora do signal handler isto seria printf; use somente write para diagnostico.
    int n=0;
    const char* prefix="ERRO NCE: sinal/fault inesperado. signal=";
    while(*prefix && n<100)message[n++]=*prefix++;
    message[n++]=char('0'+((sig/10)%10));message[n++]=char('0'+sig%10);
    const char* t=" PC=0x";while(*t)message[n++]=*t++;
    for(int i=15;i>=0;--i)message[n++]="0123456789abcdef"[(pc>>(i*4))&15u];
    t=" addr=0x";while(*t)message[n++]=*t++;
    for(int i=15;i>=0;--i)message[n++]="0123456789abcdef"[(address>>(i*4))&15u];
    message[n++]='\n';::write(STDERR_FILENO,message,n);::_exit(90+(sig%10));
}
bool equivalent_memory(std::uintptr_t p,const std::uint8_t* expected,std::size_t len){
    const auto* actual=reinterpret_cast<const volatile std::uint8_t*>(p);
    for(std::size_t i=0;i<len;++i) if(actual[i]!=expected[i])return false;
    return true;
}
// Diagnostico async-signal-safe: registra os registradores do salto indireto.
// Nao resolve automaticamente ponteiros do kernel/Nintendo ou imports desconhecidos.
[[noreturn]] void fail_with_context(int sig,std::uintptr_t pc,std::uintptr_t address,
                                    const ucontext_t* uc){
    char out[680]{};
    std::size_t at=0;
    const auto append=[&](const char* p){while(*p && at<sizeof(out)-1)out[at++]=*p++;};
    const auto hex=[&](std::uint64_t v){
        append("0x");
        for(int i=15;i>=0;--i)out[at++]="0123456789abcdef"[(v>>(i*4))&15u];
    };
    const auto dec=[&](unsigned value){
        char tmp[12];unsigned n=0;
        do{tmp[n++]=char('0'+value%10);value/=10;}while(value);
        while(n)out[at++]=tmp[--n];
    };
    append("ERRO NCE: signal=");dec(static_cast<unsigned>(sig));
    append(" PC=");hex(pc);append(" fault_addr=");hex(address);
    if(uc){
        append("\n  X16=");hex(uc->uc_mcontext.regs[16]);
        append(" X17=");hex(uc->uc_mcontext.regs[17]);
        append(" X30(LR)=");hex(uc->uc_mcontext.regs[30]);
        append(" SP=");hex(uc->uc_mcontext.sp);
        append("\n  X0=");hex(uc->uc_mcontext.regs[0]);
        append(" X1=");hex(uc->uc_mcontext.regs[1]);
        append(" X2=");hex(uc->uc_mcontext.regs[2]);
        const auto slot=static_cast<std::uintptr_t>(uc->uc_mcontext.regs[16]);
        if(gImageBase && slot>=gImageBase && slot<gImageBase+kImageSpan){
            append("\n  X16 dentro do SDK: sdk_got_candidate_offset=");
            hex(slot-gImageBase);
        }
        if(pc==0x522050u){
            append("\n  HIPOTESE: JUMP_SLOT ainda com marcador bruto 0x522050.");
        }
    }
    append("\n");
    ::write(STDERR_FILENO,out,at);
    ::_exit(90+(sig%10));
}
void on_signal(int sig,siginfo_t* info,void* ptr){
    auto* uc=static_cast<ucontext_t*>(ptr);
    const auto pc=uc?static_cast<std::uintptr_t>(uc->uc_mcontext.pc):0u;
    const auto addr=info?reinterpret_cast<std::uintptr_t>(info->si_addr):0u;
    if(!uc||!info||sig!=SIGTRAP)fail_with_context(sig,pc,addr,uc);
    if(pc==gQueryPC && gStage==0){
        if(uc->uc_mcontext.regs[0]!=gInfoPtr||uc->uc_mcontext.regs[1]!=gPagePtr||
           uc->uc_mcontext.regs[2]!=gQueryAddress||uc->uc_mcontext.sp!=gExpectedSP-16)
           fail_signal(sig,pc,addr);
        auto* dst=reinterpret_cast<volatile std::uint8_t*>(gInfoPtr);
        for(std::size_t i=0;i<40;++i){if(dst[i]!=0xA5u)fail_signal(sig,pc,addr);dst[i]=gExpectedInfo[i];}
        uc->uc_mcontext.regs[0]=0;uc->uc_mcontext.regs[1]=0;
        for(int i=2;i<=17;++i)uc->uc_mcontext.regs[i]=0;
        uc->uc_mcontext.pc=pc+4;
        ++gQueryTraps;gStage=1;return;
    }
    if(pc==gPriorityPC && gStage==1){
        if(uc->uc_mcontext.regs[0]!=gPriorityPtr||
           static_cast<std::uint32_t>(uc->uc_mcontext.regs[1])!=kHandle||
           uc->uc_mcontext.sp!=gExpectedSP-16)fail_signal(sig,pc,addr);
        gPageAtPriority=static_cast<sig_atomic_t>(*reinterpret_cast<volatile std::uint32_t*>(gPagePtr));
        gPriorityBefore=static_cast<sig_atomic_t>(*reinterpret_cast<volatile std::uint32_t*>(gPriorityPtr));
        gInfoCorrectAtPriority=equivalent_memory(gInfoPtr,gExpectedInfo,40)?1:0;
        uc->uc_mcontext.regs[0]=0;uc->uc_mcontext.regs[1]=static_cast<std::uint32_t>(gPriorityWanted);
        for(int i=2;i<=17;++i)uc->uc_mcontext.regs[i]=0;
        uc->uc_mcontext.pc=pc+4;
        ++gPriorityTraps;gStage=2;return;
    }
    if(pc==gIdPC && gStage==2){
        if(uc->uc_mcontext.regs[0]!=gIdPtr ||
           static_cast<std::uint32_t>(uc->uc_mcontext.regs[1])!=kHandle ||
           uc->uc_mcontext.sp!=gExpectedSP-16)fail_signal(sig,pc,addr);
        // O caller original escreveu Result32=0 em [SP+0x10]
        // antes de passar esse mesmo slot como saida de GetThreadId.
        if(*reinterpret_cast<volatile std::uint32_t*>(gIdPtr)!=0)fail_signal(sig,pc,addr);
        uc->uc_mcontext.regs[0]=0;
        uc->uc_mcontext.regs[1]=gExpectedId;
        for(int i=2;i<=17;++i)uc->uc_mcontext.regs[i]=0;
        uc->uc_mcontext.pc=pc+4;
        ++gIdTraps;gStage=3;return;
    }
    if(gStage==3 && pc==gPreTlsPC){
        gStoreIdAtTrap=(*reinterpret_cast<volatile std::uint64_t*>(
            gExpectedObject+0x1B8)==gExpectedId)?1:0;
        gStoredHandleAtTrap=(*reinterpret_cast<volatile std::uint32_t*>(
            gExpectedObject+0x1B0)==kHandle)?1:0;
        if(gMode==Mode::PreTls){
            for(int i=0;i<31;++i)gStop.regs[i]=uc->uc_mcontext.regs[i];
            gStop.sp=uc->uc_mcontext.sp;gStop.pc=pc;gStop.pstate=uc->uc_mcontext.pstate;
            ++gTerminalTraps;gStage=6;
            siglongjmp(gJump,1);
        }
        // Emulacao do MRS TPIDRRO_EL0 original: retorna base TLR guest.
        // A instrucao ARM64 original foi substituida por BRK na copia RX;
        // o TLS do Bionic/Android nao e consultado nem alterado.
        uc->uc_mcontext.regs[8]=gGuestTlr;
        uc->uc_mcontext.pc=pc+4;
        ++gVirtualReadTraps;gStage=4;return;
    }
    if(gStage==4 && pc==gUnsafeTlsPC && gMode!=Mode::PreTls){
        // O LDR X8,[X8,#0x1F0] ORIGINAL executou entre os dois BRKs.
        if(uc->uc_mcontext.regs[8]!=gExpectedGuestTls ||
           *reinterpret_cast<volatile std::uintptr_t*>(gTlrSlot)!=gExpectedGuestTls)
            fail_signal(sig,pc,addr);
        gVirtualTpidr=uc->uc_mcontext.regs[8];
        uc->uc_mcontext.pc=pc+4;
        ++gVirtualWriteTraps;gStage=5;return;
    }
    if(gStage==5 && pc==gPostTlsPC && gMode==Mode::PostTls){
        for(int i=0;i<31;++i)gStop.regs[i]=uc->uc_mcontext.regs[i];
        gStop.sp=uc->uc_mcontext.sp;gStop.pc=pc;gStop.pstate=uc->uc_mcontext.pstate;
        ++gTerminalTraps;gStage=7;
        siglongjmp(gJump,1);
    }
    if(gStage==5 && pc==gReturnPadPC && gMode==Mode::FullReturn){
        // O RET original de +3385EC saltou para a landing pad RX.
        // Nenhuma instrucao no RET foi alterada.
        for(int i=0;i<31;++i)gStop.regs[i]=uc->uc_mcontext.regs[i];
        gStop.sp=uc->uc_mcontext.sp;gStop.pc=pc;gStop.pstate=uc->uc_mcontext.pstate;
        ++gTerminalTraps;gStage=8;
        siglongjmp(gJump,1);
    }
    // Falhar fechado para qualquer trap imprevisto, especialmente MSR do guest.
    fail_with_context(sig,pc,addr,uc);
}
static std::uint32_t load32(const std::vector<std::uint8_t>& buf,std::size_t& at){
    if(at>buf.size()||buf.size()-at<4)throw 1;
    std::uint32_t x=0;std::memcpy(&x,buf.data()+at,4);at+=4;return x;
}
static std::uint64_t load64(const std::vector<std::uint8_t>& buf,std::size_t& at){
    if(at>buf.size()||buf.size()-at<8)throw 1;
    std::uint64_t x=0;std::memcpy(&x,buf.data()+at,8);at+=8;return x;
}
bool load_sections(const char* path,std::uint8_t* image,std::size_t page){
    std::ifstream in(path,std::ios::binary|std::ios::ate);
    if(!in){std::fprintf(stderr,"ERRO: arquivo de secoes ausente: %s\n",path);return false;}
    const auto len=in.tellg();
    if(len<=0||len>0x2000000){std::fputs("ERRO: pacote fora do limite\n",stderr);return false;}
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(len));
    in.seekg(0);if(!in.read(reinterpret_cast<char*>(buf.data()),len))return false;
    if(buf.size()<40||std::memcmp(buf.data(),"NS4PCK01",8)!=0)return false;
    try{
        std::size_t at=8;
        const auto count=load32(buf,at),bss=load32(buf,at);
        if(count!=3)return false;
        std::array<Section,3> sec{};
        for(auto& s:sec){s.off=load32(buf,at);s.n=load32(buf,at);}
        if(sec[2].off+std::uint64_t(sec[2].n)+bss>kImageSpan)return false;
        if(::mprotect(image,kImageSpan,PROT_READ|PROT_WRITE)!=0)return false;
        for(const auto& s:sec){
            if(s.off+std::uint64_t(s.n)>kImageSpan||at+s.n>buf.size())return false;
            std::memcpy(image+s.off,buf.data()+at,s.n);at+=s.n;
        }
        // Manifesto de relocações internas gerado diretamente do MOD0/.dynamic
        // do SDK original e autenticado por SHA no Manjaro. Nao resolve imports externos.
        if(at>buf.size()||buf.size()-at<16||
           std::memcmp(buf.data()+at,"NS4RELA2",8)!=0)return false;
        at+=8;
        const std::uint32_t reloc_count=load32(buf,at);
        const std::uint32_t unresolved_count=load32(buf,at);
        constexpr std::size_t kRelocRecordBytes=24;
        if(reloc_count>32000||at>buf.size()||
           buf.size()-at!=std::size_t(reloc_count)*kRelocRecordBytes)return false;
        std::uint32_t last_offset=0;
        std::uint64_t helper_target_off=0;
        for(std::uint32_t i=0;i<reloc_count;++i){
            const auto off=load32(buf,at),type=load32(buf,at);
            const auto target=load64(buf,at),raw=load64(buf,at);
            if(type!=257&&type!=1025&&type!=1026&&type!=1027)return false;
            if(off==kGotHelper){
                if(type!=1026)return false;
                helper_target_off=target;
            }
            const bool in_ro=(off>=sec[1].off && std::uint64_t(off)+8<=std::uint64_t(sec[1].off)+sec[1].n);
            const bool in_data=(off>=sec[2].off && std::uint64_t(off)+8<=std::uint64_t(sec[2].off)+sec[2].n+bss);
            if((!in_ro && !in_data) || (off & 7u))return false;
            if(i>0&&off<=last_offset)return false;
            if(target>=kImageSpan)return false;
            std::uint64_t old=0;
            std::memcpy(&old,image+off,8);
            if(old!=raw)return false;
            const auto relocated=reinterpret_cast<std::uintptr_t>(image)+target;
            std::memcpy(image+off,&relocated,8);
            last_offset=off;
        }
        // Sanity checks for all three immediately required original relocations.
        auto got_matches=[&](std::size_t off,std::size_t target){
            std::uintptr_t x=0;std::memcpy(&x,image+off,8);
            return x==reinterpret_cast<std::uintptr_t>(image+target);
        };
        if(helper_target_off==0||helper_target_off>=sec[0].n||
           !got_matches(kGotHelper,helper_target_off))return false;
        std::printf("Helper PLT+%zx -> GOT+%zx -> SDK+%" PRIx64 " (original JUMP_SLOT)\n",
                    kUnknownPlt,kGotHelper,helper_target_off);
        if(!got_matches(kGotGlobal,kGlobal)||
           !got_matches(kGotCtor,kCtor)||
           !got_matches(0xC29D98,0x50A370))return false;
        std::printf("Relocacoes internas originais aplicadas: %u; imports externos pendentes: %u\n",
                    reloc_count,unresolved_count);
        const auto page_floor=[page](std::size_t a){return a&~(page-1);};
        const auto page_end=[page](std::size_t a){return (a+page-1)&~(page-1);};
        const auto region=[&](unsigned i,std::size_t extra=0u){
            return std::array<std::size_t,2>{page_floor(sec[i].off),page_end(std::size_t(sec[i].off)+sec[i].n+extra)};
        };
        const auto tx=region(0),ro=region(1),rw=region(2,bss);
        // Abort if different guest access semantics share host pages.
        if(tx[1]>ro[0]||ro[1]>rw[0]||rw[1]>kImageSpan)return false;
        // Estado de boot controlado: o produtor original nao e executado aqui.
        // Oito bytes correspondem ao STR X0 observado na Fase 4.11.
        const std::uint64_t boot_handle=kHandle;
        std::memcpy(image+kGlobal,&boot_handle,8);
        // Validar instrucao ORIGINAL antes de substituir, sem confiar em offsets cegos.
        std::uint32_t original_svc=0,mrs=0,ldr=0,msr=0,ret=0;
        std::memcpy(&original_svc,image+kThreadIdSvc,4);
        std::memcpy(&mrs,image+kPreTls,4);
        std::memcpy(&ldr,image+kPreTls+4,4);
        std::memcpy(&msr,image+kUnsafeTlsWrite,4);
        std::memcpy(&ret,image+kGuestReturn,4);
        if(original_svc!=kExpectedSvcGetId || mrs!=kExpectedMRS ||
           ldr!=0xF940F908u || msr!=kExpectedMSR || ret!=0xD65F03C0u){
            std::fprintf(stderr,"ERRO: SVC25/MRS/LDR/MSR/RET originais divergentes: %08x/%08x/%08x/%08x/%08x\n",
                         original_svc,mrs,ldr,msr,ret);
            return false;
        }
        // SVCs e sentinelas: patches SOMENTE na copia privada, antes de RX.
        std::memcpy(image+kQuery+4,&kBrkQuery,4);
        std::memcpy(image+kPriority+4,&kBrkPriority,4);
        std::memcpy(image+kThreadIdSvc,&kBrkThreadId,4);
        std::memcpy(image+kPreTls,&kBrkPreTls,4);
        // Nunca executar o MSR guest, nem numa ramificacao inesperada.
        std::memcpy(image+kUnsafeTlsWrite,&kBrkUnsafeTls,4);
        if(gMode==Mode::PostTls)std::memcpy(image+kPostTls,&kBrkPostTls,4);
        __builtin___clear_cache(reinterpret_cast<char*>(image+tx[0]),
                                reinterpret_cast<char*>(image+tx[1]));
        if(::mprotect(image,kImageSpan,PROT_NONE)!=0||
           ::mprotect(image+tx[0],tx[1]-tx[0],PROT_READ|PROT_EXEC)!=0||
           ::mprotect(image+ro[0],ro[1]-ro[0],PROT_READ)!=0||
           ::mprotect(image+rw[0],rw[1]-rw[0],PROT_READ|PROT_WRITE)!=0)return false;
        std::printf("SDK raw sections: text=%#x-%#x RX, ro=%#x-%#x R, data/BSS=%#x-%#x RW\n",
                    sec[0].off,sec[0].off+sec[0].n,sec[1].off,sec[1].off+sec[1].n,
                    sec[2].off,static_cast<unsigned>(sec[2].off+sec[2].n+bss));
        return true;
    }catch(...){return false;}
}
void* map_call(std::uint64_t address,bool* exact){
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
    void* want=reinterpret_cast<void*>(static_cast<std::uintptr_t>(address));
    void* result=::mmap(want,kCallSize,PROT_READ|PROT_WRITE,
                        MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    if(result==want){*exact=true;return result;}
    if(result!=MAP_FAILED)::munmap(result,kCallSize);
    *exact=false;
    return ::mmap(nullptr,kCallSize,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
}
bool install_handlers(){
    void* alt=::mmap(nullptr,65536,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(alt==MAP_FAILED)return false;
    stack_t stack{};stack.ss_sp=alt;stack.ss_size=65536;
    if(::sigaltstack(&stack,nullptr)!=0)return false;
    struct sigaction sa{};sa.sa_sigaction=on_signal;sa.sa_flags=SA_SIGINFO|SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    for(auto signal:{SIGTRAP,SIGSEGV,SIGBUS,SIGILL})
        if(::sigaction(signal,&sa,nullptr)!=0)return false;
    return true;
}
}
#endif
int main(int argc,char** argv){
#if !defined(__aarch64__)
    std::fputs("Somente Android ARM64\n",stderr);return 2;
#else
    if(argc!=5 || (std::strcmp(argv[2],"pre-tls")!=0 &&
                   std::strcmp(argv[2],"post-tls")!=0 &&
                   std::strcmp(argv[2],"full-return")!=0)){
        std::fputs("Uso: ns4_tls_return_android sdk_sections.bin pre-tls|post-tls|full-return guest_base priority\n",stderr);return 2;
    }
    gMode=std::strcmp(argv[2],"pre-tls")==0?Mode::PreTls:
          std::strcmp(argv[2],"post-tls")==0?Mode::PostTls:Mode::FullReturn;
    char* end=nullptr;
    const std::uint64_t guest_base=std::strtoull(argv[3],&end,0);
    if(!end || *end || (guest_base!=0x7000000000ULL && guest_base!=0x7100000000ULL)){
        std::fputs("ERRO: guest base fora das duas bases validadas\n",stderr);return 2;
    }
    end=nullptr;
    const long priority=std::strtol(argv[4],&end,0);
    if(!end || *end || (priority!=44 && priority!=63)){
        std::fputs("ERRO: priority fora das duas fixtures validadas (44/63)\n",stderr);return 2;
    }
    gPriorityWanted=static_cast<sig_atomic_t>(priority);
    gExpectedId=(priority==44)?0x1122334455667788ULL:0x99AABBCCDDEEFF00ULL;
    const auto pg=::sysconf(_SC_PAGESIZE);
    if(pg!=4096&&pg!=16384){std::fprintf(stderr,"Tamanho de pagina nao testado: %ld\n",pg);return 2;}
    auto* image=static_cast<std::uint8_t*>(::mmap(nullptr,kImageSpan,PROT_NONE,
                                    MAP_PRIVATE|MAP_ANONYMOUS,-1,0));
    if(image==MAP_FAILED){std::perror("mmap image");return 3;}
    if(!load_sections(argv[1],image,static_cast<std::size_t>(pg))){
        std::fputs("ERRO: SDK/relocacoes/instrucoes originais nao validas\n",stderr);return 3;
    }
    if(!install_handlers()){std::perror("sigaltstack/sigaction");return 4;}
    gImageBase=reinterpret_cast<std::uintptr_t>(image);
    gExpectedObject=gImageBase+kObject;
    gQueryPC=gImageBase+kQuery+4;
    gPriorityPC=gImageBase+kPriority+4;
    gIdPC=gImageBase+kThreadIdSvc;
    gPreTlsPC=gImageBase+kPreTls;
    gUnsafeTlsPC=gImageBase+kUnsafeTlsWrite;
    gPostTlsPC=gImageBase+kPostTls;
    // Landing pad RX fora do modulo. O RET original deve chegar aqui.
    void* returnPad=::mmap(nullptr,static_cast<std::size_t>(pg),
                          PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(returnPad==MAP_FAILED){std::perror("mmap landing pad");return 4;}
    std::memcpy(returnPad,&kBrkGuestReturn,4);
    __builtin___clear_cache(static_cast<char*>(returnPad),static_cast<char*>(returnPad)+4);
    if(::mprotect(returnPad,static_cast<std::size_t>(pg),PROT_READ|PROT_EXEC)!=0){
        std::perror("mprotect landing pad RX");return 4;
    }
    gReturnPadPC=reinterpret_cast<std::uintptr_t>(returnPad);
    const std::uint64_t desired=guest_base+0x2F0000000ULL;
    bool exact=false;
    void* mapped=map_call(desired,&exact);
    if(mapped==MAP_FAILED){std::perror("mmap call memory");return 5;}
    auto* stack=static_cast<std::uint8_t*>(mapped);
    std::memset(stack,0xCC,kCallSize);
    const auto S=reinterpret_cast<std::uintptr_t>(stack)+0x8000;
    // O prologo REAL aloca 0x70 e ajusta FP=entry_SP-0x10.
    gExpectedSP=S-0x70;
    gInfoPtr=S-0x58;
    gPagePtr=S-0x28;
    gPriorityPtr=S-0x24;
    gIdPtr=S-0x60;
    gQueryAddress=S-0x10;
    const std::uint32_t page_sentinel=19,priority_sentinel=71;
    std::memset(reinterpret_cast<void*>(gInfoPtr),0xA5,40);
    std::memcpy(reinterpret_cast<void*>(gPagePtr),&page_sentinel,4);
    std::memcpy(reinterpret_cast<void*>(gPriorityPtr),&priority_sentinel,4);
    const MemoryInfo response{reinterpret_cast<std::uintptr_t>(stack),0x10000,4,0,3,0,0,0};
    std::memcpy(gExpectedInfo,&response,40);
    std::uint32_t before_guard=0,after_guard=0;
    std::memcpy(&before_guard,image+kObject-4,4);
    std::memcpy(&after_guard,image+kObject+0x1C0,4);
    std::memcpy(&gInitialStoredHandle,image+kObject+0x1B0,4);
    // TLR guest artificial, isolado do TCB/TLS do Android. +0x1F0 foi
    // confirmado pelo LDR original em SDK+3385D4, nao inferido como ABI global.
    gGuestTlr=reinterpret_cast<std::uintptr_t>(stack)+0xC000;
    gTlrSlot=gGuestTlr+0x1F0;
    gExpectedGuestTls=reinterpret_cast<std::uintptr_t>(stack)+0xE000;
    const std::uint64_t tlrLeft=0x1122AABBCCDD7788ULL;
    const std::uint64_t tlrRight=0x8877DDCCBBAA2211ULL;
    std::memcpy(reinterpret_cast<void*>(gTlrSlot-8),&tlrLeft,8);
    std::memcpy(reinterpret_cast<void*>(gTlrSlot),&gExpectedGuestTls,8);
    std::memcpy(reinterpret_cast<void*>(gTlrSlot+8),&tlrRight,8);
    const GuestSeed seed{0,gExpectedObject,gReturnPadPC};
    gStage=0;gQueryTraps=gPriorityTraps=gIdTraps=gTerminalTraps=0;
    gVirtualReadTraps=gVirtualWriteTraps=0;gVirtualTpidr=0;
    gStoreIdAtTrap=gStoredHandleAtTrap=0;
    gStop={};
    std::uintptr_t hostTlsBefore=0,hostTlsAfter=0;
    asm volatile("mrs %0, tpidr_el0" : "=r"(hostTlsBefore));
    std::printf("NCE10: ThreadManagerImpl ORIGINAL SDK+338540, caminho de sucesso, retorno integral controlado\n"
                "sdk_base=%p stack=%p (%s) page=%ld; mode=%s stop=%s\n"
                "HLE fixtures: handle=%#x priority=%ld GetThreadId64=%#" PRIx64 "\n"
                "TLS guest VIRTUAL: TLR=%p TLR+0x1F0 -> %p; host TPIDR_EL0 intacto\n"
                "PROTECAO: MRS+3385D0 e MSR+3385D8 sao BRK privados, RET+3385EC permanece ORIGINAL\n",
                image,stack,exact?"VA exata":"VA alternativa",pg,argv[2],
                gMode==Mode::PreTls?"SDK+3385D0":gMode==Mode::PostTls?"SDK+3385DC":"RET -> landing pad RX",
                kHandle,priority,gExpectedId,
                reinterpret_cast<void*>(gGuestTlr),reinterpret_cast<void*>(gExpectedGuestTls));
    std::fflush(stdout);
    if(sigsetjmp(gJump,1)==0){
        ns4_guest_entry(image+kCaller,reinterpret_cast<void*>(S),&seed);
    }
    asm volatile("mrs %0, tpidr_el0" : "=r"(hostTlsAfter));
    std::uint32_t page_actual=UINT32_MAX,priority_actual=UINT32_MAX;
    std::uint32_t guard_left=0,guard_right=0,stored_handle=0;
    std::uint64_t out_id=0,stored_id=0;
    std::memcpy(&page_actual,reinterpret_cast<void*>(gPagePtr),4);
    std::memcpy(&priority_actual,reinterpret_cast<void*>(gPriorityPtr),4);
    std::memcpy(&out_id,reinterpret_cast<void*>(gIdPtr),8);
    std::memcpy(&guard_left,image+kObject-4,4);
    std::memcpy(&guard_right,image+kObject+0x1C0,4);
    std::memcpy(&stored_handle,image+kObject+0x1B0,4);
    std::memcpy(&stored_id,image+kObject+0x1B8,8);
    std::uint64_t tlsLeftAfter=0,tlsRightAfter=0,tlrSlotAfter=0;
    std::memcpy(&tlsLeftAfter,reinterpret_cast<void*>(gTlrSlot-8),8);
    std::memcpy(&tlsRightAfter,reinterpret_cast<void*>(gTlrSlot+8),8);
    std::memcpy(&tlrSlotAfter,reinterpret_cast<void*>(gTlrSlot),8);
    const bool common=(gQueryTraps==1&&gPriorityTraps==1&&gIdTraps==1&&gTerminalTraps==1&&
          gPageAtPriority==0&&gInfoCorrectAtPriority==1&&gPriorityBefore==71&&
          page_actual==0&&priority_actual==static_cast<std::uint32_t>(gPriorityWanted)&&
          equivalent_memory(gInfoPtr,gExpectedInfo,40)&&
          guard_left==before_guard&&guard_right==after_guard&&
          hostTlsBefore==hostTlsAfter&&out_id==gExpectedId&&
          stored_id==gExpectedId&&stored_handle==kHandle&&
          gStoreIdAtTrap==1&&gStoredHandleAtTrap==1&&
          tlsLeftAfter==tlrLeft&&tlsRightAfter==tlrRight&&
          tlrSlotAfter==gExpectedGuestTls);
    const bool pre=(gMode==Mode::PreTls && gStage==6 && gStop.pc==gPreTlsPC &&
       gVirtualReadTraps==0 && gVirtualWriteTraps==0 &&
       gStop.sp==gExpectedSP && gStop.regs[19]==gExpectedObject &&
       gStop.regs[20]==kHandle && gStop.regs[21]==gImageBase+kGlobal);
    const bool post=(gMode==Mode::PostTls && gStage==7 && gStop.pc==gPostTlsPC &&
       gVirtualReadTraps==1 && gVirtualWriteTraps==1 &&
       gVirtualTpidr==gExpectedGuestTls && gStop.regs[8]==gExpectedGuestTls &&
       gStop.sp==gExpectedSP && gStop.regs[19]==gExpectedObject &&
       gStop.regs[20]==kHandle && gStop.regs[21]==gImageBase+kGlobal);
    const bool full=(gMode==Mode::FullReturn && gStage==8 && gStop.pc==gReturnPadPC &&
       gVirtualReadTraps==1 && gVirtualWriteTraps==1 &&
       gVirtualTpidr==gExpectedGuestTls && gStop.sp==S &&
       gStop.regs[19]==0x1919 && gStop.regs[20]==0x2020 &&
       gStop.regs[21]==0x2121 && gStop.regs[29]==0x2929 &&
       gStop.regs[30]==gReturnPadPC);
    std::printf("SVC: QueryMemory=%d GetThreadPriority=%d GetThreadId=%d; TLS traps MRS=%d MSR=%d; terminal=%d\n",
                int(gQueryTraps),int(gPriorityTraps),int(gIdTraps),int(gVirtualReadTraps),
                int(gVirtualWriteTraps),int(gTerminalTraps));
    if(gStop.pc>=gImageBase&&gStop.pc<gImageBase+kImageSpan)
      std::printf("PC final SDK+%08" PRIx64 " SP=%016" PRIx64 " LR=%016" PRIx64 "\n",
                  static_cast<std::uint64_t>(gStop.pc-gImageBase),gStop.sp,gStop.regs[30]);
    else
      std::printf("PC final landing_pad=%016" PRIx64 " SP=%016" PRIx64 " LR=%016" PRIx64 "\n",
                  gStop.pc,gStop.sp,gStop.regs[30]);
    std::printf("PageInfo=%u priority=%u id_output64=%016" PRIx64
                " object.handle=%08x object.threadId=%016" PRIx64 "\n",
                page_actual,priority_actual,out_id,stored_handle,stored_id);
    std::printf("TLS host preservado=%s; virtual TPIDR=%016" PRIxPTR "; TLR guards=%s; object guards=%s\n",
                hostTlsBefore==hostTlsAfter?"SIM":"NAO",static_cast<std::uintptr_t>(gVirtualTpidr),
                tlsLeftAfter==tlrLeft&&tlsRightAfter==tlrRight?"OK":"FALHA",
                guard_left==before_guard&&guard_right==after_guard?"OK":"FALHA");
    if(common&&pre){
      std::puts("PASS: entrada e 3 SVCs originais; estado pre-TLS verificado, sem alterar host TLS.");return 0;
    }
    if(common&&post){
      std::puts("PASS: MRS virtualizado -> LDR ORIGINAL -> MSR virtualizado; stop antes do epilogo.");return 0;
    }
    if(common&&full){
      std::puts("PASS: ThreadManagerImpl ORIGINAL executou epilogo e RET para landing pad RX; SP/LR/callee-saved corretos, TLS host preservado.");return 0;
    }
    std::fprintf(stderr,"FAIL: stage=%d common=%d pre=%d post=%d full=%d\n",
                 int(gStage),int(common),int(pre),int(post),int(full));
    return 7;
#endif
}
