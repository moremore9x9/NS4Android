#include "nce/time_memory.hpp"
// Stubs e transições adaptados do P4G/P5R fixado; não inclui kernel, IPC ou
// missing_stub. Copyright (c)2026 BelmanteGu e Brandon; MIT
// emthird_party/notices/P4G-MIT.txt.
#include "nce/engine.hpp"
#include "nce/nvn_abi.hpp"
#include "nce/nvn_objects.hpp"
#include <cstdio>
#include "nce/linker.hpp"
#include <algorithm>
#include <cstring>
#include <exception>
#include <sys/mman.h>
#include <unistd.h>
#include <utility>
#include <atomic>
#include <chrono>
#include <map>
#include <set>
#include <mutex>
#include "nce/fault.hpp"
#if defined(__aarch64__)
extern "C" {
extern const unsigned char ns4_nce_region_start[], ns4_nce_common[],
    ns4_nce_return[], ns4_nce_region_end[];
void ns4_nce_enter(uint64_t);

void ns4_nce_dispatch(uint64_t, uint32_t) noexcept;
}
namespace ns4::nce {
namespace {
struct Block {
  uint64_t below[2]{}, slots[32]{}, magic = 0, host_tp = 0, guest_tpidr = 0,
                                    guest_tpidrro = 0;
  Context *ctx = nullptr;
  uint64_t host_sp = 0, host_x18 = 0, target = 0, x16 = 0, x17 = 0,
           dispatch = 0, host_fpcr = 0, host_fpsr = 0, host_nzcv = 0, stop = 0;
  Engine *engine = nullptr;
  void *execution = nullptr;
  uint64_t identity = 0;
  uint64_t sample_site=0,sample_entered=0,sample_completed=0;
};
#define TP(f) (offsetof(Block, f) - offsetof(Block, slots))
static_assert(TP(magic) == 0x100 && TP(host_tp) == 0x108 && TP(ctx) == 0x120 &&
              TP(host_sp) == 0x128 && TP(host_x18) == 0x130 &&
              TP(target) == 0x138 && TP(x16) == 0x140 &&
              TP(dispatch) == 0x150 && TP(host_fpcr) == 0x158 &&
              TP(host_fpsr) == 0x160 && TP(host_nzcv) == 0x168 &&
              TP(stop) == 0x170 && TP(engine) == 0x178 && TP(execution)==0x180 && TP(identity)==0x188 &&
              TP(sample_site)==0x190 && TP(sample_entered)==0x198 && TP(sample_completed)==0x1a0);
// Adaptado de P5R6cf0b053/P4G8c905302: Block/t_block/refresh/dispatch.
// Copyright2026 BelmanteGu e Brandon, MIT third_party/notices/P4G-MIT.txt.
// NS4: armazenamento RAII por execução e LR guest intacto, sem enter()->g_return.
thread_local Block *t_block=nullptr;
struct Execution {
  alignas(64) Block block;
  Handler handler=nullptr;void *opaque=nullptr;
  RunStatus status=RunStatus::Returned;std::unique_ptr<Error> error;
  struct ResolverFrame {uint64_t lr,sp;std::string name;bool bootstrap;};
  std::vector<ResolverFrame> nvn_frames;
  struct ObjectFrame {
    enum class Stage { Getters, Initialize, Verify } stage=Stage::Getters;
    Context entry{};
    const NvnObjectSchema *schema=nullptr;
    uint64_t original=0,generation=0;
    size_t index=0;
    std::vector<uint64_t> getters,values;
  };
  std::optional<ObjectFrame> nvn_object_frame;
  struct CommandFrame {uint64_t lr,sp;NvnCommand command;uint64_t queue_sequence=0;};
  std::vector<CommandFrame> nvn_command_frames;
  struct StateFrame {Context entry;NvnCommand command;std::vector<NvnGetter> getters;std::vector<uint64_t> targets,values;uint64_t original;size_t index=0;uint64_t scratch=0;std::array<uint8_t,64> saved{};};
  std::optional<StateFrame> nvn_state_frame;
};
Execution &execution(Engine *engine) {
  if(!t_block || t_block->engine!=engine || !t_block->execution)
    throw Error("EXECUTION_BINDING","nce",0,"callback fora do executor host corrente");
  return *static_cast<Execution*>(t_block->execution);
}
uintptr_t read_tp() {
  uintptr_t v;
  asm volatile("mrs %0,tpidr_el0" : "=r"(v));
  return v;
}
uint64_t read_x18() {
  uint64_t v;
  asm volatile("mov %0,x18" : "=r"(v));
  return v;
}
} // namespace
struct Engine::Impl {
  MappedImage &image;
  std::mutex lifecycle;
  std::atomic<unsigned> active{0};
  std::atomic<uint64_t> dispatches{0};
  std::map<uint64_t,uint64_t> entries;
  std::vector<MappedImage*> modules;
  std::vector<NcePool> secondary_pools;
  uint64_t pool, cur, end, common, ret, entry_stub = 0, count = 0,
                                        svc_count = 0;
  size_t pool_size;
  bool sealed = false, retired = false;
  std::function<void()> link_verify;
  std::vector<Site> sites;
  std::mutex nvn_trace_mutex;
  std::map<uint64_t,uint64_t> nvn_trace_counts;
  MappedImage *nvn_sdk=nullptr;
  uint64_t nvn_getproc=0,nvn_getproc_stub=0,nvn_return_stub=0,nvn_object_return_stub=0,nvn_command_return_stub=0;
  std::map<std::string,uint64_t,std::less<>> nvn_originals;
  std::map<uint64_t,std::string> nvn_names_by_address;
  std::set<uint64_t> nvn_aliased_targets;
  NvnObjects nvn_objects;
  NvnCommands nvn_commands;
  NvnRead nvn_command_reader,nvn_gpu_reader;
  NvnResolveReport nvn_report_resolver;
  uint64_t nvn_queue_sequence=0;
  size_t nvn_private_reports=0;
  NvnWrite nvn_scratch_writer;
  void (*nvn_shader_sink)(std::string_view,uint64_t,std::span<const uint8_t>)=nullptr;
  std::set<uint64_t> nvn_shader_captured;
  size_t nvn_shader_bytes=0;
  bool (*nvn_clear_executor)(const NvnClearWork&)=nullptr;
  unsigned nvn_clear_attempts=0;
  bool nvn_host_commands=false;
  std::set<uint64_t> nvn_logged_lists;
  size_t nvn_payload_logged=0;
  bool nvn_host_objects=false;
  std::array<uint64_t,3> nvn_object_counts{},nvn_object_kind_counts{};
  uint64_t nvn_object_skips=0;
  struct ProcThunk {uint64_t stub=0,target=0;std::string name;uint64_t calls=0;bool ambiguous=false;};
  std::vector<ProcThunk> nvn_thunks;
  std::map<uint64_t,size_t> nvn_by_target;
  bool nvn_text(uint64_t address) const {
    for(const auto *m:modules)if(address>=m->base()&&nvn_text_address(m->module(),address-m->base()))return true;
    return false;
  }
  std::string nvn_name(uint64_t address) const {
    for(const auto *m:modules){const auto &ro=m->module().segments[1];const auto start=m->base()+ro.offset;
      if(address<start||address-start>=ro.bytes.size())continue;
      size_t off=address-start,end=off;
      while(end<ro.bytes.size()&&end-off<=127&&ro.bytes[end])++end;
      if(end<ro.bytes.size()&&!ro.bytes[end]&&end-off<=127){
        std::string_view n(reinterpret_cast<const char*>(ro.bytes.data()+off),end-off);
        if(nvn_proc_name(n))return std::string(n);
      }break;
    }return "-";
  }
  std::vector<std::pair<uint64_t, uint32_t>> checkpoint_branches;
  struct ForeignPatch{MappedImage *image;uint64_t offset;uint32_t original,branch;};
  std::vector<ForeignPatch> foreign_checkpoints;
  Impl(MappedImage &i, NcePool supplied) : image(i) {
    auto image_end = i.base() + ((i.module().image_end + i.page_size() - 1) &
                                 ~uint64_t(i.page_size() - 1));
    pool = supplied.address ? supplied.address : image_end;
    pool_size = supplied.address ? supplied.size : Engine::kStubReserve;
    cur = pool;
    if (!pool_size || pool_size % i.page_size() || pool % i.page_size() ||
        pool > UINT64_MAX - pool_size)
      throw Error("STUB_RESERVATION", i.module().name, 0,
                  "pool desalinhado/overflow");
    end = pool + pool_size;
    bool trailing =
        pool >= image_end && end >= i.base() && end - i.base() <= i.span();
    bool leading = pool >= i.reservation_base() + i.page_size() &&
                   i.base() >= i.page_size() && end <= i.base() - i.page_size();
    if ((!trailing && !leading) || i.sealed())
      throw Error("STUB_RESERVATION", i.module().name, 0,
                  "reservar extra antes do seal");
    const auto &text = i.module().segments[0];
    for (auto pc : {i.base() + text.offset,
                    i.base() + text.offset + text.bytes.size() - 4})
      for (auto stub : {pool, end - 4})
        if (!branch_in_range(pc, stub) || !branch_in_range(stub, pc + 4))
          throw Error("BRANCH_RANGE", i.module().name, pc - i.base(),
                      "pool fora de alcance");
    if (mprotect(reinterpret_cast<void *>(pool), pool_size,
                 PROT_READ | PROT_WRITE))
      throw Error("MPROTECT", i.module().name, 0, "pool RW");
    const size_t n = ns4_nce_region_end - ns4_nce_region_start;
    if (n > pool_size)
      throw Error("STUB_SIZE", "nce", 0, "common");
    memcpy(reinterpret_cast<void *>(cur), ns4_nce_region_start, n);
    common = cur + (ns4_nce_common - ns4_nce_region_start);
    ret = cur + (ns4_nce_return - ns4_nce_region_start);
    cur += (n + 15) & ~size_t(15);

  }
  uint64_t emit(uint32_t w) {
    if (sealed || cur > end - 4)
      throw Error("STUB_CAPACITY", "nce", cur - pool, "pool limitado");
    memcpy(reinterpret_cast<void *>(cur), &w, 4);
    cur += 4;
    return cur - 4;
  }
  void put(uint64_t a, uint32_t w) {
    if (sealed || a < pool || a > end - 4)
      throw Error("STUB_WRITE", "nce", a, "fora da reserva");
    memcpy(reinterpret_cast<void *>(a), &w, 4);
  }
  uint64_t stub(uint32_t index, uint64_t continuation) {
    // Fluxo real svc_stub P4G: preservar X16/X17, common, resume e B de volta.
    uint64_t start = emit(0xa9bf47f0);
    emit(0x52800010u | ((index & 0xffff) << 5));
    emit(0x72a00010u | (0x8000u << 5));
    uint64_t adr = emit(0);
    emit(encode_branch(cur, common));
    uint64_t resume = cur;
    put(adr, encode_adr(adr, resume, 17));
    emit(0xd53bd051);
    emit(0xa9544630);
    emit(encode_branch(cur, continuation));
    return start;
  }
  void patch(uint64_t offset, Site site) {
    uint32_t old;
    memcpy(&old, image.at(offset, 4), 4);
    site.pc = image.base() + offset;
    site.original = old;
    if (sites.size() >= 65536)
      throw Error("SITE_CAPACITY", "nce", offset, "limite65536");
    uint32_t index = sites.size();
    uint64_t address = stub(index, site.pc + 4);
    uint32_t branch = encode_branch(site.pc, address);
    image.patch_text(offset, &branch, 4);
    sites.push_back(std::move(site));
    ++count;
  }
};
Engine::Engine(MappedImage &image, const RelocationSummary &reloc, bool allow)
    : Engine(image, reloc, allow, {}) {}
namespace {
NcePool checked_pool(MappedImage &image, const LinkPlan &plan, NcePool pool) {
  if (!plan.committed_for(image))
    throw Error("LINK_NOT_READY", image.module().name, 0,
                "plano original aplicado exigido");
  plan.verify();
  return pool;
}
} // namespace
namespace {
NcePool checked_self_relocating_rtld(MappedImage &image,NcePool pool) {
  const auto &m=image.module();
  if(m.name!="rtld" || image.sealed() || !pool.address)
    throw Error("RTLD_PREPARATION","rtld",0,"somente imagem bootstrap fresca");
  for(const auto &r:m.relocations) {
    auto raw=m.read(r.offset,8);
    if(memcmp(raw.data(),image.at(r.offset,8),8))
      throw Error("RTLD_RELOCATION_PREIMAGE","rtld",r.offset,"slot pré-ligado conflita com ownership original");
  }
  return pool;
}
}
Engine::Engine(MappedImage &image,NcePool pool,SelfRelocatingRtld)
    :Engine(image,RelocationSummary{},false,checked_self_relocating_rtld(image,pool)) {}
Engine::Engine(MappedImage &image, const LinkPlan &plan, NcePool pool)
    : Engine(image, RelocationSummary{}, false,
             checked_pool(image, plan, pool)) {
  impl_->link_verify = plan.verifier();
}
Engine::Engine(MappedImage &image, const RelocationSummary &reloc, bool allow,
               NcePool pool)
    : impl_(new Impl(image, pool)) {
  auto &p = *impl_;
  if (!allow && !reloc.deferred.empty())
    image.reject_import(reloc.deferred.front(), "Engine.prepare/default");
  // Imports funcionais sem implementação apontam a trampolins de erro, nunca
  // success0.
  for (const auto &d : reloc.deferred) {
    const auto &sym = image.module().symbols.at(d.relocation.symbol);
    if (sym.type != 2 && d.relocation.type != 1026)
      continue;
    Site s{SiteKind::MissingImport, 0, 0, 0, 0, d.name, d.relocation.offset};
    uint32_t idx = p.sites.size();
    uint64_t guard = p.cur;
    s.pc = guard;
    uint64_t entry = p.stub(idx, guard);
    p.sites.push_back(s);
    uint64_t value = entry;
    memcpy(image.writable_data(d.relocation.offset, 8), &value, 8);
  }
  prepare_module(image);
}
void Engine::prepare_module(MappedImage &image,NcePool pool,uint64_t poll_offset,uint32_t poll_word) {
  auto &p=*impl_;
  if(!pool.address || pool.address==p.pool){prepare_module(image);if(poll_offset!=UINT64_MAX)add_poll_backedge(image,poll_offset,poll_word);return;}
  if(p.sealed || p.active || p.retired)throw Error("MODULE_PREPARATION_STATE",image.module().name,0,"pool local somente antes da publicação");
  // Reuso do emitter/validador existente, sem outro Engine/registry/executor.
  // Mesmo mecanismo donor: common/stubs perto de cada módulo, índices globais.
  Impl emitter(image,pool);
  auto exchange=[&]{using std::swap;swap(p.pool,emitter.pool);swap(p.cur,emitter.cur);swap(p.end,emitter.end);swap(p.common,emitter.common);swap(p.ret,emitter.ret);swap(p.pool_size,emitter.pool_size);};
  exchange();
  try{prepare_module(image);if(poll_offset!=UINT64_MAX)add_poll_backedge(image,poll_offset,poll_word);}catch(...){exchange();throw;}
  exchange();p.secondary_pools.push_back(pool);
}
void Engine::prepare_module(MappedImage &image) {
  auto &p=*impl_;
  if(p.sealed || p.active || p.retired || image.sealed())
    throw Error("MODULE_PREPARATION_STATE",image.module().name,0,"preparar imagem viva antes do seal");
  const auto &segment=image.module().segments[0];
  for(const auto &site:p.sites)
    if(site.pc>=image.base()+segment.offset && site.pc<image.base()+segment.offset+segment.bytes.size())
      throw Error("MODULE_SITE_CONFLICT",image.module().name,site.pc-image.base(),"imagem/site já registrado");
  // Autenticação completa do TEXT antes de qualquer patch; não toca GOT/RELA.
  if(memcmp(image.at(segment.offset,segment.bytes.size()),segment.bytes.data(),segment.bytes.size()))
    throw Error("MODULE_TEXT_PREIMAGE",image.module().name,segment.offset,"TEXT diverge do NSO");
  auto patch=[&](uint64_t off,Site site) {
    if(&image==&p.image){p.patch(off,std::move(site));return;}
    site.pc=image.base()+off;memcpy(&site.original,image.at(off,4),4);
    if(p.sites.size()>=65536)throw Error("SITE_CAPACITY",image.module().name,off,"limite65536");
    auto entry=p.stub(uint32_t(p.sites.size()),site.pc+4);
    auto branch=encode_branch(site.pc,entry);
    image.patch_text(off,&branch,4);
    p.sites.push_back(site);p.foreign_checkpoints.push_back({&image,off,site.original,branch});++p.count;
  };
  p.modules.push_back(&image);
  const auto &text = image.module().segments[0];
  for (uint64_t off = text.offset; off < text.offset + text.bytes.size();
       off += 4) {
    uint32_t w;
    memcpy(&w, image.at(off, 4), 4);
    if ((w & 0xffe0001f) == 0xd4000001) {
      patch(off, {SiteKind::Svc, 0, (w >> 5) & 0xffff, 0, w, {}});
      ++p.svc_count;
    } else if ((w & 0xffd00000) == 0xd5100000) {
      bool read = w & (1u << 21);
      uint32_t sys = ((w >> 5) & 0x7fff) | 0x8000, reg = w & 31;
      SiteKind k;
      if (read && (sys == 0xde82 || sys == 0xde83))
        k = SiteKind::TlsRead;
      else if (!read && sys == 0xde82)
        k = SiteKind::TlsWrite;
      else if (read && (sys == 0xdf01 || sys == 0xdf02))
        k = SiteKind::Counter;
      else if (read && sys == 0xdf00)
        k = SiteKind::Frequency;
      else if (sys == 0xda20 || sys == 0xda21 || sys == 0xda10 ||
               (read && (sys == 0xd801 || sys == 0xd807)))
        continue;
      else
        k = SiteKind::UnsupportedSysreg;
      patch(off, {k, 0, sys, reg, w, {}});
    }
  }
}
Engine::~Engine() {if(impl_->active)std::terminate();
  if(impl_->nvn_host_commands){const auto &s=impl_->nvn_commands.stats();std::fprintf(stderr,"NVN_HOST_COMMAND_SUMMARY buffers=%llu lists=%llu commands=%llu submits=%llu matched=%llu returned=%llu programs=%llu dropped=%llu states=%llu\n",(unsigned long long)s.buffers,(unsigned long long)s.lists,(unsigned long long)s.commands,(unsigned long long)s.submits,(unsigned long long)s.matched,(unsigned long long)s.returned,(unsigned long long)s.programs,(unsigned long long)s.dropped,(unsigned long long)s.states);}

  if(impl_->nvn_host_objects)std::fprintf(stderr,"NVN_HOST_SUMMARY commits=%llu verified=%llu hits=%llu entries=%zu pools=%llu buffers=%llu textures=%llu skipped=%llu\n",(unsigned long long)impl_->nvn_object_counts[0],(unsigned long long)impl_->nvn_object_counts[1],(unsigned long long)impl_->nvn_object_counts[2],impl_->nvn_objects.size(),(unsigned long long)impl_->nvn_object_kind_counts[0],(unsigned long long)impl_->nvn_object_kind_counts[1],(unsigned long long)impl_->nvn_object_kind_counts[2],(unsigned long long)impl_->nvn_object_skips);
}
void Engine::add_checkpoint(uint64_t off, uint32_t expected) {
  auto &p = *impl_;
  for(const auto &site:p.sites)if(site.pc==p.image.base()+off)
    throw Error("MODULE_SITE_CONFLICT",p.image.module().name,off,"checkpoint sobre site existente");
  uint32_t old;
  memcpy(&old, p.image.at(off, 4), 4);
  if (old != expected)
    throw Error("CHECKPOINT_OPCODE", p.image.module().name, off,
                "instrução divergente");
  p.patch(off, {SiteKind::Checkpoint, 0, 0, 0, old, {}});
  uint32_t patched;
  memcpy(&patched, p.image.at(off, 4), 4);
  p.checkpoint_branches.emplace_back(off, patched);
}
void Engine::add_checkpoint(MappedImage &image,uint64_t off,uint32_t expected) {
  auto &p=*impl_;if(&image==&p.image){add_checkpoint(off,expected);return;}
  if(image.sealed() || p.sealed || p.sites.size()>=65536)
    throw Error("FOREIGN_CHECKPOINT_STATE",image.module().name,off,"registrar antes do seal");
  for(const auto &site:p.sites)if(site.pc==image.base()+off)
    throw Error("MODULE_SITE_CONFLICT",image.module().name,off,"checkpoint sobre site existente");
  uint32_t original=0;memcpy(&original,image.at(off,4),4);
  if(original!=expected)throw Error("CHECKPOINT_OPCODE",image.module().name,off,"opcode externo divergente");
  Site site{SiteKind::Checkpoint,image.base()+off,0,0,original,{}};
  auto index=uint32_t(p.sites.size());auto stub=p.stub(index,site.pc+4);
  auto branch=encode_branch(site.pc,stub);image.patch_text(off,&branch,4);
  p.sites.push_back(site);p.foreign_checkpoints.push_back({&image,off,original,branch});++p.count;
}
void Engine::add_poll_backedge(MappedImage &image,uint64_t off,uint32_t expected) {
  auto &p=*impl_;
  const auto &text=image.module().segments[0];
  if(p.active || p.sealed || p.retired || image.sealed() || (off&3) ||
     off<text.offset || off-text.offset+4>text.bytes.size() || p.sites.size()>=65536 ||
     (expected&0xfff8001fu)!=0x36000000u)
    throw Error("POLL_BACKEDGE_ABI",image.module().name,off,"expected backward TBZ W0,#0 in TEXT");
  uint32_t original;std::memcpy(&original,image.at(off,4),4);
  const int64_t delta=(int64_t((expected>>5)&0x3fff)-0x4000)*4;
  if(original!=expected || !(expected&0x40000u) || delta>=0 || uint64_t(-delta)>off-text.offset ||
     off-text.offset+8>text.bytes.size() || std::any_of(p.sites.begin(),p.sites.end(),[&](const auto &site){return site.pc==image.base()+off;}))
    throw Error("POLL_BACKEDGE_PREIMAGE",image.module().name,off,"invalid original branch or duplicate site");
  const uint64_t pc=image.base()+off,target=pc-uint64_t(-delta);
  // Native TBZ, with unchanged flags/registers. Non-taken edge never enters
  // C++; taken edge uses the existing donor stub and resumes at original target.
  const auto guard=p.cur;
  p.emit(0x36000040u); // TBZ W0,#0,+8
  p.emit(encode_branch(p.cur,pc+4));
  const auto taken=p.emit(0);
  const auto entry=p.stub(uint32_t(p.sites.size()),target);
  p.put(taken,encode_branch(taken,entry));
  const auto branch=encode_branch(pc,guard);
  const Site site{SiteKind::PollBackedge,pc,0,0,original,{},0,target};
  image.patch_text(off,&branch,4);p.sites.push_back(site);
  p.foreign_checkpoints.push_back({&image,off,original,branch});++p.count;
}
// Prepared before seal. All indirect thunks use the same ARM64 transition as
// ordinary NCE sites. IP0 (X16) is caller-scratch at an AAPCS function boundary.
// No executable memory is modified while a guest is running.
void Engine::enable_nvn_live_resolution(MappedImage &sdk,unsigned capacity,bool host_objects,bool host_commands) {
  auto &p=*impl_;
  if(p.active||p.sealed||p.retired||p.nvn_sdk||!capacity||capacity>256||
     std::find(p.modules.begin(),p.modules.end(),&sdk)==p.modules.end()||
     p.end-p.cur<64ull*(capacity+4)||p.sites.size()+capacity+4>=65536)
    throw Error("NVN_BRIDGE_PREPARE","nce",0,"invalid live resolution reservation");
  const auto indirect=p.emit(0xd61f0200); // BR X16
  const auto ret=p.emit(0xd65f03c0); // RET X30
  auto make=[&](SiteKind kind,uint32_t id,uint64_t target){
    const auto entry=p.emit(0xd503245f); // BTI c; NOP on older AArch64
    const auto idx=uint32_t(p.sites.size());
    p.sites.push_back({kind,entry,id,0,0,{}});
    p.stub(idx,target);return entry;
  };
  p.nvn_return_stub=make(SiteKind::NvnResolveReturn,0,ret);
  p.nvn_getproc_stub=make(SiteKind::NvnGetProc,0,indirect);
  p.nvn_object_return_stub=make(SiteKind::NvnObjectReturn,0,indirect);
  p.nvn_command_return_stub=make(SiteKind::NvnCommandReturn,0,indirect);
  p.nvn_thunks.reserve(capacity);
  for(unsigned i=0;i<capacity;++i)p.nvn_thunks.push_back({make(SiteKind::NvnProcThunk,i,indirect),0,{},0});
  p.nvn_sdk=&sdk;p.nvn_host_objects=host_objects;p.nvn_host_commands=host_commands;
}
void Engine::set_nvn_command_reader(NvnRead reader){if(impl_->active)throw Error("NVN_COMMAND_READER","nce",0,"active guest");impl_->nvn_command_reader=std::move(reader);}
void Engine::set_nvn_state_scratch(NvnWrite writer){if(impl_->active)throw Error("NVN_STATE_SCRATCH","nce",0,"active guest");impl_->nvn_scratch_writer=std::move(writer);}
void Engine::set_nvn_report_resolver(NvnResolveReport resolver) {
  if(impl_->active)throw Error("NVN_REPORT_RESOLVER","nce",0,"guest ativo");
  impl_->nvn_report_resolver=std::move(resolver);
}
void Engine::set_nvn_clear_executor(bool (*execute)(const NvnClearWork&)){if(impl_->active)throw Error("NVN_CLEAR_EXECUTOR","nce",0,"active guest");impl_->nvn_clear_executor=execute;}
void Engine::set_nvn_shader_capture(NvnRead reader,void (*sink)(std::string_view,uint64_t,std::span<const uint8_t>)){if(impl_->active)throw Error("NVN_SHADER_READER","nce",0,"active guest");impl_->nvn_gpu_reader=std::move(reader);impl_->nvn_shader_sink=sink;}
NvnCommandStats Engine::nvn_command_stats(){std::lock_guard lock(impl_->nvn_trace_mutex);return impl_->nvn_commands.stats();}
std::optional<NvnList> Engine::nvn_command_list_snapshot(uint64_t native_handle) {
  std::lock_guard lock(impl_->nvn_trace_mutex);
  if(const auto *list=impl_->nvn_commands.list(native_handle))return *list;
  return std::nullopt;
}
std::array<uint64_t,3> Engine::nvn_object_stats(){std::lock_guard lock(impl_->nvn_trace_mutex);return impl_->nvn_object_counts;}
std::optional<NvnObjectSnapshot> Engine::nvn_object_snapshot(uint64_t guest){std::lock_guard lock(impl_->nvn_trace_mutex);return impl_->nvn_objects.snapshot(guest);}
std::optional<NvnBackingSpan> Engine::nvn_buffer_backing(uint64_t guest){std::lock_guard lock(impl_->nvn_trace_mutex);return impl_->nvn_objects.buffer_backing(guest);}
// P5R nvn_trace.cpp motivates observing the original API rather than guessing
// Maxwell intent. Ordinary entry observers are transparent; live resolution
// explicitly opts into the bounded resolver-return bridge below.
bool Engine::add_nvn_observer(MappedImage &image,uint64_t off,const std::string &name) {
  auto &p=*impl_;
  if(p.active || p.sealed || p.retired || image.sealed() || !nvn_proc_name(name) ||
     !nvn_text_address(image.module(),off) || p.sites.size()>=65536 || p.end-p.cur<48 ||
     std::find(p.modules.begin(),p.modules.end(),&image)==p.modules.end())return false;
  const auto pc=image.base()+off;
  if(std::any_of(p.sites.begin(),p.sites.end(),[&](const auto &site){return site.pc==pc;}))return false;
  uint32_t original=0,expected=0;
  const auto raw=image.module().read(off,4);std::memcpy(&expected,raw.data(),4);
  std::memcpy(&original,image.at(off,4),4);
  if(original!=expected)return false;
  const auto displaced=nvn_probe_instruction(original,pc,p.cur);
  if(!displaced || displaced->target<image.base() || !nvn_text_address(image.module(),displaced->target-image.base()))return false;
  const auto target=displaced->direct_branch?displaced->target:p.cur;
  if(!branch_in_range(pc,p.cur+8) || !branch_in_range(pc,p.cur) ||
     !branch_in_range(p.cur+36,target) || (!displaced->direct_branch && !branch_in_range(p.cur+4,displaced->target)))return false;
  if(!displaced->direct_branch){p.emit(displaced->word);p.emit(encode_branch(p.cur,displaced->target));}
  Site site{SiteKind::NvnObserve,pc,0,0,original,name};
  const auto entry=p.stub(uint32_t(p.sites.size()),target);
  const auto branch=encode_branch(pc,entry);
  image.patch_text(off,&branch,4);p.sites.push_back(std::move(site));
  p.foreign_checkpoints.push_back({&image,off,original,branch});++p.count;
  return true;
}
void Engine::add_zero_fastpath(uint64_t off,uint64_t ret) {
  auto &p=*impl_;uint32_t original=0,return_word=0;
  memcpy(&original,p.image.at(off,4),4);memcpy(&return_word,p.image.at(ret,4),4);
  if((off&3) || (ret&3) || p.sites.size()>=65536 || ret<=off || ret-off>0xffffc || original!=(0xb4000002u|uint32_t((ret-off)/4)<<5) || return_word!=0xd65f03c0)
    throw Error("ZERO_ENTRY_OPCODE",p.image.module().name,off,"exige CBZ X2 e RET original autenticados");
  auto raw=p.image.module().read(off,ret+4-off);
  if(memcmp(raw.data(),p.image.at(off,raw.size()),raw.size()))
    throw Error("ZERO_BODY_PREIMAGE",p.image.module().name,off,"corpo privado difere do NSO autenticado");
  Site site{SiteKind::SemanticZero,p.image.base()+off,0,0,original,{}};
  site.semantic_return_pc=p.image.base()+ret;
  auto index=uint32_t(p.sites.size());
  auto guard=p.cur;
  p.emit(0x36f00042); // TBZ X2,#30,+8; não altera GPR/NZCV/SP.
  auto large_branch=p.cur;p.emit(0);
  p.emit(0xb4000042); // CBZ X2,+8: entrada original relocada para chamadas pequenas.
  p.emit(encode_branch(p.cur,p.image.base()+off+4));
  p.emit(encode_branch(p.cur,p.image.base()+ret));
  auto semantic=p.stub(index,site.semantic_return_pc);
  p.put(large_branch,encode_branch(large_branch,semantic));
  auto branch=encode_branch(site.pc,guard);p.image.patch_text(off,&branch,4);
  p.sites.push_back(site);p.checkpoint_branches.emplace_back(off,branch);++p.count;
}
void Engine::restore_checkpoints() {
  auto &p = *impl_;
  std::lock_guard lock(p.lifecycle);
  if (p.active)
    throw Error("CHECKPOINT_ACTIVE", "nce", 0, "guest ativo");
  for (auto [off, branch] : p.checkpoint_branches) {
    uint32_t current;
    memcpy(&current, p.image.at(off, 4), 4);
    if (current != branch)
      throw Error("CHECKPOINT_CHANGED", "nce", off, "patch alterado");
  }
  for(const auto &patch:p.foreign_checkpoints) {
    uint32_t current=0;memcpy(&current,patch.image->at(patch.offset,4),4);
    if(current!=patch.branch)throw Error("CHECKPOINT_CHANGED",patch.image->module().name,patch.offset,"patch externo alterado");
  }
  for (auto [off, branch] : p.checkpoint_branches) {
    (void)branch;
    const auto it =
        std::find_if(p.sites.begin(), p.sites.end(), [&](const Site &s) {
          return (s.kind == SiteKind::Checkpoint || s.kind == SiteKind::SemanticZero) && s.pc == p.image.base() + off;
        });
    auto address = p.image.base() + off,
         page = address & ~uint64_t(p.image.page_size() - 1);
    if (p.sealed && mprotect(reinterpret_cast<void *>(page),
                             p.image.page_size(), PROT_READ | PROT_WRITE))
      throw Error("MPROTECT", "nce", off, "restore RW");
    memcpy(reinterpret_cast<void *>(address), &it->original, 4);
    if (p.sealed && mprotect(reinterpret_cast<void *>(page),
                             p.image.page_size(), PROT_READ | PROT_EXEC))
      throw Error("MPROTECT", "nce", off, "restore RX");
    __builtin___clear_cache(reinterpret_cast<char *>(address),
                            reinterpret_cast<char *>(address + 4));
  }
  for(const auto &patch:p.foreign_checkpoints) {
    auto address=patch.image->base()+patch.offset,page=address&~uint64_t(patch.image->page_size()-1);
    if(mprotect(reinterpret_cast<void*>(page),patch.image->page_size(),PROT_READ|PROT_WRITE))
      throw Error("MPROTECT",patch.image->module().name,patch.offset,"restore externo RW");
    memcpy(reinterpret_cast<void*>(address),&patch.original,4);
    if(mprotect(reinterpret_cast<void*>(page),patch.image->page_size(),PROT_READ|PROT_EXEC))
      throw Error("MPROTECT",patch.image->module().name,patch.offset,"restore externo RX");
    __builtin___clear_cache(reinterpret_cast<char*>(address),reinterpret_cast<char*>(address+4));
  }
  p.foreign_checkpoints.clear();
  p.checkpoint_branches.clear();
  p.retired = true;
}
void Engine::prepare_entry(MappedImage &image,uint64_t offset) {
  auto &p=*impl_;std::lock_guard lock(p.lifecycle);
  if(p.active || p.retired || (offset&3) || std::find(p.modules.begin(),p.modules.end(),&image)==p.modules.end())
    throw Error("EXECUTION_ENTRY","nce",offset,"imagem não preparada/execução ativa");
  const auto &text=image.module().segments[0];
  if(offset<text.offset || offset-text.offset+4>text.bytes.size())throw Error("EXECUTION_ENTRY","nce",offset,"fora do TEXT preparado");
  auto pc=image.base()+offset;if(p.entries.count(pc))return;
  auto branch=encode_branch(p.cur+8,pc); // Checa alcance antes de qualquer transição W^X.
  if(p.cur>p.end-12)throw Error("STUB_CAPACITY","nce",0,"entrada imutável");
  if(p.sealed && mprotect(reinterpret_cast<void*>(p.pool),p.pool_size,PROT_READ|PROT_WRITE))throw Error("MPROTECT","nce",0,"entry parado RW");
  auto entry=p.cur;uint32_t words[3]={0xd53bd051,0xa9544630,branch};memcpy(reinterpret_cast<void*>(entry),words,12);p.cur+=12;
  if(p.sealed && mprotect(reinterpret_cast<void*>(p.pool),p.pool_size,PROT_READ|PROT_EXEC))std::terminate();
  __builtin___clear_cache(reinterpret_cast<char*>(entry),reinterpret_cast<char*>(entry+12));
  p.entries.emplace(pc,entry);
}
void Engine::seal() {
  auto &p=*impl_;
  if(p.sealed)throw Error("ALREADY_SEALED","nce",0,"pool");
  prepare_entry(p.image,p.image.module().segments[0].offset);
  p.image.seal();
  if(mprotect(reinterpret_cast<void*>(p.pool),p.pool_size,PROT_READ|PROT_EXEC))throw Error("MPROTECT","nce",0,"pool RX");
  __builtin___clear_cache(reinterpret_cast<char*>(p.pool),reinterpret_cast<char*>(p.cur));
  for(const auto &pool:p.secondary_pools){if(mprotect(reinterpret_cast<void*>(pool.address),pool.size,PROT_READ|PROT_EXEC))throw Error("MPROTECT","nce",0,"pool local RX");__builtin___clear_cache(reinterpret_cast<char*>(pool.address),reinterpret_cast<char*>(pool.address+pool.size));}
  p.sealed=true;
}
void Engine::prepare_host_thread() {
  // Resolve TLS C++ somente com TPIDR host, antes de publicar ready no launcher.
  if(t_block)throw Error("EXECUTION_REENTRANCY","nce",0,"thread host já executa guest");
  install_fatal_handlers();
}
void Engine::validate_entry(const Context &c,MappedImage &image,uint64_t offset) {
  auto &p=*impl_;std::lock_guard lock(p.lifecycle);
  if(!p.sealed || p.retired || (c.x[31]&15) || (offset&3) || !image.sealed() ||
     std::find(p.modules.begin(),p.modules.end(),&image)==p.modules.end() || !p.entries.count(image.base()+offset))
    throw Error("EXECUTION_CONTEXT","nce",offset,"entrada/contexto não publicados");
}
RunStatus Engine::execute(Context &c,uint64_t offset,Handler handler,void *opaque) {
  auto &p=*impl_;
  // Compatibilidade dos testes seriais antigos. Nunca altera código com execução viva.
  prepare_entry(p.image,offset);
  return execute_at(c,p.image,offset,handler,opaque,0);
}
RunStatus Engine::execute_at(Context &c,MappedImage &image,uint64_t offset,Handler handler,void *opaque,uint64_t identity) {
  auto &p=*impl_;prepare_host_thread();validate_entry(c,image,offset);
  if(p.link_verify)p.link_verify();
  Execution run;
  {std::lock_guard lock(p.lifecycle);if(p.retired)throw Error("EXECUTION_CONTEXT","nce",offset,"Engine retirado");++p.active;}
  struct Leave {Impl &p;~Leave(){bind_fatal_execution(0);t_block=nullptr;--p.active;}} leave{p};
  auto &b=run.block;b.magic=0x314b4c425f45434eull;b.dispatch=reinterpret_cast<uintptr_t>(&ns4_nce_dispatch);
  b.ctx=&c;b.engine=this;b.execution=&run;b.identity=identity;b.target=p.entries.at(image.base()+offset);
  b.host_tp=read_tp();b.host_x18=read_x18();run.handler=handler;run.opaque=opaque;
  // refresh(Block*) do donor, somente em host TLS: Bionic prefixo por executor.
  memcpy(b.below,reinterpret_cast<const void*>(b.host_tp-16),sizeof b.below);
  memcpy(b.slots,reinterpret_cast<const void*>(b.host_tp),9*sizeof(uint64_t));
  b.x16=c.x[16];b.x17=c.x[17];t_block=&b;bind_fatal_execution(reinterpret_cast<uintptr_t>(b.slots));
  ns4_nce_enter(reinterpret_cast<uintptr_t>(b.slots));
  if(run.error)throw *run.error;
  if(run.status==RunStatus::Returned){c.pc=p.ret;c.event=1;}else c.event=2;
  return run.status;
}
void Engine::stop_checkpoint(){auto &e=execution(this);e.status=RunStatus::Checkpoint;e.block.stop=1;}
uint64_t Engine::return_address() const { return impl_->ret; }
size_t Engine::patched_sites() const { return impl_->count; }
size_t Engine::svc_sites() const { return impl_->svc_count; }
uint64_t Engine::host_tls() const { return execution(const_cast<Engine*>(this)).block.host_tp; }
uint64_t Engine::host_x18() const { return execution(const_cast<Engine*>(this)).block.host_x18; }
uint64_t Engine::dispatch_count() const { return impl_->dispatches.load(); }
std::optional<NvnQueueScope> Engine::current_nvn_queue_scope() const {
  const auto &frames=execution(const_cast<Engine*>(this)).nvn_command_frames;
  for(auto it=frames.rbegin();it!=frames.rend();++it)
    if(it->queue_sequence)return NvnQueueScope{it->command.name,it->command.x[0],it->queue_sequence};
  return {};
}
uint64_t Engine::current_identity() const {return execution(const_cast<Engine*>(this)).block.identity;}
uint64_t Engine::execution_token() const {return reinterpret_cast<uintptr_t>(execution(const_cast<Engine*>(this)).block.slots);}
void Engine::dispatch(uint32_t code) {
  auto &p = *impl_;auto &run=execution(this);auto &block=run.block;
  try {
    if (!(code & 0x80000000u) || (code & 0x7fff0000u) ||
        (code & 0xffff) >= p.sites.size())
      throw Error("SITE_INDEX", "nce", 0, "índice inválido");
    auto &s = p.sites.at(code & 0xffff);
    Context &c = *block.ctx;
    c.pc = s.pc;
    // Same-thread signal observer; never use these diagnostic words as a lease.
    __atomic_store_n(&block.sample_site,s.pc,__ATOMIC_RELAXED);
    __atomic_store_n(&block.sample_entered,block.sample_entered+1,__ATOMIC_RELAXED);
    struct Complete {Block &b;~Complete(){__atomic_store_n(&b.sample_completed,b.sample_entered,__ATOMIC_RELAXED);}} complete{block};
    ++p.dispatches;
    if (read_tp() != block.host_tp || read_x18() != block.host_x18)
      throw Error("HOST_TLS", "nce", 0, "host não restaurado antes de C++");
    if (s.kind == SiteKind::MissingImport)
      throw Error("MISSING_IMPORT", p.image.module().name, s.relocation_offset,
                  "assinatura=UNKNOWN; contexto=NCE import guard", s.symbol);
    if (s.kind == SiteKind::UnsupportedSysreg)
      throw Error("UNSUPPORTED_SYSREG", p.image.module().name,
                  s.pc - p.image.base(), "system register não modelado");
    if(s.kind==SiteKind::NvnObserve || s.kind==SiteKind::NvnGetProc ||
       s.kind==SiteKind::NvnResolveReturn || s.kind==SiteKind::NvnProcThunk || s.kind==SiteKind::NvnObjectReturn || s.kind==SiteKind::NvnCommandReturn) {
      std::unique_lock lock(p.nvn_trace_mutex);
      auto launch_object_stage=[&](Execution::ObjectFrame &f){
        c=f.entry;
        c.x[30]=p.nvn_object_return_stub;
        if(f.stage==Execution::ObjectFrame::Stage::Getters){c.x[0]=f.entry.x[1];c.x[16]=f.getters.at(f.index);}
        else c.x[16]=f.original;
      };
      auto object_log=[&](const char *type,std::string_view name,uint64_t object,uint64_t count,uint64_t value){
        if(count<=4||(count&(count-1))==0)std::fprintf(stderr,"NVN_HOST_%s name=%.*s object=%llx count=%llu value=%llx\n",type,int(name.size()),name.data(),(unsigned long long)object,(unsigned long long)count,(unsigned long long)value);
      };
      auto log_payloads=[&](const char *scope,uint64_t key,size_t index,const NvnCommand &cmd){
        static constexpr char hex[]="0123456789abcdef";
        for(const auto &blob:cmd.blobs){
          if(blob.bytes.size()>4096||p.nvn_payload_logged+blob.bytes.size()>256*1024){std::fprintf(stderr,"NVN_HOST_PAYLOAD_OMITTED scope=%s key=%llx index=%zu arg=%u bytes=%zu\n",scope,(unsigned long long)key,index,blob.argument,blob.bytes.size());continue;}
          p.nvn_payload_logged+=blob.bytes.size();std::string data;data.reserve(blob.bytes.size()*2);for(auto b:blob.bytes){data.push_back(hex[b>>4]);data.push_back(hex[b&15]);}
          std::fprintf(stderr,"NVN_HOST_PAYLOAD scope=%s key=%llx index=%zu arg=%u address=%llx bytes=%zu hex=%s\n",scope,(unsigned long long)key,index,blob.argument,(unsigned long long)blob.address,blob.bytes.size(),data.c_str());
        }
      };
      auto scratch_write=[&](uint64_t address,std::span<const uint8_t> bytes){lock.unlock();bool ok=p.nvn_scratch_writer&&p.nvn_scratch_writer(address,bytes);lock.lock();return ok;};
      auto scratch_read=[&](uint64_t address,std::span<uint8_t> bytes){lock.unlock();bool ok=p.nvn_command_reader&&p.nvn_command_reader(address,bytes);lock.lock();return ok;};
      auto launch_state=[&](Execution::StateFrame &f){
        c=f.entry;const auto &g=f.getters.at(f.index);c.x[0]=g.object;c.x[1]=g.index;c.x[16]=f.targets.at(f.index);c.x[30]=p.nvn_command_return_stub;
        if(f.scratch)c.x[31]=f.scratch;
        if(g.output_arg){std::array<uint8_t,64> zeros{};if(!scratch_write(f.scratch,zeros))throw Error("NVN_STATE_SCRATCH","nce",s.pc,"scratch no longer writable");
          for(size_t i=0;i<g.widths.size();++i)if(g.widths[i])c.x[g.output_arg+i]=f.scratch+8*i;}
      };
      if(s.kind==SiteKind::NvnCommandReturn && run.nvn_state_frame){
        auto &f=*run.nvn_state_frame;if((f.scratch?f.scratch:f.entry.x[31])!=c.x[31])throw Error("NVN_STATE_RETURN","nce",s.pc,"SP mismatch");
        const auto &g=f.getters.at(f.index);
        if(g.output_arg){std::array<uint8_t,64> data{};if(!scratch_read(f.scratch,data))throw Error("NVN_STATE_SCRATCH","nce",s.pc,"scratch no longer readable");
          for(size_t i=0;i<g.widths.size();++i)if(g.widths[i]){uint64_t value=0;std::memcpy(&value,data.data()+8*i,g.widths[i]);f.values.push_back(value);}}
        else f.values.push_back(uint32_t(c.x[0]));
        if(++f.index<f.getters.size()){launch_state(f);return;}
        if(f.scratch&&!scratch_write(f.scratch,f.saved))throw Error("NVN_STATE_SCRATCH","nce",s.pc,"scratch restoration failed");
        const auto ok=nvn_finish_state(f.command,f.values);if(ok)p.nvn_commands.recorded_state();std::fprintf(stderr,"NVN_HOST_STATE name=%s getters=%zu captured=%d complete=%d\n",f.command.name.c_str(),f.getters.size(),int(ok),int(f.command.decoded));
        p.nvn_commands.append(f.entry.x[0],std::move(f.command));c=f.entry;c.x[16]=f.original;run.nvn_state_frame.reset();return;
      }
      if(s.kind==SiteKind::NvnCommandReturn){
        if(run.nvn_command_frames.empty()||run.nvn_command_frames.back().sp!=c.x[31])throw Error("NVN_COMMAND_RETURN","nce",s.pc,"unpaired return or SP mismatch");
        auto f=std::move(run.nvn_command_frames.back());run.nvn_command_frames.pop_back();auto &cmd=f.command;
        const auto cb=cmd.x[0];const auto name=cmd.name;
        if(f.queue_sequence)
          std::fprintf(stderr,"NVN_QUEUE_RETURN scope=%llu api=%s queue=%llx thread=%llx\n",
                       (unsigned long long)f.queue_sequence,name.c_str(),(unsigned long long)cb,
                       (unsigned long long)block.identity);
        if(name=="nvnTexturePoolInitialize" || name=="nvnSamplerPoolInitialize") {
          const auto kind=name=="nvnTexturePoolInitialize"?NvnObjectKind::TexturePool:NvnObjectKind::SamplerPool;
          const bool mirrored=uint32_t(c.x[0])==1 &&
              p.nvn_objects.native_descriptor_pool(cb,kind,cmd.x[1],cmd.x[2],uint32_t(cmd.x[3]));
          std::fprintf(stderr,"NVN_HOST_DESCRIPTOR_POOL name=%s object=%llx count=%u mirrored=%d\n",
                       name.c_str(),(unsigned long long)cb,uint32_t(cmd.x[3]),int(mirrored));
        } else if(name=="nvnSamplerInitialize"){
          if(uint32_t(c.x[0])==1)p.nvn_objects.native_sampler(cb);
        } else if(name=="nvnTexturePoolRegisterTexture" || name=="nvnSamplerPoolRegisterSampler" ||
                  name=="nvnSamplerPoolRegisterSamplerBuilder"){
          const auto resource=name=="nvnSamplerPoolRegisterSamplerBuilder"?0:cmd.x[2];
          const auto view=name=="nvnTexturePoolRegisterTexture"?cmd.x[3]:0;
          const bool mirrored=p.nvn_objects.register_descriptor(cb,uint32_t(cmd.x[1]),resource,view);
          if(p.nvn_commands.stats().submits<=4)
            std::fprintf(stderr,"NVN_HOST_DESCRIPTOR_SLOT name=%s pool=%llx slot=%u object=%llx mirrored=%d\n",
                         name.c_str(),(unsigned long long)cb,uint32_t(cmd.x[1]),(unsigned long long)resource,int(mirrored));
        } else if(name=="nvnCommandBufferInitialize")p.nvn_commands.initialize(cb,uint32_t(c.x[0])==1,cmd.x[1]);
        else if(name=="nvnCommandBufferBeginRecording")p.nvn_commands.begin(cb);
        else if(name=="nvnCommandBufferEndRecording"){
          if(p.nvn_commands.end(cb,c.x[0])){const auto *l=p.nvn_commands.list(c.x[0]);std::fprintf(stderr,"NVN_HOST_COMMAND_LIST handle=%llx cb=%llx generation=%llu commands=%zu capture_complete=%d\n",(unsigned long long)c.x[0],(unsigned long long)cb,(unsigned long long)l->generation,l->commands.size(),int(l->complete));}
        }else if(name=="nvnQueueSubmitCommands"){p.nvn_commands.returned();std::fprintf(stderr,"NVN_HOST_COMMAND_RETURN queue=%llx returned=%llu\n",(unsigned long long)cb,(unsigned long long)p.nvn_commands.stats().returned); }
        else if(name=="nvnProgramSetShaders"||name=="nvnProgramSetShadersExt"){
          const bool ok=uint32_t(c.x[0])==1;std::fprintf(stderr,"NVN_HOST_PROGRAM object=%llx stages=%u native_success=%d captured=%d blobs=%zu\n",(unsigned long long)cb,uint32_t(cmd.x[1]),int(ok),int(cmd.decoded&&!cmd.read_failed),cmd.blobs.size());if(ok)log_payloads("program",cb,0,cmd);p.nvn_shader_captured.erase(cb);p.nvn_commands.program(std::move(cmd),ok);
        }
        c.x[30]=f.lr;c.x[16]=f.lr;return;
      }
      if(s.kind==SiteKind::NvnObjectReturn){
        if(!run.nvn_object_frame||run.nvn_object_frame->entry.x[31]!=c.x[31])throw Error("NVN_OBJECT_RETURN","nce",s.pc,"unpaired return or SP mismatch");
        auto &f=*run.nvn_object_frame;
        const auto result=c.x[0],object=f.entry.x[0];
        if(f.stage==Execution::ObjectFrame::Stage::Getters){
          f.values.push_back(result);if(++f.index==f.getters.size())f.stage=Execution::ObjectFrame::Stage::Initialize;
          launch_object_stage(f);return;
        }
        if(f.stage==Execution::ObjectFrame::Stage::Initialize){
          if(p.nvn_objects.complete(object,f.generation,*f.schema,std::move(f.values),uint32_t(result)==1)){
            const auto count=++p.nvn_object_counts[0];object_log("OBJECT_COMMIT",f.schema->init,object,count,f.generation);
            const auto kind_count=++p.nvn_object_kind_counts.at(static_cast<size_t>(f.schema->kind));
            if(kind_count<=8||(kind_count&(kind_count-1))==0){
              auto snap=p.nvn_objects.snapshot(object);std::fprintf(stderr,"NVN_HOST_OBJECT_META name=%.*s object=%llx generation=%llu values=",int(f.schema->init.size()),f.schema->init.data(),(unsigned long long)object,(unsigned long long)f.generation);
              for(size_t i=0;i<snap->values.size();++i)std::fprintf(stderr,"%s%llx",i?",":"",(unsigned long long)snap->values[i]);
              if(auto backing=p.nvn_objects.buffer_backing(object))std::fprintf(stderr," backing_candidate=%llx:%llx",(unsigned long long)backing->address,(unsigned long long)backing->size);
              std::fprintf(stderr,"\n");
            }
          }
        }else{
          const NvnObjectQuery q{f.schema,f.index};
          if(p.nvn_objects.verify(object,f.generation,q,result))object_log("QUERY_VERIFY",f.schema->fields[f.index].query,object,++p.nvn_object_counts[1],result);
          else std::fprintf(stderr,"NVN_HOST_QUERY_FALLBACK object=%llx name=%.*s original=%llx\n",(unsigned long long)object,int(f.schema->fields[f.index].query.size()),f.schema->fields[f.index].query.data(),(unsigned long long)result);
        }
        c.x[30]=f.entry.x[30];c.x[16]=c.x[30];run.nvn_object_frame.reset();return;
      }
      auto enter_resolver=[&](std::string name,bool bootstrap){
        if(run.nvn_frames.size()>=8)throw Error("NVN_RESOLVER_STACK","nce",s.pc,"resolver depth");
        run.nvn_frames.push_back({c.x[30],c.x[31],std::move(name),bootstrap});
        c.x[30]=p.nvn_return_stub;
      };
      if(s.kind==SiteKind::NvnResolveReturn) {
        if(run.nvn_frames.empty()||run.nvn_frames.back().sp!=c.x[31])
          throw Error("NVN_RESOLVER_RETURN","nce",s.pc,"unpaired resolver return or SP mismatch");
        auto frame=std::move(run.nvn_frames.back());run.nvn_frames.pop_back();c.x[30]=frame.lr;
        const auto real=c.x[0];const auto base=p.nvn_sdk->base();
        const bool valid=real>=base&&nvn_text_address(p.nvn_sdk->module(),real-base);
        if(valid){
          auto [it,added]=p.nvn_originals.emplace(frame.name,real);if(!added&&it->second!=real)it->second=0;
          auto [addr,fresh]=p.nvn_names_by_address.emplace(real,frame.name);
          if(!fresh&&addr->second!=frame.name){p.nvn_aliased_targets.insert(real);auto slot=p.nvn_by_target.find(real);if(slot!=p.nvn_by_target.end())p.nvn_thunks[slot->second].ambiguous=true;}
        }
        if(valid && frame.name=="nvnDeviceGetProcAddress" && (!p.nvn_getproc||p.nvn_getproc==real)){
          p.nvn_getproc=real;c.x[0]=p.nvn_getproc_stub;
        }else if(valid&&!frame.bootstrap&&(nvn_trace_worthy(frame.name)||(p.nvn_host_commands&&nvn_command_worthy(frame.name)))&&real!=p.nvn_getproc){
          auto found=p.nvn_by_target.find(real);
          if(found==p.nvn_by_target.end()&&p.nvn_by_target.size()<p.nvn_thunks.size()){
            const auto slot=p.nvn_by_target.size();auto &t=p.nvn_thunks[slot];t.target=real;t.name=frame.name;
            found=p.nvn_by_target.emplace(real,slot).first;
          }
          if(found!=p.nvn_by_target.end()){
            auto &t=p.nvn_thunks[found->second];if(t.name!=frame.name||p.nvn_aliased_targets.contains(real))t.ambiguous=true;
            c.x[0]=t.stub;
          }
        }
        std::fprintf(stderr,"NVN_LIVE_RESOLVE name=%s original=%llx offset=%llx valid=%d wrapped=%d caller=%llx thread=%llx\n",
          frame.name.c_str(),(unsigned long long)real,(unsigned long long)(valid?real-base:0),int(valid),int(c.x[0]!=real),
          (unsigned long long)frame.lr,(unsigned long long)block.identity);
        return;
      }
      if(s.kind==SiteKind::NvnGetProc){
        if(!p.nvn_getproc)throw Error("NVN_GETPROC_TARGET","nce",s.pc,"no original resolver");
        const auto name=p.nvn_name(c.x[1]);
        if(name!="-"&&p.nvn_text(c.x[30]))enter_resolver(name,false);
        c.x[16]=p.nvn_getproc;return;
      }
      std::string name=s.symbol,requested="-";uint64_t calls=0,pc=s.pc;
      if(s.kind==SiteKind::NvnProcThunk){
        auto &t=p.nvn_thunks.at(s.id);
        if(!t.target)throw Error("NVN_PROC_TARGET","nce",s.pc,"unbound thunk");
        name=t.name;pc=t.target;calls=++t.calls;c.x[16]=t.target;
      }else{
        calls=++p.nvn_trace_counts[s.pc];
        if(name=="nvnBootstrapLoader"||name=="nvnDeviceGetProcAddress")requested=p.nvn_name(c.x[name=="nvnBootstrapLoader"?0:1]);
        if(p.nvn_sdk&&name=="nvnBootstrapLoader"&&requested=="nvnDeviceGetProcAddress"&&p.nvn_text(c.x[30]))
          enter_resolver(requested,true);
      }
      if(calls<=4||(calls&(calls-1))==0||((name=="nvnBootstrapLoader"||name=="nvnDeviceGetProcAddress")&&calls<=1024)){
        const auto lr=(name=="nvnBootstrapLoader"&&p.nvn_return_stub&&c.x[30]==p.nvn_return_stub&&!run.nvn_frames.empty())?run.nvn_frames.back().lr:c.x[30];
        std::fprintf(stderr,"NVN_LIVE_CALL name=%s requested=%s calls=%llu thread=%llx pc=%llx lr=%llx x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx x5=%llx\n",
          name.c_str(),requested.c_str(),(unsigned long long)calls,(unsigned long long)block.identity,(unsigned long long)pc,
          (unsigned long long)lr,(unsigned long long)c.x[0],(unsigned long long)c.x[1],(unsigned long long)c.x[2],
          (unsigned long long)c.x[3],(unsigned long long)c.x[4],(unsigned long long)c.x[5]);
      }
      if(p.nvn_host_commands&&s.kind==SiteKind::NvnProcThunk&&!p.nvn_thunks.at(s.id).ambiguous&&p.nvn_text(c.x[30])&&nvn_command_worthy(name)){
        // Copy pointer-backed arguments before returning to the driver. Do not
        // hold the NVN registry mutex while taking the process memory lock.
        lock.unlock();auto cmd=nvn_capture_command(name,c,p.nvn_command_reader);lock.lock();
        if(!p.nvn_thunks.at(s.id).ambiguous){
          if(name=="nvnCommandBufferClearTexture")if(auto t=p.nvn_objects.snapshot(c.x[1]))cmd.object_generation=t->generation;
          if(name=="nvnTexturePoolInitialize" || name=="nvnSamplerPoolInitialize" || name=="nvnSamplerInitialize" ||
             name=="nvnTexturePoolFinalize" || name=="nvnSamplerPoolFinalize" || name=="nvnSamplerFinalize")
            p.nvn_objects.erase(c.x[0]);
          if(name=="nvnTexturePoolRegisterImage")
            p.nvn_objects.register_descriptor(c.x[0],uint32_t(c.x[1]),0);
          nvn_capture_render_targets(cmd,p.nvn_objects);
          if(name=="nvnCommandBufferSetTexturePool" || name=="nvnCommandBufferSetSamplerPool") {
            if(const auto pool=p.nvn_objects.snapshot(c.x[1]);pool &&
               pool->kind==(name=="nvnCommandBufferSetTexturePool"?NvnObjectKind::TexturePool:NvnObjectKind::SamplerPool))
              cmd.object_generation=pool->generation;
          }
          if(!run.nvn_state_frame){auto getters=nvn_state_getters(cmd);if(!getters.empty()){
            std::vector<uint64_t> targets;for(const auto &g:getters){auto i=p.nvn_originals.find(g.name);if(i==p.nvn_originals.end()||!i->second||p.nvn_aliased_targets.contains(i->second))break;targets.push_back(i->second);}
            if(targets.size()==getters.size()){
              const bool needs=std::any_of(getters.begin(),getters.end(),[](const auto &g){return g.output_arg!=0;});
              std::array<uint8_t,64> saved{};uint64_t scratch=0;
              if(needs&&p.nvn_scratch_writer&&c.x[31]>=64&&!(c.x[31]&15)){auto address=c.x[31]-64;if(scratch_read(address,saved)&&scratch_write(address,saved))scratch=address;}
              if(!needs||scratch){run.nvn_state_frame=Execution::StateFrame{c,std::move(cmd),std::move(getters),std::move(targets),{},pc,0,scratch,saved};launch_state(*run.nvn_state_frame);return;}
            }
          }}
          if(name=="nvnCommandBufferBindProgram"&&p.nvn_gpu_reader&&p.nvn_shader_sink&&!p.nvn_shader_captured.contains(c.x[1])){
            const auto program=c.x[1];const auto *metadata=p.nvn_commands.program(program);auto stages=metadata?nvn_shader_stages(*metadata):std::nullopt;
            if(stages){size_t needed=0;for(auto &stage:*stages)needed+=stage.size+stage.control.size();
              if(needed<=16*1024*1024-p.nvn_shader_bytes){p.nvn_shader_bytes+=needed;p.nvn_shader_captured.insert(program);
                lock.unlock();size_t captured=0;for(auto &stage:*stages){std::vector<uint8_t> bytes=stage.control;bytes.resize(bytes.size()+stage.size);if(p.nvn_gpu_reader(stage.gpu,std::span<uint8_t>(bytes).subspan(stage.control.size()))){p.nvn_shader_sink("nvn-shader-stage",stage.gpu,bytes);++captured;}}
                lock.lock();std::fprintf(stderr,"NVN_HOST_SHADER program=%llx stages=%zu captured=%zu\n",(unsigned long long)program,stages->size(),captured);
              }
            }else std::fprintf(stderr,"NVN_HOST_SHADER program=%llx status=CONTROL_UNAVAILABLE\n",(unsigned long long)program);
          }
          if(name=="nvnQueueSubmitCommands"){
            // Prepare toda a lista antes de usar os recursos privados. O
            // caminho original continua responsável pelos efeitos do guest.
            if(p.nvn_clear_executor && (p.nvn_clear_attempts<4 || p.nvn_private_reports<16)) {
              const auto flat=p.nvn_commands.flatten(cmd);
              const auto budget=4-p.nvn_clear_attempts;
              auto plan=flat?nvn_plan_private_replay(*flat,p.nvn_objects,budget+16-p.nvn_private_reports):
                             NvnReplayPlan{{},"INCOMPLETE_LIST"};
              const auto clear_count=std::count_if(plan.operations.begin(),plan.operations.end(),
                [](const auto &work){return std::holds_alternative<NvnClearWork>(work);});
              if(size_t(clear_count)>budget || plan.operations.size()-clear_count>16-p.nvn_private_reports){
                plan.blocker="OPERATION_BUDGET";
                plan.operations.clear();
              }
              if(!plan.blocker.empty()) {
                if(p.nvn_commands.stats().submits<12)
                  std::fprintf(stderr,"NVN_HOST_PRIVATE_REPLAY queue=%llx status=%s guest_commit=0\n",
                               (unsigned long long)cmd.x[0],plan.blocker.c_str());
                // A sonda da 1U v2 ainda pode verificar um ClearTexture isolado.
                // Isso nunca conta como replay da lista completa.
                for(size_t i=0;i<uint32_t(cmd.x[1]) && i<1024 && !cmd.blobs.empty() &&
                    (i+1)*8<=cmd.blobs[0].bytes.size() && plan.operations.size()<budget;++i) {
                  uint64_t handle=0;
                  std::memcpy(&handle,cmd.blobs[0].bytes.data()+8*i,8);
                  const auto *list=p.nvn_commands.list(handle);
                  if(!list)continue;
                  for(const auto &op:list->commands) {
                    if(plan.operations.size()==budget)break;
                    if(auto clear=nvn_full_texture_clear(op,p.nvn_objects))plan.operations.push_back(*clear);
                  }
                }
              }
              std::vector<NvnBackingSpan> color_pools;
              for(const auto &op:plan.operations)if(auto clear=std::get_if<NvnClearWork>(&op))
                if(auto pool=p.nvn_objects.texture_pool_backing(clear->texture,clear->generation))
                  color_pools.push_back(*pool);
              p.nvn_clear_attempts+=color_pools.size();
              p.nvn_private_reports+=std::count_if(plan.operations.begin(),plan.operations.end(),
                [](const auto &op){return std::holds_alternative<NvnReportWork>(op);});
              const auto resolve=p.nvn_report_resolver;
              lock.unlock();
              std::map<uint64_t,NvnReportDestination> destinations;
              for(const auto &op:plan.operations)if(auto report=std::get_if<NvnReportWork>(&op)){
                auto dst=resolve?resolve(report->gpu_va):std::nullopt;
                if(!dst || dst->cpu_va>UINT64_MAX-16 ||
                   std::any_of(color_pools.begin(),color_pools.end(),[&](const auto &pool){
                     return dst->cpu_va<pool.address+pool.size && pool.address<dst->cpu_va+16;
                   })){
                  plan.blocker="REPORT_BACKING_UNRESOLVED_OR_COLOR_ALIAS";
                  break;
                }
                destinations.emplace(report->gpu_va,*dst);
              }
              if(plan.blocker=="REPORT_BACKING_UNRESOLVED_OR_COLOR_ALIAS")plan.operations.clear();
              // Os efeitos desta lista nunca são gravados na memória original.
              // VAs que resolvem ao mesmo endereço canônico compartilham bytes.
              std::map<uint64_t,std::array<uint8_t,16>> private_reports;
              size_t verified=0;
              for(const auto &op:plan.operations) {
                if(auto report=std::get_if<NvnReportWork>(&op)){
                  const auto &dst=destinations.at(report->gpu_va);
                  const auto now=std::chrono::steady_clock::now().time_since_epoch();
                  const auto ticks=nvn_report_ticks(uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count()));
                  auto &bytes=private_reports[dst.cpu_va];
                  if(!nvn_write_private_report(bytes,0,report->value,ticks))break;
                  const auto digest=sha256_bytes({bytes.begin(),bytes.end()});
                  std::fprintf(stderr,"NVN_HOST_PRIVATE_REPORT va=%llx nvmap=%u value=%u timestamp=%llu bytes=%zu sha256=%s guest_commit=0\n",
                               (unsigned long long)report->gpu_va,dst.nvmap,report->value,(unsigned long long)ticks,bytes.size(),digest.c_str());
                }else{
                  const auto &work=std::get<NvnClearWork>(op);
                  const bool ok=p.nvn_clear_executor(work);
                  std::fprintf(stderr,"NVN_HOST_PRIVATE_CLEAR texture=%llx generation=%llu width=%u height=%u verified=%d guest_commit=0\n",
                               (unsigned long long)work.texture,(unsigned long long)work.generation,
                               work.width,work.height,int(ok));
                  if(!ok)break;
                }
                ++verified;
              }
              if(plan.blocker.empty() || plan.blocker=="REPORT_BACKING_UNRESOLVED_OR_COLOR_ALIAS")
                std::fprintf(stderr,"NVN_HOST_PRIVATE_REPLAY queue=%llx status=%s effects=%zu guest_commit=0\n",
                             (unsigned long long)cmd.x[0],
                             !plan.blocker.empty()?plan.blocker.c_str():
                             verified==plan.operations.size()?(color_pools.empty()?"PRIVATE_REPORT_PASS":"GPU_READBACK_PASS"):
                             "GPU_READBACK_FAIL",verified);
              lock.lock();
            }
            // Recibo das dependências registradas para o primeiro draw de
            // cada lista. O formato do handle continua sendo uma hipótese
            // até os descritores originais serem lidos e verificados.
            if(!cmd.read_failed && cmd.blobs.size()==1 && cmd.blobs[0].argument==2 &&
               cmd.blobs[0].bytes.size()==8 && p.nvn_commands.stats().submits<32) {
              uint64_t handle=0;
              std::memcpy(&handle,cmd.blobs[0].bytes.data(),8);
              if(const auto *list=p.nvn_commands.list(handle)) {
                NvnResourceRef texture_pool{},sampler_pool{};
                for(const auto &op:list->commands) {
                  if(op.name=="nvnCommandBufferSetTexturePool")texture_pool={op.x[1],op.object_generation};
                  if(op.name=="nvnCommandBufferSetSamplerPool")sampler_pool={op.x[1],op.object_generation};
                  if(op.name!="nvnCommandBufferBindTexture")continue;
                  const uint32_t tic=uint32_t(op.x[3])&0xfffff,tsc=uint32_t(op.x[3])>>20;
                  const auto texture=p.nvn_objects.descriptor(texture_pool.address,texture_pool.generation,tic);
                  const auto sampler=p.nvn_objects.descriptor(sampler_pool.address,sampler_pool.generation,tsc);
                  std::fprintf(stderr,"NVN_HOST_DESCRIPTOR_BIND list=%llx handle=%llx tic_candidate=%u tsc_candidate=%u texture=%llx sampler=%llx view=%llx\n",
                               (unsigned long long)handle,(unsigned long long)op.x[3],tic,tsc,
                               (unsigned long long)(texture?texture->object:0),
                               (unsigned long long)(sampler?sampler->object:0),
                               (unsigned long long)(texture?texture->view:0));
                }
              }
            }
            const auto r=p.nvn_commands.submit(cmd);
            log_payloads("submit",p.nvn_commands.stats().submits,0,cmd);
            std::fprintf(stderr,"NVN_HOST_COMMAND_SUBMIT queue=%llx handles=%zu known=%zu commands=%zu draws=%zu undecoded=%zu read_failures=%zu capture_complete=%d\n",(unsigned long long)c.x[0],r.handles,r.known,r.commands,r.draws,r.undecoded,r.read_failures,int(r.complete));
            // Dump a bounded set of actual submitted lists. Retain immutable
            // payloads by recording generation, not by mutable native pointer.
            if(!cmd.blobs.empty())for(size_t k=0;k<r.handles&&k<1024&&k*8+8<=cmd.blobs[0].bytes.size();++k){uint64_t h=0;std::memcpy(&h,cmd.blobs[0].bytes.data()+k*8,8);const auto *l=p.nvn_commands.list(h);if(!l||p.nvn_logged_lists.size()>=128||!p.nvn_logged_lists.insert(l->generation).second)continue;
              size_t idx=0;for(const auto &op:l->commands){if(idx>=512)break;std::fprintf(stderr,"NVN_HOST_COMMAND_OP handle=%llx generation=%llu index=%zu name=%s decoded=%d read_failed=%d args=",(unsigned long long)h,(unsigned long long)l->generation,idx++,op.name.c_str(),int(op.decoded),int(op.read_failed));for(auto a:op.x)std::fprintf(stderr,"%llx,",(unsigned long long)a);std::fprintf(stderr," fp=");for(auto a:op.fp)std::fprintf(stderr,"%llx,",(unsigned long long)a);std::fprintf(stderr," blobs=");for(auto &blob:op.blobs)std::fprintf(stderr,"%u:%zu,",blob.argument,blob.bytes.size());std::fprintf(stderr,"\n");log_payloads("list",l->generation,idx-1,op);}
            }
          }
          if(nvn_command_return(name)&&run.nvn_command_frames.size()<8){
            const auto sequence=nvn_queue_scope(name)?++p.nvn_queue_sequence:0;
            if(sequence)
              std::fprintf(stderr,"NVN_QUEUE_ENTER scope=%llu api=%s queue=%llx thread=%llx submit_ordinal=%llu\n",
                           (unsigned long long)sequence,name.c_str(),(unsigned long long)c.x[0],
                           (unsigned long long)block.identity,
                           (unsigned long long)(name=="nvnQueueSubmitCommands"?p.nvn_commands.stats().submits:0));
            run.nvn_command_frames.push_back({c.x[30],c.x[31],std::move(cmd),sequence});
            c.x[30]=p.nvn_command_return_stub;return;
          }
          if(name=="nvnCommandBufferFinalize")p.nvn_commands.finalize(c.x[0]);
          else if(name=="nvnDeviceFinalizeCommandHandle")p.nvn_commands.erase_handle(c.x[1]);
          else if(name=="nvnProgramInitialize"||name=="nvnProgramFinalize"){p.nvn_commands.erase_program(c.x[0]);p.nvn_shader_captured.erase(c.x[0]);}
          else if(!nvn_command_lifecycle(name))p.nvn_commands.append(c.x[0],std::move(cmd));
        }
      }
      if(p.nvn_host_objects&&s.kind==SiteKind::NvnProcThunk&&!p.nvn_thunks.at(s.id).ambiguous&&p.nvn_text(c.x[30])){
        // Keep the native driver authoritative. Only immutable metadata queries
        // with an independently verified original return can be served by host.
        auto usable=[&](std::string_view n){
          auto it=p.nvn_originals.find(n);if(it==p.nvn_originals.end()||!it->second)return false;
          auto slot=p.nvn_by_target.find(it->second);return slot!=p.nvn_by_target.end()&&!p.nvn_thunks[slot->second].ambiguous&&p.nvn_thunks[slot->second].name==n;
        };
        if(nvn_object_finalize(name))p.nvn_objects.erase(c.x[0]);
        else if(auto schema=nvn_object_init(name);schema){
          // Invalidate the old generation even if we cannot mirror this call.
          p.nvn_objects.erase(c.x[0]);
          if(!run.nvn_object_frame&&c.x[0]&&c.x[1]&&usable(name)&&usable(schema->finalize)){
            Execution::ObjectFrame f;f.entry=c;f.schema=schema;f.original=pc;
            for(auto &field:schema->fields){auto it=p.nvn_originals.find(field.builder);if(it==p.nvn_originals.end()||!it->second)break;f.getters.push_back(it->second);}
            if(f.getters.size()==schema->fields.size()){
              f.generation=p.nvn_objects.begin(c.x[0],*schema);
              if(f.generation){run.nvn_object_frame=std::move(f);launch_object_stage(*run.nvn_object_frame);return;}
            }
          }
          object_log("OBJECT_SKIP",name,c.x[0],++p.nvn_object_skips,0);
        }else if(auto q=nvn_object_query(name);q&&!run.nvn_object_frame&&usable(name)&&usable(q->schema->init)&&usable(q->schema->finalize)){
          if(auto value=p.nvn_objects.query(c.x[0],*q)){
            if(value->verified){const auto object=c.x[0];c.x[0]=value->value;c.x[16]=c.x[30];object_log("QUERY_HIT",name,object,++p.nvn_object_counts[2],value->value);}
            else {Execution::ObjectFrame f;f.stage=Execution::ObjectFrame::Stage::Verify;f.entry=c;f.schema=q->schema;f.index=q->index;f.original=pc;f.generation=value->generation;run.nvn_object_frame=std::move(f);launch_object_stage(*run.nvn_object_frame);}
          }
        }
      }
      return;
    }
    if(run.nvn_state_frame&&s.kind!=SiteKind::TlsRead)throw Error("NVN_STATE_GETTER_SIDE_EFFECT","nce",s.pc,"getter invoked unsupported callback");
    if(run.nvn_object_frame&&run.nvn_object_frame->stage==Execution::ObjectFrame::Stage::Getters&&s.kind!=SiteKind::TlsRead)
      throw Error("NVN_BUILDER_GETTER_EFFECT","nce",s.pc,"unexpected boundary in pure builder getter");
    auto caller_lr=c.x[30],caller_sp=c.x[31];
    bool handled = run.handler && run.handler(run.opaque, *this, c, s);
    if (block.stop)
      return;
    switch (s.kind) {
    case SiteKind::TlsRead:
      if (s.reg != 31)
        c.x[s.reg] = s.id == 0xde83 ? c.tpidrro : c.tpidr;
      break;
    case SiteKind::TlsWrite:
      c.tpidr = s.reg == 31 ? 0 : c.x[s.reg];
      break;
    case SiteKind::Counter:
      if (s.reg != 31)
        c.x[s.reg] = guest_tick();
      break;
    case SiteKind::Frequency:
      if (s.reg != 31)
        c.x[s.reg] = kGuestTickFrequency;
      break;
    case SiteKind::Svc:
      if (!handled)
        throw Error("UNSUPPORTED_SVC", p.image.module().name,
                    s.pc - p.image.base(), "handler não instalado");
      break;
    case SiteKind::PollBackedge:
      if(!handled || (c.x[0]&1) || c.pc!=s.semantic_return_pc || c.x[30]!=caller_lr || c.x[31]!=caller_sp)
        throw Error("POLL_BACKEDGE_CONTINUATION",p.image.module().name,s.pc,"must resume original taken branch");
      break;
    case SiteKind::SemanticZero:
      if(!handled || c.pc!=s.semantic_return_pc || c.x[30]!=caller_lr || c.x[31]!=caller_sp)
        throw Error("ZERO_CONTINUATION",p.image.module().name,s.pc-p.image.base(),"retorno deve usar RET/LR/SP originais");
      break;
    case SiteKind::Checkpoint:
      throw Error("CHECKPOINT_NOT_STOPPED", p.image.module().name,
                  s.pc - p.image.base(), "não pular instrução substituída");
    default:
      break;
    }
  } catch (const Error &e) {
    run.error = std::make_unique<Error>(e);
    run.status = RunStatus::Error;
    block.stop = 1;
  } catch (const std::exception &e) {
    run.error = std::make_unique<Error>("HANDLER_EXCEPTION", "nce", 0, e.what());
    run.status = RunStatus::Error;
    block.stop = 1;
  } catch (...) {
    run.error = std::make_unique<Error>("HANDLER_EXCEPTION", "nce", 0,
                                      "exceção não std no callback host");
    run.status = RunStatus::Error;
    block.stop = 1;
  }
}
} // namespace ns4::nce
extern "C" void ns4_nce_dispatch(uint64_t tp, uint32_t code) noexcept {
  auto *b = reinterpret_cast<ns4::nce::Block *>(tp - 16);
  b->engine->dispatch(code);
}
#else
namespace ns4::nce {
struct Engine::Impl {};
Engine::Engine(MappedImage &, const RelocationSummary &, bool) {
  throw Error("NCE_REQUIRES_AARCH64", "nce", 0,
              "não executar guest ARM64 no hostx86");
}
Engine::~Engine() = default;
} // namespace ns4::nce
#endif
