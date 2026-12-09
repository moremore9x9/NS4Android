// Contrato exclusivo por faixa: fonte não acessível até inversão/teardown.
#include "nce/process_layout.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <sys/mman.h>
#include <unistd.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
namespace ns4::nce {
namespace {
constexpr uint64_t page=4096,limit=1ull<<39,max_alias_size=0x100000;
// 62 slots TLR de workers no perfil multipage, mais margem para aliases sem lease.
constexpr size_t stack_alias_limit=64;
[[noreturn]] void fatal(const char *operation) {std::fprintf(stderr,"ALIAS_FATAL_ROLLBACK %s errno=%d\n",operation,errno);std::abort();}
void check(bool yes,const char *code,uint64_t address=0) {if(!yes)throw Error(code,"stack-alias",address,"contrato exclusivo por faixa");}
bool overlap(uint64_t a,uint64_t b,uint64_t c,uint64_t d){return a<d && c<b;}
void ranges(uint64_t dst,uint64_t src,uint64_t size) {
  check(size && size<=max_alias_size && !(size%page) && !(src%page) && !(dst%page),"ALIAS_ALIGNMENT_SIZE");
  check(src<limit && dst<limit && size<=limit-src && size<=limit-dst,"ALIAS_RANGE");
  check(!overlap(src,src+size,dst,dst+size),"ALIAS_OVERLAP");
}
}
std::string alias_host_vma(uint64_t address) {
  std::ifstream file("/proc/self/maps");std::string line;
  while(std::getline(file,line)){std::istringstream in(line);std::string range,permissions;in>>range>>permissions;auto split=range.find('-');if(split==std::string::npos)continue;
    if(address>=std::stoull(range.substr(0,split),nullptr,16) && address<std::stoull(range.substr(split+1),nullptr,16))return line.substr(0,512);
  }
  return "unmapped"; // Diagnóstico host somente; nunca define estado Horizon.
}
std::string alias_host_permissions(uint64_t address) {
  auto vma=alias_host_vma(address);if(vma=="unmapped")return vma;
  std::istringstream in(vma);std::string range,permissions;in>>range>>permissions;return permissions;
}
void ModuleAddressSpace::validate_stack_alias_map(uint64_t owner,uint64_t gen,uint64_t dst,uint64_t src,uint64_t size,bool single) const {
  ranges(dst,src,size);check(single,"ALIAS_CONCURRENCY");check(owner && gen && gen==generation_,"ALIAS_GENERATION");
  check(sysconf(_SC_PAGESIZE)==4096,"ALIAS_HOST_PAGE");
  check(stack_aliases_.size()<stack_alias_limit && next_alias_identity_ && next_alias_identity_!=UINT64_MAX,"ALIAS_LIMIT");
  for(const auto &a:stack_aliases_) {
    check(a.owner==owner && a.generation==gen,"ALIAS_GENERATION");
    check(!overlap(src,src+size,a.source,a.source+a.size) && !overlap(dst,dst+size,a.destination,a.destination+a.size) &&
          !overlap(src,src+size,a.destination,a.destination+a.size) && !overlap(dst,dst+size,a.source,a.source+a.size),"ALIAS_CONFLICT");
  }
  const bool from_heap=shared_heap_range(src,size);
  bool source_owned=from_heap;
  const auto [transfers,uncached]=memory_overlays();
  for(const auto &[lo,hi]:uncached)
    check(!overlap(src,src+size,lo,hi),"ALIAS_HEAP_LEASE",src);
  if(from_heap)for(const auto &t:transfers)
    check(!t.handle || !overlap(src,src+size,t.address,t.address+t.size),"ALIAS_HEAP_LEASE",src);
  for(size_t i=0;i<images_.size();++i) {
    const auto &m=modules_[i];const auto &p=plan_[i];
    check(!overlap(dst,dst+size,p.reservation_begin,p.reservation_end),"ALIAS_IMAGE_COLLISION");
    if(!images_[i])continue;
    const auto &data=m.segments[2];auto low=p.guest_base+data.offset;
    auto high=p.guest_base+std::max(uint64_t(data.offset+data.bytes.size()),m.header_zero_fill_end);
    high=(high+page-1)&~(page-1);
    source_owned=source_owned || (images_[i]->sealed() && data.permissions==3 && src>=low && src+size<=high);
  }
  check(source_owned,"ALIAS_SOURCE_IMAGE",src);
  for(auto offset=uint64_t{0};offset<size;offset+=page)
    check(alias_host_permissions(src+offset)==(from_heap?"rw-s":"rw-p"),"ALIAS_HOST_SOURCE_STATE",src+offset);
}
void ModuleAddressSpace::map_stack_exclusive(uint64_t owner,uint64_t gen,uint64_t dst,uint64_t src,uint64_t size,bool single,AliasFault fault) {
  validate_stack_alias_map(owner,gen,dst,src,size,single);
  stack_aliases_.reserve(stack_alias_limit); // Toda alocação de metadata precede mmap/mprotect.
  const bool shared=shared_heap_range(src,size);
  std::vector<const void*> original;
  if(!shared){original.resize(size/page);for(auto offset=uint64_t{0};offset<size;offset+=page)original[offset/page]=resolve(src+offset,page);}
  void *mapping=mmap(reinterpret_cast<void*>(dst),size,shared?PROT_NONE:PROT_READ|PROT_WRITE,
      (shared?MAP_SHARED:MAP_PRIVATE|MAP_ANONYMOUS)|MAP_FIXED_NOREPLACE,shared?heap_fd_:-1,shared?src-heap_base_:0);
  if(mapping==MAP_FAILED){int code=errno;throw Error("ALIAS_HOST_ADMISSION","stack-alias",dst,"mmap NOREPLACE errno="+std::to_string(code)+" vma="+alias_host_vma(dst));}
  if(reinterpret_cast<uint64_t>(mapping)!=dst) {
    if(munmap(mapping,size))fatal("admission cleanup");
    throw Error("ALIAS_HOST_ADMISSION","stack-alias",dst,"kernel não honrou endereço NOREPLACE");
  }
  if(!shared)for(auto offset=uint64_t{0};offset<size;offset+=page)
    std::memcpy(static_cast<uint8_t*>(mapping)+offset,original[offset/page],page);
  if(mprotect(reinterpret_cast<void*>(src),size,PROT_NONE)) {
    int code=errno;
    if(mprotect(reinterpret_cast<void*>(src),size,PROT_READ|PROT_WRITE))fatal("map rollback source");
    if(munmap(mapping,size))fatal("map rollback destination");
    throw Error("ALIAS_PROTECTION","stack-alias",src,"mprotect errno="+std::to_string(code));
  }
  if(fault==AliasFault::AfterSourceLock) {
    if(mprotect(reinterpret_cast<void*>(src),size,PROT_READ|PROT_WRITE))fatal("injected rollback source");
    if(munmap(mapping,size))fatal("injected rollback destination");
    throw Error("ALIAS_INJECTED_FAILURE","stack-alias",src,"rollback posterior ao lock");
  }
  if(shared && mprotect(mapping,size,PROT_READ|PROT_WRITE)) {
    if(mprotect(reinterpret_cast<void*>(src),size,PROT_READ|PROT_WRITE))fatal("shared map rollback source");
    if(munmap(mapping,size))fatal("shared map rollback destination");
    throw Error("ALIAS_PROTECTION","stack-alias",dst,"shared destination activation");
  }
  stack_aliases_.push_back({owner,gen,next_alias_identity_++,src,dst,size});
}
void ModuleAddressSpace::unmap_stack_exclusive(uint64_t owner,uint64_t gen,uint64_t dst,uint64_t src,uint64_t size,bool single,AliasFault fault) {
  ranges(dst,src,size);check(single,"ALIAS_CONCURRENCY");check(owner && gen && gen==generation_,"ALIAS_GENERATION");
  auto it=std::find_if(stack_aliases_.begin(),stack_aliases_.end(),[&](const auto &a){return a.source==src && a.destination==dst && a.size==size;});
  check(it!=stack_aliases_.end() && it->owner==owner && it->generation==gen && it->identity,"ALIAS_PAIR");
  check(!it->thread_users,"ALIAS_IN_USE");
  const bool shared=shared_heap_range(src,size);
  for(auto offset=uint64_t{0};offset<size;offset+=page)
    check(alias_host_permissions(src+offset)==(shared?"---s":"---p") && alias_host_permissions(dst+offset)==(shared?"rw-s":"rw-p"),"ALIAS_HOST_ACTIVE_STATE");
  if(shared) {
    // A view de destino perde acesso ANTES de restaurar a origem.
    // Mesmo fd/offset: nenhum memcpy ou write-back, nem janela de dupla escrita.
    auto *d=reinterpret_cast<void*>(dst);auto *s=reinterpret_cast<void*>(src);
    if(mprotect(d,size,PROT_NONE)){if(mprotect(d,size,PROT_READ|PROT_WRITE))fatal("shared unmap destination rollback");throw Error("ALIAS_PROTECTION","stack-alias",dst,"shared destination lock");}
    if(fault==AliasFault::BeforeUnmapRelease || mprotect(s,size,PROT_READ|PROT_WRITE)) {
      if(mprotect(s,size,PROT_NONE) || mprotect(d,size,PROT_READ|PROT_WRITE))fatal("shared unmap rollback");
      throw Error(fault==AliasFault::BeforeUnmapRelease?"ALIAS_INJECTED_FAILURE":"ALIAS_PROTECTION","stack-alias",src,"shared source restore");
    }
    if(munmap(d,size)) {
      if(mprotect(s,size,PROT_NONE) || mprotect(d,size,PROT_READ|PROT_WRITE))fatal("shared unmap release rollback");
      throw Error("ALIAS_UNMAP","stack-alias",dst,"shared destination release");
    }
    stack_aliases_.erase(it);return;
  }
  // A fonte só volta a RW com execução guest parada. Destino permanece canônico até commit.
  if(mprotect(reinterpret_cast<void*>(src),size,PROT_READ|PROT_WRITE)){
    if(mprotect(reinterpret_cast<void*>(src),size,PROT_NONE))fatal("unmap protection rollback");
    throw Error("ALIAS_PROTECTION","stack-alias",src,"unmap source restore");
  }
  std::memcpy(reinterpret_cast<void*>(src),reinterpret_cast<const void*>(dst),size);
  if(fault==AliasFault::BeforeUnmapRelease) {
    if(mprotect(reinterpret_cast<void*>(src),size,PROT_NONE))fatal("injected unmap rollback");
    throw Error("ALIAS_INJECTED_FAILURE","stack-alias",src,"unmap rollback antes de liberar destino");
  }
  if(munmap(reinterpret_cast<void*>(dst),size)) {
    if(mprotect(reinterpret_cast<void*>(src),size,PROT_NONE))fatal("unmap rollback source");
    throw Error("ALIAS_UNMAP","stack-alias",dst,"destino retido, fonte relocked");
  }
  stack_aliases_.erase(it);
}
void ModuleAddressSpace::retain_stack(uint64_t owner,uint64_t gen,uint64_t identity) {
  auto it=std::find_if(stack_aliases_.begin(),stack_aliases_.end(),[&](const auto&a){return a.identity==identity;});
  check(gen==generation_ && it!=stack_aliases_.end() && it->owner==owner && it->generation==gen,"ALIAS_GENERATION");
  check(!it->thread_users,"ALIAS_IN_USE");++it->thread_users;
}
void ModuleAddressSpace::release_stack(uint64_t owner,uint64_t gen,uint64_t identity) {
  auto it=std::find_if(stack_aliases_.begin(),stack_aliases_.end(),[&](const auto&a){return a.identity==identity;});
  check(gen==generation_ && it!=stack_aliases_.end() && it->owner==owner && it->generation==gen && it->thread_users==1,"ALIAS_GENERATION");
  --it->thread_users;
}
void map_process_stack(const ProcessLayout &l,ModuleAddressSpace &space,uint64_t owner,uint64_t dst,uint64_t src,uint64_t size,bool single,AliasFault fault) {
  ranges(dst,src,size);validate_process_layout(l,owner);
  check(l.query_source==&space && l.query_generation==space.generation(),"ALIAS_GENERATION");
  check(dst>=l.stack_start && size<=l.stack_size && dst-l.stack_start<=l.stack_size-size,"ALIAS_STACK_REGION");
  auto source=query_process_memory(l,owner,src),dest=query_process_memory(l,owner,dst);
  // CodeData e Normal exigem CanAlias e backing integral do processo.
  check((source.type==4 || source.type==5) && source.can_alias && source.permission==3 && !source.attribute && !source.ipc_refs && !source.device_refs && src+size<=source.base+source.size,"ALIAS_SOURCE_STATE");
  check(dest.type==0 && !dest.permission && !dest.attribute && dst+size<=dest.base+dest.size,"ALIAS_DEST_STATE");
  for(const auto &a:l.auxiliary)check(!overlap(dst,dst+size,a.begin,a.end),"ALIAS_AUXILIARY_COLLISION");
  space.map_stack_exclusive(owner,l.query_generation,dst,src,size,single,fault);
}
void unmap_process_stack(const ProcessLayout &l,ModuleAddressSpace &space,uint64_t owner,uint64_t dst,uint64_t src,uint64_t size,bool single) {
  ranges(dst,src,size);validate_process_layout(l,owner);
  check(l.query_source==&space && l.query_generation==space.generation(),"ALIAS_GENERATION");
  auto source=query_process_memory(l,owner,src),dest=query_process_memory(l,owner,dst);
  check((source.type==4 || source.type==5) && source.can_alias && source.permission==0 && source.attribute==1 && dest.type==11 && dest.permission==3 && !dest.attribute,"ALIAS_UNMAP_STATE");
  space.unmap_stack_exclusive(owner,l.query_generation,dst,src,size,single);
}
void apply_memory_reply(Context &c,const Site &s,uint32_t result) {
  check(s.kind==SiteKind::Svc && (s.id==4 || s.id==5) && s.original==(0xd4000001u|(s.id<<5)) && c.pc==s.pc,"ALIAS_SVC_ABI");
  c.x[0]=result;for(unsigned i=1;i<18;++i)c.x[i]=0;c.pc=s.pc+4;
}
} // namespace ns4::nce
