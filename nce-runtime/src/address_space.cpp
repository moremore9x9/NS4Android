// Ownership e planejamento NS4; não incorpora o linker/kernel dos donors.
#include "nce/address_space.hpp"
#include "nce/engine.hpp"
#include "nce/time_memory.hpp"
#include <cerrno>
#include <algorithm>
#include <cstring>
#include <fstream>
#include <limits>
#include <set>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/memfd.h>
#include <fcntl.h>

namespace ns4::nce {
namespace {
uint64_t plus(uint64_t a, uint64_t b) {
  if (b > UINT64_MAX - a)
    throw Error("LAYOUT_OVERFLOW", "process", a, "soma");
  return a + b;
}
uint64_t aligned(uint64_t a, uint64_t p) { return plus(a, p - 1) & ~(p - 1); }
bool valid_page(uint64_t p) {
  return p && !(p & (p - 1)) && (p == 4096 || p == 16384);
}
uint64_t number(const std::vector<uint8_t> &b, uint64_t at, size_t n) {
  if (at > b.size() || n > b.size() - at)
    throw Error("NPDM_BOUNDS", "npdm", at, "leitura");
  uint64_t v = 0;
  for (size_t i = 0; i < n; ++i)
    v |= uint64_t(b[at + i]) << (8 * i);
  return v;
}
size_t current_page() {
  long p = sysconf(_SC_PAGESIZE);
  if (p <= 0 || !valid_page(p))
    throw Error("HOST_PAGE_SIZE", "process", 0, "4KiB/16KiB exigido");
  return size_t(p);
}
} // namespace
ProcessMetadata inspect_npdm(const std::string &path,
                             const std::string &expected) {
  std::ifstream f(path, std::ios::binary | std::ios::ate);
  auto n = f.tellg();
  if (!f || n < 0x80 || n > 1024 * 1024)
    throw Error("NPDM_SIZE", "npdm", 0, "arquivo ausente/truncado/limite1MiB");
  std::vector<uint8_t> raw(static_cast<size_t>(n));
  f.seekg(0);
  if (!f.read(reinterpret_cast<char *>(raw.data()), n))
    throw Error("NPDM_READ", "npdm", 0, path);
  return parse_npdm(raw, expected);
}
ProcessMetadata parse_npdm(const std::vector<uint8_t> &raw,
                           const std::string &expected) {
  if (raw.size() < 0x80 || raw.size() > 1024 * 1024)
    throw Error("NPDM_SIZE", "npdm", 0, "bounds");
  ProcessMetadata m;
  m.sha256 = sha256_bytes(raw);
  if (expected.empty() || m.sha256 != expected)
    throw Error("NPDM_SHA_MISMATCH", "npdm", 0, "hash aprovado obrigatorio");
  if (memcmp(raw.data(), "META", 4))
    throw Error("NPDM_HEADER", "npdm", 0, "META");
  m.flags = raw[0xc];
  m.priority = raw[0xe];
  m.ideal_core = raw[0xf];
  m.address_space_type = (m.flags >> 1) & 7;
  if (!(m.flags & 1) ||
      (m.address_space_type != 1 && m.address_space_type != 3))
    throw Error("NPDM_ADDRESS_SPACE", "npdm", 0xc,
                "AArch64 36/39 bits exigido");
  m.address_bits = m.address_space_type == 3 ? 39 : 36;
  m.stack_size = number(raw, 0x1c, 4);
  m.system_resource_size = number(raw, 0x14, 4);
  uint64_t aci = number(raw, 0x70, 4), size = number(raw, 0x74, 4);
  if (size < 0x40 || aci > raw.size() || size > raw.size() - aci ||
      memcmp(raw.data() + aci, "ACI0", 4))
    throw Error("NPDM_ACI0", "npdm", aci, "bounds/magic");
  m.program_id = number(raw, aci + 0x10, 8);
  uint64_t caps = number(raw, aci + 0x30, 4),
           bytes = number(raw, aci + 0x34, 4);
  if (caps > size || bytes > size - caps || bytes % 4)
    throw Error("NPDM_CAPABILITIES", "npdm", aci + caps, "bounds/alinhamento");
  for (uint64_t i = 0; i < bytes; i += 4)
    m.kernel_capabilities.push_back(number(raw, aci + caps + i, 4));
  auto parse_sac=[&](uint64_t base,uint64_t extent,uint64_t off,uint64_t len) {
    std::vector<ServiceAccessEntry> entries;
    if(off>extent || len>extent-off)throw Error("NPDM_SERVICE_BOUNDS","npdm",base+off,"SAC fora do container");
    auto pos=base+off,end=pos+len;
    while(pos<end) {
      auto header=number(raw,pos++,1),length=(header&7)+1;
      if((header&0x78) || length>end-pos)throw Error("NPDM_SERVICE_ENTRY","npdm",pos,"entry truncada/reservados");
      std::string name;for(uint64_t i=0;i<length;++i){auto ch=number(raw,pos++,1);if(ch<0x21 || ch>0x7e)throw Error("NPDM_SERVICE_NAME","npdm",pos,"nome inválido");name+=char(ch);}
      if(name.find('*')!=std::string::npos && name.back()!='*')throw Error("NPDM_SERVICE_NAME","npdm",pos,"wildcard somente no fim");
      entries.push_back({name,bool(header&0x80)});
    }
    return entries;
  };
  auto sac_off=number(raw,aci+0x28,4),sac_len=number(raw,aci+0x2c,4);
  m.service_access=parse_sac(aci,size,sac_off,sac_len);
  if(sac_len) {
    auto acid=number(raw,0x78,4),acid_size=number(raw,0x7c,4);
    if(acid>raw.size() || acid_size>raw.size()-acid || acid_size<0x240 || memcmp(raw.data()+acid+0x200,"ACID",4))
      throw Error("NPDM_ACID","npdm",acid,"SAC exige ACID autenticado");
    m.service_restrictions=parse_sac(acid,acid_size,number(raw,acid+0x228,4),number(raw,acid+0x22c,4));
  }
  return m;
}
bool service_access_allowed(const ProcessMetadata &m,const std::string &name) {
  auto allows=[&](const auto &entries){for(const auto &e:entries)if(!e.host && !e.name.empty() && (e.name==name || (e.name.back()=='*' && name.starts_with(e.name.substr(0,e.name.size()-1)))))return true;return false;};
  return !name.empty() && name.size()<=8 && allows(m.service_access) && allows(m.service_restrictions);
}
std::vector<ModulePlacement> plan_layout(const std::vector<Module> &modules,
                                         const LayoutOptions &o, size_t page) {
  if (!valid_page(page) || !o.pool_size || o.pool_size % page || o.gap % page ||
      o.address_bits < 32 || o.address_bits > 48 || o.guest_base % page)
    throw Error("LAYOUT_OPTIONS", "process", o.guest_base,
                "pagina/pool/alinhamento/VA");
  if (modules.empty())
    throw Error("LAYOUT_EMPTY", "process", 0, "nenhum modulo");
  const uint64_t limit = uint64_t{1} << o.address_bits;
  uint64_t cursor = o.guest_base, total = 0, initialized = 0;
  std::vector<ModulePlacement> out;
  std::set<std::string> names;
  for (const auto &m : modules) {
    if (m.name.empty() || !names.insert(m.name).second)
      throw Error("LAYOUT_DUPLICATE", m.name, 0, "identidade");
    uint64_t bytes = 0;
    for (const auto &s : m.segments) {
      bytes = plus(bytes, s.bytes.size());
      if (s.bytes.empty() || s.offset > m.image_end ||
          s.bytes.size() > m.image_end - s.offset)
        throw Error("LAYOUT_METADATA", m.name, s.offset,
                    "segmento fora imagem");
    }
    if (!m.image_end || m.image_end > (8ull << 30))
      throw Error("LAYOUT_IMAGE_LIMIT", m.name, m.image_end, "tamanho");
    initialized = plus(initialized, bytes);
    uint64_t prefix = plus(o.pool_size, 2 * page), base;
    auto it = o.module_offsets.find(m.name);
    if (it != o.module_offsets.end())
      base = plus(o.guest_base, it->second);
    else
      base = aligned(plus(cursor, prefix), page);
    if (base % page || base < prefix)
      throw Error("LAYOUT_ALIGNMENT", m.name, base, "base/prefixo");
    ModulePlacement p{m.name,        base,   aligned(m.image_end, page),
                      base - prefix, 0,      base - prefix + page,
                      o.pool_size,   prefix, page};
    p.reservation_end = plus(plus(base, p.image_size), page);
    if (p.reservation_end > limit)
      throw Error("LAYOUT_ADDRESS_WIDTH", m.name, base,
                  "intervalo completo excede VA");
    total = plus(total, p.reservation_end - p.reservation_begin);
    if (total > o.reservation_limit || initialized > o.initialized_limit)
      throw Error("LAYOUT_BUDGET", m.name, total,
                  "limite explicito de reserva/bytes inicializados");
    const auto &t = m.segments[0];
    if (t.bytes.size() < 4 || (t.bytes.size() & 3) || (t.offset & 3))
      throw Error("LAYOUT_METADATA", m.name, t.offset, "texto A64 desalinhado");
    for (size_t i = 0; i < m.segments.size(); ++i)
      for (size_t j = i + 1; j < m.segments.size(); ++j) {
        const auto &a = m.segments[i], &b = m.segments[j];
        if ((a.offset & ~(uint64_t(page) - 1)) <
                aligned(plus(b.offset, b.bytes.size()), page) &&
            (b.offset & ~(uint64_t(page) - 1)) <
                aligned(plus(a.offset, a.bytes.size()), page))
          throw Error("LAYOUT_PAGE_PERMISSIONS", m.name, page,
                      "segmentos RX/R/RW compartilham pagina host");
      }
    uint64_t lo = plus(base, t.offset), hi = plus(lo, t.bytes.size() - 4);
    uint64_t pe = plus(p.pool_begin, p.pool_size - 4);
    // Todos os extremos: ida e volta; nenhum truncamento de deslocamento.
    for (auto a : {lo, hi})
      for (auto b : {p.pool_begin, pe})
        if (!branch_in_range(a, b) || !branch_in_range(b, plus(a, 4)))
          throw Error("LAYOUT_BRANCH_RANGE", m.name, a,
                      "pool fora de B/BL +/-128MiB");
    for (const auto &q : out)
      if (p.reservation_begin < q.reservation_end &&
          q.reservation_begin < p.reservation_end)
        throw Error("LAYOUT_OVERLAP", m.name, base,
                    "reserva colide com " + q.name);
    out.push_back(p);
    cursor = plus(std::max(cursor, p.reservation_end), o.gap);
  }
  for (const auto &[name, offset] : o.module_offsets) {
    (void)offset;
    if (!names.count(name))
      throw Error("LAYOUT_UNKNOWN_ANCHOR", name, 0, "ancora sem modulo");
  }
  return out;
}
ModuleAddressSpace::ModuleAddressSpace(std::vector<Module> m,
                                       const LayoutOptions &o)
    : modules_(std::move(m)), plan_(plan_layout(modules_, o, current_page())),
      images_(modules_.size()) {}
bool ModuleAddressSpace::map_all(bool protect) {
  if (attempted_)
    throw Error("LAYOUT_ALREADY_MAPPED", "process", 0,
                "clear antes de repetir");
  attempted_ = true;
  ++generation_;
  results_.clear();
  bool complete = true;
  for (size_t i = 0; i < modules_.size(); ++i) {
    const auto &m = modules_[i];
    const auto &p = plan_[i];
    try {
      images_[i] = std::make_unique<MappedImage>(
          m, MappingOptions{p.guest_base, size_t(p.prefix_size),
                            size_t(p.page_size)});
      if (protect)
        images_[i]->seal();
      results_.push_back(
          {m.name,
           protect ? "MAPPED_PROTECTED_UNLINKED" : "MAPPED_WRITABLE_UNLINKED",
           {},
           {}});
    } catch (const Error &e) {
      images_[i].reset();
      complete = false;
      results_.push_back({m.name, "BLOCKED", e.code, e.what()});
    }
  }
  return complete;
}
bool ModuleAddressSpace::install_heap(uint64_t generation,uint64_t base,uint64_t capacity,uint64_t size,bool fail_commit) {
  constexpr uint64_t domain=1ull<<39, alignment=0x200000;
  if(!generation || generation!=generation_ || heap_size() || !size || size>capacity ||
     base>=domain || capacity>domain-base || ((base|capacity|size)&(alignment-1)))
    throw Error("HEAP_RESERVATION","process",base,"geração, geometria ou estado inválido");
  for(const auto &m:plan_)if(base<m.reservation_end && m.reservation_begin<base+capacity)
    throw Error("HEAP_RESERVATION","process",base,"sobreposição com módulo");
  auto *wanted=reinterpret_cast<void*>(base);
  // Heap esparso, fd privado do processo; nenhum buffer duplicado.
  const int fd=syscall(SYS_memfd_create,"ns4-heap",MFD_CLOEXEC|MFD_ALLOW_SEALING);
  if(fd<0)return false;
  if(ftruncate(fd,capacity) || fcntl(fd,F_ADD_SEALS,F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL)<0){close(fd);return false;}
  auto *reservation=mmap(wanted,capacity,PROT_NONE,MAP_SHARED|MAP_FIXED_NOREPLACE,fd,0);
  if(reservation==MAP_FAILED){close(fd);return false;}
  if(reservation!=wanted || fail_commit || mprotect(reservation,size,PROT_READ|PROT_WRITE)) {
    if(munmap(reservation,capacity))std::terminate();
    close(fd);return false;
  }
  heap_base_=base;heap_capacity_=capacity;heap_fd_=fd;
  heap_size_.store(size,std::memory_order_release);
  return true;
}
bool ModuleAddressSpace::shared_heap_range(uint64_t address,uint64_t size) const {
  const auto committed=heap_size();
  return heap_fd_>=0 && size && address>=heap_base_ && address-heap_base_<committed && size<=committed-(address-heap_base_);
}
std::array<TransferMemory,4> ModuleAddressSpace::transfer_memory() const {
  std::lock_guard lock(transfers_mutex_);
  return transfers_;
}
ProcessMemoryOverlays ModuleAddressSpace::memory_overlays() const {
  std::lock_guard lock(transfers_mutex_);
  return {transfers_,cpu_uncached_};
}
uint32_t ModuleAddressSpace::set_cpu_cache_mode(uint64_t generation,uint64_t address,uint64_t size,bool uncached) {
  std::lock_guard lock(transfers_mutex_);
  if(!generation || generation!=generation_ || !size || ((address|size)&4095) || size>UINT64_MAX-address)
    return 0xd401;
  const auto committed=heap_size();
  bool writable=address>=heap_base_ && address-heap_base_<committed &&
      size<=committed-(address-heap_base_);
  for(size_t i=0;!writable && i<images_.size();++i) {
    const auto base=plan_[i].guest_base;
    const auto &module=modules_[i];
    const auto &data=module.segments[2];
    writable=images_[i] && images_[i]->sealed() && !data.bytes.empty() && address>=base &&
        address-base>=data.offset && module.writable_location(address-base,size);
  }
  if(!writable)return 0xd401; // InvalidCurrentMemory.
  const auto end=address+size;
  for(const auto &alias:stack_aliases_)
    if(address<alias.source+alias.size && alias.source<end)return 0xd401;
  for(const auto &transfer:transfers_)
    if(transfer.handle && address<transfer.address+transfer.size && transfer.address<end)return 0xd401;

  // MODELED_UNCACHED_CPU_ONLY: publica metadados; o mesmo backing Android continua cacheável.
  auto next=cpu_uncached_;
  auto it=next.lower_bound(address);
  if(it!=next.begin() && std::prev(it)->second>=address) --it;
  auto begin=address, finish=end;
  while(it!=next.end() && it->first<=(uncached?finish:end)) {
    const auto [lo,hi]=*it;
    it=next.erase(it);
    if(uncached){begin=std::min(begin,lo);finish=std::max(finish,hi);}
    else {
      if(lo<address)next.emplace(lo,address);
      if(hi>end)next.emplace(end,hi);
    }
  }
  if(uncached)next.emplace(begin,finish);
  cpu_uncached_.swap(next);
  return 0;
}
// KTransferMemory para o caso observado de heap + permissão do proprietário None.
uint32_t ModuleAddressSpace::create_transfer_memory(uint64_t owner,uint64_t generation,uint64_t address,uint64_t size,uint32_t permission) {
  std::lock_guard lock(transfers_mutex_);
  if(!owner || !generation || generation!=generation_ || permission || !size || (address|size)&4095 ||
     address<heap_base_ || address-heap_base_>=heap_size() || size>heap_size()-(address-heap_base_))
    throw Error("TRANSFER_RANGE","process",address,"faixa de heap ou permissão inválida");
  for(const auto &t:transfers_)if(t.handle && address<t.address+t.size && t.address<address+size)
    throw Error("TRANSFER_OVERLAP","process",address,"faixa de heap já emprestada");
  for(const auto &alias:stack_aliases_)if(address<alias.source+alias.size && alias.source<address+size)
    throw Error("TRANSFER_OVERLAP","process",address,"origem de alias bloqueada");
  for(const auto &[lo,hi]:cpu_uncached_)if(address<hi && lo<address+size)
    throw Error("TRANSFER_OVERLAP","process",address,"faixa com atributo Uncached modelado");
  auto entry=std::find_if(transfers_.begin(),transfers_.end(),[](const auto &t){return !t.handle;});
  if(entry==transfers_.end() || next_transfer_handle_==0x60000)
    throw Error("TRANSFER_LIMIT","process",address,"limite modelado de objetos");
  if(mprotect(reinterpret_cast<void*>(address),size,PROT_NONE)) {
    if(mprotect(reinterpret_cast<void*>(address),size,PROT_READ|PROT_WRITE))std::terminate();
    throw Error("TRANSFER_PROTECT","process",address,"falha ao bloquear páginas do proprietário");
  }
  const auto handle=next_transfer_handle_++;
  *entry={owner,generation,address,size,handle,0,true};
  return handle;
}
namespace {
void finalize_transfer(TransferMemory &t) {
  if(t.guest_open || t.service_references)return;
  if(mprotect(reinterpret_cast<void*>(t.address),t.size,PROT_READ|PROT_WRITE))std::terminate();
  t={};
}
}
void ModuleAddressSpace::retain_transfer_memory(uint64_t owner,uint64_t generation,uint32_t handle,uint64_t size) {
  std::lock_guard lock(transfers_mutex_);
  for(auto &t:transfers_)if(t.handle==handle && t.guest_open && t.owner==owner &&
      t.generation==generation && generation==generation_ && t.size==size &&
      t.address>=heap_base_ && t.address-heap_base_<heap_size() &&
      t.size<=heap_size()-(t.address-heap_base_) && t.service_references!=UINT32_MAX) {
    ++t.service_references;
    return;
  }
  throw Error("TRANSFER_COPY_HANDLE","process",handle,"cópia exige transferência viva do processo, geração e tamanho exatos");
}
size_t ModuleAddressSpace::write_transfer_image(uint64_t owner,uint64_t generation,uint32_t handle,
                                                uint64_t offset,size_t pitch,size_t row_bytes,
                                                std::span<const uint8_t> source) {
  std::lock_guard lock(transfers_mutex_);
  const auto transfer=std::find_if(transfers_.begin(),transfers_.end(),[&](const auto &t){
    return t.handle==handle && t.owner==owner && t.generation==generation && t.service_references;
  });
  if(transfer==transfers_.end() || generation!=generation_ || !row_bytes || row_bytes%4 ||
     pitch<row_bytes || source.empty() || source.size()%row_bytes ||
     offset>transfer->size || row_bytes>transfer->size-offset ||
     source.size()/row_bytes-1>(transfer->size-offset-row_bytes)/pitch)
    throw Error("TRANSFER_IMAGE_RANGE","process",handle,"imagem fora da transferência retida");
  const auto rows=source.size()/row_bytes;
  const auto begin=offset&~uint64_t(4095);
  const auto end=(offset+(rows-1)*pitch+row_bytes+4095)&~uint64_t(4095);
  if(alias_host_permissions(transfer->address+begin)!="---s" ||
     alias_host_permissions(transfer->address+end-1)!="---s")
    throw Error("TRANSFER_IMAGE_PROTECT","process",handle,"backing do proprietário não está bloqueado");
  auto *pages=reinterpret_cast<uint8_t *>(transfer->address+begin);
  // O commit IPC mantém todos os demais executores guest em pontos seguros.
  if(mprotect(pages,end-begin,PROT_READ|PROT_WRITE)){
    if(mprotect(pages,end-begin,PROT_NONE))std::terminate();
    throw Error("TRANSFER_IMAGE_PROTECT","process",handle,"janela exclusiva do serviço indisponível");
  }
  auto *destination=pages+offset-begin;
  size_t changed=0;
  bool verified=true;
  for(size_t row=0;row<rows;++row) {
    auto *out=destination+row*pitch;
    const auto *in=source.data()+row*row_bytes;
    for(size_t pixel=0;pixel<row_bytes;pixel+=4)changed+=std::memcmp(out+pixel,in+pixel,4)!=0;
    std::memcpy(out,in,row_bytes);
    verified&=std::memcmp(out,in,row_bytes)==0;
  }
  if(mprotect(pages,end-begin,PROT_NONE) || !verified)std::terminate();
  return changed;
}
void ModuleAddressSpace::release_transfer_memory(uint64_t owner,uint64_t generation,uint32_t handle) {
  std::lock_guard lock(transfers_mutex_);
  for(auto &t:transfers_)if(t.handle==handle && t.owner==owner && t.generation==generation &&
      generation==generation_ && t.service_references) {
    --t.service_references;
    finalize_transfer(t);
    return;
  }
  throw Error("TRANSFER_REFERENCE","process",handle,"referência de serviço inválida");
}
bool ModuleAddressSpace::close_transfer_memory(uint64_t owner,uint64_t generation,uint32_t handle) {
  if(handle<0x50001 || handle>=0x60000)return false;
  std::lock_guard lock(transfers_mutex_);
  for(auto &t:transfers_)if(t.handle==handle && t.guest_open && t.owner==owner &&
      t.generation==generation && generation==generation_) {
    t.guest_open=false;
    finalize_transfer(t);
    return true;
  }
  throw Error("TRANSFER_HANDLE","process",handle,"objeto fechado, inválido ou obsoleto");
}
void ModuleAddressSpace::project_shared_memory(uint64_t address,std::shared_ptr<const SharedMemoryBacking> object) {
  if(!object || object->generation!=generation_ || current_page()!=kSharedPageSize ||
     !address || address%kSharedPageSize || address>UINT64_MAX-object->size || shared_mappings_.size()>=16)
    throw Error("SHARED_PROJECT","process",address,"backing, página ou capacidade inválida");
  // Reserva o registro antes de qualquer efeito host. MAP_FIXED_NOREPLACE nunca substitui uma VMA.
  shared_mappings_.reserve(shared_mappings_.size()+1);
  auto *wanted=reinterpret_cast<void *>(address);
  auto *mapped=mmap(wanted,object->size,PROT_READ,MAP_SHARED|MAP_FIXED_NOREPLACE,object->fd(),0);
  if(mapped!=wanted) {
    const auto failure=errno;
    if(mapped!=MAP_FAILED && munmap(mapped,object->size))std::terminate();
    throw Error("SHARED_HOST_VMA","process",address,"projeção RO recusada errno="+std::to_string(failure));
  }
  shared_mappings_.push_back({address,std::move(object)});
}
void ModuleAddressSpace::remove_shared_memory(uint64_t address,const SharedMemoryBacking &object) {
  const auto it=std::find_if(shared_mappings_.begin(),shared_mappings_.end(),[&](const auto &m){
    return m.address==address && m.object.get()==&object;
  });
  if(it==shared_mappings_.end() || object.generation!=generation_)
    throw Error("SHARED_UNMAP","process",address,"projeção não pertence ao handle");
  if(munmap(reinterpret_cast<void *>(address),object.size))
    throw Error("SHARED_HOST_UNMAP","process",address,"falha ao retirar a VMA RO");
  shared_mappings_.erase(it);
}
ModuleAddressSpace::~ModuleAddressSpace() {clear();}
void ModuleAddressSpace::clear() {
  for(const auto &a:stack_aliases_)if(a.thread_users)
    throw Error("ALIAS_IN_USE","process",a.destination,"thread ainda possui stack");
  for(const auto &mapping:shared_mappings_)
    if(munmap(reinterpret_cast<void *>(mapping.address),mapping.object->size))std::terminate();
  shared_mappings_.clear();
  while(!stack_aliases_.empty()) {
    auto a=stack_aliases_.back();
    try {unmap_stack_exclusive(a.owner,a.generation,a.destination,a.source,a.size,true);}
    catch(...) {std::terminate();} // Teardown nunca deixa imagem com proteção parcial.
  }
  if(heap_capacity_) {
    if(munmap(reinterpret_cast<void*>(heap_base_),heap_capacity_))std::terminate();
    heap_size_.store(0,std::memory_order_release);
    heap_base_=heap_capacity_=0;
    close(heap_fd_);heap_fd_=-1;
  }
  transfers_={};
  cpu_uncached_.clear();
  ++generation_;
  for (auto &image : images_)
    image.reset();
  results_.clear();
  attempted_ = false;
}
const void *ModuleAddressSpace::resolve(uint64_t address, size_t size) const {
  if(size && size<=UINT64_MAX-address)for(const auto &a:stack_aliases_) {
    if(address<a.source+a.size && a.source<address+size)
      throw Error("ALIAS_SOURCE_LOCKED","process",address,"source inacessível inclusive para providers comuns");
    if(address>=a.destination && address-a.destination<a.size) {
      if(size>a.size-(address-a.destination))throw Error("ALIAS_RESOLVE_BOUNDS","process",address,"destino limitado ao backing possuído");
      return reinterpret_cast<const void*>(address);
    }
  }
  if(size && size<=UINT64_MAX-address)for(const auto &t:transfer_memory()) {
    if(t.handle && address<t.address+t.size && t.address<address+size)
      throw Error("TRANSFER_LOCKED","process",address,"faixa indisponível ao proprietário");
  }
  if(size)for(const auto &mapping:shared_mappings_)
    if(size<=mapping.object->size && address>=mapping.address && address-mapping.address<=mapping.object->size-size)
      return reinterpret_cast<const void *>(address);
  const auto committed=heap_size();
  if(committed && size && address>=heap_base_ && address-heap_base_<committed &&
     size<=committed-(address-heap_base_)) return reinterpret_cast<const void*>(address);
  if (size)
    for (size_t i = 0; i < images_.size(); ++i)
      if (images_[i] && address >= plan_[i].guest_base &&
          address - plan_[i].guest_base < modules_[i].image_end)
        return images_[i]->at(address - plan_[i].guest_base, size);
  throw Error("LAYOUT_UNMAPPED", "process", address,
              "endereco guest sem backing autorizado");
}
} // namespace ns4::nce
