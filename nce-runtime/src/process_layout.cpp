#include "nce/process_layout.hpp"
#include "nce/time_memory.hpp"
#include <algorithm>
#include <limits>
#include <set>
namespace ns4::nce {
namespace {
constexpr uint64_t limit = 1ull << 39, align = 0x200000;
uint64_t end(uint64_t begin, uint64_t size) {
  if (!size || begin >= limit || size > limit - begin)
    throw Error("PROCESS_RANGE", "layout", begin, "range inválido ou overflow");
  return begin + size;
}
void require(bool good, const char *code) {
  if (!good)
    throw Error(code, "layout", 0, "descritor lógico inválido");
}
} // namespace
NonSystemMemory non_system_memory(const ProcessAccounting &a, uint64_t owner) {
  require(owner && a.owner==owner && a.generation &&
              a.generation==a.current_generation, "ACCOUNTING_OWNER_GENERATION");
  require(a.modeled_budget && a.maximum && a.secure_non_default<=a.secure,
          "ACCOUNTING_PROFILE");
  auto add=[](uint64_t x,uint64_t y) {
    require(y<=UINT64_MAX-x,"ACCOUNTING_OVERFLOW");return x+y;
  };
  // Mesosphere 6bfe5b8: Get{Used,Total}NonSystemUserPhysicalMemorySize.
  auto used=add(add(a.normal,a.code),a.main_stack);
  auto threshold=add(add(used,a.secure),a.resource_free);
  require(a.secure_non_default<=a.maximum,"ACCOUNTING_UNDERFLOW");
  auto total=threshold>a.maximum ? a.maximum-a.secure_non_default
                                 : add(a.resource_free,used);
  require(used<=total,"ACCOUNTING_CAPACITY");
  return {used,total};
}
void bind_shared_application_resource(ProcessAccounting &a,uint64_t owner,const ProcessMetadata &meta) {
  (void)non_system_memory(a,owner);
  require(a.system_resource_kind==SystemResourceKind::Unspecified,"SYSTEM_RESOURCE_REBIND");
  require(meta.address_bits==39 && (meta.flags&1) && meta.program_id && !meta.sha256.empty(),"SYSTEM_RESOURCE_METADATA");
  require(!a.secure && !a.secure_non_default,"SYSTEM_RESOURCE_RESERVATION");
  // Parâmetros controlados: IsApplication=true/system_resource_num_pages=0.
  // NPDM declara capacidade, mas não comprova forwarding para CreateProcess neste NCE.
  a.npdm_system_resource_size=meta.system_resource_size;
  a.creation_system_resource_pages=0;a.modeled_shared_creation=true;
  a.system_resource_kind=SystemResourceKind::SharedDefaultApplication;
}
uint64_t system_resource_capacity(const ProcessAccounting &a,uint64_t owner) {
  (void)non_system_memory(a,owner);
  require(a.system_resource_kind==SystemResourceKind::SharedDefaultApplication &&
              a.modeled_shared_creation && !a.creation_system_resource_pages,
          "SYSTEM_RESOURCE_KIND");
  require(!a.secure && !a.secure_non_default,"SYSTEM_RESOURCE_RESERVATION");
  // KProcess::GetTotalSystemResourceSize retorna0 para o recurso default app.
  // Não é capacidade/uso zero do pool global, que não é consultado por este contrato.
  return 0;
}
uint64_t process_core_mask(const ProcessLayout &l,uint64_t owner) {
  require(owner && l.owner==owner && l.accounting.owner==owner && l.capability_generation &&
          l.capability_generation==l.accounting.current_generation && l.capability_generation==l.accounting.generation,"CORE_CAPABILITY_GENERATION");
  auto word=l.core_priority_capability;unsigned low=(word>>16)&255,high=word>>24;
  require((word&15)==7 && low<=high && high<64 && ((word>>10)&63)<=((word>>4)&63),"CORE_CAPABILITY");
  uint64_t mask=0;for(unsigned i=low;i<=high;++i)mask|=uint64_t(1)<<i;
  return mask;
}
void bind_process_core_capability(ProcessLayout &l,const ProcessMetadata &meta) {
  require(!l.core_priority_capability && !meta.sha256.empty(),"CORE_CAPABILITY_BIND");
  uint32_t selected=0;
  for(auto word:meta.kernel_capabilities)if((word&15)==7){require(!selected,"CORE_CAPABILITY_DUPLICATE");selected=word;}
  // Snapshot do capability original; não modifica afinidade/scheduler Android.
  auto next=l;next.core_priority_capability=selected;next.capability_generation=l.accounting.generation;
  require(meta.ideal_core<64 && (process_core_mask(next,l.owner)&(1ull<<meta.ideal_core)),"PROCESS_IDEAL_CORE");l.ideal_core=meta.ideal_core;l.core_priority_capability=selected;l.capability_generation=next.capability_generation;
}
void validate_process_layout(const ProcessLayout &l, uint64_t owner) {
  require(owner && owner == l.owner, "PROCESS_OWNER");
  require(l.fixture_provenance && l.address_bits == 39 &&
              l.address_space_type == 3,
          "PROCESS_PROFILE");
  auto aslr_end = end(l.aslr_start, l.aslr_size),
       stack_end = end(l.stack_start, l.stack_size);
  require(l.aslr_start == 0x8000000 && aslr_end == limit, "PROCESS_ASLR");
  require(l.stack_start % align == 0 && l.stack_size == 0x80000000 &&
              l.stack_start >= l.aslr_start,
          "PROCESS_STACK");
  require(!l.modules.empty(), "PROCESS_MODULES");
  std::vector<LogicalInterval> reservations;
  uint64_t code_start = limit, code_end = 0;
  std::set<std::string> names;
  for (const auto &m : l.modules) {
    require(!m.name.empty() && names.insert(m.name).second, "PROCESS_MODULES");
    auto image_end = end(m.guest_base, m.image_size),
         pool_end = end(m.pool_begin, m.pool_size);
    require(m.page_size && (m.page_size & (m.page_size - 1)) == 0 &&
                m.page_size >= 4096 && m.page_size <= 65536,
            "PROCESS_ALIGNMENT");
    require(m.reservation_begin < m.reservation_end &&
                m.reservation_end <= limit &&
                m.reservation_begin >= l.aslr_start,
            "PROCESS_RESERVATION");
    require(m.reservation_begin % m.page_size == 0 &&
                m.reservation_end % m.page_size == 0 &&
                m.guest_base % m.page_size == 0 &&
                m.pool_begin % m.page_size == 0 &&
                m.image_size % m.page_size == 0,
            "PROCESS_ALIGNMENT");
    require(m.guest_base >= m.reservation_begin &&
                image_end <= m.reservation_end &&
                m.pool_begin >= m.reservation_begin &&
                pool_end <= m.reservation_end,
            "PROCESS_RESERVATION");
    require(pool_end <= m.guest_base || m.pool_begin >= image_end,
            "PROCESS_POOL");
    code_start = std::min(code_start, m.reservation_begin & ~(align - 1));
    code_end =
        std::max(code_end, (m.reservation_end + align - 1) & ~(align - 1));
    reservations.push_back({m.name, m.reservation_begin, m.reservation_end});
  }
  // Seleção de lado do perfil Map39 4.9; não aloca alias/heap/stack.
  uint64_t gaps[2] = {code_start - l.aslr_start, limit - code_end};
  unsigned side = 0;
  unsigned kernel_side = gaps[1] >= gaps[0], alias_side = 0, region_index = 0;
  for (uint64_t n :
       {0x1000000000ull, 0x1000000000ull, 0x200000000ull, 0x80000000ull}) {
    side = gaps[1] >= gaps[0];
    if (region_index++ == 1) alias_side=side;
    require(gaps[side] >= n, "PROCESS_GEOMETRY");
    gaps[side] -= n;
  }
  require(side == 0 ? stack_end <= code_start : l.stack_start >= code_end,
          "PROCESS_STACK_SIDE");
  uint64_t kernel_end = 0;
  if (l.kernel_map_size || l.kernel_map_start) {
    kernel_end = end(l.kernel_map_start,l.kernel_map_size);
    require(l.kernel_map_size == 0x1000000000 && l.kernel_map_start % align == 0 &&
                l.kernel_map_start >= l.aslr_start, "PROCESS_KERNEL_MAP");
    require(kernel_side == 0 ? kernel_end <= code_start : l.kernel_map_start >= code_end,
            "PROCESS_KERNEL_MAP_SIDE");
    require(kernel_end <= l.stack_start || l.kernel_map_start >= stack_end,
            "PROCESS_KERNEL_STACK_COLLISION");
  }
  uint64_t alias_end=0;
  if (l.alias_start || l.alias_size) {
    alias_end=end(l.alias_start,l.alias_size);
    require(l.alias_size==0x1000000000 && l.alias_start % align==0 &&
                l.alias_start>=l.aslr_start,"PROCESS_ALIAS");
    require(alias_side==0 ? alias_end<=code_start : l.alias_start>=code_end,
            "PROCESS_ALIAS_SIDE");
    require(alias_end<=l.stack_start || l.alias_start>=stack_end,"PROCESS_ALIAS_STACK");
    require(!kernel_end || alias_end<=l.kernel_map_start || l.alias_start>=kernel_end,
            "PROCESS_ALIAS_KERNEL_MAP");
  }
  for (const auto &a : l.auxiliary) {
    require(a.begin >= l.aslr_start && a.begin < a.end && a.end <= limit &&
                a.begin % 4096 == 0 && a.end % 4096 == 0,
            "PROCESS_AUXILIARY");
    reservations.push_back(a);
  }
  std::sort(reservations.begin(), reservations.end(),
            [](const auto &a, const auto &b) { return a.begin < b.begin; });
  uint64_t previous = 0;
  for (const auto &r : reservations) {
    require(r.begin >= previous, "PROCESS_COLLISION");
    previous = r.end;
    require(!alias_end || r.end<=l.alias_start || r.begin>=alias_end, "PROCESS_ALIAS_BACKING_COLLISION");
    require(r.end <= l.stack_start || r.begin >= stack_end,
            "PROCESS_STACK_COLLISION");
  }
  std::vector<LogicalInterval> states;
  for (const auto &r : l.memory_regions) {
    auto high = end(r.base, r.size);
    require(r.owner == owner && (r.fixture_call_memory != r.modeled_tlr_page), "PROCESS_MEMORY_OWNER");
    require(r.base >= l.aslr_start && r.base % 4096 == 0 && r.size % 4096 == 0,
            "PROCESS_MEMORY_RANGE");
    require(r.type == (r.modeled_tlr_page ? 12u : 4u) && r.permission == 3 && !r.attribute && !r.ipc_refs &&
                !r.device_refs,
            "PROCESS_MEMORY_STATE");
    if (r.modeled_tlr_page)
      require(kernel_end && r.base >= l.kernel_map_start && high <= kernel_end,
              "PROCESS_TLR_KERNEL_MAP");
    bool reserved = false;
    for (const auto &a : l.auxiliary)
      if (a.begin <= r.base && high <= a.end)
        reserved = true;
    require(reserved, "PROCESS_MEMORY_RESERVATION");
    states.push_back({r.modeled_tlr_page ? "ThreadLocal" : "CodeData", r.base, high});
  }
  std::sort(states.begin(), states.end(),
            [](const auto &a, const auto &b) { return a.begin < b.begin; });
  for (size_t i = 1; i < states.size(); ++i)
    require(states[i - 1].end <= states[i].begin, "PROCESS_MEMORY_AMBIGUOUS");
}
ProcessLayout
fixture_process_layout(uint64_t owner, uint64_t gb, const ProcessMetadata &m,
                       const std::vector<ModulePlacement> &modules,
                       std::vector<LogicalInterval> aux) {
  require(gb >= 0x100000000, "PROCESS_RANGE");
  ProcessLayout l;
  l.owner = owner;
  l.address_bits = m.address_bits;
  l.address_space_type = m.address_space_type;
  l.fixture_provenance = true;
  l.aslr_start = 0x8000000;
  l.aslr_size = limit - l.aslr_start;
  l.stack_start = gb - 0x100000000;
  l.stack_size = 0x80000000;
  l.modules = modules;
  l.auxiliary = std::move(aux);
  validate_process_layout(l, owner);
  return l;
}
namespace {
bool same_properties(const ProcessMemoryRegion &a,const ProcessMemoryRegion &b) {
  return a.owner==b.owner && a.type==b.type && a.attribute==b.attribute &&
         a.permission==b.permission && a.can_alias==b.can_alias &&
         a.can_change_attribute==b.can_change_attribute && a.ipc_refs==b.ipc_refs && a.device_refs==b.device_refs;
}
void validate_query_view(const ProcessLayout &l) {
  require(l.query_generation && l.query_generation==l.query_current_generation &&
              (!l.query_source || l.query_source->generation()==l.query_generation),
          "QUERY_STALE_GENERATION");
  uint64_t cursor=0;
  for(const auto &r:l.query_intervals) {
    require(r.owner==l.owner && r.base==cursor && r.size && r.size<=limit-cursor,
            "QUERY_INTERVAL_COVERAGE");
    require(!(r.base%4096) && !(r.size%4096) && !r.attribute && !r.ipc_refs && !r.device_refs,
            "QUERY_INTERVAL_ATTRIBUTES");
    require((r.type==0 && r.permission==0) || (r.type==3 && (r.permission==1 || r.permission==5)) ||
                ((r.type==4 || r.type==12) && r.permission==3),"QUERY_INTERVAL_STATE");
    cursor+=r.size;
  }
  require(cursor==limit,"QUERY_INTERVAL_COVERAGE");
}
} // namespace
void bind_module_query_view(ProcessLayout &l,const ModuleAddressSpace &space) {
  validate_process_layout(l,l.owner);
  require(space.generation() && l.modules.size()==space.modules().size(),"QUERY_MAPPING_GENERATION");
  require(l.query_intervals.empty() && !l.query_generation,"QUERY_ALREADY_BOUND");
  for(const auto &a:l.auxiliary) {
    bool modeled=false;
    for(const auto &r:l.memory_regions)
      if(a.begin<=r.base && r.base-a.begin==4096 && r.base+r.size<=a.end && a.end-r.base-r.size==4096)modeled=true;
    require(modeled,"QUERY_UNKNOWN_RESERVATION");
  }
  std::vector<ProcessMemoryRegion> states=l.memory_regions;
  for(size_t i=0;i<space.modules().size();++i) {
    const auto &m=space.modules()[i];const auto &p=space.plan()[i];
    auto found=std::find_if(l.modules.begin(),l.modules.end(),[&](const auto &v){return v.name==m.name;});
    require(space.image(i) && space.image(i)->sealed() && found!=l.modules.end() && found->guest_base==p.guest_base &&
                found->image_size==p.image_size && found->reservation_begin==p.reservation_begin &&
                found->reservation_end==p.reservation_end,"QUERY_MAPPING_OWNERSHIP");
    for(size_t n=0;n<3;++n) {
      const auto &seg=m.segments[n];
      if(seg.bytes.empty())continue;
      require(seg.permissions==(n==0 ? 5u : n==1 ? 1u : 3u),"QUERY_SEGMENT_PERMISSION");
      auto lo=seg.offset&~4095ull;
      auto hi=(seg.offset+seg.bytes.size()+4095)&~4095ull;
      if(n==2)hi=std::max(hi,(m.header_zero_fill_end+4095)&~4095ull);
      require(lo<hi && hi<=p.image_size,"QUERY_SEGMENT_RANGE");
      // KProcessCode + SetProcessMemoryPermission: escrita converte Code em CodeData.
      states.push_back({l.owner,p.guest_base+lo,hi-lo,n==2 ? 4u:3u,0,
                        n==0 ? 5u:n==1 ? 1u:3u,0,0,false,false,n==2,n==2});
    }
  }
  std::sort(states.begin(),states.end(),[](const auto &a,const auto &b){return a.base<b.base;});
  std::vector<ProcessMemoryRegion> view;
  auto append=[&](ProcessMemoryRegion r) {
    if(!view.empty() && view.back().base+view.back().size==r.base && same_properties(view.back(),r))view.back().size+=r.size;
    else view.push_back(r);
  };
  uint64_t cursor=0;
  for(const auto &r:states) {
    require(r.owner==l.owner && r.base>=cursor && r.size && r.base<limit && r.size<=limit-r.base,
            "QUERY_MAPPING_OVERLAP");
    if(r.base>cursor)append({l.owner,cursor,r.base-cursor,0,0,0,0,0});
    append(r);cursor=r.base+r.size;
  }
  if(cursor<limit)append({l.owner,cursor,limit-cursor,0,0,0,0,0});
  // Pools/guards são reservas privadas do NCE, não alocações Horizon.
  // O complemento é Free somente neste modelo fechado, não por consultar PROT_NONE.
  ProcessLayout candidate=l;candidate.query_intervals=std::move(view);
  candidate.query_generation=candidate.query_current_generation=space.generation();candidate.query_source=&space;
  validate_query_view(candidate);
  l.query_intervals=std::move(candidate.query_intervals);
  l.query_generation=l.query_current_generation=space.generation();l.query_source=&space;
}
void bind_heap_region(ProcessLayout &l,const ModuleAddressSpace &space,uint64_t base) {
  validate_process_layout(l,l.owner);
  constexpr uint64_t capacity=0x200000000ull; // Geometria Map39 modelada.
  const auto upper=end(base,capacity);
  require(!l.heap_capacity && base>=l.aslr_start && base%align==0 &&
          l.query_source==&space && l.query_generation==space.generation(),"HEAP_REGION");
  auto separate=[&](uint64_t lo,uint64_t hi){return upper<=lo || base>=hi;};
  for(const auto &m:l.modules)require(separate(m.reservation_begin,m.reservation_end),"HEAP_MODULE_OVERLAP");
  for(const auto &a:l.auxiliary)require(separate(a.begin,a.end),"HEAP_AUX_OVERLAP");
  require(separate(l.stack_start,l.stack_start+l.stack_size) &&
          (!l.alias_size || separate(l.alias_start,l.alias_start+l.alias_size)) &&
          (!l.kernel_map_size || separate(l.kernel_map_start,l.kernel_map_start+l.kernel_map_size)),
          "HEAP_LAYOUT_OVERLAP");
  const auto free=query_process_memory(l,l.owner,base);
  require(!free.type && upper<=free.base+free.size,"HEAP_REGION_NOT_FREE");
  l.heap_start=base;l.heap_capacity=capacity;
}
EntropyReply set_process_heap(ProcessLayout &l,ModuleAddressSpace &space,uint64_t owner,uint64_t size,bool fail_commit) {
  validate_process_layout(l,owner);
  require(l.heap_capacity && l.query_source==&space && l.query_generation==space.generation() &&
          l.query_current_generation==space.generation() && l.accounting.generation==space.generation(),"HEAP_GENERATION");
  if(size%align)return {0xca01,0}; // InvalidSize
  const auto old=space.heap_size();
  if(size==old)return {0,l.heap_start};
  const auto budget=non_system_memory(l.accounting,owner);
  if(size>l.heap_capacity || size>budget.total-budget.used || size>l.accounting.resource_free)
    return {0xd001,0}; // OutOfMemory
  if(old)return {0xfa01,0}; // InvalidState: resize fora do contrato inicial.
  auto next=l.accounting;
  next.normal+=size;next.resource_free-=size;
  (void)non_system_memory(next,owner);
  // Adaptado do SVC01 P5R/P4G (MIT, P4G-MIT.txt): valida tamanho, ativa backing,
  // publica intervalo Heap/accounting, devolve base em X1. Estado pertence ao processo.
  if(!space.install_heap(l.query_generation,l.heap_start,l.heap_capacity,size,fail_commit))return {0xce01,0};
  l.accounting=next;
  return {0,l.heap_start};
}
void apply_heap_reply(Context &c,const Site &s,EntropyReply reply) {
  if(s.kind!=SiteKind::Svc || c.pc!=s.pc || s.id!=1 || s.original!=0xd4000021)
    throw Error("HEAP_SVC_ABI","svc",s.pc,"SetHeapSize inválido");
  for(unsigned i=0;i<18;++i)c.x[i]=0;
  c.x[0]=reply.result;c.x[1]=reply.value;c.pc=s.pc+4;
}
ProcessMemoryRegion query_process_memory(const ProcessLayout &l,uint64_t owner,uint64_t address) {
  validate_process_layout(l,owner);
  if(!l.query_generation) {
    for(const auto &r:l.memory_regions) if(address>=r.base && address-r.base<r.size)return r;
    throw Error("QUERY_UNSUPPORTED_ADDRESS","svc",address,"estado lógico não modelado");
  }
  validate_query_view(l);
  // QueryInfo Mesosphere: bloco sintético fora de [0,2^39). Size é complemento u64.
  if(address>=limit)return {owner,limit,uint64_t(0)-limit,16,0,0,0,0};
  auto it=std::upper_bound(l.query_intervals.begin(),l.query_intervals.end(),address,
                          [](uint64_t addr,const auto &r){return addr<r.base;});
  require(it!=l.query_intervals.begin(),"QUERY_INTERVAL_COVERAGE");
  --it;require(address-it->base<it->size,"QUERY_INTERVAL_COVERAGE");
  if(!l.query_source)return *it;
  const auto heap_size=l.query_source->heap_size();
  const auto [transfers,uncached]=l.query_source->memory_overlays();
  if(!heap_size && uncached.empty() && l.query_source->stack_aliases().empty() && l.query_source->shared_mappings().empty())return *it;
  std::vector<uint64_t> cuts{it->base,it->base+it->size};
  for(const auto &a:l.query_source->stack_aliases()) {
    require(a.owner==owner && a.generation==l.query_generation,"QUERY_ALIAS_GENERATION");
    for(auto edge:{a.source,a.source+a.size,a.destination,a.destination+a.size})
      if(edge>it->base && edge<it->base+it->size)cuts.push_back(edge);
  }
  if(heap_size)for(auto edge:{l.heap_start,l.heap_start+heap_size})
    if(edge>it->base && edge<it->base+it->size)cuts.push_back(edge);
  for(const auto &[lo,hi]:uncached)for(auto edge:{lo,hi})
    if(edge>it->base && edge<it->base+it->size)cuts.push_back(edge);
  for(const auto &t:transfers)if(t.handle) {
    require(t.owner==owner && t.generation==l.query_generation,"QUERY_TRANSFER_GENERATION");
    for(auto edge:{t.address,t.address+t.size})
      if(edge>it->base && edge<it->base+it->size)cuts.push_back(edge);
  }
  for(const auto &m:l.query_source->shared_mappings()) {
    require(m.object->owner==owner && m.object->generation==l.query_generation,"QUERY_SHARED_GENERATION");
    for(auto edge:{m.address,m.address+m.object->size})
      if(edge>it->base && edge<it->base+it->size)cuts.push_back(edge);
  }
  std::sort(cuts.begin(),cuts.end());cuts.erase(std::unique(cuts.begin(),cuts.end()),cuts.end());
  auto state=[&](size_t index) {
    auto r=*it;r.base=cuts[index];r.size=cuts[index+1]-r.base;
    for(const auto &m:l.query_source->shared_mappings())
      if(r.base==m.address)return ProcessMemoryRegion{owner,r.base,r.size,6,0,1};
    if(heap_size && r.base>=l.heap_start && r.base-l.heap_start<heap_size){r.type=5;r.permission=3;r.can_alias=true;r.can_change_attribute=true;}
    for(const auto &a:l.query_source->stack_aliases()) {
      if(r.base>=a.source && r.base<a.source+a.size){r.permission=0;r.attribute=1;}
      if(r.base>=a.destination && r.base<a.destination+a.size){r.type=11;r.permission=3;r.attribute=0;r.can_alias=false;}
    }
    const auto attr=uncached.upper_bound(r.base);
    if(attr!=uncached.begin() && r.base<std::prev(attr)->second)
      r.attribute|=kModeledUncachedCpuOnly;
    for(const auto &t:transfers)
      if(t.handle && r.base>=t.address && r.base-t.address<t.size){r.permission=0;r.attribute=1;}
    return r;
  };
  size_t index=std::upper_bound(cuts.begin(),cuts.end(),address)-cuts.begin()-1;
  auto result=state(index);size_t low=index,high=index;
  while(low && same_properties(result,state(low-1)))--low;
  while(high+2<cuts.size() && same_properties(result,state(high+1)))++high;
  result.base=cuts[low];result.size=cuts[high+1]-result.base;return result;
}
EntropyReply process_getinfo(const ProcessEntropy &p, const ProcessLayout &l,
                             uint64_t owner, const Context &c, const Site &s) {
  if (uint32_t(c.x[1]) == 0xb)
    return random_entropy(p, owner, c, s);
  // Reutiliza a mesma validação de opcode/contexto e o mesmo epílogo 11C-3.
  Context probe = c;
  apply_entropy_reply(probe, s, {0, 0});
  if (!p.initialized || p.owner != owner)
    throw Error("PROCESS_OWNER", "svc", s.pc, "processo não selecionado");
  validate_process_layout(l, owner);
  auto selector = uint32_t(c.x[1]);
  bool cores=selector==0 && l.core_priority_capability;
  bool alias=selector==2 || selector==3;
  bool heap=(selector==4 || selector==5) && l.heap_capacity;
  bool accounting=selector==0x15 || selector==0x16;
  bool system=selector==0x10 && l.accounting.system_resource_kind!=SystemResourceKind::Unspecified;
  if ((!cores && !alias && !heap && !accounting && !system && (selector < 0xc || selector > 0xf)) || (alias && !l.alias_size))
    throw Error("PROCESS_SELECTOR", "svc", s.pc,
                "AslrRegion não é AliasRegion");
  if (uint32_t(c.x[2]) != 0xffff8001)
    throw Error("PROCESS_HANDLE", "svc", s.pc, "exige CurrentProcess");
  if (c.x[3])
    throw Error("PROCESS_SUBTYPE", "svc", s.pc, "exige subtipo zero");
  if (cores) return {0,process_core_mask(l,owner)};
  if (heap) return {0,selector==4 ? l.heap_start : l.heap_capacity};
  if (system) return {0,system_resource_capacity(l.accounting,owner)};
  if (accounting) {auto v=non_system_memory(l.accounting,owner);return {0,selector==0x16 ? v.used : v.total};}
  if (alias) return {0,selector==2 ? l.alias_start : l.alias_size};
  const uint64_t values[] = {l.aslr_start, l.aslr_size, l.stack_start,
                             l.stack_size};
  return {0, values[selector - 0xc]};
}
} // namespace ns4::nce
