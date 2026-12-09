#pragma once
#include "address_space.hpp"
#include "random_entropy.hpp"
namespace ns4::nce {
struct LogicalInterval {
  std::string name;
  uint64_t begin = 0, end = 0;
};
// Estado Horizon conhecido, separado da reserva e do backing nativo.
struct ProcessMemoryRegion {
  uint64_t owner = 0, base = 0, size = 0;
  uint32_t type = 0, attribute = 0, permission = 0, ipc_refs = 0,
           device_refs = 0;
  bool fixture_call_memory = false;
  bool modeled_tlr_page = false;
  bool can_alias = false; // Capability interno do estado; não vaza no MemoryInfo público.
  bool can_change_attribute = false;
};
enum class SystemResourceKind { Unspecified,SharedDefaultApplication,DedicatedSecure };
// Snapshot imutável por geração; categorias do KProcess, não métricas Android.
struct ProcessAccounting {
  uint64_t owner=0, generation=0, current_generation=0;
  uint64_t normal=0, code=0, main_stack=0, resource_free=0, maximum=0;
  uint64_t secure=0, secure_non_default=0;
  bool modeled_budget=false;
  SystemResourceKind system_resource_kind=SystemResourceKind::Unspecified;
  uint64_t npdm_system_resource_size=0,creation_system_resource_pages=0;
  bool modeled_shared_creation=false;
};
void bind_shared_application_resource(ProcessAccounting &,uint64_t owner,const ProcessMetadata &);
uint64_t system_resource_capacity(const ProcessAccounting &,uint64_t owner);
struct NonSystemMemory { uint64_t used=0, total=0; };
NonSystemMemory non_system_memory(const ProcessAccounting &, uint64_t owner);
// Perfil lógico Map39; não representa páginas comprometidas nem placement real.
struct ProcessLayout {
  uint64_t owner = 0, aslr_start = 0, aslr_size = 0, stack_start = 0,
           stack_size = 0;
  uint64_t heap_start=0,heap_capacity=0;
  uint64_t alias_start = 0, alias_size = 0;
  uint64_t kernel_map_start = 0, kernel_map_size = 0;
  uint8_t address_bits = 0, address_space_type = 0;
  bool fixture_provenance = false;
  ProcessAccounting accounting;
  uint32_t core_priority_capability=0;
  uint8_t ideal_core=0;
  uint64_t capability_generation=0;
  std::vector<ModulePlacement> modules;
  std::vector<LogicalInterval> auxiliary;
  std::vector<ProcessMemoryRegion> memory_regions;
  // Projeção fechada derivada dos módulos/estados acima; não é outro mapper.
  uint64_t query_generation=0, query_current_generation=0;
  // Mesmo contrato de lifetime do LinkPlan: o address-space deve sobreviver à view.
  const ModuleAddressSpace *query_source=nullptr;
  std::vector<ProcessMemoryRegion> query_intervals;
};
ProcessLayout
fixture_process_layout(uint64_t owner, uint64_t guest_base,
                       const ProcessMetadata &,
                       const std::vector<ModulePlacement> &,
                       std::vector<LogicalInterval> auxiliary = {});
void bind_process_core_capability(ProcessLayout &,const ProcessMetadata &);
uint64_t process_core_mask(const ProcessLayout &,uint64_t owner);
void validate_process_layout(const ProcessLayout &, uint64_t owner);
void bind_module_query_view(ProcessLayout &, const ModuleAddressSpace &);
ProcessMemoryRegion query_process_memory(const ProcessLayout &, uint64_t owner,
                                         uint64_t address);
void map_process_stack(const ProcessLayout &,ModuleAddressSpace &,uint64_t owner,uint64_t destination,uint64_t source,uint64_t size,bool single_guest,AliasFault fault=AliasFault::None);
void unmap_process_stack(const ProcessLayout &,ModuleAddressSpace &,uint64_t owner,uint64_t destination,uint64_t source,uint64_t size,bool single_guest);
void bind_heap_region(ProcessLayout &,const ModuleAddressSpace &,uint64_t base);
EntropyReply set_process_heap(ProcessLayout &,ModuleAddressSpace &,uint64_t owner,uint64_t size,bool fail_commit=false);
void apply_heap_reply(Context &,const Site &,EntropyReply);
void apply_memory_reply(Context &,const Site &,uint32_t result);
EntropyReply process_getinfo(const ProcessEntropy &, const ProcessLayout &,
                             uint64_t owner, const Context &, const Site &);
} // namespace ns4::nce
