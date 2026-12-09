#pragma once
#include <span>
#include "nso.hpp"
#include <map>
#include <atomic>
#include <memory>
#include <mutex>

namespace ns4::nce {
// NPDM autenticado, não um processo Horizon completamente implementado.
struct ServiceAccessEntry {std::string name;bool host=false;};
struct ProcessMetadata {
  std::string sha256;
  uint64_t program_id = 0;
  uint32_t stack_size = 0, system_resource_size = 0;
  uint8_t flags = 0, priority = 0, ideal_core = 0, address_space_type = 0, address_bits = 0;
  std::vector<uint32_t> kernel_capabilities;
  std::vector<ServiceAccessEntry> service_access,service_restrictions;
};
bool service_access_allowed(const ProcessMetadata &,const std::string &);
ProcessMetadata inspect_npdm(const std::string &path,
                             const std::string &expected_hash);
ProcessMetadata parse_npdm(const std::vector<uint8_t> &,
                           const std::string &expected_hash);
struct LayoutOptions {
  uint64_t guest_base = 0x7000000000ull;
  uint8_t address_bits = 39;
  uint64_t pool_size = 0x40000, gap = 0x10000;
  uint64_t reservation_limit = 4ull << 30, initialized_limit = 256ull << 20;
  std::map<std::string, uint64_t> module_offsets;
};
struct ModulePlacement {
  std::string name;
  uint64_t guest_base = 0, image_size = 0, reservation_begin = 0,
           reservation_end = 0;
  uint64_t pool_begin = 0, pool_size = 0, prefix_size = 0, page_size = 0;
};
// Plano puro: nenhum mmap, nenhum efeito de linker ou ordem de inicialização.
std::vector<ModulePlacement> plan_layout(const std::vector<Module> &,
                                         const LayoutOptions &,
                                         size_t page_size);
struct MappingResult {
  std::string name, status, error_code, diagnostic;
};
std::string alias_host_permissions(uint64_t address);
std::string alias_host_vma(uint64_t address);
enum class AliasFault { None,AfterSourceLock,BeforeUnmapRelease };
// Relação exclusiva observável; não afirma identidade física de páginas Android.
struct StackAlias {
  uint64_t owner=0,generation=0,identity=0,source=0,destination=0,size=0;
  uint32_t thread_users=0;
};
class SharedMemoryBacking;
struct SharedMemoryMapping {
  uint64_t address;
  std::shared_ptr<const SharedMemoryBacking> object;
};
struct TransferMemory {
  uint64_t owner=0,generation=0,address=0,size=0;
  uint32_t handle=0,service_references=0;
  bool guest_open=false;
};
inline constexpr uint32_t kModeledUncachedCpuOnly = 8;
struct ProcessMemoryOverlays {
  std::array<TransferMemory,4> transfers;
  std::map<uint64_t,uint64_t> uncached; // Intervalos [início, fim).
};
class ModuleAddressSpace {
  // A ordem garante que as imagens morram antes dos metadados que referenciam.
  const std::vector<Module> modules_;
  const std::vector<ModulePlacement> plan_;
  std::vector<std::unique_ptr<MappedImage>> images_;
  std::vector<MappingResult> results_;
  bool attempted_ = false;
  uint64_t generation_ = 0;
  uint64_t next_alias_identity_=1;
  std::vector<StackAlias> stack_aliases_;
  std::vector<SharedMemoryMapping> shared_mappings_;
  mutable std::mutex transfers_mutex_;
  std::array<TransferMemory,4> transfers_{};
  std::map<uint64_t,uint64_t> cpu_uncached_;
  uint32_t next_transfer_handle_=0x50001;
  uint64_t heap_base_=0, heap_capacity_=0;
  int heap_fd_=-1;
  std::atomic<uint64_t> heap_size_{0};

public:
  explicit ModuleAddressSpace(std::vector<Module>, const LayoutOptions &);
  ~ModuleAddressSpace();
  ModuleAddressSpace(const ModuleAddressSpace &) = delete;
  ModuleAddressSpace &operator=(const ModuleAddressSpace &) = delete;
  const std::vector<Module> &modules() const { return modules_; }
  const std::vector<ModulePlacement> &plan() const { return plan_; }
  const std::vector<MappingResult> &results() const { return results_; }
  MappedImage *image(size_t i) const { return images_.at(i).get(); }
  bool map_all(bool seal_images = true);
  uint64_t generation() const { return generation_; }
  const void *resolve(uint64_t guest_address, size_t size) const;
  const std::vector<StackAlias> &stack_aliases() const {return stack_aliases_;}
  void retain_stack(uint64_t owner,uint64_t generation,uint64_t identity);
  void release_stack(uint64_t owner,uint64_t generation,uint64_t identity);
  void validate_stack_alias_map(uint64_t owner,uint64_t generation,uint64_t destination,uint64_t source,uint64_t size,bool single_guest) const;
  void map_stack_exclusive(uint64_t owner,uint64_t generation,uint64_t destination,uint64_t source,uint64_t size,bool single_guest,AliasFault fault=AliasFault::None);
  void unmap_stack_exclusive(uint64_t owner,uint64_t generation,uint64_t destination,uint64_t source,uint64_t size,bool single_guest,AliasFault fault=AliasFault::None);
  // Publicação única após reserva exata e proteção RW. Teardown após quiescência.
  bool install_heap(uint64_t generation,uint64_t base,uint64_t capacity,uint64_t size,bool fail_commit=false);
  // Identidade do backing, não prova de exclusividade/leases.
  bool shared_heap_range(uint64_t address,uint64_t size) const;
  uint64_t heap_size() const {return heap_size_.load(std::memory_order_acquire);}
  std::array<TransferMemory,4> transfer_memory() const;
  ProcessMemoryOverlays memory_overlays() const;
  uint32_t set_cpu_cache_mode(uint64_t generation,uint64_t address,uint64_t size,bool uncached);
  uint32_t create_transfer_memory(uint64_t owner,uint64_t generation,uint64_t address,uint64_t size,uint32_t permission);
  void retain_transfer_memory(uint64_t owner,uint64_t generation,uint32_t handle,uint64_t size);
  size_t write_transfer_image(uint64_t owner,uint64_t generation,uint32_t handle,
                              uint64_t offset,size_t pitch,size_t row_bytes,
                              std::span<const uint8_t> source);
  void release_transfer_memory(uint64_t owner,uint64_t generation,uint32_t handle);
  bool close_transfer_memory(uint64_t owner,uint64_t generation,uint32_t handle);
  const std::vector<SharedMemoryMapping> &shared_mappings() const {return shared_mappings_;}
  void project_shared_memory(uint64_t address,std::shared_ptr<const SharedMemoryBacking>);
  void remove_shared_memory(uint64_t address,const SharedMemoryBacking &);
  void clear();
};
} // namespace ns4::nce
