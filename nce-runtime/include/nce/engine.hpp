#pragma once
#include "context.hpp"
#include "nvn_objects.hpp"
#include "nvn_commands.hpp"
#include "nso.hpp"
#include <memory>
#include <array>
#include <string>
#include <vector>
namespace ns4::nce {
// Encoders derivados do NCE P4G/P5R; alcance verificado antes de gravar
// qualquer B.
bool branch_in_range(uint64_t from, uint64_t to);
uint32_t encode_branch(uint64_t from, uint64_t to, bool link = false);
uint32_t encode_adr(uint64_t from, uint64_t to, uint32_t reg);
uint32_t encode_literal(uint64_t from, uint64_t to, uint32_t reg);
enum class SiteKind {
  Svc,
  TlsRead,
  TlsWrite,
  Counter,
  Frequency,
  UnsupportedSysreg,
  Checkpoint,
  MissingImport,
  SemanticZero,
  PollBackedge,
  NvnObserve,
  NvnResolveReturn,
  NvnGetProc,
  NvnProcThunk,
  NvnObjectReturn,
  NvnCommandReturn
};
struct Site {
  SiteKind kind;
  uint64_t pc;
  uint32_t id, reg, original;
  std::string symbol;
  uint64_t relocation_offset = 0;
  uint64_t semantic_return_pc = 0;
};
enum class RunStatus { Returned, Checkpoint, Error };
using Handler = bool (*)(void *, class Engine &, Context &, const Site &);
class LinkPlan;
struct NcePool {
  uint64_t address = 0;
  size_t size = 0;
};
struct SelfRelocatingRtld {};
class Engine {
  struct Impl;
  std::unique_ptr<Impl> impl_;
  Engine(MappedImage &, const RelocationSummary &, bool, NcePool);

public:
  static constexpr size_t kStubReserve = 0x40000;
  explicit Engine(MappedImage &, const RelocationSummary &,
                  bool allow_deferred_fixture = false);
  Engine(MappedImage &, const LinkPlan &, NcePool);
  Engine(MappedImage &, NcePool, SelfRelocatingRtld);
  ~Engine();
  Engine(const Engine &) = delete;
  Engine &operator=(const Engine &) = delete;
  // Preparo adicional no mesmo registry/pool, antes de qualquer execução.
  void prepare_module(MappedImage &);
  void prepare_module(MappedImage &,NcePool,uint64_t poll_offset=UINT64_MAX,uint32_t poll_word=0);
  // Relocate an authenticated backward TBZ W0,#0, preserving both paths.
  void add_poll_backedge(MappedImage &,uint64_t offset,uint32_t expected);
  void enable_nvn_live_resolution(MappedImage &,unsigned capacity=128,bool host_objects=false,bool host_commands=false);
  void set_nvn_command_reader(NvnRead);
  void set_nvn_state_scratch(NvnWrite);
  void set_nvn_report_resolver(NvnResolveReport);
  std::optional<NvnQueueScope> current_nvn_queue_scope() const;
  void set_nvn_clear_executor(bool (*)(const NvnClearWork&));
  void set_nvn_shader_capture(NvnRead,void (*)(std::string_view,uint64_t,std::span<const uint8_t>));
  NvnCommandStats nvn_command_stats();
  std::optional<NvnList> nvn_command_list_snapshot(uint64_t native_handle);
  // Host object mirror statistics: completed initializers, verified queries, substituted queries.
  std::array<uint64_t,3> nvn_object_stats();
  std::optional<NvnObjectSnapshot> nvn_object_snapshot(uint64_t guest);
  std::optional<NvnBackingSpan> nvn_buffer_backing(uint64_t guest);
  bool add_nvn_observer(MappedImage &,uint64_t offset,const std::string &name);
  void add_checkpoint(uint64_t module_offset, uint32_t expected);
  void add_checkpoint(MappedImage &,uint64_t module_offset,uint32_t expected);
  // Apenas CBZ X2 de entrada do fill autenticado e RET original, sem PC arbitrário.
  void add_zero_fastpath(uint64_t entry_offset,uint64_t return_offset);
  void seal();
  void prepare_entry(MappedImage &,uint64_t offset);
  void validate_entry(const Context &,MappedImage &,uint64_t offset);
  static void prepare_host_thread();
  RunStatus execute_at(Context &,MappedImage &,uint64_t offset,Handler,void *opaque,uint64_t identity);
  uint64_t current_identity() const;
  uint64_t execution_token() const;
  RunStatus execute(Context &, uint64_t module_offset, Handler, void *opaque);
  void stop_checkpoint();
  void restore_checkpoints();
  uint64_t return_address() const;
  size_t patched_sites() const;
  size_t svc_sites() const;
  uint64_t host_tls() const;
  uint64_t host_x18() const;
  uint64_t dispatch_count() const;
  void dispatch(uint32_t);
};
} // namespace ns4::nce
