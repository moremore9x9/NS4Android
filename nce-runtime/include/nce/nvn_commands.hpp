#pragma once
#include "context.hpp"
#include "nvn_objects.hpp"
#include <array>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <variant>
namespace ns4::nce {
// Parallel command representation, never a native NVN handle replacement.
using NvnRead = std::function<bool(uint64_t,std::span<uint8_t>)>;
using NvnWrite = std::function<bool(uint64_t,std::span<const uint8_t>)>;
struct NvnResourceRef {uint64_t address=0,generation=0;};
struct NvnBlob { unsigned argument; uint64_t address; std::vector<uint8_t> bytes; };
struct NvnCommand {
  std::string name;
  std::array<uint64_t,8> x{};
  std::array<uint64_t,8> fp{};
  std::vector<NvnBlob> blobs;
  bool decoded=false, read_failed=false;
  uint64_t object_generation=0;
  std::vector<uint64_t> referenced_generations;
  std::vector<NvnResourceRef> textures;
  NvnResourceRef depth_target;
};
bool nvn_command_worthy(std::string_view);
bool nvn_command_lifecycle(std::string_view);
bool nvn_command_return(std::string_view);
NvnCommand nvn_capture_command(std::string_view,const Context&,const NvnRead&);
struct NvnClearWork {uint64_t texture=0,generation=0;uint32_t width=0,height=0;std::array<float,4> color{};};
std::optional<NvnClearWork> nvn_full_texture_clear(const NvnCommand&,const NvnObjects&);
void nvn_capture_render_targets(NvnCommand&,const NvnObjects&);
struct NvnReportWork {uint64_t gpu_va=0;uint32_t value=0;};
using NvnReplayWork=std::variant<NvnClearWork,NvnReportWork>;
struct NvnReplayPlan {
  std::vector<NvnReplayWork> operations;
  std::string blocker;
};
NvnReplayPlan nvn_plan_private_replay(std::span<const NvnCommand>,const NvnObjects&,size_t operation_limit);
struct NvnReportDestination {uint64_t cpu_va=0;uint32_t nvmap=0;};
using NvnResolveReport=std::function<std::optional<NvnReportDestination>(uint64_t)>;
bool nvn_write_private_report(std::span<uint8_t>,size_t offset,uint32_t value,uint64_t ticks);
uint64_t nvn_report_ticks(uint64_t monotonic_ns);
struct NvnQueueScope {std::string name;uint64_t queue=0,sequence=0;};
bool nvn_queue_scope(std::string_view name);
bool nvn_verify_clear(const NvnClearWork&,std::span<const uint8_t>);
struct NvnShaderStage {uint64_t gpu=0; uint32_t size=0, start=0, program_size=0, const_offset=0, const_size=0; std::vector<uint8_t> control;};
std::optional<std::vector<NvnShaderStage>> nvn_shader_stages(const NvnCommand&);
struct NvnGetter {std::string name; uint64_t object=0, index=0; uint8_t output_arg=0; std::array<uint8_t,4> widths{};};
std::vector<NvnGetter> nvn_state_getters(const NvnCommand&);
bool nvn_finish_state(NvnCommand&,std::span<const uint64_t>);
struct NvnList {uint64_t buffer=0,generation=0,device=0; bool complete=false;std::vector<NvnCommand> commands;};
struct NvnSubmit {size_t handles=0,known=0,commands=0,draws=0,undecoded=0,read_failures=0;bool complete=false;};
struct NvnCommandStats {uint64_t buffers=0,lists=0,commands=0,submits=0,matched=0,returned=0,programs=0,dropped=0,states=0;};
class NvnCommands {
  struct Recording {uint64_t generation=0,device=0;bool active=false,complete=false;std::vector<NvnCommand> commands;};
  std::map<uint64_t,Recording> buffers_;
  std::map<uint64_t,NvnList> lists_;
  std::map<uint64_t,NvnCommand> programs_;
  uint64_t generation_=0;
  size_t bytes_=0;
  NvnCommandStats stats_{};
public:
  void initialize(uint64_t,bool,uint64_t device=0);
  void finalize(uint64_t);
  void begin(uint64_t);
  void append(uint64_t,NvnCommand);
  bool end(uint64_t,uint64_t);
  void erase_handle(uint64_t);
  void erase_program(uint64_t);
  void program(NvnCommand,bool);
  NvnSubmit submit(const NvnCommand&);
  std::optional<std::vector<NvnCommand>> flatten(const NvnCommand&) const;
  void recorded_state(){++stats_.states;}
  void returned(){++stats_.returned;}
  const NvnList* list(uint64_t) const;
  const NvnCommand* program(uint64_t) const;
  const NvnCommandStats& stats()const{return stats_;}
};
}
