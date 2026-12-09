#pragma once
#include "nso.hpp"
#include <optional>
#include <set>
#include <string_view>
namespace ns4::nce {
// Only names present in initialized immutable NSO bytes, never a raw guest pointer.
bool nvn_proc_name(std::string_view name);
std::set<std::string> nvn_literal_names(const Module &);
std::optional<uint64_t> nvn_export(const Module &,std::string_view);
bool nvn_text_address(const Module &,uint64_t offset);
bool nvn_trace_worthy(std::string_view name);
// An original single instruction that can run unchanged out of line, or a
// direct non-linking branch whose target is preserved. No arbitrary prologues.
struct NvnProbeInstruction {uint32_t word=0;uint64_t target=0;bool direct_branch=false;};
std::optional<NvnProbeInstruction> nvn_probe_instruction(uint32_t,uint64_t pc,uint64_t relocated);
}
