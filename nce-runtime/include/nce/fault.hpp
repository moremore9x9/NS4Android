#pragma once
#include <cstdint>
namespace ns4::nce {
void install_fatal_handlers();
void bind_fatal_execution(uintptr_t);
void enable_execution_sampling();
void sample_active_executions();
// Used by the synthetic ARM64 preflight, not a guest synchronization primitive.
uint64_t execution_sample_count(bool guest);
uint64_t execution_last_sample_pc(bool guest);
}
