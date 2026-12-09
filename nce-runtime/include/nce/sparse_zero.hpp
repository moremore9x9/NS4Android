#pragma once
#include "thread_memory.hpp"
namespace ns4::nce {
struct SparseZeroEvidence { uint64_t resident_before=0,resident_after=0; };
// Perfil do fill original alinhado, zero e comprimento 128*k+32.
void rtld_zero_return_state(Context &);
SparseZeroEvidence complete_main_zero(const ProcessLayout &,uint64_t owner,
                                      ModuleAddressSpace &,uint64_t generation,
                                      Context &,const Site &);
}
