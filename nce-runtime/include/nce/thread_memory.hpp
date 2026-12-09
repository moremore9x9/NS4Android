#pragma once
#include "process_layout.hpp"
#include <span>
namespace ns4::nce {
// View do backing pertencente ao processo; nunca converte VA guest em ponteiro.
struct GuestWriteView {
  uint64_t owner = 0, base = 0;
  std::span<uint8_t> bytes;
};
struct QueryMemoryReply {
  uint64_t owner = 0, query = 0, destination = 0, generation = 0;
  std::array<uint8_t, 40> memory_info{};
  uint32_t result = 0, page_info = 0;
};
QueryMemoryReply prepare_query_memory(const ProcessLayout &, uint64_t owner,
                                      const GuestWriteView &, const Context &,
                                      const Site &);
void commit_query_memory(const ProcessLayout &, uint64_t owner,
                         const QueryMemoryReply &, const GuestWriteView &);
void apply_query_reply(Context &, const Site &, const QueryMemoryReply &);
void verify_query_resume(const Context &, const Context &, const Site &,
                         const QueryMemoryReply &);
struct MainThreadBinding {
  uint64_t owner = 0, identity = 0, current_identity = 0;
  // ID64 modelado separado do handle e da identidade interna do binding.
  uint64_t modeled_id = 0;
  bool fixture_thread_id = false;
  // Entrada bootstrap controlada; não prova execução do produtor original.
  uint64_t guest_tlr = 0, thread_pointer = 0;
  bool modeled_bootstrap_tlr = false;
  uint32_t handle = 0, generation = 0, current_generation = 0, type = 0;
  int32_t initial_priority = 0, effective_priority = 0;
  bool valid = false, fixture_initial_main_thread = false;
};
void validate_guest_tlr(const ProcessLayout &, const MainThreadBinding &,
                        const GuestWriteView &);
void initialize_guest_tlr(const ProcessLayout &, const MainThreadBinding &,
                          const GuestWriteView &);
EntropyReply get_thread_priority(const MainThreadBinding &, uint64_t owner,
                                 const Context &, const Site &);
EntropyReply get_thread_id(const MainThreadBinding &, uint64_t owner,
                            const Context &, const Site &);
void apply_thread_id_reply(Context &, const Site &, EntropyReply);
void verify_thread_id_resume(const Context &, const Context &, const Site &,
                            EntropyReply);
void apply_priority_reply(Context &, const Site &, EntropyReply);
void verify_priority_resume(const Context &, const Context &, const Site &,
                            EntropyReply);
} // namespace ns4::nce
namespace ns4::nce {
// Somente execução fechada de uma thread, sem WaitProcessWideKey aceito.
void signal_empty_process_key(const ProcessLayout &,ModuleAddressSpace &,const MainThreadBinding &,
                              Context &,const Site &,bool empty_wait_set);
}
