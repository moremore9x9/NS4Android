#include "nce/thread_memory.hpp"
#include <algorithm>
#include <cstring>
#include <limits>
namespace ns4::nce {
namespace {
void svc(const Context &c, const Site &s, uint32_t id) {
  if (s.kind != SiteKind::Svc || s.id != id ||
      s.original != (0xd4000001u | (id << 5)))
    throw Error("THREAD_SVC", "svc", s.pc,
                "opcode/identificador não autorizado");
  if (c.pc != s.pc || (s.pc & 3) || s.pc > UINT64_MAX - 4)
    throw Error("THREAD_CONTINUATION", "svc", s.pc,
                "contexto fora da fronteira");
}
bool inside(uint64_t base, uint64_t size, uint64_t address, uint64_t bytes) {
  return address >= base && bytes <= size && address - base <= size - bytes;
}
const ProcessMemoryRegion &region(const ProcessLayout &l, uint64_t address,
                                  uint64_t bytes) {
  for (const auto &r : l.memory_regions)
    if (inside(r.base, r.size, address, bytes))
      return r;
  throw Error("QUERY_UNSUPPORTED_ADDRESS", "svc", address,
              "endereço sem estado lógico conhecido");
}
void outputs(Context &c, uint32_t result, uint64_t value, uint64_t next) {
  c.x[0] = result;
  c.x[1] = value;
  for (unsigned i = 2; i < 18; ++i)
    c.x[i] = 0;
  c.pc = next;
}
void put(std::array<uint8_t, 40> &out, unsigned off, uint64_t value,
         unsigned n) {
  for (unsigned i = 0; i < n; ++i)
    out[off + i] = uint8_t(value >> (i * 8));
}
} // namespace
QueryMemoryReply prepare_query_memory(const ProcessLayout &l, uint64_t owner,
                                      const GuestWriteView &view,
                                      const Context &c, const Site &s) {
  svc(c, s, 6);
  validate_process_layout(l, owner);
  const auto r = query_process_memory(l, owner, c.x[2]);
  if (view.owner != owner)
    throw Error("QUERY_OWNER", "svc", s.pc, "backing de outro owner");
  if (!inside(view.base, view.bytes.size(), c.x[0], 40))
    throw Error("QUERY_DESTINATION", "svc", c.x[0],
                "destino40 fora do backing gravável");
  const auto dest = query_process_memory(l, owner, c.x[0]);
  if (dest.owner != owner || dest.permission != 3 ||
      !inside(dest.base, dest.size, c.x[0], 40))
    throw Error("QUERY_DESTINATION", "svc", c.x[0],
                "destino sem propriedade/RW");
  QueryMemoryReply q;
  q.owner = owner;
  q.generation = l.query_generation;
  q.query = c.x[2];
  q.destination = c.x[0];
  put(q.memory_info, 0, r.base, 8);
  put(q.memory_info, 8, r.size, 8);
  put(q.memory_info, 16, r.type, 4);
  put(q.memory_info, 20, r.attribute, 4);
  put(q.memory_info, 24, r.permission, 4);
  put(q.memory_info, 28, r.ipc_refs, 4);
  put(q.memory_info, 32, r.device_refs, 4);
  put(q.memory_info, 36, 0, 4);
  return q;
}
void commit_query_memory(const ProcessLayout &l, uint64_t owner,
                         const QueryMemoryReply &q, const GuestWriteView &v) {
  validate_process_layout(l, owner);
  const auto r = query_process_memory(l, owner, q.query);
  const auto d = query_process_memory(l, owner, q.destination);
  if (v.owner != owner || q.owner != owner || q.generation != l.query_generation || d.owner != owner ||
      d.permission != 3 || !inside(d.base, d.size, q.destination, 40) ||
      !inside(v.base, v.bytes.size(), q.destination, 40))
    throw Error("QUERY_COMMIT", "svc", q.destination,
                "destino/owner não autorizado");
  QueryMemoryReply expected;
  put(expected.memory_info, 0, r.base, 8);
  put(expected.memory_info, 8, r.size, 8);
  put(expected.memory_info, 16, r.type, 4);
  put(expected.memory_info, 20, r.attribute, 4);
  put(expected.memory_info, 24, r.permission, 4);
  put(expected.memory_info, 28, r.ipc_refs, 4);
  put(expected.memory_info, 32, r.device_refs, 4);
  if (q.result || q.page_info || q.memory_info != expected.memory_info)
    throw Error("QUERY_COMMIT", "svc", q.destination,
                "resposta não corresponde à região");
  std::copy(q.memory_info.begin(), q.memory_info.end(),
            v.bytes.begin() + (q.destination - v.base));
}

void apply_query_reply(Context &c, const Site &s, const QueryMemoryReply &q) {
  svc(c, s, 6);
  if (q.result || q.page_info)
    throw Error("QUERY_RESULT", "svc", s.pc,
                "nenhum erro ou PageInfo inventado");
  outputs(c, q.result, q.page_info, s.pc + 4);
}
void verify_query_resume(const Context &before, const Context &after,
                         const Site &s, const QueryMemoryReply &q) {
  Context expected = before;
  apply_query_reply(expected, s, q);
  if (memcmp(&expected, &after, sizeof(Context)))
    throw Error("THREAD_CONTINUATION", "svc", s.pc,
                "saída QueryMemory divergente");
}
namespace {
void resolve_thread(const MainThreadBinding &t, uint64_t owner, uint32_t handle,
                    uint64_t pc) {
  if (!owner || t.owner != owner || !t.valid || !t.identity ||
      t.current_identity != t.identity || t.type != 1 ||
      !t.fixture_initial_main_thread || !t.generation ||
      t.generation != t.current_generation || !t.handle ||
      t.handle >= 0x40000000u || t.initial_priority < 0 ||
      t.initial_priority > 63 || t.effective_priority < 0 ||
      t.effective_priority > 63)
    throw Error("THREAD_BINDING", "svc", pc,
                "binding tipada inválida ou expirada");
  if (handle != t.handle && handle != 0xffff8000u)
    throw Error("THREAD_HANDLE", "svc", pc,
                "handle recebido=" + std::to_string(handle) +
                    " não pertence à thread selecionada");
}
} // namespace
void validate_guest_tlr(const ProcessLayout &l, const MainThreadBinding &t,
                        const GuestWriteView &v) {
  validate_process_layout(l, t.owner);
  resolve_thread(t, l.owner, t.handle, t.guest_tlr);
  if (!t.modeled_bootstrap_tlr || v.owner != t.owner ||
      v.bytes.size() < 4096 || v.bytes.size()%4096 || !v.bytes.data() || (v.base & 4095) ||
      v.base >= (1ull << 39) || v.bytes.size()>(1ull<<39)-v.base || t.guest_tlr != v.base + 0x200 ||
      !inside(v.base, v.bytes.size(), t.guest_tlr, 0x200))
    throw Error("TLR_BACKING", "thread", t.guest_tlr,
                "TLR512 deve caber na região proprietária, offset200");
  const auto &r = region(l, t.guest_tlr, 0x200);
  if (!r.modeled_tlr_page || r.base != v.base || r.size != v.bytes.size())
    throw Error("TLR_REGION", "thread", t.guest_tlr, "estado lógico TLS ausente");
  if (!t.thread_pointer || (t.thread_pointer & 15) ||
      t.thread_pointer < l.aslr_start || t.thread_pointer >= (1ull << 39) ||
      inside(t.guest_tlr, 0x200, t.thread_pointer, 1))
    throw Error("TLR_THREAD_POINTER", "thread", t.thread_pointer,
                "ThreadPointer modelado inválido; backing alvo não exigido sem acesso");
}
void initialize_guest_tlr(const ProcessLayout &l, const MainThreadBinding &t,
                          const GuestWriteView &v) {
  validate_guest_tlr(l, t, v);
  auto off = t.guest_tlr - v.base;
  uint64_t current_type = 0;
  memcpy(&current_type, v.bytes.data() + off + 0x1f8, 8);
  if (current_type)
    throw Error("TLR_PREPOPULATED", "thread", t.guest_tlr + 0x1f8,
                "campo ThreadType não pode ser preenchido pelo bootstrap fixture");
  for (unsigned i = 0; i < 8; ++i)
    v.bytes[off + 0x1f0 + i] = uint8_t(t.thread_pointer >> (i * 8));
}
EntropyReply get_thread_priority(const MainThreadBinding &t, uint64_t owner,
                                 const Context &c, const Site &s) {
  svc(c, s, 0xc);
  resolve_thread(t, owner, uint32_t(c.x[1]), s.pc);
  return {0, uint32_t(t.effective_priority)};
}
void apply_priority_reply(Context &c, const Site &s, EntropyReply r) {
  svc(c, s, 0xc);
  if (r.result || r.value > 63)
    throw Error("THREAD_PRIORITY_RESULT", "svc", s.pc,
                "prioridade/Result não modelados");
  outputs(c, r.result, uint32_t(r.value), s.pc + 4);
}
void verify_priority_resume(const Context &before, const Context &after,
                            const Site &s, EntropyReply r) {
  Context expected = before;
  apply_priority_reply(expected, s, r);
  if (memcmp(&expected, &after, sizeof(Context)))
    throw Error("THREAD_CONTINUATION", "svc", s.pc,
                "saída prioridade divergente");
}
EntropyReply get_thread_id(const MainThreadBinding &t, uint64_t owner,
                           const Context &c, const Site &s) {
  svc(c, s, 0x25);
  resolve_thread(t, owner, uint32_t(c.x[1]), s.pc);
  if (!t.fixture_thread_id || !t.modeled_id)
    throw Error("THREAD_ID_STATE", "svc", s.pc,
                "ID64 controlado ausente nesta geração");
  return {0, t.modeled_id};
}
void apply_thread_id_reply(Context &c, const Site &s, EntropyReply r) {
  svc(c, s, 0x25);
  if (r.result || !r.value)
    throw Error("THREAD_ID_RESULT", "svc", s.pc, "Result/ID64 não modelados");
  outputs(c, r.result, r.value, s.pc + 4);
}
void verify_thread_id_resume(const Context &before, const Context &after,
                             const Site &s, EntropyReply r) {
  Context expected = before;
  apply_thread_id_reply(expected, s, r);
  if (memcmp(&expected, &after, sizeof(Context)))
    throw Error("THREAD_CONTINUATION", "svc", s.pc,
                "saída GetThreadId divergente");
}
} // namespace ns4::nce
namespace ns4::nce {
void signal_empty_process_key(const ProcessLayout &l,ModuleAddressSpace &space,const MainThreadBinding &t,
                              Context &c,const Site &s,bool empty_wait_set) {
  validate_process_layout(l,t.owner);
  if(!empty_wait_set || !t.valid || !t.fixture_initial_main_thread || t.generation!=t.current_generation ||
      s.kind!=SiteKind::Svc || s.id!=0x1d || s.original!=0xd40003a1 || c.pc!=s.pc || uint32_t(c.x[1])!=UINT32_MAX)
    throw Error("SIGNAL_EMPTY_CONTRACT","svc",s.pc,"somente broadcast do main thread sem waiters");
  auto key=c.x[0]&~uint64_t(3);auto r=query_process_memory(l,t.owner,key);
  if(r.permission!=3 || key<r.base || r.size<4 || key-r.base>r.size-4)
    throw Error("SIGNAL_KEY_BOUNDS","svc",key,"key4 sem backing proprietário RW");
  bool written=false;
  for(size_t i=0;i<space.modules().size();++i) {
    auto base=space.plan()[i].guest_base;
    if(key>=base && key-base<=space.modules()[i].image_end-4) {
      uint32_t zero=0;memcpy(space.image(i)->writable_data(key-base,4),&zero,4);written=true;break;
    }
  }
  if(!written)throw Error("SIGNAL_KEY_BOUNDS","svc",key,"key fora dos módulos suportados");
  // Mesosphere KConditionVariable::Signal limpa HasWaiterFlag quando a árvore está vazia.
  // SVC void: nenhum Result fabricado; perfil normal limpa todos os registros de argumento.
  for(unsigned i=0;i<18;++i)c.x[i]=0;
  c.pc=s.pc+4;
}
}
