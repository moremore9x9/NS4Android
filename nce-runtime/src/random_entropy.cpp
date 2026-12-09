#include "nce/random_entropy.hpp"
#include <cstring>
#include <limits>
namespace ns4::nce {
namespace {
void site_valid(const Context &c, const Site &s) {
  if (s.kind != SiteKind::Svc || s.id != 0x29 || s.original != 0xd4000521)
    throw Error("ENTROPY_SVC", "svc", s.pc, "SVC GetInfo original exigido");
  if (c.pc != s.pc || (s.pc & 3) ||
      s.pc > std::numeric_limits<uint64_t>::max() - 4)
    throw Error("ENTROPY_CONTINUATION", "svc", s.pc,
                "contexto fora da fronteira");
}
} // namespace
EntropyReply random_entropy(const ProcessEntropy &p, uint64_t owner,
                            const Context &c, const Site &s) {
  site_valid(c, s);
  if (!p.initialized || !owner || owner != p.owner)
    throw Error("ENTROPY_PROCESS", "svc", s.pc, "processo sem estado válido");
  if (uint32_t(c.x[1]) != 0xb)
    throw Error("ENTROPY_SELECTOR", "svc", s.pc, "InfoType não suportado");
  if (uint32_t(c.x[2]))
    throw Error("ENTROPY_HANDLE", "svc", s.pc,
                "RandomEntropy exige handle zero");
  if (c.x[3] >= p.words.size())
    throw Error("ENTROPY_SUBTYPE", "svc", s.pc, "subtipo não suportado");
  return {0, p.words[c.x[3]]};
}
void apply_entropy_reply(Context &c, const Site &s, EntropyReply r) {
  site_valid(c, s);
  if (r.result)
    throw Error("ENTROPY_RESULT", "svc", s.pc, "nenhum erro Horizon inventado");
  // Perfil histórico Mesosphere LP64: saída X0/X1; limpa X2–X17.
  c.x[0] = r.result;
  c.x[1] = r.value;
  for (unsigned i = 2; i < 18; ++i)
    c.x[i] = 0;
  c.pc = s.pc + 4;
}
void verify_entropy_resume(const Context &before, const Context &after,
                           const Site &s, EntropyReply r) {
  Context expected = before;
  apply_entropy_reply(expected, s, r);
  if (std::memcmp(&expected, &after, sizeof(Context)))
    throw Error("ENTROPY_CONTINUATION", "svc", s.pc,
                "estado de saída divergente");
}
} // namespace ns4::nce
