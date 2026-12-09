// Adaptado das funções b_to/adr_to/ldr_literal/branch_in_range do P4G/P5R NCE.
// Copyright (c)2026 BelmanteGu e Brandon; MIT
// emthird_party/notices/P4G-MIT.txt.
#include "nce/engine.hpp"
#include <limits>
namespace ns4::nce {
namespace {
int64_t difference(uint64_t a, uint64_t b, uint64_t limit) {
  if (b >= a) {
    if (b - a >= limit)
      throw Error("BRANCH_RANGE", "nce", a, "destino positivo fora de alcance");
    return static_cast<int64_t>(b - a);
  }
  if (a - b > limit)
    throw Error("BRANCH_RANGE", "nce", a, "destino negativo fora de alcance");
  return -static_cast<int64_t>(a - b);
}
} // namespace
bool branch_in_range(uint64_t from, uint64_t to) {
  return !((from | to) & 3) && ((to >= from && to - from < (1ull << 27)) ||
                                (to < from && from - to <= (1ull << 27)));
}
uint32_t encode_branch(uint64_t from, uint64_t to, bool link) {
  if (!branch_in_range(from, to))
    throw Error("BRANCH_RANGE", "nce", from,
                "B/BL exige alinhamento4 e delta[-128MiB,+128MiB)");
  int64_t d = difference(from, to, 1ull << 27);
  return (link ? 0x94000000u : 0x14000000u) | (uint32_t(d / 4) & 0x3ffffffu);
}
uint32_t encode_adr(uint64_t from, uint64_t to, uint32_t reg) {
  if (reg > 31)
    throw Error("REGISTER", "nce", from, "ADR register");
  auto d = difference(from, to, 1ull << 20);
  return 0x10000000u | (uint32_t(d & 3) << 29) |
         ((uint32_t(d >> 2) & 0x7ffffu) << 5) | reg;
}
uint32_t encode_literal(uint64_t from, uint64_t to, uint32_t reg) {
  if (reg > 31 || ((from | to) & 3))
    throw Error("REGISTER_ALIGNMENT", "nce", from, "LDRliteral");
  auto d = difference(from, to, 1ull << 20);
  return 0x58000000u | ((uint32_t(d / 4) & 0x7ffffu) << 5) | reg;
}
} // namespace ns4::nce
