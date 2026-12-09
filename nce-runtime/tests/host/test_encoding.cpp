// Regressão dos limites arquiteturais; não executa instruções guest no host.
#include "nce/engine.hpp"
#include <cstdio>
#include <functional>
#include <stdexcept>

using namespace ns4::nce;
namespace {
unsigned checks = 0;
void check(bool ok) {
  ++checks;
  if (!ok)
    throw std::runtime_error("encoder regression");
}
void rejects(const std::function<void()> &fn, const char *code) {
  try {
    fn();
  } catch (const Error &e) {
    check(e.code == code);
    return;
  }
  check(false);
}
int64_t signed_field(uint32_t v, unsigned bits) {
  const int64_t n = v & ((uint64_t{1} << bits) - 1);
  return n & (int64_t{1} << (bits - 1)) ? n - (int64_t{1} << bits) : n;
}
} // namespace
int main() {
  try {
    constexpr uint64_t pc = 0x704a000000, reach = 1ull << 27;
    for (int64_t d : {-int64_t(reach), int64_t{-4}, int64_t{0}, int64_t{4},
                      int64_t(reach - 4)}) {
      const uint64_t target = d < 0 ? pc - uint64_t(-d) : pc + uint64_t(d);
      check(branch_in_range(pc, target));
      for (bool link : {false, true}) {
        auto w = encode_branch(pc, target, link);
        check((w & 0xfc000000u) == (link ? 0x94000000u : 0x14000000u));
        check(signed_field(w, 26) * 4 == d);
      }
    }
    rejects([&] { encode_branch(pc, pc + reach); }, "BRANCH_RANGE");
    rejects([&] { encode_branch(pc, pc - reach - 4); }, "BRANCH_RANGE");
    rejects([&] { encode_branch(pc, pc + 2); }, "BRANCH_RANGE");
    rejects([&] { encode_branch(pc + 1, pc + 4); }, "BRANCH_RANGE");
    rejects([&] { encode_branch(0, UINT64_MAX - 3); }, "BRANCH_RANGE");
    // ADR aceita deslocamento em bytes; LDR literal exige alinhamento de 4.
    for (int64_t d : {-int64_t(1 << 20), int64_t{-4}, int64_t{0}, int64_t{4},
                      int64_t((1 << 20) - 4)}) {
      const uint64_t target = d < 0 ? pc - uint64_t(-d) : pc + uint64_t(d);
      auto adr = encode_adr(pc, target, 17);
      auto literal = encode_literal(pc, target, 16);
      check((adr & 31) == 17 &&
            signed_field(((adr >> 5) & 0x7ffff) * 4 + ((adr >> 29) & 3), 21) ==
                d);
      check((literal & 31) == 16 && signed_field(literal >> 5, 19) * 4 == d);
    }
    check(((encode_adr(pc, pc + (1 << 20) - 1, 0) >> 29) & 3) == 3);
    rejects([&] { encode_adr(pc, pc + (1 << 20), 0); }, "BRANCH_RANGE");
    rejects([&] { encode_literal(pc, pc + (1 << 20), 0); }, "BRANCH_RANGE");
    rejects([&] { encode_literal(pc, pc + 2, 0); }, "REGISTER_ALIGNMENT");
    rejects([&] { encode_adr(pc, pc, 32); }, "REGISTER");
    std::printf("encoding: %u PASS\n", checks);
    return 0;
  } catch (const std::exception &e) {
    std::fprintf(stderr, "%s\n", e.what());
    return 1;
  }
}
