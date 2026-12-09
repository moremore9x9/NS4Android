#pragma once
#include <cstddef>
#include <cstdint>
namespace ns4::nce {
// Layout compatível com as transições P4G/P5R, sem dependência do recompiler.
struct alignas(16) Vector128 {
  uint64_t lo = 0, hi = 0;
};
struct alignas(16) Context {
  uint64_t x[32]{}; // x31 representa SP; nunca XZR.
  Vector128 v[32]{};
  uint8_t nf = 0, zf = 0, cf = 0, vf = 0;
  uint32_t reserved = 0;
  uint64_t fpcr = 0, fpsr = 0, tpidr = 0, tpidrro = 0, pc = 0, event = 0;
  uint64_t nzcv() const {
    return uint64_t(nf) << 31 | uint64_t(zf) << 30 | uint64_t(cf) << 29 |
           uint64_t(vf) << 28;
  }
  void set_nzcv(uint64_t f) {
    nf = (f >> 31) & 1;
    zf = (f >> 30) & 1;
    cf = (f >> 29) & 1;
    vf = (f >> 28) & 1;
  }
};
static_assert(offsetof(Context, x) == 0 && offsetof(Context, v) == 256 &&
              offsetof(Context, nf) == 768);
static_assert(offsetof(Context, fpcr) == 776 &&
              offsetof(Context, fpsr) == 784 &&
              offsetof(Context, tpidr) == 792 &&
              offsetof(Context, tpidrro) == 800);
static_assert(offsetof(Context, pc) == 808 && offsetof(Context, event) == 816 &&
              sizeof(Context) == 832);
} // namespace ns4::nce
