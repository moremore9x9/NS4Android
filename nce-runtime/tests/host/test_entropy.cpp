#include "../fixtures/entropy_profiles.hpp"
#include "nce/random_entropy.hpp"
#include <cstring>
#include <iostream>
using namespace ns4::nce;
int main() {
  unsigned checks = 0;
  auto check = [&](bool good) {
    ++checks;
    if (!good)
      throw std::runtime_error("contrato de entropia divergente");
  };
  ProcessEntropy p;
  p.owner = 0x4e5334;
  p.initialized = true;
  Site s{SiteKind::Svc, 0x1000, 0x29, 0, 0xd4000521, {}};
  Context c{};
  for (unsigned i = 0; i < 32; ++i)
    c.x[i] = 0xdead000000000000ull + i;
  for (unsigned i = 0; i < 32; ++i)
    c.v[i] = {0xfedcba9876543210ull + i, 0x876543210abcdef0ull + i};
  c.pc = s.pc;
  c.x[1] = 0xb;
  c.x[2] = 0;
  c.x[3] = 2;
  c.fpcr = 0x400000;
  c.fpsr = 0x8000001;
  c.set_nzcv(0xa0000000);
  c.tpidr = 0x123456789;
  c.tpidrro = 0xfedcba987;
  for (unsigned profile = 0; profile < 2; ++profile) {
    for (unsigned i = 0; i < 4; ++i)
      p.words[i] = entropy_profiles[profile][i];
    for (unsigned subtype = 0; subtype < 4; ++subtype) {
      c.x[3] = subtype;
      auto r = random_entropy(p, p.owner, c, s);
      check(r.result == 0 && r.value == entropy_profiles[profile][subtype]);
      check(random_entropy(p, p.owner, c, s).value == r.value);
    }
    auto before = c;
    auto r = random_entropy(p, p.owner, c, s);
    auto after = c;
    apply_entropy_reply(after, s, r);
    verify_entropy_resume(before, after, s, r);
    Context expected = before;
    expected.pc = 0x1004;
    expected.x[0] = 0;
    expected.x[1] = entropy_profiles[profile][3];
    for (unsigned i = 2; i < 18; ++i)
      expected.x[i] = 0;
    check(!memcmp(&after, &expected, sizeof(Context)));
  }
  auto reject = [&](const char *code, auto fn) {
    bool hit = false;
    try {
      fn();
    } catch (const Error &e) {
      hit = e.code == code;
    }
    check(hit);
  };
  c.x[3] = 2;
  auto original = c;
  c.x[1] = 0xc;
  reject("ENTROPY_SELECTOR", [&] { random_entropy(p, p.owner, c, s); });
  c = original;
  c.x[2] = 0xffff8001;
  reject("ENTROPY_HANDLE", [&] { random_entropy(p, p.owner, c, s); });
  c = original;
  c.x[3] = 4;
  reject("ENTROPY_SUBTYPE", [&] { random_entropy(p, p.owner, c, s); });
  c = original;
  auto wrong = s;
  wrong.id = 6;
  reject("ENTROPY_SVC", [&] { random_entropy(p, p.owner, c, wrong); });
  wrong = s;
  wrong.original ^= 4;
  reject("ENTROPY_SVC", [&] { random_entropy(p, p.owner, c, wrong); });
  reject("ENTROPY_PROCESS", [&] { random_entropy(p, p.owner + 1, c, s); });
  p.initialized = false;
  reject("ENTROPY_PROCESS", [&] { random_entropy(p, p.owner, c, s); });
  p.initialized = true;
  c.pc += 4;
  reject("ENTROPY_CONTINUATION", [&] { random_entropy(p, p.owner, c, s); });
  c = original;
  auto after = c;
  auto r = random_entropy(p, p.owner, c, s);
  apply_entropy_reply(after, s, r);
  after.pc += 4;
  reject("ENTROPY_CONTINUATION",
         [&] { verify_entropy_resume(c, after, s, r); });
  after = c;
  apply_entropy_reply(after, s, r);
  after.x[1] ^= 1;
  reject("ENTROPY_CONTINUATION",
         [&] { verify_entropy_resume(c, after, s, r); });
  after = c;
  reject("ENTROPY_RESULT", [&] { apply_entropy_reply(after, s, {1, 0}); });
  check(!memcmp(&after, &c, sizeof(c)));
  std::cout << "ENTROPY_CONTRACT_PASS checks=" << checks << '\n';
}
