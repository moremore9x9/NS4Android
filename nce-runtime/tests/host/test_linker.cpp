// Fixtures sintéticas: não são execução original nem kernel Horizon.
#include "nce/linker.hpp"
#include <cstdio>
#include <cstring>
#include <functional>
using namespace ns4::nce;
namespace {
unsigned checks = 0;
void check(bool b) {
  ++checks;
  if (!b)
    throw std::runtime_error("link contract");
}
void reject(const char *code, const std::function<void()> &fn) {
  try {
    fn();
  } catch (const Error &e) {
    check(e.code == code);
    return;
  }
  check(false);
}
Module module(std::string name) {
  Module m;
  m.name = name;
  for (unsigned i = 0; i < 3; ++i) {
    m.segments[i].offset = i * 4096;
    m.segments[i].permissions = i == 0 ? 5 : i == 1 ? 1 : 3;
    m.segments[i].bytes.resize(4096);
  }
  m.header_zero_fill_begin = 0x3000;
  m.image_end = m.header_zero_fill_end = 0x4000;
  m.symbols.push_back({});
  return m;
}
std::vector<Module> fixtures() {
  auto a = module("importer"), b = module("provider");
  a.symbols.push_back({"callee", 0, 0, 0, 2, 1, 0});
  a.symbols.push_back({"hidden", 0x2000, 8, 1, 1, 1, 2});
  a.symbols.push_back({"optional", 0, 0, 0, 0, 2, 0});
  a.symbols.push_back({"__rel_dyn_start", 0, 0, 0, 0, 2, 0});
  a.symbols.push_back({"absolute", 0x55, 0, 0xfff1, 0, 0, 0});
  a.dynamic = {{7, 0x1000}, {8, 24}};
  a.relocations = {
      {0x1000, 0x2000, 1026, 1, 0}, {0x1018, 0x2008, 1027, 0, 0x2800},
      {0x1030, 0x2010, 257, 2, -8}, {0x1048, 0x2018, 1025, 3, 0},
      {0x1060, 0x2020, 1025, 4, 0}, {0x1078, 0x2028, 257, 5, 2}};
  b.symbols.push_back({"callee", 0x100, 4, 1, 2, 1, 0});
  return {a, b};
}
LayoutOptions options() {
  LayoutOptions o;
#if defined(__ANDROID__)
  o.guest_base = 0x7000000000ull;
#else
  // VA sintética fora do shadow ASan; não representa placement Horizon.
  o.guest_base = 0x600000000000ull;
  o.address_bits = 48;
#endif
  return o;
}
uint64_t word(const void *p) {
  uint64_t v;
  memcpy(&v, p, 8);
  return v;
}
void altered(const std::function<void(std::vector<Module> &)> &change,
             const char *expected) {
  auto m = fixtures();
  change(m);
  ModuleAddressSpace s(std::move(m), options());
  check(s.map_all(false));
  Linker l(s);
  auto p = l.plan_all();
  check(!p.issues().empty());
  check(p.issues()[0].code == expected);
  reject("LINK_PLAN_BLOCKED", [&] { p.apply(); });
  check(word(s.image(0)->at(0x2000, 8)) == 0);
}
} // namespace
int main() {
  try {
    {
      ModuleAddressSpace s(fixtures(), options());
      check(s.map_all(false));
      Linker l(s);
      auto p = l.plan_all();
      check(p.issues().empty());
      check(p.writes().size() == 6);
      p.apply();
      p.verify();
      check(word(s.image(0)->at(0x2000, 8)) == s.image(1)->base() + 0x100);
      check(word(s.image(0)->at(0x2008, 8)) == s.image(0)->base() + 0x2800);
      check(word(s.image(0)->at(0x2010, 8)) == s.image(0)->base() + 0x1ff8);
      check(word(s.image(0)->at(0x2018, 8)) == 0);
      check(word(s.image(0)->at(0x2020, 8)) == s.image(0)->base() + 0x1000);
      check(word(s.image(0)->at(0x2028, 8)) == 0x57);
      reject("LINK_ALREADY_COMMITTED", [&] { p.apply(); });
      auto duplicate = l.plan_selected({{0, 0}, {0, 0}});
      check(duplicate.issues().front().code == "LINK_DUPLICATE_WRITE");
      s.clear();
      reject("LINK_STALE_SPACE", [&] { p.verify(); });
    }
    {
      ModuleAddressSpace s(fixtures(), options());
      check(s.map_all(false));
      Linker l(s);
      auto stale = l.plan_all();
      uint64_t n = 123;
      memcpy(s.image(0)->writable_data(0x2028, 8), &n, 8);
      try {
        stale.apply();
        check(false);
      } catch (const Error &e) {
        check(e.code == "LINK_STALE_PLAN" && e.offset == 0x2028);
      }
      check(word(s.image(0)->at(0x2000, 8)) == 0);
    }
    altered([](auto &m) { m[0].symbols[1].name = "missing"; },
            "LINK_UNRESOLVED_STRONG");
    altered([](auto &m) { m[0].relocations[0].type = 9999; },
            "LINK_RELOCATION_TYPE");
    altered([](auto &m) { m[0].relocations[0].symbol = 9999; },
            "LINK_SYMBOL_INDEX");
    altered([](auto &m) { m[0].relocations[0].symbol = 0; },
            "LINK_JUMP_SLOT_TYPE");
    altered([](auto &m) { m[0].relocations[0].offset = 1; },
            "LINK_DESTINATION");
    altered([](auto &m) { m[0].relocations[1].symbol = 1; },
            "LINK_RELATIVE_RANGE");
    altered([](auto &m) { m[1].symbols[1].type = 1; }, "LINK_TYPE_MISMATCH");
    altered([](auto &m) { m[1].symbols[1].visibility = 2; },
            "LINK_UNRESOLVED_STRONG");
    altered([](auto &m) { m[0].symbols[1].visibility = 2; },
            "LINK_UNDEFINED_VISIBILITY");
    altered(
        [](auto &m) {
          m.push_back(m[1]);
          m.back().name = "duplicate";
        },
        "LINK_AMBIGUOUS_ORDER");
    {
      auto m = fixtures();
      auto c = module("weak_provider");
      c.symbols.push_back({"callee", 0x100, 4, 1, 2, 2, 0});
      m.push_back(c);
      ModuleAddressSpace s(std::move(m), options());
      check(s.map_all(false));
      Linker l(s);
      check(l.resolve(0, 1).provider == 1);
    }
    {
      ModuleAddressSpace s(fixtures(), options());
      check(s.map_all(false));
      Linker l(s);
      auto p = l.plan_all();
      s.image(0)->seal();
      reject("LINK_IMAGE_STATE", [&] { p.apply(); });
    }
    {
      auto m = fixtures();
      m[0].symbols[1] = {"", 0x2000, 8, 1, 1, 2, 0};
      m[0].relocations[0].type = 257;
      ModuleAddressSpace s(std::move(m), options());
      check(s.map_all(false));
      Linker l(s);
      auto resolved = l.resolve(0, 1);
      check(resolved.provider == 0 &&
            resolved.address == s.image(0)->base() + 0x2000);
    }
    std::printf("LINKER_CONTRACTS PASS=%u\n", checks);
    return 0;
  } catch (const std::exception &e) {
    fprintf(stderr, "%s\n", e.what());
    return 1;
  }
}
