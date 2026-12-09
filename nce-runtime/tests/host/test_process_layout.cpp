#include "nce/process_layout.hpp"
#include <iostream>
using namespace ns4::nce;
int main() {
  unsigned checks = 0;
  auto check = [&](bool ok) {
    ++checks;
    if (!ok)
      throw std::runtime_error("contrato layout divergente");
  };
  ProcessMetadata meta;
  meta.address_bits = 39;
  meta.address_space_type = 3;
  const uint64_t gb = 0x7000000000;
  ModulePlacement a;
  a.name = "main";
  a.guest_base = gb;
  a.image_size = 0x498b7000;
  a.page_size = 4096;
  a.pool_begin = gb - 0x41000;
  a.pool_size = 0x40000;
  a.reservation_begin = gb - 0x42000;
  a.reservation_end = gb + a.image_size + 4096;
  auto b = a;
  b.name = "sdk";
  b.guest_base = gb + 0x4a000000;
  b.image_size = 0xcfb000;
  b.pool_begin = b.guest_base - 0x41000;
  b.reservation_begin = b.guest_base - 0x42000;
  b.reservation_end = b.guest_base + b.image_size + 4096;
  auto l = fixture_process_layout(7, gb, meta, {a, b},
                                  {{"controlled-stack", gb + 0x2f0000000 - 4096,
                                    gb + 0x2f0000000 + 65536 + 4096}});
  validate_process_layout(l, 7);
  check(l.aslr_start < gb &&
        l.aslr_start + l.aslr_size > l.modules.back().reservation_end);
  ProcessEntropy p;
  p.owner = 7;
  p.initialized = true;
  p.words = {1, 2, 3, 4};
  Context c{};
  c.pc = 0x1000;
  c.x[2] = 0xffff8001;
  Site s{SiteKind::Svc, c.pc, 0x29, 0, 0xd4000521, {}};
  uint64_t expected[] = {0x8000000, 0x7ff8000000, gb - 0x100000000, 0x80000000};
  for (unsigned i = 0; i < 4; ++i) {
    c.x[1] = 0xc + i;
    auto r = process_getinfo(p, l, 7, c, s);
    check(r.result == 0 && r.value == expected[i]);
    check(process_getinfo(p, l, 7, c, s).value == r.value);
  }
  auto reject = [&](auto fn) {
    bool caught = false;
    try {
      fn();
    } catch (const Error &) {
      caught = true;
    }
    check(caught);
  };
  auto bad = l;
  bad.owner = 8;
  reject([&] { validate_process_layout(bad, 7); });
  bad = l;
  bad.address_bits = 36;
  reject([&] { validate_process_layout(bad, 7); });
  bad = l;
  bad.aslr_size = UINT64_MAX;
  reject([&] { validate_process_layout(bad, 7); });
  bad = l;
  bad.stack_start += 4096;
  reject([&] { validate_process_layout(bad, 7); });
  bad = l;
  bad.stack_start = (1ull << 39) - 0x200000;
  reject([&] { validate_process_layout(bad, 7); });
  bad = l;
  bad.modules[1].reservation_begin = bad.modules[0].reservation_begin;
  reject([&] { validate_process_layout(bad, 7); });
  bad = l;
  bad.modules[1].image_size = UINT64_MAX;
  reject([&] { validate_process_layout(bad, 7); });
  bad = l;
  bad.modules[0].pool_begin = gb;
  reject([&] { validate_process_layout(bad, 7); });
  bad = l;
  bad.auxiliary.push_back(
      {"collision", a.reservation_begin, a.reservation_end});
  reject([&] { validate_process_layout(bad, 7); });
  bad = l;
  bad.auxiliary = {{"invalid-stack", l.stack_start, l.stack_start + 4096}};
  reject([&] { validate_process_layout(bad, 7); });
  bad = l;
  bad.fixture_provenance = false;
  reject([&] { validate_process_layout(bad, 7); });
  c.x[1] = 2;
  reject([&] { process_getinfo(p, l, 7, c, s); });
  c.x[1] = 3;
  reject([&] { process_getinfo(p, l, 7, c, s); });
  c.x[1] = 0xc;
  c.x[2] = 0;
  reject([&] { process_getinfo(p, l, 7, c, s); });
  c.x[2] = 0xffff8001;
  c.x[3] = 1;
  reject([&] { process_getinfo(p, l, 7, c, s); });
  c.x[3] = 0;
  reject([&] { process_getinfo(p, l, 8, c, s); });
  c.x[1] = 0xffff00000000000cull;
  c.x[2] = 0x12345678ffff8001ull;
  check(process_getinfo(p, l, 7, c, s).value == expected[0]);
  c.x[1] = 0xb;
  c.x[2] = 0;
  c.x[3] = 2;
  check(process_getinfo(p, l, 7, c, s).value == 3);
  auto with_alias=l;
  with_alias.alias_start=0x2000000000;with_alias.alias_size=0x1000000000;
  c.x[1]=2;c.x[2]=0xffff8001;c.x[3]=0;
  check(process_getinfo(p,with_alias,7,c,s).value==with_alias.alias_start);
  c.x[1]=3;check(process_getinfo(p,with_alias,7,c,s).value==with_alias.alias_size);
  auto alias_bad=with_alias;alias_bad.alias_start=l.stack_start;
  reject([&]{validate_process_layout(alias_bad,7);});
  alias_bad=with_alias;alias_bad.alias_size=UINT64_MAX;
  reject([&]{validate_process_layout(alias_bad,7);});
  c.x[3]=1;reject([&]{process_getinfo(p,with_alias,7,c,s);});c.x[3]=0;
  // Sem heap/mapeamentos físicos nem stack principal Horizon criada nesta fixture.
  l.accounting={7,1,1,0,0x100000,0,0x700000,0x800000,0,0,true};
  c.x[1]=0x16;c.x[2]=0xffff8001;c.x[3]=0;
  check(process_getinfo(p,l,7,c,s).value==0x100000);
  c.x[1]=0x15;check(process_getinfo(p,l,7,c,s).value==0x800000);
  auto ac=l.accounting;ac.secure=0x200000;ac.secure_non_default=0x100000;
  check(non_system_memory(ac,7).total==0x700000); // Ramo saturado e ajuste não-default.
  ac=l.accounting;ac.secure=0x100000;ac.resource_free=0x500000;
  check(non_system_memory(ac,7).total==0x600000); // Não saturado, secure não soma no resultado.
  ac=l.accounting;ac.normal=UINT64_MAX;reject([&]{non_system_memory(ac,7);});
  ac=l.accounting;ac.secure_non_default=1;reject([&]{non_system_memory(ac,7);});
  ac=l.accounting;ac.maximum=0x80000;reject([&]{non_system_memory(ac,7);});
  ac=l.accounting;ac.current_generation++;reject([&]{non_system_memory(ac,7);});
  reject([&]{non_system_memory(l.accounting,8);});
  c.x[3]=1;reject([&]{process_getinfo(p,l,7,c,s);});c.x[3]=0;
  c.x[2]=0xffff8000;reject([&]{process_getinfo(p,l,7,c,s);});
  std::cout << "PROCESS_LAYOUT_CONTRACT_PASS checks=" << checks << '\n';
}
