// Execução controlada de uma closure original; não inicializa módulos.
#include "nce/engine.hpp"
#include "nce/fault.hpp"
#include "nce/linker.hpp"
#include <array>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>
using namespace ns4::nce;
namespace {
std::string q(const std::string &s) {
  std::ostringstream o;
  o << '"';
  for (unsigned char c : s) {
    if (c == '"' || c == '\\')
      o << '\\' << char(c);
    else if (c < 32)
      o << "\\u00" << std::hex << std::setw(2) << std::setfill('0')
        << unsigned(c) << std::dec;
    else
      o << char(c);
  }
  return o.str() + '"';
}
void expect(bool b, const char *m) {
  if (!b)
    throw Error("LINK_TEST_ASSERT", "test", 0, m);
}
uint64_t word(const void *p) {
  uint64_t v;
  memcpy(&v, p, 8);
  return v;
}
[[maybe_unused]] uint64_t tp() {
#if defined(__aarch64__)
  uint64_t n;
  asm volatile("mrs %0,tpidr_el0" : "=r"(n));
  return n;
#else
  return 0;
#endif
}
[[maybe_unused]] uint64_t x18() {
#if defined(__aarch64__)
  uint64_t n;
  asm volatile("mov %0,x18" : "=r"(n));
  return n;
#else
  return 0;
#endif
}
[[maybe_unused]] std::array<uint64_t, 2> host_fp() {
  std::array<uint64_t, 2> v{};
#if defined(__aarch64__)
  asm volatile("mrs %0,fpcr" : "=r"(v[0]));
  asm volatile("mrs %0,fpsr" : "=r"(v[1]));
#endif
  return v;
}
[[maybe_unused]] std::string hexbytes(const void *p, size_t n) {
  std::ostringstream o;
  o << std::hex << std::setfill('0');
  auto b = static_cast<const uint8_t *>(p);
  for (size_t i = 0; i < n; ++i)
    o << std::setw(2) << unsigned(b[i]);
  return o.str();
}
struct Arena {
  uint8_t *base = nullptr;
  size_t page = 0, length = 0;
  Arena(uint64_t gb, uint64_t offset = 0x2f0000000, size_t bytes = 65536) {
    length = bytes;
    page = sysconf(_SC_PAGESIZE);
    expect(page && length && length % page == 0 && gb <= UINT64_MAX - offset &&
               gb + offset >= page && gb + offset <= UINT64_MAX - page &&
               length <= UINT64_MAX - (gb + offset) - page,
           "reserva limitada e alinhada");
    auto want = reinterpret_cast<void *>(gb + offset - page);
    void *p = mmap(want, length + 2 * page, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | 0x100000, -1, 0);
    if (p == MAP_FAILED || p != want) {
      if (p != MAP_FAILED)
        munmap(p, length + 2 * page);
      throw Error("FIXTURE_COLLISION", "test", gb,
                  "errno=" + std::to_string(errno));
    }
    base = static_cast<uint8_t *>(p) + page;
    if (mprotect(base, length, PROT_READ | PROT_WRITE)) {
      munmap(base - page, length + 2 * page); base = nullptr;
      throw Error("ARENA_PROTECTION", "test", gb, "RW");
    }
    memset(base, 0xcc, length);
  }
  ~Arena() {
    if (base)
      munmap(base - page, length + 2 * page);
  }
};
size_t relocation_at(const Module &m, uint64_t slot) {
  for (size_t i = 0; i < m.relocations.size(); ++i)
    if (m.relocations[i].offset == slot)
      return i;
  throw Error("REAL_RELOCATION_MISSING", m.name, slot, "record");
}
} // namespace
int main(int argc, char **argv) {
  try {
    struct rlimit z = {0, 0};
    expect(!setrlimit(RLIMIT_CORE, &z) && !prctl(PR_SET_DUMPABLE, 0),
           "core privado desabilitado");
    expect(argc >= 4, "exefs manifest audit|execute [base pattern]");
    std::string mode = argv[3];
    uint64_t gb = argc > 4 ? std::stoull(argv[4], nullptr, 0) : 0x7000000000ull;
    [[maybe_unused]] unsigned pattern =
        argc > 5 ? std::stoul(argv[5], nullptr, 0) : 0xa5;
    Arena arena(gb);
    std::ifstream f(argv[2]);
    expect(bool(f), "manifest");
    std::vector<Module> modules;
    std::string name, hash, npdm;
    while (f >> name >> hash) {
      if (name == "@npdm") {
        npdm = hash;
        continue;
      }
      expect(name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") ==
                 std::string::npos,
             "nome seguro");
      modules.push_back(
          load_nso(std::string(argv[1]) + "/" + name, hash, name));
    }
    auto meta = inspect_npdm(std::string(argv[1]) + "/main.npdm", npdm);
    expect(meta.program_id == 0x01006cf00cf60000ull, "TitleID base");
    LayoutOptions options;
    options.guest_base = gb;
    options.address_bits = meta.address_bits;
    options.module_offsets = {{"main", 0}, {"sdk", 0x4a000000}};
    ModuleAddressSpace space(std::move(modules), options);
    if (!space.map_all(false)) {
      for (auto &r : space.results())
        if (r.status == "BLOCKED")
          std::cerr << r.diagnostic << '\n';
      return 3;
    }
    size_t main_i = 0, sdk_i = 0;
    for (size_t i = 0; i < space.modules().size(); ++i) {
      if (space.modules()[i].name == "main")
        main_i = i;
      if (space.modules()[i].name == "sdk")
        sdk_i = i;
    }
    const auto &main = space.modules()[main_i], &sdk = space.modules()[sdk_i];
    auto main_image = space.image(main_i), sdk_image = space.image(sdk_i);
    Linker linker(space);
    std::map<std::string, size_t> issues;
    size_t planned = 0, blocked = 0;
    {
      auto full = linker.plan_all();
      planned = full.writes().size();
      blocked = full.issues().size();
      for (auto &i : full.issues())
        ++issues[i.code];
      if (blocked) {
        uint64_t old = word(main_image->at(0x23c77c0, 8));
        try {
          full.apply();
          throw Error("FALSE_SUCCESS", "test", 0, "full link deveria bloquear");
        } catch (const Error &e) {
          expect(e.code == "LINK_PLAN_BLOCKED", "strict full plan");
        }
        expect(word(main_image->at(0x23c77c0, 8)) == old,
               "plano bloqueado sem escritas");
      }
    }
    std::vector<std::pair<size_t, size_t>> selected = {
        {main_i, relocation_at(main, 0x23c77c0)}};
    for (size_t i = 0; i < sdk.relocations.size(); ++i) {
      auto &r = sdk.relocations[i];
      const auto &s = sdk.symbols[r.symbol];
      if (r.symbol && !s.section)
        selected.emplace_back(sdk_i, i);
    }
    expect(selected.size() == 17, "main GOT + 16 pendencias SDK");
    auto plan = linker.plan_selected(selected);
    expect(plan.issues().empty(), "17 bindings devem resolver");
    plan.apply();
    plan.verify();
    std::ostringstream bindings;
    for (size_t i = 0; i < plan.writes().size(); ++i) {
      auto &w = plan.writes()[i];
      auto &m = space.modules()[w.module];
      auto &r = m.relocations[w.relocation];
      auto &s = m.symbols[r.symbol];
      if (i)
        bindings << ',';
      bindings << "{\"module\":" << q(m.name)
               << ",\"record_offset\":" << r.record_offset
               << ",\"offset\":" << r.offset << ",\"type\":" << r.type
               << ",\"symbol_index\":" << r.symbol
               << ",\"symbol\":" << q(s.name)
               << ",\"binding\":" << unsigned(s.binding)
               << ",\"visibility\":" << unsigned(s.visibility)
               << ",\"addend\":" << r.addend << ",\"before\":" << w.before
               << ",\"value\":" << w.value
               << ",\"rule\":" << q(w.resolution.rule) << ",\"provider\":"
               << (w.resolution.provider
                       ? q(space.modules()[*w.resolution.provider].name)
                       : "null")
               << ",\"provider_symbol\":" << w.resolution.symbol_index << '}';
    }
    auto bound = word(main_image->at(0x23c77c0, 8));
    expect(bound == sdk_image->base() + 0x330a30, "binding real FinalizeMutex");
    const uint32_t main_code = 0x1413846c,
                   plt[4] = {0xf0008570, 0xf943e211, 0x911f0210, 0xd61f0220},
                   leaf[2] = {0x3900001f, 0xd65f03c0};
    expect(!memcmp(main_image->at(0xe36ea0, 4), &main_code, 4) &&
               !memcmp(main_image->at(0x1318050, 16), plt, 16) &&
               !memcmp(sdk_image->at(0x330a30, 8), leaf, 8),
           "bytes originais exatos closure");
    std::cout << "{\"schema\":\"ns4-link/11B2\",\"mode\":" << q(mode)
              << ",\"guest_base\":" << gb
              << ",\"full_plan_resolved_records\":" << planned
              << ",\"full_plan_blocked_records\":" << blocked
              << ",\"full_plan_issues\":{";
    bool first = true;
    for (auto &[code, count] : issues) {
      if (!first)
        std::cout << ',';
      first = false;
      std::cout << q(code) << ':' << count;
    }
    std::cout << "},\"bindings\":[" << bindings.str() << ']';
    if (mode == "audit") {
      for (size_t i = 0; i < space.modules().size(); ++i)
        space.image(i)->seal();
      std::cout << ",\"status\":\"LINK_SELECTED_PASS_NO_EXECUTION\"}\n";
      return 0;
    }
    expect(mode == "execute" || mode == "tamper", "mode");
#if defined(__aarch64__)
    install_fatal_handlers();
    auto host_tp = tp(), host_x18 = x18();
    const auto &p = space.plan()[main_i];
    // Pools inválidos falham antes de qualquer patch; B direto ao fim da BSS
    // não cabe.
    bool range_rejected = false;
    try {
      encode_branch(main_image->base() + 0xe36ea0,
                    main_image->base() + main.image_end);
    } catch (const Error &e) {
      range_rejected = e.code == "BRANCH_RANGE";
    }
    expect(range_rejected, "branch-range large main");
    bool pool_rejected = false;
    try {
      Engine invalid(
          *main_image, plan,
          NcePool{main_image->base() + main.image_end, Engine::kStubReserve});
    } catch (const Error &e) {
      pool_rejected = e.code == "STUB_RESERVATION";
    }
    expect(pool_rejected, "pool posterior nao reservado");
    Engine engine(*main_image, plan,
                  NcePool{p.pool_begin, size_t(p.pool_size)});
    for (size_t i = 0; i < space.modules().size(); ++i)
      if (i != main_i)
        space.image(i)->seal();
    engine.seal();
    plan.verify();
    Context c{};
    for (unsigned i = 0; i < 31; ++i)
      c.x[i] = 0xcafe000000000000ull + 0x100 * pattern + i;
    for (unsigned i = 0; i < 32; ++i)
      c.v[i] = {0x1122334455660000ull + i, 0x8877665544330000ull + i};
    c.x[0] = reinterpret_cast<uintptr_t>(arena.base) + 0x100;
    c.x[18] = 0x1818181818181818ull;
    c.x[30] = engine.return_address();
    c.x[31] = reinterpret_cast<uintptr_t>(arena.base) + 0x8000;
    c.set_nzcv(0xa0000000);
    c.fpcr = 0x00400000;
    c.fpsr = 0x08000001;
    c.tpidr = 0x1122334455667788ull;
    c.tpidrro = 0x8877665544332211ull;
    arena.base[0x100] = uint8_t(pattern);
    Context expected = c;
    auto physical_fp = host_fp();
    if (mode == "tamper") {
      uint64_t wrong = bound + 4;
      memcpy(main_image->writable_data(0x23c77c0, 8), &wrong, 8);
      expect(word(main_image->at(0x23c77c0, 8)) == wrong,
             "injecao mudou GOT pretendido");
      try {
        engine.execute(c, 0xe36ea0, nullptr, nullptr);
        throw Error("FALSE_SUCCESS", "test", 0, "binding corrompido aceito");
      } catch (const Error &e) {
        expect(e.code == "LINK_READBACK" && e.offset == 0x23c77c0,
               "GOT invalido rejeitado antes de entrar");
      }
      expect(!memcmp(c.x, expected.x, sizeof(c.x)) &&
                 arena.base[0x100] == pattern && tp() == host_tp,
             "sem execucao no negativo");
      std::cout << ",\"status\":\"NEGATIVE_BINDING_TAMPER_REJECTED\","
                   "\"injected_slot\":"
                << main_image->base() + 0x23c77c0
                << ",\"injected_value\":" << wrong
                << ",\"guest_executed\":false}\n";
      return 0;
    }
    auto status = engine.execute(c, 0xe36ea0, nullptr, nullptr);
    expect(status == RunStatus::Returned && c.pc == engine.return_address() &&
               engine.dispatch_count() == 0,
           "RET original; nenhum SVC/HLE");
    expected.x[16] = main_image->base() + 0x23c77c0;
    expected.x[17] = bound;
    expect(!memcmp(c.x, expected.x, sizeof(c.x)) &&
               !memcmp(c.v, expected.v, sizeof(c.v)) &&
               c.nzcv() == expected.nzcv() && c.fpcr == expected.fpcr &&
               c.fpsr == expected.fpsr && c.tpidr == expected.tpidr &&
               c.tpidrro == expected.tpidrro,
           "contexto completo esperado");
    expect(tp() == host_tp && x18() == host_x18, "host TLS/X18");
    expect(host_fp() == physical_fp, "host FPCR/FPSR");
    expect(arena.base[0x100] == 0 && arena.base[0xff] == 0xcc &&
               arena.base[0x101] == 0xcc,
           "STRB original e guardas");
    // Scratch do gate NCE é observado, não escondido como efeito do código
    // original.
    expect(word(arena.base + 0x7ff0) == c.x[0] &&
               word(arena.base + 0x7ff8) == c.x[1],
           "scratch16 do gate de retorno");
    for (size_t i = 0; i < 65536; ++i)
      if (i != 0x100 && !(i >= 0x7ff0 && i < 0x8000))
        expect(arena.base[i] == 0xcc,
               "memoria fixture fora de objeto/scratch inalterada");
    std::cout << ",\"status\":\"ORIGINAL_CROSS_MODULE_NCE_RETURN\",\"pattern\":"
              << pattern << ",\"entry\":" << main_image->base() + 0xe36ea0
              << ",\"return_address\":" << engine.return_address()
              << ",\"pool\":" << p.pool_begin
              << ",\"stack_base\":" << reinterpret_cast<uintptr_t>(arena.base)
              << ",\"host_tls_preserved\":true,\"host_x18_preserved\":true,"
                 "\"branch_range_negative\":true,\"invalid_pool_negative\":"
                 "true,\"svc_count\":0,\"x\":[";
    for (unsigned i = 0; i < 32; ++i) {
      if (i)
        std::cout << ',';
      std::ostringstream h;
      h << std::hex << c.x[i];
      std::cout << q(h.str());
    }
    std::cout << "],\"v\":[";
    for (unsigned i = 0; i < 32; ++i) {
      if (i)
        std::cout << ',';
      std::ostringstream h;
      h << std::hex << std::setfill('0') << std::setw(16) << c.v[i].hi
        << std::setw(16) << c.v[i].lo;
      std::cout << q(h.str());
    }
    std::cout << "],\"nzcv\":" << c.nzcv() << ",\"fpcr\":" << c.fpcr
              << ",\"fpsr\":" << c.fpsr << ",\"tpidr\":" << c.tpidr
              << ",\"tpidrro\":" << c.tpidrro
              << ",\"arena_hex\":" << q(hexbytes(arena.base, 65536)) << "}\n";
    return 0;
#else
    throw Error("NCE_REQUIRES_ARM64", "test", 0, "executar no Android");
#endif
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 2;
  }
}
