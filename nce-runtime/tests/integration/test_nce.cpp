// Fixtures do Teste10: não são serviços Horizon de produção nem startup
// autêntico.
#include "nce/engine.hpp"
#include "nce/fault.hpp"
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sys/mman.h>
#include <unistd.h>
using namespace ns4::nce;
namespace {
constexpr uint64_t kObject = 0xccc088, kHandle = 0x20001;
struct Arena {
  unsigned char *reservation;
  unsigned char *stack;
  size_t page;
  explicit Arena(uint64_t gb) {
    page = sysconf(_SC_PAGESIZE);
    if (page != 4096 && page != 16384)
      throw Error("PAGE_SIZE", "fixture", 0, "somente4/16KiB");
    void *want = reinterpret_cast<void *>(gb + 0x2f0000000 - page);
    reservation = static_cast<unsigned char *>(
        mmap(want, 65536 + 2 * page, PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS | 0x100000, -1, 0));
    if (reservation == MAP_FAILED || reservation != want) {
      int saved = errno;
      if (reservation != MAP_FAILED)
        munmap(reservation, 65536 + 2 * page);
      throw Error("ADDRESS_SPACE", "fixture", gb,
                  "MAP_FIXED_NOREPLACE/exact errno=" + std::to_string(saved));
    }
    stack = reservation + page;
    if (mprotect(stack, 65536, PROT_READ | PROT_WRITE))
      throw Error("MPROTECT", "fixture", 0, "call memory");
    memset(stack, 0xcc, 65536);
  }
  ~Arena() { munmap(reservation, 65536 + 2 * page); }
};
uint64_t word64(const void *p) {
  uint64_t n;
  memcpy(&n, p, 8);
  return n;
}
uint32_t word32(const void *p) {
  uint32_t n;
  memcpy(&n, p, 4);
  return n;
}
void expect(bool pass, const char *what) {
  if (!pass)
    throw Error("FIXTURE_ASSERT", "test10", 0, what);
}
uint64_t host_tp() {
  uint64_t n;
  asm volatile("mrs %0,tpidr_el0" : "=r"(n));
  return n;
}
uint64_t host_x18() {
  uint64_t n;
  asm volatile("mov %0,x18" : "=r"(n));
  return n;
}
uint64_t host_fpcr() {
  uint64_t n;
  asm volatile("mrs %0,fpcr" : "=r"(n));
  return n;
}
uint64_t host_fpsr() {
  uint64_t n;
  asm volatile("mrs %0,fpsr" : "=r"(n));
  return n;
}
thread_local uint64_t host_canary = 0x5a5afedcba987654ull;
struct Fixture {
  MappedImage &image;
  Arena &arena;
  std::string mode;
  uint32_t priority;
  uint64_t id, S, tlr, tls, host;
  unsigned svc = 0, reads = 0, writes = 0, host_checks = 0;
  uint64_t info() const { return S - 0x58; }
  uint64_t pageinfo() const { return S - 0x28; }
  uint64_t priority_out() const { return S - 0x24; }
  uint64_t id_out() const { return S - 0x60; }
  void write(uint64_t dest, const void *src, size_t n) {
    uint64_t base = reinterpret_cast<uintptr_t>(arena.stack);
    expect(dest >= base && dest - base <= 65536 - n,
           "output fora da call-memory");
    memcpy(reinterpret_cast<void *>(dest), src, n);
  }
  static bool event(void *opaque, Engine &engine, Context &c,
                    const Site &site) {
    auto &f = *static_cast<Fixture *>(opaque);
    expect(host_tp() == f.host && host_canary == 0x5a5afedcba987654ull,
           "host TLS antes de C++");
    ++f.host_checks;
    uint64_t off = site.pc - f.image.base();
    if (site.kind == SiteKind::Svc) {
      expect(c.x[31] == f.S - 0x80, "SP no wrapper original");
      if (site.id == 6 && f.svc == 0) {
        expect(off == 0x389818 && c.x[0] == f.info() &&
                   c.x[1] == f.pageinfo() && c.x[2] == f.S - 0x10,
               "QueryMemory inputs");
        for (unsigned i = 0; i < 40; ++i)
          expect(reinterpret_cast<unsigned char *>(f.info())[i] == 0xa5,
                 "MemoryInfo before");
        uint64_t a[2] = {reinterpret_cast<uintptr_t>(f.arena.stack), 65536};
        uint32_t b[6] = {4, 0, 3, 0, 0, 0};
        unsigned char data[40];
        memcpy(data, a, 16);
        memcpy(data + 16, b, 24);
        f.write(c.x[0], data, 40);
        c.x[1] = 0;
      } else if (site.id == 12 && f.svc == 1) {
        expect(off == 0x389868 && c.x[0] == f.priority_out() &&
                   uint32_t(c.x[1]) == kHandle,
               "GetThreadPriority inputs");
        expect(word32(reinterpret_cast<void *>(f.pageinfo())) == 0 &&
                   word32(reinterpret_cast<void *>(f.priority_out())) == 71,
               "PageInfo store original/priority sem HLE store");
        c.x[1] = f.priority;
      } else if (site.id == 0x25 && f.svc == 2) {
        expect(off == 0x389980 && c.x[0] == f.id_out() &&
                   uint32_t(c.x[1]) == kHandle,
               "GetThreadId inputs");
        expect(word32(reinterpret_cast<void *>(f.id_out())) == 0,
               "caller Result store");
        c.x[1] = f.id;
      } else
        return false;
      c.x[0] = 0;
      for (unsigned i = 2; i <= 17; ++i)
        c.x[i] = 0;
      ++f.svc;
      return true;
    }
    if (site.kind == SiteKind::TlsRead && off == 0x3385d0) {
      expect(f.svc == 3 && word64(f.image.at(kObject + 0x1b8, 8)) == f.id,
             "ThreadId64 original store");
      expect(word32(f.image.at(kObject + 0x1b0, 4)) == kHandle,
             "handle original store");
      if (f.mode == "pre-tls") {
        engine.stop_checkpoint();
        return false;
      }
      ++f.reads;
      expect(c.tpidrro == f.tlr, "TLR virtual");
    }
    if (site.kind == SiteKind::TlsWrite && off == 0x3385d8) {
      ++f.writes;
      expect(c.x[8] == f.tls, "LDR original TLR+1F0");
    }
    if (site.kind == SiteKind::Checkpoint) {
      expect(f.mode == "post-tls" && off == 0x3385dc, "checkpoint inesperado");
      engine.stop_checkpoint();
    }
    return false;
  }
};
uint64_t plt_for(const Module &module, uint64_t slot) {
  const auto &t = module.segments[0];
  for (size_t off = 0; off + 16 <= t.bytes.size(); off += 4) {
    uint32_t w[4];
    memcpy(w, t.bytes.data() + off, 16);
    if ((w[0] & 0x9f00001f) != 0x90000010 ||
        (w[1] & 0xffc003ff) != 0xf9400211 || w[3] != 0xd61f0220)
      continue;
    int64_t imm = ((w[0] >> 29) & 3) | ((w[0] >> 3) & 0x1ffffc);
    if (imm & (1 << 20))
      imm -= 1 << 21;
    uint64_t p =
        ((t.offset + off) & ~4095ull) + imm * 4096 + ((w[1] >> 10) & 4095) * 8;
    if (p == slot)
      return t.offset + off;
  }
  throw Error("PLT_NOT_FOUND", module.name, slot, "import teste");
}
bool has_rwx() {
  std::ifstream f("/proc/self/maps");
  std::string line;
  while (std::getline(f, line)) {
    auto i = line.find(' ');
    if (i != std::string::npos && line.substr(i + 1, 3) == "rwx")
      return true;
  }
  return false;
}
} // namespace
int main(int argc, char **argv) {
  try {
    if (argc < 3)
      throw Error("ARGUMENTS", "test", 0, "sdk mode [guestbase priority]");
    install_fatal_handlers();
    std::string mode = argv[2];
    uint64_t gb = argc > 3 ? strtoull(argv[3], nullptr, 0) : 0x7000000000ull;
    uint32_t priority = argc > 4 ? strtoul(argv[4], nullptr, 0) : 44;
    if (gb != 0x7000000000ull && gb != 0x7100000000ull)
      throw Error("FIXTURE_BASE", "test", gb, "duas bases estabelecidas");
    if (priority != 44 && priority != 63)
      throw Error("FIXTURE_PRIORITY", "test", 0, "44/63");
    Arena arena(gb);
    Module module = load_nso(argv[1]);
    MappedImage image(module, gb + 0x4a000000, Engine::kStubReserve);
    auto rel = image.apply_internal_relocations(true);
    expect(rel.applied == 31881 && rel.deferred.size() == 16, "SDK31.881/16");
    uint64_t boot = kHandle;
    memcpy(image.writable_data(0xccc500, 8), &boot, 8);
    Engine engine(image, rel, true);
    if (mode == "post-tls") {
      uint32_t w = word32(image.at(0x3385dc, 4));
      expect(w == 0xf94023f5, "LDR epilogue original");
      engine.add_checkpoint(0x3385dc, w);
    }
    engine.seal();
    expect(!has_rwx(), "W^X/proc self maps");
    uint64_t S = reinterpret_cast<uintptr_t>(arena.stack) + 0x8000;
    Context c{};
    for (unsigned i = 0; i < 31; ++i)
      c.x[i] = 0xcafe000000000000ull + i;
    for (unsigned i = 0; i < 32; ++i)
      c.v[i] = {0x1122334455660000ull + i, 0x9988776655440000ull + i};
    c.x[0] = 0;
    c.x[1] = image.base() + kObject;
    c.x[18] = 0x1818181818181818ull;
    c.x[19] = 0x1919;
    c.x[20] = 0x2020;
    c.x[21] = 0x2121;
    c.x[29] = 0x2929;
    c.x[30] = engine.return_address();
    c.x[31] = S;
    c.set_nzcv(0xa0000000);
    c.fpcr = 0;
    c.fpsr = 0;
    auto host = host_tp(), x18 = host_x18(), fpcr = host_fpcr(),
         fpsr = host_fpsr();
    if (mode == "fatal-write") {
      // Falha deliberada no STR original; o processo deve terminar sem resume.
      c.x[0] = 0;
      engine.execute(c, 0x339f20, nullptr, nullptr);
      throw Error("FALSE_SUCCESS", "test", 0, "STR em NULL retornou");
    }
    if (mode == "unsupported-svc") {
      c.x[0] = 0x123456789abcdef0ull;
      try {
        engine.execute(c, 0x389814, nullptr, nullptr);
        throw Error("FALSE_SUCCESS", "test", 0, "SVC sem handler retornou");
      } catch (const Error &e) {
        if (e.code != "UNSUPPORTED_SVC")
          throw;
        expect(e.offset == 0x389818 && c.x[0] == 0x123456789abcdef0ull &&
                   host_tp() == host && host_x18() == x18,
               "SVC desconhecido preserva input/host e não executa store");
        puts("PASS unsupported-svc SVC6 callback_absent host_restored=1");
        return 0;
      }
    }
    if (mode == "context-roundtrip") {
      expect(word32(image.at(0x339f20, 4)) == 0xb900001f &&
                 word32(image.at(0x339f24, 4)) == 0xd65f03c0,
             "SDKInitialize original bytes");
      uint64_t destination = reinterpret_cast<uintptr_t>(arena.stack) + 0x100;
      c.x[0] = destination;
      uint32_t old = 0xdeadbeef;
      memcpy(reinterpret_cast<void *>(destination), &old, 4);
      c.fpcr = 0x00400000;
      c.fpsr = 0x08000001;
      c.tpidr = 0x1122aabbccddeeffull;
      c.tpidrro = 0xffeeddccbbaa2211ull;
      Context expected = c;
      auto result = engine.execute(c, 0x339f20, nullptr, nullptr);
      expect(result == RunStatus::Returned &&
                 word32(reinterpret_cast<void *>(destination)) == 0,
             "original Initialize STR+RET");
      expect(!memcmp(c.x, expected.x, sizeof(c.x)) &&
                 !memcmp(c.v, expected.v, sizeof(c.v)),
             "fullGPR_X16_X17_X18_SP_LR_SIMD_entry_exit");
      expect(c.nzcv() == expected.nzcv() && c.fpcr == expected.fpcr &&
                 c.fpsr == expected.fpsr && c.tpidr == expected.tpidr &&
                 c.tpidrro == expected.tpidrro,
             "fullflagsFPvirtualTLS");
      expect(host_tp() == host && host_x18() == x18 && host_fpcr() == fpcr &&
                 host_fpsr() == fpsr,
             "fullcontext hostpreserved");
      puts("PASS context-roundtrip originalSDKInitialize "
           "fullX0_X30_SP_X18_V0_V31_NZCV_FPCR_FPSR_TLS entry_exit");
      return 0;
    }
    if (mode == "missing-import") {
      const DeferredImport *selected = nullptr;
      for (const auto &d : rel.deferred)
        if (d.relocation.type == 1026 && d.name == "malloc")
          selected = &d;
      expect(selected, "malloc pendente real");
      uint64_t plt = plt_for(module, selected->relocation.offset);
      c.x[0] = 0xabcddcba12345678ull;
      try {
        engine.execute(c, plt, nullptr, nullptr);
        throw Error("FALSE_SUCCESS", "test", plt, "missing import retornou");
      } catch (const Error &e) {
        if (e.code != "MISSING_IMPORT")
          throw;
        expect(e.symbol == "malloc" &&
                   e.offset == selected->relocation.offset &&
                   c.x[0] == 0xabcddcba12345678ull,
               "erro detalhado eX0nãozero");
        expect(host_tp() == host && host_x18() == x18, "hostrestored onerror");
        printf("PASS missing-import module=%s symbol=%s relocation=%#llx "
               "signature=UNKNOWN context=NCE_GUARD guest_x0_preserved=1\n",
               e.module.c_str(), e.symbol.c_str(),
               (unsigned long long)e.offset);
        return 0;
      }
    }
    if (mode != "pre-tls" && mode != "post-tls" && mode != "full-return")
      throw Error("MODE", "test", 0, "modo inválido");
    Fixture fixture{image,
                    arena,
                    mode,
                    priority,
                    priority == 44 ? 0x1122334455667788ull
                                   : 0x99aabbccddeeff00ull,
                    S,
                    reinterpret_cast<uintptr_t>(arena.stack) + 0xc000,
                    reinterpret_cast<uintptr_t>(arena.stack) + 0xe000,
                    host};
    c.tpidrro = fixture.tlr;
    c.tpidr = 0;
    memset(reinterpret_cast<void *>(fixture.info()), 0xa5, 40);
    uint32_t page = 19, prior = 71;
    memcpy(reinterpret_cast<void *>(fixture.pageinfo()), &page, 4);
    memcpy(reinterpret_cast<void *>(fixture.priority_out()), &prior, 4);
    uint64_t tls_guard[3] = {0x1122aabbccdd7788ull, fixture.tls,
                             0x8877ddccbbaa2211ull};
    memcpy(reinterpret_cast<void *>(fixture.tlr + 0x1e8), tls_guard, 24);
    std::array<unsigned char, 8> guards{};
    memcpy(guards.data(), image.at(kObject - 4, 4), 4);
    memcpy(guards.data() + 4, image.at(kObject + 0x1c0, 4), 4);
    RunStatus result = engine.execute(c, 0x338540, &Fixture::event, &fixture);
    expect(host_tp() == host && host_x18() == x18 && host_fpcr() == fpcr &&
               host_fpsr() == fpsr,
           "host TLS/X18/FPCR/FPSR preservation");
    expect(!has_rwx(), "W^X afterexecute");
    expect(fixture.svc == 3 && fixture.host_checks >= 3,
           "threeoriginalSVCs/hostchecks");
    expect(word32(reinterpret_cast<void *>(fixture.pageinfo())) == 0 &&
               word32(reinterpret_cast<void *>(fixture.priority_out())) ==
                   priority,
           "original wrapper outputs");
    expect(word64(reinterpret_cast<void *>(fixture.id_out())) == fixture.id &&
               word64(image.at(kObject + 0x1b8, 8)) == fixture.id,
           "ThreadId64 outputs");
    expect(word32(image.at(kObject + 0x1b0, 4)) == kHandle, "ThreadTypehandle");
    expect(!memcmp(guards.data(), image.at(kObject - 4, 4), 4) &&
               !memcmp(guards.data() + 4, image.at(kObject + 0x1c0, 4), 4),
           "ThreadType guards");
    expect(
        !memcmp(reinterpret_cast<void *>(fixture.tlr + 0x1e8), tls_guard, 24),
        "TLRguards+value");
    if (mode == "full-return") {
      expect(result == RunStatus::Returned && c.pc == engine.return_address() &&
                 c.x[31] == S && c.x[30] == engine.return_address(),
             "RET original SP/LR");
      expect(c.x[19] == 0x1919 && c.x[20] == 0x2020 && c.x[21] == 0x2121 &&
                 c.x[29] == 0x2929,
             "callee saved");
    } else {
      expect(result == RunStatus::Checkpoint &&
                 c.pc ==
                     image.base() + (mode == "pre-tls" ? 0x3385d0 : 0x3385dc) &&
                 c.x[31] == S - 0x70,
             "checkpoint original SP");
      expect(c.x[19] == image.base() + kObject && c.x[20] == kHandle &&
                 c.x[21] == image.base() + 0xccc500,
             "callee frame state");
    }
    expect(fixture.reads == (mode == "pre-tls" ? 0u : 1u) &&
               fixture.writes == (mode == "pre-tls" ? 0u : 1u) &&
               c.tpidr == (mode == "pre-tls" ? 0 : fixture.tls),
           "guestTLSlogical");
    printf("{\"status\":\"PASS\",\"api\":\"load_nso/MappedImage/"
           "Engine.execute\",\"mode\":\"%s\",\"priority\":%u,\"handle\":131073,"
           "\"thread_id\":\"0x%016llx\",\"svc_count\":%u,\"tls_reads\":%u,"
           "\"tls_writes\":%u,\"host_tls_preserved\":true,\"host_x18_"
           "preserved\":true,\"host_fp_preserved\":true,\"rwx\":false,"
           "\"sigtrap_execution\":false,\"sdk_base\":\"0x%llx\",\"stack_base\":"
           "\"0x%llx\",\"dispatches\":%llu,\"patched_sites\":%zu,\"internal_"
           "relocations\":%llu,\"deferred\":%zu}\n",
           mode.c_str(), priority, (unsigned long long)fixture.id, fixture.svc,
           fixture.reads, fixture.writes, (unsigned long long)image.base(),
           (unsigned long long)reinterpret_cast<uintptr_t>(arena.stack),
           (unsigned long long)engine.dispatch_count(), engine.patched_sites(),
           (unsigned long long)rel.applied, rel.deferred.size());
    // Captura local completa: GPR/SP/LR, SIMD/FP, objeto e call-memory; não é
    // equivalência Unicorn.
    printf("STATE pc=%016llx sp=%016llx lr=%016llx virtual_tpidr=%016llx "
           "virtual_tpidrro=%016llx\n",
           (unsigned long long)c.pc, (unsigned long long)c.x[31],
           (unsigned long long)c.x[30], (unsigned long long)c.tpidr,
           (unsigned long long)c.tpidrro);
    printf("SNAPSHOT gpr=");
    for (unsigned i = 0; i < 32; ++i)
      printf("%016llx", (unsigned long long)c.x[i]);
    printf(
        " nzcv=%llx fpcr=%llx fpsr=%llx vectors=", (unsigned long long)c.nzcv(),
        (unsigned long long)c.fpcr, (unsigned long long)c.fpsr);
    for (auto v : c.v)
      printf("%016llx%016llx", (unsigned long long)v.hi,
             (unsigned long long)v.lo);
    puts("");
    printf("THREADTYPE ");
    for (unsigned i = 0; i < 0x1c0; ++i)
      printf("%02x",
             static_cast<const unsigned char *>(image.at(kObject + i, 1))[0]);
    puts("");
    return 0;
  } catch (const Error &e) {
    fprintf(stderr,
            "NCE_ERROR code=%s module=%s offset=%#llx symbol=%s detail=%s\n",
            e.code.c_str(), e.module.c_str(), (unsigned long long)e.offset,
            e.symbol.c_str(), e.what());
    return 2;
  } catch (const std::exception &e) {
    fprintf(stderr, "TEST_ERROR %s\n", e.what());
    return 3;
  }
}
