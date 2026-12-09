// Carrega e mapeia, mas nunca liga símbolos nem executa código do jogo.
#include "nce/address_space.hpp"
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
using namespace ns4::nce;
namespace {
std::string q(const std::string &s) {
  std::ostringstream out;
  out << '"';
  for (unsigned char c : s) {
    if (c == '"' || c == '\\')
      out << '\\' << char(c);
    else if (c < 32)
      out << "\\u00" << std::hex << std::setw(2) << std::setfill('0')
          << unsigned(c) << std::dec;
    else
      out << char(c);
  }
  return out.str() + '"';
}
void expect(bool b, const char *what) {
  if (!b)
    throw Error("MAP_TEST_ASSERT", "test", 0, what);
}
struct Vma {
  uint64_t lo = 0, hi = 0, rss = 0, dirty = 0;
  std::string permissions;
};
std::vector<Vma> smaps() {
  std::ifstream f("/proc/self/smaps");
  if (!f)
    throw Error("SMAPS_UNAVAILABLE", "test", 0, "nao inferir RSS");
  std::vector<Vma> out;
  std::string line;
  while (getline(f, line)) {
    unsigned long long lo, hi, k;
    char perm[5]{};
    if (sscanf(line.c_str(), "%llx-%llx %4s", &lo, &hi, perm) == 3)
      out.push_back({lo, hi, 0, 0, perm});
    else if (!out.empty() && sscanf(line.c_str(), "Rss: %llu kB", &k) == 1)
      out.back().rss = k * 1024;
    else if (!out.empty() &&
             sscanf(line.c_str(), "Private_Dirty: %llu kB", &k) == 1)
      out.back().dirty = k * 1024;
  }
  expect(!out.empty(), "smaps completo");
  return out;
}
std::string permissions(const std::vector<Vma> &v, uint64_t at) {
  for (auto &p : v)
    if (at >= p.lo && at < p.hi)
      return p.permissions.substr(0, 3);
  return "unmapped";
}
uint64_t rss(const std::vector<Vma> &v, uint64_t begin, uint64_t end) {
  uint64_t n = 0;
  for (auto &p : v)
    if (begin < p.hi && p.lo < end) {
      expect(p.lo >= begin && p.hi <= end, "VMA contida na reserva guardada");
      n += p.rss;
    }
  return n;
}
uint64_t resident(uint64_t begin, uint64_t end, size_t page) {
  if (end <= begin)
    return 0;
  std::vector<unsigned char> bits((end - begin) / page);
  if (mincore(reinterpret_cast<void *>(begin), end - begin, bits.data()))
    throw Error("MINCORE", "test", begin, std::to_string(errno));
  uint64_t n = 0;
  for (auto b : bits)
    n += b & 1;
  return n * page;
}
bool fault_write(uint64_t address) {
  pid_t pid = fork();
  if (pid < 0)
    throw Error("FORK", "test", 0, "falha");
  if (!pid) {
    // Não produzir dumps com conteúdo privado da imagem nem esperar pelo
    // coletor.
    struct rlimit zero = {0, 0};
    if (setrlimit(RLIMIT_CORE, &zero) || prctl(PR_SET_DUMPABLE, 0))
      _exit(90);
    signal(SIGSEGV, SIG_DFL);
    signal(SIGBUS, SIG_DFL);
    *reinterpret_cast<volatile uint8_t *>(address) = 0x59;
    _exit(0);
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0)
    if (errno != EINTR)
      throw Error("WAITPID", "test", 0, "falha");
  return WIFSIGNALED(status) &&
         (WTERMSIG(status) == SIGSEGV || WTERMSIG(status) == SIGBUS);
}
uint64_t tp() {
#if defined(__aarch64__)
  uint64_t n;
  asm volatile("mrs %0,tpidr_el0" : "=r"(n));
  return n;
#else
  return 0;
#endif
}
uint64_t x18() {
#if defined(__aarch64__)
  uint64_t n;
  asm volatile("mov %0,x18" : "=r"(n));
  return n;
#else
  return 0;
#endif
}
std::string process_memory() {
  std::ifstream f("/proc/self/status");
  std::string line;
  std::ostringstream out;
  out << '{';
  bool first = true;
  while (getline(f, line)) {
    for (const char *field : {"VmRSS:", "VmHWM:", "VmSize:", "VmPeak:"}) {
      if (line.rfind(field, 0) == 0) {
        uint64_t kb = std::stoull(line.substr(strlen(field)));
        if (!first)
          out << ',';
        first = false;
        out << q(field) << ':' << kb * 1024;
      }
    }
  }
  return out.str() + '}';
}
void inventory(const Module &m) {
  std::cout << "{\"name\":" << q(m.name) << ",\"sha256\":" << q(m.sha256)
            << ",\"nso_flags\":" << m.nso_flags << ",\"build_id\":\"";
  for (auto b : m.build_id)
    std::cout << std::hex << std::setw(2) << std::setfill('0') << unsigned(b);
  std::cout << std::dec << "\",\"image_end\":" << m.image_end
            << ",\"mod0\":" << m.mod0 << ",\"header_zero_fill\":["
            << m.header_zero_fill_begin << ',' << m.header_zero_fill_end
            << "],\"mod0_bss\":[" << m.mod0_bss_begin << ',' << m.mod0_bss_end
            << "],\"segments\":[";
  for (size_t i = 0; i < 3; ++i) {
    auto &s = m.segments[i];
    if (i)
      std::cout << ',';
    std::cout << "{\"offset\":" << s.offset << ",\"size\":" << s.bytes.size()
              << ",\"file_offset\":" << s.file_offset
              << ",\"stored_size\":" << s.stored_size
              << ",\"permissions\":" << s.permissions
              << ",\"compressed\":" << (s.compressed ? "true" : "false")
              << ",\"hash_verified\":" << (s.hash_verified ? "true" : "false")
              << '}';
  }
  std::map<uint32_t, uint64_t> types;
  uint64_t imports = 0, exports = 0, tls = 0;
  for (auto &r : m.relocations)
    ++types[r.type];
  for (auto &s : m.symbols) {
    if (!s.name.empty() && !s.section)
      ++imports;
    if (!s.name.empty() && s.section && s.binding && s.visibility != 1 &&
        s.visibility != 2)
      ++exports;
    if (s.type == 6)
      ++tls;
  }
  std::cout << "],\"symbol_count\":" << m.symbols.size()
            << ",\"import_records\":" << imports
            << ",\"export_records\":" << exports
            << ",\"relocation_count\":" << m.relocations.size()
            << ",\"relocation_types\":{";
  bool first = true;
  for (auto [t, n] : types) {
    if (!first)
      std::cout << ',';
    first = false;
    std::cout << q(std::to_string(t)) << ':' << n;
  }
  std::cout << "},\"tls\":{\"stt_tls_count\":" << tls
            << ",\"dt_tlsdesc_plt\":" << m.dynamic_value(0x6ffffef6)
            << ",\"dt_tlsdesc_got\":" << m.dynamic_value(0x6ffffef7)
            << ",\"df_static_tls\":"
            << ((m.dynamic_value(30) & 0x10) ? "true" : "false")
            << ",\"pt_tls\":\"NOT_ENCODED_IN_NSO_HEADER\",\"horizon_tlr_abi\":"
               "\"NOT_ESTABLISHED_BY_MODULE_METADATA\"},\"dt_init\":"
            << m.dt_init << ",\"dt_fini\":" << m.dt_fini
            << ",\"init_count\":" << m.init_array.size()
            << ",\"fini_count\":" << m.fini_array.size() << ",\"needed\":[";
  for (size_t i = 0; i < m.dependencies.size(); ++i) {
    if (i)
      std::cout << ',';
    std::cout << q(m.dependencies[i]);
  }
  std::cout << "],\"dynamic\":[";
  for (size_t i = 0; i < m.dynamic.size(); ++i) {
    if (i)
      std::cout << ',';
    std::cout << '[' << m.dynamic[i].tag << ',' << m.dynamic[i].value << ']';
  }
  std::cout << "],\"symbols\":[";
  for (size_t i = 0; i < m.symbols.size(); ++i) {
    auto &s = m.symbols[i];
    if (i)
      std::cout << ',';
    std::cout << "{\"index\":" << i << ",\"name\":" << q(s.name)
              << ",\"value\":" << s.value << ",\"size\":" << s.size
              << ",\"section\":" << s.section
              << ",\"type\":" << unsigned(s.type)
              << ",\"binding\":" << unsigned(s.binding)
              << ",\"visibility\":" << unsigned(s.visibility) << '}';
  }
  std::cout << "]}";
}
} // namespace
int main(int argc, char **argv) {
  try {
    struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core) || prctl(PR_SET_DUMPABLE, 0))
      throw Error("PRIVATE_DUMP_POLICY", "test", 0,
                  "sem core contendo NSO privado");
    auto initial_memory = process_memory();
    if (argc < 4)
      throw Error("ARGS", "test", 0,
                  "exefs manifest.tsv inventory|map [guest_base]");
    std::string dir = argv[1], mode = argv[3], npdm_hash;
    uint64_t gb = argc > 4 ? std::stoull(argv[4], nullptr, 0) : 0x7000000000ull;
    std::ifstream list(argv[2]);
    expect(bool(list), "manifesto aprovado");
    std::vector<Module> modules;
    std::string name, hash;
    while (list >> name >> hash) {
      expect(
          name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_@.") ==
                  std::string::npos &&
              name.find("..") == std::string::npos,
          "nome seguro");
      if (name == "@npdm") {
        npdm_hash = hash;
        continue;
      }
      modules.push_back(load_nso(dir + "/" + name, hash, name));
    }
    auto meta = inspect_npdm(dir + "/main.npdm", npdm_hash);
    expect(meta.program_id == 0x01006cf00cf60000ull && meta.address_bits == 39,
           "TitleID/NPDM base aprovado");
    LayoutOptions options;
    options.guest_base = gb;
    options.address_bits = meta.address_bits;
    options.module_offsets = {{"main", 0}, {"sdk", 0x4a000000}};
    if (mode == "inventory") {
      std::cout
          << "{\"schema\":\"ns4-module-inventory/11B1\",\"npdm\":{\"sha256\":"
          << q(meta.sha256) << ",\"program_id\":" << meta.program_id
          << ",\"flags\":" << unsigned(meta.flags)
          << ",\"address_space_type\":" << unsigned(meta.address_space_type)
          << ",\"address_bits\":" << unsigned(meta.address_bits)
          << ",\"priority\":" << unsigned(meta.priority)
          << ",\"stack_size\":" << meta.stack_size
          << ",\"system_resource_size\":" << meta.system_resource_size
          << ",\"kernel_capabilities\":[";
      for (size_t i = 0; i < meta.kernel_capabilities.size(); ++i) {
        if (i)
          std::cout << ',';
        std::cout << meta.kernel_capabilities[i];
      }
      std::cout << "]},\"modules\":[";
      for (size_t i = 0; i < modules.size(); ++i) {
        if (i)
          std::cout << ',';
        inventory(modules[i]);
      }
      std::cout << "]}\n";
      return 0;
    }
    expect(mode == "map", "modo map/inventory");
    auto host_tp = tp(), host_x18 = x18();
    auto parsed_memory = process_memory();
    ModuleAddressSpace space(std::move(modules), options);
    bool complete = space.map_all();
    auto mapped_memory = process_memory();
    auto vmas = smaps();
    std::ostringstream rows;
    for (size_t i = 0; i < space.modules().size(); ++i) {
      auto &m = space.modules()[i];
      auto &p = space.plan()[i];
      auto &result = space.results()[i];
      if (i)
        rows << ',';
      rows << "{\"name\":" << q(m.name) << ",\"status\":" << q(result.status)
           << ",\"error_code\":" << q(result.error_code)
           << ",\"diagnostic\":" << q(result.diagnostic)
           << ",\"guest_base\":" << p.guest_base
           << ",\"host_base\":" << (space.image(i) ? space.image(i)->base() : 0)
           << ",\"reservation\":[" << p.reservation_begin << ','
           << p.reservation_end << "],\"pool\":[" << p.pool_begin << ','
           << p.pool_size << "],\"page_size\":" << p.page_size;
      if (auto image = space.image(i)) {
        for (auto &s : m.segments) {
          expect(!memcmp(image->at(s.offset, s.bytes.size()), s.bytes.data(),
                         s.bytes.size()),
                 "todos bytes inicializados originais");
          auto perm = s.permissions == 5   ? "r-x"
                      : s.permissions == 1 ? "r--"
                                           : "rw-";
          expect(permissions(vmas, p.guest_base + s.offset) == perm &&
                     permissions(vmas, p.guest_base + s.offset +
                                           s.bytes.size() - 1) == perm,
                 "permissoes segmentos");
        }
        expect(permissions(vmas, p.reservation_begin) == "---" &&
                   permissions(vmas, p.pool_begin) == "---" &&
                   permissions(vmas, p.guest_base - p.page_size) == "---" &&
                   permissions(vmas, p.reservation_end - p.page_size) == "---",
               "guards/pool PROT_NONE");
        expect(space.resolve(p.guest_base, 4) == image->at(0, 4),
               "traducao guest checada");
        uint64_t begin = (p.guest_base + m.header_zero_fill_begin +
                          p.page_size - 1) &
                         ~(p.page_size - 1),
                 end = (p.guest_base + m.header_zero_fill_end) &
                       ~(p.page_size - 1);
        auto before = resident(begin, end, p.page_size);
        expect(before <= p.page_size * 4, "BSS nao populada antes de amostrar");
        if (end > begin) {
          for (auto address :
               {begin, begin + ((end - begin) / p.page_size / 2) * p.page_size,
                end - p.page_size}) {
            auto byte = static_cast<uint8_t *>(
                image->writable_data(address - p.guest_base, 1));
            expect(*byte == 0, "zero-fill original");
            *byte = 0x5a;
            expect(*byte == 0x5a, "COW de uma pagina");
            *byte = 0;
          }
        }
        auto after = resident(begin, end, p.page_size);
        expect(after - before <= 6 * 1024 * 1024,
               "compromisso fisico limitado; nao tocar BSS toda");
        rows << ",\"initialized_bytes_verified\":true,\"permissions_verified\":"
                "true,\"rss_owned_before_samples\":"
             << rss(vmas, p.reservation_begin, p.reservation_end)
             << ",\"bss_bytes\":"
             << m.header_zero_fill_end - m.header_zero_fill_begin
             << ",\"bss_resident_before\":" << before
             << ",\"bss_resident_after_three_samples\":" << after;
      }
      rows << '}';
    }
    if (!complete) {
      std::cout << "{\"status\":\"PARTIAL\",\"modules\":[" << rows.str()
                << "]}\n";
      return 3;
    }
    // Falhas reais por proteção, isoladas do processo que conserva as imagens.
    const auto &p = space.plan()[0];
    const auto &m = space.modules()[0];
    expect(fault_write(p.guest_base + m.segments[0].offset), "RX nao gravavel");
    expect(fault_write(p.guest_base + m.segments[1].offset), "R nao gravavel");
    expect(fault_write(p.pool_begin), "pool reservado nao gravavel");
    expect(fault_write(p.reservation_end - p.page_size), "guarda nao gravavel");
    auto original_plans = space.plan();
    space.clear();
    auto after_clear = smaps();
    for (auto &s : original_plans)
      expect(permissions(after_clear, s.reservation_begin) == "unmapped" &&
                 permissions(after_clear, s.guest_base) == "unmapped",
             "cleanup total incl prefixo");
    // Colisão injetada dentro da BSS: nunca destruir a página preexistente.
    uint64_t blocked =
        original_plans[0].guest_base +
        ((m.header_zero_fill_begin + p.page_size - 1) & ~(p.page_size - 1));
    void *guard = mmap(reinterpret_cast<void *>(blocked), p.page_size,
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | 0x100000, -1, 0);
    expect(guard != MAP_FAILED && reinterpret_cast<uintptr_t>(guard) == blocked,
           "admissao pagina de colisao");
    memset(guard, 0xd3, p.page_size);
    bool incorrectly_complete = space.map_all();
    expect(!incorrectly_complete &&
               space.results()[0].error_code == "IMAGE_RESERVATION",
           "colisao detectada no modulo esperado");
    expect(static_cast<uint8_t *>(guard)[0] == 0xd3 &&
               static_cast<uint8_t *>(guard)[p.page_size - 1] == 0xd3,
           "pagina preservada");
    for (size_t i = 1; i < space.modules().size(); ++i)
      expect(space.image(i) != nullptr, "subconjunto independente preservado");
    space.clear();
    expect(static_cast<uint8_t *>(guard)[0] == 0xd3,
           "cleanup nao libera mapa alheio");
    munmap(guard, p.page_size);
    expect(space.map_all(), "remapeamento seis modulos apos cleanup");
    space.clear();
    expect(tp() == host_tp && x18() == host_x18,
           "TLS/X18 hospedeiros preservados");
    std::cout
        << "{\"schema\":\"ns4-map/11B1\",\"status\":\"PASS\",\"guest_base\":"
        << gb << ",\"linked\":false,\"guest_executed\":false,\"modules\":["
        << rows.str()
        << "],\"protection_failures_detected\":4,\"collision_preserved\":true,"
           "\"cleanup_remap_verified\":true,\"tls_x18_compared\":";
#if defined(__aarch64__)
    std::cout << "true";
#else
    std::cout << "false";
#endif
    std::cout << ",\"process_memory_bytes\":{\"before_parse\":"
              << initial_memory << ",\"after_parse\":" << parsed_memory
              << ",\"after_mapping\":" << mapped_memory
              << ",\"after_cleanup_and_remap\":" << process_memory() << "}}\n";
    return 0;
  } catch (const Error &e) {
    std::cerr << e.what() << '\n';
    return 2;
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
