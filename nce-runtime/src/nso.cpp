// Parser limitado e mapeamento privado; nenhum NSO é incorporado ao executável.
#include "nce/nso.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <sys/mman.h>
#include <unistd.h>
#if defined(__ANDROID__) && defined(__aarch64__)
#include <arm_neon.h>
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

namespace ns4::nce {
namespace {
#include "sha256_internal.inc"
uint64_t add(uint64_t a, uint64_t b) {
  if (b > UINT64_MAX - a)
    throw std::overflow_error("overflow de intervalo");
  return a + b;
}
bool range(uint64_t at, uint64_t n, uint64_t end) {
  return at <= end && n <= end - at;
}
uint64_t signed_add(uint64_t a, int64_t b) {
  if (b >= 0)
    return add(a, uint64_t(b));
  uint64_t n = uint64_t(-(b + 1)) + 1;
  if (n > a)
    throw std::overflow_error("addend negativo fora do intervalo");
  return a - n;
}
uint64_t align(uint64_t n, size_t page) {
  return add(n, page - 1) & ~uint64_t(page - 1);
}
uint64_t le(const uint8_t *p, size_t n) {
  uint64_t v = 0;
  for (size_t i = 0; i < n; ++i)
    v |= uint64_t(p[i]) << (i * 8);
  return v;
}
uint64_t rd(const std::vector<uint8_t> &b, uint64_t at, size_t n) {
  if (!range(at, n, b.size()))
    throw std::runtime_error("leitura truncada");
  return le(b.data() + at, n);
}
std::string hex(uint64_t v) {
  std::ostringstream s;
  s << "0x" << std::hex << v;
  return s.str();
}
uint64_t number(const Module &m, uint64_t at, size_t n) {
  auto b = m.read(at, n);
  return le(b.data(), n);
}
void store(uint8_t *p, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i)
    p[i] = uint8_t(value >> (i * 8));
}
std::string classify(const Symbol &s) {
  if (s.name == "__rel_dyn_start" || s.name == "__rel_dyn_end" ||
      s.name == "__rel_plt_start" || s.name == "__rel_plt_end")
    return "LINKER_BOUNDARY_PENDING_EXPLICIT_POLICY";
  if (s.section == 0xfff1)
    return "SHN_ABS_PENDING_EXPLICIT_POLICY";
  if (s.section == 0xfff2)
    return "SHN_COMMON_UNSUPPORTED";
  if (s.name == "__nnDetailNintendoSdkRuntimeObjectFile")
    return "RUNTIME_SPECIAL_SYMBOL_PENDING";
  if (s.name == "malloc" || s.name == "free" || s.name == "calloc" ||
      s.name == "realloc" || s.name == "aligned_alloc")
    return "PROCESS_ALLOCATOR_IMPORT_CANDIDATE";
  if (s.name == "nnMain" || s.name == "nninitStartup")
    return "APPLICATION_ENTRY_IMPORT_CANDIDATE";
  if (s.name == "nnosGetDefaultUserExceptionStackForApplication")
    return "SDK_EXCEPTION_STACK_IMPORT_CANDIDATE";
  return s.type == 2 ? "UNRESOLVED_FUNCTION"
                     : "UNRESOLVED_SYMBOL_TYPE_OR_PROVIDER";
}
} // namespace
Error::Error(std::string c, std::string m, uint64_t at, std::string d,
             std::string sym, uint32_t t)
    : std::runtime_error(c + " module=" + m + " offset=" + hex(at) +
                         " symbol=" + (sym.empty() ? "<none>" : sym) +
                         " type=" + std::to_string(t) +
                         " signature=unknown context=" + d),
      code(std::move(c)), module(std::move(m)), symbol(std::move(sym)),
      offset(at), relocation_type(t) {}
std::string sha256_bytes(std::span<const uint8_t> b) {
  unsigned char hash[32];
  android_sha256(b.data(), b.size(), hash);
  std::ostringstream s;
  for (auto v : hash)
    s << std::hex << std::setw(2) << std::setfill('0') << unsigned(v);
  return s.str();
}

// Adaptado de runtime/src/nce/nso.cpp P4G3b4ce9e/P5Rc1ac911 (MIT).
// Copyright(c)2026 BelmanteGu e Brandon. Licença integral em
// THIRD_PARTY_NOTICES. Mantém o algoritmo real; bounds usam subtração para não
// estourar size_t.
bool lz4_block_decompress(const uint8_t *in, size_t in_size, uint8_t *out,
                          size_t out_size) {
  size_t ip = 0, op = 0;
  while (ip < in_size) {
    const uint8_t token = in[ip++];
    size_t lit = token >> 4;
    if (lit == 15) {
      uint8_t b;
      do {
        if (ip >= in_size)
          return false;
        b = in[ip++];
        if (b > SIZE_MAX - lit)
          return false;
        lit += b;
      } while (b == 255);
    }
    if (lit > in_size - ip || lit > out_size - op)
      return false;
    if (lit)
      std::memcpy(out + op, in + ip, lit);
    ip += lit;
    op += lit;
    if (ip == in_size)
      break;
    if (in_size - ip < 2)
      return false;
    size_t offset = size_t(in[ip]) | size_t(in[ip + 1]) << 8;
    ip += 2;
    if (!offset || offset > op)
      return false;
    size_t n = token & 15;
    if (n == 15) {
      uint8_t b;
      do {
        if (ip >= in_size)
          return false;
        b = in[ip++];
        if (b > SIZE_MAX - n)
          return false;
        n += b;
      } while (b == 255);
    }
    if (n > SIZE_MAX - 4)
      return false;
    n += 4;
    if (n > out_size - op)
      return false;
    for (size_t k = 0; k < n; ++k, ++op)
      out[op] = out[op - offset];
  }
  return op == out_size;
}
uint64_t Module::dynamic_value(int64_t tag, uint64_t fallback) const {
  for (auto d : dynamic)
    if (d.tag == tag)
      return d.value;
  return fallback;
}
bool Module::initialized(uint64_t off, uint64_t n) const {
  for (const auto &s : segments)
    if (off >= s.offset && range(off - s.offset, n, s.bytes.size()))
      return true;
  return false;
}
bool Module::writable_location(uint64_t off, uint64_t n) const {
  for (unsigned i = 1; i < 3; ++i) {
    const auto &s = segments[i];
    if (off >= s.offset && range(off - s.offset, n, s.bytes.size()))
      return true;
  }
  return off >= header_zero_fill_begin && range(off, n, header_zero_fill_end);
}
std::vector<uint8_t> Module::read(uint64_t off, uint64_t n) const {
  if (n > 64 * 1024 * 1024 || !range(off, n, image_end))
    throw Error("NSO_BOUNDS", name, off, "read");
  for (const auto &s : segments)
    if (off >= s.offset && range(off - s.offset, n, s.bytes.size()))
      return {s.bytes.begin() + (off - s.offset),
              s.bytes.begin() + (off - s.offset + n)};
  if (off >= header_zero_fill_begin && range(off, n, header_zero_fill_end))
    return std::vector<uint8_t>(size_t(n), 0);
  throw Error("NSO_UNMAPPED_LOGICAL_RANGE", name, off,
              "read atraves de gap ou segmentos");
}
Module parse_nso(const std::vector<uint8_t> &raw, const std::string &name,
                 const std::string &expected) {
  Module m;
  m.name = name;
  m.sha256 = sha256_bytes(raw);
  auto fail = [&](const std::string &code, uint64_t at,
                  const std::string &what) {
    throw Error(code, name, at, what);
  };
  if (!expected.empty() && m.sha256 != expected)
    fail("VARIANT_SHA_MISMATCH", 0, m.sha256);
  if (raw.size() < 256 || std::memcmp(raw.data(), "NSO0", 4))
    fail("NSO_HEADER", 0, "magic/tamanho");
  // NSO0 é little-endian. A versão suportada é explicitamente zero.
  if (rd(raw, 4, 4) != 0)
    fail("NSO_VERSION", 4, "versao nao suportada");
  uint32_t flags = rd(raw, 12, 4);
  m.nso_flags = flags;
  if (flags & ~0x3fu)
    fail("NSO_FLAGS", 12, "flags desconhecidas");
  std::copy(raw.begin() + 0x40, raw.begin() + 0x60, m.build_id.begin());
  uint64_t initialized_total = 0;
  for (unsigned i = 0; i < 3; ++i) {
    uint64_t at = 0x10 + i * 16, file = rd(raw, at, 4),
             off = rd(raw, at + 4, 4), n = rd(raw, at + 8, 4),
             compressed = rd(raw, 0x60 + i * 4, 4);
    if (!n || n > 64 * 1024 * 1024 ||
        initialized_total > 64 * 1024 * 1024 - n || off > uint64_t(1) << 32 ||
        !range(off, n, uint64_t(1) << 32))
      fail("NSO_SEGMENT_SIZE", at, "limite inicializado64MiB/VA32relative");
    initialized_total += n;
    auto &s = m.segments[i];
    s.offset = off;
    s.file_offset = file;
    s.compressed = (flags & (1u << i)) != 0;
    s.stored_size = s.compressed ? compressed : n;
    s.permissions = i == 0 ? 5 : i == 1 ? 1 : 3;
    s.bytes.resize(size_t(n));
    if (flags & (1u << i)) {
      if (!compressed || !range(file, compressed, raw.size()))
        fail("NSO_SEGMENT_FILE_BOUNDS", file, "LZ4truncado");
      if (!lz4_block_decompress(raw.data() + file, size_t(compressed),
                                s.bytes.data(), s.bytes.size()))
        fail("NSO_LZ4", file, "bloco invalido/tamanho final");
    } else {
      if (!range(file, n, raw.size()))
        fail("NSO_SEGMENT_FILE_BOUNDS", file, "segmento raw truncado");
      std::copy(raw.begin() + file, raw.begin() + file + n, s.bytes.begin());
    }
    if (flags & (1u << (3 + i))) {
      std::ostringstream digest;
      for (unsigned j = 0; j < 32; ++j)
        digest << std::hex << std::setw(2) << std::setfill('0')
               << unsigned(raw[0xa0 + i * 32 + j]);
      if (sha256_bytes(s.bytes) != digest.str())
        fail("NSO_SEGMENT_HASH", at, "SHA256 segmento descomprimido");
      s.hash_verified = true;
    }
  }
  for (unsigned i = 0; i < 3; ++i)
    for (unsigned j = i + 1; j < 3; ++j) {
      const auto &a = m.segments[i];
      const auto &b = m.segments[j];
      if (a.offset < add(b.offset, b.bytes.size()) &&
          b.offset < add(a.offset, a.bytes.size()))
        fail("NSO_SEGMENT_OVERLAP", b.offset, "intervalos originais");
    }
  const auto &data = m.segments[2];
  m.header_zero_fill_begin = add(data.offset, data.bytes.size());
  m.header_zero_fill_end = add(m.header_zero_fill_begin, rd(raw, 0x3c, 4));
  m.image_end = m.header_zero_fill_end;
  for (const auto &s : m.segments)
    m.image_end = std::max(m.image_end, add(s.offset, s.bytes.size()));
  for (unsigned i = 0; i < 2; ++i) {
    const auto &s = m.segments[i];
    if (m.header_zero_fill_begin < add(s.offset, s.bytes.size()) &&
        s.offset < m.header_zero_fill_end)
      fail("NSO_BSS_SEGMENT_OVERLAP", s.offset,
           "zero-fill invade segmento inicializado");
  }
  if (!m.initialized(4, 4))
    fail("NSO_MOD0", 4, "ponteiro ausente");
  m.mod0 = number(m, 4, 4);
  if (!m.initialized(m.mod0, 0x1c) ||
      m.read(m.mod0, 4) != std::vector<uint8_t>({'M', 'O', 'D', '0'}))
    fail("NSO_MOD0", m.mod0, "magic/range");
  auto relative = [&](uint64_t at) {
    return signed_add(m.mod0, int32_t(number(m, at, 4)));
  };
  uint64_t dyn = relative(m.mod0 + 4);
  m.mod0_bss_begin = relative(m.mod0 + 8);
  m.mod0_bss_end = relative(m.mod0 + 12);
  if (m.mod0_bss_end < m.mod0_bss_begin ||
      m.mod0_bss_begin < m.header_zero_fill_begin ||
      m.mod0_bss_end > m.header_zero_fill_end)
    fail("NSO_BSS_MOD0", m.mod0, "intervalo distinto invalido");
  std::set<int64_t> singleton;
  bool terminated = false;
  for (unsigned i = 0; i < 4096; ++i) {
    uint64_t at = add(dyn, uint64_t(i) * 16);
    if (!m.initialized(at, 16))
      fail("NSO_DYNAMIC_BOUNDS", at, "sem DT_NULL inicializado");
    int64_t tag = int64_t(number(m, at, 8));
    uint64_t value = number(m, at + 8, 8);
    if (!tag) {
      terminated = true;
      break;
    }
    if (tag != 1 && !singleton.insert(tag).second)
      fail("NSO_DUPLICATE_DYNAMIC", at, "tag singular duplicada");
    m.dynamic.push_back({tag, value});
  }
  if (!terminated)
    fail("NSO_DYNAMIC_LIMIT", dyn, "mais4096entries");
  for (int64_t tag : {17, 18, 19, 35, 36, 37})
    if (m.dynamic_value(tag))
      fail("NSO_UNSUPPORTED_RELOCATION_ENCODING", dyn,
           "REL/RELR nao suportado nesta fatia");
  uint64_t symtab = m.dynamic_value(6), strtab = m.dynamic_value(5),
           strsz = m.dynamic_value(10), syment = m.dynamic_value(11, 24);
  if (!symtab || !strtab || !strsz || syment != 24 ||
      !m.initialized(strtab, strsz))
    fail("NSO_SYMBOL_TABLE", symtab, "SYMTAB/STRTAB/STRSZ/SYMENT");
  auto strings = m.read(strtab, strsz);
  auto str = [&](uint64_t offset) {
    if (offset >= strsz)
      fail("NSO_STRING_BOUNDS", offset, "nome fora STRSZ");
    auto begin = strings.begin() + offset;
    auto end = std::find(begin, strings.end(), 0);
    if (end == strings.end())
      fail("NSO_STRING_NUL", offset, "nome sem NUL");
    return std::string(begin, end);
  };
  uint64_t count = 0, hash = m.dynamic_value(4);
  if (hash) {
    if (!m.initialized(hash, 8))
      fail("NSO_HASH", hash, "HASHheader");
    uint64_t buckets = number(m, hash, 4);
    count = number(m, hash + 4, 4);
    if (!buckets || count > 1000000 ||
        !m.initialized(hash, add(8, 4 * add(buckets, count))))
      fail("NSO_HASH", hash, "SysV HASHbounds");
  } else
    fail("NSO_SYMBOL_COUNT_UNPROVEN", symtab,
         "GNU_HASH-only requer decoder proprio; nao deduzir count da distancia "
         "ate STRTAB");
  if (!count || count > 1000000 || !m.initialized(symtab, count * 24))
    fail("NSO_SYMBOL_BOUNDS", symtab, "count/syment");
  for (uint64_t i = 0; i < count; ++i) {
    uint64_t at = symtab + i * 24;
    Symbol s;
    uint8_t info = number(m, at + 4, 1);
    s.name = str(number(m, at, 4));
    s.binding = info >> 4;
    s.type = info & 15;
    s.visibility = number(m, at + 5, 1) & 3;
    s.section = number(m, at + 6, 2);
    s.value = number(m, at + 8, 8);
    s.size = number(m, at + 16, 8);
    if (s.section && s.section < 0xff00 && !range(s.value, s.size, m.image_end))
      fail("NSO_SYMBOL_VALUE", at, "simbolo definido fora imagem");
    m.symbols.push_back(std::move(s));
  }
  std::set<uint64_t> records;
  std::map<uint64_t, Relocation> locations;
  auto relas = [&](int64_t address_tag, int64_t size_tag) {
    uint64_t start = m.dynamic_value(address_tag),
             bytes = m.dynamic_value(size_tag);
    if (!start && !bytes)
      return;
    if (!start || bytes % 24 || m.dynamic_value(9, 24) != 24 ||
        !m.initialized(start, bytes))
      fail("NSO_RELA_TABLE", start, "RELA range/ent");
    if (address_tag == 23 && m.dynamic_value(20, 7) != 7)
      fail("NSO_PLTREL", start, "PLT nao RELA");
    for (uint64_t a = start; a < start + bytes; a += 24) {
      if (!records.insert(a).second)
        continue;
      uint64_t info = number(m, a + 8, 8);
      Relocation r{a, number(m, a, 8), uint32_t(info), uint32_t(info >> 32),
                   int64_t(number(m, a + 16, 8))};
      if (r.type != 257 && r.type != 1025 && r.type != 1026 && r.type != 1027)
        fail("NSO_RELOCATION_TYPE", a,
             "tipo nao suportado=" + std::to_string(r.type));
      if (r.symbol >= m.symbols.size() || (r.type == 1027 && r.symbol))
        fail("NSO_RELOCATION_SYMBOL", a, "indice relativo/symbol");
      if (r.offset % 8 || !m.writable_location(r.offset, 8))
        fail("NSO_RELOCATION_DESTINATION", r.offset,
             "destino nao ro/data/BSS ou desalinhado");
      auto old = locations.find(r.offset);
      if (old != locations.end() &&
          (old->second.type != r.type || old->second.symbol != r.symbol ||
           old->second.addend != r.addend))
        fail("NSO_CONFLICTING_RELOCATION", r.offset, "records divergentes");
      if (old != locations.end())
        fail("NSO_DUPLICATE_RELOCATION", r.offset,
             "records distintos para mesmo destino");
      locations.emplace(r.offset, r);
      m.relocations.push_back(r);
    }
  };
  relas(7, 8);
  relas(23, 2);
  m.dt_init = m.dynamic_value(12);
  m.dt_fini = m.dynamic_value(13);
  auto code_target = [&](uint64_t target, uint64_t where) {
    const auto &t = m.segments[0];
    if (target && ((target & 3) || target < t.offset ||
                   !range(target - t.offset, 4, t.bytes.size())))
      fail("NSO_INITIALIZER_CODE", where, "entry fora texto executavel");
  };
  code_target(m.dt_init, dyn);
  code_target(m.dt_fini, dyn);
  auto array = [&](int64_t tag, int64_t sizetag, std::vector<uint64_t> &out) {
    uint64_t a = m.dynamic_value(tag), n = m.dynamic_value(sizetag);
    if (!a && !n)
      return;
    if (!a || n % 8 || !m.initialized(a, n))
      fail("NSO_INIT_ARRAY", a, "array range/tamanho");
    for (uint64_t at = a; at < a + n; at += 8) {
      auto r = locations.find(at);
      uint64_t target = number(m, at, 8);
      if (r != locations.end()) {
        if (r->second.type != 1027)
          fail("NSO_INIT_ARRAY_RELOCATION", at,
               "initializer simbolico requer linker futuro");
        target = signed_add(0, r->second.addend);
      }
      code_target(target, at);
      out.push_back(target);
    }
  };
  array(25, 27, m.init_array);
  array(26, 28, m.fini_array);
  for (auto d : m.dynamic)
    if (d.tag == 1)
      m.dependencies.push_back(str(d.value));
  return m;
}
Module load_nso(const std::string &path, const std::string &expected,
                const std::string &name) {
  std::ifstream f(path, std::ios::binary | std::ios::ate);
  if (!f)
    throw Error("NSO_OPEN", name, 0, path);
  auto size = f.tellg();
  if (size < 256 || uint64_t(size) > 64 * 1024 * 1024)
    throw Error("NSO_FILE_SIZE", name, 0, path);
  std::vector<uint8_t> b(size_t(size), uint8_t{});
  f.seekg(0);
  if (!f.read(reinterpret_cast<char *>(b.data()), b.size()))
    throw Error("NSO_READ", name, 0, path);
  auto m = parse_nso(b, name, expected);
  m.path = path;
  return m;
}

MappedImage::MappedImage(const Module &m, uintptr_t requested, size_t extra)
    : MappedImage(m, MappingOptions{requested, 0, extra}) {}
MappedImage::MappedImage(const Module &m, const MappingOptions &options)
    : module_(&m) {
  long p = sysconf(_SC_PAGESIZE);
  if (p <= 0 || (uint64_t(p) & (uint64_t(p) - 1)))
    throw Error("HOST_PAGE_SIZE", m.name, 0, "sysconf");
  page_ = size_t(p);
  uint64_t initialized = 0;
  for (size_t i = 0; i < m.segments.size(); ++i) {
    const auto &s = m.segments[i];
    if (s.bytes.empty() || !range(s.offset, s.bytes.size(), m.image_end) ||
        s.permissions != (i == 0   ? 5u
                          : i == 1 ? 1u
                                   : 3u))
      throw Error("IMAGE_METADATA", m.name, s.offset,
                  "segmento/permissao fora da imagem");
    initialized = add(initialized, s.bytes.size());
  }
  if (initialized > 64 * 1024 * 1024 ||
      m.header_zero_fill_begin !=
          add(m.segments[2].offset, m.segments[2].bytes.size()) ||
      m.header_zero_fill_end < m.header_zero_fill_begin ||
      m.header_zero_fill_end > m.image_end)
    throw Error("IMAGE_METADATA", m.name, 0,
                "zero-fill/bytes inicializados invalidos");
  const uint64_t prefix = align(options.prefix_size, page_);
  span_ = add(align(m.image_end, page_), align(options.suffix_size, page_));
  reservation_size_ = add(prefix, span_);
  if (!span_ || reservation_size_ > uint64_t(8) * 1024 * 1024 * 1024)
    throw Error("IMAGE_VA_LIMIT", m.name, 0,
                "reserva limitada8GiB; sem toque BSS");
  int flags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
  const auto requested = options.requested_base;
  if (requested) {
    if (requested % page_ || requested < prefix)
      throw Error("IMAGE_ALIGNMENT", m.name, requested, "base/prefixo");
    add(requested, span_);
    flags |= MAP_FIXED_NOREPLACE;
  }
  uintptr_t wanted = requested ? requested - prefix : 0;
  void *memory = mmap(reinterpret_cast<void *>(wanted),
                      size_t(reservation_size_), PROT_NONE, flags, -1, 0);
  if (memory == MAP_FAILED || (requested && uintptr_t(memory) != wanted)) {
    int saved = errno;
    if (memory != MAP_FAILED)
      munmap(memory, size_t(reservation_size_));
    throw Error("IMAGE_RESERVATION", m.name, requested,
                "NOREPLACE/exactaddress errno=" + std::to_string(saved));
  }
  reservation_ = static_cast<uint8_t *>(memory);
  base_ = reservation_ + prefix;
  try {
    std::map<uint64_t, unsigned> page_modes;
    for (const auto &s : m.segments)
      for (uint64_t at = s.offset & ~uint64_t(page_ - 1);
           at < align(add(s.offset, s.bytes.size()), page_); at += page_) {
        auto old = page_modes.emplace(at, s.permissions);
        if (!old.second && old.first->second != s.permissions)
          throw Error("SEGMENT_PAGE_PERMISSION_CONFLICT", m.name, at,
                      "hostpage distinta das paginas NSO");
      }
    for (const auto &s : m.segments) {
      uint64_t begin = s.offset & ~uint64_t(page_ - 1),
               end = align(add(s.offset, s.bytes.size()), page_);
      if (mprotect(base_ + begin, end - begin, PROT_READ | PROT_WRITE))
        throw Error("IMAGE_COMMIT", m.name, begin, "segmento");
      std::memcpy(base_ + s.offset, s.bytes.data(), s.bytes.size());
    }
    if (m.header_zero_fill_end > m.header_zero_fill_begin) {
      uint64_t begin = m.header_zero_fill_begin & ~uint64_t(page_ - 1),
               end = align(m.header_zero_fill_end, page_);
      if (mprotect(base_ + begin, end - begin, PROT_READ | PROT_WRITE))
        throw Error("IMAGE_BSS_PROTECTION", m.name, begin, "demanda zero");
    }
  } catch (...) {
    munmap(reservation_, reservation_size_);
    reservation_ = nullptr;
    base_ = nullptr;
    throw;
  }
}
MappedImage::~MappedImage() {
  if (reservation_)
    munmap(reservation_, reservation_size_);
}
const void *MappedImage::at(uint64_t off, size_t n) const {
  if (!range(off, n, module_->image_end) ||
      (!module_->initialized(off, n) &&
       !(off >= module_->header_zero_fill_begin &&
         range(off, n, module_->header_zero_fill_end))))
    throw Error("IMAGE_ACCESS", module_->name, off, "area nao materializada");
  return base_ + off;
}
void *MappedImage::writable_data(uint64_t off, size_t n) {
  const auto &m=*module_;
  if(n && off<m.mod0_bss_end && off<=UINT64_MAX-n && off+n>m.mod0_bss_begin) {
    if(zero_guard_)throw Error("BSS_ZERO_GUARD","main",off,"escrita durante lease zero");
    bss_exposed_=true;
  }
  if (!module_->writable_location(off, n))
    throw Error("IMAGE_DATA_ACCESS", module_->name, off,
                "writefora ro/data/BSS");
  if (sealed_) {
    const auto &s = module_->segments[2];
    if (!(off >= s.offset && range(off, n, module_->header_zero_fill_end)))
      throw Error("IMAGE_READ_ONLY", module_->name, off, "ro sealed");
  }
  return const_cast<void *>(at(off, n));
}
void MappedImage::patch_text(uint64_t off, const void *data, size_t n) {
  const auto &s = module_->segments[0];
  if (sealed_ || off < s.offset || !range(off - s.offset, n, s.bytes.size()))
    throw Error("IMAGE_PATCH", module_->name, off,
                "patch fora texto ou apos seal");
  std::memcpy(base_ + off, data, n);
}
[[noreturn]] void MappedImage::reject_import(const DeferredImport &i,
                                             const std::string &context) const {
  throw Error("MISSING_IMPORT", module_->name, i.relocation.offset,
              context + " class=" + i.classification, i.name,
              i.relocation.type);
}
RelocationSummary MappedImage::apply_internal_relocations(bool allow) {
  if (sealed_)
    throw Error("IMAGE_RELOCATION_SEALED", module_->name, 0,
                "relocacao aposRX");
  RelocationSummary result;
  std::vector<std::pair<uint64_t, uint64_t>> pending;
  for (const auto &r : module_->relocations) {
    uint64_t target = 0;
    if (r.type == 1027)
      target = signed_add(0, r.addend);
    else {
      const auto &s = module_->symbols.at(r.symbol);
      if (!s.section || s.section >= 0xff00) {
        result.deferred.push_back({r, s.name, classify(s)});
        continue;
      }
      target = signed_add(s.value, r.addend);
    }
    if (target >= module_->image_end)
      throw Error("RELOCATION_TARGET_OUTSIDE_MODULE", module_->name, r.offset,
                  "target=" + hex(target));
    uint64_t value = add(base(), target);
    pending.push_back({r.offset, value});
    ++result.applied;
    ++result.counts[r.type == 257    ? 0
                    : r.type == 1027 ? 1
                    : r.type == 1025 ? 2
                                     : 3];
  }
  if (!allow && !result.deferred.empty())
    reject_import(result.deferred.front(),
                  "link da imagem privada antes de execucao");
  for (auto [off, value] : pending)
    store(static_cast<uint8_t *>(writable_data(off, 8)), value);
  return result;
}
void MappedImage::guard_pristine_mod0_bss() {
  const auto &m=*module_;
  auto begin=m.mod0_bss_begin,end=m.mod0_bss_end;
  if(sealed_ || bss_exposed_ || zero_guard_ || zero_consumed_ || !begin || begin>=end ||
      begin< m.header_zero_fill_begin || end>m.header_zero_fill_end || begin%page_ ||
      align(end,page_)>span_ || align(m.header_zero_fill_begin,page_)>begin)
    throw Error("BSS_NOT_PRISTINE",m.name,begin,"origem, limites ou histórico de escrita não comprovados");
  // mmap privado/anônimo do construtor; nenhuma cópia inicializada toca este range.
  if(mprotect(base_+begin,align(end,page_)-begin,PROT_READ))
    throw Error("BSS_ZERO_PROTECT",m.name,begin,"guard R");
  zero_guard_=true;
}
void MappedImage::consume_pristine_mod0_bss(uint64_t off,uint64_t length) {
  const auto &m=*module_;
  if(!sealed_ || !zero_guard_ || zero_consumed_ || bss_exposed_ ||
      off!=m.mod0_bss_begin || length!=m.mod0_bss_end-m.mod0_bss_begin)
    throw Error("BSS_ZERO_CONTRACT",m.name,off,"lease ou intervalo divergente");
  if(mprotect(base_+off,align(m.mod0_bss_end,page_)-off,PROT_READ|PROT_WRITE))
    throw Error("BSS_ZERO_PROTECT",m.name,off,"restore RW");
  zero_guard_=false;zero_consumed_=true;
}
uint64_t MappedImage::mod0_bss_resident_pages() const {
  auto begin=module_->mod0_bss_begin&~uint64_t(page_-1),end=align(module_->mod0_bss_end,page_);
  if(begin>=end || end>span_)throw Error("BSS_RESIDENCY_RANGE",module_->name,begin,"range inválido");
  std::vector<unsigned char> state((end-begin)/page_);
  if(mincore(base_+begin,end-begin,state.data()))throw Error("BSS_MINCORE",module_->name,begin,"diagnóstico indisponível");
  uint64_t count=0;for(auto b:state)count+=(b&1)!=0;return count;
}
void MappedImage::seal() {
  if (sealed_)
    throw Error("IMAGE_ALREADY_SEALED", module_->name, 0, "seal duplicado");
  for (const auto &s : module_->segments) {
    uint64_t begin = s.offset & ~uint64_t(page_ - 1),
             end = align(add(s.offset, s.bytes.size()), page_);
    if (mprotect(base_ + begin, end - begin, s.permissions))
      throw Error("IMAGE_PROTECTION", module_->name, begin, "mprotect");
    if (s.permissions & PROT_EXEC)
      __builtin___clear_cache(reinterpret_cast<char *>(base_ + begin),
                              reinterpret_cast<char *>(base_ + end));
  }
  sealed_ = true;
}
} // namespace ns4::nce
