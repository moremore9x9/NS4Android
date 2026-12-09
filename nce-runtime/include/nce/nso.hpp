#pragma once
// NSO local privado: bytes inicializados separados da reserva virtual/BSS.
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace ns4::nce {
inline constexpr const char *kSdkSha256 =
    "8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1";
struct Error : std::runtime_error {
  std::string code, module, symbol;
  uint64_t offset;
  uint32_t relocation_type;
  Error(std::string code, std::string module, uint64_t offset,
        std::string detail, std::string symbol = {}, uint32_t type = 0);
};
struct Segment {
  uint64_t offset = 0;
  uint32_t permissions = 0;
  std::vector<uint8_t> bytes;
  uint64_t file_offset = 0, stored_size = 0;
  bool compressed = false, hash_verified = false;
};
struct Symbol {
  std::string name;
  uint64_t value = 0, size = 0;
  uint16_t section = 0;
  uint8_t type = 0, binding = 0, visibility = 0;
};
struct Relocation {
  uint64_t record_offset = 0, offset = 0;
  uint32_t type = 0, symbol = 0;
  int64_t addend = 0;
};
struct Dynamic {
  int64_t tag = 0;
  uint64_t value = 0;
};
struct DeferredImport {
  Relocation relocation;
  std::string name, classification;
};
struct RelocationSummary {
  uint64_t applied = 0;
  std::array<uint64_t, 4> counts{};
  std::vector<DeferredImport> deferred;
};
struct Module {
  std::string name, path, sha256;
  std::array<uint8_t, 32> build_id{};
  std::array<Segment, 3> segments;
  uint64_t header_zero_fill_begin = 0, header_zero_fill_end = 0, mod0 = 0,
           mod0_bss_begin = 0, mod0_bss_end = 0, image_end = 0, dt_init = 0,
           dt_fini = 0;
  std::vector<Dynamic> dynamic;
  std::vector<Symbol> symbols;
  std::vector<Relocation> relocations;
  std::vector<uint64_t> init_array, fini_array;
  std::vector<std::string> dependencies;
  uint32_t nso_flags = 0;
  uint64_t dynamic_value(int64_t tag, uint64_t fallback = 0) const;
  std::vector<uint8_t> read(uint64_t offset, uint64_t size) const;
  bool initialized(uint64_t offset, uint64_t size) const;
  bool writable_location(uint64_t offset, uint64_t size) const;
};
// Decoder real P4G/P5R adaptado; referências e licença constam no arquivo
// fonte.
bool lz4_block_decompress(const uint8_t *, size_t, uint8_t *, size_t);
std::string sha256_bytes(std::span<const uint8_t>);
Module parse_nso(const std::vector<uint8_t> &,
                 const std::string &module = "sdk",
                 const std::string &expected_hash = {});
Module load_nso(const std::string &path,
                const std::string &expected_hash = kSdkSha256,
                const std::string &module = "sdk");

// Reservas auxiliares pertencem à imagem; não mudam offsets originais do NSO.
struct MappingOptions {
  uintptr_t requested_base = 0;
  size_t prefix_size = 0, suffix_size = 0;
};

class MappedImage {
  const Module *module_ = nullptr;
  uint8_t *base_ = nullptr;
  uint64_t span_ = 0;
  size_t page_ = 0;
  bool sealed_ = false;
  bool bss_exposed_=false, zero_guard_=false, zero_consumed_=false;
  uint8_t *reservation_ = nullptr;
  uint64_t reservation_size_ = 0;

public:
  explicit MappedImage(const Module &, uintptr_t requested_base = 0,
                       size_t reserve_extra = 0);
  MappedImage(const Module &, const MappingOptions &);
  ~MappedImage();
  MappedImage(const MappedImage &) = delete;
  MappedImage &operator=(const MappedImage &) = delete;
  uintptr_t base() const { return reinterpret_cast<uintptr_t>(base_); }
  uint64_t span() const { return span_; }
  uintptr_t reservation_base() const {
    return reinterpret_cast<uintptr_t>(reservation_);
  }
  uint64_t reservation_size() const { return reservation_size_; }
  size_t page_size() const { return page_; }
  bool sealed() const { return sealed_; }
  const Module &module() const { return *module_; }
  // Externos permanecem pendentes somente quando a fixture opta explicitamente.
  RelocationSummary
  apply_internal_relocations(bool allow_deferred_fixture = false);
  void *writable_data(uint64_t offset, size_t size);
  const void *at(uint64_t offset, size_t size) const;
  void patch_text(uint64_t offset, const void *bytes, size_t size);
  void seal();
  // Lease única para BSS MOD0 fresca: proteção impede escritas até o consumo.
  void guard_pristine_mod0_bss();
  void consume_pristine_mod0_bss(uint64_t offset,uint64_t length);
  bool zero_guard_active() const {return zero_guard_;}
  uint64_t mod0_bss_resident_pages() const;
  [[noreturn]] void reject_import(const DeferredImport &,
                                  const std::string &context) const;
};
} // namespace ns4::nce
