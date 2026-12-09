// Contratos sintéticos separados do inventário e do mapeamento do título.
#include "nce/address_space.hpp"
#include <cstdio>
#include <cstring>
#include <functional>
#include <sys/mman.h>
#include <unistd.h>
using namespace ns4::nce;
namespace {
unsigned checks = 0;
void check(bool b) {
  ++checks;
  if (!b)
    throw std::runtime_error("layout assertion");
}
void rejects(const char *code, const std::function<void()> &fn) {
  try {
    fn();
  } catch (const Error &e) {
    check(e.code == code);
    return;
  }
  check(false);
}
Module fixture(std::string name = "synthetic", uint64_t bss = 0x100000) {
  Module m;
  m.name = std::move(name);
  for (unsigned i = 0; i < 3; ++i) {
    m.segments[i].offset = i * 4096;
    m.segments[i].permissions = i == 0 ? 5 : i == 1 ? 1 : 3;
    m.segments[i].bytes.assign(4096, 0xa0 + i);
  }
  m.header_zero_fill_begin = 0x3000;
  m.header_zero_fill_end = m.image_end = 0x3000 + bss;
  return m;
}
void put(std::vector<uint8_t> &b, size_t at, uint64_t n, unsigned count) {
  for (unsigned i = 0; i < count; ++i)
    b.at(at + i) = n >> (8 * i);
}
} // namespace
int main() {
  try {
    const size_t page = sysconf(_SC_PAGESIZE);
    std::vector<Module> modules;
    for (unsigned i = 0; i < 9; ++i)
      modules.push_back(fixture("module" + std::to_string(i)));
    LayoutOptions o;
    auto plan = plan_layout(modules, o, 4096);
    check(plan.size() == 9);
    for (size_t i = 1; i < plan.size(); ++i)
      check(plan[i].reservation_begin >= plan[i - 1].reservation_end);
    auto bad = o;
    bad.module_offsets = {{"module0", 0}, {"module1", 0}};
    rejects("LAYOUT_OVERLAP", [&] { plan_layout(modules, bad, 4096); });
    bad = o;
    bad.address_bits = 36;
    rejects("LAYOUT_ADDRESS_WIDTH", [&] { plan_layout(modules, bad, 4096); });
    bad = o;
    bad.guest_base = UINT64_MAX - 4095;
    rejects("LAYOUT_OVERFLOW", [&] { plan_layout(modules, bad, 4096); });
    bad = o;
    bad.reservation_limit = 0x1000;
    rejects("LAYOUT_BUDGET", [&] { plan_layout(modules, bad, 4096); });
    bad = o;
    bad.initialized_limit = 1;
    rejects("LAYOUT_BUDGET", [&] { plan_layout(modules, bad, 4096); });
    bad = o;
    bad.pool_size = 0x8000000;
    rejects("LAYOUT_BRANCH_RANGE", [&] { plan_layout(modules, bad, 4096); });
    // A volta é para PC+4: o extremo +128MiB continua proibido.
    bad.pool_size = 0x8000000 - 8192;
    rejects("LAYOUT_BRANCH_RANGE", [&] { plan_layout(modules, bad, 4096); });
    rejects("LAYOUT_PAGE_PERMISSIONS", [&] { plan_layout(modules, o, 16384); });
    rejects("LAYOUT_OPTIONS", [&] { plan_layout(modules, o, 8192); });
    auto altered = modules;
    altered[1].name = altered[0].name;
    rejects("LAYOUT_DUPLICATE", [&] { plan_layout(altered, o, 4096); });
    altered = modules;
    altered[0].image_end = 9ull << 30;
    rejects("LAYOUT_IMAGE_LIMIT", [&] { plan_layout(altered, o, 4096); });
    altered = modules;
    altered[0].segments[0].offset = altered[0].image_end;
    rejects("LAYOUT_METADATA", [&] { plan_layout(altered, o, 4096); });
    auto m = fixture();
    // Reserva aleatória sintética: valida ownership/prefixo sem depender de GB.
    {
      MappedImage image(m, MappingOptions{0, page * 2, page});
      check(image.base() == image.reservation_base() + 2 * page);
      check(image.reservation_size() == image.span() + 2 * page);
      check(!memcmp(image.at(0, 4096), m.segments[0].bytes.data(), 4096));
      auto p = image.reservation_base();
      rejects("IMAGE_RESERVATION", [&] {
        MappedImage collision(m, MappingOptions{image.base(), 2 * page, page});
      });
      check(image.reservation_base() == p &&
            static_cast<const uint8_t *>(image.at(0, 1))[0] == 0xa0);
      image.seal();
      rejects("IMAGE_PATCH", [&] {
        uint32_t w = 0;
        image.patch_text(0, &w, 4);
      });
    }
    m.image_end = 0x1000;
    rejects("IMAGE_METADATA", [&] { MappedImage invalid(m); });
    m = fixture();
    m.header_zero_fill_end = UINT64_MAX;
    rejects("IMAGE_METADATA", [&] { MappedImage invalid(m); });
    m = fixture();
    rejects("IMAGE_VA_LIMIT", [&] {
      MappedImage invalid(m, MappingOptions{0, 8ull << 30, page});
    });
    std::vector<uint8_t> raw(0x100);
    memcpy(raw.data(), "META", 4);
    raw[0xc] = 7;
    raw[0xe] = 44;
    put(raw, 0x1c, 0xa00000, 4);
    put(raw, 0x70, 0x80, 4);
    put(raw, 0x74, 0x80, 4);
    memcpy(raw.data() + 0x80, "ACI0", 4);
    put(raw, 0x90, 0x01006cf00cf60000, 8);
    put(raw, 0xb0, 0x40, 4);
    put(raw, 0xb4, 4, 4);
    put(raw, 0xc0, 0xffffffff, 4);
    auto meta = parse_npdm(raw, sha256_bytes(raw));
    check(meta.address_bits == 39 && meta.stack_size == 0xa00000 &&
          meta.priority == 44 && meta.kernel_capabilities.size() == 1);
    rejects("NPDM_SHA_MISMATCH", [&] { parse_npdm(raw, "incorrect"); });
    raw[0] = 0;
    rejects("NPDM_HEADER", [&] { parse_npdm(raw, sha256_bytes(raw)); });
    raw[0] = 'M';
    put(raw, 0xb4, 0x100, 4);
    rejects("NPDM_CAPABILITIES", [&] { parse_npdm(raw, sha256_bytes(raw)); });
    std::printf("LAYOUT_CONTRACTS PASS=%u\n", checks);
    return 0;
  } catch (const std::exception &e) {
    std::fprintf(stderr, "%s\n", e.what());
    return 1;
  }
}
