// Contratos de parser/relocação; nunca executam ARM64 no host x86-64.
#include "nce/nso.hpp"
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <sys/mman.h>
#include <vector>
using namespace ns4::nce;
static unsigned passed = 0, failed = 0;
static void check(bool ok, const char *name) {
  if (ok)
    ++passed;
  else {
    ++failed;
    std::cerr << "FAIL " << name << '\n';
  }
}
static void put(std::vector<uint8_t> &b, size_t at, uint64_t value,
                unsigned size) {
  for (unsigned i = 0; i < size; ++i)
    b.at(at + i) = uint8_t(value >> (i * 8));
}
static std::vector<uint8_t> fixture() {
  std::vector<uint8_t> b(0x1100);
  std::memcpy(b.data(), "NSO0", 4);
  put(b, 0x10, 0x100, 4);
  put(b, 0x14, 0, 4);
  put(b, 0x18, 0x100, 4);
  put(b, 0x20, 0x200, 4);
  put(b, 0x24, 0x1000, 4);
  put(b, 0x28, 0xc00, 4);
  put(b, 0x30, 0xe00, 4);
  put(b, 0x34, 0x2000, 4);
  put(b, 0x38, 0x300, 4);
  put(b, 0x3c, 0x1000, 4);
  put(b, 0x104, 8, 4);
  std::memcpy(b.data() + 0x108, "MOD0", 4);
  put(b, 0x10c, 0x1000 - 8, 4);
  put(b, 0x110, 0x2300 - 8, 4);
  put(b, 0x114, 0x3300 - 8, 4);
  // Dados dinâmicos originais em ro+1000; symbol table, strings e RELA
  // distintas.
  auto dyn = [&](unsigned index, int64_t tag, uint64_t value) {
    put(b, 0x200 + index * 16, uint64_t(tag), 8);
    put(b, 0x208 + index * 16, value, 8);
  };
  dyn(0, 4, 0x1100);
  dyn(1, 6, 0x1200);
  dyn(2, 11, 24);
  dyn(3, 5, 0x1300);
  dyn(4, 10, 32);
  dyn(5, 7, 0x1400);
  dyn(6, 8, 48);
  dyn(7, 9, 24);
  dyn(8, 25, 0x2100);
  dyn(9, 27, 8);
  dyn(10, 0, 0);
  put(b, 0x300, 1, 4);
  put(b, 0x304, 2, 4);
  put(b, 0x318, 0, 4);
  put(b, 0x418, 1, 4);
  put(b, 0x41c, 0x11, 1);
  put(b, 0x41e, 1, 2);
  put(b, 0x420, 0x2010, 8);
  put(b, 0x428, 8, 8);
  std::memcpy(b.data() + 0x500, "\0local", 7);
  put(b, 0x600, 0x2000, 8);
  put(b, 0x608, 1027, 8);
  put(b, 0x610, 0x2010, 8);
  put(b, 0x618, 0x2008, 8);
  put(b, 0x620, (uint64_t(1) << 32) | 257, 8);
  put(b, 0x628, uint64_t(-8), 8);
  return b;
}
static void rejected(const char *name, const std::function<void()> &fn) {
  try {
    fn();
    check(false, name);
  } catch (const std::exception &) {
    check(true, name);
  }
}
int main(int argc, char **argv) {
  check(sha256_bytes({}) ==
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "SHA256vazio");
  constexpr uint8_t abc[]{'a', 'b', 'c'};
  check(sha256_bytes(abc) ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "SHA256abc");
  std::vector<uint8_t> hash_input(2822401);
  auto unaligned=std::span(hash_input).subspan(1);
  for(size_t i=0;i<unaligned.size();++i)unaligned[i]=uint8_t(i^(i>>8));
  const std::pair<size_t,std::string_view> hash_vectors[]={
      {55,"463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59"},
      {56,"da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562"},
      {63,"29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488"},
      {64,"fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108"},
      {65,"4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781"},
      {2822400,"0b2380a517bb22a2ecbc864a276c6754fa302a0e7fe00c14f7e6b4aec37bf3c5"}};
  for(const auto &[length,digest]:hash_vectors)
    check(sha256_bytes(unaligned.first(length))==digest,"SHA256 padding/alinhamento");
  uint8_t out[16]{};
  uint8_t literals[] = {0x30, 'a', 'b', 'c'};
  check(lz4_block_decompress(literals, 4, out, 3) &&
            !std::memcmp(out, "abc", 3),
        "LZ4literal");
  uint8_t overlap[] = {0x10, 'a', 1, 0};
  check(lz4_block_decompress(overlap, 4, out, 5) &&
            !std::memcmp(out, "aaaaa", 5),
        "LZ4overlap");
  uint8_t zero[] = {0, 0, 0};
  check(!lz4_block_decompress(zero, 3, out, 4), "LZ4offsetzero");
  check(!lz4_block_decompress(literals, 3, out, 3), "LZ4truncado");
  check(!lz4_block_decompress(literals, 4, out, 2), "LZ4saidaexcedida");
  auto b = fixture();
  auto m = parse_nso(b, "synthetic");
  check(m.symbols.size() == 2 && m.relocations.size() == 2, "metadatafixture");
  check(m.relocations[1].addend == -8, "addendassinado");
  check(m.header_zero_fill_begin == 0x2300 && m.header_zero_fill_end == 0x3300,
        "BSSdistinto");
  {
    MappedImage image(m);
    auto r = image.apply_internal_relocations();
    check(r.applied == 2 && r.deferred.empty(), "RELAinternas");
    uint64_t v = 0;
    std::memcpy(&v, image.at(0x2008, 8), 8);
    check(v == image.base() + 0x2008, "Smaisaddendnegativo");
    image.seal();
    rejected("patchaposRX", [&] { image.patch_text(0, literals, 4); });
    rejected("relocaposRX", [&] { image.apply_internal_relocations(); });
  }
  rejected("hashvariante", [&] { parse_nso(b, "synthetic", kSdkSha256); });
  auto bad = b;
  bad[0] = 0;
  rejected("magic", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 4, 0x01000000, 4);
  rejected("endianversao", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x10, UINT32_MAX, 4);
  rejected("segmentobounds", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x24, 0, 4);
  rejected("overlap", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x244, 0, 4); // Outra mutação explícita em SYMENT abaixo.
  bad = b;
  put(bad, 0x228, 0, 8);
  rejected("SYMENTzero", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x620, (uint64_t(99) << 32) | 257, 8);
  rejected("indiceRELA", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x608, UINT64_C(0x100000000) | 1027, 8);
  rejected("RELATIVEcomsimbolo", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x608, 9999, 8);
  rejected("tiporelocdesconhecido", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x600, 0, 8);
  rejected("relocemtexto", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x2a0, 36, 8);
  put(bad, 0x2a8, 8, 8);
  rejected("RELRrejeitado", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x208, 0, 8);
  rejected("semHASHnaoinferircount", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0xc, 8, 4);
  rejected("hashsegmentoinvalido", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x298, 1, 8);
  rejected("initarraytamanhodesalinhado", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x268, 47, 8);
  rejected("RELAtamanhofracionado", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x278, 16, 8);
  rejected("RELAENTerrado", [&] { parse_nso(bad); });
  bad = b;
  put(bad, 0x24, 0x2800, 4);
  try {
    parse_nso(bad);
    check(false, "BSSinvadeRO");
  } catch (const Error &e) {
    check(e.code == "NSO_BSS_SEGMENT_OVERLAP", "BSSinvadeRO");
  }
  bad = b;
  put(bad, 0x110, 0x2000 - 8, 4);
  try {
    parse_nso(bad);
    check(false, "MOD0BSSforaheader");
  } catch (const Error &e) {
    check(e.code == "NSO_BSS_MOD0", "MOD0BSSforaheader");
  }
  auto imported = m;
  imported.symbols[1].section = 0;
  imported.symbols[1].name = "fixture_missing_import";
  {
    MappedImage image(imported);
    try {
      image.apply_internal_relocations();
      check(false, "importausenteerro");
    } catch (const Error &e) {
      check(e.code == "MISSING_IMPORT" &&
                e.symbol == "fixture_missing_import" && e.offset == 0x2008,
            "importausenteerro");
    }
  }
  if (argc == 2) {
    auto sdk = load_nso(argv[1]);
    MappedImage image(sdk);
    auto r = image.apply_internal_relocations(true);
    check(sdk.relocations.size() == 31897 && r.applied == 31881 &&
              r.deferred.size() == 16,
          "SDKcontagens");
    check(r.counts == std::array<uint64_t, 4>{13574, 9376, 1118, 7813},
          "SDKtipos");
    check(sdk.init_array.size() == 107 && sdk.fini_array.size() == 2,
          "SDKarrays");
    image.seal();
    std::cout << "SDK sha=" << sdk.sha256 << " symbols=" << sdk.symbols.size()
              << " relocations=" << sdk.relocations.size()
              << " internal=" << r.applied << " deferred=" << r.deferred.size()
              << " image_end=" << sdk.image_end << '\n';
    for (const auto &d : r.deferred)
      std::cout << "DEFERRED offset=" << d.relocation.offset
                << " type=" << d.relocation.type << " symbol=" << d.name
                << " class=" << d.classification << '\n';
  }
  std::cout << "HOST_NSO_TESTS PASS=" << passed << " FAIL=" << failed << '\n';
  return failed ? 1 : 0;
}
