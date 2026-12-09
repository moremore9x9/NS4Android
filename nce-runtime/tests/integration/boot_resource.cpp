// Reuso de helpers do harness anterior; nenhum outro caminho guest é invocado.
#define main previous_link_test_main
#include "link_modules.cpp"
#undef main
namespace {
struct Boundary {
  uint64_t pc;
  uint32_t word;
};
#if defined(__aarch64__)
[[maybe_unused]] bool checkpoint(void *data, Engine &e, Context &,
                                 const Site &s) {
  auto bound = *static_cast<Boundary *>(data);
  expect(s.kind == SiteKind::Checkpoint && s.pc == bound.pc &&
             s.original == bound.word,
         "evento unico no limite autenticado");
  expect(tp() == e.host_tls() && x18() == e.host_x18(),
         "host restaurado antes do callback");
  e.stop_checkpoint();
  return true;
}
#endif
bool writable(uint64_t address) {
  std::ifstream f("/proc/self/maps");
  std::string line;
  while (getline(f, line)) {
    unsigned long long lo, hi;
    char p[5]{};
    if (sscanf(line.c_str(), "%llx-%llx %4s", &lo, &hi, p) == 3 &&
        address >= lo && address < hi)
      return p[1] == 'w';
  }
  return false;
}
} // namespace
int main(int argc, char **argv) {
  std::string mode = argc > 3 ? argv[3] : "audit";
  try {
    struct rlimit z = {0, 0};
    expect(!setrlimit(RLIMIT_CORE, &z) && !prctl(PR_SET_DUMPABLE, 0),
           "dump privado desabilitado");
    expect(argc >= 4, "exefs manifest mode base");
    uint64_t gb = argc > 4 ? std::stoull(argv[4], nullptr, 0) : 0x7000000000ull;
    const std::string stage = argc > 5 ? argv[5] : "precall";
    expect(stage == "precall" || stage == "entry" || stage == "body", "etapa");
    [[maybe_unused]] const uint64_t stop = stage == "precall" ? 0x339b24
                                           : stage == "entry" ? 0x339ce0
                                                              : 0x339cf8;
    [[maybe_unused]] const uint32_t stopword = stage == "precall" ? 0x9407f687
                                               : stage == "entry" ? 0xd10103ff
                                                                  : 0x9407f62a;
    Arena arena(gb);
    std::ifstream f(argv[2]);
    std::vector<Module> modules;
    std::string name, hash, npdm;
    while (f >> name >> hash) {
      if (name == "@npdm") {
        npdm = hash;
        continue;
      }
      expect(name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") ==
                 std::string::npos,
             "nome");
      modules.push_back(
          load_nso(std::string(argv[1]) + "/" + name, hash, name));
    }
    auto meta = inspect_npdm(std::string(argv[1]) + "/main.npdm", npdm);
    expect(meta.program_id == 0x01006cf00cf60000ull, "TitleID");
    LayoutOptions options;
    options.guest_base = gb;
    options.module_offsets = {{"main", 0}, {"sdk", 0x4a000000}};
    ModuleAddressSpace space(std::move(modules), options);
    if (!space.map_all(false)) {
      for (const auto &result : space.results())
        if (result.status == "BLOCKED")
          throw Error(result.error_code, result.name, 0, result.diagnostic);
      throw Error("MAP_BLOCKED", "test", 0, "admissao falhou");
    }
    size_t si = 0;
    while (space.modules().at(si).name != "sdk")
      ++si;
    auto image = space.image(si);
    const auto &m = space.modules()[si];
    auto base = image->base();
    const uint32_t prefix[] = {0xd10303ff, 0xa90767fa, 0xa9085ff8, 0xa90957f6,
                               0xa90a4ff4, 0xa90b7bfd, 0x9102c3fd, 0xb0004808,
                               0xf9464908, 0xf9000100, 0xb0004800, 0xf9460800,
                               0xaa0103f6, 0x9407f687};
    const uint32_t plt[] = {0xb00037f0, 0xf9426e11, 0x91136210, 0xd61f0220};
    const uint32_t body[] = {0xd10103ff, 0xf9000bf5, 0xa9024ff4, 0xa9037bfd,
                             0x9100c3fd, 0xaa0003f3, 0x9407f62a};
    expect(!memcmp(image->at(0x537540, sizeof(plt)), plt, sizeof(plt)),
           "PLT original");
    expect(!memcmp(image->at(0x339ce0, sizeof(body)), body, sizeof(body)),
           "corpo original");
    if (mode == "bad-opcode") {
      uint32_t wrong = prefix[0] ^ 4;
      image->patch_text(0x339af0, &wrong, 4);
      expect(memcmp(image->at(0x339af0, 4), prefix, 4) != 0,
             "injecao alterou instrucao privada");
    }
    if (memcmp(image->at(0x339af0, sizeof(prefix)), prefix, sizeof(prefix)))
      throw Error("INSTRUCTION_AUTH", "sdk", 0x339af0, "prefixo diferente");
    auto ri = relocation_at(m, 0xc3ac90);
    auto &r = m.relocations[ri];
    auto &s = m.symbols[r.symbol];
    expect(r.type == 1025 && r.addend == 0 && s.section &&
               s.value == 0xccc500 && s.type == 1,
           "GLOB_DAT e objeto boot originais");
    auto oi = relocation_at(m, 0xc3ac10), ci = relocation_at(m, 0xc344d8);
    const auto &orx = m.relocations[oi];
    const auto &cr = m.relocations[ci];
    const auto &os = m.symbols[orx.symbol];
    const auto &cs = m.symbols[cr.symbol];
    expect(orx.type == 1025 && !orx.addend && os.section && os.type == 1 &&
               os.value == 0xccc018 && os.size == 1008,
           "storage autentico");
    expect(cr.type == 1026 && !cr.addend && cs.section && cs.type == 2 &&
               cs.value == 0x339ce0,
           "construtor autentico");
    expect(os.name == "_ZN2nn2os6detail26g_OsResourceManagerStorageE" &&
               cs.name == "_ZN2nn2os6detail17OsResourceManagerC2Ev",
           "identidades");
    Linker linker(space);
    auto plan = linker.plan_selected(
        mode == "missing" ? std::vector<std::pair<size_t, size_t>>{}
                          : std::vector<std::pair<size_t, size_t>>{
                                {si, ri}, {si, oi}, {si, ci}});
    plan.apply();
    plan.verify();
    uint64_t destination = word(image->at(r.offset, 8));
    expect(destination == base + s.value, "endereco efetivo ADRP/LDR");
    auto before = word(image->at(s.value, 8));
    expect(before == 0, "BSS boot original; sem escrita host");
    if (mode == "bad-relocation") {
      uint64_t wrong = destination + 8;
      memcpy(image->writable_data(r.offset, 8), &wrong, 8);
      plan.verify();
    }
    if (mode == "bad-constructor") {
      uint64_t wrong = base + cs.value + 4;
      memcpy(image->writable_data(cr.offset, 8), &wrong, 8);
      plan.verify();
    }
    if (mode == "bad-object") {
      uint64_t wrong = base + m.image_end + 4096;
      memcpy(image->writable_data(orx.offset, 8), &wrong, 8);
      plan.verify();
    }
    auto object = word(image->at(orx.offset, 8));
    expect(object == base + os.value &&
               word(image->at(cr.offset, 8)) == base + cs.value,
           "destinos resolvidos");
    expect(writable(object) && image->at(os.value, os.size), "this valido");
    for (size_t k = 0; k < os.size; ++k)
      expect(static_cast<const unsigned char *>(
                 image->at(os.value, os.size))[k] == 0,
             "objeto BSS original");
    auto argptr = reinterpret_cast<uintptr_t>(arena.base) + 0x1000;
    if (mode == "bad-pointer")
      argptr = 1;
    if (argptr < reinterpret_cast<uintptr_t>(arena.base) ||
        argptr + 16 > reinterpret_cast<uintptr_t>(arena.base) + 65536)
      throw Error("BOOT_ARGUMENT_POINTER", "test", argptr,
                  "X1 fixture fora da arena");
    if (mode == "protected")
      expect(!mprotect(reinterpret_cast<void *>(destination & ~uint64_t(4095)),
                       4096, PROT_READ),
             "proteger destino");
    if (!writable(destination))
      throw Error("BOOT_DESTINATION_PROTECTED", "sdk", s.value,
                  "destino nao RW");
    if (mode == "audit") {
      std::cout << "{\"status\":\"AUTHENTICATED\",\"symbol\":" << q(s.name)
                << ",\"symbol_index\":" << r.symbol
                << ",\"record\":" << r.record_offset << ",\"slot\":" << r.offset
                << ",\"destination\":" << s.value << "}\n";
      return 0;
    }
#if defined(__aarch64__)
    install_fatal_handlers();
    auto hosttp = tp(), hostx18 = x18();
    auto fp = host_fp();
    const auto &p = space.plan()[si];
    Engine engine(*image, plan, NcePool{p.pool_begin, size_t(p.pool_size)});
    if (mode == "bad-checkpoint") {
      engine.add_checkpoint(m.image_end + 4, 0);
      throw Error("FALSE_SUCCESS", "test", 0, "checkpoint aceito");
    }
    if (mode == "bad-range") {
      encode_branch(base + stop, base + m.image_end + 0x10000000);
      throw Error("FALSE_SUCCESS", "test", 0, "range aceito");
    }
    Boundary boundary{base + stop, stopword};
    engine.add_checkpoint(stop, stopword);
    for (size_t i = 0; i < space.modules().size(); ++i)
      if (i != si)
        space.image(i)->seal();
    engine.seal();
    Context c{};
    for (unsigned i = 0; i < 31; ++i)
      c.x[i] = 0xcafe000000000000ull + i;
    for (unsigned i = 0; i < 32; ++i)
      c.v[i] = {0x1122334455660000ull + i, 0x8877665544330000ull + i};
    c.x[0] = 0x20001;
    c.x[1] = argptr;
    c.x[18] = 0x1818181818181818ull;
    c.x[30] = engine.return_address();
    c.x[31] = reinterpret_cast<uintptr_t>(arena.base) + 0x8000;
    c.set_nzcv(0xa0000000);
    c.fpcr = 0x400000;
    c.fpsr = 0x08000001;
    c.tpidr = 0x1122334455667788;
    c.tpidrro = 0x8877665544332211;
    auto result = engine.execute(c, 0x339af0, checkpoint, &boundary);
    expect(result == RunStatus::Checkpoint && c.pc == base + stop &&
               engine.dispatch_count() == 1,
           "checkpoint, nao RET");
    expect(word(image->at(s.value, 8)) == 0x20001, "STR original gravou X0");
    expect(c.x[0] == object && c.x[22] == argptr, "argumentos e X22 original");
    if (stage != "precall")
      expect(c.x[30] == base + 0x339b28, "LR do BL original");
    if (stage == "body")
      expect(c.x[19] == object, "this capturado por original MOV");
    expect(tp() == hosttp && x18() == hostx18 && host_fp() == fp,
           "restauracao host");
    if (mode == "bad-context")
      c.x[18] ^= 1;
    if (c.x[18] != 0x1818181818181818ull)
      throw Error("CONTEXT_MISMATCH", "test", 0, "injecao detectada");
    engine.restore_checkpoints();
    uint32_t restored;
    memcpy(&restored, image->at(stop, 4), 4);
    expect(restored == stopword, "patch revertido RX");
    expect(!writable(base + stop), "texto RX apos reversao");
    try {
      engine.execute(c, 0x339af0, checkpoint, &boundary);
      throw Error("FALSE_SUCCESS", "test", 0, "Engine retirado reexecutou");
    } catch (const Error &e) {
      expect(e.code == "EXECUTION_CONTEXT", "reentrada apos reversao recusada");
    }
    std::cout << "{\"status\":\"CHECKPOINT\",\"base\":" << base
              << ",\"stage\":" << q(stage) << ",\"object\":" << object
              << ",\"constructor_slot\":" << word(image->at(cr.offset, 8))
              << ",\"stack\":" << reinterpret_cast<uintptr_t>(arena.base)
              << ",\"stop_pc\":" << c.pc << ",\"before\":" << before
              << ",\"after\":" << word(image->at(s.value, 8))
              << ",\"initial_lr\":" << engine.return_address()
              << ",\"lr\":" << c.x[30] << ",\"restored\":true,\"x\":[";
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
              << ",\"tpidrro\":" << c.tpidrro << ",\"global_page\":"
              << q(hexbytes(image->at(0xccc000, 4096), 4096))
              << ",\"arena\":" << q(hexbytes(arena.base, 65536)) << "}\n";
    return 0;
#else
    throw Error("NCE_REQUIRES_ARM64", "test", 0, "Android");
#endif
  } catch (const Error &e) {
    std::cerr << e.what() << '\n';
    if (mode != "execute" && mode != "audit") {
      std::cout << "{\"status\":\"REJECTED\",\"mode\":" << q(mode)
                << ",\"code\":" << q(e.code) << "}\n";
      return 0;
    }
    std::cerr << e.what() << '\n';
    return 2;
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 3;
  }
}
