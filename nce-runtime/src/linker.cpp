// Linker conservador: não deduz ordem global Horizon nem inventa HLE.
#include "nce/linker.hpp"
#include <algorithm>
#include <cstring>
#include <set>
namespace ns4::nce {
namespace {
uint64_t add(uint64_t a, uint64_t b) {
  if (b > UINT64_MAX - a)
    throw Error("LINK_OVERFLOW", "linker", a, "soma");
  return a + b;
}
uint64_t with_addend(uint64_t s, int64_t a) {
  if (a >= 0)
    return add(s, uint64_t(a));
  uint64_t n = uint64_t(-(a + 1)) + 1;
  if (n > s)
    throw Error("LINK_UNDERFLOW", "linker", s, "addend negativo");
  return s - n;
}
uint64_t read64(const void *p) {
  auto b = static_cast<const uint8_t *>(p);
  uint64_t v = 0;
  for (unsigned i = 0; i < 8; ++i)
    v |= uint64_t(b[i]) << (8 * i);
  return v;
}
void write64(void *p, uint64_t v) {
  auto b = static_cast<uint8_t *>(p);
  for (unsigned i = 0; i < 8; ++i)
    b[i] = uint8_t(v >> (8 * i));
}
} // namespace
Linker::Linker(ModuleAddressSpace &s) : space_(s) {
  for (size_t i = 0; i < s.modules().size(); ++i) {
    if (!s.image(i))
      throw Error("LINK_MISSING_IMAGE", s.modules()[i].name, 0,
                  "mapear antes do linker");
    for (size_t j = 0; j < s.modules()[i].symbols.size(); ++j) {
      const auto &x = s.modules()[i].symbols[j];
      if (x.section && !x.name.empty() && (x.binding == 1 || x.binding == 2) &&
          (x.visibility == 0 || x.visibility == 3))
        exports_[x.name].push_back({i, j});
    }
  }
}
SymbolResolution Linker::resolve(size_t owner, size_t si) const {
  const auto &mods = space_.modules();
  const auto &m = mods.at(owner);
  if (si >= m.symbols.size())
    throw Error("LINK_SYMBOL_INDEX", m.name, si, "indice");
  const auto &s = m.symbols[si];
  if (s.binding > 2 || s.type > 2)
    throw Error("LINK_SYMBOL_KIND", m.name, si, "binding/type nao suportado",
                s.name);
  auto local = [&](size_t mi, size_t index, std::string rule) {
    const auto &def = mods[mi].symbols[index];
    if (def.binding > 2 || def.type > 2)
      throw Error("LINK_SYMBOL_KIND", mods[mi].name, index,
                  "tipo/binding fornecedor nao suportado", def.name);
    if (def.section == 0xfff1) {
      if (def.type == 2)
        throw Error("LINK_ABSOLUTE_CODE", mods[mi].name, index,
                    "funcao absoluta nao verificada", def.name);
      return SymbolResolution{def.value, mi, index, "SHN_ABS"};
    }
    if (def.section >= 0xff00 || def.value > mods[mi].image_end ||
        def.size > mods[mi].image_end - def.value)
      throw Error("LINK_DEFINITION_RANGE", mods[mi].name, index,
                  "secao/intervalo", def.name);
    if (def.type == 2) {
      const auto &t = mods[mi].segments[0];
      if (def.value < t.offset || def.value - t.offset >= t.bytes.size() ||
          def.value % 4)
        throw Error("LINK_FUNCTION_RANGE", mods[mi].name, index,
                    "fora de texto", def.name);
    }
    if (s.type && def.type && s.type != def.type)
      throw Error("LINK_TYPE_MISMATCH", m.name, si,
                  "tipo do import difere da definicao", s.name);
    return SymbolResolution{add(space_.plan()[mi].guest_base, def.value), mi,
                            index, std::move(rule)};
  };
  if (s.section && (s.binding == 0 || s.visibility != 0))
    return local(owner, si, "DEFINED_LOCAL_HIDDEN_PROTECTED");
  if (!s.section && s.visibility != 0)
    throw Error("LINK_UNDEFINED_VISIBILITY", m.name, si,
                "undefined nao default", s.name);
  if (!si && s.name.empty() && !s.section)
    return {0, {}, 0, "ELF_NULL_SYMBOL"};
  if (!s.section && !s.binding)
    throw Error("LINK_UNDEFINED_LOCAL", m.name, si, "local indefinido", s.name);
  // Fronteiras locais do linker: somente os quatro nomes e os tipos observados.
  auto boundary = [&]() -> std::optional<uint64_t> {
    if (s.section || s.binding != 2 || s.type != 0)
      return {};
    int64_t tag = 0, sz = 0;
    bool end = false;
    if (s.name == "__rel_dyn_start") {
      tag = 7;
      sz = 8;
    } else if (s.name == "__rel_dyn_end") {
      tag = 7;
      sz = 8;
      end = true;
    } else if (s.name == "__rel_plt_start") {
      tag = 23;
      sz = 2;
    } else if (s.name == "__rel_plt_end") {
      tag = 23;
      sz = 2;
      end = true;
    } else
      return {};
    auto at = m.dynamic_value(tag), n = m.dynamic_value(sz);
    if (!at || n % 24 || !m.initialized(at, n))
      throw Error("LINK_BOUNDARY_TABLE", m.name, at,
                  "RELA original ausente/invalida", s.name);
    if (exports_.count(s.name))
      throw Error("LINK_BOUNDARY_AMBIGUITY", m.name, si,
                  "definicao global colide com fronteira local", s.name);
    return add(space_.plan()[owner].guest_base, add(at, end ? n : 0));
  };
  if (auto v = boundary())
    return {*v, owner, si, "NSO_DYNAMIC_LINKER_BOUNDARY"};
  auto it = exports_.find(s.name);
  std::vector<Definition> strong, weak;
  if (it != exports_.end())
    for (auto d : it->second) {
      const auto &def = mods[d.module].symbols[d.symbol];
      (def.binding == 1 ? strong : weak).push_back(d);
    }
  const auto &candidates = strong.empty() ? weak : strong;
  if (candidates.empty()) {
    if (s.section)
      return local(owner, si, "SOLE_LOCAL_DEFINITION");
    if (s.binding == 2)
      return {0, {}, si, "UNDEFINED_WEAK_ZERO"};
    throw Error("LINK_UNRESOLVED_STRONG", m.name, si, "nenhum fornecedor",
                s.name);
  }
  if (candidates.size() != 1)
    throw Error("LINK_AMBIGUOUS_ORDER", m.name, si,
                "ordem global Horizon nao comprovada; candidatos=" +
                    std::to_string(candidates.size()),
                s.name);
  auto d = candidates.front();
  return local(d.module, d.symbol,
               strong.empty() ? "UNIQUE_WEAK_PROVIDER"
                              : "UNIQUE_STRONG_PROVIDER");
}
RelocationWrite Linker::prepare(size_t owner, size_t index) const {
  if (owner >= space_.modules().size())
    throw Error("LINK_MODULE_INDEX", "linker", owner, "indice");
  const auto &m = space_.modules().at(owner);
  if (index >= m.relocations.size())
    throw Error("LINK_RELOCATION_INDEX", m.name, index, "indice");
  const auto &r = m.relocations[index];
  if (r.type != 257 && r.type != 1025 && r.type != 1026 && r.type != 1027)
    throw Error("LINK_RELOCATION_TYPE", m.name, r.offset, "tipo nao suportado");
  if (r.offset % 8 || !m.writable_location(r.offset, 8))
    throw Error("LINK_DESTINATION", m.name, r.offset, "local de escrita");
  SymbolResolution resolution;
  uint64_t value;
  if (r.type == 1027) {
    if (r.symbol || r.addend < 0 || uint64_t(r.addend) > m.image_end)
      throw Error("LINK_RELATIVE_RANGE", m.name, r.offset, "B+A/indice");
    resolution = {space_.plan()[owner].guest_base, owner, 0,
                  "RELATIVE_B_PLUS_A"};
    value = with_addend(resolution.address, r.addend);
  } else {
    resolution = resolve(owner, r.symbol);
    if (r.type == 1026 && resolution.rule == "ELF_NULL_SYMBOL")
      throw Error("LINK_JUMP_SLOT_TYPE", m.name, r.offset,
                  "simbolo nulo nao define funcao");
    value = with_addend(resolution.address, r.addend);
    if (r.type == 1026 && resolution.provider &&
        resolution.rule != "NSO_DYNAMIC_LINKER_BOUNDARY") {
      const auto &target = space_.modules()[*resolution.provider].symbols.at(
          resolution.symbol_index);
      if (target.type != 2)
        throw Error("LINK_JUMP_SLOT_TYPE", m.name, r.offset,
                    "JUMP_SLOT exige funcao comprovada", target.name);
    }
  }
  // Preimage autenticada: o plano não pagina BSS apenas para ler zeros.
  auto original = m.read(r.offset, 8);
  return {owner, index, read64(original.data()), value, std::move(resolution)};
}
LinkPlan Linker::plan_all() const {
  std::vector<std::pair<size_t, size_t>> indices;
  for (size_t m = 0; m < space_.modules().size(); ++m)
    for (size_t r = 0; r < space_.modules()[m].relocations.size(); ++r)
      indices.emplace_back(m, r);
  auto plan = plan_selected(indices);
  plan.selected_ = false;
  return plan;
}
LinkPlan Linker::plan_selected(
    const std::vector<std::pair<size_t, size_t>> &indices) const {
  LinkPlan p(space_, true);
  std::set<std::pair<size_t, uint64_t>> destinations;
  for (auto [m, r] : indices) {
    try {
      auto w = prepare(m, r);
      const auto &rel = space_.modules()[m].relocations[r];
      if (!destinations.insert({m, rel.offset}).second)
        throw Error("LINK_DUPLICATE_WRITE", space_.modules()[m].name,
                    rel.offset, "destino repetido");
      p.writes_.push_back(std::move(w));
    } catch (const Error &e) {
      p.issues_.push_back({m, r, e.code, e.what()});
    }
  }
  return p;
}
void LinkPlan::apply() {
  if (space_->generation() != generation_)
    throw Error("LINK_STALE_SPACE", "linker", 0, "mapas recriados");
  if (committed_)
    throw Error("LINK_ALREADY_COMMITTED", "linker", 0, "nao repetir");
  if (!issues_.empty())
    throw Error("LINK_PLAN_BLOCKED", "linker", 0, issues_.front().diagnostic);
  if (writes_.empty())
    throw Error("LINK_EMPTY_PLAN", "linker", 0, "nada selecionado");
  std::vector<void *> pointers;
  pointers.reserve(writes_.size());
  // Nenhum byte escrito até validar todos os destinos, proteções e preimages.
  for (const auto &w : writes_) {
    auto image = space_->image(w.module);
    const auto &r = space_->modules()[w.module].relocations[w.relocation];
    if (!image || image->sealed())
      throw Error("LINK_IMAGE_STATE", "linker", r.offset,
                  "imagem ausente/selada");
    void *p = image->writable_data(r.offset, 8);
    if (read64(p) != w.before)
      throw Error("LINK_STALE_PLAN", "linker", r.offset, "preimage alterada");
    pointers.push_back(p);
  }
  for (size_t i = 0; i < writes_.size(); ++i)
    write64(pointers[i], writes_[i].value);
  for (size_t i = 0; i < writes_.size(); ++i)
    if (read64(pointers[i]) != writes_[i].value) {
      for (size_t k = 0; k < writes_.size(); ++k)
        write64(pointers[k], writes_[k].before);
      throw Error("LINK_READBACK", "linker", i, "rollback das escritas");
    }
  committed_ = true;
}
void LinkPlan::verify() const {
  if (space_->generation() != generation_)
    throw Error("LINK_STALE_SPACE", "linker", 0, "mapas recriados");
  if (!committed_)
    throw Error("LINK_NOT_COMMITTED", "linker", 0, "plano nao aplicado");
  for (const auto &w : writes_) {
    auto image = space_->image(w.module);
    const auto &r = space_->modules()[w.module].relocations[w.relocation];
    if (!image || read64(image->at(r.offset, 8)) != w.value)
      throw Error("LINK_READBACK", "linker", r.offset, "valor diverge");
  }
}
bool LinkPlan::committed_for(const MappedImage &image) const {
  if (!committed_ || space_->generation() != generation_)
    return false;
  for (const auto &w : writes_)
    if (space_->image(w.module) == &image)
      return true;
  return false;
}
std::function<void()> LinkPlan::verifier() const {
  verify();
  // Snapshot independente da vida do objeto plano; o address-space continua
  // dono.
  return [space = space_, generation = generation_, writes = writes_]() {
    if (space->generation() != generation)
      throw Error("LINK_STALE_SPACE", "linker", 0, "mapas recriados");
    for (const auto &w : writes) {
      auto image = space->image(w.module);
      const auto &r = space->modules()[w.module].relocations[w.relocation];
      if (!image || read64(image->at(r.offset, 8)) != w.value)
        throw Error("LINK_READBACK", "linker", r.offset,
                    "binding alterado antes de executar");
    }
  };
}
} // namespace ns4::nce
