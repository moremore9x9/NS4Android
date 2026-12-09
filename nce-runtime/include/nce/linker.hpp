#pragma once
#include "address_space.hpp"
#include <functional>
#include <optional>
namespace ns4::nce {
struct SymbolResolution {
  uint64_t address = 0;
  std::optional<size_t> provider;
  size_t symbol_index = 0;
  std::string rule;
};
struct LinkIssue {
  size_t module = 0, relocation = 0;
  std::string code, diagnostic;
};
struct RelocationWrite {
  size_t module = 0, relocation = 0;
  uint64_t before = 0, value = 0;
  SymbolResolution resolution;
};
class LinkPlan {
  friend class Linker;
  ModuleAddressSpace *space_;
  std::vector<RelocationWrite> writes_;
  std::vector<LinkIssue> issues_;
  bool committed_ = false, selected_ = false;
  uint64_t generation_;
  explicit LinkPlan(ModuleAddressSpace &s, bool selected)
      : space_(&s), selected_(selected), generation_(s.generation()) {}

public:
  LinkPlan(LinkPlan &&) = default;
  LinkPlan(const LinkPlan &) = delete;
  const auto &writes() const { return writes_; }
  const auto &issues() const { return issues_; }
  bool selected() const { return selected_; }
  void apply();
  void verify() const;
  std::function<void()> verifier() const;
  bool committed_for(const MappedImage &) const;
};
class Linker {
  ModuleAddressSpace &space_;
  struct Definition {
    size_t module, symbol;
  };
  std::map<std::string, std::vector<Definition>> exports_;
  RelocationWrite prepare(size_t module, size_t relocation) const;

public:
  explicit Linker(ModuleAddressSpace &);
  SymbolResolution resolve(size_t module, size_t symbol) const;
  LinkPlan plan_all() const;
  // Índices de registros originais, jamais relocações sintéticas fornecidas
  // pelo chamador.
  LinkPlan plan_selected(const std::vector<std::pair<size_t, size_t>> &) const;
};
} // namespace ns4::nce
