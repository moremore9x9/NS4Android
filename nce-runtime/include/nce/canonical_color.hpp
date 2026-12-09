#pragma once
#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>
#include <optional>
#include <utility>

namespace ns4::nce {
// Metadados da view, pertencentes ao NvMapRecord (não ao canal ou a um VA global).
// Prova conservadora: apenas clear RGBA8 integral, no journal sem tags.
struct CanonicalColorView {
  uint64_t gpu_va=0, cpu_va=0, offset=0;
  uint32_t span=0,width=0,height=0,layout=0,kind=0;
  uint32_t producer_fence=0,producer_value=0;
  uint32_t map_id=0;
  std::string sha256{};
  bool operator==(const CanonicalColorView &) const = default;
};
inline bool canonical_ranges_overlap(uint64_t a,uint64_t as,uint64_t b,uint64_t bs) {
  return as && bs && (a>=b ? a-b<bs : b-a<as);
}
inline std::optional<uint32_t> canonical_color_span(uint32_t w,uint32_t h,uint32_t layout) {
  if(!w || !h || w>4096 || h>4096 || (layout&~0x70u) || (layout>>4)>5)return {};
  const uint64_t rows=8ull<<(layout>>4);
  const uint64_t span=((uint64_t(w)*4+63)&~63ull)*((h+rows-1)&~(rows-1));
  if(span>0x800000)return {};
  return uint32_t(span);
}
inline bool canonical_color_matches(const CanonicalColorView &v,uint64_t va,uint64_t cpu,
                                    uint64_t backing,uint32_t span,uint32_t w,uint32_t h,
                                    uint32_t layout,uint32_t kind) {
  return cpu>=backing && v.offset==cpu-backing && v.gpu_va==va && v.cpu_va==cpu &&
         v.span==span && v.width==w && v.height==h && v.layout==layout && v.kind==kind &&
         (kind==0xdb || kind==0xfe);
}
inline void invalidate_canonical_color(std::vector<CanonicalColorView> &views,uint64_t cpu,uint64_t size) {
  std::erase_if(views,[&](const auto &v){return canonical_ranges_overlap(v.cpu_va,v.span,cpu,size);});
}
inline void remember_canonical_color(std::vector<CanonicalColorView> &views,CanonicalColorView v) {
  invalidate_canonical_color(views,v.cpu_va,v.span);
  // Limite conservador de metadados, não de objetos/pixels. Evicção é fail-closed.
  if(views.size()>=8)views.erase(views.begin());
  views.push_back(std::move(v));
}
} // namespace ns4::nce
