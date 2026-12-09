#pragma once
#include <cstdint>
#include <optional>

namespace ns4::nce {
// Mantém o SP inicial e o recorte histórico de 64 KiB; amplia para baixo.
// Apenas a execução rtld-native usa o tamanho NPDM. Não é KProcess::Run.
struct MainStackGeometry {
  static constexpr uint64_t snapshot_size=0x10000, snapshot_sp=0x8000;
  uint64_t base=0,size=0,snapshot_base=0,initial_sp=0;
  bool contains(uint64_t address,uint64_t bytes) const noexcept {
    return bytes && address>=base && bytes<=size && address-base<=size-bytes;
  }
};
inline std::optional<MainStackGeometry> main_stack_geometry(uint64_t gb,uint64_t size) noexcept {
  constexpr uint64_t limit=1ull<<39,offset=0x2f0000000ull,page=4096;
  if(gb%page || gb>=limit-offset-MainStackGeometry::snapshot_size-page ||
     size<MainStackGeometry::snapshot_size || size>0x4000000 || size%page)return {};
  const auto snapshot=gb+offset,top=snapshot+MainStackGeometry::snapshot_size;
  if(size>top-page)return {};
  return MainStackGeometry{top-size,size,snapshot,snapshot+MainStackGeometry::snapshot_sp};
}
} // namespace ns4::nce
