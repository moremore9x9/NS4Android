#pragma once
#include "canonical_color.hpp"
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace ns4::nce {
// Mesmos campos do GraphicBuffer e da view de cor RGBA8 block-linear.
struct ViColorTarget {
  uint64_t cpu_va,span;
  uint32_t map_id,width,height,block_height_log2,pitch;
  uint64_t offset=0;
};
struct ViColorProof {
  uint64_t gpu_va;
  std::string_view sha256;
  const CanonicalColorView *historical=nullptr;
};
inline bool vi_color_digest_valid(std::string_view hash) {
  if(hash.size()!=64)return false;
  for(const char c:hash)
    if(!((c>='0' && c<='9') || (c>='a' && c<='f')))return false;
  return true;
}
// O último efeito sobreposto é decisivo: não procurar um produtor antigo
// atrás de uma escrita desconhecida, mesmo quando ela tem o mesmo digest.
template<class Writes>
const typename Writes::value_type *last_overlapping_gpu_write(const Writes &writes,
                                                               uint64_t cpu,uint64_t span) {
  for(auto it=writes.rbegin();it!=writes.rend();++it)
    if(canonical_ranges_overlap(it->dst.cpu_va,it->width,cpu,span))return &*it;
  return nullptr;
}
template<class Writes>
std::string_view vi_exact_journal_digest(const Writes &writes,uint64_t cpu,uint32_t size) {
  if(!size)return {};
  const auto *last=last_overlapping_gpu_write(writes,cpu,size);
  if(!last || !last->color_proof || last->dst.cpu_va!=cpu || last->width!=size ||
     last->surface_bytes.size()!=size || last->color_proof->cpu_va!=cpu ||
     last->color_proof->span!=size || !vi_color_digest_valid(last->color_proof->sha256))return {};
  return last->color_proof->sha256;
}
// Só a view RGBA8 tipada, produzida pelo executor real de cor, pode
// autorizar DECOMPRESS_SURFACE. Um DMA ou depth com a mesma extensão não pode.
template<class Write>
bool journal_color_matches(const Write &w,uint64_t va,uint64_t cpu,uint64_t backing,
                           uint32_t map,uint32_t span,uint32_t width,uint32_t height,
                           uint32_t layout,uint32_t kind) {
  return w.color_proof && w.dst.cpu_va==cpu && w.dst.map_id==map && w.dst.kind==kind &&
         w.width==span && w.surface_bytes.size()==span &&
         w.color_proof->map_id==map && canonical_color_span(width,height,layout)==span &&
         canonical_color_matches(*w.color_proof,va,cpu,backing,span,width,height,layout,kind) &&
         vi_color_digest_valid(w.color_proof->sha256);
}
// Promove somente o produtor final exato; o caller publica no candidato
// transacional, com a fence final do lote, nunca no estado vivo durante replay.
template<class Writes>
std::optional<CanonicalColorView> final_journal_color(const Writes &writes,
    const typename Writes::value_type &w,uint64_t backing,uint64_t size,
    uint32_t fence,uint32_t value,uint64_t output,uint64_t output_size) {
  if(!w.persist_color_proof || !w.color_proof || !backing)return {};
  auto v=*w.color_proof;
  if(v.cpu_va<backing || v.cpu_va-backing>=size || v.span>size-(v.cpu_va-backing) ||
     last_overlapping_gpu_write(writes,v.cpu_va,v.span)!=&w ||
     canonical_ranges_overlap(v.cpu_va,v.span,output,output_size) ||
     !journal_color_matches(w,v.gpu_va,v.cpu_va,backing,v.map_id,v.span,v.width,v.height,v.layout,v.kind))return {};
  v.producer_fence=fence;v.producer_value=value;
  return v;
}
// Reutiliza a última imagem completa do journal quando nenhuma escrita
// posterior toca a faixa. A imagem já inclui padding e efeitos anteriores.
// Se a última escrita sobreposta for parcial, o caller usa o overlay existente.
template<class Writes>
std::span<const uint8_t> vi_last_complete_surface(const Writes &writes,
                                                  uint64_t cpu,uint64_t size) {
  if(!size)return {};
  for(auto it=writes.rbegin();it!=writes.rend();++it) {
    const auto start=it->dst.cpu_va;
    const uint64_t length=it->width;
    if(!length || (start>=cpu ? start-cpu>=size : cpu-start>=length))continue;
    if(start<=cpu && cpu-start<=length && size<=length-(cpu-start) &&
       it->surface_bytes.size()==length)
      return std::span<const uint8_t>(it->surface_bytes).subspan(cpu-start,size);
    return {};
  }
  return {};
}
// A descompressão histórica verifica o backing ANTES dos métodos seguintes.
// Só pode fornecer uma prova de apresentação final se nenhum efeito do lote
// (inclusive a saída do ioctl) escrever sobre essa região.
template<class Writes>
bool vi_historical_unchanged(const CanonicalColorView &view,const Writes &writes,
                             uint64_t output=0,uint64_t output_size=0) {
  return view.span && !canonical_ranges_overlap(view.cpu_va,view.span,output,output_size) &&
         std::none_of(writes.begin(),writes.end(),[&](const auto &write){
           return canonical_ranges_overlap(view.cpu_va,view.span,write.dst.cpu_va,write.width);
         });
}
inline bool vi_historical_live(const CanonicalColorView &view,
                               const std::vector<CanonicalColorView> &current,
                               uint64_t backing,uint64_t size) {
  return backing && view.cpu_va>=backing && view.offset==view.cpu_va-backing &&
         view.offset<size && view.span && view.span<=size-view.offset &&
         std::find(current.begin(),current.end(),view)!=current.end();
}
// Um produtor somente pode ser publicado depois do commit do lote e da fence.
// O draw tem prioridade sobre o clear porque seu hash cobre o journal FINAL,
// inclusive um CLEAR_BUFFERS posterior. Preserva o caminho legado clear-only.
template<class Completion>
std::optional<ViColorProof> find_vi_color_producer(const Completion &completion,
                                                 const ViColorTarget &target,
                                                 uint32_t fence,uint32_t threshold) {
  // O syncpoint é um limiar, não uma identidade de fence final. O NVDRV
  // atual rejeita overflow e publica o lote inteiro de forma síncrona.
  // Limitar ao intervalo do ÚLTIMO lote evita aceitar fences antigas.
  // Preservar igualdade no caso legado de lote sem incremento.
  if(completion.fence_id!=fence || completion.fence_before>completion.fence_after ||
     threshold>completion.fence_after ||
     (threshold<=completion.fence_before && threshold!=completion.fence_after) ||
     !target.width || !target.height || !target.span || target.block_height_log2>5 ||
     ((uint64_t(target.width)*4+63)&~63ull)!=target.pitch)return std::nullopt;
  const auto matches=[&](const auto &surface) {
    return surface.map_id==target.map_id && surface.cpu_va==target.cpu_va &&
           surface.span==target.span && surface.width==target.width &&
           surface.height==target.height && !(surface.layout&~0x70u) &&
           (surface.layout>>4)==target.block_height_log2;
  };
  for(auto it=completion.draws.rbegin();it!=completion.draws.rend();++it) {
    if(!matches(*it))continue;
    if(!vi_color_digest_valid(it->canonical_final_hash))return std::nullopt;
    return ViColorProof{it->gpu_va,it->canonical_final_hash};
  }
  for(auto it=completion.color_clears.rbegin();it!=completion.color_clears.rend();++it) {
    if(!matches(*it))continue;
    if(it->format!=0xd5 || !vi_color_digest_valid(it->expected_hash))return std::nullopt;
    return ViColorProof{it->gpu_va,it->expected_hash};
  }
  // Não buscar metadados arbitrários do NvMap: só provas de descompressão
  // promovidas pelo journal do lote concluído, sem escritas sobrepostas.
  for(auto it=completion.presentation_decompressions.rbegin();it!=completion.presentation_decompressions.rend();++it) {
    if(!matches(*it) || it->offset!=target.offset)continue;
    if(!it->gpu_va || (it->kind!=0xdb && it->kind!=0xfe) ||
       canonical_color_span(it->width,it->height,it->layout)!=it->span ||
       !vi_color_digest_valid(it->sha256))return std::nullopt;
    return ViColorProof{it->gpu_va,it->sha256,&*it};
  }
  return std::nullopt;
}
} // namespace ns4::nce
