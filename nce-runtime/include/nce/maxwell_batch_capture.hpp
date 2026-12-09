#pragma once

#include "nce/ipc.hpp"

namespace ns4::nce {

inline constexpr size_t maxwell_batch_capture_limit = 160u * 1024u * 1024u;
inline constexpr size_t maxwell_batch_backing_limit = 1536u * 1024u * 1024u;
inline constexpr size_t maxwell_batch_page_bytes = 4096;

struct MaxwellCapturedRange {
  uint64_t cpu = 0;
  bool writable = false;
  std::span<uint8_t> bytes;
  std::shared_ptr<void> private_backing{};
  std::vector<uint8_t> known_pages{};
  // Prioridade transitória do collector; não altera o formato NS4GPUB2.
  std::vector<uint8_t> required_pages{};
  bool contains(uint64_t offset,uint64_t size) const noexcept {
    if(offset>bytes.size() || size>bytes.size()-offset || !size)return false;
    if(known_pages.empty())return true;
    const auto first=offset/maxwell_batch_page_bytes,last=(offset+size-1)/maxwell_batch_page_bytes;
    if(last>=known_pages.size())return false;
    return std::all_of(known_pages.begin()+first,known_pages.begin()+last+1,
        [](uint8_t known){return known!=0;});
  }
  bool require(uint64_t offset,uint64_t size) {
    if(!contains(offset,size))return false;
    const auto pages=(bytes.size()+maxwell_batch_page_bytes-1)/maxwell_batch_page_bytes;
    if(required_pages.empty())required_pages.assign(pages,0);
    if(required_pages.size()!=pages)return false;
    const auto first=offset/maxwell_batch_page_bytes,last=(offset+size-1)/maxwell_batch_page_bytes;
    std::fill(required_pages.begin()+first,required_pages.begin()+last+1,1);
    return true;
  }
};

struct MaxwellBatchCapture {
  uint32_t fd = 0, fence_id = 0, fence = 0;
  uint32_t explicit_increments = 0, driver_increments = 0;
  uint64_t zcull_va = 0;
  std::string stream_sha256;
  NvDeviceRecord space, nvmap;
  MaxwellChannel channel;
  std::span<uint8_t> entries;
  std::vector<MaxwellCapturedRange> ranges;
};

// As views apontam para o blob privado durante todo o replay.
MaxwellBatchCapture decode_maxwell_batch_capture(std::span<uint8_t> blob);
// O orçamento menor é útil para fixtures; nunca aumenta o teto do formato.
std::vector<uint8_t> encode_maxwell_batch_capture(const MaxwellBatchCapture &capture,
    size_t data_budget=maxwell_batch_capture_limit-8u*1024u*1024u);
// Descoberta sem execução GPU. Chamador deve estabilizar todo o backing;
// no collector a mesma guarda cobre esta etapa e a codificação.
struct MaxwellCapturePriorityReceipt {
  size_t pages=0;
  std::string frontier;
};
MaxwellCapturePriorityReceipt prioritize_maxwell_batch_capture(MaxwellBatchCapture &,
    VulkanDrawOutput (*execute)(const VulkanDrawInput &));
GuestGpuCompletion replay_maxwell_batch(
    const MaxwellBatchCapture &, VulkanDrawOutput (*execute)(const VulkanDrawInput &),
    void (*probe)(std::string_view,uint64_t,std::span<const uint8_t>) = nullptr,
    bool single_pass=false);

} // namespace ns4::nce
