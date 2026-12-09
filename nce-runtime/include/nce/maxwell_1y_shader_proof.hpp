#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <string_view>
namespace ns4::nce {
// Experimental translator certificates, generated locally from strict decoding
// against the authenticated historical SPIR-V. No certificate ships by default.
struct Maxwell1yCbRead { uint32_t offset, value; };
struct Maxwell1yStageProof {
  uint32_t prefix_bytes;
  std::string_view prefix_sha256;
  uint32_t read_count;
  std::array<Maxwell1yCbRead,64> reads;
};
struct Maxwell1yPairProof {
  uint32_t ordinal;
  std::array<std::string_view,2> canonical;
  std::array<Maxwell1yStageProof,2> stages;
};
#if __has_include("nce/maxwell_1y_proofs.local.inc")
#include "nce/maxwell_1y_proofs.local.inc"
#else
inline constexpr std::array<Maxwell1yPairProof,0> maxwell_1y_proofs{};
#endif
template<class Read> bool maxwell_1y_stage_proof_matches(const Maxwell1yStageProof &proof,
    uint64_t offset,uint64_t bound,std::string_view digest,Read read) {
  if(proof.prefix_bytes<80 || proof.prefix_bytes>4032 || proof.prefix_bytes%8 ||
     proof.prefix_bytes!=offset || proof.prefix_sha256!=digest || proof.read_count>proof.reads.size() || bound<16)return false;
  for(uint32_t i=0;i<proof.read_count;++i) {
    const auto &dep=proof.reads[i];
    if(dep.offset%4 || dep.offset>4092 || dep.offset>bound || bound-dep.offset<4 ||
       (i && dep.offset<=proof.reads[i-1].offset) || read(dep.offset)!=dep.value)return false;
  }
  return true;
}
} // namespace ns4::nce
