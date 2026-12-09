#pragma once
#include "engine.hpp"
#include <array>
namespace ns4::nce {
// Estado fornecido pelo dono do processo; a política de entropia não é HLE.
struct ProcessEntropy {
  uint64_t owner = 0;
  std::array<uint64_t, 4> words{};
  bool initialized = false;
};
struct EntropyReply {
  uint32_t result;
  uint64_t value;
};
EntropyReply random_entropy(const ProcessEntropy &, uint64_t owner,
                            const Context &, const Site &);
void apply_entropy_reply(Context &, const Site &, EntropyReply);
void verify_entropy_resume(const Context &before, const Context &after,
                           const Site &, EntropyReply);
} // namespace ns4::nce
