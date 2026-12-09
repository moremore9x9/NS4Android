#pragma once
// Cache local e verificável de SPIR-V traduzido. Não contém shaders do jogo.
#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <span>
#include <string>
#include <vector>

namespace ns4::nce {
struct VulkanVertexAttribute {
  uint32_t location=0, maxwell_format=0, offset=0;
  bool operator==(const VulkanVertexAttribute &) const = default;
};
struct ShaderPairKey {
  std::array<std::string,2> maxwell_sha256{};
  std::string vertex_layout;
};
struct ShaderPairSpirv {
  std::vector<uint32_t> vertex, fragment;
};
using ShaderBytesSha256=std::function<std::string(std::span<const uint8_t>)>;

// Chave estável: layout efetivo, independente dos endereços GPU/CPU e do ASLR.
std::string vertex_layout_tag(uint32_t stride,std::span<const VulkanVertexAttribute> attributes);
// Exige catálogo com hashes dos 2 SPIR-V, verifica os bytes e o estágio real dos módulos.
ShaderPairSpirv load_shader_pair_cache(const std::filesystem::path &directory,
                                       const ShaderPairKey &key,
                                       const ShaderBytesSha256 &sha256);
} // namespace ns4::nce
