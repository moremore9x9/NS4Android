#pragma once

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace ns4::nce {

// Identidades das seções A140 verificadas no END. As janelas adjacentes
// podem conter outros programas e variam independentemente deste par.
struct MaxwellUiShader {
  std::array<std::size_t,2> section_bytes;
  std::array<std::string_view,2> maxwell_sha256;
  std::array<std::string_view,2> spirv_sha256;
  std::string_view layout;
  bool dynamic_cbuf;
  bool arrays=false;
  std::array<uint32_t,2> texture_words{8,0};
  uint32_t fragment_cb_size=0;
  uint32_t vertex_cb_size=20;
  uint32_t vertex_cb2_span=0x60;
  uint32_t active_vertex_mask=0x33;
  uint32_t vertex_cb2_uscaled_stride=0;
};

inline constexpr MaxwellUiShader indexed_loading_shader{
  {720,208},
  {"41e22d5c3525b50ee83eb1d9fe741aae3b8e58513d5cb7d420a478619c43c497",
   "7b71627a554d6ccc486051ab35f27b1f2664f8dc0fadb7c09b47519f5b3ba69a"},
  {"5eaf1968e2c3ce97aefc13316b40ece472bb8fe6f0e5d5207d8d8814153da9b0",
   "fcc13ad7606c9926feb7e737f786a8fb07a56395b62ebc3ab3a42ec5a8d4ad34"},
  "s8-a0_31e00000_o0-a1_11400001_o4",true,false,{8,0},0,20,0x60,0xff};
inline constexpr MaxwellUiShader indexed_float_shader{
  {464,336},
  {"fcf5c49fdd912b888fc24ab64a338efd004bf850d7e2526bc7d360e33b38d621",
   "dac5702b3e6a3527f8c19930421359d699b6c406b90baa475a8ae735d42cf8cd"},
  {"0c0f56c8f0126fa321ec0ca1ff0038a8cfa6c430b124aee07a01c1de3c1cbada",
   "b2ef396f499c3bc3c26c84391fbab20583df3f491da14b377540d5e1fd58e0d0"},
  "s16-a0_38800000_o0-a1_38800001_o8",false};

inline constexpr MaxwellUiShader indexed_help_shader{
  {336,208},
  {"1c0c7c9d75056b061f36a91a4b7621ad97f4e7495f0a04ab9ddc7e549da8afeb",
   "81bb8a6c8cace1df9606637d9263630384163eb43ba9f95afc9cdb5e4e67138d"},
  {"d9e01aa71847489131771b4b3e4e3ddabf913881b5ff3850b35f2f4bf46784f0",
   "0f6f7e1c078d3b4c304e889c60f5e2e1449f4ce7581b0668a29d72c8407cf22e"},
  "s16-a0_38800000_o0-a1_38800001_o8",false};
inline constexpr MaxwellUiShader indexed_packed_shader{
  {464,208},
  {"f7249af84e6f17571f59f9c68c44aec38abc9a77fbc0d68a0aeecd75455f430d",
   "7b71627a554d6ccc486051ab35f27b1f2664f8dc0fadb7c09b47519f5b3ba69a"},
  {"855ee38be40837511e1ce084877a01637768a19cdceed453f5410d2e2b48a8b6",
   "fcc13ad7606c9926feb7e737f786a8fb07a56395b62ebc3ab3a42ec5a8d4ad34"},
  "s8-a0_31e00000_o0-a1_11400001_o4",false,false,{8,0},0,20,0x60,0xff};

// O VertexB usa o primeiro byte USCALED (0..255) de location 2.
// Para os oito loads de c[2], o fim exclusivo máximo é 32*255+64.
// Não usa CBUF1. O FS e o sampler são os mesmos do perfil de ajuda.
inline constexpr MaxwellUiShader indexed_scaled_shader{
  {464,208},
  {"13572c8c333d77bc1284a6d5b4bc29a8ad89de94a5c49b876889506788478a11",
   indexed_help_shader.maxwell_sha256[1]},
  {"3e83875280b9a03e8c96972dcf32d3be6c37ab95da03892ca21e04fef93577bf",
   indexed_help_shader.spirv_sha256[1]},
  "s20-a0_38800000_o0-a1_38800001_o8-a2_29400002_o16",false,false,{8,0},0,0,32*255+64,0xfff};

inline constexpr MaxwellUiShader indexed_packed_matrix_shader{
  {656,336},
  {"a53fa87233f05c5972767314a0edf70a27e98dffc621b051ea41fd5aec5ff3db",
   "6b0df1ded02acd24fb68f1180fd6a98132fbccda3f0d8d1dd6818bcfd36c6926"},
  {"5b9797f7acca7fe005037242d0006fa3ad07e92910239671c4f256a2c817d803",
   "1b3666d4b80d6e351dbab6e0ecd37e6e0c0fbdaf2ee0414837f0cc385bf0dc3a"},
  "s8-a0_31e00000_o0-a1_11400001_o4",false,false,{8,0},0,0,0x80,0xff};

// O VertexB lê posição e UV float2, cor RGBA8 e c[2] até 0x5f.
inline constexpr MaxwellUiShader indexed_position_color_uv_shader{
  {464,272},
  {"42a666e0b5e128e7608cc6523131a77db1e1115d2ca54d5a71858e9cc2c9c4f2",
   "17b19a72c2158f223d5ac51bf4f5a57f3a1e974fcc534fb2802d132b21ef161e"},
  {"e09360d1a8eab20c7af09465318f4ef9091b2d4ac5aca2caa3dbf665bbef7200",
   "a770965b06010fbe4673e871fb696d2262588230168effb6aa5fcb3ce9660689"},
  "s20-a0_38800000_o0-a1_11400001_o8-a2_38800002_o12",false,false,{8,0},0,0,0x60,0x3f3};

inline constexpr MaxwellUiShader ui_filter_shader{
  {848,656},
  {"2217584564d2f64e6c4aded3ad8433fcf80e42651f51c99a90ed7f9003343e43",
   "2b780a2bb5c26b00d2f3ae4f1a17f0b797c79affbbecc5529f8f3a6df33bb2b3"},
  {"e8af96d4056f518a770bbfcf46adf1d1e7047fc09761ffe197f91a06891ebf3a",
   "90d14109d9a58a756be31f4601df80ace80ea0c31cce6764ced2154a15c888e8"},
  "s8-a0_31e00000_o0-a1_29400001_o4",false,true,{12,0},0x48,20,0x60,0xff};
inline constexpr MaxwellUiShader ui_composite_shader{
  {848,784},
  {"2217584564d2f64e6c4aded3ad8433fcf80e42651f51c99a90ed7f9003343e43",
   "4ae12cf4c7f649f103f917832bafae6812d5c9fa596b4d4bf1d8323e1466ba8a"},
  {"e8af96d4056f518a770bbfcf46adf1d1e7047fc09761ffe197f91a06891ebf3a",
   "140576ddb61e7858ab751e12c12cb96ea3841dda4e844cfcfc4a6ed6fe56994b"},
  "s8-a0_31e00000_o0-a1_29400001_o4",false,true,{28,20},0x88,20,0x60,0xff};

inline constexpr MaxwellUiShader ui_texture_shader{
  {848,400},
  {"2217584564d2f64e6c4aded3ad8433fcf80e42651f51c99a90ed7f9003343e43",
   "ba0f805b045e39de7efd41ee660e4d5b1b666bfac1f5bd29278ab8b441d15f4e"},
  {"e8af96d4056f518a770bbfcf46adf1d1e7047fc09761ffe197f91a06891ebf3a",
   "2d44bb8f93ffedb108a74cf05683ac121b2070b44b2ca68f8f0b8edb565559cd"},
  "s8-a0_31e00000_o0-a1_29400001_o4",false,true,{8,0},0,20,0x60,0xff};

// Os 16 loads de c[2] começam em 64*location1.x+32.
inline constexpr MaxwellUiShader ui_row_transform_shader{
  {656,208},
  {"924af15ab294e77c6a7dd208564ee2842be39704f463dada54fdabcf5f8385a5",
   indexed_help_shader.maxwell_sha256[1]},
  {"3f5011af18a4deb5f98c8d11da5d23df6525844ed13895dffa5b34bc383212f9",
   indexed_help_shader.spirv_sha256[1]},
  "s8-a0_31e00000_o0-a1_29400001_o4",false,true,{8,0},0,0,96,0xff,64};

// Este VertexB transforma dois pares de UV e usa 32 floats por seletor.
inline constexpr MaxwellUiShader ui_dual_row_transform_shader{
  {1104,400},
  {"b32afc158ea005bb573823597b75ee529b58aebe3d4a8c1838aa1a1025b47d91",
   "cbfc4e234e3db2e3e10e4c1c08d8d45eaba3cd362fa751a4c081a5c8dfa913b6"},
  {"c946da06f58927ad13f0fe43ab98c6af829fe350ae18463aa0ba8bb6c07d1cc2",
   "4554ede26d6ea7dd00c5ff8e78430b755ee0104dbada2b211d0b596c612e97cd"},
  "s8-a0_31e00000_o0-a1_29400001_o4",false,true,{8,12},0,0,160,0xff,128};

inline bool ui_array_cb2_range(const MaxwellUiShader &shader,std::span<const uint8_t> vertices,
                              uint32_t first,uint32_t count,size_t cb_size) {
  constexpr size_t stride=8;
  if(!shader.arrays || cb_size>0x10000 || cb_size%4 ||
     uint64_t(first)+count>vertices.size()/stride)return false;
  for(size_t i=first;i<size_t(first)+count;++i) {
    const auto *vertex=vertices.data()+i*stride;
    if(shader.vertex_cb2_uscaled_stride) {
      if(uint64_t(vertex[4])*shader.vertex_cb2_uscaled_stride+shader.vertex_cb2_span>cb_size)
        return false;
    } else {
      const auto raw=uint16_t(uint16_t(vertex[0])|(uint16_t(vertex[1])<<8));
      const auto index=std::bit_cast<int16_t>(raw);
      if(index<0 || uint64_t(index)*96+144>cb_size)return false;
    }
  }
  return count!=0;
}

#include "nce/maxwell_ui_atlas2_local.inc"
// New actual atlas programs; program bounds authenticated by strict Ryubing.
inline constexpr MaxwellUiShader indexed_atlas2_shader{
  {976,512},
  {"793568458cd1ee7e272f04e985e205f53b36c425d2729618459c85a5fcc606ea",
   "0c6dc87a7b71ecc790f436cada731ceb1564b9c6eb47bfaec267f29c793667ec"},
  atlas2_normalized_ids,
  "s8-a0_31e00000_o0-a1_11400001_o4",true,false,{8,0},0,28,0x60,0xff};
inline constexpr std::array ui_shaders{
  &indexed_help_shader,&indexed_float_shader,&indexed_packed_shader,&indexed_loading_shader,&indexed_scaled_shader,
  &indexed_packed_matrix_shader,&indexed_position_color_uv_shader,
  &ui_texture_shader,&ui_filter_shader,&ui_composite_shader,&ui_row_transform_shader,
  &ui_dual_row_transform_shader,&indexed_atlas2_shader};

inline constexpr const MaxwellUiShader *find_ui_shader(std::string_view vs,std::string_view fs) {
  for(const auto *shader:ui_shaders)
    if(vs==shader->maxwell_sha256[0] && fs==shader->maxwell_sha256[1])return shader;
  return nullptr;
}

} // namespace ns4::nce
