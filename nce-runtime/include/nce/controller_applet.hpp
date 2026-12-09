#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>
namespace ns4::nce {
// Transporte por valor: o candidato IPC não altera blobs do estado publicado.
// ABI de libnx hid_la.h/libapplet.h (ISC); fila inspirada em P5R/P4G svc_am.cpp (MIT).
inline constexpr std::size_t kControllerStorageLimit=4096;
struct ControllerAppletArgs {
  uint32_t version=0,mode=0,styles=0,hold=0;
  uint8_t min_players=0,max_players=0,single=0;
};
inline uint32_t controller_word(std::span<const uint8_t> b,std::size_t off) {
  return uint32_t(b[off]) | (uint32_t(b[off+1])<<8) | (uint32_t(b[off+2])<<16) | (uint32_t(b[off+3])<<24);
}
struct ControllerAppletState {
  std::vector<std::vector<uint8_t>> inputs{};
  bool completed=false,output_pending=false,started=false,live_armed=false;
  std::array<uint8_t,12> output{};
  bool push(std::span<const uint8_t> data) {
    if(started || completed || inputs.size()>=3 || data.empty() || data.size()>kControllerStorageLimit)return false;
    inputs.emplace_back(data.begin(),data.end());return true;
  }
  std::optional<ControllerAppletArgs> arguments() const {
    if(inputs.size()!=3)return {};
    const auto &common=inputs[0], &priv=inputs[1], &arg=inputs[2];
    if(common.size()!=0x20 || controller_word(common,0)!=1 || controller_word(common,4)!=0x20 ||
       priv.size()!=0x14 || controller_word(priv,0)!=0x14 || controller_word(priv,4)!=arg.size())return {};
    const auto version=controller_word(common,8);
    const std::size_t players=(version==3 || version==4 || version==5)?4:(version==7 || version==8)?8:0;
    if(!players || arg.size()!=8+players*(4+0x81) || priv[10]>1 || priv[11]!=0 ||
       arg[0]>players || !arg[1] || arg[1]>players || arg[0]>arg[1])return {};
    return ControllerAppletArgs{version,priv[10],controller_word(priv,12),controller_word(priv,16),arg[0],arg[1],uint8_t(arg[5]!=0)};
  }
  bool begin_live() {
    const auto a=arguments();
    if(started || completed || !a || a->mode || !(a->styles&1) || a->min_players>1 || !a->max_players)return false;
    started=true;return true;
  }
  // Caller proves a current FullKey player 1 and an explicit fresh action.
  bool finish_live(bool selected) {
    if(!started || completed || !live_armed)return false;
    output=selected?std::array<uint8_t,12>{1,0,0,0,0,0,0,0,0,0,0,0}:
                    std::array<uint8_t,12>{0,0,0,0,0xff,0xff,0xff,0xff,2,0,0,0};
    completed=true;output_pending=true;return true;
  }
  // Perfil de teste explicitamente autorizado: cancelamento, não seleção.
  // Resultado 2 (Cancel); nenhum jogador; ID inválido. Nunca sinalizar sucesso HID.
  bool cancel_headless() {
    if(started || completed || !arguments())return false;
    output={0,0,0,0,0xff,0xff,0xff,0xff,2,0,0,0};
    started=true;completed=true;output_pending=true;return true;
  }
};
}
