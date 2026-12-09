#pragma once
#include <bit>
#include <cmath>
#include <cstdint>
#include <optional>
#include <span>
namespace ns4::nce {
// ABI libnx (b156b477): FullKey 3, Handheld 4; device 0/1.
// switch2pc: objeto IActiveVibrationDeviceList separado. P5R: sem atuador.
// A lista registra endpoints lógicos, não a presença de motores físicos.
struct HidVibrationHandle {
  uint32_t slot,device;
  static std::optional<HidVibrationHandle> decode(uint32_t raw) {
    const auto style=raw&255u,id=(raw>>8)&255u,device=(raw>>16)&255u;
    if(device>1)return {};
    if(style==3 && id<8)return HidVibrationHandle{id,device};
    if(style==4 && id==0x20)return HidVibrationHandle{8,device};
    return {};
  }
  uint32_t bit() const {return 1u<<(slot*2+device);}
  uint64_t info() const {return 1ull | (uint64_t(device+1)<<32);}
};
inline bool valid_hid_vibration_value(std::span<const uint8_t> bytes) {
  if(bytes.size()!=16)return false;
  for(size_t i=0;i<4;++i) {
    uint32_t word=0;for(size_t j=0;j<4;++j)word|=uint32_t(bytes[4*i+j])<<(8*j);
    const auto f=std::bit_cast<float>(word);
    if(!std::isfinite(f) || f<0 || (!(i&1) && f>1.0f))return false;
  }
  return true;
}
inline bool hid_vibration_scalar_command(uint32_t cmd) {
  return cmd==200 || cmd==201 || cmd==202 || cmd==203 || cmd==204 || cmd==205 || cmd==209 || cmd==210 || cmd==211;
}
}
