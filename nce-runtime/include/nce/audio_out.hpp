#pragma once
#include <algorithm>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <string_view>
namespace ns4::nce {
// switch2pc MIT audout.c::consume/release_due (aef4fccb5bb9c1e66fae318e0239a636f1828ff9).
// Perfil diagnóstico: fila PCM sem saída física. O relógio, não o IPC, libera tags.
struct AudioOutFormat {
  uint32_t rate=48000, channels=2;
  // Limites do sink diagnóstico; não representam uma lista de formatos do hardware Horizon.
  bool valid() const noexcept {return rate>=8000 && rate<=192000 && channels>=1 && channels<=8;}
  uint32_t frame_bytes() const noexcept {return channels*2;}
  static std::optional<AudioOutFormat> negotiate(uint32_t rate,uint32_t word) noexcept {
    // AudioOutParameter: ChannelCount u16 em +4; +6 reservado.
    // ABI histórica libnx: contagem no word alto quando o baixo é zero.
    const auto low=word&0xffffu,high=word>>16;
    AudioOutFormat format{rate?rate:48000,low?low:high?high:2};
    if(!format.valid())return std::nullopt;
    return format;
  }
  static bool device_name(std::span<const uint8_t> name) noexcept {
    if(name.size()!=0x100)return false;
    const auto end=std::find(name.begin(),name.end(),uint8_t(0));
    if(end==name.end())return false;
    constexpr std::string_view device="DeviceOut";
    return end==name.begin() || (size_t(end-name.begin())==device.size() &&
      std::equal(device.begin(),device.end(),name.begin()));
  }
};
struct PacedAudioOut {
  static constexpr uint32_t pcm_format=2;
  AudioOutFormat format{};
  static constexpr size_t capacity=32;
  struct Pending {uint64_t tag,frames,duration,deadline;};
  std::deque<Pending> pending;
  std::deque<uint64_t> released;
  uint64_t submitted=0,completed=0,cleared=0,played_frames=0;
  uint32_t diagnostic_release_queries=0; // Saturado: somente as primeiras 32 consultas.
  uint32_t volume=0x3f800000;
  bool started=false;
  bool ready(uint64_t now) const noexcept {
    return completed!=cleared || (started && !pending.empty() && pending.front().deadline<=now);
  }
  uint64_t next_deadline() const noexcept {
    return started && !pending.empty()?pending.front().deadline:0;
  }
  void refresh(uint64_t now) {
    while(started && !pending.empty() && pending.front().deadline<=now) {
      const auto item=pending.front();released.push_back(item.tag);pending.pop_front();
      played_frames+=item.frames;++completed;
    }
  }
  bool contains(uint64_t tag) const noexcept {
    return std::any_of(pending.begin(),pending.end(),[&](const auto &x){return x.tag==tag;});
  }
  bool append(uint64_t now,uint64_t tag,uint64_t bytes) {
    if(!format.valid() || !tag || !bytes || bytes>4*1024*1024 || bytes%format.frame_bytes())return false;
    refresh(now);
    if(pending.size()+released.size()>=capacity || contains(tag) ||
       std::find(released.begin(),released.end(),tag)!=released.end())return false;
    const uint64_t frames=bytes/format.frame_bytes(),duration=(frames*1000000000ull+format.rate-1)/format.rate;
    const auto base=pending.empty()?now:std::max(now,pending.back().deadline);
    if(started && duration>UINT64_MAX-base)return false;
    pending.push_back({tag,frames,duration,started?base+duration:0});++submitted;return true;
  }
  bool start(uint64_t now) noexcept {
    if(started)return false;
    auto deadline=now;
    for(const auto &item:pending){if(item.duration>UINT64_MAX-deadline)return false;deadline+=item.duration;}
    deadline=now;for(auto &item:pending){deadline+=item.duration;item.deadline=deadline;}
    started=true;return true;
  }
  bool stop(uint64_t now) {
    if(!started)return false;
    refresh(now);
    if(!pending.empty())pending.front().duration=pending.front().deadline-now;
    for(auto &item:pending)item.deadline=0;
    started=false;return true;
  }
  void flush(uint64_t now) {
    refresh(now);
    // Descartar não é reproduzir: não incrementar played_frames para buffers cancelados.
    while(!pending.empty()){released.push_back(pending.front().tag);pending.pop_front();++completed;}
  }
  void clear(uint64_t now){refresh(now);cleared=completed;}
  uint64_t pop(){const auto tag=released.front();released.pop_front();if(released.empty())cleared=completed;return tag;}
  // O SDK nn::audio::GetReleasedAudioOutBuffer carrega o primeiro u64
  // mesmo quando a contagem é zero. Slots não preenchidos são nulos,
  // sem contabilizar liberações ou retirar tags extras da fila.
  std::optional<size_t> release_to(std::span<uint8_t> output) {
    if(output.empty() || output.size()%8 || output.size()>8*capacity)return std::nullopt;
    std::fill(output.begin(),output.end(),uint8_t(0));
    const auto count=std::min(released.size(),output.size()/8);
    for(size_t i=0;i<count;++i) {
      const auto tag=pop();
      for(unsigned j=0;j<8;++j)output[i*8+j]=uint8_t(tag>>(j*8));
    }
    return count;
  }
};
struct AudioEventStatus {bool ready;uint64_t deadline;bool live=true;};
}
