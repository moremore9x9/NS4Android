#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>
namespace ns4::nce {
// Perfil diagnóstico silencioso, adaptado de switch2pc aef4fccb, audren.c
// (MIT, manter notice do donor). ABI antiga: libnx b156b477 audren.h/c (ISC).
// Não implementa DSP, efeitos, splitters, sinks circulares ou DFC do Persona.
struct AudioRendererConfig {
  std::array<uint32_t,13> words{};
  static bool revision_valid(uint32_t r) {
    return (r&0xffffffu)==0x564552u && (r>>24)>='1' && (r>>24)<=':';
  }
  static std::optional<AudioRendererConfig> decode(std::span<const uint8_t> data) {
    if(data.size()!=52)return {};
    AudioRendererConfig c;
    for(size_t i=0;i<c.words.size();++i)
      for(unsigned j=0;j<4;++j)c.words[i]|=uint32_t(data[i*4+j])<<(8*j);
    const auto &p=c.words;
    // Padding superior de unk2 não faz parte do parâmetro u8.
    if(!revision_valid(p[12]) || !((p[0]==48000 && p[1]==240) || (p[0]==32000 && p[1]==160)) ||
       !p[2] || p[2]>256 || p[3]>255 || !p[4] || p[4]>1024 || !p[5] || p[5]>256 ||
       p[6]>256 || p[7]>256 || p[9]>1024 || p[10]>4096 || p[11]>16*1024*1024)return {};
    return c;
  }
  uint64_t diagnostic_work_size() const {
    const auto &p=words;
    // Reserva do sink diagnóstico, não o cálculo do DSP. Não inferir tamanhos
    // dos campos desconhecidos da revisão moderna.
    return (0x10000ull+uint64_t(p[4])*0x2000+uint64_t(p[2])*p[1]*8+
      uint64_t(p[6])*0x4000+0xfff)&~0xfffull;
  }
  bool graph_supported() const noexcept {
    return revision_valid(words[12]) && (words[12]>>24)<='4' && !words[6] && !words[7] && !(words[8]&0xff) && !words[9] && !words[10] && !words[11];
  }
  bool operator==(const AudioRendererConfig&) const=default;
};
struct AudioRendererBootstrap {
  AudioRendererConfig config;
  uint32_t transfer=0;
  uint64_t size=0;
  uint32_t time_limit=100;
  struct Pool {uint64_t address=0,size=0;bool attached=false;};
  struct Voice {uint64_t played=0,pos=0,last=0,remainder=0;uint32_t consumed=0;bool active=false;};
  std::vector<Pool> pools{};
  std::vector<Voice> voices{};
  bool started=false;
  uint64_t frame_deadline=0,updates=0;
  static constexpr uint64_t period=5000000;
  bool ready(uint64_t now) const noexcept {return started && frame_deadline && now>=frame_deadline;}
  void start(uint64_t now) noexcept {
    if(!started){started=true;frame_deadline=now+period;for(auto &v:voices)v.active=false;}
  }
  void stop() noexcept {started=false;frame_deadline=0;for(auto &v:voices)v.active=false;}
  void clear(uint64_t now) noexcept {
    if(ready(now))frame_deadline=now+period-(now-frame_deadline)%period;
  }
  static uint64_t read(std::span<const uint8_t> b,size_t o,unsigned n=4) {
    uint64_t v=0;for(unsigned i=0;i<n;++i)v|=uint64_t(b[o+i])<<(8*i);return v;
  }
  static void write(std::span<uint8_t> b,size_t o,uint64_t v,unsigned n=4) {
    for(unsigned i=0;i<n;++i)b[o+i]=uint8_t(v>>(8*i));
  }
  // candidate value-owned; caller publishes only after all ranges and both outputs pass preflight.
  template<class Readable>
  bool update(std::span<const uint8_t> in,std::span<uint8_t> out,uint64_t now,Readable readable) {
    if(!config.graph_supported() || in.size()<64 || in.size()>4*1024*1024)return false;
    const auto &p=config.words;
    const auto rev=read(in,0),behavior=read(in,4),ps=read(in,8),vs=read(in,12),cs=read(in,16),es=read(in,20),ms=read(in,24),ss=read(in,28),perf=read(in,32);
    const uint64_t np=4ull*p[4],nv=p[4];
    if(rev!=p[12] || behavior!=16 || ps!=np*32 || vs!=nv*0x170 || cs%0x70 || cs>nv*6*0x70 ||
       es || ms!=uint64_t(p[3]+1)*0x930 || ss!=uint64_t(p[5])*0x140 || perf!=16 ||
       read(in,60)!=64+behavior+ps+cs+vs+ms+ss+perf || read(in,60)>in.size() || read(in,64)!=rev)return false;
    for(size_t o=36;o<60;o+=4)if(read(in,o))return false;
    if(read(in,72,8))return false; // flags comportamentais ainda não modelados
    const size_t need=64+np*16+nv*16+size_t(p[5])*32+16+0xb0;
    if(out.size()<need || out.size()>4*1024*1024)return false;
    pools.resize(np);voices.resize(nv);
    std::fill(out.begin(),out.end(),uint8_t(0));
    write(out,0,rev);write(out,4,0xb0);write(out,8,np*16);write(out,12,nv*16);
    write(out,28,uint64_t(p[5])*32);write(out,32,16);write(out,60,need);
    const auto pool_in=64+behavior,voice_in=pool_in+ps+cs;
    for(size_t i=0;i<np;++i) {
      const auto o=pool_in+i*32,a=read(in,o,8),n=read(in,o+8,8),state=read(in,o+16);
      auto &pool=pools[i];uint32_t result=0;
      if(state==4 || state==5) {
        if(!a || !n || (a|n)&4095 || a>UINT64_MAX-n || n>256*1024*1024 || !readable(a,n))return false;
        if((state==5 && !pool.attached) || (pool.attached && (pool.address!=a || pool.size!=n)))return false;
        pool={a,n,true};result=5;
      } else if(state==2 || state==3 || state==6){pool={};result=3;}
      else if(state==0 || state==1){if(pool.attached)return false;}
      else return false;
      write(out,64+i*16,result);
    }
    const auto covered=[&](uint64_t a,uint64_t n){return n && a<=UINT64_MAX-n &&
      std::any_of(pools.begin(),pools.end(),[&](const Pool &pool){return pool.attached && a>=pool.address && n<=pool.size && a-pool.address<=pool.size-n;}) && readable(a,n);};
    // Only device sinks: circular buffers require real guest writes, not this sink.
    const auto sinks=voice_in+vs+ms;
    for(size_t i=0;i<p[5];++i){const auto o=sinks+i*0x140;if(in[o+1] && in[o]!=1)return false;}
    for(size_t i=0;i<nv;++i) {
      const auto o=voice_in+i*0x170;auto &v=voices[i];
      if(in[o+8])v={};
      if(in[o+9]) {
        const auto state=in[o+10];const auto rate=read(in,o+12),channels=read(in,o+24),count=read(in,o+0x3c),head=read(in,o+0x40,2);
        if(read(in,o)!=i || state>2 || count>4 || head>3 || (count && (rate<8000 || rate>192000 || channels<1 || channels>6 || in[o+11]!=2)))return false;
        for(size_t j=0;j<count;++j) {
          const auto w=o+0x60+((head+j)&3)*0x38,a=read(in,w,8),n=read(in,w+8,8),begin=read(in,w+16),end=read(in,w+20);
          if(begin>=end || end>INT32_MAX || end>n/(channels*2) || !covered(a,n))return false;
        }
        if(!started || state!=0 || !count){v.active=false;v.remainder=0;}
        else if(!v.active){v.active=true;v.last=now;v.remainder=0;}
        else {
          const auto elapsed=std::min<uint64_t>(now>=v.last?now-v.last:0,1000000000ull);
          const auto units=elapsed*rate+v.remainder;auto budget=units/1000000000ull;
          v.remainder=units%1000000000ull;v.last=now;
          const auto w=o+0x60+head*0x38,frames=read(in,w+20)-read(in,w+16);
          if(v.pos>=frames)return false;
          if(in[w+24]){v.played+=budget;v.pos=(v.pos+budget)%frames;}
          else {const auto take=std::min<uint64_t>(budget,frames>v.pos?frames-v.pos:0ull);v.played+=take;v.pos+=take;
            if(v.pos==frames){++v.consumed;v.pos=0;}}
        }
      } else v.active=false;
      const auto dst=64+np*16+i*16;write(out,dst,v.played,8);write(out,dst+8,v.consumed);
    }
    ++updates;return true;
  }
};
inline constexpr char kDiagnosticAudioDevice[]="MainAudioOut";
inline constexpr char kDiagnosticOutputDevice[]="AudioTvOutput";
inline bool audio_device_name(std::span<const uint8_t> name) {
  if(name.size()!=256)return false;
  const auto matches=[&](auto &s){return std::equal(s,s+sizeof(s),name.begin());};
  return matches(kDiagnosticAudioDevice) || matches(kDiagnosticOutputDevice);
}
}
