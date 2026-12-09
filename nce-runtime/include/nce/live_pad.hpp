#pragma once
#include <array>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string_view>
namespace ns4::nce {
// File-source contract inspired by switch2pc input_state.c (MIT), pinned
// aef4fccb5bb9c1e66fae318e0239a636f1828ff9. No scripted keys or exit requests.
// P5R hle_hid.cpp (MIT) c1ac911...: FullKey player 1 and stick-direction bits.
struct LivePadSample {
  uint64_t sequence=0,action_sequence=0,buttons=0;
  std::array<int32_t,4> sticks{};
  uint32_t action=0; // 0 none, 1 explicit selection, 2 explicit cancel
  bool operator==(const LivePadSample &)const=default;
};
inline bool valid_live_pad(const LivePadSample &s) noexcept {
  if(!s.sequence || s.action_sequence>s.sequence || s.action>2 ||
     bool(s.action_sequence)!=bool(s.action) || (s.buttons&~0xffffull))return false;
  for(auto axis:s.sticks)if(axis < -32767 || axis>32767)return false;
  return true;
}
inline std::optional<LivePadSample> parse_live_pad(std::string_view line) noexcept {
  constexpr std::string_view prefix="NS4PAD1 ";
  if(line.size()>160 || !line.starts_with(prefix))return {};
  line.remove_prefix(prefix.size());
  LivePadSample s;
  auto read=[&](auto &value) {
    const auto end=line.find(' ');
    const auto field=line.substr(0,end);
    if(field.empty())return false;
    const auto result=std::from_chars(field.data(),field.data()+field.size(),value);
    if(result.ec!=std::errc{} || result.ptr!=field.data()+field.size())return false;
    line=end==std::string_view::npos?std::string_view{}:line.substr(end+1);
    return true;
  };
  if(line.ends_with('\n'))line.remove_suffix(1);
  if(line.ends_with(' '))return {};
  if(!read(s.sequence)||!read(s.action_sequence)||!read(s.action)||!read(s.buttons))return {};
  for(auto &axis:s.sticks)if(!read(axis))return {};
  if(!line.empty() || !valid_live_pad(s))return {};
  return s;
}
inline uint64_t live_pad_buttons(const LivePadSample &s) noexcept {
  auto buttons=s.buttons;
  for(unsigned stick=0;stick<2;++stick) {
    const auto x=s.sticks[stick*2],y=s.sticks[stick*2+1];
    const auto bit=16+stick*4;
    if(x < -16383)buttons|=1ull<<bit;
    if(y > 16383)buttons|=1ull<<(bit+1);
    if(x > 16383)buttons|=1ull<<(bit+2);
    if(y < -16383)buttons|=1ull<<(bit+3);
  }
  return buttons;
}
// Never treat the first file seen (or an old action) as a selection. An
// explicit new action must arrive after the applet is waiting.
struct LivePadCursor {
  uint64_t sequence=0,action_sequence=0;
  uint32_t advance(const LivePadSample &s) noexcept {
    if(!valid_live_pad(s) || s.sequence<=sequence || s.action_sequence<action_sequence)return 0;
    const bool fresh=sequence && s.action_sequence>action_sequence;
    sequence=s.sequence;action_sequence=s.action_sequence;
    return fresh?s.action:0;
  }
};
}
