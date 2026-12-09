#pragma once
#include "nce/native_surface_memo.hpp"
#include <optional>
namespace ns4::nce {
// Compare growing ranges to avoid one branch per pixel on full surfaces.
inline bool native_repeated_word(std::span<const uint8_t> b,size_t word){
 if(!word || b.size()<word || b.size()%word)return false;
 for(size_t covered=word;covered<b.size();){const auto n=std::min(covered,b.size()-covered);if(std::memcmp(b.data(),b.data()+covered,n))return false;covered+=n;}
 return true;
}
// Exact UNORM endpoints only. No approximation of arbitrary attachment values.
inline std::optional<std::array<float,4>> native_rgba_clear(std::span<const uint8_t> b) {
 if(b.empty() || b.size()%4)return {};
 std::array<float,4> v{};
 for(size_t i=0;i<4;++i){if(b[i]!=0 && b[i]!=255)return {};v[i]=b[i]?1.f:0.f;}
 if(!native_repeated_word(b,4))return {};
 return v;
}
struct NativeZetaClear {float depth;uint32_t stencil;};
inline std::optional<NativeZetaClear> native_zeta_clear(std::span<const uint8_t> d,std::span<const uint8_t> s) {
 if(s.empty() || d.size()%4 || d.size()/4!=s.size())return {};
 if(d[3]!=0 || (d[0]!=0 && d[0]!=255) || d[1]!=d[0] || d[2]!=d[0])return {};
 if(!native_repeated_word(d,4))return {};
 if(!native_repeated_word(s,1))return {};
 return NativeZetaClear{d[0]?1.f:0.f,s[0]};
}
// The caller must have resolved, guarded, and established the LAST complete
// overlapping journal write. The owning payload prevents recycled pointers.
// No guest address is a cache key; no global lock or second raw copy.
class NativeJournalDetileMemo {
 using Key=std::array<uint32_t,5>;
 struct Entry {MaxwellSurfacePayload owner;size_t offset,size;Key key;std::vector<uint8_t> linear;};
 std::vector<Entry> entries_;size_t used_=0;const size_t limit_;
public:
 explicit NativeJournalDetileMemo(size_t limit=16u*1024u*1024u):limit_(limit){}
 size_t used()const noexcept{return used_;}
 bool transform(const MaxwellSurfacePayload &owner,size_t offset,size_t size,std::span<uint8_t> linear,
   uint32_t w,uint32_t h,uint32_t pitch,uint32_t l,uint32_t texel,bool &hit){
  hit=false;if(offset>owner.size() || size>owner.size()-offset)return false;
  const Key key{w,h,pitch,l,texel};
  for(const auto &e:entries_)if(e.owner.data()==owner.data() && e.offset==offset && e.size==size && e.key==key && e.linear.size()==linear.size()){
   std::memcpy(linear.data(),e.linear.data(),linear.size());hit=true;return true;
  }
  if(!native_detile(owner.view().subspan(offset,size),linear,w,h,pitch,l,texel))return false;
  if(linear.size()<=limit_){while(!entries_.empty() && (used_>limit_-linear.size() || entries_.size()>=8)){used_-=entries_.front().linear.size();entries_.erase(entries_.begin());}
   try{entries_.push_back({owner,offset,size,key,{linear.begin(),linear.end()}});used_+=linear.size();}catch(const std::bad_alloc&){}
  }return true;
 }
};
} // namespace ns4::nce
