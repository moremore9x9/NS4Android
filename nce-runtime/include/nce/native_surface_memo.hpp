#pragma once
#include "nce/native_surface_kernels.hpp"
#include "nce/maxwell_replay.hpp"
#include <mutex>
namespace ns4::nce {
// Pure transforms only. The existing resolver/read-set always runs first.
// One process-wide cap, not a cache per worker. Equality includes ALL raw bytes/padding.
class NativeDetileMemo {
 using Key=std::array<uint32_t,5>;
 struct Entry {Key key;std::vector<uint8_t> raw,linear;};
 std::vector<Entry> entries_;size_t used_=0;const size_t limit_;
public:
 explicit NativeDetileMemo(size_t limit=12u*1024u*1024u):limit_(limit){}
 size_t used()const noexcept{return used_;}
 bool transform(std::span<const uint8_t> raw,std::span<uint8_t> linear,uint32_t w,uint32_t h,uint32_t pitch,uint32_t l,uint32_t texel,bool &hit){
  hit=false;const Key key{w,h,pitch,l,texel};
  for(size_t i=entries_.size();i>0;--i){auto &e=entries_[i-1];if(e.key==key && e.raw.size()==raw.size() && e.linear.size()==linear.size() && std::memcmp(e.raw.data(),raw.data(),raw.size())==0){std::memcpy(linear.data(),e.linear.data(),linear.size());hit=true;return true;}}
  if(!native_detile(raw,linear,w,h,pitch,l,texel))return false;
  if(raw.size()<=limit_ && linear.size()<=limit_-raw.size()){
   const auto charge=raw.size()+linear.size();while(!entries_.empty() && (used_>limit_-charge || entries_.size()>=6)){used_-=entries_.front().raw.size()+entries_.front().linear.size();entries_.erase(entries_.begin());}
   // A failed cache allocation must not invalidate an already computed transform.
   try{entries_.push_back({key,{raw.begin(),raw.end()},{linear.begin(),linear.end()}});used_+=charge;}catch(const std::bad_alloc&){}
  }return true;
 }
};
struct NativeSurfaceMemo {
 std::mutex mutex;
 NativeDetileMemo detile;
 MaxwellExactDigestCache digest;
};
inline NativeSurfaceMemo &native_surface_memo(){static NativeSurfaceMemo memo;return memo;}
} // namespace ns4::nce
