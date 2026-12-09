#pragma once
#include <cstdint>
#include <cstddef>
#include <map>
#include <utility>
#include <vector>
namespace ns4::nce {
// Build the retirement mask BEFORE publication. Logical effects and receipts are untouched.
// Caller must prove full exclusive live commit. Every non-surface write is an order barrier.
// Later full equal-range write dominates an earlier physical store even if other surface
// writes overlap: all payloads have already been evaluated against the ordered overlay.
template<class Writes> std::vector<uint8_t> native_retirement_mask(const Writes &writes) {
 std::vector<uint8_t> skip(writes.size());
 std::map<std::pair<uint64_t,uint64_t>,size_t> later;
 for(size_t i=writes.size();i>0;--i){
  const auto &w=writes[i-1];
  if(!w.width || w.surface_bytes.size()!=w.width || w.notification_va){later.clear();continue;}
  const auto key=std::pair<uint64_t,uint64_t>{w.dst.cpu_va,w.width};
  if(later.contains(key))skip[i-1]=1;else later.emplace(key,i-1);
 }
 return skip;
}
}
