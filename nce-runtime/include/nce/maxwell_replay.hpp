#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>
#include <memory>
#include <map>
#include <span>
#include <cstring>
#include <string>

namespace ns4::nce {
// Bounded private replays. No guest pointer is retained across Vulkan submits.
// The enclosing process/synchronization locks must cover the union of ranges.
struct MaxwellReplayRange {
  uint64_t base=0,size=0;
  static constexpr uint64_t limit=uint64_t{1}<<39;
  static constexpr bool valid(uint64_t address,uint64_t length) noexcept {
    return length && address<limit && length<=limit-address;
  }
  constexpr bool covers(uint64_t address,uint64_t length) const noexcept {
    return valid(base,size) && valid(address,length) && address>=base &&
           address-base<=size && length<=size-(address-base);
  }
  constexpr bool include(uint64_t address,uint64_t length) noexcept {
    if(!valid(address,length))return false;
    if(!size){base=address;size=length;return true;}
    if(!valid(base,size))return false;
    const auto lo=std::min(base,address),hi=std::max(base+size,address+length);
    base=lo;size=hi-lo;return true;
  }
};
// Payloads imutáveis: compartilhar bytes não compartilha o efeito, a view,
// a lease nem a prova de cor. A publicação continua na ordem original.
class MaxwellSurfacePayload {
  std::shared_ptr<const std::vector<uint8_t>> bytes_;
public:
  MaxwellSurfacePayload()=default;
  MaxwellSurfacePayload(std::vector<uint8_t> bytes)
    :bytes_(std::make_shared<const std::vector<uint8_t>>(std::move(bytes))) {}
  std::span<const uint8_t> view() const noexcept {
    return bytes_?std::span<const uint8_t>(*bytes_):std::span<const uint8_t>{};
  }
  size_t size() const noexcept {return view().size();}
  bool empty() const noexcept {return size()==0;}
  const uint8_t *data() const noexcept {return view().data();}
  auto begin() const noexcept {return view().begin();}
  auto end() const noexcept {return view().end();}
};
class MaxwellSurfaceJournal {
  size_t limit_,used_=0,logical_=0;
  std::map<size_t,std::vector<MaxwellSurfacePayload>> unique_;
public:
  explicit MaxwellSurfaceJournal(size_t limit):limit_(limit){}
  size_t limit() const noexcept {return limit_;}
  size_t used() const noexcept {return used_;}
  size_t logical() const noexcept {return logical_;}
  size_t reused() const noexcept {return logical_-used_;}
  // Pré-admissão otimista SOMENTE para tamanho que pode compartilhar bytes.
  // A admissão definitiva compara todos os bytes e cobra o payload novo.
  size_t minimum_charge(size_t size) const noexcept {
    return unique_.contains(size)?0:size;
  }
  bool may_fit(size_t size) const noexcept {
    return size && size<=limit_ && minimum_charge(size)<=limit_-used_;
  }
  MaxwellSurfacePayload retain(MaxwellSurfacePayload payload) {
    const auto size=payload.size();
    if(!size || size>limit_)throw std::length_error("Maxwell surface journal budget");
    if(const auto found=unique_.find(size);found!=unique_.end()) {
      const auto &candidates=found->second;
      // Trabalho limitado por operação; nunca confiar apenas em hash.
      size_t compared=0;
      for(auto it=candidates.rbegin();it!=candidates.rend() && compared<8;++it,++compared) {
        if(it->data()==payload.data() || std::memcmp(it->data(),payload.data(),size)==0) {
          logical_+=size;
          return *it;
        }
      }
    }
    if(size>limit_-used_)throw std::length_error("Maxwell surface journal budget");
    unique_[size].push_back(payload);
    used_+=size;logical_+=size;
    return payload;
  }
};
// Transaction-local, bounded memo of full byte identities. Never trust a
// VA, a partial fingerprint or a journal generation alone across replays.
// No guest pointers are retained and the planner still re-reads every span.
class MaxwellExactDigestCache {
  struct Entry {std::vector<uint8_t> bytes;std::string digest;};
  std::vector<Entry> entries_;
  size_t limit_,used_=0;
public:
  explicit MaxwellExactDigestCache(size_t limit=16u*1024u*1024u):limit_(limit){}
  size_t used()const noexcept{return used_;}
  template<class Hash>
  std::string digest(std::span<const uint8_t> bytes,Hash &&hash,bool &reused) {
    reused=false;
    if(bytes.empty() || bytes.size()>limit_)return hash(bytes);
    for(auto it=entries_.rbegin();it!=entries_.rend();++it) {
      if(it->bytes.size()==bytes.size() && std::memcmp(it->bytes.data(),bytes.data(),bytes.size())==0) {
        reused=true;return it->digest;
      }
    }
    auto result=hash(bytes);
    // FIFO, not unbounded retention. Only a private copy and its digest.
    while(!entries_.empty() && (entries_.size()>=8 || bytes.size()>limit_-used_)) {
      used_-=entries_.front().bytes.size();entries_.erase(entries_.begin());
    }
    entries_.push_back({std::vector<uint8_t>(bytes.begin(),bytes.end()),result});
    used_+=bytes.size();return result;
  }
};
// Exploração opt-in: trabalho cumulativo separado do limite por draw.
constexpr bool maxwell_private_stream_fits(size_t draws,size_t processed,size_t charge,bool exploration) noexcept {
  constexpr size_t draw_limit=16,per_draw=64u*1024u*1024u,work_limit=256u*1024u*1024u;
  const size_t limit=exploration?work_limit:per_draw;
  return draws<draw_limit && charge && charge<=per_draw && processed<=limit && charge<=limit-processed;
}
template<class Entry> class MaxwellReplayBatch {
  std::vector<Entry> entries_;
  size_t cursor_=0,bytes_=0;
  size_t byte_limit_=64u*1024u*1024u;
public:
  // A composição original do seletor tem 12 draws.
  static constexpr size_t max_draws=16,max_bytes=64u*1024u*1024u;
  static constexpr size_t verified_1y_max_bytes=160u*1024u*1024u;
  void enable_verified_1y_budget() {
    if(!entries_.empty() || bytes_ || cursor_)throw std::logic_error("replay budget already in use");
    byte_limit_=verified_1y_max_bytes;
  }
  size_t byte_limit() const noexcept {return byte_limit_;}
  bool can_append(size_t bytes) const noexcept {
    return bytes && bytes<=max_bytes && entries_.size()<max_draws && bytes_<=byte_limit_ && bytes<=byte_limit_-bytes_;
  }
  void append(Entry entry,size_t bytes) {
    if(!can_append(bytes))throw std::length_error("Maxwell replay budget");
    entries_.push_back(std::move(entry));bytes_+=bytes;
  }
  const Entry *current() const noexcept {return cursor_<entries_.size()?&entries_[cursor_]:nullptr;}
  void advance() {if(!current())throw std::logic_error("Maxwell replay exhausted");++cursor_;}
  void rewind() noexcept {cursor_=0;}
  bool complete() const noexcept {return cursor_==entries_.size();}
  size_t size() const noexcept {return entries_.size();}
  size_t bytes() const noexcept {return bytes_;}
};
} // namespace ns4::nce
