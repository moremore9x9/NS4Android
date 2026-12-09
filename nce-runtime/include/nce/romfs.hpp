#pragma once
#include <cstdint>
#include <memory>
#include <span>
#include <string>

namespace ns4::nce {
inline constexpr uint64_t kRomfsReadLimit=16u<<20;
struct RomfsReadStats {
  uint64_t calls=0,requested_bytes=0,completed_bytes=0,network_requests=0,network_bytes=0,
           cache_hits=0,cache_fills=0,prefetch_fallbacks=0,failures=0,elapsed_us=0,network_us=0;
};
class RomfsStorage {
public:
  virtual ~RomfsStorage()=default;
  virtual uint64_t title() const=0;
  virtual uint64_t size() const=0;
  virtual bool read(uint64_t offset,std::span<uint8_t> destination) const=0;
  virtual RomfsReadStats stats() const {return {};}
};
// O servidor autenticado fica no host; o endpoint do Android é encaminhado pelo ADB.
std::shared_ptr<const RomfsStorage> connect_romfs(uint16_t port,const std::string &token,uint64_t title);
}
