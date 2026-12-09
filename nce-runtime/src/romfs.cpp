#include "nce/romfs.hpp"
#include "nce/nso.hpp"
#include <arpa/inet.h>
#include <array>
#include <bit>
#include <cerrno>
#include <mutex>
#include <algorithm>
#include <chrono>
#include <list>
#include <optional>
#include <vector>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

namespace ns4::nce {
namespace {
static_assert(std::endian::native==std::endian::little);
bool exchange_bytes(int fd,void *data,size_t size,bool send_data) {
  auto *p=static_cast<uint8_t *>(data);
  while(size) {
    const auto n=send_data?send(fd,p,size,MSG_NOSIGNAL):recv(fd,p,size,0);
    if(n<0 && errno==EINTR)continue;
    if(n<=0)return false;
    p+=n;size-=n;
  }
  return true;
}
struct RemoteRomfs final:RomfsStorage {
  mutable int fd=-1;
  uint16_t port=0;
  std::array<char,32> credential{};
  uint64_t program=0,length=0;
  mutable std::mutex io;
  // Cache apenas de bytes retornados pelo servidor IVFC desta sessão autenticada.
  static constexpr uint64_t block_size=256u<<10, max_small=64u<<10;
  static constexpr size_t max_blocks=128;
  struct Block {uint64_t base;std::vector<uint8_t> data;};
  mutable std::list<Block> blocks;
  mutable std::optional<uint64_t> last_end;
  mutable RomfsReadStats counters;
  RomfsReadStats stats()const override {std::lock_guard lock(io);return counters;}
  using Clock=std::chrono::steady_clock;
  static uint64_t elapsed(Clock::time_point start) {
    return uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count());
  }
  ~RemoteRomfs() override {disconnect();}
  uint64_t title()const override{return program;}
  uint64_t size()const override{return length;}
  void disconnect()const {
    if(fd>=0)close(fd);
    fd=-1;
  }
  uint64_t connect_source()const {
    fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    sockaddr_in address{};
    address.sin_family=AF_INET;
    address.sin_port=htons(port);
    address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    const timeval timeout{15,0};
    const int no_delay=1;
    auto token=credential;
    std::array<uint64_t,2> identity{};
    if(fd<0 || setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)) ||
       setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)) ||
       setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&no_delay,sizeof(no_delay)) ||
       connect(fd,reinterpret_cast<sockaddr *>(&address),sizeof(address)) ||
       !exchange_bytes(fd,token.data(),token.size(),true) ||
       !exchange_bytes(fd,identity.data(),sizeof(identity),false) ||
       identity[0]!=program || !identity[1] || identity[1]>INT64_MAX ||
       (length && identity[1]!=length)) {
      disconnect();
      return 0;
    }
    return identity[1];
  }
  bool fetch(uint64_t offset,std::span<uint8_t> dst)const {
    const auto start=Clock::now();
    struct Timer {RomfsReadStats &stats;Clock::time_point start;~Timer(){stats.network_us+=elapsed(start);}} timer{counters,start};
    std::array<uint64_t,2> request{offset,dst.size()};
    for(unsigned attempt=0;attempt<2;++attempt) {
      if(fd<0 && !connect_source())return false;
      uint64_t size=0;
      ++counters.network_requests;
      if(exchange_bytes(fd,request.data(),sizeof(request),true) &&
         exchange_bytes(fd,&size,sizeof(size),false)) {
        if(size==UINT64_MAX)return false;
        if(size!=dst.size()) {disconnect();return false;}
        if(exchange_bytes(fd,dst.data(),dst.size(),false)) {
          counters.network_bytes+=size;
          return true;
        }
      }
      disconnect();
    }
    return false;
  }
  bool read(uint64_t offset,std::span<uint8_t> dst)const override {
    if(offset>length || dst.size()>length-offset || dst.size()>kRomfsReadLimit)return false;
    const auto start=Clock::now();
    std::lock_guard lock(io);
    ++counters.calls;counters.requested_bytes+=dst.size();
    auto finish=[&](bool ok){
      counters.elapsed_us+=elapsed(start);
      if(ok){counters.completed_bytes+=dst.size();last_end=offset+dst.size();}
      else {++counters.failures;last_end.reset();}
      return ok;
    };
    if(dst.empty())return finish(true);
    const bool sequential=last_end && *last_end==offset;
    const auto find=[&](uint64_t base){return std::find_if(blocks.begin(),blocks.end(),[&](const Block &b){return b.base==base;});};
    // Na primeira leitura aleatória, não amplificar I/O. Uma sequência ou
    // um bloco já presente autoriza antecipação; grandes pedidos são diretos.
    if(dst.size()<=max_small && (sequential || find(offset&~(block_size-1))!=blocks.end())) {
      size_t copied=0;bool filled=false;
      while(copied<dst.size()) {
        const auto pos=offset+copied,base=pos&~(block_size-1);
        auto it=find(base);
        if(it==blocks.end()) {
          Block b{base,std::vector<uint8_t>(size_t(std::min(block_size,length-base)))};
          if(!fetch(base,b.data)) {
            // O bloco antecipado pode conter uma região IVFC rejeitada que o
            // pedido original não toca. Não publicar o bloco parcial.
            ++counters.prefetch_fallbacks;
            return finish(fetch(offset,dst));
          }
          if(blocks.size()==max_blocks)blocks.pop_back();
          blocks.push_front(std::move(b));it=blocks.begin();
          ++counters.cache_fills;filled=true;
        } else blocks.splice(blocks.begin(),blocks,it);
        const auto in_block=size_t(pos-base);
        const auto n=std::min(dst.size()-copied,it->data.size()-in_block);
        std::copy_n(it->data.data()+in_block,n,dst.data()+copied);
        copied+=n;
      }
      if(!filled)++counters.cache_hits;
      return finish(true);
    }
    return finish(fetch(offset,dst));
  }
};
}
std::shared_ptr<const RomfsStorage> connect_romfs(uint16_t port,const std::string &token,uint64_t title) {
  auto source=std::make_shared<RemoteRomfs>();
  source->port=port;
  source->program=title;
  if(port && token.size()==source->credential.size()) {
    token.copy(source->credential.data(),source->credential.size());
    source->length=source->connect_source();
  }
  if(!source->length)
    throw Error("ROMFS_SOURCE_UNAVAILABLE","romfs",0,"fonte RomFS do launcher indisponível ou incompatível");
  return source;
}
}
