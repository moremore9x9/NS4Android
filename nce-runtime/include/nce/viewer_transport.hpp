#pragma once
// Debug transport only: loopback, fresh nonce, mutual session HMAC.
#include "nso.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
namespace ns4::nce {
inline bool viewer_hex(std::string_view text) {
  return text.size()==64 && std::all_of(text.begin(),text.end(),[](char c){return (c>='0' && c<='9') || (c>='a' && c<='f');});
}
inline uint8_t viewer_nibble(char c){return c<='9'?uint8_t(c-'0'):uint8_t(c-'a'+10);}
inline std::string viewer_proof(std::string_view token,std::string_view role,std::string_view nonce) {
  if(!viewer_hex(token) || (nonce.size()!=128 || !viewer_hex(nonce.substr(0,64)) || !viewer_hex(nonce.substr(64))) || (role!="client" && role!="server"))return {};
  // RFC 2104 HMAC-SHA256; token is 32 random bytes encoded as hex.
  std::vector<uint8_t> inner(64,0x36),outer(64,0x5c);
  for(size_t i=0;i<32;++i){const auto b=uint8_t(viewer_nibble(token[i*2])*16+viewer_nibble(token[i*2+1]));inner[i]^=b;outer[i]^=b;}
  const auto message=std::string("ns4viewer.v2:")+std::string(role)+":"+std::string(nonce);
  inner.insert(inner.end(),message.begin(),message.end());
  const auto hash=sha256_bytes(inner);
  for(size_t i=0;i<32;++i)outer.push_back(uint8_t(viewer_nibble(hash[i*2])*16+viewer_nibble(hash[i*2+1])));
  return sha256_bytes(outer);
}
inline bool viewer_equal(std::string_view a,std::string_view b) {
  if(a.size()!=b.size())return false;
  unsigned diff=0;for(size_t i=0;i<a.size();++i)diff|=uint8_t(a[i])^uint8_t(b[i]);return diff==0;
}
using ViewerDeadline=std::chrono::steady_clock::time_point;
inline bool viewer_io(int fd,void *data,size_t size,bool writing,ViewerDeadline deadline) {
  auto *p=static_cast<uint8_t*>(data);
  while(size && std::chrono::steady_clock::now()<deadline) {
    const auto n=writing?send(fd,p,size,MSG_NOSIGNAL):recv(fd,p,size,0);
    if(n>0){p+=n;size-=size_t(n);continue;}
    if(n<0 && errno==EINTR)continue;
    if(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)){
      pollfd ready{fd,short(writing?POLLOUT:POLLIN),0};
      const auto result=poll(&ready,1,5);
      if(result>=0 || errno==EINTR)continue;
    }
    return false;
  }
  return size==0;
}
inline std::string viewer_nonce() {
  std::array<uint8_t,32> bytes{};
  const int fd=open("/dev/urandom",O_RDONLY|O_CLOEXEC);if(fd<0)return {};
  size_t n=0;while(n<bytes.size()){const auto got=read(fd,bytes.data()+n,bytes.size()-n);if(got<0 && errno==EINTR)continue;if(got<=0)break;n+=size_t(got);}close(fd);
  if(n!=bytes.size())return {};
  std::string result;result.reserve(64);for(auto b:bytes){result+="0123456789abcdef"[b>>4];result+="0123456789abcdef"[b&15];}return result;
}
inline int viewer_tcp_connect(unsigned port,std::string_view token,ViewerDeadline deadline) {
  if(!port || port>65535 || !viewer_hex(token)){errno=EINVAL;return -1;}
  const int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);if(fd<0)return -1;
  const auto fail=[&](int code){close(fd);errno=code;return -1;};
  sockaddr_in address{};address.sin_family=AF_INET;address.sin_port=htons(uint16_t(port));address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
  if(connect(fd,reinterpret_cast<const sockaddr*>(&address),sizeof(address))!=0){
    if(errno!=EINPROGRESS)return fail(errno);
    pollfd ready{fd,POLLOUT,0};bool done=false;
    while(std::chrono::steady_clock::now()<deadline){const auto n=poll(&ready,1,5);if(n>0){done=true;break;}if(n<0 && errno!=EINTR)return fail(errno);}
    if(!done)return fail(ETIMEDOUT);
    int error=0;socklen_t len=sizeof(error);if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len)!=0)return fail(errno);if(error)return fail(error);
  }
  auto nonce=viewer_nonce();if(nonce.empty())return fail(EIO);
  std::array<char,64> proof{},server_nonce{};
  if(!viewer_io(fd,nonce.data(),nonce.size(),true,deadline) || !viewer_io(fd,server_nonce.data(),server_nonce.size(),false,deadline) ||
     !viewer_hex({server_nonce.data(),server_nonce.size()}))return fail(EACCES);
  nonce.append(server_nonce.data(),server_nonce.size());
  if(!viewer_io(fd,proof.data(),proof.size(),false,deadline) ||
     !viewer_equal(std::string_view(proof.data(),proof.size()),viewer_proof(token,"server",nonce)))return fail(EACCES);
  auto client=viewer_proof(token,"client",nonce);
  if(!viewer_io(fd,client.data(),client.size(),true,deadline))return fail(EIO);
  return fd;
}
}
