#include "nce/viewer_transport.hpp"
#include <thread>
#include <stdexcept>
using namespace ns4::nce;
int main(){
  const std::string key(64,'a'),nonce(128,'b');
  if(viewer_proof(key,"server",nonce)!="847c11b47b455f4632b6d83c396faf3a20bb0aea0a695a2ac6f145c9e0f17852" || viewer_proof(key,"client",nonce)==viewer_proof(key,"server",nonce) || !viewer_proof("bad","server",nonce).empty())return 1;
  if(viewer_tcp_connect(0,key,std::chrono::steady_clock::now())!=-1)return 2;
  for(bool correct:{true,false}){
    const int server=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);if(server<0)return 3;
    sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if(bind(server,reinterpret_cast<sockaddr*>(&addr),sizeof(addr)) || listen(server,1))return 4;
    socklen_t length=sizeof(addr);if(getsockname(server,reinterpret_cast<sockaddr*>(&addr),&length))return 5;
    bool verified=false;
    std::jthread peer([&]{
      const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
      pollfd ready{server,POLLIN,0};if(poll(&ready,1,2000)<=0)return;
      const int fd=accept4(server,nullptr,nullptr,SOCK_CLOEXEC|SOCK_NONBLOCK);if(fd<0)return;
      std::array<char,64> challenge{},answer{};
      if(viewer_io(fd,challenge.data(),challenge.size(),false,deadline)){
        auto server_nonce=viewer_nonce();
        const std::string received=std::string(challenge.data(),challenge.size())+server_nonce;
        auto proof=viewer_proof(correct?key:std::string(64,'c'),"server",received);
        if(viewer_io(fd,server_nonce.data(),server_nonce.size(),true,deadline) && viewer_io(fd,proof.data(),proof.size(),true,deadline) && viewer_io(fd,answer.data(),answer.size(),false,deadline))
          verified=viewer_equal({answer.data(),answer.size()},viewer_proof(key,"client",received));
      }
      close(fd);
    });
    const int fd=viewer_tcp_connect(ntohs(addr.sin_port),key,std::chrono::steady_clock::now()+std::chrono::seconds(2));
    if(fd>=0)close(fd);
    peer.join();close(server);
    if((fd>=0)!=correct || verified!=correct)return 6;
  }
  return 0;
}
