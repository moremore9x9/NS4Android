// Replay de intervalos já observados; somente hashes/contadores são exportados.
#include "nce/romfs.hpp"
#include "nce/nso.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>
using namespace ns4::nce;
int main(int argc,char **argv) {
  if(argc!=3)return 2;
  try {
    const auto port=std::stoul(argv[1]);
    if(!port || port>65535)return 2;
    std::string token;if(!std::getline(std::cin,token) || token.size()!=32)return 2;
    std::ifstream trace(argv[2]);if(!trace)throw std::runtime_error("trace unavailable");
    auto source=connect_romfs(uint16_t(port),token,0x01006cf00cf60000);
    std::string line;
    uint64_t count=0,total=0;
    std::vector<uint8_t> data;
    while(std::getline(trace,line)) {
      uint64_t offset=0,size=0;std::string digest,extra;
      std::istringstream row(line);
      if(!(row>>offset>>size>>digest) || row>>extra || digest.size()!=64 ||
         !std::all_of(digest.begin(),digest.end(),[](char c){return (c>='0' && c<='9')||(c>='a' && c<='f');}) ||
         ++count>100000 || size>kRomfsReadLimit || offset>source->size() || size>source->size()-offset || size>(1ull<<30)-total)
        throw std::runtime_error("invalid trace row "+std::to_string(count));
      total+=size;data.resize(size);
      if(!source->read(offset,data) || sha256_bytes(data)!=digest)
        throw std::runtime_error("read/hash mismatch row "+std::to_string(count)+" offset "+std::to_string(offset));
    }
    if(!trace.eof() || !count)throw std::runtime_error("empty or incomplete trace");
    const auto s=source->stats();
    std::cout<<"{\"status\":\"PASS\",\"verified_reads\":"<<count<<",\"verified_bytes\":"<<total
             <<",\"network_requests\":"<<s.network_requests<<",\"network_bytes\":"<<s.network_bytes
             <<",\"cache_hits\":"<<s.cache_hits<<",\"cache_fills\":"<<s.cache_fills
             <<",\"prefetch_fallbacks\":"<<s.prefetch_fallbacks<<",\"elapsed_us\":"<<s.elapsed_us
             <<",\"network_us\":"<<s.network_us<<"}\n";
    return 0;
  } catch(const std::exception &e){std::cerr<<e.what()<<'\n';return 1;}
}
