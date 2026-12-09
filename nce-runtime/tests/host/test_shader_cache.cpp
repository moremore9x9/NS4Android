#include "nce/shader_cache.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <unistd.h>

using namespace ns4::nce;
namespace {
std::vector<uint32_t> module(uint32_t stage){
  return {0x07230203,0x00010000,0,16,0,(5u<<16)|15u,stage,1,0x6e69616d,0};
}
std::string digest(std::span<const uint8_t> data){
  // Digest controlado para TESTE somente. Produção usa o SHA-256 de nso.cpp.
  const auto *u=reinterpret_cast<const uint32_t *>(data.data());
  return std::string(64,u[6]==0?'a':u[6]==4?'b':'c');
}
void write(const std::filesystem::path &p,const std::vector<uint32_t>&v){
  std::ofstream o(p,std::ios::binary);o.write(reinterpret_cast<const char*>(v.data()),v.size()*4);
}
void ensure(bool condition){if(!condition)throw std::logic_error("test failed");}
void fails(auto fn){try{fn();}catch(const std::exception&){return;}throw std::logic_error("expected fail-closed");}
}
int main(){
  const std::array<VulkanVertexAttribute,2> a{{{0,0x38800000,0},{1,0x38800001,8}}};
  const std::array<VulkanVertexAttribute,1> b{{{0,0x38400000,0}}};
  ensure(vertex_layout_tag(16,a)=="s16-a0_38800000_o0-a1_38800001_o8");
  ensure(vertex_layout_tag(12,b)=="s12-a0_38400000_o0");
  fails([&]{(void)vertex_layout_tag(8,b);});
  fails([&]{(void)vertex_layout_tag(20,std::array<VulkanVertexAttribute,2>{{a[0],a[0]}});});
  fails([&]{(void)vertex_layout_tag(12,std::array<VulkanVertexAttribute,1>{{{0,0x38000000,0}}});});
  const auto root=std::filesystem::temp_directory_path()/("ns4-shader-cache-test-"+std::to_string(getpid()));
  std::filesystem::create_directories(root/"cache");
  const auto cleanup=[&]{std::filesystem::remove_all(root);};
  try {
    const auto va=module(0),vb=module(4);
    write(root/"cache"/(std::string(64,'a')+".spv"),va);
    write(root/"cache"/(std::string(64,'b')+".spv"),vb);
    ShaderPairKey key{{std::string(64,'1'),std::string(64,'2')},vertex_layout_tag(12,b)};
    fails([&]{(void)load_shader_pair_cache(root,key,digest);});
    {
      std::ofstream out(root/"shader_pairs.v1");
      out<<"NS4_SHADER_PAIRS_V1\n"<<key.maxwell_sha256[0]<<' '<<key.maxwell_sha256[1]<<' '
         <<key.vertex_layout<<' '<<std::string(64,'a')<<' '<<std::string(64,'b')<<'\n';
    }
    const auto good=load_shader_pair_cache(root,key,digest);
    ensure(good.vertex==va && good.fragment==vb);
    key.maxwell_sha256[0]=std::string(64,'3');
    fails([&]{(void)load_shader_pair_cache(root,key,digest);});
    key.maxwell_sha256[0]=std::string(64,'1');
    key.vertex_layout="s16-a0_38800000_o0-a1_38800001_o8";
    fails([&]{(void)load_shader_pair_cache(root,key,digest);});
    key.vertex_layout=vertex_layout_tag(12,b);
    write(root/"cache"/(std::string(64,'b')+".spv"),module(0));
    fails([&]{(void)load_shader_pair_cache(root,key,digest);});
    cleanup();
  }catch(...){cleanup();throw;}
  std::cout<<"shader cache: layouts 8074/8086, manifest, hashes, stages, negativos PASS\n";
}
