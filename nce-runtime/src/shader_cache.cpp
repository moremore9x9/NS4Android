#include "nce/shader_cache.hpp"
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace ns4::nce {
namespace {
[[noreturn]] void bad(const char *reason){throw std::runtime_error(std::string("SHADER_CACHE: ")+reason);}
bool hex64(const std::string &s) {
  if(s.size()!=64)return false;
  return std::all_of(s.begin(),s.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');});
}
bool valid_layout(const std::string &s) {
  return !s.empty() && s.size()<=240 && std::all_of(s.begin(),s.end(),[](char c){
    return (c>='0'&&c<='9')||(c>='a'&&c<='z')||c=='-'||c=='_';
  });
}
std::vector<uint32_t> load_module(const std::filesystem::path &path,const std::string &digest,
                                  const ShaderBytesSha256 &sha,uint32_t execution_model) {
  std::ifstream file(path,std::ios::binary|std::ios::ate);
  if(!file)bad("módulo SPIR-V não encontrado");
  const auto length=file.tellg();
  if(length<20 || length>2*1024*1024 || length%4)bad("tamanho SPIR-V inválido");
  std::vector<uint32_t> data(size_t(length)/4);
  file.seekg(0);
  if(!file.read(reinterpret_cast<char*>(data.data()),length))bad("leitura incompleta de SPIR-V");
  auto bytes=std::span(reinterpret_cast<const uint8_t*>(data.data()),data.size()*4);
  if(sha(bytes)!=digest)bad("hash do SPIR-V diverge do catálogo");
  if(data[0]!=0x07230203u || (data[1]>>16)!=1 || data[3]==0 || data[4]!=0)
    bad("header SPIR-V inválido ou não suportado");
  bool stage=false;
  for(size_t i=5;i<data.size();) {
    const auto width=data[i]>>16,op=data[i]&0xffff;
    if(width==0 || width>data.size()-i)bad("instrução SPIR-V truncada");
    if(op==15) { // OpEntryPoint: palavra 1 = ExecutionModel.
      if(width<4)bad("OpEntryPoint truncado");
      if(data[i+1]==execution_model)stage=true;
    }
    i+=width;
  }
  if(!stage)bad("stage SPIR-V incompatível com VertexB/Fragment");
  return data;
}
} // namespace
std::string vertex_layout_tag(uint32_t stride,std::span<const VulkanVertexAttribute> attrs) {
  if(!stride || stride>1024 || attrs.empty() || attrs.size()>16)bad("layout de vértices fora do contrato");
  std::ostringstream key;
  key<<'s'<<stride;
  uint32_t last=0;
  for(size_t i=0;i<attrs.size();++i) {
    const auto &a=attrs[i];
    if(a.location>=16 || (i && a.location<=last))bad("atributos duplicados/desordenados");
    const auto format=a.maxwell_format & ~0x1fu;
    const uint32_t size=format==0x38800000u?8:format==0x38400000u?12:format==0x38200000u?16:
      (format==0x31e00000u || format==0x11400000u || format==0x29400000u)?4:0;
    if(!size || (a.maxwell_format&0x1fu)!=a.location || a.offset>stride || size>stride-a.offset)
      bad("atributo Maxwell fora dos formatos suportados");
    last=a.location;
    key<<"-a"<<a.location<<'_'<<std::hex<<std::setw(8)<<std::setfill('0')<<a.maxwell_format
       <<std::dec<<"_o"<<a.offset;
  }
  return key.str();
}
ShaderPairSpirv load_shader_pair_cache(const std::filesystem::path &dir,
                                       const ShaderPairKey &key,const ShaderBytesSha256 &sha) {
  if(!sha || !hex64(key.maxwell_sha256[0]) || !hex64(key.maxwell_sha256[1]) ||
     !valid_layout(key.vertex_layout))bad("identidade de shader incompleta/inválida");
  std::ifstream manifest(dir/"shader_pairs.v1");
  if(!manifest)bad("shader_pairs.v1 ausente: traduza e registre antes de executar o novo draw");
  std::string line;
  if(!std::getline(manifest,line) || line!="NS4_SHADER_PAIRS_V1")bad("versão de catálogo inválida");
  std::array<std::string,2> found{};
  bool matched=false;
  unsigned rows=0;
  while(std::getline(manifest,line)) {
    if(line.empty() || line[0]=='#')continue;
    if(++rows>1024)bad("catálogo excede o limite");
    std::istringstream in(line);
    std::string vs,fs,layout,vs_spv,fs_spv,extra;
    if(!(in>>vs>>fs>>layout>>vs_spv>>fs_spv) || in>>extra || !hex64(vs) || !hex64(fs) ||
       !hex64(vs_spv) || !hex64(fs_spv) || !valid_layout(layout))bad("linha de catálogo inválida");
    if(vs==key.maxwell_sha256[0] && fs==key.maxwell_sha256[1] && layout==key.vertex_layout) {
      if(matched)bad("identidade duplicada no catálogo");
      matched=true;
      found={std::move(vs_spv),std::move(fs_spv)};
    }
  }
  if(!matched)throw std::runtime_error("SHADER_CACHE_MISS vertex="+key.maxwell_sha256[0]+
      " fragment="+key.maxwell_sha256[1]+" layout="+key.vertex_layout+
      " (registre SPIR-V compatível com este estado)");
  return {load_module(dir/"cache"/(found[0]+".spv"),found[0],sha,0),
          load_module(dir/"cache"/(found[1]+".spv"),found[1],sha,4)};
}
} // namespace ns4::nce
