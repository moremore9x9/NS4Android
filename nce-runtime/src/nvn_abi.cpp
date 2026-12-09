#include "nce/nvn_abi.hpp"
#include "nce/nvn_objects.hpp"
#include <limits>
namespace ns4::nce {
namespace {
bool alpha(char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z');}
bool digit(char c){return c>='0'&&c<='9';}
bool identifier(char c){return alpha(c)||digit(c)||c=='_';}
int64_t sext(uint32_t v,unsigned bits){return int64_t(v)-(v&(1u<<(bits-1))?int64_t(1)<<bits:0);}
}
bool nvn_proc_name(std::string_view n){
  if(n.size()<7||n.size()>127||!n.starts_with("nvn")||n[3]<'A'||n[3]>'Z')return false;
  for(char c:n)if(!alpha(c)&&!digit(c))return false;
  return true;
}
std::set<std::string> nvn_literal_names(const Module &m){
  std::set<std::string> out;
  const auto &b=m.segments[1].bytes;
  for(size_t i=0;i+7<b.size();++i){
    if(b[i]!='n'||b[i+1]!='v'||b[i+2]!='n'||(i&&identifier(char(b[i-1]))))continue;
    size_t end=i;while(end<b.size()&&end-i<=127&&b[end])++end;
    if(end>=b.size()||b[end]||end-i>127)continue;
    std::string_view n(reinterpret_cast<const char*>(b.data()+i),end-i);
    if(nvn_proc_name(n))out.emplace(n);
  }
  return out;
}
bool nvn_text_address(const Module &m,uint64_t off){const auto &t=m.segments[0];return !(off&3)&&off>=t.offset&&off-t.offset<t.bytes.size()&&t.bytes.size()-(off-t.offset)>=4;}
std::optional<uint64_t> nvn_export(const Module &m,std::string_view name){
  std::optional<uint64_t> found;
  for(const auto &s:m.symbols)if(s.name==name&&s.section&&s.section<0xff00&&s.type==2&&nvn_text_address(m,s.value)){
    if(found&&*found!=s.value)return {};
    found=s.value;
  }
  return found;
}
bool nvn_trace_worthy(std::string_view n){
  if(!nvn_proc_name(n))return false;
  if(nvn_object_query(n)||nvn_object_finalize(n))return true;
  for(auto s:{"BootstrapLoader","DeviceGetProcAddress","DeviceInitialize","DeviceGetInteger","MemoryPoolInitialize","MemoryPoolFinalize","BufferInitialize","TextureInitialize","SamplerInitialize","ProgramInitialize","ProgramSetShaders","CommandBufferInitialize","CommandBufferBeginRecording","CommandBufferEndRecording","CommandBufferDraw","CommandBufferDispatch","CommandBufferBind","CommandBufferSetRenderTargets","CommandBufferClear","CommandBufferCopy","CommandBufferSetStencil","CommandBufferSetBlend","QueueInitialize","QueueSubmit","QueueFlush","QueueFinish","QueuePresent","WindowInitialize","WindowAcquireTexture","SyncWait","SyncInitialize"})if(n.substr(3).starts_with(s))return true;
  return false;
}
std::optional<NvnProbeInstruction> nvn_probe_instruction(uint32_t w,uint64_t pc,uint64_t relocated){
  if((pc|relocated)&3 || pc>INT64_MAX-0x10000000ull || relocated>INT64_MAX-0x10000000ull)return {};
  if((w&0xfc000000u)==0x14000000u){const auto dest=int64_t(pc)+4*sext(w&0x3ffffff,26);if(dest<0)return {};return NvnProbeInstruction{0,uint64_t(dest),true};}
  // ADR/ADRP: recompute the immediate relative to the out-of-line instruction.
  if((w&0x1f000000u)==0x10000000u){
    const bool page=w>>31;const auto imm=sext(((w>>5)&0x7ffff)*4+((w>>29)&3),21);
    const int64_t delta=page?(int64_t(pc>>12)+imm-int64_t(relocated>>12)):(int64_t(pc)+imm-int64_t(relocated));
    if(delta<-(1<<20)||delta>=(1<<20))return {};
    const auto v=uint32_t(delta)&0x1fffff;
    return NvnProbeInstruction{(w&~0x60ffffe0u)|((v&3)<<29)|((v>>2)<<5),pc+4,false};
  }
  // STP X pair (offset or pre-index), SUB/ADD immediate, MOV register,
  // LDR/STR unsigned immediate (W/X), NOP. No PAC/BTI, BL, literal or conditional branch.
  if((w&0xffc00000u)==0xa9800000u||(w&0xffc00000u)==0xa9000000u||
     (w&0x7f000000u)==0x11000000u||(w&0x7f000000u)==0x51000000u||
     (w&0x7fe0ffe0u)==0x2a0003e0u||(w&0xbfc00000u)==0xb9400000u||
     (w&0xbfc00000u)==0xb9000000u||w==0xd503201fu)
    return NvnProbeInstruction{w,pc+4,false};
  return {};
}
}
