#include "nce/nvn_commands.hpp"
#include <algorithm>
#include <cstring>
#include <set>
#include <cmath>
namespace ns4::nce {
// Adapted command-list ownership and record-time payload copying from P5R
// c1ac91102749e2335971aaad658b70f20270feab runtime/src/nvn/{nvn_cmd,nvn_state,nvn_program,nvn_queue}.cpp.
// Unlike the donor, native handles and execution remain authoritative here.
namespace {
constexpr size_t max_bytes=32*1024*1024,max_lists=4096,max_commands=16384;
bool one(std::string_view n,std::initializer_list<std::string_view> names){return std::find(names.begin(),names.end(),n)!=names.end();}
size_t cost(const NvnCommand& c){size_t n=sizeof(c)+c.name.size()+c.referenced_generations.size()*8+c.textures.size()*sizeof(NvnResourceRef);for(auto &b:c.blobs)n+=sizeof(b)+b.bytes.size();return n;}
size_t cost(const std::vector<NvnCommand>& cs){size_t n=0;for(auto &c:cs)n+=cost(c);return n;}
uint64_t word(const NvnBlob& b,size_t off){uint64_t v=0;if(off<=b.bytes.size()&&b.bytes.size()-off>=8)std::memcpy(&v,b.bytes.data()+off,8);return v;}
}
bool nvn_queue_scope(std::string_view name) {
  return one(name,{"nvnQueueSubmitCommands","nvnQueueFlush","nvnQueueFinish","nvnQueuePresentTexture",
                   "nvnQueueFenceSync","nvnQueueWaitSync"});
}
bool nvn_command_worthy(std::string_view n){return nvn_queue_scope(n)||n.starts_with("nvnCommandBuffer")||one(n,{"nvnQueueSubmitCommands","nvnTexturePoolInitialize","nvnSamplerPoolInitialize","nvnSamplerInitialize","nvnTexturePoolRegisterTexture","nvnSamplerPoolRegisterSampler","nvnSamplerPoolRegisterSamplerBuilder","nvnTexturePoolFinalize","nvnSamplerPoolFinalize","nvnSamplerFinalize","nvnTexturePoolRegisterImage","nvnDeviceFinalizeCommandHandle","nvnProgramSetShaders","nvnProgramSetShadersExt","nvnProgramInitialize","nvnProgramFinalize"});}
bool nvn_command_lifecycle(std::string_view n){return nvn_queue_scope(n)||n.starts_with("nvnCommandBufferGet")||one(n,{"nvnCommandBufferInitialize","nvnCommandBufferFinalize","nvnCommandBufferAddCommandMemory","nvnCommandBufferAddControlMemory","nvnCommandBufferSetMemoryCallback","nvnCommandBufferSetMemoryCallbackData","nvnCommandBufferSetCommandMemoryCallbackEnabled","nvnCommandBufferIsRecording","nvnCommandBufferSetDebugLabel","nvnCommandBufferBeginRecording","nvnCommandBufferEndRecording","nvnDeviceFinalizeCommandHandle","nvnProgramInitialize","nvnProgramFinalize","nvnProgramSetShaders","nvnProgramSetShadersExt","nvnQueueSubmitCommands","nvnTexturePoolInitialize","nvnSamplerPoolInitialize","nvnSamplerInitialize","nvnTexturePoolRegisterTexture","nvnSamplerPoolRegisterSampler","nvnSamplerPoolRegisterSamplerBuilder","nvnTexturePoolFinalize","nvnSamplerPoolFinalize","nvnSamplerFinalize","nvnTexturePoolRegisterImage"});}
bool nvn_command_return(std::string_view n){return nvn_queue_scope(n)||one(n,{"nvnCommandBufferInitialize","nvnCommandBufferBeginRecording","nvnCommandBufferEndRecording","nvnProgramSetShaders","nvnProgramSetShadersExt","nvnQueueSubmitCommands","nvnTexturePoolInitialize","nvnSamplerPoolInitialize","nvnSamplerInitialize","nvnTexturePoolRegisterTexture","nvnSamplerPoolRegisterSampler","nvnSamplerPoolRegisterSamplerBuilder"});}
NvnCommand nvn_capture_command(std::string_view n,const Context& c,const NvnRead& read){
  NvnCommand cmd;cmd.name=n;std::copy_n(c.x,8,cmd.x.begin());for(unsigned i=0;i<8;++i)cmd.fp[i]=c.v[i].lo;
  auto copy=[&](unsigned arg,uint64_t addr,size_t len){if(!len)return true;if(!read||!addr||len>65536||addr>UINT64_MAX-len){cmd.read_failed=true;return false;}NvnBlob b{arg,addr,std::vector<uint8_t>(len)};if(!read(addr,b.bytes)){cmd.read_failed=true;return false;}cmd.blobs.push_back(std::move(b));return true;};
  auto array=[&](unsigned arg,uint64_t count,size_t width,size_t max){if(count>max){cmd.read_failed=true;return false;}return copy(arg,c.x[arg],size_t(count)*width);};
  if(one(n,{"nvnQueueSubmitCommands","nvnCommandBufferCallCommands","nvnCommandBufferCopyCommands"}))cmd.decoded=array(2,uint32_t(c.x[1]),8,1024);
  else if(n=="nvnCommandBufferSetRenderTargets"){
    const auto count=uint32_t(c.x[1]);cmd.decoded=array(2,count,8,8);if(c.x[3]){bool ok=array(3,count,8,8);cmd.decoded=cmd.decoded&&ok;if(ok)for(size_t k=0;k<count;++k)if(word(cmd.blobs.back(),k*8))cmd.decoded=false;}if(c.x[5])cmd.decoded=false; // opaque views require getters
  }else if(one(n,{"nvnCommandBufferClearColor","nvnCommandBufferClearColori","nvnCommandBufferClearColorui"}))cmd.decoded=copy(2,c.x[2],16);
  else if(n=="nvnCommandBufferSetBlendColor")cmd.decoded=copy(1,c.x[1],16);
  else if(one(n,{"nvnCommandBufferBindTextures","nvnCommandBufferBindSeparateTextures","nvnCommandBufferBindSeparateSamplers","nvnCommandBufferBindImages"}))cmd.decoded=array(4,uint32_t(c.x[3]),8,64);
  else if(n=="nvnCommandBufferUpdateUniformBuffer")cmd.decoded=c.x[4]<=65536&&copy(5,c.x[5],size_t(c.x[4]));
  else if(n=="nvnProgramSetShaders"||n=="nvnProgramSetShadersExt"){
    const auto count=uint32_t(c.x[1]);const size_t stride=n.ends_with("Ext")?24:16;
    cmd.decoded=array(2,count,stride,6);if(cmd.decoded&&count){auto descriptors=cmd.blobs.front();for(size_t k=0;k<count;++k){auto ctrl=word(descriptors,k*stride+8);if(!ctrl||ctrl>UINT64_MAX-0x758){cmd.read_failed=true;cmd.decoded=false;continue;}if(!copy(8+unsigned(k)*2,ctrl,4)||!copy(9+unsigned(k)*2,ctrl+0x6f8,0x60))cmd.decoded=false;}} // donor control fields, not yet parsed or asserted compatible
  }else if(one(n,{"nvnCommandBufferClearTexture","nvnCommandBufferClearTexturei","nvnCommandBufferClearTextureui"})){
    cmd.decoded=copy(3,c.x[3],24)&&copy(4,c.x[4],16)&&!c.x[2]; // opaque non-null views still require getters
  }else if(n=="nvnCommandBufferCopyBufferToTexture"){
    cmd.decoded=copy(4,c.x[4],24)&&!c.x[3];
  }else if(n=="nvnCommandBufferBindVertexAttribState"||n=="nvnCommandBufferBindVertexStreamState"){
    array(2,uint32_t(c.x[1]),n.ends_with("AttribState")?4:8,32);cmd.decoded=false; // donor stride, no interpretation of opaque state
  }else if(n=="nvnCommandBufferCopyTextureToTexture"){cmd.decoded=copy(3,c.x[3],24)&&copy(6,c.x[6],24)&&!c.x[2]&&!c.x[5];
  }else if(one(n,{"nvnCommandBufferBindProgram","nvnCommandBufferBindUniformBuffer","nvnCommandBufferBindStorageBuffer","nvnCommandBufferBindTexture","nvnCommandBufferBindVertexBuffer","nvnCommandBufferSetTexturePool","nvnCommandBufferSetSamplerPool","nvnCommandBufferDrawArrays","nvnCommandBufferDrawArraysInstanced","nvnCommandBufferDrawElements","nvnCommandBufferDrawElementsBaseVertex","nvnCommandBufferDrawElementsInstanced","nvnCommandBufferDispatchCompute","nvnCommandBufferClearDepthStencil","nvnCommandBufferSetViewport","nvnCommandBufferSetScissor","nvnCommandBufferSetStencilMask","nvnCommandBufferSetStencilRef","nvnCommandBufferSetStencilValueMask","nvnCommandBufferBarrier","nvnCommandBufferSetDepthRange","nvnCommandBufferSetRasterizerDiscard","nvnCommandBufferSetRenderEnable","nvnCommandBufferSetPrimitiveRestart","nvnCommandBufferSetPolygonOffsetClamp","nvnCommandBufferSetShaderScratchMemory","nvnCommandBufferSetTiledCacheAction","nvnCommandBufferSetTiledCacheTileSize","nvnCommandBufferReportValue"}))cmd.decoded=true;
  return cmd;
}
void NvnCommands::initialize(uint64_t cb,bool success,uint64_t device){finalize(cb);if(success&&cb&&buffers_.size()<4096&&generation_!=UINT64_MAX){buffers_[cb]={++generation_,device,false,false,{}};++stats_.buffers;}}
void NvnCommands::finalize(uint64_t cb){auto b=buffers_.find(cb);if(b!=buffers_.end()){bytes_-=cost(b->second.commands);buffers_.erase(b);}for(auto i=lists_.begin();i!=lists_.end();)if(i->second.buffer==cb){bytes_-=cost(i->second.commands);i=lists_.erase(i);}else ++i;}
void NvnCommands::begin(uint64_t cb){auto b=buffers_.find(cb);if(b==buffers_.end()||generation_==UINT64_MAX){++stats_.dropped;return;}const bool nested=b->second.active;if(nested)++stats_.dropped;bytes_-=cost(b->second.commands);b->second={++generation_,b->second.device,true,!nested,{}};}
void NvnCommands::append(uint64_t cb,NvnCommand cmd){
  auto b=buffers_.find(cb);
  if(b==buffers_.end() || !b->second.active){++stats_.dropped;return;}
  if(one(cmd.name,{"nvnCommandBufferCallCommands","nvnCommandBufferCopyCommands"})){
    const auto n=uint32_t(cmd.x[1]);
    if(n && (cmd.blobs.empty() || cmd.blobs[0].bytes.size()!=size_t(n)*8))cmd.decoded=false;
    if(cmd.decoded)for(size_t i=0;i<n;++i){
      const auto *child=list(word(cmd.blobs[0],i*8));
      if(!child || child->device!=b->second.device){cmd.decoded=false;break;}
      cmd.referenced_generations.push_back(child->generation);
    }
    if(cmd.name=="nvnCommandBufferCopyCommands"){
      if(auto expanded=flatten(cmd)){
        for(auto &op:*expanded)append(cb,std::move(op));
        return;
      }
      cmd.decoded=false;
    }
  }
  auto &r=b->second;size_t n=cost(cmd);if(r.commands.size()>=max_commands||n>max_bytes-bytes_){r.complete=false;++stats_.dropped;return;}if(cmd.read_failed||!cmd.decoded)r.complete=false;bytes_+=n;r.commands.push_back(std::move(cmd));++stats_.commands;}
void NvnCommands::erase_handle(uint64_t handle){auto i=lists_.find(handle);if(i!=lists_.end()){bytes_-=cost(i->second.commands);lists_.erase(i);}}
bool NvnCommands::end(uint64_t cb,uint64_t handle){auto b=buffers_.find(cb);if(b==buffers_.end()||!b->second.active){++stats_.dropped;return false;}auto &r=b->second;r.active=false;erase_handle(handle);if(!handle||lists_.size()>=max_lists){bytes_-=cost(r.commands);r.commands.clear();++stats_.dropped;return false;}lists_.emplace(handle,NvnList{cb,r.generation,r.device,r.complete,std::move(r.commands)});r.commands.clear();++stats_.lists;return true;}
const NvnList* NvnCommands::list(uint64_t h)const{auto it=lists_.find(h);return it==lists_.end()?nullptr:&it->second;}
void NvnCommands::erase_program(uint64_t p){auto i=programs_.find(p);if(i!=programs_.end()){bytes_-=cost(i->second);programs_.erase(i);}}
void NvnCommands::program(NvnCommand cmd,bool success){auto p=cmd.x[0];erase_program(p);if(!success||!p||programs_.size()>=4096||cost(cmd)>max_bytes-bytes_){++stats_.dropped;return;}bytes_+=cost(cmd);programs_.emplace(p,std::move(cmd));++stats_.programs;}
const NvnCommand* NvnCommands::program(uint64_t p)const{auto it=programs_.find(p);return it==programs_.end()?nullptr:&it->second;}
std::optional<std::vector<NvnCommand>> NvnCommands::flatten(const NvnCommand& cmd) const {
  std::vector<NvnCommand> out; std::set<uint64_t> path; size_t bytes=0;std::optional<uint64_t> device;
  std::function<bool(const NvnCommand&,unsigned)> visit=[&](const NvnCommand &op,unsigned depth){
    if(depth>8||!op.decoded||op.read_failed)return false;
    if(one(op.name,{"nvnQueueSubmitCommands","nvnCommandBufferCallCommands","nvnCommandBufferCopyCommands"})){
      const auto n=uint32_t(op.x[1]);if(!n)return true;
      if(n>1024||op.blobs.empty()||op.blobs[0].argument!=2||op.blobs[0].bytes.size()!=size_t(n)*8)return false;
      for(size_t i=0;i<n;++i){auto h=word(op.blobs[0],i*8);auto l=list(h);if(!l||!l->complete||!path.insert(h).second)return false;
        if(device && *device!=l->device)return false;
        device=l->device;
        if(op.name!="nvnQueueSubmitCommands" &&
           (op.referenced_generations.size()!=n || op.referenced_generations[i]!=l->generation))return false;
        for(const auto &child:l->commands)if(!visit(child,depth+1))return false;
        path.erase(h);
      }return true;
    }
    const auto n=cost(op);if(out.size()>=max_commands||n>max_bytes-bytes)return false;
    bytes+=n;out.push_back(op);return true;
  };
  if(!visit(cmd,0))return {};
  return out;
}
NvnSubmit NvnCommands::submit(const NvnCommand& cmd){++stats_.submits;NvnSubmit r;r.handles=uint32_t(cmd.x[1]);r.complete=cmd.decoded&&!cmd.read_failed;if(!r.handles)return r;if(cmd.blobs.empty()||r.handles>1024||cmd.blobs[0].bytes.size()!=r.handles*8){r.complete=false;return r;}for(size_t k=0;k<r.handles;++k){auto l=list(word(cmd.blobs[0],k*8));if(!l){r.complete=false;continue;}++r.known;++stats_.matched;r.complete&=l->complete;r.commands+=l->commands.size();for(auto &c:l->commands){r.draws+=c.name.starts_with("nvnCommandBufferDraw");r.undecoded+=!c.decoded;r.read_failures+=c.read_failed;}}auto flat=flatten(cmd);r.complete=bool(flat);if(flat){r.commands=flat->size();r.draws=0;for(auto &op:*flat)r.draws+=op.name.starts_with("nvnCommandBufferDraw");}return r;}
std::optional<NvnClearWork> nvn_full_texture_clear(const NvnCommand& op,const NvnObjects& objects){
  if(op.name!="nvnCommandBufferClearTexture"||!op.decoded||op.read_failed||op.x[2]||op.x[5]!=15||op.blobs.size()!=2)return {};
  auto texture=objects.snapshot(op.x[1]);if(!texture||!op.object_generation||texture->generation!=op.object_generation||texture->kind!=NvnObjectKind::Texture||texture->values.size()!=10)return {};
  const auto &v=texture->values; // donor NVN RGBA8_UNORM 0x25, 2D target 1, no MSAA/layers/mip views.
  if(!v[2]||!v[3]||v[2]>2048||v[3]>2048||v[4]!=1||v[5]!=1||v[6]!=0x25||v[7]!=1||v[9])return {};
  if(!objects.texture_storage(op.x[1],texture->generation,v[2]*v[3]*4))return {};
  const auto &region=op.blobs[0],&value=op.blobs[1];if(region.argument!=3||value.argument!=4||region.bytes.size()!=24||value.bytes.size()!=16)return {};
  std::array<uint32_t,6> box{};std::memcpy(box.data(),region.bytes.data(),24);
  if(box!=std::array<uint32_t,6>{0,0,0,uint32_t(v[2]),uint32_t(v[3]),1})return {};
  NvnClearWork w{op.x[1],texture->generation,uint32_t(v[2]),uint32_t(v[3]),{}};std::memcpy(w.color.data(),value.bytes.data(),16);
  for(auto f:w.color)if(!std::isfinite(f)||f<0||f>1)return {};
  return w;
}
void nvn_capture_render_targets(NvnCommand &op,const NvnObjects &objects) {
  if(op.name!="nvnCommandBufferSetRenderTargets" || !op.decoded || op.blobs.empty())return;
  if(const auto depth=objects.snapshot(op.x[4]);depth && depth->kind==NvnObjectKind::Texture)
    op.depth_target={op.x[4],depth->generation};
  for(size_t i=0;i<uint32_t(op.x[1]);++i) {
    const auto address=word(op.blobs.front(),i*8);
    const auto texture=objects.snapshot(address);
    op.textures.push_back({address,texture && texture->kind==NvnObjectKind::Texture?texture->generation:0});
  }
}

namespace {
bool report_pass_state(const NvnCommand &op) {
  const std::string_view name=op.name;
  // Estas mudanças ficam no estado local da lista. Nenhuma delas lê ou
  // modifica uma attachment quando a lista inteira só emite relatórios.
  return one(name,{"nvnCommandBufferSetRenderTargets","nvnCommandBufferSetShaderScratchMemory",
    "nvnCommandBufferSetSamplerPool","nvnCommandBufferSetTexturePool","nvnCommandBufferSetScissor",
    "nvnCommandBufferSetViewport","nvnCommandBufferSetTiledCacheAction","nvnCommandBufferSetTiledCacheTileSize",
    "nvnCommandBufferBindDepthStencilState","nvnCommandBufferSetStencilValueMask","nvnCommandBufferSetStencilMask",
    "nvnCommandBufferSetStencilRef","nvnCommandBufferBindBlendState","nvnCommandBufferBindChannelMaskState",
    "nvnCommandBufferBindColorState","nvnCommandBufferBindMultisampleState","nvnCommandBufferBindPolygonState",
    "nvnCommandBufferSetPolygonOffsetClamp"}) ||
    (name=="nvnCommandBufferBarrier" && (op.x[1]==2 || op.x[1]==0x12));
}
}
NvnReplayPlan nvn_plan_private_replay(std::span<const NvnCommand> commands,const NvnObjects &objects,size_t limit) {
  NvnReplayPlan plan;
  std::optional<NvnResourceRef> attachment;
  std::optional<std::array<uint32_t,4>> scissor;
  bool full_mask=false;
  auto fail=[](std::string message){return NvnReplayPlan{{},std::move(message)};};
  const bool reports_only=std::all_of(commands.begin(),commands.end(),[](const auto &op){
    return op.name=="nvnCommandBufferReportValue" || report_pass_state(op);
  });
  for(const auto &op:commands) {
    if(!op.decoded || op.read_failed)return fail("INCOMPLETE:"+op.name);
    if(reports_only && report_pass_state(op)) {
      if(op.name=="nvnCommandBufferSetRenderTargets"){
        const auto live=[&](const auto &ref){
          const auto object=objects.snapshot(ref.address);
          return object && object->kind==NvnObjectKind::Texture && object->generation==ref.generation;
        };
        if(op.textures.size()!=uint32_t(op.x[1]) || op.x[5] ||
           (op.x[4] && (op.depth_target.address!=op.x[4] || !live(op.depth_target))) ||
           std::any_of(op.textures.begin(),op.textures.end(),[&](const auto &ref){return ref.address && !live(ref);}))
          return fail("STALE_REPORT_PASS_ATTACHMENT");
      }
      continue;
    }
    if(op.name=="nvnCommandBufferSetRenderTargets"){
      if(op.textures.size()!=1 || op.x[4] || op.x[5])
        return fail("ATTACHMENT_PROFILE:"+op.name);
      attachment=op.textures.front();
      continue;
    }
    if(op.name=="nvnCommandBufferSetScissor"){
      scissor=std::array<uint32_t,4>{uint32_t(op.x[1]),uint32_t(op.x[2]),uint32_t(op.x[3]),uint32_t(op.x[4])};
      continue;
    }
    if(op.name=="nvnCommandBufferBindChannelMaskState"){
      const auto mask=std::find_if(op.blobs.begin(),op.blobs.end(),[](const auto &blob){return blob.argument==64;});
      full_mask=mask!=op.blobs.end() && mask->bytes.size()==256;
      if(full_mask)for(size_t i=0;i<4;++i)full_mask&=word(*mask,i*8)==1;
      continue;
    }
    if(plan.operations.size()==limit)return fail("OPERATION_BUDGET");
    if(op.name=="nvnCommandBufferReportValue"){
      // SDK+0x442520 escreve W1 no payload de B197 e X2 no endereço.
      if(!op.x[2] || op.x[2]%16 || op.x[2]>(1ull<<40)-16)
        return fail("REPORT_DESTINATION");
      plan.operations.emplace_back(NvnReportWork{op.x[2],uint32_t(op.x[1])});
      continue;
    }
    if(op.name=="nvnCommandBufferClearTexture"){
      auto work=nvn_full_texture_clear(op,objects);
      if(!work)return fail("TEXTURE_PROFILE:"+op.name);
      plan.operations.push_back(*work);
      continue;
    }
    if(op.name!="nvnCommandBufferClearColor")return fail("UNSUPPORTED:"+op.name);
    if(!attachment || !scissor || !full_mask || op.x[1] || op.x[3]!=15 || op.blobs.size()!=1)
      return fail("CLEAR_COLOR_STATE");
    const auto texture=objects.snapshot(attachment->address);
    if(!texture || texture->kind!=NvnObjectKind::Texture ||
       texture->generation!=attachment->generation || texture->values.size()!=10)
      return fail("STALE_COLOR_ATTACHMENT");
    const auto &values=texture->values;
    const uint32_t width=uint32_t(values[2]),height=uint32_t(values[3]);
    if(!width || !height || width>2048 || height>2048 ||
       values[4]!=1 || values[5]!=1 || values[6]!=0x25 || values[7]!=1 || values[9] ||
       *scissor!=std::array<uint32_t,4>{0,0,width,height} ||
       !objects.texture_storage(attachment->address,attachment->generation,uint64_t(width)*height*4))
      return fail("CLEAR_COLOR_PROFILE");
    const auto &blob=op.blobs.front();
    if(blob.argument!=2 || blob.bytes.size()!=16)return fail("CLEAR_COLOR_PAYLOAD");
    NvnClearWork work{attachment->address,attachment->generation,width,height,{}};
    std::memcpy(work.color.data(),blob.bytes.data(),16);
    for(float component:work.color)if(!std::isfinite(component) || component<0 || component>1)
      return fail("CLEAR_COLOR_VALUE");
    plan.operations.push_back(work);
  }
  if(plan.operations.empty())return fail("NO_EXECUTABLE_EFFECT");
  return plan;
}
uint64_t nvn_report_ticks(uint64_t ns) {
  return (ns/625)*384+(ns%625)*384/625;
}

bool nvn_write_private_report(std::span<uint8_t> backing,size_t offset,uint32_t value,uint64_t ticks) {
  if(offset%16 || offset>backing.size() || backing.size()-offset<16)return false;
  const std::array<uint32_t,4> words{value,0,uint32_t(ticks),uint32_t(ticks>>32)};
  for(size_t i=0;i<words.size();++i)
    for(unsigned j=0;j<4;++j)backing[offset+i*4+j]=uint8_t(words[i]>>(j*8));
  return true;
}
bool nvn_verify_clear(const NvnClearWork& w,std::span<const uint8_t> bytes){
  if(!w.width||!w.height||w.width>2048||w.height>2048||bytes.size()!=uint64_t(w.width)*w.height*4)return false;
  std::array<int,4> expected{};for(size_t i=0;i<4;++i){if(!std::isfinite(w.color[i])||w.color[i]<0||w.color[i]>1)return false;expected[i]=int(std::lround(w.color[i]*255));}
  for(size_t i=0;i<bytes.size();++i){int e=expected[i%4];if(std::abs(int(bytes[i])-e)>(e==0||e==255?0:1))return false;}
  return true;
}
std::optional<std::vector<NvnShaderStage>> nvn_shader_stages(const NvnCommand& cmd){
  if(!cmd.decoded||cmd.read_failed||!one(cmd.name,{"nvnProgramSetShaders","nvnProgramSetShadersExt"}))return {};
  auto n=uint32_t(cmd.x[1]);size_t stride=cmd.name.ends_with("Ext")?24:16;
  if(!n||n>6||cmd.blobs.size()!=1+2*n||cmd.blobs[0].bytes.size()!=n*stride)return {};
  auto rd=[](const std::vector<uint8_t>& b,size_t off){uint32_t v=0;std::memcpy(&v,b.data()+off,4);return v;};
  std::vector<NvnShaderStage> stages;
  for(size_t i=0;i<n;++i){const auto &magic=cmd.blobs[1+i*2],&fields=cmd.blobs[2+i*2];
    if(magic.argument!=8+2*i||fields.argument!=9+2*i||magic.bytes.size()!=4||fields.bytes.size()!=0x60||rd(magic.bytes,0)!=0x98761234)return {};
    NvnShaderStage st;st.gpu=word(cmd.blobs[0],i*stride);st.program_size=rd(fields.bytes,0);st.const_size=rd(fields.bytes,4);st.const_offset=rd(fields.bytes,8);st.size=rd(fields.bytes,12);st.start=rd(fields.bytes,16);
    if(!st.gpu||!st.size||st.size>2*1024*1024||st.gpu>UINT64_MAX-st.size||!st.program_size||st.start>=st.size||st.program_size>st.size-st.start||st.const_offset>st.size||st.const_size>st.size-st.const_offset)return {};
    // The donor's translator consumes these fields only. Never claim the other bytes were captured.
    st.control.resize(0x880);std::copy(magic.bytes.begin(),magic.bytes.end(),st.control.begin());std::copy(fields.bytes.begin(),fields.bytes.end(),st.control.begin()+0x6f8);stages.push_back(std::move(st));
  }return stages;
}
std::vector<NvnGetter> nvn_state_getters(const NvnCommand& cmd){
  std::vector<NvnGetter> out;
  auto add=[&](std::string n,uint64_t a,uint64_t i=0){out.push_back({std::move(n),a,i});};
  auto outputs=[&](std::string n,uint64_t a,uint64_t i,uint8_t arg,std::array<uint8_t,4> widths){out.push_back({std::move(n),a,i,arg,widths});};
  auto a=cmd.x[1];if(!a)return out;
  if(cmd.name=="nvnCommandBufferBindPolygonState")for(auto n:{"CullFace","FrontFace","PolygonMode","PolygonOffsetEnables"})add(std::string("nvnPolygonStateGet")+n,a);
  else if(cmd.name=="nvnCommandBufferBindColorState"){for(unsigned i=0;i<8;++i)add("nvnColorStateGetBlendEnable",a,i);add("nvnColorStateGetAlphaTest",a);add("nvnColorStateGetLogicOp",a);}
  else if(cmd.name=="nvnCommandBufferBindMultisampleState")for(auto n:{"MultisampleEnable","Samples","AlphaToCoverageEnable","AlphaToCoverageDither","RasterSamples"})add(std::string("nvnMultisampleStateGet")+n,a);
  else if(cmd.name=="nvnCommandBufferBindDepthStencilState"){
    for(auto n:{"DepthTestEnable","DepthWriteEnable","DepthFunc","StencilTestEnable"})add(std::string("nvnDepthStencilStateGet")+n,a);
    for(unsigned i=1;i<=2;++i){add("nvnDepthStencilStateGetStencilFunc",a,i);outputs("nvnDepthStencilStateGetStencilOp",a,i,2,{4,4,4,0});}
  }else if(cmd.name=="nvnCommandBufferBindBlendState"){
    add("nvnBlendStateGetBlendTarget",a);outputs("nvnBlendStateGetBlendFunc",a,0,1,{4,4,4,4});outputs("nvnBlendStateGetBlendEquation",a,0,1,{4,4,0,0});
    for(auto n:{"AdvancedMode","AdvancedOverlap","AdvancedPremultipliedSrc","AdvancedNormalizedDst"})add(std::string("nvnBlendStateGet")+n,a);
  }else if(cmd.name=="nvnCommandBufferBindChannelMaskState"){
    for(unsigned i=0;i<8;++i)outputs("nvnChannelMaskStateGetChannelMask",a,i,2,{4,4,4,4});
  }else if((cmd.name=="nvnCommandBufferBindVertexStreamState"||cmd.name=="nvnCommandBufferBindVertexAttribState")&&cmd.x[1]<=32&&cmd.x[2]&&cmd.x[2]<=UINT64_MAX-cmd.x[1]*8&&!cmd.read_failed){
    const bool attrib=cmd.name.ends_with("AttribState");for(uint64_t i=0;i<cmd.x[1];++i){auto ptr=cmd.x[2]+i*(attrib?4:8);
      if(attrib){outputs("nvnVertexAttribStateGetFormat",ptr,0,1,{4,8,0,0});add("nvnVertexAttribStateGetStreamIndex",ptr);}
      else{add("nvnVertexStreamStateGetStride",ptr);add("nvnVertexStreamStateGetDivisor",ptr);}
    }
  }return out;
}
bool nvn_finish_state(NvnCommand& cmd,std::span<const uint64_t> values){auto getters=nvn_state_getters(cmd);size_t expected=0;for(auto &g:getters){if(!g.output_arg)++expected;else for(auto w:g.widths)expected+=w!=0;}
  if(getters.empty()||expected!=values.size())return false;
  NvnBlob b{64,0,std::vector<uint8_t>(values.size()*8)};std::memcpy(b.bytes.data(),values.data(),b.bytes.size());cmd.blobs.push_back(std::move(b));
  // Os campos foram decodificados. A admissão Vulkan ainda verifica o perfil.
  cmd.decoded=true;return true;
}
}
