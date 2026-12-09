#include "nce/native_priority.hpp"
#include <thread>
// Reuso de helpers do harness anterior; nenhum outro caminho guest é invocado.
#define main previous_link_test_main
#include "../fixtures/entropy_profiles.hpp"
#include "link_modules.cpp"
#include "nce/thread_memory.hpp"
#include "nce/nvn_abi.hpp"
#include "nce/sparse_zero.hpp"
#include "nce/ipc.hpp"
#include "nce/worker_thread.hpp"
#include "nce/virtual_core_mask.hpp"
#include "nce/native_task.hpp"
#include "nce/process_sync.hpp"
#include "nce/host_retry_boundary.hpp"
#include "nce/host_stop_origin.hpp"
#include "nce/fault.hpp"
#include "nce/vulkan_draw_capture.hpp"
#include "nce/native_blend_capture.hpp"
#include "nce/maxwell_native_fast.hpp"
#include "nce/maxwell_batch_capture.hpp"
#include "nce/maxwell_ui_shader.hpp"
#include "nce/maxwell_textured_shader.hpp"
#include "nce/maxwell_mrt_shader.hpp"
#include "nce/viewer_transport.hpp"
#include "nce/main_stack_geometry.hpp"
#include "nce/live_pad_file.hpp"
#include "nce/android_game.hpp"
#include <condition_variable>
#include <deque>
#include <mutex>
#include <set>
#include <chrono>
#include <cinttypes>
#include <cstdlib>
#include <algorithm>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#undef main
namespace {
#ifdef NS4_ANDROID_GAME
AndroidGameConfig *android_game=nullptr;
// A janela ART pode ocupar a arena TLR histórica antes do JNI iniciar o guest.
// Reusar Arena (NOREPLACE, guard pages, RW) e só tentar outra faixa em EEXIST.
// A região lógica kernel_map não muda; os consumidores derivam TLR do backing.
static std::unique_ptr<Arena> reserve_android_tlr(size_t bytes) {
  constexpr std::array<uint64_t,6> candidates{
    0x08020000ull, 0x100020000ull, 0x200020000ull,
    0x400020000ull, 0x800020000ull, 0xc00020000ull};
  for (const auto address : candidates) {
    try {
      auto arena=std::make_unique<Arena>(0,address,bytes);
      std::fprintf(stderr,"ANDROID_GAME_TLR_RESERVED base=%" PRIx64 " size=%zu page=%zu\n",
        address,arena->length,arena->page);
      return arena;
    } catch (const Error &error) {
      if(error.code!="FIXTURE_COLLISION" ||
         !std::string_view(error.what()).ends_with("context=errno=17")) throw;
      std::fprintf(stderr,"ANDROID_GAME_TLR_OCCUPIED base=%" PRIx64 " size=%zu errno=17\n",address,bytes);
    }
  }
  throw Error("ANDROID_GAME_TLR_EXHAUSTED","test",0,"nenhuma faixa TLR candidata livre; sem MAP_FIXED destrutivo");
}
#else
constexpr AndroidGameConfig *android_game=nullptr;
#endif
#if defined(__aarch64__)
void trace_nvn_kickoff(Engine &engine,uint64_t fd,uint64_t lr) {
  if(!std::getenv("NS4_NVN_HOST_COMMANDS"))return;
  const auto scope=engine.current_nvn_queue_scope();
  std::fprintf(stderr,"NVN_QUEUE_KICKOFF scope=%llu api=%s queue=%llx thread=%llx fd=%llu lr=%llx\n",
               (unsigned long long)(scope?scope->sequence:0),scope?scope->name.c_str():"UNOBSERVED_SCOPE",
               (unsigned long long)(scope?scope->queue:0),
               (unsigned long long)engine.current_identity(),(unsigned long long)fd,(unsigned long long)lr);
}
void trace_render_kickoff_frames(const ModuleAddressSpace &space, const StackAlias &alias,
                                 const Context &ctx, uint64_t thread, uint32_t fd) {
  if (!std::getenv("NS4_NVN_HOST_COMMANDS") || alias.size < 16) return;
  // O worker está parado no SVC e mantém a lease desse alias. A cadeia
  // fornece candidatos de retorno, a confirmar com as instruções do SDK.
  std::ostringstream frames;
  uint64_t fp = ctx.x[29];
  for (size_t depth = 0; depth < 8; ++depth) {
    if (fp % 16 || fp < ctx.x[31] || fp < alias.destination ||
        fp - alias.destination > alias.size - 16) break;
    std::array<uint64_t, 2> frame{};
    try {
      std::memcpy(frame.data(), space.resolve(fp, sizeof(frame)), sizeof(frame));
    } catch (const Error &) {
      break;
    }
    if (!frame[1] || frame[1] % 4) break;
    if (depth) frames << ',';
    frames << std::hex << frame[1];
    if (frame[0] <= fp) break;
    fp = frame[0];
  }
  std::fprintf(stderr, "NVN_RENDER_KICKOFF_FRAMES thread=%llx fd=%u returns=%s\n",
               static_cast<unsigned long long>(thread), fd, frames.str().c_str());
}
std::atomic<uint64_t> latest_observed_vi{0};
void debug_vi_frame(const ViFrame &frame) {
  latest_observed_vi.store(frame.source.sequence,std::memory_order_relaxed);
  const auto &source=frame.source;
  using Clock=std::chrono::steady_clock;
  static const bool profile_enabled=std::getenv("NS4_PROFILE_RUNTIME")!=nullptr;
  const bool profile=profile_enabled && (source.sequence%16==0 || source.sequence==40);
  const auto received=profile?Clock::now():Clock::time_point{};
  auto header=std::array<uint32_t,13>{0x4e533446,1,frame.width,frame.height,frame.width*4,1,
    uint32_t(frame.rgba.size()),uint32_t(source.sequence>>32),uint32_t(source.sequence),source.nvmap,
    source.slot,source.fence_id,source.fence_value};
  for(auto &word:header)word=htonl(word);
  const auto digest=sha256_bytes(frame.rgba);
  size_t rgb_nonzero=0,alpha_nonzero=0;
  for(size_t i=0;i+3<frame.rgba.size();i+=4){
    rgb_nonzero+=bool(frame.rgba[i] || frame.rgba[i+1] || frame.rgba[i+2]);
    alpha_nonzero+=bool(frame.rgba[i+3]);
  }
  std::fprintf(stderr,"VI_COLOR_COVERAGE seq=%" PRIu64 " rgb_nonzero=%zu alpha_nonzero=%zu pixels=%zu\n",
               source.sequence,rgb_nonzero,alpha_nonzero,frame.rgba.size()/4);
  bool sent=false,snapshot=false;
  const auto started=Clock::now();
  const auto deadline=started+std::chrono::milliseconds(500);
  int fd=-1;
  const auto port_text=std::getenv("NS4_VIEWER_PORT"),token=std::getenv("NS4_VIEWER_TOKEN");
  if(port_text && token){char *end=nullptr;const auto port=std::strtoul(port_text,&end,10);
    if(end!=port_text && !*end && port>0 && port<=65535)fd=viewer_tcp_connect(unsigned(port),token,deadline);
    else errno=EINVAL;
  }else errno=ENOTCONN; // Snapshot permanece disponível sem o receptor.
  if(fd>=0) {
    const auto send_bytes=[&](const void *data,size_t bytes){return viewer_io(fd,const_cast<void*>(data),bytes,true,deadline);};
    sent=source.sha256.size()==64 && send_bytes(header.data(),sizeof(header)) &&
         send_bytes(source.sha256.data(),64) && send_bytes(digest.data(),64) &&
         send_bytes(frame.rgba.data(),frame.rgba.size());
    if(!sent)std::fprintf(stderr,"VI_VIEWER_SEND_FAILED\n");
    close(fd);
  } else std::fprintf(stderr,"VI_VIEWER_CONNECT_FAILED errno=%d\n",errno);
  const auto sent_at=profile?Clock::now():Clock::time_point{};
  if(const auto path=std::getenv("NS4_VI_SNAPSHOT");path && source.sha256.size()==64) {
    const auto save=[&](const std::string &destination) {
      const auto temporary=destination+".tmp";
      const int file=open(temporary.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
      bool saved=false;
      if(file>=0) {
        const auto write_bytes=[&](const void *data,size_t size) {
          const auto *next=static_cast<const uint8_t*>(data);
          while(size) {
            const auto written=write(file,next,size);
            if(written<0 && errno==EINTR)continue;
            if(written<=0)return false;
            next+=written;size-=size_t(written);
          }
          return true;
        };
        const bool written=write_bytes(header.data(),sizeof(header)) &&
            write_bytes(source.sha256.data(),64) && write_bytes(digest.data(),64) &&
            write_bytes(frame.rgba.data(),frame.rgba.size());
        saved=close(file)==0 && written && rename(temporary.c_str(),destination.c_str())==0;
        if(!saved)unlink(temporary.c_str());
      }
      return saved;
    };
    snapshot=save(path);
    static std::atomic<bool> first_color{false};
    if(rgb_nonzero && !first_color.exchange(true,std::memory_order_relaxed)) {
      if(save(std::string(path)+".first-color"))
        std::fprintf(stderr,"VI_FIRST_COLOR_SNAPSHOT seq=%" PRIu64 " nvmap=%u fence=%u:%u rgba_sha256=%s\n",
                     source.sequence,source.nvmap,source.fence_id,source.fence_value,digest.c_str());
      else first_color.store(false,std::memory_order_relaxed);
    }
  }
  if(profile) {
    const auto us=[](Clock::duration elapsed){return std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count();};
    std::fprintf(stderr,"VI_SINK_COST seq=%" PRIu64 " rgba_hash_coverage_us=%lld transport_us=%lld snapshot_us=%lld sent=%u snapshot=%u\n",
      source.sequence,static_cast<long long>(us(started-received)),static_cast<long long>(us(sent_at-started)),
      static_cast<long long>(us(Clock::now()-sent_at)),unsigned(sent),unsigned(snapshot));
  }
  if(sent || snapshot)
    std::fprintf(stderr,"VI_VIEWER_%s seq=%" PRIu64 " nvmap=%u slot=%u fence=%u:%u width=%u height=%u pitch=%u offset=%x gpu_va=%" PRIx64 " tiled_sha256=%s rgba_sha256=%s elapsed_us=%lld\n",
                 sent?"SENT":"SNAPSHOT",source.sequence,source.nvmap,source.slot,source.fence_id,source.fence_value,
                 frame.width,frame.height,frame.pitch,frame.offset,source.gpu_va,source.sha256.c_str(),
                 digest.c_str(),static_cast<long long>(std::chrono::duration_cast<std::chrono::microseconds>(
                     std::chrono::steady_clock::now()-started).count()));
}
#ifdef __ANDROID__
// Somente capturas privadas explicitamente solicitadas; nenhum efeito guest.
void save_draw_capture(const VulkanDrawInput &input) {
  const auto directory=std::getenv("NS4_SHADER_PROBE_DIR");if(!directory)return;
  static std::mutex mutex;static size_t total=0;static unsigned count=0;
  static bool indexed_saved=false;
  const bool indexed=input.profile==VulkanDrawProfile::IndexedTextured || input.profile==VulkanDrawProfile::CompositedUi;
  std::lock_guard lock(mutex);
  if((indexed?indexed_saved:count>=8) || total>=draw_capture_limit)return;
  try {
    const auto bytes=encode_native_draw_capture(input);
    if(bytes.size()>draw_capture_limit-total)return;
    const auto sha=sha256_bytes(bytes);
    const auto path=std::string(directory)+"/draw-replay-"+sha+".bin";
    const int fd=open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0)return;
    size_t written=0;
    while(written<bytes.size()) {const auto n=write(fd,bytes.data()+written,bytes.size()-written);if(n<0 && errno==EINTR)continue;if(n<=0)break;written+=size_t(n);}
    if(close(fd)!=0 || written!=bytes.size()){unlink(path.c_str());return;}
    total+=bytes.size();
    if(indexed)indexed_saved=true;
    else ++count;
    std::fprintf(stderr,"MAXWELL_DRAW_CAPTURE sha256=%s bytes=%zu\n",sha.c_str(),bytes.size());
  }catch(const std::exception &e){std::fprintf(stderr,"MAXWELL_DRAW_CAPTURE_SKIPPED %s\n",e.what());}
}
// Set once by the local experimental smoke policy, before guest workers start.
std::string live_1y_shader_directory;
VulkanDrawOutput run_maxwell_vulkan(const VulkanDrawInput &input) {
  save_draw_capture(input);
  const auto &ids=input.shader_windows_sha256;
  const auto *shader=find_textured_shader(ids[0],ids[1]);
  const bool live_candidate=!live_1y_shader_directory.empty() &&
    ((shader && shader->private_candidate) || is_mrt_pair(ids[0],ids[1]) ||
     find_ui_shader(ids[0],ids[1])==&indexed_atlas2_shader);
  const auto directory=android_game?android_game->shaders.c_str():
    live_candidate?live_1y_shader_directory.c_str():std::getenv("NS4_VULKAN_DRAW_DIR");
  const auto read=[&](const char *name,const char *expected,size_t limit=16384) {
    if(!directory)throw Error("NVDRV_DRAW_SHADER","vulkan",0,"diretório de módulos ausente");
    // Cache apenas de módulos SPIR-V autenticados, privados e imutáveis.
    // Nenhuma identidade de programa guest ou binding é inferida pelo cache.
    static thread_local std::vector<std::pair<std::string,std::vector<uint32_t>>> modules;
    const std::string key=std::string(directory)+"/"+name+":"+expected+":"+std::to_string(limit);
    if(native_fast_enabled())for(const auto &entry:modules)if(entry.first==key)return entry.second;
    std::ifstream file(std::string(directory)+"/"+name,std::ios::binary|std::ios::ate);
    if(!file)throw Error("NVDRV_DRAW_SHADER","vulkan",0,name);
    const auto bytes=file.tellg();
    if(bytes<=0 || bytes>std::streamoff(limit) || int64_t(bytes)%4)
      throw Error("NVDRV_DRAW_SHADER","vulkan",0,"tamanho do módulo inválido");
    file.seekg(0);
    std::vector<uint32_t> code(size_t(bytes)/4);
    auto *begin=reinterpret_cast<uint8_t*>(code.data());
    if(!file.read(reinterpret_cast<char*>(begin),bytes) ||
       sha256_bytes({begin,begin+size_t(bytes)})!=expected)
      throw Error("NVDRV_DRAW_SHADER","vulkan",0,"módulo alterado");
    if(native_fast_enabled()){if(modules.size()>=32)modules.erase(modules.begin());modules.emplace_back(key,code);}
    return code;
  };
  if(ids[0]=="7eb3e97d6867674872f35d10ba2a5f6a093adac42189a04b8c85ef40b8da6c4b" &&
     ids[1]=="4e7cab21a3919c9a2d461741c35de9bf198e021b077bb6823547f5761f907898" &&
     vertex_layout_tag(input.vertex_stride,input.vertex_attributes)==
       "s16-a0_38800000_o0-a1_38800001_o8") {
    // Baseline 8074 preservado byte a byte, inclusive os SHAs aceitos pela Mali.
    const auto vs=read("vertex.spv","df961633c81c0be12e969979985236632cbd9a5c8e75de77bfa2c96c08b8bed9");
    const auto fs=read("fragment.spv","f812ca3e08c6ddcac97d39db268afffdb4096d4c06d716cb302967fe5338152f");
    return execute_vulkan_draw(input,vs,fs);
  }
  if(shader==&textured_strip) {
    const auto path="cache/"+std::string(shader->spirv[0])+".spv";
    const auto vs=read(path.c_str(),shader->spirv[0].data());
    const auto fs=read("fragment.spv",shader->spirv[1].data());
    return execute_vulkan_draw(input,vs,fs);
  }
  // A identidade dos módulos originais é fixa. A normalização é determinística,
  // também usada pelo preflight host; não confundir com cache livremente editável.
  if(find_textured_shader(ids[0],ids[1])==&textured_1y_unpack &&
     vertex_layout_tag(input.vertex_stride,input.vertex_attributes)==textured_float2_layout &&
     input.profile==VulkanDrawProfile::TexturedCbuf3) {
    std::vector<uint32_t> v,f;
    try {
      const auto vs=read("unpack-vertex.spv",textured_1y_unpack.spirv[0].data());
      const auto fs=read("unpack-fragment.spv",textured_1y_unpack.spirv[1].data());
      const bool integer=input.texture_views[0].format==VulkanTextureFormat::R32Uint;
      if(const auto *candidate=std::getenv("NS4_PRIVATE_SHADER_CANDIDATE");candidate && std::string_view(candidate)=="1") {
        const auto *verified=std::getenv(integer?"NS4_PRIVATE_UNPACK_UINT_VERIFIED":"NS4_PRIVATE_UNPACK_FLOAT_VERIFIED");
        if(!verified || std::string_view(verified)!="1")throw std::runtime_error("1Y candidate fixture not verified");
      }
      v=normalize_1y_unpack_spirv(vs,false);
      f=normalize_1y_unpack_spirv(fs,true,integer);
      std::fprintf(stderr,"MAXWELL_SHADER_UNPACK_CANDIDATE integer=%u vertex_bytes=%zu fragment_bytes=%zu\n",unsigned(integer),v.size()*4,f.size()*4);
    } catch(const std::runtime_error &e) {
      throw Error("NVDRV_DRAW_SHADER","vulkan",0,e.what());
    }
    return execute_vulkan_draw(input,v,f);
  }
  const bool dual_fixture=is_dual_fixture(ids[0],ids[1]);
  if(input.profile==VulkanDrawProfile::TexturedCbuf3 &&
     (find_textured_shader(ids[0],ids[1])==&textured_1y_dual || dual_fixture)) {
    if(vertex_layout_tag(input.vertex_stride,input.vertex_attributes)!=textured_float2_layout)
      throw Error("NVDRV_DRAW_SHADER","vulkan",0,"dual vertex layout");
    if(!dual_fixture) {
      const auto *allow=std::getenv("NS4_PRIVATE_SHADER_CANDIDATE"),*verified=std::getenv("NS4_PRIVATE_DUAL_VERIFIED");
      if(!live_candidate && (!allow || std::string_view(allow)!="1" || !verified || std::string_view(verified)!="1"))
        throw Error("NVDRV_DRAW_SHADER","vulkan",0,"dual private fixture not verified");
    }
    std::vector<uint32_t> v,f;
    try {
      const auto vs=read("unpack-vertex.spv",textured_1y_dual.spirv[0].data());
      const auto fs=read(dual_fixture?"dual-fixture-fragment.spv":"dual-fragment.spv",
                         dual_fixture?dual_fixture_fragment.data():textured_1y_dual.spirv[1].data());
      v=normalize_1y_unpack_spirv(vs,false);f=normalize_1y_mrt_spirv(fs,true,true);
    }catch(const std::runtime_error &e){throw Error("NVDRV_DRAW_SHADER","vulkan",0,e.what());}
    std::fprintf(stderr,"MAXWELL_DUAL_SHADER_CANDIDATE fixture=%u vs_bytes=%zu fs_bytes=%zu\n",unsigned(dual_fixture),v.size()*4,f.size()*4);
    return execute_vulkan_draw(input,v,f);
  }
  const bool post_fixture=is_post_fixture(ids[0],ids[1]);
  if(input.profile==VulkanDrawProfile::TexturedCbuf3 && (find_textured_shader(ids[0],ids[1])==&textured_1y_post || post_fixture)) {
    if(!post_fixture) {
      const auto *allow=std::getenv("NS4_PRIVATE_SHADER_CANDIDATE"),*verified=std::getenv("NS4_PRIVATE_POST_VERIFIED");
      if(!live_candidate && (!allow || std::string_view(allow)!="1" || !verified || std::string_view(verified)!="1"))
        throw Error("NVDRV_DRAW_SHADER","vulkan",0,"post private fixture not verified");
    }
    try {
      const auto vs=read(post_fixture?"post-fixture-vertex.spv":"post-vertex.spv",post_fixture?post_fixture_vs.data():textured_1y_post.spirv[0].data());
      const auto fs=read(post_fixture?"post-fixture-fragment.spv":"post-fragment.spv",post_fixture?post_fixture_fs.data():textured_1y_post.spirv[1].data());
      auto v=normalize_1y_mrt_spirv(vs,false,false,true),f=normalize_1y_mrt_spirv(fs,true,false,true);
      std::fprintf(stderr,"MAXWELL_POST_SHADER_CANDIDATE fixture=%u vs_bytes=%zu fs_bytes=%zu\n",unsigned(post_fixture),v.size()*4,f.size()*4);
      return execute_vulkan_draw(input,v,f);
    }catch(const std::runtime_error &e){throw Error("NVDRV_DRAW_SHADER","vulkan",0,e.what());}
  }
  if(input.profile==VulkanDrawProfile::MultiTextureMrt) {
    const bool fixture=is_mrt_fixture(ids[0],ids[1]);
    if(!fixture && !is_mrt_pair(ids[0],ids[1]))throw Error("NVDRV_DRAW_SHADER","vulkan",0,"MRT identity");
    if(!fixture) {
      const auto *allow=std::getenv("NS4_PRIVATE_SHADER_CANDIDATE"),*verified=std::getenv("NS4_PRIVATE_MRT_VERIFIED");
      if(!live_candidate && (!allow || std::string_view(allow)!="1" || !verified || std::string_view(verified)!="1"))
        throw Error("NVDRV_DRAW_SHADER","vulkan",0,"MRT private fixture not verified");
    }
    std::vector<uint32_t> v,f;
    try {
      const auto &sha=fixture?mrt_fixture_ids:mrt_spirv;
      const auto vs=read(fixture?"mrt-fixture-vertex.spv":"mrt-vertex.spv",sha[0].data(),32768);
      const auto fs=read(fixture?"mrt-fixture-fragment.spv":"mrt-fragment.spv",sha[1].data(),32768);
      v=normalize_1y_mrt_spirv(vs,false);f=normalize_1y_mrt_spirv(fs,true);
    }catch(const std::runtime_error &e){throw Error("NVDRV_DRAW_SHADER","vulkan",0,e.what());}
    std::fprintf(stderr,"MAXWELL_MRT_SHADER_CANDIDATE fixture=%u vs_bytes=%zu fs_bytes=%zu\n",unsigned(fixture),v.size()*4,f.size()*4);
    return execute_vulkan_draw(input,v,f);
  }
  if(find_ui_shader(ids[0],ids[1])==&indexed_atlas2_shader) {
    if(input.profile!=VulkanDrawProfile::IndexedTextured || indexed_atlas2_shader.spirv_sha256[0].empty() ||
       vertex_layout_tag(input.vertex_stride,input.vertex_attributes)!=indexed_atlas2_shader.layout)
      throw Error("NVDRV_DRAW_SHADER","vulkan",0,"atlas2 layout or local certification");
    const auto v=read("atlas2-vertexb.spv",indexed_atlas2_shader.spirv_sha256[0].data(),32768);
    const auto f=read("atlas2-fragment.spv",indexed_atlas2_shader.spirv_sha256[1].data(),32768);
    std::fprintf(stderr,"MAXWELL_UI_ATLAS2_AUTHENTICATED\n");
    return execute_vulkan_draw(input,v,f);
  }
  ShaderPairSpirv codes;
  try {
    const ShaderPairKey key{ids,vertex_layout_tag(input.vertex_stride,input.vertex_attributes)};
    codes=load_shader_pair_cache(directory?directory:"",key,
      [](std::span<const uint8_t> bytes){
        return sha256_bytes(bytes);
      });
  }catch(const std::exception &e) {
    throw Error("NVDRV_DRAW_SHADER","vulkan",0,std::string("par autenticado sem tradução compatível: ")+e.what());
  }
  // Este perfil ainda é focal: somente módulos derivados dos dois shaders
  // auditados, com clip Z corrigido. Catálogo alterado não muda a ABI.
  const bool indexed=input.profile==VulkanDrawProfile::IndexedTextured || input.profile==VulkanDrawProfile::CompositedUi;
  if(!indexed && input.profile!=VulkanDrawProfile::SolidCbuf8)
    throw Error("NVDRV_DRAW_SHADER","vulkan",0,"perfil de recursos sem ABI autenticada");
  const auto hash_code=[](const std::vector<uint32_t> &code) {
    const auto *bytes=reinterpret_cast<const uint8_t*>(code.data());
    return sha256_bytes({bytes,bytes+code.size()*sizeof(uint32_t)});
  };
  const auto *index_shader=indexed?find_ui_shader(ids[0],ids[1]):nullptr;
  if(indexed && !index_shader)
    throw Error("NVDRV_DRAW_SHADER","vulkan",0,"identidade Maxwell indexada fora do perfil");
  const std::string_view expected_vs=index_shader?index_shader->spirv_sha256[0]:
    "3ce8e771a31a28ae6f504f2e9305c5e57dfd260ffcb157fafd93354ae6528068";
  const std::string_view expected_fs=index_shader?index_shader->spirv_sha256[1]:
    "46431241037bc6e11bf9a70b5e741cddad5fcbef6b3b113f2ecfc3b4323cc728";
  if(hash_code(codes.vertex)!=expected_vs || hash_code(codes.fragment)!=expected_fs)
    throw Error("NVDRV_DRAW_SHADER","vulkan",0,"SPIR-V difere do par com clip Z auditado");
  std::fprintf(stderr,"MAXWELL_SHADER_CACHE_HIT profile=%s vs_bytes=%zu fs_bytes=%zu\n",
               indexed?"indexed-textured":"cbuf8",codes.vertex.size()*4,codes.fragment.size()*4);
  // Erros de GPU preservam o código NVDRV_DRAW_VULKAN (não confundir com MISS).
  return execute_vulkan_draw(input,codes.vertex,codes.fragment);
}
#endif
void debug_draw_resource(std::string_view label,uint64_t va,std::span<const uint8_t> bytes) {
  const auto directory=std::getenv("NS4_SHADER_PROBE_DIR");
  if(!directory)return;
  const std::string prefix=std::string(directory)+"/"+std::string(label)+"-"+std::to_string(va);
  static std::mutex mutex;static size_t total=0,frontier_total=0,rejection_total=0;
  static bool batch_saved=false;
  static std::set<std::string> saved_frontier;
  std::lock_guard lock(mutex);
  const bool batch=label=="kickoff-batch";
  const bool frontier=bytes.size()<=4096 && (label=="draw-vertexb" || label=="draw-fragment" || label.starts_with("cb-prefix-"));
  constexpr size_t frontier_limit=2u*1024u*1024u,rejection_limit=8u*1024u*1024u;
  // These stage probes are emitted by the unsupported-draw diagnostic,
  // not the routine UI hot path. Preserve them even after the normal budget.
  const bool rejection=label=="blocked-pushbuffer" || label=="blocked-channel-state" || label=="blocked-gpfifo-entries" ||
      label=="shader-1" || label=="shader-5";
  if(rejection && bytes.size()>rejection_limit-rejection_total)return;
  if(!frontier && !rejection && (batch?(batch_saved || bytes.size()>maxwell_batch_capture_limit):bytes.size()>draw_capture_limit-total))return;
  const auto digest=sha256_bytes(bytes);
  const std::string path=prefix+"-"+digest+".bin";
  const auto receipt=[&] {
    std::fprintf(stderr,"MAXWELL_RESOURCE_CAPTURE label=%.*s va=%" PRIu64 " sha256=%s bytes=%zu\n",
      int(label.size()),label.data(),va,digest.c_str(),bytes.size());
  };
  // A shared buffer may be observed in multiple draws. Re-emit its exact
  // receipt, but only for files successfully created by this process.
  if(frontier && saved_frontier.contains(path)){receipt();return;}
  if(frontier && (bytes.size()>frontier_limit-frontier_total || saved_frontier.size()>=2048))return;
  const int fd=open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
  if(fd<0)return;
  size_t offset=0;
  while(offset<bytes.size()) {
    const auto n=write(fd,bytes.data()+offset,bytes.size()-offset);
    if(n<0 && errno==EINTR)continue;
    if(n<=0)break;
    offset+=size_t(n);
  }
  if(close(fd)!=0 || offset!=bytes.size())unlink(path.c_str());
  else {
    if(batch)batch_saved=true;
    else {
      if(frontier){frontier_total+=bytes.size();saved_frontier.insert(path);}
      else if(rejection)rejection_total+=bytes.size();
      else total+=bytes.size();
      (void)link(path.c_str(),(prefix+".bin").c_str());
    }
    receipt();
  }
}
#endif
struct Boundary {
  uint64_t pc;
  uint32_t word;
  bool pre;
  uint64_t base;
  ProcessEntropy process;
  ProcessLayout layout;
  std::string mode;
  std::vector<Context> requests, responses;
  uint8_t *arena;
  std::string stage;
  MainThreadBinding thread;
  GuestWriteView access;
  std::vector<std::string> service_kinds;
  std::array<uint8_t, 40> mi_before{}, mi_after{};
  uint32_t pi_before = 0, pi_after = 0;
  uint64_t mi_address = 0, pi_address = 0, query = 0;
  uint8_t *boot_global = nullptr;
  uint64_t storage_begin = 0;
  uint8_t *storage_backing = nullptr;
  uint64_t dynamic_this = 0;
  GuestWriteView tlr_access;
  std::vector<Context> tls_requests;
  std::vector<Site> tls_sites;
  std::array<uint8_t,512> initial_tlr{};
  bool completion=false, enter_seen=false, leave_seen=false;
  uint64_t lock_address=0, lock_before=0, lock_held=0;


};
// A view é derivada do registrador observado; não escolhe um offset presumido.
[[maybe_unused]] void validate_thread_view(Boundary &b, uint64_t address) {
  if (address < b.storage_begin || address - b.storage_begin > 1008 - 448 ||
      (address & 7))
    throw Error("SETUP_THIS_BOUNDS", "sdk", address,
                "ThreadType448 fora do storage original proprietário");
  b.dynamic_this = address;
}
[[maybe_unused]] uint64_t resource_word(const Boundary &b, uint64_t address) {
  if (address<b.storage_begin || address-b.storage_begin>1008-8)
    throw Error("THREADMANAGER_MEMORY","sdk",address,"read fora do storage proprietário");
  return word(b.storage_backing+(address-b.storage_begin));
}
[[maybe_unused]] uint32_t lock_value(const Boundary &b) {
  if (b.lock_address<b.storage_begin || b.lock_address-b.storage_begin>1008-4)
    throw Error("LOCK_ADDRESS","sdk",b.lock_address,"lock fora de storage");
  uint32_t value;memcpy(&value,b.storage_backing+(b.lock_address-b.storage_begin),4);return value;
}
[[maybe_unused]] void check_threadmanager(Boundary &b, bool held) {
  auto node=word(b.tlr_access.bytes.data()+0x3f8);
  validate_thread_view(b,node);
  auto manager=node-8,head=manager+0x1d0;
  if (resource_word(b,node)!=head || resource_word(b,node+8)!=head ||
      resource_word(b,head)!=node || resource_word(b,head+8)!=node)
    throw Error("THREAD_LIST","sdk",head,"lista circular de um nó/sentinela inválida");
  uint32_t count;memcpy(&count,b.storage_backing+(manager+0x1e8-b.storage_begin),4);
  if (count!=1 || resource_word(b,manager+0x1e0)!=65536 ||
      memcmp(b.storage_backing+(manager+0x188-b.storage_begin),"MainThread",11) ||
      resource_word(b,manager+0x1a8)!=node+0x180)
    throw Error("THREAD_METADATA","sdk",manager,"count/range/nome original divergentes");
  if (lock_value(b)!=(held ? b.thread.handle : 0))
    throw Error(held ? "LOCK_OWNERSHIP" : "LOCK_RELEASE","sdk",b.lock_address,"estado final do lock divergente");
  if (resource_word(b,node+0x1b8)!=b.thread.modeled_id)
    throw Error("THREAD_ID_STORE","sdk",node,"ID64 não preservado");
}
#if defined(__aarch64__)
[[maybe_unused]] bool handle_event(void *data, Engine &e, Context &c,
                                   const Site &s) {
  auto &b = *static_cast<Boundary *>(data);
  expect(tp() == e.host_tls() && x18() == e.host_x18(),
         "host restaurado antes do callback");
  if ((b.stage == "impl-return" || b.stage == "tlr-store" || b.completion) &&
      (s.kind == SiteKind::TlsRead || s.kind == SiteKind::TlsWrite)) {
    if (b.mode == "tlr-missing") b.tlr_access.bytes = {};
    if (b.mode == "tlr-owner") b.thread.owner ^= 1;
    if (b.mode == "tlr-stale") b.thread.current_generation++;
    validate_guest_tlr(b.layout,b.thread,b.tlr_access);
    if (b.mode == "tlr-base") c.tpidrro += 0x200;
    if (c.tpidrro != b.thread.guest_tlr)
      throw Error("TLR_CONTEXT","sdk",s.pc,"TPIDRRO não corresponde ao binding");
    auto reg = s.reg;
    if (b.mode == "tlr-mrs-reg") reg ^= 1;
    bool read = s.kind == SiteKind::TlsRead;
    if (reg != 8 || s.id != (read ? 0xde83u : 0xde82u) ||
        s.original != (read ? 0xd53bd068u : 0xd51bd048u) ||
        (read ? (s.pc != b.base+0x3385d0 &&
                 !(b.stage=="tlr-store" && s.pc==b.base+0x3349dc) &&
                 !(b.completion && (s.pc==b.base+0x3349dc || s.pc==b.base+0x339f40 || s.pc==b.base+0x33a02c)))
              : s.pc != b.base+0x3385d8))
      throw Error("TLR_SITE","sdk",s.pc,"site TLS original incompatível");
    auto field = b.thread.guest_tlr - b.tlr_access.base + 0x1f0;
    if (read && b.mode == "tlr-field") b.tlr_access.bytes[field] ^= 0x10;
    if (!read) {
      if (c.x[8] != b.thread.thread_pointer || c.x[8] == c.x[19])
        throw Error("TLR_LOAD","sdk",s.pc,"LDR original não produziu ThreadPointer esperado");
      // Slot salvo pelo STP original; validação antes de permitir um RET perigoso.
      auto off = c.x[31] - b.access.base + 0x68;
      if (off > b.access.bytes.size()-8)
        throw Error("TLR_RETURN_FRAME","sdk",s.pc,"frame fora da arena");
      if (b.mode == "impl-return-frame") b.access.bytes[off] ^= 4;
      if (word(b.access.bytes.data()+off) != b.base+0x3349b0)
        throw Error("TLR_RETURN_FRAME","sdk",s.pc,"LR salvo original alterado");
    }
    if (b.completion && (s.pc==b.base+0x339f40 || s.pc==b.base+0x33a02c)) {
      auto node=word(b.tlr_access.bytes.data()+0x3f8);validate_thread_view(b,node);
      b.lock_address=node+0x1c0;
      if (c.x[0]!=b.lock_address)
        throw Error("LOCK_ADDRESS","sdk",s.pc,"argumento não deriva do ThreadManager original");
      if (s.pc==b.base+0x339f40) {
        if (b.mode=="contended-lock") {uint32_t other=b.thread.handle+1;memcpy(b.storage_backing+(b.lock_address-b.storage_begin),&other,4);}
        b.lock_before=lock_value(b);b.enter_seen=true;
        if (b.mode!="contended-lock" && b.lock_before)
          throw Error("LOCK_INITIAL_STATE","sdk",s.pc,"C1 original não produziu lock livre");
      } else {
        b.lock_held=lock_value(b);b.leave_seen=true;
        check_threadmanager(b,true);
        if (c.x[30]!=b.base+0x339d7c)
          throw Error("THREADMANAGER_TAIL","sdk",s.pc,"Leave não preservou LR original de Os");
      }
    }
    b.tls_requests.push_back(c); b.tls_sites.push_back(s);
    return false; // O Engine existente aplica MRS/MSR uma única vez.
  }
  if (b.completion && s.kind==SiteKind::Svc && (s.id==0x1a || s.id==0x1b))
    throw Error("UNSUPPORTED_CONTENTION","sdk",s.pc-b.base,
                "ramo original requer espera/sinalização Horizon; sem resposta fabricada");
  if (s.kind == SiteKind::Svc && s.id == 0x25) {
    expect((b.stage == "thread-id" || b.stage == "impl-return" || b.stage == "tlr-store" || b.completion) && s.pc == b.base + 0x389980 &&
               s.original == 0xd40004a1, "GetThreadId original");
    b.requests.push_back(c);
    auto before = c;
    if (b.mode == "bad-id-handle") c.x[1] ^= 1;
    if (b.mode == "stale-id") b.thread.current_generation++;
    if (b.mode == "missing-id") b.thread.fixture_thread_id = false;
    auto reply = get_thread_id(b.thread, b.process.owner, c, s);
    if (b.mode == "bad-id-result") reply.result = 1;
    std::array<uint8_t, 65536> memory;
    memcpy(memory.data(), b.arena, memory.size());
    apply_thread_id_reply(c, s, reply);
    if (b.mode == "bad-id-register") c.x[1] ^= (1ull << 40);
    verify_thread_id_resume(before, c, s, reply);
    expect(!memcmp(memory.data(), b.arena, memory.size()), "ID sem escrita HLE");
    b.responses.push_back(c);
    return true;
  }
  if (s.kind == SiteKind::Svc && s.id == 6) {
    expect(s.pc == b.base + 0x389818 && s.original == 0xd40000c1,
           "QueryMemory original");
    if (b.mode == "bad-host-expectation" && x18() != (e.host_x18() ^ 1))
      throw Error("HOST_CONTEXT_EXPECTATION", "test", s.pc,
                  "expectativa host deliberadamente corrompida; registro "
                  "físico preservado");
    b.requests.push_back(c);
    if (b.stage=="sdk-accounted" && b.responses.size()==15) {
      expect(c.x[2]==b.access.base+0x1000 && c.x[30]==b.base+0x339b40,
             "primeiro uso semântico do argumento bootstrap opaco");
      check_threadmanager(b,false);e.stop_checkpoint();return true;
    }
    b.mi_address = c.x[0];
    b.query = c.x[2];
    auto off = c.x[31] - b.access.base;
    expect(off <= b.access.bytes.size() - 8, "PageInfo salvo dentro da arena");
    b.pi_address = word(b.arena + off);
    expect(b.mi_address >= b.access.base &&
               b.mi_address - b.access.base <= 65536 - 40 &&
               b.pi_address >= b.access.base &&
               b.pi_address - b.access.base <= 65536 - 4,
           "buffers query válidos");
    memcpy(b.mi_before.data(), b.arena + (b.mi_address - b.access.base), 40);
    memcpy(&b.pi_before, b.arena + (b.pi_address - b.access.base), 4);
    if (b.stage == "pre-query") {
      e.stop_checkpoint();
      return true;
    }
    auto before = c;
    auto site = s;
    auto access = b.access;
    if (b.mode == "bad-query-opcode")
      site.original ^= 4;
    if (b.mode == "bad-query-owner")
      access.owner ^= 1;
    if (b.mode == "bad-query-address")
      c.x[2] = access.base - 1;
    if (b.mode == "bad-mi-destination")
      c.x[0] = access.base + access.bytes.size() - 39;
    auto q = prepare_query_memory(b.layout, b.process.owner, access, c, site);
    if (b.mode == "bad-mi-layout")
      q.memory_info[36] = 1;
    std::array<uint8_t, 65536> memory;
    memcpy(memory.data(), b.arena, memory.size());
    commit_query_memory(b.layout, b.process.owner, q, access);
    if (b.mode == "premature-pageinfo")
      memset(b.arena + (b.pi_address - access.base), 0, 4);
    for (size_t j = 0; j < memory.size(); ++j) {
      bool authorized = j >= q.destination - access.base &&
                        j < q.destination - access.base + 40;
      if (!authorized && memory[j] != b.arena[j])
        throw Error("QUERY_MEMORY_EFFECT", "test", s.pc,
                    "escrita não autorizada fora de MemoryInfo40");
    }
    apply_query_reply(c, s, q);
    if (b.mode == "bad-context")
      c.x[18] ^= 1;
    if (b.mode == "bad-query-continuation")
      c.pc += 4;
    if (b.mode == "bad-query-lr")
      c.x[30] ^= 4;
    verify_query_resume(before, c, s, q);
    memcpy(b.mi_after.data(), b.arena + (b.mi_address - b.access.base), 40);
    memcpy(&b.pi_after, b.arena + (b.pi_address - b.access.base), 4);
    expect(b.pi_before == b.pi_after, "PageInfo sem escrita HLE");
    b.responses.push_back(c);
    if (b.mode == "bad-boot") {
      uint64_t wrong = b.thread.handle + 1;
      memcpy(b.boot_global, &wrong, 8);
    }
    return true;
  }
  if (s.kind == SiteKind::Svc && s.id == 0xc) {
    expect(s.pc == b.base + 0x389868 && s.original == 0xd4000181,
           "GetThreadPriority original");
    b.requests.push_back(c);
    expect(uint32_t(c.x[1]) == uint32_t(word(b.boot_global)),
           "handle deriva do global original");
    auto before = c;
    if (b.mode == "stale-thread")
      b.thread.current_generation++;
    auto reply = get_thread_priority(b.thread, b.process.owner, c, s);
    if (b.mode == "bad-priority")
      reply.value = 64;
    std::array<uint8_t, 65536> memory;
    memcpy(memory.data(), b.arena, memory.size());
    apply_priority_reply(c, s, reply);
    verify_priority_resume(before, c, s, reply);
    expect(!memcmp(memory.data(), b.arena, memory.size()),
           "prioridade sem escrita HLE");
    b.responses.push_back(c);
    return true;
  }
  if (s.kind == SiteKind::Svc) {
    expect(s.pc == b.base + 0x3899b0 && s.id == 0x29 &&
               s.original == 0xd4000521,
           "SVC original");
    b.requests.push_back(c);
    if (b.completion && b.responses.size()>=11) {
      auto sequence=b.responses.size();
      expect(c.x[2]==0xffff8001 && c.x[3]==0,"novo GetInfo CurrentProcess/subtipo");
      if (sequence==13 && b.stage!="sdk-accounted") {
        expect(b.stage=="sdk-progress" && c.x[1]==0x16 && c.x[30]==b.base+0x337ce8,
               "primeiro serviço sem modelo autenticamente alcançado");
        check_threadmanager(b,false);e.stop_checkpoint();return true;
      }
      expect((sequence<13 && c.x[1]==sequence-9) ||
                 (b.stage=="sdk-accounted" && sequence==13 && c.x[1]==0x16 && c.x[30]==b.base+0x337ce8) ||
                 (b.stage=="sdk-accounted" && sequence==14 && c.x[1]==0x15),
             "GetInfo original Alias/non-system");
      auto before=c;auto reply=process_getinfo(b.process,b.layout,b.process.owner,c,s);
      std::array<uint8_t,65536> memory;memcpy(memory.data(),b.arena,memory.size());
      apply_entropy_reply(c,s,reply);verify_entropy_resume(before,c,s,reply);
      expect(!memcmp(memory.data(),b.arena,memory.size()),"AliasGetInfo sem escrita HLE");
      b.responses.push_back(c);return true;
    }
    const uint64_t selectors[] = {0xb, 0xb, 0xc, 0xc, 0xd, 0xe, 0xe, 0xf};
    auto sequence = b.responses.size();
    expect(sequence < 8 && c.x[1] == selectors[sequence] &&
               c.x[2] == (sequence < 2 ? 0 : 0xffff8001ull) &&
               c.x[3] == (sequence < 2 ? sequence + 2 : 0),
           "sequência original GetInfo");
    auto before = c;
    if (sequence == 2) {
      if (b.mode == "bad-handle")
        c.x[2] = 0;
      if (b.mode == "bad-memory-selector")
        c.x[1] = 2;
      if (b.mode == "bad-memory-subtype")
        c.x[3] = 1;
    }
    auto reply = process_getinfo(b.process, b.layout, b.process.owner, c, s);
    std::array<uint8_t, 65536> memory;
    memcpy(memory.data(), b.arena, memory.size());
    if (b.mode == "bad-result" && sequence == 2)
      reply.result = 1;
    apply_entropy_reply(c, s, reply);
    if (b.mode == "bad-resume" && sequence == 2)
      c.pc += 4;
    if (b.mode == "bad-output" && sequence == 2)
      c.x[1] ^= 1;
    verify_entropy_resume(before, c, s, reply);
    if (b.mode == "bad-scratch" && sequence == 2) {
      auto offset = c.x[31] - reinterpret_cast<uintptr_t>(b.arena) - 32;
      expect(offset < 65536, "scratch dentro da arena");
      b.arena[offset] ^= 1;
    }
    if (memcmp(memory.data(), b.arena, memory.size()))
      throw Error("SERVICE_MEMORY_EFFECT", "test", s.pc,
                  "scratch alterado pela fixture negativa");
    b.responses.push_back(c);
    return true;
  }
  expect((s.kind == SiteKind::Checkpoint || (b.stage == "thread-id" && s.kind == SiteKind::TlsRead)) && s.pc == b.pc && s.original == b.word,
         "limite autenticado");
  if (b.stage != "pre-query" && !b.completion) {
    expect(b.pi_address >= b.access.base &&
               b.pi_address - b.access.base <= 65536 - 4,
           "PageInfo final dentro da arena");
    uint32_t value;
    memcpy(&value, b.arena + (b.pi_address - b.access.base), 4);
    if (value)
      throw Error("PAGEINFO_STORE", "test", b.base + 0x389820,
                  "store PageInfo original ausente");
  }
  if (b.stage == "setup-entry") {
    if (b.mode == "bad-dynamic-this") c.x[0] = b.access.base;
    if (b.mode == "short-thread-view") c.x[0] = b.storage_begin + 1008 - 440;
    if (b.mode == "bad-setup-lr") c.x[30] ^= 4;
    validate_thread_view(b, c.x[0]);
    if (c.x[30] != b.base + 0x3385ac || (c.x[31] & 15) || c.x[1] || c.x[2] ||
        c.x[3] != b.access.base || c.x[4] != 65536 || c.x[5] != 16)
      throw Error("SETUP_ARGUMENTS", "sdk", s.pc, "argumentos/LR originais divergentes");
  }
  if (b.stage == "setup-return" || b.stage == "thread-id" || b.stage == "impl-return" || b.stage == "tlr-store") {
    bool after_impl = b.stage == "impl-return" || b.stage == "tlr-store";
    validate_thread_view(b, c.x[after_impl ? 20 : 19]);
    if (b.stage != "setup-return") {
      auto off = b.dynamic_this - b.storage_begin;
      if (word(b.storage_backing + off + 0x1b8) != b.thread.modeled_id)
        throw Error("THREAD_ID_STORE", "sdk", b.base + 0x389988,
                    "ID64 não foi armazenado pelas instruções originais");
    }
  }
  if (b.stage == "impl-return" || b.stage == "tlr-store") {
    if (b.mode == "tlr-logical-update") c.tpidr ^= 16;
    if (c.tpidr != b.thread.thread_pointer || c.tpidrro != b.thread.guest_tlr)
      throw Error("TLR_FINAL","sdk",s.pc,"estado lógico final incorreto");
    auto field = b.thread.guest_tlr - b.tlr_access.base + 0x1f8;
    if (b.mode == "tlr-extra-store") b.tlr_access.bytes[field] ^= 1;
    auto expected = b.stage == "tlr-store" ? b.dynamic_this : 0;
    if (word(b.tlr_access.bytes.data()+field) != expected)
      throw Error("TLR_THREADTYPE_STORE","sdk",s.pc,"campo1F8 divergente");
  }
  if (b.completion) check_threadmanager(b,false);
  e.stop_checkpoint();
  return true;
}
[[maybe_unused]] bool checkpoint(void *data, Engine &e, Context &c,
                                 const Site &s) {
  try {
    return handle_event(data, e, c, s);
  } catch (const Error &error) {
    const auto &b = *static_cast<Boundary *>(data);
    auto read = [&](uint64_t address, uint64_t &out) {
      if (address < b.access.base ||
          address - b.access.base > b.access.bytes.size() - 8)
        return false;
      memcpy(&out, b.access.bytes.data() + (address - b.access.base), 8);
      return true;
    };
    std::cerr << "NS4_DIAGNOSTIC {\"code\":" << q(error.code)
              << ",\"pc\":" << c.pc
              << ",\"sdk_offset\":" << (c.pc >= b.base ? c.pc - b.base : 0)
              << ",\"svc_pc\":" << s.pc << ",\"svc_id\":" << s.id
              << ",\"owner\":" << b.process.owner
              << ",\"thread_handle\":" << b.thread.handle
              << ",\"thread_generation\":" << b.thread.generation
              << ",\"current_generation\":" << b.thread.current_generation
              << ",\"effective_priority\":" << b.thread.effective_priority
              << ",\"last_successful_checkpoint\":\"NONE_IN_FRESH_RUN\",\"last_"
                 "service_pc\":"
              << (b.responses.empty() ? 0 : b.responses.back().pc)
              << ",\"last_completed_service_count\":" << b.responses.size()
              << ",\"provenance\":\"FIXTURE_CONTROLLED_MAIN_THREAD_AND_CALL_"
                 "MEMORY\",\"gpr\":[";
    bool comma = false;
    for (unsigned i = 0; i < 31; ++i)
      if (i < 8 || (i >= 18 && i <= 23) || i >= 29) {
        if (comma)
          std::cerr << ',';
        comma = true;
        std::cerr << '[' << i << ',' << c.x[i] << ']';
      }
    std::cerr << "],\"sp\":" << c.x[31] << ",\"nzcv\":" << c.nzcv()
              << ",\"fpcr\":" << c.fpcr << ",\"fpsr\":" << c.fpsr
              << ",\"stack\":[";
    for (unsigned i = 0; i < 8; ++i) {
      uint64_t value, address = c.x[31] + i * 8;
      if (address < c.x[31] || !read(address, value))
        break;
      if (i)
        std::cerr << ',';
      std::cerr << '[' << address << ',' << value << ']';
    }
    std::cerr << "],\"frames\":[";
    uint64_t fp = c.x[29];
    std::array<uint64_t, 4> visited{};
    unsigned count = 0;
    while (count < 4) {
      if (fp % 16 || std::find(visited.begin(), visited.begin() + count, fp) !=
                         visited.begin() + count)
        break;
      uint64_t next, lr;
      if (!read(fp, next) || fp > UINT64_MAX - 8 || !read(fp + 8, lr))
        break;
      if (count)
        std::cerr << ',';
      std::cerr << '[' << fp << ',' << lr << ']';
      visited[count++] = fp;
      fp = next;
    }
    std::cerr << "]}\n";
    throw;
  }
}
#endif
bool writable(uint64_t address) {
  std::ifstream f("/proc/self/maps");
  std::string line;
  while (getline(f, line)) {
    unsigned long long lo, hi;
    char p[5]{};
    if (sscanf(line.c_str(), "%llx-%llx %4s", &lo, &hi, p) == 3 &&
        address >= lo && address < hi)
      return p[1] == 'w';
  }
  return false;
}
#if defined(__aarch64__)
void complete_sleep(Context &context,const Site &site) {
  expect(context.pc==site.pc && site.original==0xd4000161,"SleepThread ABI");
  for(unsigned i=0;i<18;++i)context.x[i]=0;
  context.pc=site.pc+4;
}

int probe_rtld(ModuleAddressSpace &space, Arena &arena, ProcessLayout &layout, bool discover, bool sparse=false, bool body=false, const std::string &fault="execute", bool sdk=false, Arena *tlr=nullptr, int initial_priority=0, bool ipc=false, const ProcessMetadata *metadata=nullptr, bool resources=false, bool applet=false, bool aliases=false, bool workers=false,bool native_workers=false,bool foreground_launch=false,bool enable_heap=false,bool multipage=false,bool cache_mode=false,std::shared_ptr<const RomfsStorage> romfs={}) {
  size_t ri=0;while(space.modules().at(ri).name!="rtld") ++ri;
  auto image=space.image(ri);auto base=image->base();const auto &m=space.modules()[ri];
  uint32_t entry_word=0;memcpy(&entry_word,image->at(0,4),4);
  expect(entry_word==0x14000002,"entry original rtld");
  size_t selected=m.relocations.size();
  for(size_t i=0;i<m.relocations.size();++i) if(m.relocations[i].offset==0x3170) selected=i;
  expect(selected<m.relocations.size(),"JUMP_SLOT Start original");
  const auto &rel=m.relocations[selected];
  expect(rel.type==1026 && !rel.addend && m.symbols.at(rel.symbol).name=="_ZN2nn4init5StartEmmPFvvES2_",
         "metadata original rtld→Start");
  Linker linker(space);auto plan=linker.plan_selected({{ri,selected}});if(!sparse || (sdk && fault=="rtld-host-binding")){plan.apply();plan.verify();}
  const auto &placement=space.plan()[ri];
  size_t main_index=0;while(space.modules().at(main_index).name!="main")++main_index;
  auto *main_image=space.image(main_index);
  if(multipage) {
    const auto &symbols=main_image->module().symbols;
    auto main_symbol=std::find_if(symbols.begin(),symbols.end(),[](const auto &sym){
      return sym.name=="nnMain" && sym.section && sym.type==2;
    });
    uint32_t call=0;
    memcpy(&call,main_image->at(0x931cbc,4),4);
    expect(main_symbol!=symbols.end() && main_symbol->value==0x931c10 &&
           main_symbol->size==0x1d0 && call==0x97ede5b1,"nnMain e BL originais autenticados");
  }
  if(sparse)main_image->guard_pristine_mod0_bss();
  std::unique_ptr<Engine> prepared;
  NcePool pool{placement.pool_begin,static_cast<size_t>(placement.pool_size)};
  if(sparse)prepared=std::make_unique<Engine>(*image,pool,SelfRelocatingRtld{});
  else prepared=std::make_unique<Engine>(*image,plan,pool);
  Engine &engine=*prepared;
  size_t sdk_index=0;while(space.modules().at(sdk_index).name!="sdk")++sdk_index;
  if(sdk) {
    if(fault=="sdk-bad-preimage") {
      uint32_t wrong=0xd503201f;space.image(sdk_index)->patch_text(0x29d9e0,&wrong,4);
    }
    engine.prepare_module(*space.image(sdk_index));
    if(native_workers && foreground_launch && std::getenv("NS4_NVN_TRACE")) {
      auto &sdk_image=*space.image(sdk_index);const auto &sdk_module=sdk_image.module();
      std::map<uint64_t,std::set<std::string>> candidates;
      for(auto name:{"nvnBootstrapLoader","nvnBootstrapLoaderInternal","nvnDeviceGetProcAddress"})
        if(auto off=nvn_export(sdk_module,name))candidates[*off].insert(name);
      // The optional plan comes from the isolated ORIGINAL resolver; it is
      // bound to the authenticated SDK and validated against literal names.
      if(const auto path=std::getenv("NS4_NVN_TRACE_PLAN")) {
        std::ifstream f(path);std::string tag,hash,name;uint64_t off;
        std::set<std::string> names;
        for(const auto &module:space.modules()) {
          const auto literals=nvn_literal_names(module);names.insert(literals.begin(),literals.end());
        }
        if(f>>tag>>hash && tag=="sdk_sha256" && hash==sdk_module.sha256 && hash==kSdkSha256) {
          for(unsigned i=0;i<1024 && (f>>name>>off);++i)
            if(names.contains(name) && nvn_trace_worthy(name) && nvn_text_address(sdk_module,off))candidates[off].insert(name);
        }
      }
      if(std::getenv("NS4_NVN_LIVE_RESOLVE") && sdk_module.sha256==kSdkSha256)
        engine.enable_nvn_live_resolution(sdk_image,256,std::getenv("NS4_NVN_HOST_OBJECTS")!=nullptr,std::getenv("NS4_NVN_HOST_COMMANDS")!=nullptr);
      unsigned installed=0;
      for(const auto &[off,names]:candidates) {
        if(names.size()!=1 || installed>=256)continue;
        const auto &name=*names.begin();
        const bool ok=engine.add_nvn_observer(sdk_image,off,name);installed+=ok;
        std::fprintf(stderr,"NVN_TRACE_SITE name=%s offset=%llx installed=%d\n",name.c_str(),(unsigned long long)off,int(ok));
      }
      std::fprintf(stderr,"NVN_TRACE_READY sites=%u candidates=%zu\n",installed,candidates.size());
    }
    if(fault=="sdk-duplicate-sites")engine.prepare_module(*space.image(sdk_index));
  }
  else if(sparse)engine.add_checkpoint(*space.image(sdk_index),0x29d9e0,0xa9bd57f6);
  const bool render_poll=native_workers && foreground_launch && (android_game || std::getenv("NS4_SAMPLE_PROGRESS")) &&
    main_image->module().sha256=="596d5db51ccc0b108c183f8b63358be7d4ff1b138a8e26ac360cffedd1925050";
  if(native_workers){
    for(size_t j=0;j<space.modules().size();++j)if(j!=ri && j!=sdk_index){const auto &mp=space.plan()[j];
      const bool poll=render_poll && space.image(j)==main_image;
      engine.prepare_module(*space.image(j),{mp.pool_begin,size_t(mp.pool_size)},poll?0xeeca54:UINT64_MAX,poll?0x3607ffc0u:0);
    }
    engine.prepare_entry(*space.image(sdk_index),0x338930);
  }
  for(size_t i=0;i<space.modules().size();++i) if(i!=ri) space.image(i)->seal();
  if(discover && !sparse)engine.add_checkpoint(0x538,0x940004b6);
  if(sparse)engine.add_zero_fastpath(0x1810,0x1944);
  engine.seal();install_fatal_handlers();auto hosttp=tp(),hostx18=x18();auto fp=host_fp();
  Context c{};
  for(unsigned i=0;i<31;++i)c.x[i]=0xcafe000000000000ull+i;
  for(unsigned i=0;i<32;++i)c.v[i]={0x1122334455660000ull+i,0x8877665544330000ull+i};
  // Lançamento normal controlado: X0=0; W1=handle do mesmo main thread modelado.
  // Não é um handoff Horizon observado; não fornece o buffer rtld+4000.
  c.x[0]=0;c.x[1]=0x20001;c.x[18]=0x1818181818181818ull;
  c.x[30]=engine.return_address();c.x[31]=reinterpret_cast<uintptr_t>(arena.base)+arena.length-MainStackGeometry::snapshot_sp;
  c.set_nzcv(0xa0000000);c.fpcr=0x400000;c.fpsr=0x08000001;
  c.tpidr=0x1122334455667788;c.tpidrro=0x8877665544332211;
  auto initial_lr=c.x[30];
  if(body) {
    const std::pair<unsigned,unsigned> cases[]={{0,0},{0,1},{1,7},{3,9},{0,33},{0,0x120},{0,0xa20},{0,0x1a20},{1,257},{0,8192}};
    std::cout<<"{\"status\":\"ORIGINAL_MEMSET_BODY_EXECUTED\",\"base\":"<<base<<",\"stack\":"<<reinterpret_cast<uintptr_t>(arena.base)<<",\"initial_lr\":"<<initial_lr<<",\"cases\":[";
    unsigned k=0;
    for(auto [misalignment,length]:cases) {
      memset(arena.base,0xa5,65536);auto run=c;run.x[0]=reinterpret_cast<uintptr_t>(arena.base)+0x2000+misalignment;run.x[1]=0;run.x[2]=length;
      expect(engine.execute(run,0x1810,nullptr,nullptr)==RunStatus::Returned,"RET original do fill limitado");
      expect(tp()==hosttp && x18()==hostx18 && host_fp()==fp,"host preservado em fill original");
      for(unsigned j=1;j<32;++j)expect(run.v[j].lo==c.v[j].lo && run.v[j].hi==c.v[j].hi,"fill preserva V1–V31");
      expect(run.fpcr==c.fpcr && run.fpsr==c.fpsr && run.tpidr==c.tpidr && run.tpidrro==c.tpidrro,"FP/TLS do fill");
      if(k++)std::cout<<',';
      std::cout<<"{\"address\":"<<c.x[31]-0x6000+misalignment<<",\"length\":"<<length<<",\"x\":[";
      for(unsigned j=0;j<32;++j){if(j)std::cout<<',';std::ostringstream h;h<<std::hex<<run.x[j];std::cout<<q(h.str());}
      std::cout<<"],\"v0_lo\":"<<run.v[0].lo<<",\"v0_hi\":"<<run.v[0].hi<<",\"nzcv\":"<<run.nzcv()<<",\"memory\":"<<q(hexbytes(arena.base+0x2000-16,misalignment+length+32))<<'}';
    }
    std::cout<<"]}\n";return 0;
  }
  struct Run {
    std::shared_ptr<WorkerThread> thread;std::mutex mutex;std::condition_variable cv;
    std::atomic<bool> stop{false};bool blocked=false;std::string blocker;
    struct Event {Context context;Site site;};
    std::vector<Event> events;
    std::deque<Event> tail;
    size_t event_count=0;
    Context first{};std::array<uint8_t,64> first_stack{},initial_stack{};
    bool first_executed=false,host_restored=false;std::vector<uint32_t> wait_handles;int64_t wait_timeout=0;
    uint32_t display_refreshes=0;NativeTask task;
    struct ChildCreation {
      uint64_t pc,lr,output,entry,argument,sp;
      uint32_t priority,core,result,handle;
      uint64_t consumed_pc=0;
    };
    std::vector<ChildCreation> creations;
    uint64_t starter_id=0,start_pc=0;
    size_t memory_queries=0;
    QueryMemoryReply last_memory_query{};
    struct GpuCompletion {
      GuestGpuCompletion batch;
      std::vector<std::string> dma_digests;
    };
    std::vector<GpuCompletion> gpu_completions;
    std::vector<uint32_t> joined_guest_handles,closed_guest_handles;
    size_t alias_changes=0;
    size_t hid_queries=0;uint32_t last_hid_command=0;uint64_t last_hid_value=0;
    uint64_t audio_hot_ipcs=0;
    uint64_t render_object=0,render_event=0,render_mutex=0,render_sync_calls=0;
    struct NvTiming {uint64_t calls=0,total_us=0,max_us=0;};
    std::array<NvTiming,3> nv_timing{}; // metadata, submit, wait; under process_mutex
    uint32_t audio_ipc_traces=0; // Limite por worker; sem ler ponteiros guest adicionais.
    std::array<uint64_t,4> last_alias_change{};
    std::atomic<bool> timed_kernel_boundary{false};
    HostRetryBoundary object_wait_boundary; // CV com predicados exclusivamente host.
    bool storage_ipc_boundary=false; // Protegido pelo mutex do processo.
    HostRetryBoundary alias_retry_boundary; // Apenas durante a pausa host do MapMemory.
    HostMutexAdmission process_admission; // Impede retorno guest até adquirir process_mutex.
  };
  struct MemorySample {
    uint64_t rss=0,dirty=0,vm_rss=0,vm_hwm=0;
    static MemorySample read(uint64_t base,uint64_t size) {
      MemorySample sample;std::string line;
      std::ifstream smaps("/proc/self/smaps");
      bool in_heap=false;
      while(std::getline(smaps,line)) {
        uint64_t low=0,high=0;
        if(std::sscanf(line.c_str(),"%" SCNx64 "-%" SCNx64,&low,&high)==2) {
          in_heap=size && low>=base && high<=base+size;
        }
        if(in_heap && line.starts_with("Rss:"))sample.rss+=std::stoull(line.substr(4))*1024;
        if(in_heap && line.starts_with("Private_Dirty:"))sample.dirty+=std::stoull(line.substr(14))*1024;
      }
      std::ifstream status("/proc/self/status");
      while(std::getline(status,line)) {
        if(line.starts_with("VmRSS:"))sample.vm_rss=std::stoull(line.substr(6))*1024;
        if(line.starts_with("VmHWM:"))sample.vm_hwm=std::stoull(line.substr(6))*1024;
      }
      return sample;
    }
    void print()const {
      std::cout<<"{\"heap_rss\":"<<rss<<",\"heap_private_dirty\":"<<dirty
               <<",\"process_rss\":"<<vm_rss<<",\"process_hwm\":"<<vm_hwm<<'}';
    }
  };
  struct Scan {
    bool enable_heap=false,multipage=false,cache_mode=false;
    Context cache_before{},cache_after{};
    uint32_t cache_result=0,cache_attribute=0;
    uint64_t alias_post_pc=0,alias_post_lr=0;
    uint64_t heap_output=0,heap_slot_before=0,heap_reply=0,heap_result=0,heap_next_pc=0;
    uint64_t heap_consumed_x1=0,heap_rss_initial=0,main_guest_base=0;
    MemorySample heap_admission,tls_setup,first_initializer;
    std::vector<uint64_t> initializer_frames;
    uint64_t nnmain_call_pc=0,nnmain_return_lr=0,transfer_address=0,transfer_size=0;
    uint32_t transfer_handle=0;
    uint64_t nv_init_post_pc=0,nv_init_post_lr=0;
    bool nv_init_replied=false;
    unsigned message_wait_replies=0;
    std::mutex process_mutex;bool native_workers=false;bool start_replied=false,start_consumed=false;Context start_before{};std::array<uint8_t,512> start_stack{};uint64_t after_start_pc=0;MappedImage *sdk_image=nullptr;Engine *engine=nullptr;
    std::vector<std::unique_ptr<Run>> runs;std::unique_ptr<ProcessSynchronization> sync;
    std::atomic<bool> capture_reached{false};
    HostStopOrigin host_stop_origin;
    bool capture_armed=false; // Imutável após iniciar a execução guest.
    bool launches_closed=false;
    std::atomic<uint64_t> main_callback_entered{0},main_callback_completed{0},selected_controller_pops{0};
    bool render_trace=false; // authenticated original main, diagnostic capture only
    uint64_t render_main_passes=0;
    std::atomic<uint64_t> render_polls{0};
    // Caller holds process_mutex. Never dereference an unvalidated guest pointer.
    std::optional<uint64_t> render_read(uint64_t address,size_t size) const noexcept {
      try {
        if((size!=1 && size!=8) || !address || address%size)return {};
        const auto region=query_process_memory(*layout,layout->owner,address);
        if(region.owner!=layout->owner || !(region.permission&1) || address<region.base ||
           address-region.base>=region.size || size>region.size-(address-region.base))return {};
        const auto *ptr=space->resolve(address,size);
        if(size==1)return __atomic_load_n(static_cast<const uint8_t*>(ptr),__ATOMIC_ACQUIRE);
        return __atomic_load_n(static_cast<const uint64_t*>(ptr),__ATOMIC_ACQUIRE);
      }catch(...){return {};}
    }
    void render_signal(uint32_t caller,uint64_t key,int32_t count) const {
      if(!render_trace)return;
      for(const auto &run:runs){
        // Original event allocation size 0x28; identify only candidate keys,
        // not a fabricated EventType layout or a synthetic signal.
        if(run->render_event && key>=run->render_event && key-run->render_event<0x28)
          std::fprintf(stderr,"NCE_RENDER_SIGNAL caller=%x render_worker=%x key=%llx count=%d\n",
            caller,run->thread->handle,(unsigned long long)key,count);
      }
    }
    void render_snapshot(unsigned burst) const {
      if(!render_trace)return;
      for(const auto &run:runs){
        if(!run->render_object && !run->nv_timing[0].calls && !run->nv_timing[1].calls && !run->nv_timing[2].calls)continue;
        const auto flag=run->render_object?render_read(run->render_object+0x88,1):std::optional<uint64_t>{};
        std::fprintf(stderr,"NCE_RENDER_SNAPSHOT burst=%u worker=%x object=%llx flag_valid=%u flag=%llu state=%u main_passes=%llu metadata_calls=%llu metadata_us=%llu metadata_max_us=%llu submit_calls=%llu submit_us=%llu wait_calls=%llu wait_us=%llu\n",
          burst,run->thread->handle,(unsigned long long)run->render_object,unsigned(flag.has_value()),(unsigned long long)flag.value_or(0),unsigned(run->thread->state.load()),
          (unsigned long long)render_main_passes,(unsigned long long)run->nv_timing[0].calls,(unsigned long long)run->nv_timing[0].total_us,(unsigned long long)run->nv_timing[0].max_us,
          (unsigned long long)run->nv_timing[1].calls,(unsigned long long)run->nv_timing[1].total_us,(unsigned long long)run->nv_timing[2].calls,(unsigned long long)run->nv_timing[2].total_us);
      }
    }
    HostGpuSubmissionGate gpu_submission;
    HostMutexAdmission main_process_admission; // Mesma prova de exclusão da main e dos workers.
    HostRetryBoundary main_nv_retry_boundary; // Apenas entre preflights NVDRV.
    HostRetryBoundary main_alias_retry_boundary; // Apenas entre tentativas de alias da main.
    HostRetryBoundary main_wait_boundary; // CV, Sleep/refresh e I/O privado, com ranges protegidos.
    HostAliasRendezvous alias_rendezvous; // Prova cooperativa, somente nos callbacks existentes.
    std::array<HostRetryRange,2> fixed_wait_ranges()const {
      return {{{reinterpret_cast<uintptr_t>(arena->base),arena->length},{tlr_view.base,tlr_view.bytes.size()}}};
    }
    // Chamado sob process_mutex: diagnóstico do instante da recusa, não do teardown.
    void log_alias_retry(uint32_t caller,unsigned svc,uint64_t source,uint64_t destination,uint64_t size,
                         const ParkedWorkersFailure &failure,bool stopped)const {
      std::fprintf(stderr,"NCE_ALIAS_GUARD_REJECT reason=%s handle=%x address=%llx peer_stop=%u\n",
        parked_workers_reason_name(failure.reason),unsigned(failure.handle),
        static_cast<unsigned long long>(failure.address),unsigned(stopped));
      std::fprintf(stderr,"NCE_ALIAS_RETRY_BLOCKED caller=%x svc=%x source=%llx destination=%llx size=%llx main_alias=%u main_nv=%u main_admission=%u aliases=%zu main_wait=%u main_wait_disjoint=%u main_last_pc=%llx\n",
        unsigned(caller),svc,static_cast<unsigned long long>(source),static_cast<unsigned long long>(destination),
        static_cast<unsigned long long>(size),unsigned(main_alias_retry_boundary.active()),unsigned(main_nv_retry_boundary.active()),unsigned(main_process_admission.waiting()),space->stack_aliases().size(),
        unsigned(main_wait_boundary.active()),unsigned(main_wait_boundary.permits_alias(source,destination,size)),
        static_cast<unsigned long long>(main_process_admission.last_site()));
      for(const auto &run:runs)if(run->thread->handle!=caller)
        std::fprintf(stderr,"NCE_ALIAS_RETRY_PEER handle=%x state=%u stop=%u timed=%u object=%u admission=%u alias_retry=%u disjoint=%u\n",
          unsigned(run->thread->handle),unsigned(run->thread->state.load()),unsigned(run->stop.load()),
          unsigned(run->timed_kernel_boundary.load()),unsigned(run->object_wait_boundary.active()),
          unsigned(run->process_admission.waiting()),unsigned(run->alias_retry_boundary.active()),
          unsigned(run->alias_retry_boundary.permits_alias(source,destination,size)));
    }
    std::function<uint32_t(std::unique_lock<std::mutex>&,const Context&,const Site&,uint64_t)> launch_worker;
    // O evento de áudio pode aguardar o primeiro Append, Pause/Start ou Flush.
    // Reusar a CV do processo: nenhuma leitura de memória guest durante a espera.
    SyncReply wait_audio(std::unique_lock<std::mutex> &lock,uint32_t handle,int64_t timeout) {
      using Clock=std::chrono::steady_clock;
      const auto now_ns=[] {return uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());};
      const auto start=now_ns();
      const auto end=timeout<0?UINT64_MAX:start+std::min(uint64_t(timeout),UINT64_MAX-start);
      for(;;) {
        if(host_stop_origin.snapshot())return {0,true};
        const auto state=sessions.audio_event_status(layout->owner,handle);
        if(!state || !state->live)return {(114u<<9)|1,false};
        if(state->ready)return {};
        const auto now=now_ns();
        if(now>=end)return {(117u<<9)|1,false};
        if(state->deadline && state->deadline<=now)continue;
        const auto until=std::min(end,state->deadline?state->deadline:UINT64_MAX);
        const int64_t slice=until==UINT64_MAX?-1:int64_t(std::min(until-now,uint64_t(INT64_MAX)));
        const auto changed=[&]{
          const auto current=sessions.audio_event_status(layout->owner,handle);
          return !current || !current->live || current->ready || current->deadline!=state->deadline;
        };
        const auto reply=sync->wait_applet_message(lock,changed,slice);
        if(reply.host_stop)return reply;
        // Timeout da fatia pode ser a conclusão de um buffer, não o timeout do SVC.
      }
    }
    SyncReply wait_live_controller(std::unique_lock<std::mutex> &lock,uint32_t handle,int64_t timeout){
      const auto live=[&]{return std::any_of(sessions.applet_events.begin(),sessions.applet_events.end(),[&](const auto &event){
        return event.open && event.handle==handle && (event.kind==AppletEventKind::ControllerAppletDone || event.kind==AppletEventKind::ControllerAppletOutput);
      });};
      auto reply=sync->wait_applet_message(lock,[&]{return !live() || sessions.event_signaled(layout->owner,handle);},timeout);
      if(!reply.host_stop && !live())reply.result=(114u<<9)|1;
      return reply;
    }
    void close_launches(){
      std::lock_guard lock(process_mutex);
      launches_closed=true;
    }
    void stop_waits(){
      if(!sync)return;
      // Não aguardar process_mutex para publicar cancelamento de CVs.
      sync->stop_host_waits();
    }
    void request_host_stop(HostStopReason reason,uint32_t worker=0){
      if(host_stop_origin.request(reason,worker))
        std::fprintf(stderr,"NCE_HOST_STOP_REQUEST reason=%s worker=%x\n",host_stop_name(reason),unsigned(worker));
      if(reason==HostStopReason::CaptureDeadline)capture_reached=true;
      stop_waits();
      std::fprintf(stderr,"NCE_HOST_WAITS_STOPPED reason=%s worker=%x\n",host_stop_name(reason),unsigned(worker));
    }
    std::atomic<bool> live_pad_stop{false};
    // Chamado sob process_mutex. Estado guest e fila de espera são atualizados juntos.
    uint32_t set_guest_priority(uint32_t caller,Context &v,const Site &site) {
      expect(native_set_priority_abi(v,site),"SetThreadPriority ABI");
      validate_process_layout(*layout,layout->owner);
      const uint32_t handle=uint32_t(v.x[0])==0xffff8000u?caller:uint32_t(v.x[0]);
      const auto priority=int32_t(uint32_t(v.x[1]));
      std::shared_ptr<WorkerThread> target;
      uint32_t rc=0;
      if(handle!=thread.handle){
        try {target=workers->resolve(layout->owner,handle);}
        catch(const Error &error){if(error.code!="THREAD_HANDLE")throw;rc=(114u<<9)|1;}
      }
      if(!rc)rc=native_priority_result(priority,layout->core_priority_capability);
      if(!rc){
        // Não reinventa escalonamento Horizon nem muda a afinidade Android.
        if(!sync->update_thread_priority(handle,priority))throw Error("THREAD_PRIORITY_SYNC","thread",handle,"identidade sem fila de sincronização ativa");
        if(target)target->priority=priority;else thread.effective_priority=priority;
      }
      std::fprintf(stderr,"NCE_THREAD_PRIORITY caller=%x handle=%x priority=%d result=%x pc=%llx lr=%llx\n",caller,handle,priority,rc,(unsigned long long)site.pc,(unsigned long long)v.x[30]);
      native_set_priority_reply(v,site,rc);
      return rc;
    }
    std::thread live_pad_thread;
    void stop_live_pad(){
      live_pad_stop=true;
      if(live_pad_thread.joinable())live_pad_thread.join();
    }
    void quiesce(){
      stop_live_pad();
      close_launches();
      for(auto &r:runs){{std::lock_guard lock(r->mutex);r->stop=true;}r->cv.notify_all();}
      stop_waits();
      const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
      for(auto &r:runs){
        const auto left=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();
        if(!r->task.join_for(unsigned(std::max<int64_t>(0,left)))){std::cerr<<"NCE_TEARDOWN_NO_QUIESCENCE id="<<r->thread->id<<'\n';_exit(125);}
      }
    }
    ~Scan(){quiesce();}

    Handler worker_handler=nullptr;
    uint64_t base;ProcessLayout *layout;Arena *arena;ModuleAddressSpace *space;
    bool discover;std::vector<Context> requests;std::vector<QueryMemoryReply> replies;
    std::vector<uint64_t> page_destinations;
    uint64_t candidate=0,bss_begin=0,bss_size=0;
    bool sparse=false,zero_done=false,main_constructed=false;uint64_t generation=0;
    Context main_context{};std::array<uint8_t,208> main_snapshot{};std::array<uint8_t,65536> main_arena{};
    SparseZeroEvidence zero;Context zero_before{},zero_after{};
    struct GpuRetirement {
      size_t packet_index;
      GuestGpuCompletion completion;
      std::vector<uint32_t> final_values;
      std::vector<uint64_t> final_timestamps{};
      std::vector<uint32_t> final_color_samples{};
      std::vector<std::string> dma_hashes{},color_clear_hashes{},draw_hashes{},depth_hashes{},committed_color_hashes{};
    };
    std::vector<GpuRetirement> gpu_retirements;
    std::vector<std::pair<size_t,GuestStorageRead>> storage_reads;
    std::vector<std::pair<uint64_t,GuestStorageRead>> worker_storage_reads;
    struct ViBytes {size_t packet;bool output;std::string bytes;};
    std::vector<ViBytes> vi_buffers;
    struct SharedObservation {Context call;uint32_t svc,result;ProcessMemoryRegion region;std::string host_permissions;};
    std::vector<SharedObservation> shared_operations;
    struct TimeRead {uint64_t pc,lr,sp,address;int64_t base_ns,offset;ClockSourceId id;};
    std::optional<TimeRead> time_read;
    std::string blocker,fault,blocked_device,gpu_submission_detail;uint32_t blocker_svc=0;
    uint64_t audio_release_stack_commits=0,fsp_main_storage_commits=0;
    bool resources=false;std::vector<std::array<uint64_t,6>> resource_replies;
    bool system_pending=false,system_consumed=false;Context system_before{},system_after{};std::array<uint8_t,512> system_stack{};
    uint64_t system_output=0,system_output_after=0,system_cache_before=0,system_cache_after=0;
    bool alias_support=false;
    struct AliasObservation {std::array<uint8_t,512> stack{};uint32_t svc=0;uint64_t source=0,destination=0,size=0,post_pc=0,post_lr=0;std::string original_hash,destination_hash,source_host,destination_host;std::array<uint64_t,6> states{};bool neighbors=false,can_alias=false;};
    std::vector<AliasObservation> alias_observations;
    bool ipc=false;ProcessSessions sessions{};std::vector<std::array<uint8_t,256>> packets,packet_responses;std::vector<std::array<uint8_t,512>> ipc_stacks;std::vector<Context> ipc_contexts;std::vector<uint32_t> ipc_results;
    std::vector<std::string> ipc_nv_paths;std::vector<std::vector<std::string>> ipc_nv_outputs,ipc_nv_inputs;std::vector<uint64_t> ipc_state_fingerprints;
    std::array<uint8_t,112> connect_stack{};uint64_t connect_sp=0,connect_output=0;uint32_t connect_consumed=0;
    std::vector<uint64_t> signal_keys;
    std::unique_ptr<ProcessThreads> workers;Context create_before{};std::array<uint8_t,512> create_stack{};uint64_t create_output=0;bool create_consumed=false;
    uint32_t close_worker(uint32_t handle){
      try {
        const auto worker=workers->resolve(layout->owner,handle);
        const auto state=worker->state.load();
        workers->close(layout->owner,handle);
        if(state==WorkerState::Initialized || state==WorkerState::LaunchPreparing || state==WorkerState::Exited)
          sync->unregister_thread(handle);
        return 0;
      }catch(const Error &error){
        if(error.code!="THREAD_HANDLE")throw;
        return (114u<<9)|1;
      }
    }
    // Consultar sob process_mutex. Unmap só pode dispensar admissão para o
    // par exato e sem leases de thread; nenhuma dispensa para pilhas ativas.
    bool alias_admission_geometry(unsigned svc,uint64_t source,uint64_t destination,uint64_t size)const {
      const std::array<HostRetryRange,2> fixed{{
        {reinterpret_cast<uintptr_t>(arena->base),arena->length},{tlr_view.base,tlr_view.bytes.size()}
      }};
      return alias_map_disjoint(source,destination,size,fixed) &&
        alias_registry_disjoint(svc,layout->owner,space->generation(),source,destination,size,space->stack_aliases());
    }
    // Inversão real de heap: nenhuma leitura/cópia de páginas durante a troca.
    // process_mutex serializa IPC/leases; process_sync mantém seus wait words
    // protegidos no commit. Execução guest de regiões disjuntas pode continuar.
    bool shared_alias_reversal(unsigned svc,uint64_t source,uint64_t destination,uint64_t size)const {
      if(svc!=5 || !space->shared_heap_range(source,size) || !alias_admission_geometry(svc,source,destination,size))return false;
      const auto disjoint=[&](const HostRetryBoundary &b){return !b.active() || b.permits_alias(source,destination,size);};
      if(!disjoint(main_wait_boundary) || !disjoint(main_nv_retry_boundary) || !disjoint(main_alias_retry_boundary))return false;
      for(const auto &run:runs)if(run->stop || !disjoint(run->object_wait_boundary) || !disjoint(run->alias_retry_boundary))return false;
      const HostRetryRange src{source,size},dst{destination,size};
      for(const auto &session:sessions.sessions)for(const auto &device:session.nv_devices)
        for(const auto &map:device.maps)if(map.backing && (!src.disjoint({map.backing,map.size}) || !dst.disjoint({map.backing,map.size})))return false;
      // Uma transferência viva ou atributo Uncached em qualquer view recusa a dispensa.
      const auto overlays=space->memory_overlays();
      for(const auto &t:overlays.transfers)if(t.handle && (!src.disjoint({t.address,t.size}) || !dst.disjoint({t.address,t.size})))return false;
      for(const auto &[lo,hi]:overlays.uncached)if(!src.disjoint({lo,hi-lo}) || !dst.disjoint({lo,hi-lo}))return false;
      const auto a=query_process_memory(*layout,layout->owner,source),b=query_process_memory(*layout,layout->owner,destination);
      return !a.ipc_refs && !a.device_refs && !b.ipc_refs && !b.device_refs;
    }
    void validate_alias_source(uint64_t destination,uint64_t source,uint64_t size)const {
      space->validate_stack_alias_map(layout->owner,space->generation(),destination,source,size,true);
      for(const auto &session:sessions.sessions)for(const auto &device:session.nv_devices)
        for(const auto &map:device.maps)
          if(map.backing && map.backing<source+size && source<map.backing+map.size)
            throw Error("ALIAS_NVMAP_BACKING","stack-alias",source,"origem já registrada no NVMap");
    }
    bool sdk=false;uint64_t sdk_base=0,sdk_text_end=0;ProcessEntropy entropy{};MainThreadBinding thread{};GuestWriteView tlr_view{};
    struct SdkEvent {size_t index;Context context;Site site;};
    size_t sdk_event_count=0;
    std::vector<SdkEvent> sdk_trace;
    std::deque<SdkEvent> sdk_tail;
    std::vector<QueryMemoryReply> sdk_memory;Context first_sdk{};std::array<uint8_t,65536> first_sdk_arena{},second_sdk_arena{};
    std::vector<Context> sdk_responses;
  } scan{};scan.base=base;scan.layout=&layout;scan.arena=&arena;scan.space=&space;scan.discover=discover;
  scan.sparse=sparse;scan.fault=fault;scan.generation=space.generation();
  scan.runs.reserve(tlr ? tlr->length/512-2 : 0);scan.alias_observations.reserve(16);scan.alias_support=aliases;scan.resources=resources;scan.sessions.metadata=metadata;scan.sessions.address_space=&space;scan.sessions.layout=&layout;scan.sessions.call_memory={layout.owner,reinterpret_cast<uintptr_t>(arena.base),std::span<uint8_t>(arena.base,arena.length)};scan.ipc=ipc;scan.sessions.owner=layout.owner;scan.sessions.modeled_pid=0x1000;scan.sessions.generation=scan.sessions.current_generation=space.generation();
  if(applet)bind_application_launch(scan.sessions,layout);
  scan.sessions.romfs=std::move(romfs);
#ifdef __ANDROID__
  // A raiz é provisionada pelo host antes do boot; não pertence ao diretório
  // temporário de cada execução. O processo guest não escolhe este caminho.
  if(applet && foreground_launch) {
    scan.sessions.local_save_root="/data/local/tmp/ns4-save-data";
    std::ifstream policy("/data/local/tmp/ns4-controller-applet-test-policy");
    std::string value;std::getline(policy,value);
    // O AutoPad confirma pelo applet original. O cancelamento de teste
    // continua disponível por política explícita, fora do runner automático.
    if(std::getenv("NS4_TEST_LIVE_PAD_PATH"))value="live-input";
    scan.sessions.controller_headless_cancel=value=="cancel-once" || value=="cancel-once+live-input";
    scan.sessions.controller_live_input=value=="live-input" || value=="cancel-once+live-input";
    std::ifstream audio_policy("/data/local/tmp/ns4-audio-test-policy");
    std::string audio_value;std::getline(audio_policy,audio_value);
    if(std::getenv("NS4_TEST_LIVE_PAD_PATH"))audio_value="paced-null";
    scan.sessions.audio_paced_null=audio_value=="paced-null";
  }
#endif
  if(std::getenv("NS4_VI_SNAPSHOT") || std::getenv("NS4_VIEWER_PORT"))
    scan.sessions.frame_sink=debug_vi_frame;
#ifdef __ANDROID__
  if(std::getenv("NS4_VULKAN_DRAW_DIR")) {
    scan.sessions.draw_executor=run_maxwell_vulkan;
    if(const auto *single_pass=std::getenv("NS4_GPU_SINGLE_PASS"))
      scan.sessions.gpu_single_pass=std::string_view(single_pass)=="1";
    std::ifstream live_policy("/data/local/tmp/ns4-1y-v12-live-policy");
    std::string token,directory,extra;
    if(std::getline(live_policy,token) && std::getline(live_policy,directory) && !std::getline(live_policy,extra) &&
       token=="NS4_1Y_V12_EXPERIMENTAL_REFERENCE_PASS" && directory.starts_with("/data/local/tmp/ns4-1y-v12-") &&
       directory.ends_with("/shaders") && directory.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789/_-")==std::string::npos) {
      live_1y_shader_directory=directory;
      scan.sessions.live_1y_candidate=true;
      std::fprintf(stderr,"MAXWELL_1Y_LIVE_POLICY_ARMED experimental=1\n");
    }
  }
  if(android_game && foreground_launch) {
    scan.sessions.local_save_root=android_game->files+"/saves";
    scan.sessions.controller_headless_cancel=false;
    scan.sessions.controller_live_input=true;
    scan.sessions.audio_paced_null=true;
    scan.sessions.owned_frame_sink=android_game->frame_sink;
    scan.sessions.draw_executor=run_maxwell_vulkan;
    scan.sessions.gpu_single_pass=true;
    scan.sessions.live_1y_candidate=true;
    scan.capture_armed=true;
    live_1y_shader_directory=android_game->shaders;
  }
#endif
  if(std::getenv("NS4_SHADER_PROBE_DIR"))scan.sessions.draw_resource_probe=debug_draw_resource;
  scan.native_workers=native_workers;scan.sdk_image=space.image(sdk_index);scan.engine=&engine;
  if(std::getenv("NS4_NVN_HOST_COMMANDS"))engine.set_nvn_command_reader([&scan](uint64_t address,std::span<uint8_t> output){
    // Only synchronous API argument memory; never dereference an unvalidated
    // guest pointer. Serialize mappings but rely on the native NVN caller's
    // contract that its argument storage stays valid until the call returns.
    std::lock_guard lock(scan.process_mutex);
    try {
      if(!address||output.empty()||output.size()>65536||address>UINT64_MAX-output.size())return false;
      const auto region=query_process_memory(*scan.layout,scan.layout->owner,address);
      if(region.owner!=scan.layout->owner||!(region.permission&1)||address<region.base||address-region.base>=region.size||output.size()>region.size-(address-region.base))return false;
      const auto base=reinterpret_cast<uintptr_t>(scan.arena->base);
      const void *ptr=nullptr;
      if(address>=base&&address-base<scan.arena->length&&output.size()<=scan.arena->length-(address-base))ptr=scan.arena->base+(address-base);
      else ptr=scan.space->resolve(address,output.size());
      std::memcpy(output.data(),ptr,output.size());return true;
    }catch(...){return false;}
  });
  if(std::getenv("NS4_NVN_HOST_COMMANDS"))engine.set_nvn_state_scratch([&scan](uint64_t address,std::span<const uint8_t> bytes){
    // Only the current thread's 64-byte ABI scratch below its saved SP; the
    // engine bounds and restores it. Never write through an arbitrary API pointer.
    std::lock_guard lock(scan.process_mutex);
    try{
      if(bytes.size()!=64||address>UINT64_MAX-64)return false;
      auto r=query_process_memory(*scan.layout,scan.layout->owner,address);
      if(r.owner!=scan.layout->owner||(r.permission&3)!=3||address<r.base||address-r.base>=r.size||64>r.size-(address-r.base))return false;
      const auto base=reinterpret_cast<uintptr_t>(scan.arena->base);void *ptr=nullptr;
      if(address>=base&&address-base<scan.arena->length&&64<=scan.arena->length-(address-base))ptr=scan.arena->base+(address-base);
      else ptr=const_cast<void*>(scan.space->resolve(address,64));
      std::memcpy(ptr,bytes.data(),64);return true;
    }catch(...){return false;}
  });
 #ifdef __ANDROID__
  if(std::getenv("NS4_NVN_HOST_COMMANDS")&&std::getenv("NS4_VK_PERSISTENT"))engine.set_nvn_clear_executor(execute_nvn_private_clear);
  if(std::getenv("NS4_NVN_HOST_COMMANDS"))engine.set_nvn_report_resolver([&scan](uint64_t va) {
    std::lock_guard lock(scan.process_mutex);
    return resolve_nvn_report(scan.sessions,va);
  });
  if(std::getenv("NS4_NVN_HOST_COMMANDS")&&std::getenv("NS4_SHADER_PROBE_DIR"))engine.set_nvn_shader_capture([&scan](uint64_t va,std::span<uint8_t> bytes){
    std::lock_guard lock(scan.process_mutex);return read_nvn_gpu_code(scan.sessions,va,bytes);
  },debug_draw_resource);
#endif
  scan.sdk=sdk;scan.sdk_base=space.image(sdk_index)->base();
  scan.sdk_text_end=scan.sdk_base+space.modules()[sdk_index].segments[0].offset+space.modules()[sdk_index].segments[0].bytes.size();
  scan.entropy.owner=layout.owner;scan.entropy.initialized=true;
  for(unsigned j=0;j<4;++j)scan.entropy.words[j]=entropy_profiles[0][j];
  if(sdk) {
    expect(tlr && initial_priority>=0 && initial_priority<64,"TLR/NPDM do launch modelado");
    auto &t=scan.thread;t.owner=layout.owner;t.identity=t.current_identity=0x4e534d41494e;
    t.handle=uint32_t(c.x[1]);scan.sessions.thread_handle=t.handle;t.generation=t.current_generation=1;t.type=1;
    t.initial_priority=t.effective_priority=initial_priority;t.valid=t.fixture_initial_main_thread=true;
    t.modeled_id=0x1122334455667788ull;t.fixture_thread_id=true;
    t.guest_tlr=reinterpret_cast<uintptr_t>(tlr->base)+0x200;
    t.thread_pointer=t.guest_tlr+std::max<size_t>(tlr->length,0x2000);
    t.modeled_bootstrap_tlr=true;scan.tlr_view={layout.owner,reinterpret_cast<uintptr_t>(tlr->base),std::span<uint8_t>(tlr->base,tlr->length)};
    memset(tlr->base+0x200,0,512); // Somente TLR bootstrap modelado; ThreadType ainda sem produtor.
    initialize_guest_tlr(layout,t,scan.tlr_view);c.tpidrro=t.guest_tlr;
  }
  if(discover)bind_module_query_view(layout,space);
  scan.cache_mode=cache_mode;scan.enable_heap=enable_heap;scan.multipage=multipage;scan.main_guest_base=main_image->base();
  scan.render_trace=render_poll;
  if(enable_heap)bind_heap_region(layout,space,0x4000000000ull);
  if(workers) {
    const auto capacity=unsigned(scan.tlr_view.bytes.size()/512-2);
    scan.workers=std::make_unique<ProcessThreads>(layout,space,scan.thread,scan.tlr_view,capacity);
    if(native_workers)std::fprintf(stderr,"THREAD_POOL_CAPACITY tlr_bytes=%zu workers=%u sync_slots=%u\n",scan.tlr_view.bytes.size(),capacity,capacity+1);
    if(native_workers) {
      scan.sync=std::make_unique<ProcessSynchronization>(layout,space,capacity+1);
      scan.sync->register_thread(scan.thread.handle,scan.thread.effective_priority);
    }
  }
  if(foreground_launch) {
    // Entrada explícita do perfil antes de rtld+0, sem callback Android.
    std::unique_lock lock(scan.process_mutex);
    if(activate_application(scan.sessions,layout.owner,scan.generation,metadata->program_id))
      scan.sync->notify_applet_message();
  }
  struct WorkerBinding {Scan *scan;Run *run;};
  scan.launch_worker=[&q=scan](std::unique_lock<std::mutex> &serial,const Context &v,const Site &site,uint64_t starter)->uint32_t {
    if(q.launches_closed)return (125u<<9)|1;
    auto prepared=q.workers->begin_start(q.layout->owner,v,site);
    if(prepared.result)return prepared.result;
    auto t=q.workers->resolve(q.layout->owner,uint32_t(prepared.value));
    std::unique_ptr<Run> run;
    try {
      q.engine->validate_entry(t->initial,*q.sdk_image,0x338930);
      run=std::make_unique<Run>();
      run->thread=t;run->starter_id=starter;run->start_pc=site.pc;
      auto *current=run.get();
      memcpy(run->initial_stack.data(),q.space->resolve(t->initial.x[31]-32,64),64);
      std::function<void()> body=[current,&q,t]{
        t->state=WorkerState::Running;
        WorkerBinding binding{&q,current};
        const auto hp=tp(),hx=x18();
        const auto hf=host_fp();
        try {q.engine->execute_at(t->current,*q.sdk_image,0x338930,q.worker_handler,&binding,t->id);}
        catch(const Error &error){
          current->blocker=error.code;
          std::cerr<<"WORKER_RUN_STOP "<<error.what()<<'\n';
          q.request_host_stop(HostStopReason::WorkerError,t->handle);
        }
        current->host_restored=tp()==hp && x18()==hx && host_fp()==hf;
        {
          std::lock_guard lock(q.process_mutex);
          if(t->guest_exit_observed) {
            q.workers->complete_exit(*t);
            if(!t->handle_open)q.sync->unregister_thread(t->handle);
            q.sync->notify_applet_message();
          } else t->state=WorkerState::HostStopped;
        }
        std::lock_guard lock(current->mutex);
        current->blocked=true;
        current->cv.notify_all();
      };
      // A preparação do pthread espera com o processo desbloqueado.
      serial.unlock();
      bool ready=false;
      try {ready=run->task.prepare(std::move(body));}
      catch(const std::bad_alloc&) {}
      catch(...) {serial.lock();throw;}
      serial.lock();
      if(ready && !q.launches_closed && !q.host_stop_origin.snapshot() && t->handle_open && !t->termination_requested){
        q.workers->commit_start(t);
        q.runs.push_back(std::move(run));
        q.runs.back()->task.release();
        return 0;
      }
    }catch(const std::bad_alloc&) {
    }catch(...){
      q.workers->rollback_start(t);
      throw;
    }
    q.workers->rollback_start(t);
    if(run){
      serial.unlock();
      run->task.abort_before_release();
      const bool joined=run->task.join_for();
      serial.lock();
      expect(joined,"rollback launcher joined");
    }
    return (103u<<9)|1;
  };
  scan.worker_handler=+[](void *opaque,Engine &e,Context &v,const Site &site){
    auto &binding=*static_cast<WorkerBinding*>(opaque);auto &q=*binding.scan;auto &r=*binding.run;auto &t=*r.thread;
    expect(e.current_identity()==t.id && t.owner==q.layout->owner && t.generation==q.space->generation(),"worker/current owner generation");
    expect(tp()==e.host_tls() && x18()==e.host_x18(),"host TLS/X18 do worker restaurados");
    {auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
    if(q.multipage) {
      const auto fixed=q.fixed_wait_ranges();
      q.alias_rendezvous.park(lock,t.handle,r.object_wait_boundary,fixed,[&]{return r.stop.load() || bool(q.host_stop_origin.snapshot());});
    }
    if(r.stop || q.host_stop_origin.snapshot()){r.host_restored=true;e.stop_checkpoint();return true;}
    auto alias=std::find_if(q.space->stack_aliases().begin(),q.space->stack_aliases().end(),[&](const auto&a){return a.identity==t.alias_identity;});
    expect(alias!=q.space->stack_aliases().end() && v.x[31]>=alias->destination+32 && v.x[31]<alias->destination+alias->size,"stack/32-byte scratch do worker");
    if(site.kind==SiteKind::PollBackedge){
      const auto fixed=q.fixed_wait_ranges();
      const std::array<HostRetryRange,4> ranges{fixed[0],fixed[1],HostRetryRange{alias->source,alias->size},HostRetryRange{alias->destination,alias->size}};
      r.object_wait_boundary.pause(lock,ranges,[]{std::this_thread::sleep_for(std::chrono::milliseconds(1));});
      if(r.stop || q.host_stop_origin.snapshot()){e.stop_checkpoint();return true;}
      v.pc=site.semantic_return_pc;return true;
    }
    if(!r.creations.empty() && !r.creations.back().consumed_pc) {
      auto &creation=r.creations.back();
      if(creation.output>=alias->destination && creation.output-alias->destination<=alias->size-4) {
        uint32_t value;
        memcpy(&value,q.space->resolve(creation.output,4),4);
        if(!creation.result && value==creation.handle)creation.consumed_pc=v.pc;
      }
    }
    }
    if(q.render_trace && site.kind==SiteKind::TlsRead && site.original==0xd53bd048u &&
       site.pc==q.main_guest_base+0x12dacf4 && !r.render_object && v.x[19] && v.x[19]<(1ull<<39)-0x198){
      // Actual RenderThread body, after the original MOV X19,X0. No new trap.
      r.render_object=v.x[19];
      r.render_event=q.render_read(r.render_object+0x80,8).value_or(0);
      r.render_mutex=q.render_read(r.render_object+0x90,8).value_or(0);
      std::fprintf(stderr,"NCE_RENDER_THREAD_ENTER worker=%x id=%llx object=%llx event=%llx mutex=%llx pc=%llx\n",
        t.handle,(unsigned long long)t.id,(unsigned long long)r.render_object,(unsigned long long)r.render_event,
        (unsigned long long)r.render_mutex,(unsigned long long)site.pc);
    }
    ++r.event_count;
    if(!q.multipage || r.events.size()<128)r.events.push_back({v,site});
    else {
      if(r.tail.size()==64)r.tail.pop_front();
      r.tail.push_back({v,site});
    }
    if(!r.first_executed){
      expect(site.pc==q.sdk_base+0x33893c && v.x[31]==t.initial.x[31]-32 && v.x[29]==v.x[31]+16 && !v.x[30],"prologue original e LR0");
      r.first=v;memcpy(r.first_stack.data(),q.space->resolve(v.x[31],64),64);r.first_executed=true;
      if(q.capture_armed && std::getenv("NS4_SAMPLE_PROGRESS"))std::fprintf(stderr,"NCE_SAMPLE_BIND id=%llx handle=%x\n",static_cast<unsigned long long>(t.id),unsigned(t.handle));
      std::cerr<<"WORKER_ORIGINAL_FIRST pc="<<std::hex<<v.pc<<" sp="<<v.x[31]<<" id="<<t.id<<std::dec<<'\n';
    }
    if(r.stop || q.host_stop_origin.snapshot()){r.host_restored=true;e.stop_checkpoint();return true;}
    if(worker_event_budget_exceeded(r.event_count,q.multipage,q.capture_armed)){
      r.blocker="WORKER_EXECUTION_BUDGET";
      std::fprintf(stderr,"NCE_WORKER_BUDGET handle=%x events=%zu pc=%llx\n",
        unsigned(t.handle),r.event_count,static_cast<unsigned long long>(site.pc));
      q.request_host_stop(HostStopReason::WorkerBudget,t.handle);e.stop_checkpoint();return true;
    }
    if(site.kind==SiteKind::TlsRead || site.kind==SiteKind::TlsWrite || site.kind==SiteKind::Counter || site.kind==SiteKind::Frequency)return false;
    if(q.multipage && site.kind==SiteKind::Svc && site.id==0x29) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      if(r.stop || q.host_stop_origin.snapshot()){e.stop_checkpoint();return true;}
      const auto before=v;
      const auto reply=process_getinfo(q.entropy,*q.layout,t.owner,v,site);
      apply_entropy_reply(v,site,reply);verify_entropy_resume(before,v,site,reply);
      return true;
    }
    // SVC03 pertence ao processo, não à main. Reutilizar o provider 11R
    // generalizado para Normal/CodeData RW, sem dependência de um objeto NVMap.
    // P5R usa um dispatcher comum; não adotar seu no-op de atributo.
    if(q.multipage && q.cache_mode && site.kind==SiteKind::Svc && site.id==3) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      if(r.stop || q.host_stop_origin.snapshot()){e.stop_checkpoint();return true;}
      const auto address=v.x[0],size=v.x[1],mask=v.x[2],attribute=v.x[3];
      const auto result=set_nvmap_cache_mode(q.sessions,t.owner,v,site);
      std::fprintf(stderr,"WORKER_MEMORY_ATTRIBUTE worker=%x pc=%llx lr=%llx address=%llx size=%llx mask=%llx attribute=%llx result=%x\n",
        unsigned(t.handle),static_cast<unsigned long long>(site.pc),static_cast<unsigned long long>(v.x[30]),
        static_cast<unsigned long long>(address),static_cast<unsigned long long>(size),
        static_cast<unsigned long long>(mask),static_cast<unsigned long long>(attribute),unsigned(result));
      // 0xd401 também representa faixa fora do perfil de memória modelado.
      // Não transformar ausência de modelo em erro Horizon entregue ao SDK.
      if(result==0xd401)
        throw Error("WORKER_MEMORY_ATTRIBUTE_SCOPE","svc",address,"faixa/estado fora do contrato Normal/CodeData Uncached CPU-only");
      apply_cache_mode_reply(v,site,result);
      return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==8) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      if(q.launches_closed){e.stop_checkpoint();return true;}
      if(r.creations.size()==r.creations.capacity())r.creations.reserve(r.creations.size()+8);
      const auto reply=q.workers->create(t.owner,t,e.current_identity(),v,site);
      if(!reply.result)q.sync->register_thread(uint32_t(reply.value),q.workers->resolve(t.owner,uint32_t(reply.value))->priority);
      r.creations.push_back({site.pc,v.x[30],v.x[0],v.x[1],v.x[2],v.x[3],
                            uint32_t(v.x[4]),uint32_t(v.x[5]),reply.result,uint32_t(reply.value)});
      apply_create_thread_reply(v,site,reply);
      return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==9) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      expect(v.tpidrro==t.tlr,"TLR do worker chamador de StartThread");
      const auto fixed=q.fixed_wait_ranges();
      const auto result=r.object_wait_boundary.during(lock,fixed,[&]{return q.launch_worker(lock,v,site,t.id);});
      if(q.host_stop_origin.snapshot()){e.stop_checkpoint();return true;}
      for(unsigned i=1;i<18;++i)v.x[i]=0;
      v.x[0]=result;v.pc=site.pc+4;
      return true;
    }
    if(q.multipage && q.workers && q.sync && native_set_priority_abi(v,site)) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      q.set_guest_priority(t.handle,v,site);return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==15) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      // O pseudo-handle do worker não pode alterar a afinidade da main.
      auto request=v;
      if(uint32_t(request.x[0])==0xffff8000u) {
        if(!t.handle_open)throw Error("THREAD_CORE_SELF_CLOSED","thread",site.pc,"pseudo-handle sem handle real aberto no perfil atual");
        request.x[0]=t.handle;
      }
      apply_core_mask_reply(v,site,q.workers->set_core_mask(t.owner,request,site));
      return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==0xe) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      expect(site.original==0xd40001c1 && e.current_identity()==t.id,"GetThreadCoreMask ABI worker");
      const auto handle=uint32_t(v.x[2]);uint32_t result=0,core=0;uint64_t affinity=0;
      if(handle==0xffff8000u || (handle==t.handle && t.handle_open)) {
        core=uint32_t(t.core);affinity=t.affinity;
      } else if(handle==q.thread.handle) {
        core=uint32_t(q.workers->main_core());affinity=q.workers->main_affinity();
      } else {
        try {auto target=q.workers->resolve(t.owner,handle);core=uint32_t(target->core);affinity=target->affinity;}
        catch(const Error &err){if(err.code!="THREAD_HANDLE")throw;result=(114u<<9)|1;}
      }
      for(unsigned reg=0;reg<18;++reg)v.x[reg]=0;
      v.x[0]=result;v.x[1]=core;v.x[2]=affinity;v.pc=site.pc+4;
      return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && (site.id==4 || site.id==5)) {
      const auto destination=v.x[0],source=v.x[1],size=v.x[2];
      auto resumed=v;
      apply_memory_reply(resumed,site,0);
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(500);
      // Não dispensar este worker de outra guarda de alias sem proteger
      // a operação pendente, sua pilha ativa (ambas as VAs) e as TLRs.
      const auto own_stack=std::find_if(q.space->stack_aliases().begin(),q.space->stack_aliases().end(),
        [&](const auto &a){return a.identity==t.alias_identity;});
      expect(own_stack!=q.space->stack_aliases().end(),"stack ativo do worker durante alias");
      const std::array<HostRetryRange,6> retry_ranges{{
        {source,size},{destination,size},{own_stack->source,own_stack->size},
        {own_stack->destination,own_stack->size},
        {reinterpret_cast<uintptr_t>(q.arena->base),q.arena->length},{q.tlr_view.base,q.tlr_view.bytes.size()}
      }};
      std::optional<HostAliasRendezvous::Request> rendezvous;
      if(q.alias_admission_geometry(site.id,source,destination,size))rendezvous.emplace(q.alias_rendezvous,lock,t.handle);
      std::vector<uint32_t> peers;
      while(!r.stop && !q.host_stop_origin.snapshot()) {
        peers.clear();
        // As duas pausas são exclusivamente host e protegidas pelo mesmo mutex.
        const bool main_nv_boundary=q.main_nv_retry_boundary.permits_alias(source,destination,size);
        const bool main_alias_boundary=q.main_alias_retry_boundary.permits_alias(source,destination,size);
        const bool admit_map=q.alias_admission_geometry(site.id,source,destination,size);
        const bool main_admitted=admit_map && q.main_process_admission.blocks_guest(lock,q.process_mutex);
        const bool main_wait_admitted=admit_map && q.main_wait_boundary.permits_alias(source,destination,size);
        if(!main_nv_boundary && !main_alias_boundary && !main_admitted && !main_wait_admitted)peers.push_back(q.thread.handle);
        unsigned paused_peers=unsigned(main_alias_boundary),admitted_peers=unsigned(main_admitted)+unsigned(main_wait_admitted);
        bool stopped=false;
        for(const auto &peer:q.runs)if(peer.get()!=&r) {
          if(peer->stop)stopped=true;
          // Mesmo contrato do MapMemory da main: SleepThread/refresh só
          // retorna ao guest depois de readquirir process_mutex.
          const bool object_admitted=admit_map && peer->object_wait_boundary.permits_alias(source,destination,size);
          if(object_admitted)++admitted_peers;
          if(peer->thread->state!=WorkerState::Exited && !object_admitted && !peer->timed_kernel_boundary) {
            if(peer->alias_retry_boundary.permits_alias(source,destination,size))++paused_peers;
            else if(admit_map && peer->process_admission.blocks_guest(lock,q.process_mutex))++admitted_peers;
            else peers.push_back(peer->thread->handle);
          }
        }
        ParkedWorkersFailure failure;
        const bool shared_reverse=!stopped && q.shared_alias_reversal(site.id,source,destination,size);
        if(shared_reverse)peers.clear(); // wait words ainda são conferidas pelo sincronizador.
        if(!stopped && q.sync->with_parked_workers(peers,source,destination,size,[&]{
          if(site.id==4) {
            q.validate_alias_source(destination,source,size);
            map_process_stack(*q.layout,*q.space,t.owner,destination,source,size,true);
          } else unmap_process_stack(*q.layout,*q.space,t.owner,destination,source,size,true);
        },&failure)) {
          if(shared_reverse)std::fprintf(stderr,"NCE_SHARED_ALIAS_REVERSED caller=%x svc=5 source=%llx destination=%llx size=%llx\n",unsigned(t.handle),static_cast<unsigned long long>(source),static_cast<unsigned long long>(destination),static_cast<unsigned long long>(size));
          ++r.alias_changes;
          r.last_alias_change={site.id,destination,source,size};
          if(admitted_peers)
            std::fprintf(stderr,"NCE_ALIAS_ADMISSION_COMMIT caller=%x svc=%x source=%llx destination=%llx size=%llx admitted=%u remaining=%zu\n",
              unsigned(t.handle),unsigned(site.id),static_cast<unsigned long long>(source),static_cast<unsigned long long>(destination),
              static_cast<unsigned long long>(size),admitted_peers,peers.size());
          if(paused_peers)
            std::fprintf(stderr,"NCE_ALIAS_DURING_ALIAS_RETRY caller=%x svc=%x source=%llx destination=%llx size=%llx paused_peers=%u\n",
                         unsigned(t.handle),unsigned(site.id),static_cast<unsigned long long>(source),
                         static_cast<unsigned long long>(destination),static_cast<unsigned long long>(size),paused_peers);
          if(main_wait_admitted)
            std::fprintf(stderr,"NCE_ALIAS_DURING_MAIN_WAIT worker=%x svc=%x source=%llx destination=%llx size=%llx main_last_pc=%llx\n",
                         unsigned(t.handle),unsigned(site.id),static_cast<unsigned long long>(source),
                         static_cast<unsigned long long>(destination),static_cast<unsigned long long>(size),
                         static_cast<unsigned long long>(q.main_process_admission.last_site()));
          if(main_nv_boundary)
            std::fprintf(stderr,"NCE_ALIAS_DURING_NV_RETRY worker=%x svc=%x source=%llx destination=%llx size=%llx\n",
                         unsigned(t.handle),unsigned(site.id),static_cast<unsigned long long>(source),
                         static_cast<unsigned long long>(destination),static_cast<unsigned long long>(size));
          v=resumed;
          return true;
        }
        if(q.host_stop_origin.snapshot()) {e.stop_checkpoint();return true;}
        if(std::chrono::steady_clock::now()>=deadline) {
          q.log_alias_retry(t.handle,site.id,source,destination,size,failure,stopped);
          throw Error("ALIAS_CONCURRENCY","stack-alias",source,"worker solicitou alias com outras threads ativas");
        }
        r.alias_retry_boundary.pause(lock,retry_ranges,[]{std::this_thread::sleep_for(std::chrono::milliseconds(1));});
      }
      e.stop_checkpoint();
      return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==6) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      constexpr size_t output_size=40;
      const auto destination=v.x[0];
      const auto alias=std::find_if(q.space->stack_aliases().begin(),q.space->stack_aliases().end(),
          [&](const auto &a){return a.identity==t.alias_identity && destination>=a.destination &&
                                   a.size>=output_size && destination-a.destination<=a.size-output_size;});
      if(alias==q.space->stack_aliases().end())
        throw Error("QUERY_DESTINATION","svc",destination,"destino fora da pilha do worker");
      auto *bytes=static_cast<const uint8_t *>(q.space->resolve(destination,output_size));
      GuestWriteView view{t.owner,destination,{const_cast<uint8_t *>(bytes),output_size}};
      const auto reply=prepare_query_memory(*q.layout,t.owner,view,v,site);
      commit_query_memory(*q.layout,t.owner,reply,view);
      apply_query_reply(v,site,reply);
      ++r.memory_queries;
      r.last_memory_query=reply;
      return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==0x10) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      const auto current_core=virtual_current_core(int32_t(t.core),t.affinity);
      expect(site.original==0xd4000201 && e.current_identity()==t.id && current_core<64 &&
             (process_core_mask(*q.layout,q.layout->owner)&(uint64_t(1)<<current_core)),
             "GetCurrentProcessorNumber no core virtual do worker");
      for(unsigned reg=0;reg<18;++reg)v.x[reg]=0;
      v.x[0]=current_core;v.pc=site.pc+4;
      return true;
    }
    if(site.kind==SiteKind::Svc && (site.id==0x25 || site.id==0xc)){
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);auto handle=uint32_t(v.x[1]);uint64_t value=0;
      if(handle==0xffff8000u || (handle==t.handle && t.handle_open))value=site.id==0x25?t.id:uint64_t(t.priority);
      else if(handle==q.thread.handle)value=site.id==0x25?q.thread.modeled_id:uint64_t(q.thread.effective_priority);
      else {auto target=q.workers->resolve(q.layout->owner,handle);value=site.id==0x25?target->id:uint64_t(target->priority);}
      if(site.id==0x25)apply_thread_id_reply(v,site,{0,value});else apply_priority_reply(v,site,{0,value});return true;
    }
    if(site.kind==SiteKind::Svc && (site.id==0x1a || site.id==0x1b || (q.multipage && site.id==0x1c))){
      const bool render_sync=r.render_object && (++r.render_sync_calls<=32 || r.render_sync_calls%256==0);
      if(render_sync)std::fprintf(stderr,"NCE_RENDER_SYNC_ENTER worker=%x svc=%x x0=%llx x1=%llx x2=%llx x3=%llx\n",t.handle,site.id,
        (unsigned long long)v.x[0],(unsigned long long)v.x[1],(unsigned long long)v.x[2],(unsigned long long)v.x[3]);
      SyncReply reply;
      if(site.id==0x1a)reply=q.sync->lock(t.handle,uint32_t(v.x[0]),v.x[1],uint32_t(v.x[2]),[&]{t.state=WorkerState::Waiting;std::lock_guard lock(r.mutex);r.blocked=true;r.cv.notify_all();});
      else if(site.id==0x1c) {
        r.blocker="WAITING_PROCESS_WIDE_KEY";
        t.state=WorkerState::Waiting;
        reply=q.sync->wait_key(t.handle,v.x[0],v.x[1],uint32_t(v.x[2]),int64_t(v.x[3]));
      } else reply.result=q.sync->unlock(t.handle,v.x[0]);
      auto resume=r.process_admission.acquire(q.process_mutex,site.pc);
      if(reply.host_stop || r.stop || q.host_stop_origin.snapshot()){r.host_restored=true;e.stop_checkpoint();return true;}
      r.blocker.clear();
      t.state=WorkerState::Running;{std::lock_guard lock(r.mutex);r.blocked=false;}
      if(render_sync || (r.render_object && reply.result))std::fprintf(stderr,"NCE_RENDER_SYNC_RETURN worker=%x svc=%x result=%x\n",t.handle,site.id,reply.result);
      apply_sync_result(v,site,reply.result);return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==0x1d){
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      q.render_signal(t.handle,v.x[0],int32_t(v.x[1]));
      q.sync->signal(v.x[0],int32_t(v.x[1]));
      apply_sync_result(v,site,0);return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==0x21) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      std::string hid_request,am_request,audio_request;
      uint32_t am_handle=0,am_object=0,am_command=0;
      try {
        const auto handle=uint32_t(v.x[0]);
        if(v.x[0]!=handle || v.tpidrro!=t.tlr || t.tlr<q.tlr_view.base ||
           t.tlr-q.tlr_view.base>q.tlr_view.bytes.size()-512)
          throw Error("WORKER_IPC_TLR","ipc",site.pc,"TLR fora da página do worker");
        const auto &session=q.sessions.resolve(q.layout->owner,handle);
        const bool fsp=session.kind==SessionKind::FileSystemProxy;
        const bool nv=session.kind==SessionKind::NvDriver;
        const bool hid=session.kind==SessionKind::Hid;
        const bool aoc=session.kind==SessionKind::AddOnContent;
        const bool vibration_list=session.kind==SessionKind::HidVibrationList;
        const bool audio_out_stream=session.kind==SessionKind::AudioOut;
        const bool audio=audio_session_kind(session.kind);
        if(session.kind!=SessionKind::AppletOERoot && !fsp && !nv && !hid && !vibration_list && !audio && !aoc) {
          std::fprintf(stderr,"WORKER_IPC_SESSION worker=%x handle=%x kind=%u\n",
                       unsigned(t.handle),unsigned(handle),unsigned(session.kind));
          throw Error("WORKER_IPC_SERVICE","ipc",handle,"serviço do worker sem contrato");
        }
        auto buffer=q.tlr_view.bytes.subspan(t.tlr-q.tlr_view.base,256);
        if(hid || vibration_list)hid_request=hexbytes(buffer.data(),128);
        const bool am=session.kind==SessionKind::AppletOERoot;
        if(am){am_handle=handle;am_request=hexbytes(buffer.data(),128);}
        if(audio && r.audio_ipc_traces<32)audio_request=hexbytes(buffer.data(),128);
        const bool audio_close=audio && word(buffer.data())==2;
        const bool hid_close=(hid || vibration_list) && word(buffer.data())==2;
        const bool aoc_close=aoc && word(buffer.data())==2;
        const auto request=(fsp || audio_close || hid_close || aoc_close)?CmifRequest{}:decode_cmif(buffer,session.domain_root_id,q.sessions.application_launch,nv || am || audio,am,am);
        if(am){am_object=request.domain_id;am_command=request.command;}
        // HID no worker: apenas escalares validados no dispatcher; arrays 206
        // exigem a guarda de memória da main. Não ampliar a admissão de buffers.
        if((hid || vibration_list) && !hid_close &&
           ((request.type!=6 && !(vibration_list && request.type==7 && request.command==3)) || request.domain_id || request.domain_close || request.token ||
            request.buffer_descriptors || request.auto_receive_buffers || !request.copy_handles.empty() || !request.move_handles.empty() ||
            (vibration_list ? !((request.type==6 && request.command==0) || (request.type==7 && request.command==3)) :
              !((request.command==101 || request.command==121) && request.send_pid && request.arguments.size()==8) &&
              !(q.sessions.controller_live_input && hid_vibration_scalar_command(request.command)))))
          throw Error("WORKER_HID_UNSUPPORTED","hid",request.command,"operação do worker fora do contrato escalar");
        auto probe=v;apply_ipc_svc_reply(probe,site,0);
        const bool trace_audio=audio && !audio_close && r.audio_ipc_traces<32;
        const auto x22_before=v.x[22];
        if(trace_audio) {
          ++r.audio_ipc_traces;
          std::fprintf(stderr,"WORKER_AUDOUT_ENTER worker=%x cmd=%u handle=%x sp=%llx lr=%llx x19=%llx x20=%llx x21=%llx x22=%llx x23=%llx request=%s\n",
            unsigned(t.handle),unsigned(request.command),unsigned(handle),
            static_cast<unsigned long long>(v.x[31]),static_cast<unsigned long long>(v.x[30]),
            static_cast<unsigned long long>(v.x[19]),static_cast<unsigned long long>(v.x[20]),
            static_cast<unsigned long long>(v.x[21]),static_cast<unsigned long long>(x22_before),
            static_cast<unsigned long long>(v.x[23]),audio_request.c_str());
        }
        std::vector<HostRetryRange> storage_ranges;
        if(fsp)try {
          const auto root_handle=session.domain_session_root_handle;
          const auto &root=root_handle?q.sessions.resolve(t.owner,root_handle):session;
          const auto read=decode_cmif(buffer,root.domain_root_id,true,true,true);
          if(read.type==6 && !read.domain_close && read.command==0 && read.arguments.size()==16 &&
             read.buffer_descriptors==1 && read.receive_buffers.size()==1 && !read.auto_receive_buffers) {
            const auto fixed=q.fixed_wait_ranges();storage_ranges.assign(fixed.begin(),fixed.end());
            const auto &out=read.receive_buffers.front();if(out.size)storage_ranges.push_back({out.address,out.size});
          }
        }catch(const Error &){} // Sem prova, não dispensa a guarda.
        const bool kickoff=nv && request.type==6 && request.command==11 && request.arguments.size()==8 && (word(request.arguments.data())>>32)==0xc018481b;
        if(kickoff)trace_nvn_kickoff(e,uint32_t(word(request.arguments.data())),v.x[30]);
        // RenderThread identity is diagnostic, not NVDRV authorization. Any real
        // KickoffPb caller with the configured backend uses the same gate and guards.
        const bool render_replay=kickoff && q.sessions.draw_executor;
        if(kickoff){
          const auto fixed=q.fixed_wait_ranges();storage_ranges.assign(fixed.begin(),fixed.end());
          const auto own=std::find_if(q.space->stack_aliases().begin(),q.space->stack_aliases().end(),[&](const auto &a){return a.identity==t.alias_identity;});
          expect(own!=q.space->stack_aliases().end(),"GPU worker stack lease");
          if (r.render_object && own->owner == t.owner && own->thread_users)
            trace_render_kickoff_frames(*q.space, *own, v, t.id, uint32_t(word(request.arguments.data())));
          storage_ranges.push_back({own->source,own->size});storage_ranges.push_back({own->destination,own->size});
          for(const auto *views:{&request.send_buffers,&request.receive_buffers,&request.pointer_inputs})
            for(const auto &view:*views)if(view.size)storage_ranges.push_back({view.address,view.size});
        }
        // Reuse the existing transactional Vulkan replay for every validated KickoffPb.
        // The guard never equates a request to park with actual quiescence.
        unsigned guard_rejections=0;
        const StorageCommitRangesGuard render_ranges_guard=[&](std::span<const HostRetryRange> output,const std::function<void()> &publish){
          const auto reject_guard=[&](const char *reason,uint32_t peer=0,uint64_t word=0){
            if(guard_rejections++<3) {
              std::fprintf(stderr,"NCE_RENDER_GUARD_REJECT worker=%x reason=%s peer=%x word=%" PRIx64 " ranges=%zu\n",
                           t.handle,reason,peer,word,output.size());
              if(peer==q.thread.handle)std::fprintf(stderr,"NCE_RENDER_MAIN_GUARD_DETAIL last_callback=%llx entered=%llu completed=%llu mutex_wait=%u\n",
                (unsigned long long)q.main_process_admission.last_site(),(unsigned long long)q.main_callback_entered.load(std::memory_order_relaxed),
                (unsigned long long)q.main_callback_completed.load(std::memory_order_relaxed),unsigned(q.main_process_admission.waiting()));
            }
            return false;
          };
          if(q.gpu_submission.owner()!=t.handle || q.host_stop_origin.snapshot() || r.stop)return false;
          if(output.empty())return false;
          for(const auto &entry:output)
            for(const auto &range:storage_ranges)if(!entry.disjoint(range))
              return reject_guard("IPC_RANGE_OVERLAP",0,range.address);
          const auto active_disjoint=[&](const HostRetryBoundary &b){
            return !b.active() || std::all_of(output.begin(),output.end(),[&](const auto &entry){
              return b.permits_alias(entry.address,entry.address,entry.size);
            });
          };
          if(!active_disjoint(q.main_wait_boundary) || !active_disjoint(q.main_nv_retry_boundary) || !active_disjoint(q.main_alias_retry_boundary))
            return reject_guard("MAIN_BOUNDARY",q.thread.handle);
          std::vector<uint32_t> peers;
          if(!q.main_process_admission.blocks_guest(lock,q.process_mutex) && !q.main_wait_boundary.active() && !q.main_nv_retry_boundary.active() && !q.main_alias_retry_boundary.active())peers.push_back(q.thread.handle);
          for(const auto &peer:q.runs)if(peer.get()!=&r){
            if(peer->stop || !active_disjoint(peer->object_wait_boundary) || !active_disjoint(peer->alias_retry_boundary))
              return reject_guard("PEER_BOUNDARY",peer->thread->handle);
            if(peer->thread->state==WorkerState::Exited || peer->timed_kernel_boundary || peer->object_wait_boundary.active() || peer->alias_retry_boundary.active() || peer->process_admission.blocks_guest(lock,q.process_mutex))continue;
            peers.push_back(peer->thread->handle);
          }
          ParkedWorkersFailure failure;
          if(!q.sync->with_parked_workers(peers,output,publish,&failure))
            return reject_guard(parked_workers_reason_name(failure.reason),failure.handle,failure.address);
          return true;
        };
        const StorageCommitGuard render_guard=[&](uint64_t address,size_t size,const std::function<void()> &publish){
          const HostRetryRange output{address,size};
          return render_ranges_guard(std::span(&output,1),publish);
        };
        r.storage_ipc_boundary=!storage_ranges.empty();
        uint32_t result;
        const auto ipc_started=std::chrono::steady_clock::now();
        const auto fence_epoch=q.sessions.nv_fence_epoch;
        const auto notify_epoch=q.sessions.nv_notify_epoch;
        if(fsp)q.sessions.last_storage_read={};
        auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(500);
        const auto gate_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(30);
        try {
          const auto dispatch=[&]{
            if(!kickoff)return transact_ipc(q.sessions,q.layout->owner,handle,buffer,fsp?&lock:nullptr);
            // This dispatch is inside object_wait_boundary. Never wait while
            // holding process_mutex or without publishing the IPC ranges.
            if(q.gpu_submission.owner()) {
              const std::vector<uint8_t> saved(buffer.begin(),buffer.end());
              if(!q.gpu_submission.wait_available(lock,t.handle,gate_deadline,
                    [&]{return r.stop.load() || bool(q.host_stop_origin.snapshot());}))
                throw Error("NVDRV_DRAW_GATE_TIMEOUT","nvdrv",site.pc,"GPU submission gate busy or stopped");
              if(!std::equal(saved.begin(),saved.end(),buffer.begin()))
                throw Error("NVDRV_DRAW_STALE","nvdrv",site.pc,"worker IPC changed during GPU gate wait");
              deadline=std::min(gate_deadline,std::chrono::steady_clock::now()+std::chrono::milliseconds(500));
            }
            HostGpuSubmissionGate::Lease lease(q.gpu_submission,lock,t.handle);
            if(!lease)throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",site.pc,"another GPU submission owns replay");
            return transact_ipc(q.sessions,q.layout->owner,handle,buffer,render_replay?&lock:nullptr,
                                render_replay?render_guard:StorageCommitGuard{},
                                render_replay?render_ranges_guard:StorageCommitRangesGuard{},
                                GpuCommitRendezvous{q.alias_rendezvous,t.handle});
          };
          if(!kickoff)result=storage_ranges.empty()?dispatch():r.object_wait_boundary.during(lock,storage_ranges,dispatch);
          else {
            const std::vector<uint8_t> packet(buffer.begin(),buffer.end());
            for(;;){
              if(r.stop || q.host_stop_origin.snapshot()){r.storage_ipc_boundary=false;e.stop_checkpoint();return true;}
              try {result=r.object_wait_boundary.during(lock,storage_ranges,dispatch);break;}
              catch(const Error &error){
                if(error.code!="NVDRV_DRAW_CONCURRENCY" || std::chrono::steady_clock::now()>=deadline)throw;
                // Give callbacks a bounded opportunity to park; no forced thread suspension.
                r.object_wait_boundary.pause(lock,storage_ranges,[]{std::this_thread::sleep_for(std::chrono::milliseconds(1));});
                if(!std::equal(packet.begin(),packet.end(),buffer.begin()))throw Error("NVDRV_DRAW_STALE","nvdrv",site.pc,"worker IPC changed while waiting");
              }
            }
            if(render_replay)std::fprintf(stderr,"NCE_RENDER_GPU_SUBMIT worker=%x transport=%x nv_error=%x render_object=%u\n",t.handle,result,uint32_t(word(buffer.data()+32)),unsigned(bool(r.render_object)));
          }
        }
        catch(...) {r.storage_ipc_boundary=false;throw;}
        r.storage_ipc_boundary=false;
        q.selected_controller_pops.store(q.sessions.live_controller_pop_count,std::memory_order_relaxed);
        if(am || audio || fence_epoch!=q.sessions.nv_fence_epoch || notify_epoch!=q.sessions.nv_notify_epoch)q.sync->notify_applet_message();
        if(fence_epoch!=q.sessions.nv_fence_epoch)std::fprintf(stderr,"NV_FENCE_CHANGE worker=%x epoch=%llu\n",t.handle,(unsigned long long)q.sessions.nv_fence_epoch);
        if(fsp && !result && !q.sessions.last_storage_read.sha256.empty())
          q.worker_storage_reads.emplace_back(t.id,q.sessions.last_storage_read);
        if(nv && request.command==11 && request.arguments.size()==8 && !result &&
           (word(request.arguments.data())>>32)==0xc018481b && !word(buffer.data()+32)){
          Run::GpuCompletion completed{q.sessions.last_gpu_completion,{}};
          for(const auto &copy:completed.batch.dma_copies) {
            const auto size=size_t(copy.destination_span);
            const auto *bytes=static_cast<const uint8_t *>(q.space->resolve(copy.destination_cpu,size));
            completed.dma_digests.push_back(sha256_bytes({bytes,bytes+size}));
          }
          r.gpu_completions.push_back(std::move(completed));
        }
        if(hid && !hid_close && (request.command==101 || request.command==121) && !result && word(buffer.data()+24)==0) {
          r.last_hid_command=request.command;
          r.last_hid_value=request.command==101?uint32_t(word(buffer.data()+32)):word(buffer.data()+32);
          if(++r.hid_queries<=2)
            std::fprintf(stderr,"WORKER_HID_QUERY worker=%x handle=%x command=%u value=%llx request=%s\n",
                         unsigned(t.handle),unsigned(handle),unsigned(request.command),
                         static_cast<unsigned long long>(r.last_hid_value),hid_request.c_str());
        }
        if(am && request.command==9 && !result && uint32_t(word(buffer.data()+8))==2 &&
           uint32_t(word(buffer.data()+40))==0) {
          const auto event_handle=uint32_t(word(buffer.data()+12));
          if(std::any_of(q.sessions.applet_events.begin(),q.sessions.applet_events.end(),[&](const auto &event){
               return event.open && event.handle==event_handle && event.kind==AppletEventKind::LibraryAppletLaunchable;
             }))std::fprintf(stderr,"WORKER_AM_LAUNCHABLE worker=%x handle=%x object=%u event=%x ready=%u request=%s\n",
                 unsigned(t.handle),unsigned(handle),unsigned(am_object),unsigned(event_handle),
                 unsigned(q.sessions.event_signaled(q.layout->owner,event_handle)),am_request.c_str());
        }
        const bool hot_audio=audio_out_stream && !audio_close && !result &&
            (request.command==7 || request.command==8);
        if(hot_audio)++r.audio_hot_ipcs;
        const auto ioctl=nv && request.arguments.size()==8?uint32_t(word(request.arguments.data())>>32):0;
        const auto nv_error=ioctl && !result?uint32_t(word(buffer.data()+32)):0;
        const bool metadata=nv && (ioctl==0xc0080101 || ioctl==0xc0200104 || ioctl==0xc00c0109 || ioctl==0xc008010e || ioctl==0xc0284106);
        bool log_nv=true;
        if(q.render_trace && (metadata || ioctl==0xc018481b || ioctl==0xc010001e)){
          auto &timing=r.nv_timing[metadata?0:ioctl==0xc018481b?1:2];
          const auto elapsed=uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-ipc_started).count());
          ++timing.calls;timing.total_us+=elapsed;timing.max_us=std::max(timing.max_us,elapsed);
          log_nv=!metadata || result || nv_error || timing.calls<=32 || timing.calls%256==0;
          if(log_nv)std::fprintf(stderr,"NCE_NV_PROGRESS worker=%x ioctl=%x calls=%llu total_us=%llu max_us=%llu transport=%x nv_error=%x\n",
            t.handle,ioctl,(unsigned long long)timing.calls,(unsigned long long)timing.total_us,(unsigned long long)timing.max_us,result,nv_error);
        }
        const bool quiet_native=std::getenv("NS4_NATIVE_QUIET_GRAPHICS")!=nullptr;
        const bool log_ipc=log_nv && (!hot_audio || (!q.capture_armed && !quiet_native) || r.audio_hot_ipcs<=32 || r.audio_hot_ipcs%256==0);
        if(!fsp && !hid && log_ipc) {
          if(hot_audio && r.audio_hot_ipcs>32)
            std::fprintf(stderr,"WORKER_AUDIO_PROGRESS worker=%x handle=%x calls=%llu\n",unsigned(t.handle),unsigned(handle),static_cast<unsigned long long>(r.audio_hot_ipcs));
          std::cerr<<"WORKER_IPC id="<<std::hex<<t.id<<" pc="<<site.pc<<" lr="<<v.x[30]
                   <<" handle="<<handle<<" object="<<request.domain_id<<" result="<<result;
          if(nv && request.arguments.size()==8)
            std::cerr<<" fd="<<uint32_t(word(request.arguments.data()))<<" ioctl="<<(word(request.arguments.data())>>32)
                     <<" nv_error="<<uint32_t(word(buffer.data()+32));
          std::cerr<<std::dec<<" command="<<request.command<<'\n';
        }
        apply_ipc_svc_reply(v,site,result);
        if(trace_audio) {
          const auto reply_hex=hexbytes(buffer.data(),64);
          std::fprintf(stderr,"WORKER_AUDOUT_RETURN worker=%x cmd=%u transport=%x x22_before=%llx x22_after=%llx response=%s\n",
            unsigned(t.handle),unsigned(request.command),unsigned(result),static_cast<unsigned long long>(x22_before),
            static_cast<unsigned long long>(v.x[22]),reply_hex.c_str());
        }
        return true;
      } catch(const Error &err) {
        r.blocker=err.code;
        std::cerr<<"WORKER_IPC_BLOCKED "<<err.what()<<'\n';
        if(!hid_request.empty())
          std::fprintf(stderr,"WORKER_HID_BLOCKED worker=%x request=%s\n",unsigned(t.handle),hid_request.c_str());
        if(!audio_request.empty())
          std::fprintf(stderr,"WORKER_AUDOUT_BLOCKED worker=%x request=%s\n",unsigned(t.handle),audio_request.c_str());
        if(!am_request.empty())
          std::fprintf(stderr,"WORKER_AM_BLOCKED worker=%x handle=%x object=%u command=%u request=%s\n",
                       unsigned(t.handle),unsigned(am_handle),unsigned(am_object),unsigned(am_command),am_request.c_str());
      }
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==0x16 &&
       v.x[0]>=0x40001u && v.x[0]<0x50000u) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      const auto handle=uint32_t(v.x[0]);
      const auto result=q.close_worker(handle);
      if(!result)r.closed_guest_handles.push_back(handle);
      apply_ipc_svc_reply(v,site,result);
      return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==0x16 && v.x[0]==uint32_t(v.x[0])) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      const auto handle=uint32_t(v.x[0]);
      if(std::any_of(q.sessions.sessions.begin(),q.sessions.sessions.end(),[&](const auto &session){
           return session.open && session.handle==handle && (audio_session_kind(session.kind));
         }) || q.sessions.audio_event_status(q.layout->owner,handle) ||
         std::any_of(q.sessions.applet_events.begin(),q.sessions.applet_events.end(),[&](const auto &event){
           return event.open && event.handle==handle && (event.kind==AppletEventKind::LibraryAppletLaunchable || event.kind==AppletEventKind::AcquiredSleepLock ||
                  event.kind==AppletEventKind::ControllerAppletDone || event.kind==AppletEventKind::ControllerAppletOutput);
         })) {
        auto probe=v;apply_ipc_svc_reply(probe,site,0);
        q.sessions.close(q.layout->owner,handle);
        q.sync->notify_applet_message();
        v=probe;return true;
      }
    }
    if(site.kind==SiteKind::Svc && site.id==0x18){
      uint64_t display_deadline=0;
      {auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
        expect(v.x[2]>=1 && v.x[2]<=64,"WaitSynchronization count");
        auto region=query_process_memory(*q.layout,q.layout->owner,v.x[1]);
        expect((region.permission&1) && v.x[1]>=region.base && v.x[2]*4<=region.size && v.x[1]-region.base<=region.size-v.x[2]*4,"handles legíveis");
        auto bytes=static_cast<const uint8_t*>(q.space->resolve(v.x[1],v.x[2]*4));
        r.wait_handles.clear();
        const auto fixed=q.fixed_wait_ranges();
        const std::array<HostRetryRange,3> wait_ranges{{fixed[0],fixed[1],{v.x[1],v.x[2]*4}}};
        for(size_t i=0;i<v.x[2];++i){
          uint32_t handle;memcpy(&handle,bytes+i*4,4);
          if(q.multipage && v.x[2]==1 && handle>=0x40001u && handle<0x50000u) {
            const auto timeout=int64_t(v.x[3]);
            if(timeout < -1)throw Error("THREAD_WAIT_TIMEOUT","thread",site.pc,"timeout de thread fora do perfil");
            std::shared_ptr<WorkerThread> target;
            try {target=q.workers->resolve(t.owner,handle);}
            catch(const Error &error){
              if(error.code!="THREAD_HANDLE")throw;
              apply_wait_result(v,site,(114u<<9)|1,UINT32_MAX);
              return true;
            }
            r.wait_handles.push_back(handle);
            r.blocker="WAITING_GUEST_THREAD_EXIT";
            t.state=WorkerState::Waiting;
            const auto reply=r.object_wait_boundary.during(lock,wait_ranges,[&]{
              return q.sync->wait_applet_message(lock,[&]{return target->state==WorkerState::Exited;},timeout);
            });
            if(reply.host_stop || r.stop || q.host_stop_origin.snapshot()){e.stop_checkpoint();return true;}
            t.state=WorkerState::Running;
            r.blocker.clear();
            if(!reply.result)r.joined_guest_handles.push_back(handle);
            apply_wait_result(v,site,reply.result,reply.result?UINT32_MAX:0);
            return true;
          }
          if(q.sessions.is_nv_fence_event(q.layout->owner,handle)) {
            const auto timeout=int64_t(v.x[3]);
            if(v.x[2]!=1 || timeout < -1)throw Error("NV_FENCE_WAIT_ABI","nvdrv",handle,"single event required");
            r.wait_handles.push_back(handle);r.wait_timeout=timeout;r.blocker="WAITING_NV_FENCE";t.state=WorkerState::Waiting;
            const auto reply=r.object_wait_boundary.during(lock,wait_ranges,[&]{return q.sync->wait_applet_message(lock,[&]{return !q.sessions.is_nv_fence_event(q.layout->owner,handle) || q.sessions.event_signaled(q.layout->owner,handle);},timeout);});
            if(reply.host_stop || r.stop || q.host_stop_origin.snapshot()){r.host_restored=true;e.stop_checkpoint();return true;}
            t.state=WorkerState::Running;r.blocker.clear();
            const auto result=q.sessions.is_nv_fence_event(q.layout->owner,handle)?reply.result:((114u<<9)|1);
            apply_wait_result(v,site,result,result?UINT32_MAX:0);return true;
          }
          if(q.sessions.audio_event_status(q.layout->owner,handle)) {
            const auto timeout=int64_t(v.x[3]);
            if(v.x[2]!=1 || timeout < -1)throw Error("AUDOUT_WAIT_ABI","audout:u",handle,"espera de um evento exigida");
            r.wait_handles.push_back(handle);r.wait_timeout=timeout;
            r.blocker="WAITING_MODELED_AUDIO";t.state=WorkerState::Waiting;
            const auto reply=r.object_wait_boundary.during(lock,wait_ranges,[&]{return q.wait_audio(lock,handle,timeout);});
            if(reply.host_stop || r.stop || q.host_stop_origin.snapshot()){r.host_restored=true;e.stop_checkpoint();return true;}
            t.state=WorkerState::Running;r.blocker.clear();
            apply_wait_result(v,site,reply.result,reply.result?UINT32_MAX:0);return true;
          }
          const auto sleep_event=std::any_of(q.sessions.applet_events.begin(),q.sessions.applet_events.end(),[&](const auto &event){
            return event.open && event.handle==handle && event.kind==AppletEventKind::AcquiredSleepLock;
          });
          if(sleep_event) {
            const auto timeout=int64_t(v.x[3]);
            if(v.x[2]!=1 || timeout < -1)throw Error("AM_SLEEP_WAIT_ABI","appletOE",site.pc,"espera de um evento exigida");
            r.wait_handles.push_back(handle);r.wait_timeout=timeout;r.blocker="WAITING_AM_SLEEP_LOCK";t.state=WorkerState::Waiting;
            const auto valid=[&]{return std::any_of(q.sessions.applet_events.begin(),q.sessions.applet_events.end(),[&](const auto &e){return e.open && e.handle==handle && e.kind==AppletEventKind::AcquiredSleepLock;});};
          const auto reply=r.object_wait_boundary.during(lock,wait_ranges,[&]{return q.sync->wait_applet_message(lock,[&]{return !valid() || q.sessions.event_signaled(q.layout->owner,handle);},timeout);});
            if(reply.host_stop || r.stop || q.host_stop_origin.snapshot()){e.stop_checkpoint();return true;}
            t.state=WorkerState::Running;r.blocker.clear();
            const auto result=valid()?reply.result:((114u<<9)|1);
          apply_wait_result(v,site,result,result?UINT32_MAX:0);return true;
          }
          const auto launchable=std::any_of(q.sessions.applet_events.begin(),q.sessions.applet_events.end(),[&](const auto &event){
            return event.open && event.handle==handle && (event.kind==AppletEventKind::LibraryAppletLaunchable ||
                   event.kind==AppletEventKind::ControllerAppletDone || event.kind==AppletEventKind::ControllerAppletOutput);
          });
          if(launchable) {
            const auto timeout=int64_t(v.x[3]);
            if(v.x[2]!=1 || timeout < -1)
              throw Error("WORKER_AM_WAIT_ABI","appletOE",site.pc,"espera launchable fora do perfil");
            bool ready=q.sessions.event_signaled(q.layout->owner,handle);
            if(!ready && timeout!=0) {
              const bool controller=q.sessions.controller_live_input && std::any_of(q.sessions.applet_events.begin(),q.sessions.applet_events.end(),[&](const auto &event){
                return event.open && event.handle==handle && (event.kind==AppletEventKind::ControllerAppletDone || event.kind==AppletEventKind::ControllerAppletOutput);
              });
              if(!controller)throw Error("WORKER_AM_LAUNCH_NOT_READY","appletOE",handle,"sem produtor de prontidão neste perfil");
              r.wait_handles.push_back(handle);r.wait_timeout=timeout;
              r.blocker="WAITING_CONTROLLER_INPUT";t.state=WorkerState::Waiting;
              const auto reply=r.object_wait_boundary.during(lock,wait_ranges,[&]{return q.wait_live_controller(lock,handle,timeout);});
              if(reply.host_stop || r.stop || q.host_stop_origin.snapshot()){e.stop_checkpoint();return true;}
              t.state=WorkerState::Running;r.blocker.clear();
              apply_wait_result(v,site,reply.result,reply.result?UINT32_MAX:0);
              return true;
            }
            apply_wait_result(v,site,ready?0:0xea01,ready?0:UINT32_MAX);
            std::fprintf(stderr,"WORKER_AM_LAUNCH_WAIT worker=%x event=%x ready=%u\n",unsigned(t.handle),unsigned(handle),unsigned(ready));
            return true;
          }
          const auto vsync=std::any_of(q.sessions.applet_events.begin(),q.sessions.applet_events.end(),[&](const auto &event){
            return event.open && event.handle==handle && event.kind==AppletEventKind::ViVsync;
          });
          if(vsync) {
            expect(v.x[2]==1 && q.sessions.vi_vsync_deadline_ns,"espera VI de um evento de refresh");
            display_deadline=q.sessions.vi_vsync_deadline_ns;
          } else expect(!q.sessions.event_signaled(q.layout->owner,handle),"evento sem produtor/signaling observado");
          r.wait_handles.push_back(handle);
        }
      }
      r.wait_timeout=int64_t(v.x[3]);
      if(display_deadline)r.timed_kernel_boundary=true;
      r.blocker=display_deadline?"WAITING_MODELED_DISPLAY_REFRESH":"WAITING_UNSIGNALED_APPLET_EVENT";
      const auto registered=[&]{
        t.state=WorkerState::Waiting;std::lock_guard lock(r.mutex);r.blocked=true;r.cv.notify_all();
      };
      const auto reply=display_deadline?q.sync->wait_thread_deadline(t.handle,display_deadline,r.wait_timeout,registered):
                                           q.sync->wait_unsignaled(t.handle,r.wait_timeout,registered);
      auto resume=r.process_admission.acquire(q.process_mutex,site.pc);
      if(display_deadline)r.timed_kernel_boundary=false;
      if(reply.host_stop || r.stop || q.host_stop_origin.snapshot()){r.host_restored=true;e.stop_checkpoint();return true;}
      t.state=WorkerState::Running;{std::lock_guard lock(r.mutex);r.blocked=false;}
      if(display_deadline && !reply.result)++r.display_refreshes;
      r.blocker.clear();
      apply_wait_result(v,site,reply.result,reply.result?UINT32_MAX:0);
      return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==0x17) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      const auto handle=uint32_t(v.x[0]);
      const auto result=q.sessions.audio_event_status(q.layout->owner,handle)?q.sessions.reset_audio_event(q.layout->owner,handle):q.sessions.is_nv_fence_event(q.layout->owner,handle)?q.sessions.reset_nv_fence_event(q.layout->owner,handle):q.sessions.reset_vi_vsync(q.layout->owner,handle);
      if(!result)q.sync->notify_applet_message();
      expect(v.pc==site.pc && site.original==0xd40002e1,"ResetSignal ABI");
      for(unsigned i=0;i<18;++i)v.x[i]=0;
      v.x[0]=result;v.pc=site.pc+4;
      return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==0xb &&
       int64_t(v.x[0])>=-2 && int64_t(v.x[0])<=0) {
      auto lock=r.process_admission.acquire(q.process_mutex,site.pc);
      const auto fixed=q.fixed_wait_ranges();
      r.object_wait_boundary.pause(lock,fixed,[]{std::this_thread::yield();});
      if(r.stop || q.host_stop_origin.snapshot()){e.stop_checkpoint();return true;}
      complete_sleep(v,site);
      return true;
    }
    if(q.multipage && site.kind==SiteKind::Svc && site.id==0xb && int64_t(v.x[0])>0) {
      expect(v.pc==site.pc && site.original==0xd4000161,"SleepThread ABI");
      const auto now=std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch()).count();
      if(v.x[0]>uint64_t(INT64_MAX-now))throw Error("WORKER_SLEEP_RANGE","thread",site.pc,"prazo além de s64");
      r.blocker="WAITING_ORIGINAL_SLEEP";
      r.timed_kernel_boundary=true;
      const auto slept=q.sync->wait_thread_deadline(t.handle,uint64_t(now)+v.x[0],-1,[&]{
        t.state=WorkerState::Waiting;std::lock_guard lock(r.mutex);r.blocked=true;r.cv.notify_all();
      });
      auto resume=r.process_admission.acquire(q.process_mutex,site.pc);
      r.timed_kernel_boundary=false;
      if(slept.host_stop || r.stop || q.host_stop_origin.snapshot()){e.stop_checkpoint();return true;}
      if(slept.result)throw Error("WORKER_SLEEP","thread",site.pc,"sleep não admitido");
      t.state=WorkerState::Running;
      {std::lock_guard lock(r.mutex);r.blocked=false;}
      r.blocker.clear();
      complete_sleep(v,site);
      return true;
    }
    if(site.kind==SiteKind::Svc && site.id==0xa){t.guest_exit_observed=true;r.host_restored=true;e.stop_checkpoint();return true;}
    if(r.blocker.empty())r.blocker="UNSUPPORTED_WORKER_BOUNDARY";
    q.request_host_stop(HostStopReason::WorkerUnsupported,t.handle);
    std::cerr<<"WORKER_BLOCKED pc="<<std::hex<<site.pc<<" svc="<<site.id<<" x0="<<v.x[0]<<" x1="<<v.x[1]<<" x2="<<v.x[2]<<" x3="<<v.x[3]<<std::dec<<'\n';
    // Pedido não respondido: retornar ao host pelo checkpoint existente.
    // Não esperar um teardown da main para terminar este callback.
    r.host_restored=true;e.stop_checkpoint();return true;
  };
  auto handler=+[](void *opaque,Engine &e,Context &v,const Site &site) {
    auto &q=*static_cast<Scan*>(opaque);
    q.main_callback_entered.fetch_add(1,std::memory_order_relaxed);
    struct CallbackDone {Scan &q;~CallbackDone(){q.main_callback_completed.fetch_add(1,std::memory_order_relaxed);}} done{q};
    auto serial=q.main_process_admission.acquire(q.process_mutex,site.pc);auto b=q.base;
    if(q.multipage) {
      const auto fixed=q.fixed_wait_ranges();
      q.alias_rendezvous.park(serial,q.thread.handle,q.main_wait_boundary,fixed,[&]{return bool(q.host_stop_origin.snapshot());});
    }
    if(const auto stop=q.host_stop_origin.snapshot();stop){q.blocker=host_stop_name(stop.reason);q.blocker_svc=site.id;e.stop_checkpoint();return true;}
    if(site.kind==SiteKind::PollBackedge){
      const auto polls=q.render_polls.fetch_add(1,std::memory_order_relaxed)+1;
      if(polls==1 || polls%4096==0)std::fprintf(stderr,"NCE_RENDER_POLL count=%llu pc=%llx target=%llx\n",
        (unsigned long long)polls,(unsigned long long)site.pc,(unsigned long long)site.semantic_return_pc);
      const auto fixed=q.fixed_wait_ranges();
      q.main_wait_boundary.pause(serial,fixed,[]{std::this_thread::sleep_for(std::chrono::milliseconds(1));});
      if(const auto stop=q.host_stop_origin.snapshot();stop){q.blocker=host_stop_name(stop.reason);e.stop_checkpoint();return true;}
      v.pc=site.semantic_return_pc;return true;
    }
    if(q.render_trace && site.kind==SiteKind::TlsRead && site.original==0xd53bd048u &&
       site.pc==q.main_guest_base+0xeecaac){
      ++q.render_main_passes;
      if(q.render_main_passes<=8 || q.render_main_passes%256==0){
        const auto object=q.render_read(v.x[23],8);
        std::fprintf(stderr,"NCE_RENDER_MAIN_PASSED count=%llu object_valid=%u object=%llx pc=%llx\n",
          (unsigned long long)q.render_main_passes,unsigned(object.has_value()),(unsigned long long)object.value_or(0),(unsigned long long)site.pc);
      }
    }
    if(q.sparse && site.kind==SiteKind::SemanticZero) {
      if(q.zero_done)throw Error("ZERO_REPEATED","rtld",site.pc-b,"lease já consumida");
      q.zero_before=v;
      if(q.fault=="zero-bad-caller")v.x[30]+=4;
      q.zero=complete_main_zero(*q.layout,q.layout->owner,*q.space,q.generation,v,site);
      q.zero_after=v;q.zero_done=true;q.candidate=q.zero_before.x[21];
      q.bss_begin=q.zero_before.x[0];q.bss_size=q.zero_before.x[2];
      if(q.fault=="zero-bad-continuation") {
        v.pc+=4;std::cerr<<"NS4_DIAGNOSTIC {\"code\":\"ZERO_RETURN_INJECTED\",\"zero_guard_consumed\":true,\"pc\":"<<v.pc<<"}\n";
      }
      return true;
    }
    if(q.sparse && site.kind==SiteKind::Checkpoint && site.original==0xa9bd57f6) {
      q.blocker="ORIGINAL_SDK_START_ENTRY";e.stop_checkpoint();return true;
    }
    if(q.sdk && site.pc>=q.sdk_base && site.pc<q.sdk_text_end) {
      if(q.nv_init_replied && !q.nv_init_post_pc) {
        q.nv_init_post_pc=site.pc;q.nv_init_post_lr=v.x[30];
      }

      expect(tp()==e.host_tls() && x18()==e.host_x18(),"host independente em site SDK");
      if(q.system_pending) {
        q.system_pending=false;q.system_consumed=true;q.system_after=v;
        auto arena_base=reinterpret_cast<uintptr_t>(q.arena->base);
        expect(q.system_output>=arena_base && q.system_output-arena_base<=q.arena->length-8,"slot system válido");
        q.system_output_after=word(q.arena->base+(q.system_output-arena_base));
        q.system_cache_after=word(q.space->resolve(q.system_before.x[20]+0x40,8));
      }
      if(!q.sdk_event_count){q.first_sdk=v;memcpy(q.first_sdk_arena.data(),q.arena->base+q.arena->length-65536,65536);}
      if(q.sdk_event_count==1)memcpy(q.second_sdk_arena.data(),q.arena->base+q.arena->length-65536,65536);
      if(q.sdk_event_count>=(q.enable_heap && q.heap_reply?(q.multipage?12582912u:8192u):q.sessions.activation_epoch?1024u:q.sessions.application_launch?512u:q.resources?256u:128u)){
        if(!q.sessions.application_launch)throw Error("SDK_EXECUTION_BUDGET","sdk",site.pc-q.sdk_base,"limite de eventos atingido");
        q.blocker="SDK_EXECUTION_BUDGET";q.blocker_svc=site.id;e.stop_checkpoint();return true;
      }
      if(q.heap_reply && !q.heap_next_pc && site.pc==q.sdk_base+0x33a02c &&
         v.x[30]==q.sdk_base+0x335494) {
        // Argumento vivo após o SDK reler o slot original. O scratch NCE pode
        // reutilizar a posição antiga da pilha; não a lemos como frame vivo.
        q.heap_next_pc=site.pc;q.heap_consumed_x1=v.x[1];
      }
      if(q.multipage && !q.alias_post_pc && q.alias_observations.size()>1) {
        q.alias_post_pc=site.pc;q.alias_post_lr=v.x[30];
      }
      if(!q.alias_observations.empty() && !q.alias_observations.back().post_pc) {
        auto &alias=q.alias_observations.back();
        alias.post_pc=site.pc;alias.post_lr=v.x[30];
      }
      if(q.cache_before.pc && !q.cache_after.pc)q.cache_after=v;
      const auto index=q.sdk_event_count++;
      const bool preserve=(site.kind==SiteKind::Svc && (site.id==4 || site.id==0x15 ||
          (site.id==0x16 && q.transfer_handle && v.x[0]==q.transfer_handle))) ||
          (v.pc==q.alias_post_pc && v.x[30]==q.alias_post_lr);
      if(!q.enable_heap || index<768 || preserve)q.sdk_trace.push_back({index,v,site});
      if(q.enable_heap && index>=768) {
        if(q.sdk_tail.size()==128)q.sdk_tail.pop_front();
        q.sdk_tail.push_back({index,v,site});
      }
      if(q.sessions.application_launch && site.kind==SiteKind::Counter && site.pc==q.sdk_base+0x332600 && site.reg==0 && site.id==0xdf01 && site.original==0xd53be020u) {
        // O chamador já executou os LDP dos slots e comparou os IDs. Observa
        // os valores vivos no MRS existente, sem substituir qualquer leitura.
        if(!q.time_read && !q.space->shared_mappings().empty() && q.sessions.time_memory &&
           (v.x[30]==q.sdk_base+0x3925b8 || v.x[30]==q.sdk_base+0x3926bc)) {
          const auto &page=q.sessions.time_memory->page;
          if(int64_t(v.x[21])==page.steady.values[0].base_time_ns &&
             int64_t(v.x[20])==page.local.values[0].offset_seconds) {
            const auto sp=v.x[31],arena=reinterpret_cast<uintptr_t>(q.arena->base);
            const auto id_offset=v.x[30]==q.sdk_base+0x3925b8?0x30u:0x10u;
            ClockSourceId id{};
            if(sp>=arena && sp-arena<=q.arena->length-id_offset-sizeof(id))
              memcpy(&id,q.arena->base+(sp-arena)+id_offset,sizeof(id));
            if(id==page.steady.values[0].source)
              q.time_read=Scan::TimeRead{site.pc,v.x[30],sp,q.space->shared_mappings().front().address,int64_t(v.x[21]),int64_t(v.x[20]),id};
          }
        }
        return false; // Reutiliza o contador do Engine e o RET original.
      }

      if(q.multipage && (site.kind==SiteKind::Counter || site.kind==SiteKind::Frequency))
        return false; // Mesmo relógio virtual autenticado dos workers e do SDK.
      if(site.kind==SiteKind::TlsRead || site.kind==SiteKind::TlsWrite) {
        validate_guest_tlr(*q.layout,q.thread,q.tlr_view);
        if(v.tpidrro!=q.thread.guest_tlr)throw Error("TLR_CONTEXT","sdk",site.pc-q.sdk_base,"TLR do launch diverge");
        if(site.kind==SiteKind::TlsWrite && (site.pc!=q.sdk_base+0x3385d8 || v.x[site.reg]!=q.thread.thread_pointer)) {
          const auto value=v.x[site.reg];
          const bool startup_tls=q.enable_heap && q.heap_reply && site.pc==q.sdk_base+0x51cec0 &&
              site.reg==20 && !(value&15) && value>=q.layout->heap_start &&
              value-q.layout->heap_start<q.space->heap_size();
          if(startup_tls && q.multipage && !q.tls_setup.vm_rss)
            q.tls_setup=MemorySample::read(q.heap_reply,q.space->heap_size());
          if(!startup_tls){q.blocker="UNSUPPORTED_ORIGINAL_TLS_WRITE";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
          (void)q.space->resolve(value,16); // Backing guest RW; o Engine virtualiza MSR em Context.

        }
        return false;
      }
      if(q.start_replied && !q.start_consumed){auto off=q.start_before.x[31]+8-reinterpret_cast<uintptr_t>(q.arena->base);uint32_t result=1;expect(off<=q.arena->length-4,"Result StartThread na arena");memcpy(&result,q.arena->base+off,4);(void)result; // Slot de frame já retornado pode ter sido sobrescrito pelo scratch32/novo callee; oracle verifica STR/CBNZ no recorte pré-step.
      q.start_consumed=true;q.after_start_pc=site.pc;}
      if(q.workers && q.create_output && !q.create_consumed) {
        auto offset=q.create_output-reinterpret_cast<uintptr_t>(q.arena->base);uint32_t handle=0;
        expect(offset<=q.arena->length-4,"output CreateThread dentro da arena");memcpy(&handle,q.arena->base+offset,4);
        expect(handle==q.workers->workers().at(0)->handle,"STR W1 original consumido");q.create_consumed=true;
      }
      if(q.workers && site.kind==SiteKind::Svc && site.id==8) {
        expect(!q.create_output || q.multipage,"somente primeira criação neste recorte");
        if(!q.create_output)q.create_before=v;
        auto offset=v.x[31]-reinterpret_cast<uintptr_t>(q.arena->base);expect(offset>=32 && offset<=q.arena->length-480,"frame CreateThread512");
        if(!q.create_output) {
          q.create_output=word(q.arena->base+offset);
          memcpy(q.create_stack.data(),q.arena->base+offset-32,512);
        } else {
          std::cerr<<"ORIGINAL_ADDITIONAL_CREATE entry="<<std::hex<<v.x[1]<<" sp="<<v.x[3]<<
              " lr="<<v.x[30]<<std::dec<<'\n';
        }
        auto reply=q.workers->create(q.layout->owner,q.thread,v,site);if(q.sync && !reply.result)q.sync->register_thread(uint32_t(reply.value),q.workers->resolve(q.layout->owner,uint32_t(reply.value))->priority);apply_create_thread_reply(v,site,reply);q.sdk_responses.push_back(v);return true;
      }
      if(q.sync && site.kind==SiteKind::Svc && (site.id==0x1a || site.id==0x1b)){
        serial.unlock();SyncReply reply;
        if(site.id==0x1a)reply=q.sync->lock(q.thread.handle,uint32_t(v.x[0]),v.x[1],uint32_t(v.x[2]));else reply.result=q.sync->unlock(q.thread.handle,v.x[0]);
        serial=q.main_process_admission.acquire(q.process_mutex,site.pc);
        if(reply.host_stop || q.host_stop_origin.snapshot()){q.blocker="PROCESS_SYNC_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
        apply_sync_result(v,site,reply.result);return true;
      }
      if(q.native_workers && site.kind==SiteKind::Svc && site.id==0x18){
        const auto count=v.x[2];
        const auto timeout=int64_t(v.x[3]);
        if(!count || count>64 || timeout<-1 || (count>1 && timeout!=0)) {
          std::cerr<<"MAIN_WAIT_UNSUPPORTED count="<<count<<" timeout="<<timeout<<'\n';
          q.blocker="UNSUPPORTED_MAIN_WAIT_CONTRACT";q.blocker_svc=site.id;e.stop_checkpoint();return true;
        }
        const auto bytes=count*4;
        auto region=query_process_memory(*q.layout,q.layout->owner,v.x[1]);
        expect((region.permission&1) && region.size>=bytes && v.x[1]>=region.base &&
               v.x[1]-region.base<=region.size-bytes,"array main legível");
        auto arena_base=reinterpret_cast<uintptr_t>(q.arena->base);
        const auto *handles=(v.x[1]>=arena_base && v.x[1]-arena_base<=q.arena->length-bytes)?
            q.arena->base+v.x[1]-arena_base:static_cast<const uint8_t*>(q.space->resolve(v.x[1],bytes));
        if(timeout==0) {
          uint32_t selected=UINT32_MAX;
          for(uint32_t index=0;index<count;++index) {
            uint32_t handle;
            memcpy(&handle,handles+index*4,4);
            if(q.multipage && handle>=0x40001u && handle<0x50000u) {
              try {auto target=q.workers->resolve(q.layout->owner,handle);if(selected==UINT32_MAX && target->state==WorkerState::Exited)selected=index;}
              catch(const Error &error){if(error.code!="THREAD_HANDLE")throw;apply_wait_result(v,site,(114u<<9)|1,UINT32_MAX);return true;}
              continue;
            }
            if(std::none_of(q.sessions.applet_events.begin(),q.sessions.applet_events.end(),[&](const auto &event){
                 return event.open && event.handle==handle;
               })) {
              std::cerr<<"MAIN_POLL_UNSUPPORTED handle="<<std::hex<<handle<<std::dec<<'\n';
              q.blocker="UNSUPPORTED_MAIN_WAIT_EVENT";q.blocker_svc=site.id;e.stop_checkpoint();return true;
            }
            if(selected==UINT32_MAX && q.sessions.event_signaled(q.layout->owner,handle))selected=index;
          }
          apply_wait_result(v,site,selected==UINT32_MAX?0xea01:0,selected);
          return true;
        }
        uint32_t handle;memcpy(&handle,handles,4);
        const auto fixed=q.fixed_wait_ranges();
        const std::array<HostRetryRange,3> wait_ranges{{fixed[0],fixed[1],{v.x[1],bytes}}};
        if(q.multipage && handle>=0x40001u && handle<0x50000u) {
          std::shared_ptr<WorkerThread> target;
          try {target=q.workers->resolve(q.layout->owner,handle);}
          catch(const Error &error){if(error.code!="THREAD_HANDLE")throw;apply_wait_result(v,site,(114u<<9)|1,UINT32_MAX);return true;}
          const auto reply=q.main_wait_boundary.during(serial,wait_ranges,[&]{return q.sync->wait_applet_message(serial,[&]{return target->state==WorkerState::Exited;},timeout);});
          if(reply.host_stop || q.host_stop_origin.snapshot()){q.blocker="PROCESS_SYNC_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
          apply_wait_result(v,site,reply.result,reply.result?UINT32_MAX:0);return true;
        }
        auto event=std::find_if(q.sessions.applet_events.begin(),q.sessions.applet_events.end(),[&](const auto &event){return event.handle==handle && event.open;});
        if(q.sessions.audio_event_status(q.layout->owner,handle)) {
          const auto reply=q.main_wait_boundary.during(serial,wait_ranges,[&]{return q.wait_audio(serial,handle,timeout);});
          if(reply.host_stop || q.host_stop_origin.snapshot()){q.blocker="PROCESS_SYNC_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
          apply_wait_result(v,site,reply.result,reply.result?UINT32_MAX:0);return true;
        }
        if(event!=q.sessions.applet_events.end() && event->kind==AppletEventKind::AcquiredSleepLock) {
          const auto valid=[&]{return std::any_of(q.sessions.applet_events.begin(),q.sessions.applet_events.end(),[&](const auto &e){return e.open && e.handle==handle && e.kind==AppletEventKind::AcquiredSleepLock;});};
          const auto reply=q.main_wait_boundary.during(serial,wait_ranges,[&]{return q.sync->wait_applet_message(serial,[&]{return !valid() || q.sessions.event_signaled(q.layout->owner,handle);},timeout);});
          if(reply.host_stop || q.host_stop_origin.snapshot()){q.blocker="PROCESS_SYNC_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
          const auto result=valid()?reply.result:((114u<<9)|1);
          apply_wait_result(v,site,result,result?UINT32_MAX:0);return true;
        }
        if(event!=q.sessions.applet_events.end() && (event->kind==AppletEventKind::LibraryAppletLaunchable ||
           event->kind==AppletEventKind::ControllerAppletDone || event->kind==AppletEventKind::ControllerAppletOutput)) {
          if(!q.sessions.event_signaled(q.layout->owner,handle)) {
            if(q.sessions.controller_live_input && (event->kind==AppletEventKind::ControllerAppletDone || event->kind==AppletEventKind::ControllerAppletOutput)) {
              const auto reply=q.main_wait_boundary.during(serial,wait_ranges,[&]{return q.wait_live_controller(serial,handle,timeout);});
              if(reply.host_stop || q.host_stop_origin.snapshot()){q.blocker="PROCESS_SYNC_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
              apply_wait_result(v,site,reply.result,reply.result?UINT32_MAX:0);return true;
            }
            q.blocker="APPLET_LAUNCH_NOT_READY";q.blocker_svc=site.id;e.stop_checkpoint();return true;
          }
          apply_wait_result(v,site,0,0);return true;
        }
        if(event!=q.sessions.applet_events.end() && event->kind==AppletEventKind::ViVsync) {
          const auto deadline=q.sessions.vi_vsync_deadline_ns;
          SyncReply reply;
          q.main_wait_boundary.pause(serial,wait_ranges,[&]{reply=q.sync->wait_thread_deadline(q.thread.handle,deadline,timeout);});
          if(reply.host_stop || q.host_stop_origin.snapshot()){q.blocker="PROCESS_SYNC_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
          apply_wait_result(v,site,reply.result,reply.result?UINT32_MAX:0);
          return true;
        }
        if(q.sessions.is_nv_fence_event(q.layout->owner,handle)) {
          const auto reply=q.main_wait_boundary.during(serial,wait_ranges,[&]{return q.sync->wait_applet_message(serial,[&]{return !q.sessions.is_nv_fence_event(q.layout->owner,handle) || q.sessions.event_signaled(q.layout->owner,handle);},timeout);});
          if(reply.host_stop || q.host_stop_origin.snapshot()){q.blocker="PROCESS_SYNC_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
          const auto result=q.sessions.is_nv_fence_event(q.layout->owner,handle)?reply.result:((114u<<9)|1);
          apply_wait_result(v,site,result,result?UINT32_MAX:0);return true;
        }
        if(event!=q.sessions.applet_events.end() && event->kind==AppletEventKind::ViBufferAvailable) {
          const auto ready=[&]{return q.sessions.event_signaled(q.layout->owner,handle);};
          const auto reply=q.main_wait_boundary.during(serial,wait_ranges,[&]{return q.sync->wait_applet_message(serial,ready,timeout);});
          if(reply.host_stop || q.host_stop_origin.snapshot()){q.blocker="PROCESS_SYNC_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
          apply_wait_result(v,site,reply.result,reply.result?UINT32_MAX:0);
          return true;
        }
        if(event==q.sessions.applet_events.end() || event->kind!=AppletEventKind::CommonStateMessage) {
          std::cerr<<"MAIN_WAIT_BLOCKED handle="<<std::hex<<handle<<" lr="<<v.x[30]<<std::dec<<'\n';
          q.blocker="UNSUPPORTED_MAIN_WAIT_EVENT";q.blocker_svc=site.id;e.stop_checkpoint();return true;
        }
        auto ready=[&]{return q.sessions.event_signaled(q.layout->owner,handle);};
        if(ready()) {
          auto reply=q.sync->wait_applet_message(serial,ready,-1);
          if(reply.host_stop || q.host_stop_origin.snapshot()){q.blocker="PROCESS_SYNC_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
          expect(!reply.result,"espera de mensagem pronta");
          apply_wait_result(v,site,reply.result,0);
          ++q.message_wait_replies;
          return true;
        }
        // Fronteira sem resposta: não cria mensagem de foco nem estaciona o único main sem produtor.
        q.blocker="BLOCKED_APPLICATION_MESSAGE_PRODUCER";q.blocker_svc=site.id;e.stop_checkpoint();return true;
      }
      if(q.multipage && site.kind==SiteKind::Svc && site.id==0x17) {
        expect(v.pc==site.pc && site.original==0xd40002e1,"ResetSignal ABI");
        const auto handle=uint32_t(v.x[0]);
        const auto result=q.sessions.audio_event_status(q.layout->owner,handle)?q.sessions.reset_audio_event(q.layout->owner,handle):q.sessions.is_nv_fence_event(q.layout->owner,handle)?q.sessions.reset_nv_fence_event(q.layout->owner,handle):q.sessions.reset_vi_vsync(q.layout->owner,handle);
        for(unsigned i=0;i<18;++i)v.x[i]=0;
        v.x[0]=result;v.pc=site.pc+4;
        return true;
      }
      if(q.multipage && site.kind==SiteKind::Svc && site.id==0xb &&
         int64_t(v.x[0])>=-2 && int64_t(v.x[0])<=0) {
        const auto fixed=q.fixed_wait_ranges();
        q.main_wait_boundary.pause(serial,fixed,[]{std::this_thread::yield();});
        if(const auto stop=q.host_stop_origin.snapshot();stop){q.blocker=host_stop_name(stop.reason);q.blocker_svc=site.id;e.stop_checkpoint();return true;}
        complete_sleep(v,site);
        return true;
      }
      if(q.multipage && site.kind==SiteKind::Svc && site.id==0xb && int64_t(v.x[0])>0) {
        expect(v.pc==site.pc && site.original==0xd4000161,"SleepThread ABI");
        const auto now=std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        if(v.x[0]>uint64_t(INT64_MAX-now))throw Error("MAIN_SLEEP_RANGE","thread",site.pc,"prazo além de s64");
        const auto fixed=q.fixed_wait_ranges();
        SyncReply slept;
        q.main_wait_boundary.pause(serial,fixed,[&]{slept=q.sync->wait_thread_deadline(q.thread.handle,uint64_t(now)+v.x[0],-1);});
        if(slept.host_stop || q.host_stop_origin.snapshot()){q.blocker="PROCESS_SYNC_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
        if(slept.result)throw Error("MAIN_SLEEP","thread",site.pc,"sleep não admitido");
        complete_sleep(v,site);
        return true;
      }
      if(q.multipage && site.kind==SiteKind::Svc && site.id==0xe) {
        expect(site.original==0xd40001c1 && e.current_identity()==q.thread.modeled_id,"GetThreadCoreMask ABI");
        auto handle=uint32_t(v.x[2]);uint32_t result=0,core=q.workers->main_core();
        uint64_t affinity=q.workers->main_affinity();
        if(handle!=q.thread.handle && handle!=0xffff8000u) {
          try {
            auto target=q.workers->resolve(q.layout->owner,handle);
            core=target->core;affinity=target->affinity;
          } catch(const Error &err) {
            if(err.code!="THREAD_HANDLE")throw;
            result=(114u<<9)|1;core=0;affinity=0;
          }
        }
        for(unsigned reg=0;reg<18;++reg)v.x[reg]=0;
        v.x[0]=result;v.x[1]=core;v.x[2]=affinity;v.pc=site.pc+4;
        return true;
      }
      if(q.multipage && site.kind==SiteKind::Svc && site.id==0x1c) {
        serial.unlock();
        auto reply=q.sync->wait_key(q.thread.handle,v.x[0],v.x[1],uint32_t(v.x[2]),int64_t(v.x[3]));
        serial=q.main_process_admission.acquire(q.process_mutex,site.pc);
        if(reply.host_stop || q.host_stop_origin.snapshot()){q.blocker="PROCESS_KEY_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
        apply_sync_result(v,site,reply.result);return true;
      }
      if(q.multipage && q.workers && q.sync && native_set_priority_abi(v,site)) {
        q.set_guest_priority(q.thread.handle,v,site);return true;
      }
      if(q.workers && site.kind==SiteKind::Svc && site.id==15) {auto result=q.workers->set_core_mask(q.layout->owner,v,site);apply_core_mask_reply(v,site,result);return true;}
      if(q.workers && site.kind==SiteKind::Svc && site.id==9) {
        if(!q.native_workers){
          const auto t=q.workers->resolve(q.layout->owner,uint32_t(v.x[0]));
          expect(t->state==WorkerState::Initialized,"StartThread ainda Initialized");
          q.blocker="BLOCKED_PER_THREAD_NCE_EXECUTION";q.blocker_svc=site.id;e.stop_checkpoint();return true;
        }
        if(q.runs.empty())q.start_before=v;
        auto start_off=v.x[31]-reinterpret_cast<uintptr_t>(q.arena->base);expect(start_off>=32 && start_off<=q.arena->length-480,"frame StartThread512");if(q.runs.empty())memcpy(q.start_stack.data(),q.arena->base+start_off-32,512);
        const auto fixed=q.fixed_wait_ranges();
        const auto result=q.main_wait_boundary.during(serial,fixed,[&]{return q.launch_worker(serial,v,site,q.thread.modeled_id);});
        if(const auto stop=q.host_stop_origin.snapshot();stop){q.blocker=host_stop_name(stop.reason);q.blocker_svc=site.id;e.stop_checkpoint();return true;}
        for(unsigned i=1;i<18;++i)v.x[i]=0;
        v.x[0]=result;v.pc=site.pc+4;q.start_replied=!result;return true;
      }
      if(q.alias_support && site.kind==SiteKind::Svc && (site.id==4 || site.id==5)) {
        Scan::AliasObservation observation;observation.svc=site.id;
        observation.destination=v.x[0];observation.source=v.x[1];observation.size=v.x[2];
        auto stack_base=reinterpret_cast<uintptr_t>(q.arena->base);
        expect(v.x[31]>=stack_base+32 && v.x[31]-stack_base<=q.arena->length-480,"frame MapMemory512");
        memcpy(observation.stack.data(),q.arena->base+(v.x[31]-32-stack_base),512);
        try {
          auto reply_probe=v;apply_memory_reply(reply_probe,site,0); // Preflight ABI antes de mutar VMAs.
          auto hash=[&](uint64_t address,uint64_t size=4096){
            for(const auto &a:q.space->stack_aliases())if(address==a.source){address=a.destination;break;}
            std::vector<uint8_t> bytes(size);
            for(uint64_t offset=0;offset<size;offset+=4096)
              memcpy(bytes.data()+offset,q.space->resolve(address+offset,4096),4096);
            return sha256_bytes(bytes);
          };
          auto change_mapping=[&] {
            if(site.id==5) {
              unmap_process_stack(*q.layout,*q.space,q.layout->owner,v.x[0],v.x[1],v.x[2],true);
              return;
            }
            q.validate_alias_source(v.x[0],v.x[1],v.x[2]);
            const auto neighbor=[&](uint64_t address) {
              const auto region=query_process_memory(*q.layout,q.layout->owner,address);
              return region.permission&1?hash(address):std::string{};
            };
            observation.original_hash=hash(v.x[1],v.x[2]);
            const auto left=neighbor(v.x[1]-4096),right=neighbor(v.x[1]+v.x[2]);
            map_process_stack(*q.layout,*q.space,q.layout->owner,v.x[0],v.x[1],v.x[2],true);
            observation.destination_hash=hash(v.x[0],v.x[2]);
            observation.neighbors=left==neighbor(v.x[1]-4096) && right==neighbor(v.x[1]+v.x[2]);
          };
          if(q.runs.empty())change_mapping();
          else {
            std::vector<uint32_t> workers;
            if(!q.multipage)
              throw Error("ALIAS_CONCURRENCY","stack-alias",v.x[1],"workers sem espera estável ou faixa em uso");
            const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(500);
            const std::array<HostRetryRange,4> retry_ranges{{
              {v.x[1],v.x[2]},{v.x[0],v.x[2]},
              {stack_base,q.arena->length},{q.tlr_view.base,q.tlr_view.bytes.size()}
            }};
            std::optional<HostAliasRendezvous::Request> rendezvous;
            if(q.alias_admission_geometry(site.id,v.x[1],v.x[0],v.x[2]))rendezvous.emplace(q.alias_rendezvous,serial,q.thread.handle);
            for(;;) {
              // Stop de captura/worker não é falha de geometria nem reply SVC.
              if(const auto stop=q.host_stop_origin.snapshot();stop){
                q.blocker=host_stop_name(stop.reason);q.blocker_svc=site.id;e.stop_checkpoint();return true;
              }
              workers.clear();
              unsigned paused_peers=0,admitted_peers=0;
              const bool admit_map=q.alias_admission_geometry(site.id,v.x[1],v.x[0],v.x[2]);
              const auto stopped=std::any_of(q.runs.begin(),q.runs.end(),[&](const auto &run){
                if(run->stop)return true;
                const bool object_admitted=admit_map && run->object_wait_boundary.permits_alias(v.x[1],v.x[0],v.x[2]);
                if(object_admitted)++admitted_peers;
                if(!run->timed_kernel_boundary && !object_admitted && run->thread->state!=WorkerState::Exited) {
                  if(run->alias_retry_boundary.permits_alias(v.x[1],v.x[0],v.x[2]))++paused_peers;
                  else if(admit_map && run->process_admission.blocks_guest(serial,q.process_mutex))++admitted_peers;
                  else workers.push_back(run->thread->handle);
                }
                return false;
              });
              ParkedWorkersFailure failure;
              const bool shared_reverse=!stopped && q.shared_alias_reversal(site.id,v.x[1],v.x[0],v.x[2]);
              if(shared_reverse)workers.clear();
              if(!stopped && q.sync->with_parked_workers(workers,v.x[1],v.x[0],v.x[2],change_mapping,&failure)) {
                if(shared_reverse)std::fprintf(stderr,"NCE_SHARED_ALIAS_REVERSED caller=%x svc=5 source=%llx destination=%llx size=%llx\n",unsigned(q.thread.handle),static_cast<unsigned long long>(v.x[1]),static_cast<unsigned long long>(v.x[0]),static_cast<unsigned long long>(v.x[2]));
                if(admitted_peers)
                  std::fprintf(stderr,"NCE_ALIAS_ADMISSION_COMMIT caller=%x svc=%x source=%llx destination=%llx size=%llx admitted=%u remaining=%zu\n",
                    unsigned(q.thread.handle),unsigned(site.id),static_cast<unsigned long long>(v.x[1]),static_cast<unsigned long long>(v.x[0]),
                    static_cast<unsigned long long>(v.x[2]),admitted_peers,workers.size());
                if(paused_peers)
                  std::fprintf(stderr,"NCE_ALIAS_DURING_ALIAS_RETRY caller=%x svc=%x source=%llx destination=%llx size=%llx paused_peers=%u\n",
                    unsigned(q.thread.handle),unsigned(site.id),static_cast<unsigned long long>(v.x[1]),
                    static_cast<unsigned long long>(v.x[0]),static_cast<unsigned long long>(v.x[2]),paused_peers);
                break;
              }
              if(const auto stop=q.host_stop_origin.snapshot();stop){
                q.blocker=host_stop_name(stop.reason);q.blocker_svc=site.id;e.stop_checkpoint();return true;
              }
              if(stopped || std::chrono::steady_clock::now()>=deadline) {
                q.log_alias_retry(q.thread.handle,site.id,v.x[1],v.x[0],v.x[2],failure,stopped);
                throw Error("ALIAS_CONCURRENCY","stack-alias",v.x[1],"workers sem espera estável ou faixa em uso");
              }
              // Não conservar ponteiros de VMAs através da pausa; change_mapping
              // revalida e lê a memória apenas sob a guarda original.
              q.main_alias_retry_boundary.pause(serial,retry_ranges,[]{std::this_thread::sleep_for(std::chrono::milliseconds(1));});
            }
          }
          auto src=query_process_memory(*q.layout,q.layout->owner,v.x[1]),dst=query_process_memory(*q.layout,q.layout->owner,v.x[0]);
          observation.states={src.type,src.attribute,src.permission,dst.type,dst.attribute,dst.permission};observation.can_alias=src.can_alias;
          observation.source_host=alias_host_permissions(v.x[1]);observation.destination_host=alias_host_permissions(v.x[0]);
          if(site.id==4)for(uint64_t off=0;off<v.x[2];off+=4096)
            expect(alias_host_permissions(v.x[1]+off)==(q.space->shared_heap_range(v.x[1],v.x[2])?"---s":"---p") && alias_host_permissions(v.x[0]+off)==(q.space->shared_heap_range(v.x[1],v.x[2])?"rw-s":"rw-p"),"proteções de toda a faixa");
          if(site.id==4)expect(observation.original_hash==observation.destination_hash && observation.neighbors && observation.source_host==(q.space->shared_heap_range(v.x[1],v.x[2])?"---s":"---p") && observation.destination_host==(q.space->shared_heap_range(v.x[1],v.x[2])?"rw-s":"rw-p"),"MapMemory conteúdo/proteções reais");
          q.alias_observations.push_back(observation);apply_memory_reply(v,site,0);return true;
        }catch(const Error &err){q.blocker=err.code;q.blocker_svc=site.id;std::cerr<<"ALIAS_BLOCKED "<<err.what()<<'\n';e.stop_checkpoint();return true;}
      }
      if(site.kind==SiteKind::Svc && site.id==6) {
        GuestWriteView view{q.layout->owner,reinterpret_cast<uintptr_t>(q.arena->base),std::span<uint8_t>(q.arena->base,q.arena->length)};
        auto before=v;auto reply=prepare_query_memory(*q.layout,q.layout->owner,view,v,site);
        q.sdk_memory.push_back(reply);
        commit_query_memory(*q.layout,q.layout->owner,reply,view);
        apply_query_reply(v,site,reply);verify_query_resume(before,v,site,reply);
        q.sdk_responses.push_back(v);return true;
      }
      if(site.kind==SiteKind::Svc && (site.id==0xc || site.id==0x25)) {
        auto before=v;
        if(site.id==0xc){auto reply=q.workers && v.x[1]!=q.thread.handle && v.x[1]!=0xffff8000u ? EntropyReply{0,uint64_t(q.workers->resolve(q.layout->owner,uint32_t(v.x[1]))->priority)} : get_thread_priority(q.thread,q.layout->owner,v,site);
          apply_priority_reply(v,site,reply);verify_priority_resume(before,v,site,reply);}
        else {auto reply=q.workers && v.x[1]!=q.thread.handle && v.x[1]!=0xffff8000u ? EntropyReply{0,q.workers->resolve(q.layout->owner,uint32_t(v.x[1]))->id} : get_thread_id(q.thread,q.layout->owner,v,site);
          apply_thread_id_reply(v,site,reply);verify_thread_id_resume(before,v,site,reply);}
        q.sdk_responses.push_back(v);return true;
      }
      if(q.enable_heap && q.heap_reply && site.kind==SiteKind::Svc && site.id==0x10) {
        // Donor P5R/P4G: retorna o core guest do chamador, não o CPU Android.
        const auto current_core=q.workers?virtual_current_core(int32_t(q.workers->main_core()),q.workers->main_affinity()):64u;
        expect(site.original==0xd4000201 && e.current_identity()==q.thread.modeled_id &&
               current_core<64 && (process_core_mask(*q.layout,q.layout->owner)&(1ull<<current_core)),
               "core virtual da main");
        if(q.initializer_frames.empty()) {
          if(q.multipage)q.first_initializer=MemorySample::read(q.heap_reply,q.space->heap_size());
          const auto arena=reinterpret_cast<uintptr_t>(q.arena->base);
          for(auto fp=v.x[29];q.initializer_frames.size()<16 && fp>=arena && fp-arena<=q.arena->length-16;) {
            q.initializer_frames.push_back(word(reinterpret_cast<const void*>(fp+8)));
            auto previous=word(reinterpret_cast<const void*>(fp));
            if(previous<=fp)break;
            fp=previous;
          }
        }
        for(unsigned reg=0;reg<18;++reg)v.x[reg]=0;
        v.x[0]=current_core;
        v.pc=site.pc+4;
        return true;
      }
      if(q.enable_heap && site.kind==SiteKind::Svc && site.id==1) {
        expect(e.current_identity()==q.thread.modeled_id && v.tpidrro==q.thread.guest_tlr,"caller heap principal");
        const auto arena=reinterpret_cast<uintptr_t>(q.arena->base);
        expect(v.x[31]>=arena && v.x[31]-arena<=q.arena->length-8,"pilha SVC01");
        const auto output=word(reinterpret_cast<const void*>(v.x[31]));
        expect(output==v.x[0] && output>=arena && output-arena<=q.arena->length-8,"slot original SVC01");
        q.heap_output=output;
        q.heap_slot_before=word(reinterpret_cast<const void*>(output));
        Context abi=v;apply_heap_reply(abi,site,{0,0});
        auto reply=set_process_heap(*q.layout,*q.space,q.layout->owner,v.x[1]);
        q.heap_result=reply.result;q.heap_reply=reply.value;
        if(!reply.result && v.x[1]) {
          for(auto offset:{uint64_t(0),v.x[1]/2,v.x[1]-4096}) {
            unsigned char resident=0;
            expect(!mincore(reinterpret_cast<void*>(reply.value+offset),4096,&resident),"mincore heap");
            q.heap_rss_initial+=resident&1;
          }
        }
        if(q.multipage && !reply.result && q.space->heap_size())
          q.heap_admission=MemorySample::read(reply.value,q.space->heap_size());
        if(reply.result)std::cerr<<"HEAP_ADMISSION_RESULT="<<std::hex<<reply.result<<std::dec<<'\n';
        apply_heap_reply(v,site,reply);
        return true;
      }
      if(site.kind==SiteKind::Svc && site.id==0x29) {
        auto before=v;
        try {
          auto reply=process_getinfo(q.entropy,*q.layout,q.layout->owner,v,site);
          if(q.resources && v.x[1]==0x10 && !q.system_consumed && !q.system_pending) {
            auto arena_base=reinterpret_cast<uintptr_t>(q.arena->base);
            expect(v.x[31]>=arena_base+32 && v.x[31]-arena_base<=q.arena->length-480,"frame system512 válido");
            q.system_before=v;q.system_output=v.x[0];q.system_cache_before=word(q.space->resolve(v.x[20]+0x40,8));
            memcpy(q.system_stack.data(),q.arena->base+(v.x[31]-32-arena_base),512);q.system_pending=true;
          }
          q.resource_replies.push_back({v.x[1],v.x[2],v.x[3],reply.value,v.pc,v.x[30]});
          apply_entropy_reply(v,site,reply);verify_entropy_resume(before,v,site,reply);
          q.sdk_responses.push_back(v);return true;
        }catch(const Error &err){if(!q.ipc)throw;q.blocker=err.code;q.blocker_svc=site.id;std::cerr<<"SDK_BLOCKED "<<err.what()<<'\n';e.stop_checkpoint();return true;}
      }
      if(q.ipc && site.kind==SiteKind::Svc && site.id==0x1f) {
        expect(v.x[31]>=reinterpret_cast<uintptr_t>(q.arena->base)+32 && v.x[31]-reinterpret_cast<uintptr_t>(q.arena->base)<=q.arena->length-80,"frame Connect dentro da arena");
        q.connect_sp=v.x[31];q.connect_output=word(q.arena->base+(v.x[31]-reinterpret_cast<uintptr_t>(q.arena->base)));
        memcpy(q.connect_stack.data(),q.arena->base+(v.x[31]-32-reinterpret_cast<uintptr_t>(q.arena->base)),112);
        auto handle=connect_sm(q.sessions,*q.layout,*q.space,v,site);
        apply_ipc_svc_reply(v,site,0,handle);return true;
      }
      if(q.ipc && site.kind==SiteKind::Svc && site.id==0x1d) {
        validate_guest_tlr(*q.layout,q.thread,q.tlr_view);
        q.signal_keys.push_back(v.x[0]);
        if(q.sync){q.render_signal(q.thread.handle,v.x[0],int32_t(v.x[1]));q.sync->signal(v.x[0],int32_t(v.x[1]));for(unsigned i=0;i<18;++i)v.x[i]=0;v.pc=site.pc+4;}
        else signal_empty_process_key(*q.layout,*q.space,q.thread,v,site,true);
        return true;
      }
      if(q.ipc && site.kind==SiteKind::Svc && (site.id==0x13 || site.id==0x14)) {
        try {
          auto abi=v;
          apply_ipc_svc_reply(abi,site,0);
          expect(e.current_identity()==q.thread.modeled_id,"memória compartilhada da thread principal");
          expect(v.x[0]==uint32_t(v.x[0]),"handle compartilhado em W0");
          const auto change_mapping=[&]{
            if(site.id==0x13)map_guest_shared(q.sessions,q.layout->owner,uint32_t(v.x[0]),v.x[1],v.x[2],uint32_t(v.x[3]));
            else unmap_guest_shared(q.sessions,q.layout->owner,uint32_t(v.x[0]),v.x[1],v.x[2]);
          };
          std::vector<uint32_t> workers;
          for(const auto &run:q.runs)if(!run->stop)workers.push_back(run->thread->handle);
          if(workers.empty())change_mapping();
          else if(workers.size()!=q.runs.size() || !q.sync ||
                  !q.sync->with_parked_workers(workers,v.x[1],v.x[1],v.x[2],change_mapping))
            throw Error("SHARED_CONCURRENCY","sdk",site.pc-q.sdk_base,"workers sem espera estável");
          q.shared_operations.push_back({v,site.id,0,query_process_memory(*q.layout,q.layout->owner,v.x[1]),alias_host_permissions(v.x[1])});
          v=abi;
        }catch(const Error &err) {
          if(site.id==0x13 && (err.code=="SHARED_RESERVED" || err.code=="SHARED_NOT_FREE" || err.code=="SHARED_HOST_VMA")) {
            // O SDK distingue região inválida / memória ocupada e pode escolher outra VA.
            const uint32_t result=err.code=="SHARED_RESERVED"?0xdc01:0xd401;
            q.shared_operations.push_back({v,site.id,result,query_process_memory(*q.layout,q.layout->owner,v.x[1]),alias_host_permissions(v.x[1])});
            apply_ipc_svc_reply(v,site,result);
            return true;
          }
          q.blocker=err.code;q.blocker_svc=site.id;std::cerr<<"SHARED_BLOCKED "<<err.what()<<'\n';e.stop_checkpoint();
        }
        return true;
      }
      if(q.multipage && site.kind==SiteKind::Svc && site.id==0x15) {
        auto abi=v;apply_ipc_svc_reply(abi,site,0);
        expect(e.current_identity()==q.thread.modeled_id,"CreateTransferMemory da thread principal");
        auto region=query_process_memory(*q.layout,q.layout->owner,v.x[1]);
        expect(region.type==5 && region.permission==3 && !region.attribute && v.x[2]<=region.size &&
               v.x[1]-region.base<=region.size-v.x[2],"CreateTransferMemory em heap RW livre");
        auto handle=q.space->create_transfer_memory(q.layout->owner,q.generation,v.x[1],v.x[2],uint32_t(v.x[3]));
        if(!q.transfer_handle){
          q.transfer_address=v.x[1];q.transfer_size=v.x[2];q.transfer_handle=handle;
        }
        // O BL original gravou LR dentro do símbolo nnMain e a pilha manteve
        // também o LR do chamador no SDK. Não há patch em nenhum dos dois.
        const auto start=reinterpret_cast<uintptr_t>(q.arena->base);
        bool guest_call=false,sdk_call=false;
        for(auto fp=v.x[29];fp>=start && fp-start<=q.arena->length-16;) {
          auto saved_lr=word(reinterpret_cast<const void*>(fp+8));
          guest_call|=saved_lr==q.main_guest_base+0x931cc0;
          sdk_call|=saved_lr==q.sdk_base+0x29da2c;
          auto parent=word(reinterpret_cast<const void*>(fp));
          if(parent<=fp)break;
          fp=parent;
        }
        if(guest_call && sdk_call) {
          q.nnmain_call_pc=q.main_guest_base+0x931cbc;q.nnmain_return_lr=q.sdk_base+0x29da2c;
        }
        apply_ipc_svc_reply(v,site,0,handle);return true;
      }
      if(q.ipc && site.kind==SiteKind::Svc && site.id==0x16) {
        if(q.native_workers && v.x[0]>=0x40001u && v.x[0]<0x50000u){
          const auto result=q.close_worker(uint32_t(v.x[0]));
          apply_ipc_svc_reply(v,site,result);
          return true;
        }
        if(!q.space->close_transfer_memory(q.layout->owner,q.generation,uint32_t(v.x[0]))) {
          q.sessions.close(q.layout->owner,uint32_t(v.x[0]));
          if(q.sync)q.sync->notify_applet_message();
        }
        apply_ipc_svc_reply(v,site,0);return true;
      }
      if(q.ipc && site.kind==SiteKind::Svc && site.id==0x21) {
        validate_guest_tlr(*q.layout,q.thread,q.tlr_view);
        if(q.packets.empty()) {
          auto start=reinterpret_cast<uintptr_t>(q.arena->base);
          expect(q.connect_output>=start && q.connect_output-start<=q.arena->length-4,"destino Connect validado");
          memcpy(&q.connect_consumed,q.arena->base+(q.connect_output-start),4);
        }
        (void)q.sessions.resolve(q.layout->owner,uint32_t(v.x[0]));
        std::array<uint8_t,256> packet{};auto offset=q.thread.guest_tlr-q.tlr_view.base;
        memcpy(packet.data(),q.tlr_view.bytes.data()+offset,packet.size());
        uint64_t fingerprint=q.sessions.next_handle;
        for(const auto &s:q.sessions.sessions)fingerprint=fingerprint*131+s.next_domain_id+s.domain_root_id+unsigned(s.open)+unsigned(s.registered);
        if(q.sessions.application_launch && q.packets.size()>=8) {
          bool repeated=true;for(size_t j=q.packets.size()-8;j<q.packets.size();++j)
            repeated=repeated && q.packets[j]==packet && q.ipc_contexts[j].x[0]==v.x[0] && q.ipc_state_fingerprints[j]==fingerprint;
          if(repeated)throw Error("IPC_NO_PROGRESS","ipc",site.pc,"oito pedidos consecutivos idênticos sem avanço");
        }
        q.packets.push_back(packet);q.ipc_contexts.push_back(v);q.ipc_state_fingerprints.push_back(fingerprint);
        auto stack_base=reinterpret_cast<uintptr_t>(q.arena->base);
        expect(v.x[31]>=stack_base+32 && v.x[31]-stack_base<=q.arena->length-480,"frame IPC limitado");
        std::array<uint8_t,512> stack{};memcpy(stack.data(),q.arena->base+(v.x[31]-32-stack_base),stack.size());q.ipc_stacks.push_back(stack);
                try {
          auto buf=q.tlr_view.bytes.subspan(offset,256);auto protected_before=q.tlr_view.bytes.subspan(offset+256,256);
          std::array<uint8_t,256> tail{};std::copy(protected_before.begin(),protected_before.end(),tail.begin());
          const auto handle=uint32_t(v.x[0]);
          const auto &before_session=q.sessions.resolve(q.layout->owner,handle);
          const bool driver_before=before_session.kind==SessionKind::NvDriver && !before_session.nv_transfer;
          const bool nv_session=before_session.kind==SessionKind::NvDriver;
          const bool audio_session=audio_session_kind(before_session.kind);
          const bool am_session=before_session.kind==SessionKind::AppletOERoot;
          const auto fence_epoch=q.sessions.nv_fence_epoch;
          const auto notify_epoch=q.sessions.nv_notify_epoch;
          bool audio_open=false;
          std::optional<HostRetryRange> audio_release_output;
          if(before_session.kind==SessionKind::AudioOutManager || before_session.kind==SessionKind::AudioOut)try {
            const auto request=decode_cmif(packet,0,false,true);
            if(request.type==6 && request.receive_buffers.size()==1) {
              const auto &output=request.receive_buffers.front();
              if(before_session.kind==SessionKind::AudioOutManager)
                audio_open=(request.command==1 || request.command==3) &&
                  request.arguments.size()==16 && output.size==0x100;
              else if((request.command==5 || request.command==8) && request.arguments.empty() &&
                      request.send_buffers.empty() && output.address>=stack_base &&
                      output.size && output.size<=q.arena->length &&
                      output.address-stack_base<=q.arena->length-output.size)
                audio_release_output=HostRetryRange{output.address,output.size};
            }
          }catch(const Error &) {} // O dispatcher continua responsável pela ABI.
          bool nv_kickoff=false;
          std::vector<HostRetryRange> nv_retry_ranges;
          if(q.cache_mode) {
            q.ipc_nv_inputs.emplace_back();
            if(nv_session)try {
              auto request=decode_cmif(packet,0,false,true);
              nv_kickoff=request.type==6 && request.command==11 && request.arguments.size()==8 &&
                         (word(request.arguments.data())>>32)==0xc018481b;
              if(nv_kickoff) {
                trace_nvn_kickoff(e,uint32_t(word(request.arguments.data())),v.x[30]);
                nv_retry_ranges={{stack_base,q.arena->length},{q.tlr_view.base,q.tlr_view.bytes.size()}};
                for(const auto *views:{&request.send_buffers,&request.receive_buffers,&request.pointer_inputs})
                  for(const auto &view:*views)if(view.size)nv_retry_ranges.push_back({view.address,view.size});
              }
              for(const auto &in:request.send_buffers)if(in.size && in.size<=64) {
                auto region=query_process_memory(*q.layout,q.layout->owner,in.address);
                if(!(region.permission&1) || in.size>region.size || in.address-region.base>region.size-in.size)continue;
                auto data=in.address>=stack_base && in.address-stack_base<=q.arena->length-in.size?
                   q.arena->base+in.address-stack_base:q.space->resolve(in.address,in.size);
                q.ipc_nv_inputs.back().push_back(hexbytes(data,in.size));
              }
            }catch(const Error &) {} // Um snapshot recusado não altera o transporte original.
          }
          const bool vi_session=before_session.kind==SessionKind::ViRelay || before_session.kind==SessionKind::ViApplication;
          std::vector<HostRetryRange> ipc_wait_ranges;
          const bool fsp_session=before_session.kind==SessionKind::FileSystemProxy;
          std::optional<HostRetryRange> fsp_read_output;
          if(nv_kickoff)ipc_wait_ranges=nv_retry_ranges;
          else if(fsp_session || vi_session || audio_open || audio_release_output)try {
            const auto root_handle=before_session.domain_session_root_handle;
            const auto root=std::find_if(q.sessions.sessions.begin(),q.sessions.sessions.end(),[&](const auto &candidate){
              return candidate.handle==root_handle && candidate.kind==before_session.kind && !candidate.domain_session_root_handle;
            });
            if(root_handle && root==q.sessions.sessions.end())throw Error("IPC_SESSION_ROOT","ipc",handle,"clone sem root para guarda host");
            const auto root_domain=root_handle?root->domain_root_id:before_session.domain_root_id;
            const auto request=decode_cmif(packet,root_domain,q.sessions.application_launch || fsp_session,true,fsp_session);
            // O dispatcher confirma o objeto FileStorage, a lease RW e o pedido.
            const bool fsp_read=fsp_session && request.type==6 && !request.domain_close &&
              request.command==0 && request.arguments.size()==16 && !request.send_pid &&
              request.buffer_descriptors==1 && request.receive_buffers.size()==1 && !request.auto_receive_buffers;
            if(fsp_read) {
              const auto &out=request.receive_buffers.front();
              const HostRetryRange exact{out.address,word(request.arguments.data()+8)};
              if(exact.valid() && exact.size<=out.size)fsp_read_output=exact;
            }
            if(!fsp_session || fsp_read) {
              const auto fixed=q.fixed_wait_ranges();
              ipc_wait_ranges.assign(fixed.begin(),fixed.end());
              for(const auto *views:{&request.send_buffers,&request.receive_buffers,&request.pointer_inputs})
                for(const auto &view:*views)if(view.size)ipc_wait_ranges.push_back({view.address,view.size});
            }
          }catch(const Error &){ipc_wait_ranges.clear();fsp_read_output.reset();}
          const auto snapshot_vi=[&](bool output){
            if(!vi_session)return;
            try {
              const auto request=decode_cmif(packet,0,false,true);
              for(const auto &view:output?request.receive_buffers:request.send_buffers) {
                const auto cap=std::min<uint64_t>(view.size,1024);
                if(cap<16 || (!output && view.size>cap))continue;
                const auto region=query_process_memory(*q.layout,q.layout->owner,view.address);
                if(!(region.permission&1) || cap>region.size || view.address-region.base>region.size-cap)continue;
                const auto *data=view.address>=stack_base && view.address-stack_base<=q.arena->length-cap ?
                  q.arena->base+view.address-stack_base:q.space->resolve(view.address,cap);
                uint64_t length=cap;
                if(output) {
                  std::array<uint32_t,4> header{};memcpy(header.data(),data,sizeof(header));
                  length=std::max(uint64_t(header[1])+header[0],uint64_t(header[3])+header[2]);
                  if(length<16 || length>cap)continue;
                }
                q.vi_buffers.push_back({q.packets.size()-1,output,hexbytes(data,length)});
              }
            }catch(const Error &) {}
          };
          snapshot_vi(false);
          std::vector<uint32_t> last_guard_peers,last_guard_admissions;
          const auto cooperative_output_guard=[&](std::span<const HostRetryRange> output,
                                                   const std::function<void()> &publish,auto &&reject_guard){
            last_guard_peers.clear();last_guard_admissions.clear();
            if(q.host_stop_origin.snapshot() || output.empty())return false;
            const auto active_disjoint=[&](const HostRetryBoundary &boundary){
              return !boundary.active() || std::all_of(output.begin(),output.end(),[&](const auto &entry){
                return boundary.permits_alias(entry.address,entry.address,entry.size);
              });
            };
            std::vector<uint32_t> peers;
            for(const auto &run:q.runs) {
              if(run->stop || !active_disjoint(run->object_wait_boundary) || !active_disjoint(run->alias_retry_boundary))
                return reject_guard("PEER_BOUNDARY",run->thread->handle,0);
              if(run->thread->state==WorkerState::Exited || run->timed_kernel_boundary ||
                 run->object_wait_boundary.active() || run->alias_retry_boundary.active())continue;
              if(run->process_admission.blocks_guest(serial,q.process_mutex)) {
                last_guard_admissions.push_back(run->thread->handle);
                continue;
              }
              peers.push_back(run->thread->handle);
            }
            last_guard_peers=peers;
            ParkedWorkersFailure failure;
            if(!q.sync->with_parked_workers(peers,output,publish,&failure))
              return reject_guard(parked_workers_reason_name(failure.reason),failure.handle,failure.address);
            return true;
          };
          unsigned nv_guard_rejections=0,fsp_guard_rejections=0;
          const StorageCommitRangesGuard nv_ranges_guard=[&](std::span<const HostRetryRange> output,
                                                             const std::function<void()> &publish){
            const auto reject_guard=[&](const char *reason,uint32_t peer=0,uint64_t word=0){
              if(nv_guard_rejections++<3)
                std::fprintf(stderr,"NCE_MAIN_GPU_GUARD_REJECT reason=%s peer=%x word=%" PRIx64 " ranges=%zu\n",
                             reason,peer,word,output.size());
              return false;
            };
            if(q.gpu_submission.owner()!=q.thread.handle)return false;
            for(const auto &entry:output)
              for(const auto &range:nv_retry_ranges)
                if(!entry.disjoint(range))return reject_guard("IPC_RANGE_OVERLAP",0,range.address);
            return cooperative_output_guard(output,publish,reject_guard);
          };
          const auto storage_guard=[&](uint64_t address,size_t size,const std::function<void()> &publish){
            if(nv_kickoff) {
              const HostRetryRange output{address,size};
              return nv_ranges_guard(std::span(&output,1),publish);
            }
            if(fsp_read_output && address==fsp_read_output->address && size==fsp_read_output->size) {
              const auto reject_guard=[&](const char *reason,uint32_t peer,uint64_t word){
                if(fsp_guard_rejections++<3)
                  std::fprintf(stderr,"FSP_MAIN_GUARD_REJECT reason=%s peer=%x word=%" PRIx64 " address=%" PRIx64 " size=%zu\n",
                               reason,peer,word,address,size);
                return false;
              };
              const auto committed=cooperative_output_guard(std::span(&*fsp_read_output,1),publish,reject_guard);
              if(committed && (q.fsp_main_storage_commits++==0 || fsp_guard_rejections))
                std::fprintf(stderr,"FSP_MAIN_STORAGE_COMMIT address=%" PRIx64 " size=%zu admitted=%zu parked=%zu\n",
                             address,size,last_guard_admissions.size(),last_guard_peers.size());
              return committed;
            }
            std::vector<uint32_t> workers;
            last_guard_peers.clear();last_guard_admissions.clear();
            // Só o nome de OpenAudioOut e a lista de tags na arena da main.
            const bool audio_name_commit=audio_open && size==0x100 && address>=stack_base &&
              size<=q.arena->length && address-stack_base<=q.arena->length-size;
            const bool audio_release_commit=audio_release_output && address==audio_release_output->address &&
              size==audio_release_output->size;
            const bool audio_stack_commit=audio_name_commit || audio_release_commit;
            for(const auto &run:q.runs) {
              if(run->stop)return false;
              // A espera temporizada só volta ao guest depois deste lock.
              // Ela não usa um word do heap nem um alias guest ao completar.
              // Um callback guest já entrou no host e está aguardando ESTE
              // mutex; não pode executar guest enquanto serial o detém.
              // O callback não pode retomar guest até o fim da publicação.
              if(audio_stack_commit && run->process_admission.blocks_guest(serial,q.process_mutex)) {
                last_guard_admissions.push_back(run->thread->handle);
                continue;
              }
              const bool parked=run->object_wait_boundary.permits_alias(address,address,size) ||
                (audio_name_commit && run->object_wait_boundary.active() && !run->storage_ipc_boundary);
              if(!run->timed_kernel_boundary && !parked &&
                 run->thread->state!=WorkerState::Exited)workers.push_back(run->thread->handle);
            }
            if(audio_stack_commit)last_guard_peers=workers;
            const HostRetryRange output{address,size};
            const auto committed=audio_release_commit?
              q.sync->with_parked_workers(workers,std::span(&output,1),publish):
              q.sync->with_parked_workers(workers,address,address,size,publish);
            if(committed && audio_stack_commit && (audio_name_commit || q.audio_release_stack_commits++==0))
              std::fprintf(stderr,"AUDOUT_%s_COMMIT address=%llx size=%zu admitted=%zu parked=%zu\n",
                audio_name_commit?"NAME":"RELEASE_STACK",static_cast<unsigned long long>(address),
                size,last_guard_admissions.size(),workers.size());
            return committed;
          };
          q.sessions.last_storage_read={};
          auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(500);
          const auto gate_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(30);
          const auto transact=[&]{
            const auto dispatch=[&]{
              if(!nv_kickoff)return transact_ipc(q.sessions,q.layout->owner,handle,buf,&serial,storage_guard);
              if(q.gpu_submission.owner()) {
                if(ipc_wait_ranges.empty() || !q.main_wait_boundary.active())
                  throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",site.pc,"GPU gate wait without IPC boundary");
                if(!q.gpu_submission.wait_available(serial,q.thread.handle,gate_deadline,
                      [&]{return bool(q.host_stop_origin.snapshot());}))
                  throw Error("NVDRV_DRAW_GATE_TIMEOUT","nvdrv",site.pc,"GPU submission gate busy or stopped");
                if(!std::equal(packet.begin(),packet.end(),buf.begin()))
                  throw Error("NVDRV_DRAW_STALE","nvdrv",site.pc,"main IPC changed during GPU gate wait");
                deadline=std::min(gate_deadline,std::chrono::steady_clock::now()+std::chrono::milliseconds(500));
              }
              HostGpuSubmissionGate::Lease lease(q.gpu_submission,serial,q.thread.handle);
              if(!lease)throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",site.pc,"another GPU submission owns replay");
              return transact_ipc(q.sessions,q.layout->owner,handle,buf,&serial,storage_guard,nv_ranges_guard,
                                  GpuCommitRendezvous{q.alias_rendezvous,q.thread.handle});
            };
            // ipc.cpp solta serial apenas para Read privado e replay Vulkan privado.
            // A publicação continua sob o lock e as guardas/revalidações originais.
            if((nv_kickoff || fsp_session) && !ipc_wait_ranges.empty())
              return q.main_wait_boundary.during(serial,ipc_wait_ranges,dispatch);
            return dispatch();
          };
          uint32_t transport;
          const auto alias_waiting=[&]{return std::any_of(q.runs.begin(),q.runs.end(),[](const auto &run){
            return run->alias_retry_boundary.active();
          });};
          const auto pause_nv=[&]{
            q.main_nv_retry_boundary.pause(serial,nv_retry_ranges,[]{std::this_thread::sleep_for(std::chrono::milliseconds(1));});
            if(!std::equal(packet.begin(),packet.end(),buf.begin()))
              throw Error("NVDRV_DRAW_STALE","nvdrv",site.pc,"IPC alterado durante pausa host");
          };
          for(;;) {
            if(const auto stop=q.host_stop_origin.snapshot();stop){q.blocker=host_stop_name(stop.reason);q.blocker_svc=site.id;e.stop_checkpoint();return true;}
            // Dar chance ao MapMemory já pendente ANTES de reconstruir o
            // candidato NVDRV. Nenhum ponteiro do journal sobrevive à pausa.
            if(nv_kickoff && !q.capture_reached && std::chrono::steady_clock::now()<deadline && alias_waiting()) {
              pause_nv();
              continue;
            }
            try {transport=transact();break;}
            catch(const Error &err) {
              if(err.code=="VI_BUFFER_BUSY") {
                const auto slot=err.offset;
                const auto now=std::chrono::steady_clock::now();
                if(now>=deadline || !q.sessions.vi_layer || slot>=q.sessions.vi_layer->slots.size())throw;
                const auto available=[&] {
                  const auto &layer=q.sessions.vi_layer;
                  return !layer || layer->slots[slot].state==ViSlotState::Free;
                };
                const auto timeout=std::chrono::duration_cast<std::chrono::nanoseconds>(deadline-now).count();
                const auto waited=q.main_wait_boundary.during(serial,ipc_wait_ranges,[&]{return q.sync->wait_applet_message(serial,available,timeout);});
                if(waited.host_stop){const auto stop=q.host_stop_origin.snapshot();q.blocker=stop?host_stop_name(stop.reason):"PROCESS_SYNC_HOST_STOP";q.blocker_svc=site.id;e.stop_checkpoint();return true;}
                if(waited.result)throw;
                if(!std::equal(packet.begin(),packet.end(),buf.begin()))throw Error("VI_IPC_STALE","vi",site.pc,"IPC alterado durante espera host");
                continue; // Novo preflight com a lease e o estado atual da layer.
              }
              if((err.code!="FSP_STORAGE_CONCURRENCY" && err.code!="AUDOUT_BUFFER_CONCURRENCY" && err.code!="AUDREN_BUFFER_CONCURRENCY" && err.code!="VI_BUFFER_CONCURRENCY" &&
                  err.code!="NVDRV_DRAW_CONCURRENCY" && err.code!="HID_BUFFER_CONCURRENCY" && err.code!="APPLET_STORAGE_CONCURRENCY" && err.code!="APPLET_COPYRIGHT_CONCURRENCY") || std::chrono::steady_clock::now()>=deadline) {
                if((audio_open || audio_release_output) && err.code=="AUDOUT_BUFFER_CONCURRENCY")
                  for(const auto &run:q.runs)
                    std::fprintf(stderr,"AUDOUT_RETRY_PEER handle=%x state=%u stop=%u timed=%u storage=%u object=%u alias_retry=%u admission=%u last_pc=%llx guard_peer=%u guard_admission=%u\n",
                      unsigned(run->thread->handle),unsigned(run->thread->state.load()),unsigned(run->stop.load()),
                      unsigned(run->timed_kernel_boundary.load()),unsigned(run->storage_ipc_boundary),unsigned(run->object_wait_boundary.active()),
                      unsigned(run->alias_retry_boundary.active()),unsigned(run->process_admission.waiting()),
                      static_cast<unsigned long long>(run->process_admission.last_site()),
                      unsigned(std::find(last_guard_peers.begin(),last_guard_peers.end(),run->thread->handle)!=last_guard_peers.end()),
                      unsigned(std::find(last_guard_admissions.begin(),last_guard_admissions.end(),run->thread->handle)!=last_guard_admissions.end()));
                if(nv_kickoff && err.code=="NVDRV_DRAW_CONCURRENCY")
                  for(const auto &run:q.runs)
                    std::fprintf(stderr,"NVDRV_RETRY_PEER handle=%x state=%u stop=%u timed=%u storage=%u object=%u alias_retry=%u admission=%u last_admission_pc=%llx last_guard_peer=%u last_guard_admission=%u\n",
                                 unsigned(run->thread->handle),unsigned(run->thread->state.load()),unsigned(run->stop.load()),
                                 unsigned(run->timed_kernel_boundary.load()),unsigned(run->storage_ipc_boundary),
                                 unsigned(run->object_wait_boundary.active()),unsigned(run->alias_retry_boundary.active()),
                                 unsigned(run->process_admission.waiting()),static_cast<unsigned long long>(run->process_admission.last_site()),
                                 unsigned(std::find(last_guard_peers.begin(),last_guard_peers.end(),run->thread->handle)!=last_guard_peers.end()),
                                 unsigned(std::find(last_guard_admissions.begin(),last_guard_admissions.end(),run->thread->handle)!=last_guard_admissions.end()));
                throw;
              }
              // A reexecução precisa validar a exclusão no próprio commit.
              if(nv_kickoff && err.code=="NVDRV_DRAW_CONCURRENCY" && !q.capture_reached)pause_nv();
              else {
                q.main_wait_boundary.pause(serial,ipc_wait_ranges,[]{std::this_thread::sleep_for(std::chrono::milliseconds(1));});
                if(fsp_read_output && !std::equal(packet.begin(),packet.end(),buf.begin()))
                  throw Error("FSP_STORAGE_STALE","fsp-srv",site.pc,"IPC alterado durante pausa host");
                if((audio_open || audio_release_output) && !std::equal(packet.begin(),packet.end(),buf.begin()))
                  throw Error("AUDOUT_OPEN_STALE","audout:u",site.pc,"IPC alterado durante pausa host");
              }
            }
          }
          q.selected_controller_pops.store(q.sessions.live_controller_pop_count,std::memory_order_relaxed);
          if(am_session || audio_session || fence_epoch!=q.sessions.nv_fence_epoch || notify_epoch!=q.sessions.nv_notify_epoch)q.sync->notify_applet_message();
          if(fence_epoch!=q.sessions.nv_fence_epoch)std::fprintf(stderr,"NV_FENCE_CHANGE worker=%x epoch=%llu\n",q.thread.handle,(unsigned long long)q.sessions.nv_fence_epoch);
          if(!transport)snapshot_vi(true);
          if(!q.sessions.last_storage_read.sha256.empty())
            q.storage_reads.emplace_back(q.packets.size()-1,q.sessions.last_storage_read);
          std::string path;
          std::vector<std::string> mapped_outputs;
          if(nv_session && !transport) {
            // Snapshot dos bytes publicados, somente no runner de evidência.
            const auto request=decode_cmif(packet,0,false,true);
            if(request.command==0 && request.type==6 && request.send_buffers.size()==1) {
              const auto &name=request.send_buffers.front();
              const auto *data=name.address>=stack_base && name.size<=q.arena->length &&
                  name.address-stack_base<=q.arena->length-name.size?q.arena->base+name.address-stack_base:
                  static_cast<const uint8_t*>(q.space->resolve(name.address,name.size));
              auto text=reinterpret_cast<const char*>(data);
              path.assign(text,text+name.size);
            }
            uint32_t ioctl=0;
            if(request.command==11 && request.arguments.size()==8)memcpy(&ioctl,request.arguments.data()+4,4);
            if(request.type==6 && ioctl==0xc018481b && !word(buf.data()+32)) {
              const auto &done=q.sessions.last_gpu_completion;
              Scan::GpuRetirement retirement{q.packets.size()-1,done,{}};
              for(const auto &effect:done.effects) {
                uint32_t value;
                memcpy(&value,q.space->resolve(effect.cpu_va,4),4);
                retirement.final_values.push_back(value);
                uint64_t observed=0;
                if(effect.width==16)memcpy(&observed,q.space->resolve(effect.cpu_va+8,8),8);
                retirement.final_timestamps.push_back(observed);
              }
              for(const auto &copy:done.dma_copies) {
                const auto count=size_t(copy.destination_span);
                const auto *bytes=static_cast<const uint8_t*>(q.space->resolve(copy.destination_cpu,count));
                retirement.dma_hashes.push_back(sha256_bytes({bytes,bytes+count}));
              }
              for(const auto &clear:done.color_clears) {
                const auto *bytes=static_cast<const uint8_t*>(q.space->resolve(clear.cpu_va,clear.span));
                retirement.color_clear_hashes.push_back(sha256_bytes({bytes,bytes+clear.span}));
                retirement.final_color_samples.push_back(word(bytes+clear.sample_offset));
              }
              for(const auto &draw:done.draws) {
                const auto *bytes=static_cast<const uint8_t*>(q.space->resolve(draw.cpu_va,draw.span));
                retirement.draw_hashes.push_back(sha256_bytes({bytes,bytes+draw.span}));
              }
              for(const auto &z:done.depth_writes) {
                const auto *bytes=static_cast<const uint8_t*>(q.space->resolve(z.cpu_va,z.span));
                retirement.depth_hashes.push_back(sha256_bytes({bytes,bytes+z.span}));
              }
              for(const auto &view:done.committed_color_views) {
                const auto *bytes=static_cast<const uint8_t*>(q.space->resolve(view.cpu_va,view.span));
                retirement.committed_color_hashes.push_back(sha256_bytes({bytes,bytes+view.span}));
              }
              q.gpu_retirements.push_back(std::move(retirement));
            }
            if(request.type==6 && (request.command==1 || request.command==11 || request.command==12) && !word(buf.data()+32)){
              for(const auto &out:request.receive_buffers)if(out.size && out.size<=0xb0){
                if(out.address>=stack_base && out.size<=q.arena->length && out.address-stack_base<=q.arena->length-out.size)
                  mapped_outputs.push_back(hexbytes(q.arena->base+out.address-stack_base,out.size));
                else mapped_outputs.push_back(hexbytes(q.space->resolve(out.address,out.size),out.size));
              }
            }
          }
          q.ipc_nv_paths.push_back(std::move(path));q.ipc_nv_outputs.push_back(std::move(mapped_outputs));

          if(driver_before && q.sessions.resolve(q.layout->owner,handle).nv_transfer)
            q.nv_init_replied=true;
          expect(std::equal(tail.begin(),tail.end(),protected_before.begin()),"IPC não altera TLR100–1FF");
          std::array<uint8_t,256> response{};std::copy(buf.begin(),buf.end(),response.begin());q.packet_responses.push_back(response);q.ipc_results.push_back(transport);
          apply_ipc_svc_reply(v,site,transport);return true;
        }catch(const Error &err){
          if(const auto stop=q.host_stop_origin.snapshot();stop){q.blocker=host_stop_name(stop.reason);q.blocker_svc=site.id;e.stop_checkpoint();return true;}
          if(err.code=="NVDRV_DEVICE_BACKEND")q.blocked_device=err.module;
          if(err.code=="NVDRV_PUSHBUFFER_BACKEND" || err.code=="NVDRV_FALCON_BACKEND" ||
             err.code=="NVDRV_SUBMIT_GPU_VA" || err.code.starts_with("NVDRV_DRAW_"))q.gpu_submission_detail=err.what();
          if(err.module=="hid" || err.code.starts_with("HID_"))
            std::fprintf(stderr,"HID_REQUEST_BLOCKED handle=%x pc=%llx request=%s\n",unsigned(v.x[0]),
              static_cast<unsigned long long>(site.pc),hexbytes(packet.data(),128).c_str());
          q.blocker=err.code;q.blocker_svc=site.id;std::cerr<<"IPC_BLOCKED "<<err.what()<<'\n';e.stop_checkpoint();return true;
        }
      }
      if(q.cache_mode && site.kind==SiteKind::Svc && site.id==3) {
        const auto result=set_nvmap_cache_mode(q.sessions,q.layout->owner,v,site);
        if(!q.cache_before.pc) {
          q.cache_before=v;q.cache_result=result;
          if(!result)q.cache_attribute=query_process_memory(*q.layout,q.layout->owner,v.x[0]).attribute;
        }
        apply_cache_mode_reply(v,site,result);return true;
      }
      if(q.multipage && site.kind==SiteKind::Svc && site.id==3 && v.x[2]==8 && v.x[3]==8) {
        const auto registered=std::any_of(q.sessions.sessions.begin(),q.sessions.sessions.end(),[&](const auto &session){
          return std::any_of(session.nv_devices.begin(),session.nv_devices.end(),[&](const auto &device){
            return std::any_of(device.maps.begin(),device.maps.end(),[&](const auto &map){
              return map.backing==v.x[0] && map.size==v.x[1];
            });
          });
        });
        if(registered){
          q.blocker="NVDRV_GPU_BACKING_CACHE_MODE";q.blocker_svc=site.id;e.stop_checkpoint();return true;
        }
      }
      std::fprintf(stderr,"MAIN_SDK_BOUNDARY_DETAIL pc=%llx lr=%llx kind=%u svc=%x opcode=%08x x0=%llx x1=%llx x2=%llx x3=%llx\n",(unsigned long long)site.pc,(unsigned long long)v.x[30],unsigned(site.kind),site.id,site.original,(unsigned long long)v.x[0],(unsigned long long)v.x[1],(unsigned long long)v.x[2],(unsigned long long)v.x[3]);
      q.blocker="UNSUPPORTED_SDK_BOUNDARY";q.blocker_svc=site.id;e.stop_checkpoint();return true;
    }
    if(q.enable_heap && q.heap_reply && site.kind==SiteKind::TlsRead) {
      // Os sites foram autenticados pelo NCE de cada imagem. MRS só lê o
      // Context do executor. O guest continua responsável por validar seu acesso.
      expect(e.current_identity()==q.thread.modeled_id && v.tpidrro==q.thread.guest_tlr &&
             tp()==e.host_tls() && x18()==e.host_x18(),"leitura TLS da main");
      return false;
    }
    if(q.sparse && (site.kind!=SiteKind::Svc || site.id!=6)) {
      q.blocker="UNSUPPORTED_RTLD_SERVICE";q.blocker_svc=site.id;e.stop_checkpoint();return true;
    }
    if(q.discover && site.kind==SiteKind::Checkpoint && site.pc==b+0x538) {
      const Module *candidate=nullptr;uint64_t guest=0;
      for(size_t i=0;i<q.space->modules().size();++i)if(q.space->plan()[i].guest_base==v.x[21]){candidate=&q.space->modules()[i];guest=v.x[21];}
      if(!candidate || v.x[23]!=guest+candidate->mod0 || candidate->read(candidate->mod0,4)!=std::vector<uint8_t>{'M','O','D','0'} ||
          v.x[0]!=guest+candidate->mod0_bss_begin || v.x[2]!=candidate->mod0_bss_end-candidate->mod0_bss_begin || v.x[1])
        throw Error("RTLD_MODULE_METADATA","rtld",site.pc-b,"metadados não derivam do módulo autenticado");
      if(v.x[2] <= (64ull<<20))
        throw Error("RTLD_UNEXPECTED_BSS","rtld",site.pc-b,"checkpoint só admite dependência real de BSS massiva");
      q.candidate=guest;q.bss_begin=v.x[0];q.bss_size=v.x[2];
      e.stop_checkpoint();return true;
    }
    if(site.kind!=SiteKind::Svc || site.id!=6 || site.pc!=b+0x16e8 || site.original!=0xd40000c1)
      throw Error("RTLD_UNEXPECTED_BOUNDARY","rtld",site.pc-b,"operação original sem suporte");
    if(!q.discover){expect(v.x[2]==0,"primeiro QueryMemory");e.stop_checkpoint();return true;}
    if(q.sparse && q.zero_done && !q.main_constructed) {
      size_t i=0;while(q.space->modules().at(i).name!="main")++i;
      auto main_base=q.space->plan()[i].guest_base,obj=main_base+0x23e5000,head=b+0x3290;
      const auto &module=q.space->modules()[i];auto bytes=static_cast<const uint8_t*>(q.space->image(i)->at(0x23e5000,208));
      int32_t dynamic_rel=0;auto rel=module.read(module.mod0+4,4);memcpy(&dynamic_rel,rel.data(),4);
      if(word(bytes+0x20)!=main_base || word(bytes+0x28)!=main_base+module.mod0+dynamic_rel ||
          word(bytes)!=b+0x32b0 || word(bytes+8)!=head ||
          word(q.space->resolve(head,8))!=obj || word(q.space->resolve(head+8,8))!=b+0x32b0 ||
          word(q.space->resolve(b+0x32b8,8))!=obj)
        throw Error("MAIN_MODULE_OBJECT","rtld",site.pc-b,"construção/lista original divergente");
      // A nova QueryMemory só é alcançada depois dos RETs 9A0/900 e inserção da lista.
      q.main_constructed=true;q.main_context=v;
      memcpy(q.main_snapshot.data(),bytes,208);memcpy(q.main_arena.data(),q.arena->base+q.arena->length-65536,65536);
    }
    if(q.requests.size()>=128)throw Error("RTLD_ENUMERATION_BUDGET","rtld",site.pc-b,"enumeração não termina");
    if(!q.replies.empty()) {
      const auto &mi=q.replies.back().memory_info;
      auto next=word(mi.data())+word(mi.data()+8);
      if(!next || v.x[2]!=next)throw Error("RTLD_ENUMERATION_PROGRESS","rtld",site.pc-b,"scan não segue o intervalo anterior");
    }
    GuestWriteView dest{q.layout->owner,reinterpret_cast<uintptr_t>(q.arena->base),
                        std::span<uint8_t>(q.arena->base,q.arena->length)};
    auto before=v;auto reply=prepare_query_memory(*q.layout,q.layout->owner,dest,v,site);
    if(v.x[31]<dest.base || v.x[31]-dest.base>q.arena->length-8)throw Error("RTLD_FRAME","rtld",site.pc-b,"PageInfo salvo fora do frame");
    auto pi=word(q.arena->base+(v.x[31]-dest.base));
    if(pi<dest.base || pi-dest.base>q.arena->length-4)throw Error("RTLD_FRAME","rtld",site.pc-b,"destino PageInfo inválido");
    uint32_t page_before=0;memcpy(&page_before,q.arena->base+(pi-dest.base),4);
    q.requests.push_back(v);q.replies.push_back(reply);q.page_destinations.push_back(pi);
    commit_query_memory(*q.layout,q.layout->owner,reply,dest);
    expect(!memcmp(q.arena->base+(pi-dest.base),&page_before,4),"HLE não escreve PageInfo");
    apply_query_reply(v,site,reply);verify_query_resume(before,v,site,reply);
    return true;
  };
  if(applet) {
    const auto &symbols=space.modules()[sdk_index].symbols;
    auto symbol=std::find_if(symbols.begin(),symbols.end(),[](const auto &s){return s.name=="_ZN2nn2am22g_AppletResourceUserIdE";});
    expect(symbol!=symbols.end() && symbol->value==0xc46300 && symbol->size==8 && symbol->type==1 && symbol->section,"global ARUID autenticado");
    expect(word(space.image(sdk_index)->at(symbol->value,8))==0,"ARUID guest inicialmente zero, sem store host");
  }
  // Lifetime local to this foreground boot, never detached. File reads outside
  // process_mutex; publication and event notification under the same mutex as IPC.
  if(scan.sessions.controller_live_input && native_workers && foreground_launch && scan.sync) {
    const char *test_pad_path=std::getenv("NS4_TEST_LIVE_PAD_PATH");
    const std::string pad_path=test_pad_path?test_pad_path:"/data/local/tmp/ns4-live-pad/state";
    scan.live_pad_thread=std::thread([&scan,pad_path]{
      while(!scan.live_pad_stop.load()) {
        if(android_game && android_game->stop.load(std::memory_order_relaxed)) {
          scan.request_host_stop(HostStopReason::AppRequested);
          return;
        }
        const auto sample=android_game?android_game->pad():read_live_pad_file(pad_path.c_str());
        {
          std::unique_lock lock(scan.process_mutex,std::try_to_lock);
          if(lock.owns_lock() && scan.sessions.update_live_pad(sample))scan.sync->notify_applet_message();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(16));
      }
    });
  }
  RunStatus status=RunStatus::Error;
  struct CaptureTimer {
    std::mutex mutex;
    std::condition_variable cv;
    std::thread task;
    bool cancelled=false;
    void cancel(){
      if(!task.joinable())return;
      {std::lock_guard lock(mutex);cancelled=true;}
      cv.notify_one();
      task.join();
    }
    ~CaptureTimer(){cancel();}
  } capture,stop_watchdog,progress_sampler;
  if(const char *value=std::getenv("NS4_CAPTURE_SECONDS");value && native_workers && foreground_launch) {
    char *end=nullptr;
    const auto seconds=std::strtoul(value,&end,10);
    const unsigned capture_limit=scan.sessions.gpu_single_pass?3600:1800;
    expect(end!=value && !*end && seconds>0 && seconds<=capture_limit,"prazo explícito de captura host");
    scan.capture_armed=true;
    if(std::getenv("NS4_SAMPLE_PROGRESS")) {
      enable_execution_sampling();
      for(size_t j=0;j<space.modules().size();++j){
        const auto &m=space.modules()[j];const auto base=space.plan()[j].guest_base;
        const auto &text=m.segments[0];
        std::fprintf(stderr,"NCE_SAMPLE_MODULE name=%s base=%llx text_start=%llx text_end=%llx\n",m.name.c_str(),
          static_cast<unsigned long long>(base),static_cast<unsigned long long>(base+text.offset),static_cast<unsigned long long>(base+text.offset+text.bytes.size()));
      }
      std::fprintf(stderr,"NCE_SAMPLE_BIND id=%llx handle=%x\n",static_cast<unsigned long long>(scan.thread.modeled_id),unsigned(scan.thread.handle));
      progress_sampler.task=std::thread([&]{
        std::unique_lock lock(progress_sampler.mutex);
        uint64_t previous=UINT64_MAX,previous_vi=UINT64_MAX;unsigned stalled=0,visual_stalled=0,bursts=0,pre_pop_bursts=0;
        while(!progress_sampler.cv.wait_for(lock,std::chrono::seconds(5),[&]{return progress_sampler.cancelled;})) {
          const auto completed=scan.main_callback_completed.load(std::memory_order_relaxed);
          const auto entered=scan.main_callback_entered.load(std::memory_order_relaxed);
          const auto polls=scan.render_polls.load(std::memory_order_relaxed);
          const auto material=completed>=polls?completed-polls:0;
          stalled=material==previous?stalled+1:0;previous=material;
          const auto vi=latest_observed_vi.load(std::memory_order_relaxed);
          const auto pops=scan.selected_controller_pops.load(std::memory_order_relaxed);
          visual_stalled=pops && vi==previous_vi?visual_stalled+1:0;previous_vi=vi;
          std::fprintf(stderr,"NCE_PROGRESS main_entered=%llu main_completed=%llu main_mutex_wait=%u last_callback=%llx stalled_intervals=%u vi=%llu controller_pops=%llu visual_stalled=%u render_polls=%llu\n",
            static_cast<unsigned long long>(entered),static_cast<unsigned long long>(completed),unsigned(scan.main_process_admission.waiting()),
            static_cast<unsigned long long>(scan.main_process_admission.last_site()),stalled,
            static_cast<unsigned long long>(vi),static_cast<unsigned long long>(pops),visual_stalled,(unsigned long long)polls);
          // At most six bursts during no-progress periods. Never keep the IPC
          // mutex or read live vectors/contexts from this observer thread.
          if((stalled>=2 || visual_stalled>=2) && bursts<6 && (pops || pre_pop_bursts<2)){
            ++bursts;if(!pops)++pre_pop_bursts;
            if(const auto waits=scan.sync->try_observe_waiters()){
              std::fprintf(stderr,"NCE_WAIT_SNAPSHOT burst=%u count=%zu\n",bursts,waits->size());
              for(const auto &w:*waits)std::fprintf(stderr,"NCE_WAIT_SAMPLE burst=%u caller=%x owner=%x tag=%x address=%llx key=%llx priority=%d wake=%u stop=%u infinite=%u unsignaled=%u refresh=%u\n",bursts,w.caller,w.owner,w.tag,static_cast<unsigned long long>(w.address),static_cast<unsigned long long>(w.key),w.priority,unsigned(w.wake),unsigned(w.stop),unsigned(w.infinite),unsigned(w.unsignaled),unsigned(w.refresh));
            }else std::fprintf(stderr,"NCE_WAIT_SNAPSHOT burst=%u busy=1\n",bursts);
            {std::unique_lock serial(scan.process_mutex,std::try_to_lock);
             if(serial.owns_lock())scan.render_snapshot(bursts);
             else if(scan.render_trace)std::fprintf(stderr,"NCE_RENDER_SNAPSHOT burst=%u busy=1\n",bursts);}
            sample_active_executions();
          }
        }
      });
    }
    std::fprintf(stderr,"NCE_CAPTURE_POLICY seconds=%lu worker_budget=%s\n",seconds,
      scan.multipage?"wall-clock":"historical");
    capture.task=std::thread([&,seconds]{
      std::unique_lock lock(capture.mutex);
      if(capture.cv.wait_for(lock,std::chrono::seconds(seconds),[&]{return capture.cancelled;}))return;
      lock.unlock();
      if(std::getenv("NS4_SAMPLE_PROGRESS"))sample_active_executions();
      scan.request_host_stop(HostStopReason::CaptureDeadline);
    });
    // Se a main permanece em guest sem callback, não forçar unwind/munmap.
    // Produzir evidência parcial e terminar o processo inteiro após prazo de stop.
    stop_watchdog.task=std::thread([&]{
      std::unique_lock lock(stop_watchdog.mutex);
      while(!stop_watchdog.cancelled && !scan.host_stop_origin.snapshot())
        stop_watchdog.cv.wait_for(lock,std::chrono::milliseconds(20));
      if(stop_watchdog.cancelled || stop_watchdog.cv.wait_for(lock,std::chrono::seconds(10),[&]{return stop_watchdog.cancelled;}))return;
      const auto stop=scan.host_stop_origin.snapshot();
      std::fprintf(stderr,"NCE_HOST_STOP_NO_QUIESCENCE reason=%s worker=%x main_last_callback=%llx\n",host_stop_name(stop.reason),unsigned(stop.worker),static_cast<unsigned long long>(scan.main_process_admission.last_site()));
      _exit(125); // Não constitui guest exit, nem restauração de contexto.
    });
  }
#ifdef NS4_ANDROID_GAME
  if(android_game)std::fprintf(stderr,"ANDROID_GAME_RTLD_ENTER_REQUEST base=%" PRIx64 "\n",base);
#endif
  try {status=native_workers?engine.execute_at(c,*image,0,handler,&scan,scan.thread.modeled_id):engine.execute(c,0,handler,&scan);}catch(const Error &err) {
    if(!sparse || !scan.zero_done || (err.code!="GUEST_FAULT" && err.code!="NATIVE_GUEST_FAULT" && err.code!="UNSUPPORTED_SYSREG" && err.code!="UNSUPPORTED_SVC" && err.code!="MISSING_IMPORT"))throw;
    scan.blocker=err.code;
    std::cerr<<"RTLD_BLOCKED "<<err.what()<<'\n';
  }
  progress_sampler.cancel();
  capture.cancel();
  stop_watchdog.cancel();
  const auto stop_origin=scan.host_stop_origin.snapshot(); // Antes do teardown.
  if(stop_origin && (scan.blocker=="PROCESS_SYNC_HOST_STOP" || scan.blocker=="PROCESS_KEY_HOST_STOP"))
    scan.blocker=host_stop_name(stop_origin.reason);
  if(native_workers)std::cerr<<"MAIN_NATIVE_STOP pc="<<std::hex<<c.pc<<" blocker="<<scan.blocker<<std::dec<<'\n';
  scan.close_launches();
  if(!stop_origin && !scan.capture_reached)
    for(auto &run:scan.runs){std::unique_lock lock(run->mutex);run->cv.wait_for(lock,std::chrono::seconds(1),[&]{return run->blocked;});}
  scan.quiesce();
  if(!sparse)expect(status==RunStatus::Checkpoint && engine.dispatch_count()==(discover?scan.replies.size()+1:1),"parada original e dispatches exatos");
  if(sparse)expect(scan.zero_done && !scan.blocker.empty(),"fast-path e dependência seguinte reais");
  expect(tp()==hosttp && x18()==hostx18 && host_fp()==fp,"host restaurado após rtld");
  expect(word(image->at(0x31a8,8))==base+0x4000,"RELATIVE executada pelo rtld original");
  engine.restore_checkpoints();
  std::string data_capture;
  if(discover) {
    auto split=m.header_zero_fill_begin;
    expect(split>=0x3000 && split<0x4000 && m.header_zero_fill_end>=0x4000,"limites data/BSS rtld");
    data_capture=hexbytes(image->at(0x3000,split-0x3000),split-0x3000)+
                 hexbytes(image->at(split,0x4000-split),0x4000-split);
  }
  std::cout<<"{\"module_objects\":[";
  if(sparse)for(size_t j=0;j<space.modules().size();++j) {
    if(j)std::cout<<',';
    const auto &module=space.modules()[j];
    auto raw=module.read(module.mod0+24,4);int32_t rel=0;memcpy(&rel,raw.data(),4);auto off=module.mod0+rel;
    std::cout<<"{\"name\":"<<q(module.name)<<",\"base\":"<<space.plan()[j].guest_base<<",\"object\":"<<space.plan()[j].guest_base+off
             <<",\"bytes\":"<<q(hexbytes(space.image(j)->at(off,208),208))<<'}';
  }
  std::cout<<"],\"status\":"<<q(sparse ? "CONTINUOUS_RTLD_ZERO_PROGRESS" : discover ? "PARTIAL_RTLD_ENUMERATION_PROGRESS":"PARTIAL_ORIGINAL_RTLD_EXECUTION")
           <<",\"stage\":"<<q(native_workers ? "rtld-native" : workers ? "rtld-thread" : aliases ? "rtld-alias" : applet ? "rtld-applet" : resources ? "rtld-resources" : ipc ? "rtld-sm" : sdk ? "rtld-sdk" : sparse ? "rtld-sparse" : discover ? "rtld-discover":"rtld-entry")<<",\"base\":"<<base
           <<",\"stack\":"<<reinterpret_cast<uintptr_t>(arena.base+arena.length-65536)
           <<",\"stack_mapping_base\":"<<reinterpret_cast<uintptr_t>(arena.base)
           <<",\"stack_mapping_size\":"<<arena.length
           <<",\"stack_snapshot_base\":"<<reinterpret_cast<uintptr_t>(arena.base+arena.length-65536)
           <<",\"stack_initial_sp\":"<<reinterpret_cast<uintptr_t>(arena.base+arena.length-0x8000)
           <<",\"stop_pc\":"<<c.pc
           <<",\"lr\":"<<c.x[30]<<",\"initial_lr\":"<<initial_lr<<",\"start_slot\":"<<word(image->at(0x3170,8))
           <<",\"bootstrap_pointer\":"<<word(image->at(0x31a8,8))<<",\"host_restored\":true,\"response_supplied\":"<<(discover ? "true":"false")
           <<",\"candidate\":"<<scan.candidate<<",\"bss_begin\":"<<scan.bss_begin<<",\"bss_size\":"<<scan.bss_size
           <<",\"zero_fastpath\":"<<(scan.zero_done?"true":"false")<<",\"zero_resident_before\":"<<scan.zero.resident_before<<",\"zero_resident_after\":"<<scan.zero.resident_after
           <<",\"bss_resident_final\":"<<(sparse?main_image->mod0_bss_resident_pages():0)<<",\"blocker\":"<<q(scan.blocker)<<",\"blocker_svc\":"<<scan.blocker_svc
           <<",\"host_stop_origin\":"<<q(host_stop_name(stop_origin.reason))<<",\"host_stop_worker\":"<<stop_origin.worker
           <<",\"continuous_worker_capture\":"<<(scan.capture_armed && scan.multipage?"true":"false")
           <<",\"main_object\":"<<(sparse?q(hexbytes(main_image->at(0x23e5000,0xd0),0xd0)):q(""))
           <<",\"sdk_event_count\":"<<scan.sdk_event_count<<",\"sdk_sites_prepared\":"<<(sdk?"true":"false")<<",\"sdk_events\":[";
  const auto emit_sdk_event=[&](const Scan::SdkEvent &event) {
    const auto &v=event.context;
    if(event.index)std::cout<<',';
    std::cout<<"{\"pc\":"<<v.pc<<",\"lr\":"<<v.x[30]<<",\"sp\":"<<v.x[31]<<",\"kind\":"<<int(event.site.kind)<<",\"id\":"<<event.site.id<<",\"x\":[";
    for(unsigned j=0;j<31;++j){if(j)std::cout<<',';std::cout<<v.x[j];}
    std::cout<<"],\"nzcv\":"<<v.nzcv()<<",\"fpcr\":"<<v.fpcr<<",\"fpsr\":"<<v.fpsr<<",\"tpidr\":"<<v.tpidr<<",\"tpidrro\":"<<v.tpidrro<<",\"v\":[";
    for(unsigned j=0;j<32;++j){if(j)std::cout<<',';std::ostringstream h;h<<std::hex<<std::setfill('0')<<std::setw(16)<<v.v[j].hi<<std::setw(16)<<v.v[j].lo;std::cout<<q(h.str());}std::cout<<"]}";
  };
  for(const auto &event:scan.sdk_trace)
    if(scan.sdk_tail.empty() || event.index<scan.sdk_tail.front().index)emit_sdk_event(event);
  for(const auto &event:scan.sdk_tail)emit_sdk_event(event);
  std::cout<<"],\"stack_aliases\":[";
  for(size_t i=0;i<scan.alias_observations.size();++i){if(i)std::cout<<',';const auto &o=scan.alias_observations[i];std::cout<<"{\"svc\":"<<o.svc<<",\"source\":"<<o.source<<",\"destination\":"<<o.destination<<",\"size\":"<<o.size<<",\"source_can_alias\":"<<(o.can_alias?"true":"false")<<",\"original_hash\":"<<q(o.original_hash)<<",\"destination_hash\":"<<q(o.destination_hash)<<",\"source_host\":"<<q(o.source_host)<<",\"destination_host\":"<<q(o.destination_host)<<",\"neighbors_unchanged\":"<<(o.neighbors?"true":"false")<<",\"states\":[";for(unsigned j=0;j<6;++j){if(j)std::cout<<',';std::cout<<o.states[j];}std::cout<<"],\"stack\":"<<q(hexbytes(o.stack.data(),512));
    std::cout<<",\"post_pc\":"<<o.post_pc<<",\"post_lr\":"<<o.post_lr;
    auto active=std::find_if(space.stack_aliases().begin(),space.stack_aliases().end(),[&](const auto &a){return a.source==o.source && a.destination==o.destination;});
    if(active!=space.stack_aliases().end()){
      auto current=static_cast<const uint8_t*>(space.resolve(o.destination,o.size));bool initial_zero=o.original_hash==sha256_bytes(std::vector<uint8_t>(o.size,0));size_t changed=0;if(initial_zero)for(size_t j=0;j<o.size;++j)changed+=current[j]!=0;
      std::cout<<",\"active_at_frontier\":true,\"final_destination_hash\":"<<q(sha256_bytes(std::vector<uint8_t>(current,current+o.size)))<<",\"changed_bytes_after_original_continuation\":"<<changed<<",\"initial_zero_confirmed\":"<<(initial_zero?"true":"false")<<",\"final_stack_tail64\":"<<q(hexbytes(current+o.size-64,64))<<",\"source_host_at_frontier\":"<<q(alias_host_permissions(o.source))<<",\"destination_guard_host\":["<<q(alias_host_permissions(o.destination-4096))<<','<<q(alias_host_permissions(o.destination+o.size))<<']';
    }else std::cout<<",\"active_at_frontier\":false";
    std::cout<<'}';}
  std::cout<<"],\"alias_post_pc\":"<<scan.alias_post_pc<<",\"alias_post_lr\":"<<scan.alias_post_lr<<",\"worker_thread_argument\":";
  if(aliases && (scan.blocker_svc==8 || scan.create_output)) {
    auto argument=scan.create_output?scan.create_before.x[2]:c.x[2];auto region=query_process_memory(layout,layout.owner,argument);
    expect(region.owner==layout.owner && region.permission==3 && argument>=region.base && region.size>=448 && argument-region.base<=region.size-448,"argumento ThreadType448 proprietário");
    auto object=static_cast<const uint8_t*>(space.resolve(argument,448));uint32_t handle=0;memcpy(&handle,object+0x1b0,4);
    std::cout<<"{\"address\":"<<argument<<",\"bytes\":"<<q(hexbytes(object,448))<<",\"alias_flag\":"<<unsigned(object[0x41])<<",\"original_stack\":"<<word(object+0x48)<<",\"alias_stack\":"<<word(object+0x50)<<",\"stack_size\":"<<word(object+0x58)<<","<<q(scan.workers?"guest_handle_field":"handle_before_result")<<":"<<handle<<","<<q(scan.workers?"guest_id_field":"id_before_result")<<":"<<word(object+0x1b8)<<'}';
  }else std::cout<<"null";
  std::cout<<",\"worker_threads\":[";
  if(scan.workers)for(size_t j=0;j<scan.workers->workers().size();++j){if(j)std::cout<<',';const auto &t=*scan.workers->workers()[j];
    std::cout<<"{\"owner\":"<<t.owner<<",\"generation\":"<<t.generation<<",\"id\":"<<t.id<<",\"handle\":"<<t.handle<<",\"handle_open\":true,\"host_execution_started\":"<<(std::any_of(scan.runs.begin(),scan.runs.end(),[&](const auto &r){return r->thread.get()==&t;})?"true":"false")<<",\"state\":"<<q(t.state==WorkerState::Initialized?"Initialized":t.state==WorkerState::Exited?"Exited":"HostStopped")<<",\"tlr\":"<<t.tlr<<",\"alias_identity\":"<<t.alias_identity<<",\"priority\":"<<t.priority<<",\"core\":"<<t.core<<",\"initial_context_bytes\":"<<q(hexbytes(&t.initial,sizeof(Context)))<<",\"tlr_bytes\":"<<q(hexbytes(tlr->base+(t.tlr-scan.tlr_view.base),512))<<'}';}
  std::cout<<"],\"create_consumed\":"<<(scan.create_consumed?"true":"false")<<",\"create_output\":"<<scan.create_output<<",\"create_stack\":"<<q(scan.create_output?hexbytes(scan.create_stack.data(),512):"");
  std::cout<<",\"start_replied\":"<<(scan.start_replied?"true":"false")<<",\"start_consumed\":"<<(scan.start_consumed?"true":"false")<<",\"after_start_pc\":"<<scan.after_start_pc<<",\"start_stack\":"<<q(hexbytes(scan.start_stack.data(),512))<<",\"native_workers\":[";
  for(size_t i=0;i<scan.runs.size();++i){if(i)std::cout<<',';const auto&r=*scan.runs[i];
    std::cout<<"{\"id\":"<<r.thread->id<<",\"handle\":"<<r.thread->handle<<",\"tlr\":"<<r.thread->tlr
             <<",\"alias_identity\":"<<r.thread->alias_identity<<",\"handle_open\":"<<(r.thread->handle_open?"true":"false")
             <<",\"first_original_executed\":"<<(r.first_executed?"true":"false")<<",\"first_context\":"<<q(hexbytes(&r.first,sizeof(Context)))<<",\"first_stack64\":"<<q(hexbytes(r.first_stack.data(),64))<<",\"initial_stack64\":"<<q(hexbytes(r.initial_stack.data(),64))<<",\"wait_timeout\":"<<r.wait_timeout<<",\"display_refreshes\":"<<r.display_refreshes<<",\"wait_handles\":[";for(size_t j=0;j<r.wait_handles.size();++j){if(j)std::cout<<',';std::cout<<r.wait_handles[j];}std::cout<<']'<<",\"last_context\":"<<q(hexbytes(&r.thread->current,sizeof(Context)))<<",\"host_restored\":"<<(r.host_restored?"true":"false")<<",\"joined\":true,\"blocker\":"<<q(r.blocker)<<",\"guest_exit_observed\":"<<(r.thread->guest_exit_observed?"true":"false")<<",\"events\":[";
    bool comma=false;
    const auto emit=[&](const Run::Event &event) {
      if(comma)std::cout<<',';
      comma=true;
      std::cout<<"{\"pc\":"<<event.context.pc<<",\"kind\":"<<int(event.site.kind)
               <<",\"id\":"<<event.site.id<<",\"x\":[";
      for(unsigned k=0;k<32;++k){if(k)std::cout<<',';std::cout<<event.context.x[k];}
      std::cout<<"]}";
    };
    for(const auto &event:r.events)emit(event);
    for(const auto &event:r.tail)emit(event);
    std::cout<<"],\"instrumented_events\":"<<r.event_count<<",\"memory_queries\":"<<r.memory_queries;
    if(r.hid_queries)std::cout<<",\"hid_queries\":"<<r.hid_queries
                             <<",\"last_hid_command\":"<<r.last_hid_command<<",\"last_hid_value\":"<<r.last_hid_value;
    std::cout<<",\"starter_id\":"<<r.starter_id<<",\"start_pc\":"<<r.start_pc<<",\"creations\":[";
    for(size_t j=0;j<r.creations.size();++j){if(j)std::cout<<',';const auto &entry=r.creations[j];
      std::cout<<"{\"pc\":"<<entry.pc<<",\"lr\":"<<entry.lr<<",\"output\":"<<entry.output
               <<",\"entry\":"<<entry.entry<<",\"argument\":"<<entry.argument<<",\"sp\":"<<entry.sp
               <<",\"priority\":"<<entry.priority<<",\"core\":"<<entry.core<<",\"result\":"<<entry.result
               <<",\"handle\":"<<entry.handle<<",\"consumed_pc\":"<<entry.consumed_pc<<'}';}
    const auto handles=[&](const char *key,const std::vector<uint32_t> &values){
      std::cout<<",\""<<key<<"\":[";
      for(size_t j=0;j<values.size();++j){if(j)std::cout<<',';std::cout<<values[j];}
      std::cout<<']';
    };
    std::cout<<']';
    handles("joined_guest_handles",r.joined_guest_handles);
    handles("closed_guest_handles",r.closed_guest_handles);
    std::cout<<",\"gpu_completions\":[";
    for(size_t j=0;j<r.gpu_completions.size();++j){if(j)std::cout<<',';const auto &record=r.gpu_completions[j];const auto &g=record.batch;
      std::cout<<"{\"fd\":"<<g.fd<<",\"fence_id\":"<<g.fence_id<<",\"before\":"<<g.fence_before
               <<",\"after\":"<<g.fence_after<<",\"words\":"<<g.words<<",\"methods\":"<<g.methods
               <<",\"pipeline_delays\":"<<g.pipeline_delays<<",\"pipeline_delay_payload\":"<<g.pipeline_delay_payload
               <<",\"inline_upload_bytes\":"<<g.inline_upload_bytes
               <<",\"effects\":"<<g.effects.size()<<",\"clears\":"<<g.color_clears.size()
               <<",\"dma\":"<<g.dma_copies.size()<<",\"sha256\":"<<q(g.sha256)<<",\"dma_copies\":[";
      for(size_t k=0;k<g.dma_copies.size();++k){if(k)std::cout<<',';const auto &copy=g.dma_copies[k];
        std::cout<<"{\"source_nvmap\":"<<copy.source_map<<",\"destination_nvmap\":"<<copy.destination_map
                 <<",\"destination_gpu\":"<<copy.destination_gpu<<",\"rows\":"<<copy.rows
                 <<",\"destination_span\":"<<copy.destination_span<<",\"row_bytes\":"<<copy.row_bytes<<",\"before_sha256\":"<<q(copy.before_hash)
                 <<",\"expected_sha256\":"<<q(copy.expected_hash)
                 <<",\"observed_sha256\":"<<q(record.dma_digests[k])<<'}';}
      std::cout<<"]}";}
    std::cout<<']';
    if(r.memory_queries){const auto &query=r.last_memory_query;
      std::cout<<",\"last_memory_query\":{\"address\":"<<query.query<<",\"destination\":"<<query.destination
               <<",\"memory_info\":"<<q(hexbytes(query.memory_info.data(),query.memory_info.size()))<<'}';}
    if(r.alias_changes){const auto &[svc,dst,src,size]=r.last_alias_change;
      std::cout<<",\"alias_changes\":"<<r.alias_changes<<",\"last_alias_change\":{\"svc\":"<<svc
               <<",\"destination\":"<<dst<<",\"source\":"<<src<<",\"size\":"<<size<<'}';}
    std::cout<<'}';
  }
  std::cout<<"]";
  if(enable_heap) {
    const auto size=space.heap_size();
    const auto accounting=non_system_memory(layout.accounting,layout.owner);
    const auto region=query_process_memory(layout,layout.owner,layout.heap_start);
    const auto tail=query_process_memory(layout,layout.owner,layout.heap_start+size);
    const auto frontier_memory=MemorySample::read(layout.heap_start,size);
    std::cout<<",\"heap\":{\"base\":"<<layout.heap_start<<",\"capacity\":"<<layout.heap_capacity
             <<",\"size\":"<<size<<",\"used\":"<<accounting.used<<",\"remaining\":"<<accounting.total-accounting.used
             <<",\"type\":"<<region.type<<",\"permission\":"<<region.permission<<",\"tail_type\":"<<tail.type
             <<",\"rss_bytes\":"<<frontier_memory.rss<<",\"output\":"<<scan.heap_output<<",\"slot_before\":"<<scan.heap_slot_before
             <<",\"next_pc\":"<<scan.heap_next_pc<<",\"consumed_x1\":"<<scan.heap_consumed_x1<<",\"initial_resident_samples\":"<<scan.heap_rss_initial
             <<",\"result\":"<<scan.heap_result<<",\"reply\":"<<scan.heap_reply<<",\"initializer_frames\":[";
    for(size_t i=0;i<scan.initializer_frames.size();++i){if(i)std::cout<<',';std::cout<<scan.initializer_frames[i];}
    std::cout<<']';
    if(multipage) {
      std::cout<<",\"samples\":{\"admission\":";scan.heap_admission.print();
      std::cout<<",\"tls_setup\":";scan.tls_setup.print();
      std::cout<<",\"first_initializer\":";scan.first_initializer.print();
      std::cout<<",\"frontier\":";frontier_memory.print();std::cout<<'}';
    }
    std::cout<<'}';
  }
  if(multipage)std::cout<<",\"nnmain_call_pc\":"<<scan.nnmain_call_pc
    <<",\"nnmain_caller_lr\":"<<scan.nnmain_return_lr<<",\"transfer_address\":"<<scan.transfer_address
    <<",\"transfer_size\":"<<scan.transfer_size<<",\"transfer_handle\":"<<scan.transfer_handle;
  if(cache_mode)std::cout<<",\"cache_mode\":{\"pc\":"<<scan.cache_before.pc<<",\"lr\":"<<scan.cache_before.x[30]
    <<",\"result\":"<<scan.cache_result<<",\"attribute\":"<<scan.cache_attribute
    <<",\"args\":["<<scan.cache_before.x[0]<<','<<scan.cache_before.x[1]<<','<<scan.cache_before.x[2]<<','<<scan.cache_before.x[3]<<']'
    <<",\"next_pc\":"<<scan.cache_after.pc<<",\"next_lr\":"<<scan.cache_after.x[30]<<'}';
  if(multipage) {
    std::cout<<",\"gpu_submission_detail\":"<<q(scan.gpu_submission_detail);
    std::cout<<",\"gpu_retirements\":[";
    bool first_batch=true;
    for(const auto &batch:scan.gpu_retirements) {
      if(!first_batch)std::cout<<',';
      first_batch=false;
      const auto &g=batch.completion;
      std::cout<<"{\"packet_index\":"<<batch.packet_index<<",\"fd\":"<<g.fd<<",\"fence_id\":"<<g.fence_id
               <<",\"fence_before\":"<<g.fence_before<<",\"fence_after\":"<<g.fence_after
               <<",\"words\":"<<g.words<<",\"methods\":"<<g.methods<<",\"sha256\":"<<q(g.sha256)<<",\"gr_writes\":[";
      for(size_t i=0;i<g.gr_writes.size();++i) {
        if(i)std::cout<<',';
        const auto &w=g.gr_writes[i];
        std::cout<<"{\"packet_gpu_va\":"<<w.packet_gpu_va<<",\"address\":"<<w.address<<",\"mask\":"<<w.mask
                 <<",\"value\":"<<w.value<<",\"mme_slot\":"<<w.mme_slot<<",\"mme_pc\":"<<w.mme_pc
                 <<",\"deferred\":"<<(w.deferred?"true":"false")<<'}';
      }
      std::cout<<"],\"draws\":[";
      for(size_t i=0;i<g.draws.size();++i) {
        if(i)std::cout<<',';
        const auto &d=g.draws[i];
        std::cout<<"{\"rt_gpu_va\":"<<d.gpu_va<<",\"rt_nvmap\":"<<d.map_id
                 <<",\"span\":"<<d.span<<",\"width\":"<<d.width<<",\"height\":"<<d.height
                 <<",\"before_sha256\":"<<q(d.before_hash)<<",\"after_sha256\":"<<q(d.after_hash)
                 <<",\"journal_final_sha256\":"<<q(d.canonical_final_hash)
                 <<",\"canonical_final_sha256\":"<<q(batch.draw_hashes[i])
                 <<",\"changed_bytes\":"<<d.changed_bytes<<",\"samples\":"<<d.samples
                 <<",\"precise\":"<<(d.precise?"true":"false")<<'}';
      }
      std::cout<<"],\"depth_writes\":[";
      for(size_t i=0;i<g.depth_writes.size();++i) {
        if(i)std::cout<<',';
        const auto &z=g.depth_writes[i];
        std::cout<<"{\"gpu_va\":"<<z.gpu_va<<",\"cpu_va\":"<<z.cpu_va<<",\"nvmap\":"<<z.map_id
                 <<",\"span\":"<<z.span<<",\"width\":"<<z.width<<",\"height\":"<<z.height
                 <<",\"layout\":"<<z.layout<<",\"changed_pixels\":"<<z.changed_pixels
                 <<",\"operation\":"<<q(z.clear?"clear":"draw")
                 <<",\"before_sha256\":"<<q(z.before_hash)<<",\"after_sha256\":"<<q(z.after_hash)
                 <<",\"journal_final_sha256\":"<<q(z.canonical_final_hash)
                 <<",\"canonical_final_sha256\":"<<q(batch.depth_hashes[i])<<'}';
      }
      std::cout<<"],\"zcull_invalidations\":[";
      bool first_region=true;
      for(const auto &[index,z]:g.zcull_invalidations) {
        if(!first_region)std::cout<<',';
        first_region=false;
        std::cout<<"{\"region\":"<<index<<",\"metadata_va\":"<<z.metadata_va<<",\"depth_va\":"<<z.depth_va
                 <<",\"metadata_nvmap\":"<<z.metadata_map<<",\"depth_nvmap\":"<<z.depth_map
                 <<",\"location\":"<<z.location<<",\"flags\":"<<z.clear_flags<<'}';
      }
      std::cout<<"],\"effects\":[";
      for(size_t i=0;i<g.effects.size();++i) {
        if(i)std::cout<<',';
        const auto &e=g.effects[i];
        std::cout<<"{\"gpu_va\":"<<e.gpu_va<<",\"cpu_va\":"<<e.cpu_va<<",\"nvmap\":"<<e.map_id<<",\"width\":"<<e.width
                 <<",\"before\":"<<e.before<<",\"after\":"<<e.after<<",\"final_value\":"<<batch.final_values[i];
        if(e.width==16)std::cout<<",\"timestamp_staged\":"<<e.timestamp
                               <<",\"timestamp_final\":"<<batch.final_timestamps[i];
        std::cout<<'}';
      }
      std::cout<<"],\"dma_copies\":[";
      for(size_t i=0;i<g.dma_copies.size();++i) {
        if(i)std::cout<<',';
        const auto &copy=g.dma_copies[i];
        std::cout<<"{\"source_gpu\":"<<copy.source_gpu<<",\"destination_gpu\":"<<copy.destination_gpu
                 <<",\"destination_cpu\":"<<copy.destination_cpu<<",\"source_nvmap\":"<<copy.source_map
                 <<",\"destination_nvmap\":"<<copy.destination_map<<",\"destination_span\":"<<copy.destination_span<<",\"row_bytes\":"<<copy.row_bytes
                 <<",\"rows\":"<<copy.rows<<",\"source_pitch\":"<<copy.source_pitch<<",\"block_height\":"<<copy.block_height
                 <<",\"source_sha256\":"<<q(copy.source_hash)<<",\"before_sha256\":"<<q(copy.before_hash)
                 <<",\"expected_sha256\":"<<q(copy.expected_hash)
                 <<",\"observed_sha256\":"<<q(batch.dma_hashes[i])<<'}';
      }
      std::cout<<"],\"color_clears\":[";
      for(size_t i=0;i<g.color_clears.size();++i) {
        if(i)std::cout<<',';
        const auto &c=g.color_clears[i];
        std::cout<<"{\"gpu_va\":"<<c.gpu_va<<",\"cpu_va\":"<<c.cpu_va<<",\"nvmap\":"<<c.map_id
                 <<",\"width\":"<<c.width<<",\"height\":"<<c.height<<",\"span\":"<<c.span
                 <<",\"format\":"<<c.format<<",\"kind\":"<<c.kind<<",\"rgba_le\":"<<c.rgba
                 <<",\"changed_pixels\":"<<c.changed_pixels<<",\"channels\":"<<c.channels
                 <<",\"rect\":["<<c.rect[0]<<','<<c.rect[1]<<','<<c.rect[2]<<','<<c.rect[3]
                 <<"],\"before_sha256\":"<<q(c.before_hash)<<",\"expected_sha256\":"<<q(c.expected_hash)
                 <<",\"canonical_final_sha256\":"<<q(batch.color_clear_hashes[i])
                 <<",\"sample_offset\":"<<c.sample_offset
                 <<",\"sample_rgba_le\":"<<batch.final_color_samples[i]<<'}';
      }
      std::cout<<"],\"uncompressed_surfaces\":[";
      for(size_t i=0;i<g.uncompressed_surfaces.size();++i) {
        if(i)std::cout<<',';
        std::cout<<g.uncompressed_surfaces[i];
      }
      std::cout<<"],\"local_decompressions\":[";
      for(size_t i=0;i<g.local_decompressions.size();++i) {
        if(i)std::cout<<',';
        const auto &v=g.local_decompressions[i];
        std::cout<<"{\"gpu_va\":"<<v.gpu_va<<",\"cpu_va\":"<<v.cpu_va<<",\"nvmap\":"<<v.map_id
                 <<",\"span\":"<<v.span<<",\"sha256_at_method\":"<<q(v.sha256)<<'}';
      }
      std::cout<<"],\"committed_color_views\":[";
      for(size_t i=0;i<g.committed_color_views.size();++i) {
        if(i)std::cout<<',';
        const auto &v=g.committed_color_views[i];
        std::cout<<"{\"gpu_va\":"<<v.gpu_va<<",\"cpu_va\":"<<v.cpu_va<<",\"offset\":"<<v.offset
                 <<",\"span\":"<<v.span<<",\"width\":"<<v.width<<",\"height\":"<<v.height
                 <<",\"layout\":"<<v.layout<<",\"kind\":"<<v.kind<<",\"nvmap\":"<<v.map_id
                 <<",\"producer_fence\":"<<v.producer_fence<<",\"producer_value\":"<<v.producer_value
                 <<",\"sha256\":"<<q(v.sha256)<<",\"observed_sha256\":"<<q(batch.committed_color_hashes[i])<<'}';
      }
      std::cout<<"],\"historical_decompressions\":[";
      for(size_t i=0;i<g.historical_decompressions.size();++i) {
        if(i)std::cout<<',';
        const auto &v=g.historical_decompressions[i];
        std::cout<<"{\"gpu_va\":"<<v.gpu_va<<",\"cpu_va\":"<<v.cpu_va<<",\"offset\":"<<v.offset
                 <<",\"span\":"<<v.span<<",\"width\":"<<v.width<<",\"height\":"<<v.height
                 <<",\"layout\":"<<v.layout<<",\"kind\":"<<v.kind<<",\"nvmap\":"<<v.map_id<<",\"producer_fence\":"<<v.producer_fence
                 <<",\"producer_value\":"<<v.producer_value<<",\"sha256\":"<<q(v.sha256)
                 <<",\"presentation_eligible\":"<<(std::find(g.presentation_decompressions.begin(),
                       g.presentation_decompressions.end(),v)!=g.presentation_decompressions.end()?"true":"false")<<'}';
      }
      std::cout<<"]}";
    }
    std::cout<<']';
    std::cout<<",\"blocked_device\":"<<q(scan.blocked_device)<<",\"nv_init_post_pc\":"<<scan.nv_init_post_pc<<",\"nv_init_post_lr\":"<<scan.nv_init_post_lr
             <<",\"transfer_objects\":[";
    bool comma=false;
    for(const auto &t:space.transfer_memory())if(t.handle){
      if(comma)std::cout<<',';
      comma=true;
      std::cout<<"{\"handle\":"<<t.handle<<",\"owner\":"<<t.owner<<",\"generation\":"<<t.generation
               <<",\"guest_open\":"<<(t.guest_open?"true":"false")<<",\"service_references\":"<<t.service_references
               <<",\"address\":"<<t.address<<",\"size\":"<<t.size
               <<",\"host_permissions\":"<<q(alias_host_permissions(t.address))<<'}';
    }
    std::cout<<']'<<",\"copyright_framebuffers\":[";
    comma=false;
    for(const auto &service:scan.sessions.sessions)if(service.copyright_framebuffer){
      if(comma)std::cout<<',';
      comma=true;
      const auto &fb=*service.copyright_framebuffer;
      std::cout<<"{\"width\":"<<fb.width<<",\"height\":"<<fb.height<<",\"transfer_handle\":"<<fb.transfer_handle
               <<",\"size\":"<<fb.transfer_size<<",\"visible\":"<<(fb.visible?"true":"false")<<",\"image_rect\":[";
      for(size_t j=0;j<fb.image_rect.size();++j){if(j)std::cout<<',';std::cout<<fb.image_rect[j];}
      std::cout<<"],\"image_sha256\":"<<q(fb.image_sha256)<<",\"changed_pixels\":"<<fb.changed_pixels<<'}';
    }
    std::cout<<']';
  }
  std::cout<<",\"resource_replies\":[";
  for(size_t i=0;i<scan.resource_replies.size();++i){if(i)std::cout<<',';const auto &r=scan.resource_replies[i];std::cout<<"{\"selector\":"<<r[0]<<",\"handle\":"<<r[1]<<",\"subtype\":"<<r[2]<<",\"value\":"<<r[3]<<",\"pc\":"<<r[4]<<",\"lr\":"<<r[5]<<'}';}
  std::cout<<"],\"system_consumed\":"<<(scan.system_consumed?"true":"false")<<",\"system_output\":"<<scan.system_output
           <<",\"system_output_after\":"<<scan.system_output_after<<",\"system_cache_before\":"<<scan.system_cache_before<<",\"system_cache_after\":"<<scan.system_cache_after
           <<",\"system_after_pc\":"<<scan.system_after.pc<<",\"system_after_lr\":"<<scan.system_after.x[30]<<",\"system_stack\":"<<q(hexbytes(scan.system_stack.data(),512))
           <<",\"resource_profile\":{\"kind\":"<<int(layout.accounting.system_resource_kind)<<",\"npdm_declared\":"<<layout.accounting.npdm_system_resource_size<<",\"creation_pages\":"<<layout.accounting.creation_system_resource_pages<<",\"secure\":"<<layout.accounting.secure<<",\"code\":"<<layout.accounting.code<<",\"resource_free\":"<<layout.accounting.resource_free<<"},\"ipc_packets\":[";
  for(size_t i=0;i<scan.packets.size();++i){if(i)std::cout<<',';std::cout<<"{\"bytes\":"<<q(hexbytes(scan.packets[i].data(),256))<<",\"handle\":"<<scan.ipc_contexts[i].x[0]<<",\"pc\":"<<scan.ipc_contexts[i].pc<<",\"lr\":"<<scan.ipc_contexts[i].x[30]<<",\"sp\":"<<scan.ipc_contexts[i].x[31]<<",\"fp\":"<<scan.ipc_contexts[i].x[29]<<",\"stack\":"<<q(hexbytes(scan.ipc_stacks[i].data(),512))<<",\"transport_result\":"<<(i<scan.ipc_results.size()?scan.ipc_results[i]:UINT32_MAX)<<",\"response\":"<<q(i<scan.packet_responses.size()?hexbytes(scan.packet_responses[i].data(),256):"")<<",\"nv_path\":"<<q(i<scan.ipc_nv_paths.size()?scan.ipc_nv_paths[i]:"")<<",\"nv_mapped_outputs\":[";
    if(i<scan.ipc_nv_outputs.size())for(size_t k=0;k<scan.ipc_nv_outputs[i].size();++k){
      if(k)std::cout<<',';
      std::cout<<q(scan.ipc_nv_outputs[i][k]);
    }
    std::cout<<']';
    if(cache_mode) {
      std::cout<<",\"nv_mapped_inputs\":[";
      if(i<scan.ipc_nv_inputs.size())for(size_t k=0;k<scan.ipc_nv_inputs[i].size();++k){
        if(k)std::cout<<',';
        std::cout<<q(scan.ipc_nv_inputs[i][k]);
      }
      std::cout<<']';
    }
    std::cout<<'}';
  }
  std::cout<<"],\"vi_buffers\":[";
  for(size_t i=0;i<scan.vi_buffers.size();++i) {
    if(i)std::cout<<',';
    const auto &b=scan.vi_buffers[i];
    std::cout<<"{\"packet\":"<<b.packet<<",\"output\":"<<(b.output?"true":"false")<<",\"bytes\":"<<q(b.bytes)<<'}';
  }
  std::cout<<"],\"vi_layer\":";
  if(scan.sessions.vi_layer) {
    const auto &layer=*scan.sessions.vi_layer;
    std::cout<<"{\"id\":"<<layer.id<<",\"display\":"<<layer.display<<",\"aruid\":"<<layer.aruid
             <<",\"binder_id\":"<<layer.binder_id<<",\"weak\":"<<layer.weak<<",\"strong\":"<<layer.strong
             <<",\"opened\":"<<(layer.opened?"true":"false")<<",\"producer_api\":"<<layer.producer_api
             <<",\"slots\":[";
    bool first=true;
    for(size_t i=0;i<layer.slots.size();++i) {
      const auto &slot=layer.slots[i];
      if(!slot.nvmap_id)continue;
      if(!first)std::cout<<',';
      first=false;
      std::cout<<"{\"slot\":"<<i<<",\"nvmap\":"<<slot.nvmap_id
               <<",\"dequeued\":"<<(slot.state==ViSlotState::Dequeued?"true":"false")<<'}';
    }
    std::cout<<"]}";
  } else std::cout<<"null";
  const auto buffer_receipt=[&](const char *name,const ViBufferReceipt &r) {
    std::cout<<",\""<<name<<"\":";
    if(!r.sequence){std::cout<<"null";return;}
    std::cout<<"{\"sequence\":"<<r.sequence<<",\"slot\":"<<r.slot<<",\"nvmap\":"<<r.nvmap
             <<",\"fence_id\":"<<r.fence_id<<",\"fence_value\":"<<r.fence_value
             <<",\"span\":"<<r.span<<",\"sha256\":"<<q(r.sha256)
             <<",\"historical_decompression\":"<<(r.historical_decompression?"true":"false")<<'}';
  };
  buffer_receipt("vi_last_queued",scan.sessions.last_vi_queued);
  buffer_receipt("vi_last_consumed",scan.sessions.last_vi_consumed);
  std::cout<<",\"shared_memory\":[";
  for(size_t i=0;i<scan.shared_operations.size();++i) {
    if(i)std::cout<<',';
    const auto &m=scan.shared_operations[i];
    std::cout<<"{\"svc\":"<<m.svc<<",\"pc\":"<<m.call.pc<<",\"lr\":"<<m.call.x[30]
             <<",\"handle\":"<<m.call.x[0]<<",\"address\":"<<m.call.x[1]<<",\"size\":"<<m.call.x[2]
             <<",\"requested_perm\":"<<uint32_t(m.call.x[3])<<",\"type\":"<<m.region.type
             <<",\"permission\":"<<m.region.permission<<",\"attribute\":"<<m.region.attribute
             <<",\"host_permissions\":"<<q(m.host_permissions)<<",\"result\":"<<m.result<<'}';
  }
  std::cout<<"],\"hid_configuration\":";
  const auto hid=std::find_if(scan.sessions.sessions.begin(),scan.sessions.sessions.end(),[](const auto &s){
    return s.kind==SessionKind::Hid && s.hid_memory;
  });
  if(hid==scan.sessions.sessions.end())std::cout<<"null";
  else std::cout<<"{\"server\":"<<hid->handle<<",\"pid\":"<<hid->client_pid
                <<",\"aruid\":"<<hid->hid_aruid<<",\"revision\":"<<hid->hid_npad_revision
                <<",\"styles\":"<<hid->hid_npad_styles<<",\"ids_by_slot\":"<<hid->hid_npad_ids
                <<",\"joy_hold\":"<<hid->hid_joy_hold<<",\"connected_devices\":"<<unsigned(scan.sessions.live_pad_connected)
                <<",\"vibration_discarded\":"<<hid->hid_vibration_discarded<<",\"physical_vibration\":false}";
  std::cout<<",\"time_read\":";
  if(scan.time_read) {
    const auto &r=*scan.time_read;
    std::cout<<"{\"pc\":"<<r.pc<<",\"lr\":"<<r.lr<<",\"sp\":"<<r.sp<<",\"address\":"<<r.address
             <<",\"base_time_ns\":"<<r.base_ns<<",\"offset_seconds\":"<<r.offset
             <<",\"source_id_words\":["<<r.id[0]<<','<<r.id[1]<<"]}";
  } else std::cout<<"null";
  if(scan.sessions.time_memory) {
    const auto &t=*scan.sessions.time_memory;
    std::cout<<",\"time_anchor\":{\"tick\":"<<t.anchor_tick<<",\"utc\":"<<t.anchor_utc
             <<",\"frequency\":"<<kGuestTickFrequency<<",\"base_time_ns\":"<<t.page.steady.values[0].base_time_ns<<'}';
  }
  if(scan.sessions.romfs) {
    const auto st=scan.sessions.romfs->stats();
    std::cout<<",\"romfs_transport\":{\"calls\":"<<st.calls<<",\"requested_bytes\":"<<st.requested_bytes
             <<",\"completed_bytes\":"<<st.completed_bytes<<",\"network_requests\":"<<st.network_requests
             <<",\"network_bytes\":"<<st.network_bytes<<",\"cache_hits\":"<<st.cache_hits
             <<",\"cache_fills\":"<<st.cache_fills<<",\"prefetch_fallbacks\":"<<st.prefetch_fallbacks
             <<",\"failures\":"<<st.failures<<",\"elapsed_us\":"<<st.elapsed_us<<",\"network_us\":"<<st.network_us<<'}';
  }
  std::cout<<",\"storage_reads\":[";
  for(size_t i=0;i<scan.storage_reads.size();++i) {
    if(i)std::cout<<',';
    const auto &[packet,read]=scan.storage_reads[i];
    std::cout<<"{\"packet\":"<<packet<<",\"offset\":"<<read.offset<<",\"size\":"<<read.size
             <<",\"destination\":"<<read.address<<",\"sha256\":"<<q(read.sha256)<<'}';
  }
  std::cout<<"],\"launch_parameter_read\":";
  const auto &launch_parameter=scan.sessions.last_launch_parameter_read;
  if(launch_parameter.sha256.empty())std::cout<<"null";
  else {
    const auto &uid=*scan.sessions.launch_parameter_user;
    std::cout<<"{\"offset\":"<<launch_parameter.offset<<",\"size\":"<<launch_parameter.size
             <<",\"destination\":"<<launch_parameter.address<<",\"sha256\":"<<q(launch_parameter.sha256)
             <<",\"uid_lo\":"<<uid[0]<<",\"uid_hi\":"<<uid[1]<<'}';
  }
  std::cout<<",\"worker_storage_reads\":[";
  for(size_t i=0;i<scan.worker_storage_reads.size();++i) {
    if(i)std::cout<<',';
    const auto &[id,read]=scan.worker_storage_reads[i];
    std::cout<<"{\"thread\":"<<id<<",\"offset\":"<<read.offset<<",\"size\":"<<read.size
             <<",\"destination\":"<<read.address<<",\"sha256\":"<<q(read.sha256)<<'}';
  }
  std::cout<<"],\"connect_sp\":"<<scan.connect_sp<<",\"connect_output\":"<<scan.connect_output
           <<",\"connect_consumed_handle\":"<<scan.connect_consumed<<",\"connect_stack\":"<<q(hexbytes(scan.connect_stack.data(),112))
           <<",\"ipc_sessions\":[";
  for(size_t i=0;i<scan.sessions.sessions.size();++i){if(i)std::cout<<',';const auto &s=scan.sessions.sessions[i];std::cout<<"{\"handle\":"<<s.handle<<",\"kind\":"<<int(s.kind)<<",\"open\":"<<(s.open?"true":"false")<<",\"registered\":"<<(s.registered?"true":"false")<<",\"pid\":"<<s.client_pid<<",\"remote_closed\":"<<(s.remote_closed?"true":"false")<<",\"domain_root\":"<<s.domain_root_id<<",\"objects\":[";for(size_t j=0;j<s.domain_objects.size();++j){if(j)std::cout<<',';const auto &o=s.domain_objects[j];std::cout<<"{\"id\":"<<o.id<<",\"parent\":"<<o.parent<<",\"kind\":"<<int(o.kind)<<",\"open\":"<<(o.open?"true":"false")<<'}';}std::cout<<"]}";}
  std::cout<<"],\"application_aruid\":"<<scan.sessions.application_aruid<<",\"activation_epoch\":"<<scan.sessions.activation_epoch<<",\"pending_messages\":"<<scan.sessions.applet_messages.size()<<",\"message_wait_replies\":"<<scan.message_wait_replies<<",\"suspension_epoch\":"<<scan.sessions.suspension_epoch<<",\"readable_applet_events\":[";
  for(size_t j=0;j<scan.sessions.applet_events.size();++j){if(j)std::cout<<',';const auto &event=scan.sessions.applet_events[j];std::cout<<"{\"handle\":"<<event.handle<<",\"kind\":"<<int(event.kind)<<",\"open\":"<<(event.open?"true":"false")<<",\"signaled\":"<<(event.open && scan.sessions.event_signaled(layout.owner,event.handle)?"true":"false")<<'}';}
  std::cout<<"],\"guest_aruid_cache\":"<<(applet?word(space.image(sdk_index)->at(0xc46300,8)):0)<<",\"signal_keys\":[";for(size_t i=0;i<scan.signal_keys.size();++i){if(i)std::cout<<',';std::cout<<scan.signal_keys[i];}
  std::cout<<"],\"lm_state\":"<<q(ipc?hexbytes(space.image(sdk_index)->at(0xc047a0,768),768):"")
           <<",\"sdk_query_memory\":[";
  for(size_t i=0;i<scan.sdk_memory.size();++i){if(i)std::cout<<',';const auto &v=scan.sdk_memory[i];
    std::cout<<"{\"address\":"<<v.query<<",\"destination\":"<<v.destination<<",\"memory_info\":"<<q(hexbytes(v.memory_info.data(),40))<<'}';}
  std::cout<<"],\"sdk_original_bindings\":[";
  if(sdk)std::cout<<word(space.image(sdk_index)->at(0xc31760,8))<<','<<word(space.image(sdk_index)->at(0xc31778,8));
  std::cout<<"],\"ipc_parser_binding\":"<<(ipc?word(space.image(sdk_index)->at(0xc2a9a0,8)):0)<<",\"nninit_startup_binding\":"<<(ipc?word(space.image(sdk_index)->at(0xc31788,8)):0)<<",\"boot_global\":"<<(sdk?word(space.image(sdk_index)->at(0xccc500,8)):0)<<",\"first_sdk_arena\":"<<q(sdk?hexbytes(scan.first_sdk_arena.data(),65536):"")
           <<",\"second_sdk_arena\":"<<q(sdk?hexbytes(scan.second_sdk_arena.data(),65536):"")
           <<",\"sdk_storage\":"<<q(sdk?hexbytes(space.image(sdk_index)->at(0xccc018,1008),1008):"")
           <<",\"guest_tlr\":"<<scan.thread.guest_tlr<<",\"thread_pointer\":"<<scan.thread.thread_pointer
           <<",\"tlr_bytes\":"<<q(sdk?hexbytes(tlr->base+0x200,512):"")<<",\"zero_before_x\":[";
  for(unsigned j=0;j<32;++j){if(j)std::cout<<',';std::ostringstream h;h<<std::hex<<scan.zero_before.x[j];std::cout<<q(h.str());}
  std::cout<<"],\"zero_after_x\":[";
  for(unsigned j=0;j<32;++j){if(j)std::cout<<',';std::ostringstream h;h<<std::hex<<scan.zero_after.x[j];std::cout<<q(h.str());}
  std::cout<<"],\"module_object_initialized\":"<<(scan.main_constructed?"true":"false")<<",\"queries\":[";
  for(size_t i=0;i<scan.replies.size();++i){if(i)std::cout<<',';const auto &r=scan.replies[i];const auto &request=scan.requests[i];
    std::cout<<"{\"address\":"<<r.query<<",\"destination\":"<<r.destination<<",\"page_destination\":"<<scan.page_destinations[i]
             <<",\"mi\":"<<q(hexbytes(r.memory_info.data(),40))<<",\"sp\":"<<request.x[31]<<",\"lr\":"<<request.x[30]<<'}';}
  std::cout<<"],\"main_constructed\":"<<(scan.main_constructed?"true":"false")<<",\"main_snapshot\":"<<q(scan.main_constructed?hexbytes(scan.main_snapshot.data(),208):"")
           <<",\"main_arena\":"<<q(scan.main_constructed?hexbytes(scan.main_arena.data(),65536):"")<<",\"main_nzcv\":"<<scan.main_context.nzcv()<<",\"main_x\":[";
  for(unsigned j=0;j<32;++j){if(j)std::cout<<',';std::ostringstream h;h<<std::hex<<scan.main_context.x[j];std::cout<<q(h.str());}
  std::cout<<"],\"main_v\":[";
  for(unsigned j=0;j<32;++j){if(j)std::cout<<',';std::ostringstream h;h<<std::hex<<std::setfill('0')<<std::setw(16)<<scan.main_context.v[j].hi<<std::setw(16)<<scan.main_context.v[j].lo;std::cout<<q(h.str());}
  std::cout<<"],\"main_fpcr\":"<<scan.main_context.fpcr<<",\"main_fpsr\":"<<scan.main_context.fpsr
           <<",\"main_tpidr\":"<<scan.main_context.tpidr<<",\"main_tpidrro\":"<<scan.main_context.tpidrro<<",\"rtld_data\":"<<q(data_capture)<<",\"arena\":"<<(discover ? q(hexbytes(arena.base+arena.length-65536,65536)):q(""))<<",\"x\":[";
  for(unsigned i=0;i<32;++i){if(i)std::cout<<',';std::ostringstream h;h<<std::hex<<c.x[i];std::cout<<q(h.str());}
  std::cout<<"],\"v\":[";
  for(unsigned i=0;i<32;++i){if(i)std::cout<<',';std::ostringstream h;h<<std::hex<<std::setfill('0')<<std::setw(16)<<c.v[i].hi<<std::setw(16)<<c.v[i].lo;std::cout<<q(h.str());}
  std::cout<<"],\"nzcv\":"<<c.nzcv()<<",\"fpcr\":"<<c.fpcr<<",\"fpsr\":"<<c.fpsr
           <<",\"tpidr\":"<<c.tpidr<<",\"tpidrro\":"<<c.tpidrro<<"}\n";
  return 0;
}
#endif
} // namespace
#ifdef NS4_ANDROID_GAME
static int boot_main(int argc, char **argv) {
#else
int main(int argc, char **argv) {
#endif
  std::string mode = argc > 3 ? argv[3] : "audit";
  try {
    struct rlimit z = {0, 0};
    expect(!setrlimit(RLIMIT_CORE, &z) && !prctl(PR_SET_DUMPABLE, 0),
           "dump privado desabilitado");
#ifdef __ANDROID__
    if(argc==2 && std::string_view(argv[1])=="--viewer-probe") {
      const auto port_text=std::getenv("NS4_VIEWER_PORT"),token=std::getenv("NS4_VIEWER_TOKEN");
      if(!port_text || !token)throw std::runtime_error("viewer probe configuration");
      char *end=nullptr;const auto port=std::strtoul(port_text,&end,10);
      if(end==port_text || *end || !port || port>65535)throw std::runtime_error("viewer probe port");
      const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
      const int fd=viewer_tcp_connect(unsigned(port),token,deadline);
      if(fd<0)throw std::runtime_error("viewer probe connection/authentication errno="+std::to_string(errno));
      uint32_t request=htonl(0x4e533450),answer=0;
      const bool ok=viewer_io(fd,&request,sizeof(request),true,deadline) && viewer_io(fd,&answer,sizeof(answer),false,deadline) && answer==request;
      close(fd);
      if(!ok)throw std::runtime_error("viewer probe acknowledgement");
      std::cout<<"{\"status\":\"VIEWER_SESSION_PROBE_PASS\",\"guest_execution\":false}\n";return 0;
    }
    if(argc==5 && std::string_view(argv[1])=="--kickoff-replay") {
      mode="kickoff-replay";
      std::ifstream file(argv[2],std::ios::binary|std::ios::ate);
      if(!file || file.tellg()<=0 || file.tellg()>std::streamoff(maxwell_batch_capture_limit))
        throw std::runtime_error("tamanho da captura KickoffPb");
      std::vector<uint8_t> bytes(size_t(file.tellg()));file.seekg(0);
      if(!file.read(reinterpret_cast<char*>(bytes.data()),bytes.size()) || sha256_bytes(bytes)!=argv[3])
        throw std::runtime_error("SHA da captura KickoffPb diverge");
      if(setenv("NS4_VULKAN_DRAW_DIR",argv[4],1))throw std::runtime_error("shader directory");
      const auto snapshot=decode_maxwell_batch_capture(bytes);
      size_t known_pages=0,omitted_pages=0,virtual_bytes=0;
      for(const auto &range:snapshot.ranges) {
        virtual_bytes+=range.bytes.size();
        if(range.known_pages.empty())known_pages+=(range.bytes.size()+maxwell_batch_page_bytes-1)/maxwell_batch_page_bytes;
        else {
          const auto known=std::count(range.known_pages.begin(),range.known_pages.end(),uint8_t(1));
          known_pages+=known;omitted_pages+=range.known_pages.size()-known;
        }
      }
      std::fprintf(stderr,"MAXWELL_REPLAY_CAPTURE version=%c ranges=%zu known_pages=%zu omitted_pages=%zu virtual_bytes=%zu\n",
        char(bytes[7]),snapshot.ranges.size(),known_pages,omitted_pages,virtual_bytes);
      const bool single_pass=std::getenv("NS4_PRIVATE_REPLAY_SINGLE_PASS") &&
        std::string_view(std::getenv("NS4_PRIVATE_REPLAY_SINGLE_PASS"))=="1";
      std::fprintf(stderr,"MAXWELL_PRIVATE_REPLAY_MODE %s\n",single_pass?"single_pass":"reference");
      const auto done=replay_maxwell_batch(snapshot,run_maxwell_vulkan,debug_draw_resource,single_pass);
      std::cout<<"{\"status\":\"PRIVATE_KICKOFF_REPLAY\",\"stream_sha256\":\""<<done.sha256
        <<"\",\"words\":"<<done.words<<",\"methods\":"<<done.methods<<",\"draws\":"<<done.draws.size()
        <<",\"color_clears\":"<<done.color_clears.size()<<",\"depth_writes\":"<<done.depth_writes.size()
        <<",\"reports\":"<<done.effects.size()<<",\"syncpoint\":"<<done.fence_id
        <<",\"fence_before\":"<<done.fence_before<<",\"modeled_fence_after\":"<<done.fence_after
        <<",\"guest_commit\":false}\n";
      return 0;
    }
    if(argc==5 && (std::string_view(argv[1])=="--draw-replay" || std::string_view(argv[1])=="--native-blend-replay" || std::string_view(argv[1])=="--native-transfer-replay")) {
      const bool blend_probe=std::string_view(argv[1])=="--native-blend-replay";
      std::ifstream file(argv[2],std::ios::binary|std::ios::ate);
      if(!file || file.tellg()<=0 || file.tellg()>std::streamoff(draw_capture_limit))throw std::runtime_error("capture file size");
      std::vector<uint8_t> bytes(size_t(file.tellg()));file.seekg(0);
      if(!file.read(reinterpret_cast<char*>(bytes.data()),bytes.size()) || sha256_bytes(bytes)!=argv[3])throw std::runtime_error("capture SHA mismatch");
      auto input=decode_native_draw_capture(bytes);
      unsetenv("NS4_SHADER_PROBE_DIR");
      if(setenv("NS4_VULKAN_DRAW_DIR",argv[4],1))throw std::runtime_error("shader directory");
      if(std::string_view(argv[1])=="--native-transfer-replay") {
        if(input.width!=8 || input.height!=8 || input.color.size()!=256 || input.texture.size()!=1 || input.texture[0]!=128 || input.profile!=VulkanDrawProfile::IndexedTextured)
          throw std::runtime_error("fixture R8/128 incompatível");
        setenv("NS4_VK_PERSISTENT","1",1);setenv("NS4_PROFILE_RUNTIME","1",1);
        for(unsigned mask:{0u,15u,0u,15u}) {
          input.color_write_mask=mask;
          for(size_t i=0;i<input.color.size();i+=4){input.color[i]=255;input.color[i+1]=0;input.color[i+2]=255;input.color[i+3]=255;}
          setenv("NS4_NATIVE_REFERENCE_TRANSFER","1",1);const auto reference=run_maxwell_vulkan(input);
          unsetenv("NS4_NATIVE_REFERENCE_TRANSFER");const auto candidate=run_maxwell_vulkan(input);
          if(reference.samples!=64 || reference.samples!=candidate.samples || reference.precise!=candidate.precise ||
            reference.color!=candidate.color || reference.color2!=candidate.color2 || reference.depth!=candidate.depth || reference.stencil!=candidate.stencil || (!mask && candidate.color!=input.color))
            throw std::runtime_error("native transfer differential");
        }
        std::cout<<"NS4_NATIVE_TRANSFER_PHYSICAL_PASS draws=8 samples=64 guest_commit=0\n";
        return 0;
      }
      if(blend_probe) {
        if(input.width!=8 || input.height!=8 || input.color.size()!=256 || input.texture.size()!=1 || input.texture[0]!=128 || input.profile!=VulkanDrawProfile::IndexedTextured)
          throw std::runtime_error("fixture R8/128 incompatível");
        for(size_t i=0;i<input.color.size();i+=4){input.color[i]=17;input.color[i+1]=83;input.color[i+2]=149;input.color[i+3]=255;}
        input.color_source_one=input.alpha_source_one=input.additive_destination=false;
        input.ui_blend_factors=MaxwellBlendFactors{0,1,0,3};
        if(decode_native_draw_capture(encode_native_draw_capture(input))!=input)throw std::runtime_error("round-trip blend explícito");
      }
      const auto result=run_maxwell_vulkan(input);
      if(blend_probe) {
        if(result.samples!=64 || result.color.size()!=256)throw std::runtime_error("cobertura do blend");
        for(size_t i=0;i<result.color.size();i+=4)if(result.color[i]!=17 || result.color[i+1]!=83 || result.color[i+2]!=149 || result.color[i+3]<126 || result.color[i+3]>128)
          throw std::runtime_error("blend RGB preservado/alpha atenuado divergente");
        std::fprintf(stderr,"NS4_NATIVE_BLEND_PHYSICAL_PASS samples=64 rgb_preserved=1 alpha_attenuated=1 guest_commit=0\n");
      }
      size_t rgb_nonzero=0,alpha_nonzero=0;
      for(size_t i=0;i+3<result.color.size();i+=4){rgb_nonzero+=bool(result.color[i]||result.color[i+1]||result.color[i+2]);alpha_nonzero+=bool(result.color[i+3]);}
      if(is_mrt_fixture(input.shader_windows_sha256[0],input.shader_windows_sha256[1])) {
        if(result.depth.size()!=input.depth.size() || result.stencil!=input.stencil || input.depth_width!=input.width || input.depth_height!=input.height)
          throw std::runtime_error("MRT fixture depth/stencil shape");
        unsigned changed=0;
        for(uint32_t y=0;y<input.height;++y)for(uint32_t x=0;x<input.width;++x) {
          const size_t off=(uint64_t(y)*input.width+x)*4;
          auto read24=[&](const auto &b){return uint32_t(b[off])|(uint32_t(b[off+1])<<8)|(uint32_t(b[off+2])<<16);};
          const bool inside=x>=input.scissor[0] && y>=input.scissor[1] && x<input.scissor[0]+input.scissor[2] && y<input.scissor[1]+input.scissor[3];
          const auto before=read24(input.depth),after=read24(result.depth);
          if(inside?(after<0x3fffffu || after>0x400000u):(before!=after))throw std::runtime_error("MRT fixture depth oracle");
          changed+=before!=after;
        }
        std::fprintf(stderr,"MAXWELL_MRT_FIXTURE_DEPTH_PASS changed=%u stencil_preserved=1\n",changed);
      }
      std::cout<<"{\"status\":\"PRIVATE_DRAW_REPLAY\",\"rgb_nonzero\":"<<rgb_nonzero<<",\"alpha_nonzero\":"<<alpha_nonzero<<",\"samples\":"<<result.samples<<",\"precise\":"<<(result.precise?"true":"false")
        <<",\"color_sha256\":\""<<sha256_bytes(result.color)<<"\",\"depth_sha256\":\""<<sha256_bytes(result.depth)
        <<"\",\"stencil_sha256\":\""<<sha256_bytes(result.stencil)<<"\"";
      if(!result.color2.empty())std::cout<<",\"color2_sha256\":\""<<sha256_bytes(result.color2)<<"\"";
      std::cout<<"}\n";
      return 0;
    }
#endif
#if defined(__aarch64__)
    if(argc==2 && std::string_view(argv[1])=="--sampling-probe") {
      const auto gate=[](const char *name,const char *state) {
        std::fprintf(stderr,"NCE_PREFLIGHT %s %s\n",name,state);
      };
      gate("arm64_context","BEGIN");
      enable_execution_sampling();
      Module m;m.name="sampling-fixture";m.image_end=m.header_zero_fill_begin=m.header_zero_fill_end=0x3000;
      for(unsigned i=0;i<3;++i){m.segments[i].offset=i*4096;m.segments[i].permissions=i==0?5:i==1?1:3;m.segments[i].bytes.resize(4096);}
      // svc #0x70; ldar w1,[x0]; cbz w1,-4; svc #0x71; ret.
      const uint32_t body[]={0xd4000e01,0x88dffc01,0x34ffffe1,0xd4000e21,0xd65f03c0};
      std::memcpy(m.segments[0].bytes.data(),body,sizeof(body));
      constexpr uint64_t base=0x5200000000ull;
      MappedImage image(m,base,Engine::kStubReserve);Engine engine(image,RelocationSummary{},true);engine.seal();
      Arena arena(base);auto *flag=static_cast<uint32_t*>(image.writable_data(0x2000,4));__atomic_store_n(flag,0u,__ATOMIC_RELEASE);
      const auto before_tp=tp(),before_x18=x18();const auto before_fp=host_fp();
      struct Probe {std::atomic<bool> ready{false},guest_ok{false};bool host_ok=false;uint64_t tp,x18;std::array<uint64_t,2> fp;};
      Probe probe{};probe.tp=before_tp;probe.x18=before_x18;probe.fp=before_fp;
      std::thread sampler([&]{
        const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(3);
        while(!probe.ready.load(std::memory_order_acquire) && std::chrono::steady_clock::now()<end)std::this_thread::sleep_for(std::chrono::milliseconds(5));
        if(probe.ready.load(std::memory_order_acquire))while(std::chrono::steady_clock::now()<end){
          sample_active_executions();std::this_thread::sleep_for(std::chrono::milliseconds(20));
          if(execution_sample_count(true) && (execution_last_sample_pc(true)==base+4 || execution_last_sample_pc(true)==base+8)){
            probe.guest_ok.store(true,std::memory_order_release);break;
          }
        }
        __atomic_store_n(flag,1u,__ATOMIC_RELEASE);
      });
      struct JoinProbe {std::thread &thread;~JoinProbe(){if(thread.joinable())thread.join();}} join_probe{sampler};
      Context c{};c.x[0]=reinterpret_cast<uintptr_t>(flag);c.x[18]=0x1818;c.x[19]=0x1919;c.x[31]=reinterpret_cast<uintptr_t>(arena.base)+arena.length-64;
      c.x[30]=engine.return_address();c.tpidr=0x12340;c.tpidrro=reinterpret_cast<uintptr_t>(arena.base);c.fpcr=0x400000;c.fpsr=0x10;c.v[8]={0x12345678,0xabcdef};
      auto handler=+[](void *raw,Engine &,Context &v,const Site &site){
        auto &p=*static_cast<Probe*>(raw);
        expect(tp()==p.tp && x18()==p.x18 && host_fp()==p.fp,"sampling probe host context");
        expect(v.x[18]==0x1818 && v.x[19]==0x1919 && v.tpidr==0x12340 && v.fpcr==0x400000 && v.fpsr==0x10 && v.v[8].lo==0x12345678 && v.v[8].hi==0xabcdef,"sampling probe guest context");
        if(site.id==0x70){
          const auto before=execution_sample_count(false);sample_active_executions();
          const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(1);
          while(execution_sample_count(false)==before && std::chrono::steady_clock::now()<end)std::this_thread::yield();
          p.host_ok=execution_sample_count(false)>before;
          p.ready.store(true,std::memory_order_release);
        }else expect(site.id==0x71 && v.x[1]==1,"sampling probe native continuation");
        v.pc=site.pc+4;return true;
      };
      const auto result=engine.execute_at(c,image,0,handler,&probe,0x1a01);sampler.join();
      expect(result==RunStatus::Returned && probe.host_ok && probe.guest_ok.load() && tp()==before_tp && x18()==before_x18 && host_fp()==before_fp,"sampling probe completion and context restore");
      gate("arm64_context","PASS");gate("poll_backedge","BEGIN");
      // Preserve BOTH original TBZ edges, registers and NZCV, with a real
      // native loop in a separate synthetic image. No game bytes needed.
      Module poll_module=m;poll_module.name="poll-fixture";
      const uint32_t loop[]={0x52800001,0x11000421,0x71000c3f,0x1a9f17e0,0x3607ffa0,0xd65f03c0};
      std::memcpy(poll_module.segments[0].bytes.data(),loop,sizeof(loop));
      MappedImage poll_image(poll_module,0x5300000000ull,Engine::kStubReserve);
      Engine poll_engine(poll_image,RelocationSummary{},true);
      poll_engine.add_poll_backedge(poll_image,16,loop[4]);poll_engine.seal();
      Context poll_context{};poll_context.x[31]=reinterpret_cast<uintptr_t>(arena.base)+arena.length-64;
      poll_context.x[30]=poll_engine.return_address();poll_context.x[18]=0x1818;poll_context.x[19]=0x1919;
      poll_context.tpidr=0x12340;poll_context.tpidrro=reinterpret_cast<uintptr_t>(arena.base);
      poll_context.fpcr=0x400000;poll_context.fpsr=0x10;poll_context.v[8]={0x12345678,0xabcdef};
      unsigned taken=0;
      auto poll_handler=+[](void *opaque,Engine &,Context &v,const Site &site){
        auto &count=*static_cast<unsigned*>(opaque);++count;
        expect(site.kind==SiteKind::PollBackedge && v.x[0]==0 && v.x[1]==count && v.nf==1 && !v.zf &&
          v.x[18]==0x1818 && v.x[19]==0x1919 && v.tpidr==0x12340 && v.fpcr==0x400000 && v.fpsr==0x10 && v.v[8].lo==0x12345678,
          "poll taken edge and complete register context");
        v.pc=site.semantic_return_pc;return true;
      };
      const auto poll_result=poll_engine.execute_at(poll_context,poll_image,0,poll_handler,&taken,0x1a02);
      expect(poll_result==RunStatus::Returned && taken==2 && poll_context.x[0]==1 && poll_context.x[1]==3 &&
        poll_context.zf && tp()==before_tp && x18()==before_x18 && host_fp()==before_fp,"poll fallthrough and host restore");
      gate("poll_backedge","PASS");gate("nvn_observer","BEGIN");
      Module observe_module=m;observe_module.name="nvn-observe-fixture";
      // B to body, ADD X0,X0,#1, RET. The observer must preserve LR/SP/NZCV.
      const uint32_t observe_words[]={0x14000001,0x91000400,0xd65f03c0};
      std::memcpy(observe_module.segments[0].bytes.data(),observe_words,sizeof(observe_words));
      MappedImage observe_image(observe_module,0x5500000000ull,Engine::kStubReserve);
      Engine observe_engine(observe_image,RelocationSummary{},true);
      expect(observe_engine.add_nvn_observer(observe_image,0,"nvnBootstrapLoader"),"NVN branch observer");
      expect(observe_engine.add_nvn_observer(observe_image,4,"nvnDeviceInitialize"),"NVN displaced ADD observer");
      expect(!observe_engine.add_nvn_observer(observe_image,8,"nvnQueueSubmitCommands"),"NVN unsupported RET observer rejected");
      observe_engine.seal();Context oc{};oc.x[0]=41;oc.x[18]=0x1818;oc.x[31]=reinterpret_cast<uintptr_t>(arena.base)+arena.length-64;
      const auto sp=oc.x[31];oc.x[30]=observe_engine.return_address();oc.set_nzcv(0xa0000000);oc.tpidr=0x12340;oc.v[8]={0x55,0x66};
      expect(observe_engine.execute_at(oc,observe_image,0,nullptr,nullptr,0x1b02)==RunStatus::Returned && oc.x[0]==42 && oc.x[31]==sp &&
        oc.nzcv()==0xa0000000 && oc.x[18]==0x1818 && oc.tpidr==0x12340 && oc.v[8].lo==0x55 && tp()==before_tp && x18()==before_x18 && host_fp()==before_fp,"transparent NVN observer");
      gate("nvn_observer","PASS");gate("nvn_live_resolution","BEGIN");
      // Real AArch64 control flow: caller -> original bootstrap -> wrapper ->
      // original GetProcAddress -> returned proc wrapper -> original ADD/RET.
      // No synthetic resolver return is supplied by the host.
      Module bridge_module=m;bridge_module.name="nvn-live-fixture";
      constexpr uint64_t nb=0x5600000000ull;
      const char bridge_names[]="nvnDeviceGetProcAddress\0nvnDeviceInitialize";
      std::memcpy(bridge_module.segments[1].bytes.data(),bridge_names,sizeof bridge_names);
      auto bw=[&](unsigned off,uint32_t word){std::memcpy(bridge_module.segments[0].bytes.data()+off,&word,4);};
      bw(0,encode_adr(nb,nb+0x10,0));bw(4,0xd65f03c0); // bootstrap
      bw(0x10,encode_adr(nb+0x10,nb+0x20,0));bw(0x14,0xd65f03c0); // getter
      bw(0x20,0x91000400);bw(0x24,0xd65f03c0); // real proc
      // Save caller LR in callee-saved X19, as these fixture functions do not touch it.
      bw(0x40,0xaa1e03f3);bw(0x44,encode_adr(nb+0x44,nb+0x1000,0));
      bw(0x48,encode_branch(nb+0x48,nb,true));bw(0x4c,0xaa0003f4);
      bw(0x50,encode_adr(nb+0x50,nb+0x1000+sizeof("nvnDeviceGetProcAddress"),1));
      bw(0x54,0xaa1f03e0);bw(0x58,0xd63f0280); // BLR X20
      bw(0x5c,0xaa0003f4);bw(0x60,0xd2800520); // MOV X0,#41
      bw(0x64,0xd63f0280);bw(0x68,0xaa1303fe);bw(0x6c,0xd65f03c0);
      MappedImage bi(bridge_module,nb,Engine::kStubReserve);Engine be(bi,RelocationSummary{},true);
      be.enable_nvn_live_resolution(bi,4);
      expect(be.add_nvn_observer(bi,0,"nvnBootstrapLoader"),"live bootstrap observer");
      be.prepare_entry(bi,0x40);be.seal();Context bc{};bc.x[31]=sp;bc.x[30]=be.return_address();bc.x[18]=0x1818;bc.tpidr=0x12340;bc.set_nzcv(0xa0000000);bc.v[8]={0x55,0x66};
      expect(be.execute_at(bc,bi,0x40,nullptr,nullptr,0x1b03)==RunStatus::Returned && bc.x[0]==42 && bc.x[31]==sp &&
        bc.x[20]!=nb+0x20 && bc.x[20]>=nb+0x3000 && bc.nzcv()==0xa0000000 && bc.x[18]==0x1818 && bc.tpidr==0x12340 && bc.v[8].lo==0x55 && tp()==before_tp && x18()==before_x18 && host_fp()==before_fp,
        "original resolver and wrapped original proc return, context preserved");
      gate("nvn_live_resolution","PASS");gate("nvn_host_objects","BEGIN");
      // Native original getters -> native initializer -> verified host query.
      // The fixture uses real builder loads and a native write, never a forged return.
      Module om=m;om.name="nvn-object-fixture";
      constexpr uint64_t ob=0x5700000000ull;
      auto ow=[&](unsigned off,uint32_t word){std::memcpy(om.segments[0].bytes.data()+off,&word,4);};
      const char *onames[]={"nvnMemoryPoolInitialize","nvnMemoryPoolFinalize","nvnMemoryPoolBuilderGetMemory","nvnMemoryPoolBuilderGetSize","nvnMemoryPoolBuilderGetFlags","nvnMemoryPoolGetSize"};
      const unsigned targets[]={0x200,0x220,0x230,0x240,0x250,0x260};
      unsigned ro=0;std::array<unsigned,6> names_off{};
      for(unsigned i=0;i<6;++i){names_off[i]=0x1000+ro;const auto n=std::strlen(onames[i])+1;std::memcpy(om.segments[1].bytes.data()+ro,onames[i],n);ro+=n;}
      const unsigned boot_name=0x1000+ro;std::memcpy(om.segments[1].bytes.data()+ro,"nvnDeviceGetProcAddress",sizeof("nvnDeviceGetProcAddress"));
      ow(0,encode_adr(ob,ob+0x20,0));ow(4,0xd65f03c0);
      unsigned rp=0x20;auto emit_res=[&](uint32_t w){ow(rp,w);rp+=4;};
      for(unsigned i=0;i<6;++i){emit_res(encode_adr(ob+rp,ob+names_off[i],2));emit_res(0xeb02003f);emit_res(0x54000061);emit_res(encode_adr(ob+rp,ob+targets[i],0));emit_res(0xd65f03c0);}
      emit_res(0xd2800000);emit_res(0xd65f03c0);
      ow(0x200,0xf9400422);ow(0x204,0xf9000002);ow(0x208,0x52800020);ow(0x20c,0xd65f03c0);
      ow(0x220,0xd65f03c0);
      ow(0x230,0xf9400000);ow(0x234,0xd65f03c0);
      ow(0x240,0xf9400400);ow(0x244,0xd65f03c0);
      ow(0x250,0xb9401000);ow(0x254,0xd65f03c0);
      ow(0x260,0xf9400000);ow(0x264,0xd65f03c0);
      unsigned cp=0x300;auto emit_call=[&](uint32_t w){ow(cp,w);cp+=4;};
      auto adr=[&](unsigned off,unsigned reg){emit_call(encode_adr(ob+cp,ob+off,reg));};
      auto mov=[&](unsigned d,unsigned src){emit_call(0xaa0003e0u|(src<<16)|d);};
      auto blr=[&](unsigned reg){emit_call(0xd63f0000u|(reg<<5));};
      mov(19,30);adr(boot_name,0);emit_call(encode_branch(ob+cp,ob,true));mov(20,0);
      for(unsigned i=0;i<6;++i){adr(names_off[i],1);mov(0,31);blr(20);if(i==0)mov(21,0);if(i==1)mov(23,0);if(i==5)mov(22,0);}
      adr(0x2000,0);adr(0x2020,1);blr(21);mov(24,0);
      adr(0x2000,0);blr(22);mov(25,0);
      adr(0x2000,0);blr(22);mov(26,0);
      adr(0x2000,0);blr(23);mov(30,19);emit_call(0xd65f03c0);
      const uint64_t builder[]={ob+0x2080,0x10000,3};std::memcpy(om.segments[2].bytes.data()+0x20,builder,sizeof builder);
      MappedImage oi(om,ob,Engine::kStubReserve);Engine oe(oi,RelocationSummary{},true);
      oe.enable_nvn_live_resolution(oi,16,true);expect(oe.add_nvn_observer(oi,0,"nvnBootstrapLoader"),"object bootstrap observer");
      oe.prepare_entry(oi,0x300);oe.seal();Context oc2{};oc2.x[31]=sp;oc2.x[30]=oe.return_address();oc2.x[18]=0x1818;oc2.tpidr=0x12340;oc2.set_nzcv(0xa0000000);oc2.v[8]={0x55,0x66};
      expect(oe.execute_at(oc2,oi,0x300,nullptr,nullptr,0x1b04)==RunStatus::Returned &&
             oc2.x[24]==1 && oe.nvn_object_stats()[0]==1, "NVN objeto: init original publicado");
      gate("nvn_host_objects","PASS");gate("nvn_original_getters","BEGIN");
      expect(oc2.x[25]==0x10000 && oc2.x[26]==0x10000 &&
             oe.nvn_object_stats()==std::array<uint64_t,3>{1,1,1} && oc2.x[31]==sp &&
             oc2.x[18]==0x1818 && oc2.tpidr==0x12340 && oc2.v[8].lo==0x55 &&
             tp()==before_tp && x18()==before_x18 && host_fp()==before_fp,
             "NVN objeto: getters originais, query host e contexto");
      gate("nvn_original_getters","PASS");gate("nvn_host_commands","BEGIN");
      // Original command buffer lifecycle and submit: native code writes a
      // sentinel and returns its own handle; host owns a parallel command list.
      Module cm=m;cm.name="nvn-command-fixture";constexpr uint64_t cbbase=0x5800000000ull;
      const char *cnames[]={"nvnCommandBufferInitialize","nvnCommandBufferBeginRecording","nvnCommandBufferClearColor","nvnCommandBufferEndRecording","nvnQueueSubmitCommands","nvnCommandBufferBindChannelMaskState","nvnChannelMaskStateGetChannelMask"};
      const unsigned ct[]={0x200,0x220,0x230,0x240,0x250,0x260,0x270};std::array<unsigned,7> cno{};unsigned cro=0;
      auto cw=[&](unsigned off,uint32_t word){std::memcpy(cm.segments[0].bytes.data()+off,&word,4);};
      for(unsigned j=0;j<7;++j){cno[j]=0x1000+cro;const auto n=std::strlen(cnames[j])+1;std::memcpy(cm.segments[1].bytes.data()+cro,cnames[j],n);cro+=n;}
      const unsigned cboot=0x1000+cro;std::memcpy(cm.segments[1].bytes.data()+cro,"nvnDeviceGetProcAddress",sizeof("nvnDeviceGetProcAddress"));
      cw(0,encode_adr(cbbase,cbbase+0x20,0));cw(4,0xd65f03c0);unsigned crp=0x20;
      auto ce_res=[&](uint32_t w){cw(crp,w);crp+=4;};
      for(unsigned j=0;j<7;++j){ce_res(encode_adr(cbbase+crp,cbbase+cno[j],2));ce_res(0xeb02003f);ce_res(0x54000061);ce_res(encode_adr(cbbase+crp,cbbase+ct[j],0));ce_res(0xd65f03c0);}ce_res(0xd2800000);ce_res(0xd65f03c0);
      cw(0x200,0x52800020);cw(0x204,0xd65f03c0);cw(0x220,0xd65f03c0);
      cw(0x230,0xb9400043);cw(0x234,0xb9000003);cw(0x238,0xd65f03c0); // copy first color word into native object
      cw(0x240,0xd2804680);cw(0x244,0xd65f03c0); // MOV X0,#0x234
      cw(0x250,0xf9400043);cw(0x254,0xf9000003);cw(0x258,0xd65f03c0); // original queue consumes real handle
      cw(0x260,0xd65f03c0);
      cw(0x270,0x52800026);cw(0x274,0xb9000046);cw(0x278,0xb9000066);cw(0x27c,0xb9000086);cw(0x280,0xb90000a6);cw(0x284,0xd65f03c0);
      unsigned ccp=0x300;auto cc_emit=[&](uint32_t w){cw(ccp,w);ccp+=4;};
      auto cc_adr=[&](unsigned off,unsigned reg){cc_emit(encode_adr(cbbase+ccp,cbbase+off,reg));};
      auto cc_mov=[&](unsigned d,unsigned src){cc_emit(0xaa0003e0u|(src<<16)|d);};auto cc_blr=[&](unsigned reg){cc_emit(0xd63f0000u|(reg<<5));};
      cc_mov(19,30);cc_adr(cboot,0);cc_emit(encode_branch(cbbase+ccp,cbbase,true));cc_mov(20,0);
      for(unsigned j=0;j<7;++j){cc_adr(cno[j],1);cc_mov(0,31);cc_blr(20);cc_mov(21+j,0);}
      cc_adr(0x2000,0);cc_mov(1,31);cc_blr(21);cc_adr(0x2000,0);cc_blr(22);
      cc_adr(0x2000,0);cc_mov(1,31);cc_adr(0x2040,2);cc_emit(0xd28001e3);cc_blr(23);
      cc_adr(0x2000,0);cc_adr(0x2040,1);cc_blr(26);
      cc_adr(0x2000,0);cc_blr(24);cc_adr(0x2060,2);cc_emit(0xf9000040); // store native handle
      cc_adr(0x2080,0);cc_emit(0xd2800021);cc_adr(0x2060,2);cc_blr(25);cc_mov(30,19);cc_emit(0xd65f03c0);
      const uint32_t color[]={0x3f800000,0,0,0x3f800000};std::memcpy(cm.segments[2].bytes.data()+0x40,color,sizeof color);
      MappedImage ci(cm,cbbase,Engine::kStubReserve);Engine ce(ci,RelocationSummary{},true);
      ce.enable_nvn_live_resolution(ci,16,false,true);expect(ce.add_nvn_observer(ci,0,"nvnBootstrapLoader"),"command bootstrap observer");
      ce.set_nvn_command_reader([&](uint64_t addr,std::span<uint8_t> out){if(addr==sp-64&&out.size()==64){std::memcpy(out.data(),reinterpret_cast<void*>(addr),64);return true;}if(addr<cbbase+0x2000||addr-cbbase>0x3000||out.size()>0x3000-(addr-cbbase))return false;std::memcpy(out.data(),ci.at(addr-cbbase,out.size()),out.size());return true;});
      std::array<uint8_t,64> scratch_sentinel{};scratch_sentinel.fill(0xab);std::memcpy(reinterpret_cast<void*>(sp-64),scratch_sentinel.data(),64);
      std::vector<std::array<uint8_t,64>> scratch_writes;
      ce.set_nvn_state_scratch([&](uint64_t addr,std::span<const uint8_t> out) {
        if(addr!=sp-64 || out.size()!=64)return false;
        scratch_writes.emplace_back();
        std::copy(out.begin(),out.end(),scratch_writes.back().begin());
        std::memcpy(reinterpret_cast<void*>(addr),out.data(),64);
        return true;
      });
      ce.prepare_entry(ci,0x300);ce.seal();Context cc{};cc.x[31]=sp;cc.x[30]=ce.return_address();cc.x[18]=0x1818;cc.tpidr=0x12340;cc.set_nzcv(0xa0000000);cc.v[8]={0x55,0x66};
      expect(ce.execute_at(cc,ci,0x300,nullptr,nullptr,0x1b05)==RunStatus::Returned,"native command recording and submit");
      const auto cs=ce.nvn_command_stats();uint32_t native_color=0;uint64_t native_handle=0;std::memcpy(&native_color,ci.at(0x2000,4),4);std::memcpy(&native_handle,ci.at(0x2080,8),8);
      expect(cs.buffers==1 && cs.lists==1 && cs.commands==2,
             "NVN recording: duas operações");
      const auto list=ce.nvn_command_list_snapshot(0x234);
      expect(list && list->buffer==cbbase+0x2000 && list->generation && list->complete &&
             list->commands.size()==2 && list->commands[0].name=="nvnCommandBufferClearColor" &&
             list->commands[0].x[3]==15 && list->commands[0].blobs.size()==1 &&
             list->commands[0].blobs[0].argument==2 && list->commands[0].blobs[0].bytes.size()==sizeof color &&
             std::memcmp(list->commands[0].blobs[0].bytes.data(),color,sizeof color)==0 &&
             native_color==color[0], "NVN recording: payload e efeito do clear original");
      gate("nvn_host_commands","PASS");gate("nvn_state_getters","BEGIN");
      const auto &mask=list->commands[1];
      expect(mask.name=="nvnCommandBufferBindChannelMaskState" && mask.decoded && !mask.read_failed &&
             cs.states==1 && mask.blobs.size()==1 && mask.blobs[0].argument==64 &&
             mask.blobs[0].bytes.size()==32*sizeof(uint64_t), "NVN gravação: snapshot ChannelMask");
      for(size_t i=0;i<32;++i) {
        uint64_t component=0;
        std::memcpy(&component,mask.blobs[0].bytes.data()+i*sizeof component,sizeof component);
        expect(component==1,"NVN getter: quatro saídas reais por alvo");
      }
      // O trampoline salva X16/X17 e a entrada comum salva X0/X1.
      // Os 32 bytes abaixo de SP já pertencem à transição neste ponto.
      expect(scratch_writes.size()==10,"NVN getter: snapshot, oito chamadas e restauração");
      expect(std::equal(scratch_writes.front().begin(),scratch_writes.front().begin()+32,scratch_sentinel.begin()),
             "NVN getter: sentinela fora dos spills do trampoline");
      expect(scratch_writes.front()==scratch_writes.back(),"NVN getter: restauração exata dos 64 bytes salvos");
      expect(std::all_of(scratch_writes.begin()+1,scratch_writes.end()-1,
                         [](const auto &bytes){return bytes==std::array<uint8_t,64>{};}),
             "NVN getter: scratch zerado antes de cada chamada original");
      gate("nvn_state_getters","PASS");gate("nvn_submit","BEGIN");
      expect(cs.submits==1 && cs.matched==1 && cs.returned==1 && native_handle==0x234 &&
             cc.x[31]==sp && cc.x[18]==0x1818 && cc.tpidr==0x12340 && cc.v[8].lo==0x55 &&
             cc.nzcv()==0x60000000 && tp()==before_tp && x18()==before_x18 && host_fp()==before_fp,
             "NVN submit: handle, retorno original e contexto preservados");
      gate("nvn_submit","PASS");gate("nvn_shader_capture","BEGIN");
      {
        // Prova de contrato com bytes locais, sem atribuir execução ao shader.
        std::array<uint8_t,0x900> shader{};
        constexpr uint64_t src=0x1000;
        const uint64_t descriptor[]={0x500000000ull,src+0x40};
        const uint32_t magic=0x98761234, fields[]={0x70,0x10,0x70,0x80,8};
        std::memcpy(shader.data(),descriptor,sizeof descriptor);
        std::memcpy(shader.data()+0x40,&magic,sizeof magic);
        std::memcpy(shader.data()+0x40+0x6f8,fields,sizeof fields);
        Context sc{};sc.x[0]=1;sc.x[1]=1;sc.x[2]=src;
        const auto captured=nvn_capture_command("nvnProgramSetShaders",sc,[&](uint64_t addr,std::span<uint8_t> out) {
          if(addr<src || addr-src>shader.size() || out.size()>shader.size()-(addr-src))return false;
          std::memcpy(out.data(),shader.data()+addr-src,out.size());return true;
        });
        const auto stages=nvn_shader_stages(captured);
        expect(stages && stages->size()==1 && (*stages)[0].gpu==descriptor[0] &&
               (*stages)[0].start==8 && (*stages)[0].const_offset==0x70 &&
               (*stages)[0].control.size()==0x880,"NVN shader: pareamento e limites do controle");
      }
      gate("nvn_shader_capture","PASS");
      bool clear_probe=false;
#ifdef __ANDROID__
      if(std::getenv("NS4_NVN_HOST_COMMANDS")) {
        gate("nvn_private_vulkan","BEGIN");
        NvnClearWork test{1,1,4,3,{1,0.5f,0,1}};
        expect(execute_nvn_private_clear(test),"private Vulkan clear and readback");
        clear_probe=true;gate("nvn_private_vulkan","PASS");
      } else gate("nvn_private_vulkan","NOT_APPLICABLE");
#else
      gate("nvn_private_vulkan","NOT_APPLICABLE");
#endif
      std::cout<<"{\"status\":\"NCE_SAMPLING_PROBE_PASS\",\"poll_backedge_pass\":true,\"nvn_observer_pass\":true,\"nvn_live_resolution_pass\":true,\"nvn_host_objects_pass\":true,\"nvn_host_commands_pass\":true,\"nvn_state_getters_pass\":true,\"nvn_private_clear_probe\":"<<(clear_probe?"true":"false")<<",\"original_game_execution\":false}\n";return 0;
    }
#endif
    if(argc==4 && std::string_view(argv[1])=="--nvn-inventory") {
      std::ifstream f(argv[3]);std::string name,hash;unsigned count=0;
      while(f>>name>>hash) {
        if(name=="@npdm")continue;
        expect(name=="main"||name=="sdk"||name=="rtld"||name=="subsdk0"||name=="subsdk1"||name=="subsdk2","NVN inventory module");
        auto module=load_nso(std::string(argv[2])+"/"+name,hash,name);
        if(name=="sdk")expect(module.sha256==kSdkSha256,"NVN inventory SDK identity");
        for(const auto &literal:nvn_literal_names(module))std::cout<<"NVN_LITERAL "<<name<<' '<<literal<<'\n';
        for(const auto &sym:module.symbols)if(nvn_proc_name(sym.name))
          std::cout<<"NVN_SYMBOL "<<name<<' '<<sym.name<<' '<<sym.section<<' '<<sym.value<<' '<<sym.size<<'\n';
        ++count;
      }
      expect(count==6,"NVN inventory six modules");
      std::cout<<"NVN_INVENTORY_PASS\n";return 0;
    }
#if defined(__aarch64__)
    if(argc==4 && std::string_view(argv[1])=="--nvn-resolver-probe") {
      // Isolated SDK image: no nnMain, no NVDRV, no calls to guessed HLE.
      // If the resolver needs initialized SDK state, the probe is unavailable;
      // the normal boot still has its own independent clean image.
      auto module=load_nso(argv[2],kSdkSha256,"sdk");
      const auto off=nvn_export(module,"nvnBootstrapLoader");expect(bool(off),"original NVN bootstrap export");
      constexpr uint64_t base=0x5400000000ull;
      MappedImage image(module,base,Engine::kStubReserve);
      const auto rel=image.apply_internal_relocations(false);
      Engine engine(image,rel);engine.prepare_entry(image,*off);engine.seal();
      Arena arena(base);std::ifstream names(argv[3]);std::string name;unsigned total=0,resolved=0;
      while(names>>name) {
        expect(nvn_proc_name(name)&&total<1024,"bounded NVN resolver request");
        ++total;std::memcpy(arena.base,name.c_str(),name.size()+1);
        Context c{};c.x[0]=reinterpret_cast<uintptr_t>(arena.base);c.x[31]=reinterpret_cast<uintptr_t>(arena.base)+arena.length-64;
        c.x[30]=engine.return_address();
        std::cout<<"NVN_RESOLVE_BEGIN "<<name<<std::endl;
        expect(engine.execute_at(c,image,*off,nullptr,nullptr,0x1b01)==RunStatus::Returned,"original NVN resolver RET");
        if(c.x[0]>=base && nvn_text_address(module,c.x[0]-base)) {
          ++resolved;std::cout<<"NVN_RESOLVED "<<name<<' '<<c.x[0]-base<<std::endl;
        } else std::cout<<"NVN_UNRESOLVED "<<name<<std::endl;
      }
      expect(total>0,"NVN resolver requests");
      std::cout<<"NVN_RESOLVER_DONE total="<<total<<" resolved="<<resolved<<std::endl;return 0;
    }
#endif
    expect(argc >= 4, "exefs manifest mode base");
    uint64_t gb = argc > 4 ? std::stoull(argv[4], nullptr, 0) : 0x7000000000ull;
    const std::string stage = argc > 5 ? argv[5] : "pre-query";
    expect(stage == "pre-query" || stage == "query" || stage == "priority" || stage == "setup-entry" ||
               stage == "setup-return" || stage == "thread-id" || stage == "impl-return" || stage == "tlr-store" || stage == "threadmanager-return" || stage == "sdk-progress" || stage == "sdk-accounted" || stage == "rtld-entry" || stage == "rtld-discover" || stage == "rtld-sparse" || stage == "rtld-zero-body" || (stage=="rtld-sdk" || stage=="rtld-sm" || (stage=="rtld-resources" || (stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native"))))),
           "etapa");
    const unsigned profile = argc > 6 ? std::stoul(argv[6]) : 0;
    expect(profile < 2, "perfil");
    [[maybe_unused]] const bool pre = stage == "pre-query";
    const bool completion = stage=="threadmanager-return" || stage=="sdk-progress" || stage=="sdk-accounted";
    const bool compact=completion && argc>7 && std::string(argv[7])=="compact";
    (void)compact;
    const bool tls_path = stage == "impl-return" || stage == "tlr-store" || completion || (stage=="rtld-sdk" || stage=="rtld-sm" || (stage=="rtld-resources" || (stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native")))));
    const bool setup_path = stage == "setup-entry" || stage == "setup-return" || stage == "thread-id" || tls_path;
    [[maybe_unused]] const uint64_t stop = stage=="threadmanager-return" ? 0x339d7c : stage=="sdk-accounted" ? 0x389818 : stage=="sdk-progress" ? 0x3899b0 : stage == "impl-return" ? 0x3349b0 : stage == "tlr-store" ? 0x3349e4 : stage == "setup-entry" ? 0x333fb0 : stage == "setup-return" ? 0x3385bc : stage == "thread-id" ? 0x3385d0 : pre                ? 0x389818
                                           : stage == "query" ? 0x338574
                                                              : 0x3385a8;
    [[maybe_unused]] const uint32_t stopword = stage=="threadmanager-return" ? 0x91096260 : stage=="sdk-accounted" ? 0xd40000c1 : stage=="sdk-progress" ? 0xd4000521 : stage == "impl-return" ? 0x91072275 : stage == "tlr-store" ? 0x528c8c28 : stage == "setup-entry" ? 0xf81b0ff9 : stage == "setup-return" ? 0x940144f0 : stage == "thread-id" ? 0xd53bd068 : pre                ? 0xd40000c1
                                               : stage == "query" ? 0xf9464ab5
                                                                  : 0x9407fbe2;
    std::unique_ptr<Arena> tlr_arena;
    if (tls_path) {
      const bool expanded_tlr=stage=="rtld-native" && argc>7 && std::string_view(argv[7])=="multipage";
#ifdef NS4_ANDROID_GAME
      if(android_game) tlr_arena=reserve_android_tlr(expanded_tlr?32768:4096);
      else
#endif
      tlr_arena = std::make_unique<Arena>(0,0x08020000,expanded_tlr?32768:4096);
    }
    std::ifstream f(argv[2]);
    std::vector<Module> modules;
    std::string name, hash, npdm;
    while (f >> name >> hash) {
      if (name == "@npdm") {
        npdm = hash;
        continue;
      }
      expect(name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") ==
                 std::string::npos,
             "nome");
      modules.push_back(
          load_nso(std::string(argv[1]) + "/" + name, hash, name));
    }
    auto meta = inspect_npdm(std::string(argv[1]) + "/main.npdm", npdm);
    expect(meta.program_id == 0x01006cf00cf60000ull, "TitleID");
    const auto stack_geometry=main_stack_geometry(gb,stage=="rtld-native"?meta.stack_size:65536);
    expect(bool(stack_geometry),"geometria da pilha NPDM / fixture");
    Arena arena(gb,stack_geometry->base-gb,size_t(stack_geometry->size));
    if(stage=="rtld-native") {
      // Arena CodeData modelada: preserva SP inicial e snapshot, não finge charge KProcess.
      std::fprintf(stderr,"MAIN_STACK_MAPPING base=%" PRIx64 " size=%" PRIx64 " initial_sp=%" PRIx64 " snapshot_base=%" PRIx64 " npdm_size=%x\n",
        stack_geometry->base,stack_geometry->size,stack_geometry->initial_sp,stack_geometry->snapshot_base,meta.stack_size);
    }
    LayoutOptions options;
    options.guest_base = gb;
    options.module_offsets = {{"main", 0}, {"sdk", 0x4a000000}};
    ModuleAddressSpace space(std::move(modules), options);
    auto logical = fixture_process_layout(
        0x4e5334, gb, meta, space.plan(),
        {{"controlled-stack",
          reinterpret_cast<uintptr_t>(arena.base) - arena.page,
          reinterpret_cast<uintptr_t>(arena.base) + arena.length + arena.page}});
    if (tls_path) {
      logical.kernel_map_start=0x08000000;logical.kernel_map_size=0x1000000000;
      auto start = reinterpret_cast<uintptr_t>(tlr_arena->base);
      logical.auxiliary.push_back({"modeled-tlr-page",start-tlr_arena->page,start+tlr_arena->length+tlr_arena->page});
      logical.memory_regions.push_back({logical.owner,start,tlr_arena->length,12,0,3,0,0,false,true});
    }
    logical.memory_regions.push_back({logical.owner,
                                      reinterpret_cast<uintptr_t>(arena.base),
                                      arena.length, 4, 0, 3, 0, 0, true});
    if (mode == "bad-layout-owner")
      logical.owner ^= 1;
    if (mode == "bad-width")
      logical.address_bits = 36;
    if (mode == "bad-overflow")
      logical.aslr_size = UINT64_MAX;
    if (mode == "bad-alignment")
      logical.stack_start += 4096;
    if (mode == "bad-collision")
      logical.auxiliary.push_back({"collision",
                                   logical.modules[0].reservation_begin,
                                   logical.modules[0].reservation_end});
    if (completion || (stage=="rtld-sdk" || stage=="rtld-sm" || (stage=="rtld-resources" || (stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native")))))) {logical.alias_start=0x2000000000;logical.alias_size=0x1000000000;}
    if (stage=="sdk-accounted" || (stage=="rtld-sdk" || stage=="rtld-sm" || (stage=="rtld-resources" || (stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native")))))) {
      // Orçamento controlado de 2 GiB. Charge de código = união de páginas dos
      // segmentos inicializados; BSS virtual, guards e pools não são consumo.
      // Sem heap/MapPhysicalMemory e sem stack principal Horizon instanciada.
      uint64_t code_charge=0;
      for (const auto &module:space.modules()) {
        std::vector<std::pair<uint64_t,uint64_t>> ranges;
        for (const auto &seg:module.segments) if (!seg.bytes.empty())
          ranges.push_back({seg.offset&~4095ull,(seg.offset+seg.bytes.size()+4095)&~4095ull});
        std::sort(ranges.begin(),ranges.end());uint64_t high=0;
        for (auto [lo,hi]:ranges) {if(hi>high) code_charge+=hi-std::max(lo,high);high=std::max(high,hi);}
      }
      expect(code_charge<0x80000000,"orçamento comporta charge de código modelado");
      logical.accounting={logical.owner,1,1,0,code_charge,0,
                          0x80000000-code_charge,0x200000000,0,0,true};
      (void)non_system_memory(logical.accounting,logical.owner);
    }
    if((stage=="rtld-resources" || (stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native")))))bind_shared_application_resource(logical.accounting,logical.owner,meta);
    if((stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native"))))bind_process_core_capability(logical,meta);
    validate_process_layout(logical, 0x4e5334);
    if (!space.map_all(false)) {
      for (const auto &result : space.results())
        if (result.status == "BLOCKED")
          throw Error(result.error_code, result.name, 0, result.diagnostic);
      throw Error("MAP_BLOCKED", "test", 0, "admissao falhou");
    }
    if(mode=="query-audit") {
      for(size_t i=0;i<space.modules().size();++i)space.image(i)->seal();
      bind_module_query_view(logical,space);
      for(size_t i=0;i<space.modules().size();++i)for(size_t n=0;n<3;++n) {
        const auto &seg=space.modules()[i].segments[n];
        auto state=query_process_memory(logical,logical.owner,space.plan()[i].guest_base+seg.offset);
        expect(state.type==(n==2 ? 4u:3u) && state.permission==(n==0 ? 5u:n==1 ? 1u:3u),"NSO→Horizon autenticado");
      }
      std::cout<<"{\"status\":\"QUERY_MAP_VALIDATED\",\"generation\":"<<logical.query_generation<<",\"intervals\":[";
      for(size_t i=0;i<logical.query_intervals.size();++i){if(i)std::cout<<',';const auto &r=logical.query_intervals[i];
        std::cout<<"{\"base\":"<<r.base<<",\"size\":"<<r.size<<",\"type\":"<<r.type<<",\"permission\":"<<r.permission<<'}';}
      auto terminal=query_process_memory(logical,logical.owner,1ull<<39);
      space.clear();bool stale_rejected=false;
      try{(void)query_process_memory(logical,logical.owner,0);}catch(const Error &e){stale_rejected=e.code=="QUERY_STALE_GENERATION";}
      expect(stale_rejected,"view rejeita geração realmente desmontada");
      std::cout<<"],\"terminal_base\":"<<terminal.base<<",\"terminal_size\":"<<terminal.size
               <<",\"stale_generation_rejected\":true}\n";return 0;
    }
    if(stage=="rtld-entry" || stage=="rtld-discover" || stage=="rtld-sparse" || stage=="rtld-zero-body" || (stage=="rtld-sdk" || stage=="rtld-sm" || (stage=="rtld-resources" || (stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native")))))) {
#if defined(__aarch64__)
      std::shared_ptr<const RomfsStorage> romfs;
#ifdef NS4_ANDROID_GAME
      if(android_game)romfs=open_local_romfs(android_game->content,android_game->files);
      else
#endif
      if(stage=="rtld-native" && profile==1 && argc>10) {
        const auto port=std::stoul(argv[9]);
        expect(port>0 && port<=UINT16_MAX,"endpoint RomFS válido");
        romfs=connect_romfs(uint16_t(port),argv[10],meta.program_id);
      }
      return probe_rtld(space,arena,logical,stage=="rtld-discover" || stage=="rtld-sparse" || (stage=="rtld-sdk" || stage=="rtld-sm" || (stage=="rtld-resources" || (stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native"))))),stage=="rtld-sparse" || (stage=="rtld-sdk" || stage=="rtld-sm" || (stage=="rtld-resources" || (stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native"))))),stage=="rtld-zero-body",mode,(stage=="rtld-sdk" || stage=="rtld-sm" || (stage=="rtld-resources" || (stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native"))))),tlr_arena.get(),meta.priority,stage=="rtld-sm" || (stage=="rtld-resources" || (stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native")))),&meta,(stage=="rtld-resources" || (stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native")))),(stage=="rtld-applet" || (stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native"))),(stage=="rtld-alias" || (stage=="rtld-thread" || stage=="rtld-native")),(stage=="rtld-thread" || stage=="rtld-native"),stage=="rtld-native",stage=="rtld-native" && profile==1,stage=="rtld-native" && argc>7 && (std::string(argv[7])=="heap" || std::string(argv[7])=="multipage"),argc>7 && std::string(argv[7])=="multipage",argc>8 && std::string(argv[8])=="cache-mode",std::move(romfs));
#else
      throw Error("NCE_REQUIRES_AARCH64","rtld",0,"probe somente ARM64");
#endif
    }
    size_t si = 0;
    while (space.modules().at(si).name != "sdk")
      ++si;
    auto image = space.image(si);
    const auto &m = space.modules()[si];
    auto base = image->base();
    const uint32_t prefix[] = {0xd10303ff, 0xa90767fa, 0xa9085ff8, 0xa90957f6,
                               0xa90a4ff4, 0xa90b7bfd, 0x9102c3fd, 0xb0004808,
                               0xf9464908, 0xf9000100, 0xb0004800, 0xf9460800,
                               0xaa0103f6, 0x9407f687};
    const uint32_t plt[] = {0xb00037f0, 0xf9426e11, 0x91136210, 0xd61f0220};
    const uint32_t body[] = {0xd10103ff, 0xf9000bf5, 0xa9024ff4, 0xa9037bfd,
                             0x9100c3fd, 0xaa0003f3, 0x9407f62a};
    expect(!memcmp(image->at(0x537540, sizeof(plt)), plt, sizeof(plt)),
           "PLT original");
    expect(!memcmp(image->at(0x339ce0, sizeof(body)), body, sizeof(body)),
           "corpo original");
    if (mode == "bad-opcode") {
      uint32_t wrong = prefix[0] ^ 4;
      image->patch_text(0x339af0, &wrong, 4);
      expect(memcmp(image->at(0x339af0, 4), prefix, 4) != 0,
             "injecao alterou instrucao privada");
    }
    if (memcmp(image->at(0x339af0, sizeof(prefix)), prefix, sizeof(prefix)))
      throw Error("INSTRUCTION_AUTH", "sdk", 0x339af0, "prefixo diferente");
    auto ri = relocation_at(m, 0xc3ac90);
    auto &r = m.relocations[ri];
    auto &s = m.symbols[r.symbol];
    expect(r.type == 1025 && r.addend == 0 && s.section &&
               s.value == 0xccc500 && s.type == 1,
           "GLOB_DAT e objeto boot originais");
    auto oi = relocation_at(m, 0xc3ac10), ci = relocation_at(m, 0xc344d8);
    const auto &orx = m.relocations[oi];
    const auto &cr = m.relocations[ci];
    const auto &os = m.symbols[orx.symbol];
    const auto &cs = m.symbols[cr.symbol];
    expect(orx.type == 1025 && !orx.addend && os.section && os.type == 1 &&
               os.value == 0xccc018 && os.size == 1008,
           "storage autentico");
    expect(cr.type == 1026 && !cr.addend && cs.section && cs.type == 2 &&
               cs.value == 0x339ce0,
           "construtor autentico");
    expect(os.name == "_ZN2nn2os6detail26g_OsResourceManagerStorageE" &&
               cs.name == "_ZN2nn2os6detail17OsResourceManagerC2Ev",
           "identidades");
    auto rngi = relocation_at(m, 0xc34508),
         criticali = relocation_at(m, 0xc33ec8);
    expect(m.symbols[m.relocations[rngi].symbol].value == 0x33a0d0 &&
               m.relocations[rngi].type == 1026 && !m.relocations[rngi].addend,
           "RngManager original");
    expect(m.symbols[m.relocations[criticali].symbol].value == 0x339f10 &&
               m.relocations[criticali].type == 1026 &&
               !m.relocations[criticali].addend,
           "CriticalSection C1 original");
    const uint32_t rngprefix[] = {0xd10103ff, 0xf9000bf5, 0xa9024ff4,
                                  0xa9037bfd, 0x9100c3fd, 0xaa0003f3,
                                  0x9407f20e};
    const uint32_t wrapper[] = {0xf81f0fe0, 0xd4000521, 0xf94003e2,
                                0xf9000041, 0x910043ff, 0xd65f03c0};
    expect(!memcmp(image->at(0x33a0d0, sizeof(rngprefix)), rngprefix,
                   sizeof(rngprefix)),
           "prefixo Rng autenticado");
    expect(
        !memcmp(image->at(0x3899ac, sizeof(wrapper)), wrapper, sizeof(wrapper)),
        "wrapper autenticado");
    auto tinyi = relocation_at(m, 0xc34540),
         finali = relocation_at(m, 0xc367c8);
    expect(m.symbols[m.relocations[tinyi].symbol].value == 0x3a8a60 &&
               m.relocations[tinyi].type == 1026 &&
               !m.relocations[tinyi].addend,
           "TinyMt original");
    expect(m.symbols[m.relocations[finali].symbol].value == 0x3a8870 &&
               m.relocations[finali].type == 1026 &&
               !m.relocations[finali].addend,
           "Finalize original");
    Linker linker(space);
    std::vector<std::pair<size_t, size_t>> selected = {
        {si, ri}, {si, oi}, {si, ci}, {si, rngi}, {si, criticali}};
    selected.push_back({si, tinyi});
    selected.push_back({si, finali});
    for (uint64_t slot : {0xc34510ull, 0xc34518ull, 0xc34520ull})
      selected.push_back({si, relocation_at(m, slot)});
    for (auto dependency : std::vector<std::pair<uint64_t, uint64_t>>{
             {0xc34528, 0x334990}, {0xc34458, 0x338540}}) {
      auto ix = relocation_at(m, dependency.first);
      const auto &r = m.relocations[ix];
      expect(r.type == 1026 && !r.addend &&
                 m.symbols[r.symbol].value == dependency.second,
             "ThreadManager binding original");
      selected.push_back({si, ix});
    }
    if (tls_path) {
      auto expected=m.read(0x3385d0,32);
      expect(!memcmp(image->at(0x3385d0,32),expected.data(),32),"trecho TLS autenticado");
      expected=m.read(0x3349b0,56);
      expect(!memcmp(image->at(0x3349b0,56),expected.data(),56),"prefixo caller autenticado");
    }
    if (setup_path) {
      for (auto dependency : std::vector<std::pair<uint64_t,uint64_t>>{
               {0xc344d0,0x333fb0}, {0xc29d98,0x50a370}, {0xc33ed0,0x339910}}) {
        auto ix = relocation_at(m, dependency.first);
        const auto &rx = m.relocations[ix]; const auto &sym = m.symbols[rx.symbol];
        if (rx.type != 1026 || rx.addend || !sym.section || sym.type != 2 ||
            sym.binding != 1 || sym.value != dependency.second)
          throw Error("SETUP_RELOCATION_AUTH", "sdk", rx.offset, "binding original incompatível");
        expect(std::none_of(selected.begin(), selected.end(), [&](auto item){return item.second==ix;}),
               "sem duplicação de binding existente");
        selected.push_back({si,ix});
      }
      for (auto range : std::vector<std::pair<uint64_t,uint64_t>>{
               {0x333fb0,232},{0x50a370,312},{0x339910,8},{0x38997c,24},
               {0x537530,16},{0x5226c0,16},{0x536930,16},{0x3385a8,40}}) {
        auto expected = m.read(range.first,range.second);
        if (mode == "bad-setup-opcode" && range.first == 0x333fb0) {
          uint32_t wrong=0xd503201f; image->patch_text(range.first,&wrong,4);
        }
        if (memcmp(image->at(range.first,range.second),expected.data(),expected.size()))
          throw Error("SETUP_INSTRUCTION_AUTH","sdk",range.first,"bytes privados inesperados");
      }
    }
    if (mode == "missing-setup")
      std::erase_if(selected,[&](auto item){return m.relocations[item.second].offset==0xc344d0;});
    if (completion) {
      std::vector<std::pair<uint64_t,uint64_t>> deps={{0xc33ed8,0x339f30},{0xc33ee8,0x33a020}};
      if (stage=="sdk-progress" || stage=="sdk-accounted") deps.insert(deps.end(),{{0xc34530,0x334cf0},{0xc34538,0x3369a0},{0xc2e480,0x330be0},{0xc344a8,0x3369d0},{0xc32548,0x32e5e0},{0xc33f10,0x337cc0}});
      for (auto [slot,target]:deps) {
        auto ix=relocation_at(m,slot);const auto &r=m.relocations[ix];const auto &sym=m.symbols[r.symbol];
        if (r.type!=1026 || r.addend || !sym.section || sym.type!=2 || sym.value!=target)
          throw Error("COMPLETION_BINDING_AUTH","sdk",slot,"dependência original inválida");
        expect(std::none_of(selected.begin(),selected.end(),[&](auto item){return item.second==ix;}),"sem binding duplicado");
        selected.push_back({si,ix});
      }
    }
    if (mode=="missing-enter")
      std::erase_if(selected,[&](auto item){return m.relocations[item.second].offset==0xc33ed8;});
    if (mode == "missing-helper")
      std::erase_if(selected, [&](auto r) {
        return m.relocations[r.second].offset == 0xc34510;
      });
    if (mode == "missing-thread")
      std::erase_if(selected, [&](auto r) {
        return m.relocations[r.second].offset == 0xc34458;
      });
    if (mode == "missing")
      selected.clear();
    auto plan = linker.plan_selected(selected);
    plan.apply();
    plan.verify();
    for (auto pair : std::vector<std::pair<uint64_t, uint64_t>>{
             {0xc34528, 0x334990}, {0xc34458, 0x338540}})
      if (word(image->at(pair.first, 8)) != base + pair.second)
        throw Error("THREAD_REQUIRED_BINDING", "sdk", pair.first,
                    "ThreadManager/Impl não prontos");
    for (auto pair :
         std::vector<std::pair<uint64_t, uint64_t>>{{0xc34510, 0x339df0},
                                                    {0xc34518, 0x3366e0},
                                                    {0xc34520, 0x339e80},
                                                    {0xc33ec8, 0x339f10}})
      if (word(image->at(pair.first, 8)) != base + pair.second)
        throw Error("REQUIRED_BINDING", "sdk", pair.first,
                    "dependência transitiva não pronta");
    if (setup_path) {
      for (auto pair : std::vector<std::pair<uint64_t,uint64_t>>{
               {0xc344d0,0x333fb0},{0xc29d98,0x50a370},{0xc33ed0,0x339910}})
        if (word(image->at(pair.first,8)) != base + pair.second)
          throw Error("SETUP_REQUIRED_BINDING","sdk",pair.first,"fechamento incompleto");
      if (mode == "bad-setup-binding" || mode == "bad-condition-binding") {
        auto slot = mode == "bad-setup-binding" ? 0xc344d0 : 0xc33ed0;
        uint64_t wrong=word(image->at(slot,8))+4;
        memcpy(image->writable_data(slot,8),&wrong,8);plan.verify();
      }
    }
    if (completion) {
      if (word(image->at(0xc33ed8,8))!=base+0x339f30 || word(image->at(0xc33ee8,8))!=base+0x33a020)
        throw Error("COMPLETION_REQUIRED_BINDING","sdk",0xc33ed8,"Enter/Leave ausentes");
      if (mode=="bad-leave-binding") {uint64_t wrong=base+0x33a024;memcpy(image->writable_data(0xc33ee8,8),&wrong,8);plan.verify();}
    }
    uint64_t destination = word(image->at(r.offset, 8));
    expect(destination == base + s.value, "endereco efetivo ADRP/LDR");
    auto before = word(image->at(s.value, 8));
    expect(before == 0, "BSS boot original; sem escrita host");
    if (mode == "bad-thread-relocation") {
      uint64_t wrong = base + 0x334994;
      memcpy(image->writable_data(0xc34528, 8), &wrong, 8);
      plan.verify();
    }
    if (mode == "bad-helper") {
      uint64_t wrong = base + 0x339df4;
      memcpy(image->writable_data(0xc34510, 8), &wrong, 8);
      plan.verify();
    }
    if (mode == "bad-rng") {
      uint64_t wrong = base + 0x33a0d4;
      memcpy(image->writable_data(0xc34508, 8), &wrong, 8);
      plan.verify();
    }
    if (mode == "bad-relocation") {
      uint64_t wrong = destination + 8;
      memcpy(image->writable_data(r.offset, 8), &wrong, 8);
      plan.verify();
    }
    if (mode == "bad-constructor") {
      uint64_t wrong = base + cs.value + 4;
      memcpy(image->writable_data(cr.offset, 8), &wrong, 8);
      plan.verify();
    }
    if (mode == "bad-object") {
      uint64_t wrong = base + m.image_end + 4096;
      memcpy(image->writable_data(orx.offset, 8), &wrong, 8);
      plan.verify();
    }
    auto object = word(image->at(orx.offset, 8));
    expect(object == base + os.value &&
               word(image->at(cr.offset, 8)) == base + cs.value,
           "destinos resolvidos");
    expect(writable(object) && image->at(os.value, os.size), "this valido");
    for (size_t k = 0; k < os.size; ++k)
      expect(static_cast<const unsigned char *>(
                 image->at(os.value, os.size))[k] == 0,
             "objeto BSS original");
    auto argptr = reinterpret_cast<uintptr_t>(arena.base) + 0x1000;
    if (mode == "bad-pointer")
      argptr = 1;
    if (argptr < reinterpret_cast<uintptr_t>(arena.base) ||
        argptr + 16 > reinterpret_cast<uintptr_t>(arena.base) + 65536)
      throw Error("BOOT_ARGUMENT_POINTER", "test", argptr,
                  "X1 fixture fora da arena");
    if (mode == "protected")
      expect(!mprotect(reinterpret_cast<void *>(destination & ~uint64_t(4095)),
                       4096, PROT_READ),
             "proteger destino");
    if (!writable(destination))
      throw Error("BOOT_DESTINATION_PROTECTED", "sdk", s.value,
                  "destino nao RW");
    if (mode == "audit") {
      std::cout << "{\"status\":\"AUTHENTICATED\",\"symbol\":" << q(s.name)
                << ",\"layout\":{\"owner\":" << logical.owner
                << ",\"aslr_start\":" << logical.aslr_start
                << ",\"aslr_size\":" << logical.aslr_size
                << ",\"stack_start\":" << logical.stack_start
                << ",\"stack_size\":" << logical.stack_size
                << ",\"kernel_map_start\":" << logical.kernel_map_start
                << ",\"kernel_map_size\":" << logical.kernel_map_size
                << ",\"alias_start\":" << logical.alias_start << ",\"alias_size\":" << logical.alias_size << ",\"modules\":[";
      for (size_t j = 0; j < logical.modules.size(); ++j) {
        if (j)
          std::cout << ',';
        const auto &v = logical.modules[j];
        std::cout << "{\"name\":" << q(v.name) << ",\"base\":" << v.guest_base
                  << ",\"image_size\":" << v.image_size
                  << ",\"reservation_begin\":" << v.reservation_begin
                  << ",\"reservation_end\":" << v.reservation_end
                  << ",\"pool_begin\":" << v.pool_begin
                  << ",\"pool_size\":" << v.pool_size << '}';
      }
      std::cout << "]},\"symbol_index\":" << r.symbol
                << ",\"record\":" << r.record_offset << ",\"slot\":" << r.offset
                << ",\"destination\":" << s.value << ",\"selected_relocations\":" << selected.size() << ",\"new_bindings\":[";
      bool comma=false;
      for (const auto &w:plan.writes()) {
        const auto &rx=m.relocations[w.relocation];
        if (!completion || (rx.offset!=0xc33ed8 && rx.offset!=0xc33ee8 && rx.offset!=0xc34530 && rx.offset!=0xc34538 && rx.offset!=0xc2e480 && rx.offset!=0xc344a8 && rx.offset!=0xc32548 && rx.offset!=0xc33f10)) continue;
        if (comma) std::cout << ',';
        comma=true;
        std::cout << "{\"slot\":" << rx.offset << ",\"rela\":" << rx.record_offset
                  << ",\"symbol\":" << q(m.symbols[rx.symbol].name) << ",\"before\":" << w.before
                  << ",\"value\":" << w.value << ",\"readback\":" << word(image->at(rx.offset,8))
                  << ",\"rule\":" << q(w.resolution.rule) << '}';
      }
      std::cout << "]}\n";
      std::cout.flush();
      return 0;
    }
#if defined(__aarch64__)
    if (mode == "unused-missing-store") {
      uint32_t nop = 0xd503201f;
      image->patch_text(0x3899b8, &nop, 4);
      expect(word(image->at(0x3899b8, 8)) != 0, "injeção privada aplicada");
    }
    if (mode == "missing-page-store") {
      uint32_t nop = 0xd503201f;
      image->patch_text(0x389820, &nop, 4);
      uint32_t now;
      memcpy(&now, image->at(0x389820, 4), 4);
      expect(now == nop, "PageInfo store alterada somente na cópia privada");
    }
    if (mode == "missing-id-store") {
      uint32_t nop=0xd503201f; image->patch_text(0x389988,&nop,4);
    }
    if (mode == "tlr-original-load") {
      uint32_t wrong=0xf940fd08; // Cópia privada: LDR X8,[X8,#1F8].
      image->patch_text(0x3385d4,&wrong,4);
    }
    if (mode=="bad-release") {uint32_t mov_one=0x52800029;image->patch_text(0x33a060,&mov_one,4);}
    install_fatal_handlers();
    auto hosttp = tp(), hostx18 = x18();
    auto fp = host_fp();
    const auto &p = space.plan()[si];
    Engine engine(*image, plan, NcePool{p.pool_begin, size_t(p.pool_size)});
    if (mode == "bad-checkpoint") {
      engine.add_checkpoint(m.image_end + 4, 0);
      throw Error("FALSE_SUCCESS", "test", 0, "checkpoint aceito");
    }
    if (mode == "bad-range") {
      encode_branch(base + stop, base + m.image_end + 0x10000000);
      throw Error("FALSE_SUCCESS", "test", 0, "range aceito");
    }
    Boundary boundary{};
    boundary.pc = base + stop;
    boundary.word = stopword;
    boundary.pre = pre;
    boundary.base = base;
    boundary.mode = mode;
    boundary.completion=completion;
    boundary.arena = static_cast<uint8_t *>(arena.base);
    boundary.layout = logical;
    boundary.stage = stage;
    boundary.access = {
        logical.owner, reinterpret_cast<uintptr_t>(arena.base),
        std::span<uint8_t>(static_cast<uint8_t *>(arena.base), 65536)};
    boundary.storage_begin = base + os.value;
    boundary.storage_backing = static_cast<uint8_t *>(image->writable_data(os.value, os.size));
    boundary.boot_global =
        static_cast<uint8_t *>(image->writable_data(0xccc500, 8));
    boundary.thread.owner = logical.owner;
    boundary.thread.identity = boundary.thread.current_identity =
        0x4e534d41494e;
    boundary.thread.handle = 0x20001;
    boundary.thread.modeled_id = 0x1122334455667788ull;
    boundary.thread.fixture_thread_id = true;
    boundary.thread.generation = boundary.thread.current_generation = 1;
    boundary.thread.type = 1;
    boundary.thread.initial_priority = meta.priority;
    boundary.thread.effective_priority = meta.priority;
    boundary.thread.valid = boundary.thread.fixture_initial_main_thread = true;
    if (tls_path) {
      boundary.thread.guest_tlr = reinterpret_cast<uintptr_t>(tlr_arena->base)+0x200;
      boundary.thread.thread_pointer = boundary.thread.guest_tlr+0x2000;
      boundary.thread.modeled_bootstrap_tlr = true;
      boundary.tlr_access = {logical.owner,reinterpret_cast<uintptr_t>(tlr_arena->base),
                            std::span<uint8_t>(tlr_arena->base,4096)};
      memset(tlr_arena->base,0xa5,4096);
      memset(tlr_arena->base+0x200,0,512);
      initialize_guest_tlr(logical,boundary.thread,boundary.tlr_access);
      memcpy(boundary.initial_tlr.data(),tlr_arena->base+0x200,512);
    }
    boundary.process.owner = 0x4e5334;
    boundary.process.initialized = true;
    for (unsigned j = 0; j < 4; ++j)
      boundary.process.words[j] = entropy_profiles[profile][j];
    if (!pre && stage != "thread-id" && stage != "sdk-progress" && stage != "sdk-accounted")
      engine.add_checkpoint(stop, stopword);
    for (size_t i = 0; i < space.modules().size(); ++i)
      if (i != si)
        space.image(i)->seal();
    engine.seal();
    if(argc>7 && std::string(argv[7])=="query-view")bind_module_query_view(boundary.layout,space);
    Context c{};
    for (unsigned i = 0; i < 31; ++i)
      c.x[i] = 0xcafe000000000000ull + i;
    for (unsigned i = 0; i < 32; ++i)
      c.v[i] = {0x1122334455660000ull + i, 0x8877665544330000ull + i};
    c.x[0] = boundary.thread.handle;
    c.x[1] = argptr;
    c.x[18] = 0x1818181818181818ull;
    c.x[30] = engine.return_address();
    c.x[31] = reinterpret_cast<uintptr_t>(arena.base) + 0x8000;
    c.set_nzcv(0xa0000000);
    c.fpcr = 0x400000;
    c.fpsr = 0x08000001;
    c.tpidr = 0x1122334455667788;
    c.tpidrro = 0x8877665544332211;
    if (tls_path) {c.tpidr=0;c.tpidrro=boundary.thread.guest_tlr;}
    auto result = engine.execute(c, 0x339af0, checkpoint, &boundary);
    expect(result == RunStatus::Checkpoint && c.pc == base + stop &&
               engine.dispatch_count() == (stage=="sdk-accounted" ? 21 : stage=="sdk-progress" ? 19 : completion ? 17 : stage == "impl-return" ? 14 : stage == "tlr-store" ? 15 : stage == "thread-id" ? 12 : setup_path ? 11 : pre                ? 9
                                           : stage == "query" ? 10
                                                              : 11),
           "checkpoint e resumes exatos");
    expect(word(image->at(s.value, 8)) == 0x20001, "STR boot original");
    expect(c.x[22] == (stage == "tlr-store" ? c.x[19]+0x1d0 : argptr),
           "X22 segue as instruções originais do checkpoint");
    expect(boundary.responses.size() == (stage=="sdk-accounted" ? 15 : stage=="sdk-progress" ? 13 : tls_path ? 11 : stage == "thread-id" ? 11 : setup_path ? 10 : pre                ? 8
                                         : stage == "query" ? 9
                                                            : 10),
           "número de respostas");
    expect(tp() == hosttp && x18() == hostx18 && host_fp() == fp,
           "restauracao host");
    if (mode == "bad-context")
      c.x[18] ^= 1;
    // TinyMt original usa X18 em +3A8AE4; o oracle compara seu resultado guest.
    // X18 host continua exigido intacto pela verificação acima.
    if (c.x[18] != 0xc)
      throw Error("CONTEXT_MISMATCH", "test", 0, "injecao detectada");
    if (stage == "first-memory") {
      for (size_t i = 0; i < 2; ++i)
        if (word(static_cast<uint8_t *>(arena.base) + 0x7ec0 + i * 8) !=
            entropy_profiles[profile][i + 2])
          throw Error("WRAPPER_STORE", "test", base + 0x3899b8,
                      "store original ausente ou incorreta");
    }
    if (!pre && !completion) {
      uint32_t page;
      memcpy(&page,
             boundary.arena + (boundary.pi_address - boundary.access.base), 4);
      if (page)
        throw Error("PAGEINFO_STORE", "test", base + 0x389820,
                    "store original PageInfo ausente");
    }
    if (mode == "bad-object-effect") {
      expect(boundary.dynamic_this != 0, "objeto dinâmico capturado");
      boundary.storage_backing[boundary.dynamic_this-boundary.storage_begin+0x30] ^= 1;
    }
    if (completion) {
      check_threadmanager(boundary,false);
      expect(boundary.enter_seen && boundary.leave_seen,"ciclo lock observado fora dos exclusivos");
    }
    engine.restore_checkpoints();
    uint32_t restored;
    memcpy(&restored, image->at(stop, 4), 4);
    if (!pre && stage != "thread-id" && stage != "sdk-progress" && stage != "sdk-accounted")
      expect(restored == stopword, "checkpoint revertido RX");
    expect(!writable(base + stop), "texto RX apos reversao");
    try {
      engine.execute(c, 0x339af0, checkpoint, &boundary);
      throw Error("FALSE_SUCCESS", "test", 0, "Engine retirado reexecutou");
    } catch (const Error &e) {
      expect(e.code == "EXECUTION_CONTEXT", "reentrada apos reversao recusada");
    }
    uint64_t saved_caller_lr=0;
    if (completion && c.x[29]>=boundary.access.base && c.x[29]-boundary.access.base<=65536-16)
      saved_caller_lr=word(boundary.access.bytes.data()+(c.x[29]-boundary.access.base)+8);
    auto memory_totals=stage=="sdk-accounted" ? non_system_memory(logical.accounting,logical.owner) : NonSystemMemory{};
    std::cout << "{\"query_view_generation\":" << boundary.layout.query_generation << ",\"accounting\":{\"used\":" << memory_totals.used
              << ",\"total\":" << memory_totals.total
              << ",\"code\":" << logical.accounting.code
              << ",\"normal\":" << logical.accounting.normal
              << ",\"main_stack\":" << logical.accounting.main_stack
              << ",\"resource_free\":" << logical.accounting.resource_free
              << ",\"maximum\":" << logical.accounting.maximum
              << ",\"secure\":" << logical.accounting.secure
              << ",\"secure_non_default\":" << logical.accounting.secure_non_default
              << ",\"provenance\":\"MODELED_PROCESS_RESOURCE_BUDGET\"},\"svc_events\":[";
    for (size_t i = 0; i < boundary.requests.size(); ++i) {
      if (i)
        std::cout << ',';
      const auto &r = boundary.requests[i];
      std::cout << "{\"pc\":" << r.pc << ",\"sp\":" << r.x[31] << ",\"x\":[";
      for (unsigned j = 0; j < 31; ++j) {
        if (j)
          std::cout << ',';
        std::ostringstream v;
        v << std::hex << r.x[j];
        std::cout << q(v.str());
      }
      std::cout << "],\"served\":"
                << (i < boundary.responses.size() ? "true" : "false");
      if (i < boundary.responses.size()) {
        const auto &v = boundary.responses[i];
        std::cout << ",\"next\":" << v.pc << ",\"out\":[";
        for (unsigned j = 0; j < 31; ++j) {
          if (j)
            std::cout << ',';
          std::ostringstream h;
          h << std::hex << v.x[j];
          std::cout << q(h.str());
        }
        std::cout << ']';
      }
      std::cout << '}';
    }
    std::cout << "],\"lock\":{\"address\":" << boundary.lock_address
              << ",\"before\":" << boundary.lock_before << ",\"held\":" << boundary.lock_held
              << ",\"final\":" << (completion ? lock_value(boundary) : 0)
              << ",\"enter_seen\":" << (boundary.enter_seen ? "true":"false")
              << ",\"leave_seen\":" << (boundary.leave_seen ? "true":"false") << "},\"saved_caller_lr\":" << saved_caller_lr << ",\"compact\":" << (compact ? "true":"false")
              << ",\"tls_events\":[";
    for (size_t i=0;i<boundary.tls_requests.size();++i) {
      if (i) std::cout << ',';
      const auto &r=boundary.tls_requests[i];const auto &site=boundary.tls_sites[i];
      std::cout << "{\"pc\":" << r.pc << ",\"kind\":" << q(site.kind==SiteKind::TlsRead ? "MRS" : "MSR")
                << ",\"reg\":" << site.reg << ",\"x8\":" << r.x[8]
                << ",\"sp\":" << r.x[31] << ",\"tpidr\":" << r.tpidr << ",\"tpidrro\":" << r.tpidrro << '}';
    }
    std::cout << "],\"tlr_base\":" << boundary.thread.guest_tlr
              << ",\"thread_pointer\":" << boundary.thread.thread_pointer
              << ",\"initial_tlr\":" << (tls_path ? q(hexbytes(boundary.initial_tlr.data(),512)) : q(""))
              << ",\"tlr_page\":" << (tls_path ? q(hexbytes(tlr_arena->base,4096)) : q(""))
              << ",\"thread_this\":" << boundary.dynamic_this
              << ",\"thread_view\":" << q(boundary.dynamic_this && !compact ? hexbytes(image->at(boundary.dynamic_this-base,448),448) : "")
              << ",\"modeled_thread_id\":" << boundary.thread.modeled_id
              << ",\"selected_relocations\":" << selected.size()
              << ",\"status\":\"CHECKPOINT\",\"base\":" << base
              << ",\"query\":" << boundary.query
              << ",\"mi_address\":" << boundary.mi_address
              << ",\"pi_address\":" << boundary.pi_address
              << ",\"mi_before\":" << q(hexbytes(boundary.mi_before.data(), 40))
              << ",\"mi_after\":" << q(hexbytes(boundary.mi_after.data(), 40))
              << ",\"pi_before\":" << boundary.pi_before
              << ",\"pi_after\":" << boundary.pi_after
              << ",\"profile\":" << profile << ",\"stage\":" << q(stage)
              << ",\"object\":" << object
              << ",\"constructor_slot\":" << word(image->at(cr.offset, 8))
              << ",\"stack\":" << reinterpret_cast<uintptr_t>(arena.base)
              << ",\"stop_pc\":" << c.pc << ",\"before\":" << before
              << ",\"after\":" << word(image->at(s.value, 8))
              << ",\"initial_lr\":" << engine.return_address()
              << ",\"lr\":" << c.x[30] << ",\"restored\":true,\"x\":[";
    for (unsigned i = 0; i < 32; ++i) {
      if (i)
        std::cout << ',';
      std::ostringstream h;
      h << std::hex << c.x[i];
      std::cout << q(h.str());
    }
    std::cout << "],\"v\":[";
    for (unsigned i = 0; i < 32; ++i) {
      if (i)
        std::cout << ',';
      std::ostringstream h;
      h << std::hex << std::setfill('0') << std::setw(16) << c.v[i].hi
        << std::setw(16) << c.v[i].lo;
      std::cout << q(h.str());
    }
    std::cout << "],\"nzcv\":" << c.nzcv() << ",\"fpcr\":" << c.fpcr
              << ",\"fpsr\":" << c.fpsr << ",\"tpidr\":" << c.tpidr
              << ",\"tpidrro\":" << c.tpidrro
              << ",\"storage\":" << q(hexbytes(image->at(0xccc018, 1008), 1008))
              << ",\"global_page\":"
              << (compact ? q("") : q(hexbytes(image->at(0xccc000, 4096), 4096)))
              << ",\"arena\":" << (compact ? q("") : q(hexbytes(arena.base, 65536))) << "}\n";
    return 0;
#else
    throw Error("NCE_REQUIRES_ARM64", "test", 0, "Android");
#endif
  } catch (const Error &e) {
    std::cerr << e.what() << '\n';
    if (mode == "kickoff-replay") {
      std::cout << "{\"status\":\"REJECTED\",\"mode\":\"kickoff-replay\",\"code\":" << q(e.code)
                << ",\"guest_commit\":false}\n";
      return 2; // Recusa do replay não é um teste de recusa esperada.
    }
    if (mode != "execute" && mode != "audit") {
      std::cout << "{\"status\":\"REJECTED\",\"mode\":" << q(mode)
                << ",\"code\":" << q(e.code) << "}\n";
      return 0;
    }
    std::cerr << e.what() << '\n';
    return 2;
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 3;
  }
}


#ifdef NS4_ANDROID_GAME
int ns4::nce::run_android_game(AndroidGameConfig &config) {
  android_game=&config;
  struct ClearConfig {~ClearConfig(){android_game=nullptr;}} clear;
  const auto manifest=config.files+"/base-modules.tsv";
  std::ofstream identities(manifest,std::ios::trunc);
  identities << R"manifest(main 596d5db51ccc0b108c183f8b63358be7d4ff1b138a8e26ac360cffedd1925050
sdk 8d20111b4f1dd9a301901ed9c2a0f31ce5678076f7b233bfb8bdbafe52f955f1
rtld bc52eeaae18053433a64caeeed0c12b63fd29fbde635346d732203ec41f585f0
subsdk0 2ac9587ec0d20a2bda42d7a8f04574f18af3e047d9864a599070d57666b1811e
subsdk1 5535bedc3a91fb560b8bcd3f7dc6e4318c38ad09184195880ae05d13a46d67fe
subsdk2 2eb431e29231261c36c47341d54554a40dae5075a460f3425a09bcfb52e48bb4
@npdm 967e9d41ef7f082b4181310c01485cce9e3e8f0f82755e31557f220d411e41ee
)manifest";
  identities.close();
  if(!identities)return 2;
  std::array<std::string,9> args{"ns4game",config.content+"/exefs",manifest,
    "execute","0x7000000000","rtld-native","1","multipage","cache-mode"};
  std::array<char *,9> argv;
  for(size_t i=0;i<args.size();++i)argv[i]=args[i].data();
  const int result=boot_main(int(argv.size()),argv.data());
  std::fprintf(stderr,"ANDROID_GAME_BOOT_RETURN status=%d\n",result);
  return result;
}
#endif
