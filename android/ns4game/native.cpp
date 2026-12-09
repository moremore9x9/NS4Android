#include "nce/android_game.hpp"
#include <android/log.h>
#include <android/native_window_jni.h>
#include <jni.h>
#include <algorithm>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <mutex>
#include <thread>

using namespace ns4::nce;
namespace {
constexpr auto tag="NS4Native";
struct WindowDeleter {void operator()(ANativeWindow *p) const noexcept {if(p)ANativeWindow_release(p);}};
using Window=std::shared_ptr<ANativeWindow>;

struct Host {
  std::mutex mutex;
  std::condition_variable updated;
  Window window;
  std::optional<OwnedViFrame> pending;
  uint64_t generation=0,drops=0;
  LivePadSample pad{1,0,0,{},0};
  AndroidGameConfig config;
  std::thread game,presentation;
  bool finishing=false,fixture=false;
  std::atomic<int> result{-1};
  std::atomic<uint64_t> vi_frames{0},present_frames{0};
};

Host &host() {
  // Vida útil do processo. A Activity pode ser recriada com o guest em voo.
  static auto *instance=new Host;
  return *instance;
}
void enqueue(OwnedViFrame &&frame) {
  auto &h=host();
  if(frame.source.nvmap)h.vi_frames.fetch_add(1,std::memory_order_relaxed);
  std::unique_lock lock(h.mutex,std::try_to_lock);
  if(!lock || !h.window || h.finishing)return;
  h.drops+=h.pending.has_value();
  h.pending=std::move(frame);
  h.updated.notify_one();
}
std::optional<LivePadSample> sample_pad() {
  auto &h=host();
  std::lock_guard lock(h.mutex);
  return h.pad;
}
void display_loop() {
  auto &h=host();
  uint64_t seen=0;
  for(;;) {
    Window window;
    std::optional<OwnedViFrame> next;
    uint64_t generation;
    {
      std::unique_lock lock(h.mutex);
      h.updated.wait(lock,[&]{return h.finishing || seen!=h.generation || h.pending.has_value();});
      generation=h.generation;seen=generation;
      if(!h.finishing){window=h.window;next=std::move(h.pending);}
      h.pending.reset();
    }
    if(next) {
      const ViFrame frame{next->source,next->width,next->height,next->pitch,next->offset,next->rgba};
      if(present_android_frame(window.get(),generation,&frame) && next->source.nvmap)
        h.present_frames.fetch_add(1,std::memory_order_relaxed);
    } else present_android_frame(window.get(),generation,nullptr);
    std::lock_guard lock(h.mutex);
    if(h.finishing)break;
  }
}
std::string read_string(JNIEnv *env,jstring value) {
  const char *data=env->GetStringUTFChars(value,nullptr);
  if(!data)return {};
  std::string text(data);
  env->ReleaseStringUTFChars(value,data);
  return text;
}
}

extern "C" JNIEXPORT void JNICALL
Java_org_ns4_game_GameActivity_start(JNIEnv *env,jclass,jstring files,jstring content,jboolean fixture,jboolean reference_perf) {
  auto &h=host();
  std::lock_guard lock(h.mutex);
  if(h.presentation.joinable())return;
  h.config.files=read_string(env,files);
  h.config.content=read_string(env,content);
  // Arquivos sensíveis ficam no diretório interno do UID do aplicativo.
  h.config.shaders=h.config.files+"/shaders";
  h.config.frame_sink=enqueue;h.config.pad=sample_pad;
  h.fixture=fixture;
  std::filesystem::create_directories(h.config.files+"/saves");
  const auto log=h.config.files+"/runtime.log";
  if(!std::freopen(log.c_str(),"we",stderr))return;
  std::setvbuf(stderr,nullptr,_IOLBF,0);
  // Perfil existente, habilitado antes de qualquer thread NCE/Vulkan.
  setenv("NS4_PROFILE_RUNTIME","1",1);
  std::error_code transfer_ec;
  const bool transfer_reference=reference_perf || std::filesystem::exists(h.config.files+"/native-transfer-reference",transfer_ec) || bool(transfer_ec);
  if(transfer_reference)setenv("NS4_NATIVE_REFERENCE_TRANSFER","1",1);else unsetenv("NS4_NATIVE_REFERENCE_TRANSFER");
  std::fprintf(stderr,"ANDROID_GAME_TRANSFER_MODE reference=%u\n",unsigned(transfer_reference));
  std::error_code schedule_ec;
  const bool schedule_reference=reference_perf || std::filesystem::exists(h.config.files+"/native-schedule-reference",schedule_ec) || bool(schedule_ec);
  if(schedule_reference){setenv("NS4_NATIVE_REFERENCE_SCHEDULE","1",1);unsetenv("NS4_NATIVE_FAST_CORES");}
  else {unsetenv("NS4_NATIVE_REFERENCE_SCHEDULE");setenv("NS4_NATIVE_FAST_CORES","1",1);}
  std::fprintf(stderr,"ANDROID_GAME_SCHEDULE_MODE reference=%u\n",unsigned(schedule_reference));
  if(reference_perf){setenv("NS4_NATIVE_REFERENCE_KERNELS","1",1);unsetenv("NS4_NATIVE_QUIET_GRAPHICS");}
  else {unsetenv("NS4_NATIVE_REFERENCE_KERNELS");setenv("NS4_NATIVE_QUIET_GRAPHICS","1",1);}
  setenv("NS4_NATIVE_COOPERATIVE_WAIT","1",1);
  if(reference_perf)setenv("NS4_NATIVE_REFERENCE_PERF","1",1);
  else unsetenv("NS4_NATIVE_REFERENCE_PERF");
  std::fprintf(stderr,"ANDROID_GAME_PERF_MODE reference=%d\n",int(reference_perf));
  try {
    enable_android_presentation();
    h.presentation=std::thread(display_loop);
    if(!fixture)h.game=std::thread([&h]{
      const int status=run_android_game(h.config);
      h.result.store(status,std::memory_order_release);
      __android_log_print(ANDROID_LOG_INFO,tag,"rtld session finished status=%d",status);
    });
  } catch(const std::exception &error) {
    __android_log_print(ANDROID_LOG_ERROR,tag,"%s",error.what());
    h.result.store(2,std::memory_order_release);
  }
}

extern "C" JNIEXPORT void JNICALL
Java_org_ns4_game_GameActivity_surface(JNIEnv *env,jclass,jobject surface) {
  Window window(surface?ANativeWindow_fromSurface(env,surface):nullptr,WindowDeleter{});
  auto &h=host();
  std::lock_guard lock(h.mutex);
  h.window=std::move(window);
  ++h.generation;
  h.pending.reset();
  if(h.fixture && h.window) {
    OwnedViFrame frame{{},640,360,2560,0,std::vector<uint8_t>(640*360*4)};
    frame.source.sequence=h.generation;
    frame.source.sha256="synthetic-wsi-fixture";
    for(size_t i=0;i<frame.rgba.size();i+=4) {
      frame.rgba[i]=(i/4%640<320)?220:35;
      frame.rgba[i+1]=(i/4/640<180)?200:45;
      frame.rgba[i+2]=105;frame.rgba[i+3]=0;
    }
    h.pending=std::move(frame);
  }
  h.updated.notify_one();
}

extern "C" JNIEXPORT void JNICALL
Java_org_ns4_game_GameActivity_pad(JNIEnv *,jclass,jint buttons,jint x,jint y,jint rx,jint ry,jboolean confirm) {
  auto &h=host();
  std::lock_guard lock(h.mutex);
  ++h.pad.sequence;
  h.pad.buttons=uint32_t(buttons)&0xffff;
  h.pad.sticks={std::clamp(x,-32767,32767),std::clamp(y,-32767,32767),
    std::clamp(rx,-32767,32767),std::clamp(ry,-32767,32767)};
  if(confirm){h.pad.action=1;h.pad.action_sequence=h.pad.sequence;}
}
extern "C" JNIEXPORT jlongArray JNICALL
Java_org_ns4_game_GameActivity_fpsCounters(JNIEnv *env,jclass) {
  auto &h=host();
  const jlong counts[]{static_cast<jlong>(h.present_frames.load(std::memory_order_relaxed)),static_cast<jlong>(h.vi_frames.load(std::memory_order_relaxed))};
  auto array=env->NewLongArray(2);if(array)env->SetLongArrayRegion(array,0,2,counts);return array;
}
extern "C" JNIEXPORT jint JNICALL
Java_org_ns4_game_GameActivity_status(JNIEnv *,jclass) {return host().result.load(std::memory_order_acquire);}
extern "C" JNIEXPORT void JNICALL
Java_org_ns4_game_GameActivity_stop(JNIEnv *,jclass) {
  auto &h=host();
  h.config.stop.store(true,std::memory_order_release);
  std::lock_guard lock(h.mutex);
  h.finishing=true;h.window.reset();h.pending.reset();++h.generation;
  h.updated.notify_one();
}
