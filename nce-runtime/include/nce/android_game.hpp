#pragma once
#include "nce/ipc.hpp"
#include <atomic>

struct ANativeWindow;
namespace ns4::nce {
struct AndroidGameConfig {
  std::string files,content,shaders;
  std::atomic<bool> stop{false};
  OwnedFrameSink frame_sink=nullptr;
  std::optional<LivePadSample> (*pad)()=nullptr;
};
int run_android_game(AndroidGameConfig &config);
std::shared_ptr<const RomfsStorage> open_local_romfs(const std::string &root,const std::string &credentials);
void enable_android_presentation();
bool present_android_frame(ANativeWindow *,uint64_t generation,const ViFrame *frame);
}
