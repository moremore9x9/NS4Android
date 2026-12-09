// Adaptado de P5R6cf0b053/P4G8c905302 platform_android.cpp ThreadStart/thread_entry.
// Copyright2026 BelmanteGu e Brandon, MIT third_party/notices/P4G-MIT.txt.
// NS4: pthread checked/joinable, pacote forte, barreira ready/release, sem affinity.
#include "nce/native_task.hpp"
#include "nce/engine.hpp"
#include <pthread.h>
#include <mutex>
#include <condition_variable>
#include <chrono>
#include <stdexcept>
#include <unistd.h>
namespace ns4::nce {
struct NativeTask::State {
  pthread_t host{};std::mutex mutex;std::condition_variable cv;
  bool created=false,ready=false,released=false,abort=false,done=false,joined=false;
  LaunchFault fault=LaunchFault::None;std::string error;std::function<void()> body;
};
NativeTask::NativeTask():state_(std::make_shared<State>()){}
NativeTask::~NativeTask(){if(!state_->joined && state_->created){abort_before_release();if(!join_for()){
  static constexpr char text[]="NCE_TEARDOWN_NO_QUIESCENCE\n";write(2,text,sizeof(text)-1);_exit(125);}}}
bool NativeTask::prepare(std::function<void()> body,LaunchFault fault){
  auto s=state_;std::unique_lock lock(s->mutex);
  if(s->created || s->done)throw std::logic_error("NATIVE_TASK_DUPLICATE");
  s->body=std::move(body);s->fault=fault;
  if(fault==LaunchFault::Create){s->error="MODELED_HOST_LAUNCH_RESOURCE_FAILURE";return false;}
  using Start=std::shared_ptr<State>;auto package=std::make_unique<Start>(s);
  pthread_attr_t attr;int code=pthread_attr_init(&attr);if(code){s->error="pthread_attr_init";return false;}
  code=pthread_attr_setstacksize(&attr,2*1024*1024);
  if(!code)code=pthread_create(&s->host,&attr,+[](void *raw)->void*{
    std::unique_ptr<Start> owned(static_cast<Start*>(raw));auto s=*owned;owned.reset();
    try {
#if defined(__aarch64__)
      Engine::prepare_host_thread();
#endif
      std::unique_lock lock(s->mutex);
      if(s->fault==LaunchFault::Initialize)throw std::runtime_error("HOST_EXECUTOR_INITIALIZATION_INJECTED");
      s->ready=true;s->cv.notify_all();s->cv.wait(lock,[&]{return s->released || s->abort;});
      bool run=!s->abort;lock.unlock();if(run)s->body();
    }catch(const std::exception &e){std::lock_guard lock(s->mutex);s->error=e.what();}
    catch(...){std::lock_guard lock(s->mutex);s->error="HOST_EXECUTOR_EXCEPTION";}
    {std::lock_guard lock(s->mutex);s->done=true;s->cv.notify_all();}return nullptr;
  },package.get());
  pthread_attr_destroy(&attr);
  if(code){s->error="pthread_create errno="+std::to_string(code);return false;}
  package.release();s->created=true;
  if(!s->cv.wait_for(lock,std::chrono::seconds(3),[&]{return s->ready || s->done;})){
    s->error="HOST_EXECUTOR_READY_TIMEOUT";s->abort=true;s->cv.notify_all();return false;
  }
  if(!s->ready)return false;
  if(fault==LaunchFault::BeforeRelease){s->abort=true;s->cv.notify_all();s->error="HOST_EXECUTOR_RELEASE_INJECTED";return false;}
  return true;
}
void NativeTask::release(){auto s=state_;std::lock_guard lock(s->mutex);if(!s->ready || s->released || s->abort)throw std::logic_error("HOST_EXECUTOR_RELEASE_STATE");s->released=true;s->cv.notify_all();}
void NativeTask::abort_before_release(){auto s=state_;std::lock_guard lock(s->mutex);if(!s->released){s->abort=true;s->cv.notify_all();}}
bool NativeTask::join_for(unsigned ms){auto s=state_;std::unique_lock lock(s->mutex);if(!s->created || s->joined)return true;
  if(!s->cv.wait_for(lock,std::chrono::milliseconds(ms),[&]{return s->done;}))return false;
  auto host=s->host;lock.unlock();if(pthread_join(host,nullptr))return false;lock.lock();s->joined=true;s->body={};return true;}
std::string NativeTask::error() const {auto s=state_;std::lock_guard lock(s->mutex);return s->error;}
}
