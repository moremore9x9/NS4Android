#pragma once
#include <functional>
#include <memory>
#include <string>
namespace ns4::nce {
// Launcher joinable derivado do ThreadStart/thread_entry P5R/P4G MIT.
// A barreira é bookkeeping host, não estado scheduler Nintendo observado.
enum class LaunchFault { None,Create,Initialize,BeforeRelease };
class NativeTask {
  struct State;std::shared_ptr<State> state_;
public:
  NativeTask();~NativeTask();
  NativeTask(const NativeTask&)=delete;
  bool prepare(std::function<void()>,LaunchFault=LaunchFault::None);
  void release();
  void abort_before_release();
  bool join_for(unsigned milliseconds=3000);
  std::string error() const;
};
}
