// Teste host do launcher de produção; não executa instruções do jogo.
#include "nce/native_task.hpp"
#include <atomic>
#include <future>
#include <iostream>
#include <stdexcept>
using namespace ns4::nce;
int main(){
 unsigned checks=0;auto check=[&](bool value){++checks;if(!value)throw std::runtime_error("native task check "+std::to_string(checks));};
 for(auto fault:{LaunchFault::Create,LaunchFault::Initialize,LaunchFault::BeforeRelease}){
   NativeTask task;std::atomic<bool> ran=false;check(!task.prepare([&]{ran=true;},fault));check(task.join_for() && !ran && !task.error().empty());
 }
 for(unsigned round=0;round<12;++round){
   NativeTask task;auto owned=std::make_shared<std::atomic<unsigned>>(0);std::weak_ptr<std::atomic<unsigned>> weak=owned;
   std::promise<void> entered,leave;auto permit=leave.get_future();
   check(task.prepare([held=owned,&entered,&permit]{held->store(1,std::memory_order_release);entered.set_value();permit.wait();held->store(2,std::memory_order_release);}));
   check(!owned->load());owned.reset();check(!weak.expired());
   bool duplicate=false;try{task.prepare([]{});}catch(const std::logic_error&){duplicate=true;}check(duplicate);
   task.release();entered.get_future().wait();check(!task.join_for(1));check(weak.lock()->load(std::memory_order_acquire)==1);
   leave.set_value();check(task.join_for());check(weak.expired());check(task.join_for());
 }
 {NativeTask task;std::atomic<bool> ran=false;check(task.prepare([&]{ran=true;}));task.abort_before_release();check(task.join_for() && !ran);}
 std::cout<<"PASS_NATIVE_TASK_HOST checks="<<checks<<" interleavings=12\n";
}
