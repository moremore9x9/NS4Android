#include "nce/ipc.hpp"
#include "nce/nso.hpp"
#include "nce/process_sync.hpp"
#include <thread>
#include <future>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
using namespace ns4::nce;
static unsigned checks=0;
static void check(bool ok){++checks;if(!ok){std::fprintf(stderr,"FAIL AM check %u\n",checks);std::exit(1);}}
static void word(std::array<uint8_t,256>&a,size_t p,uint32_t v){std::memcpy(a.data()+p,&v,4);}
static auto request(uint32_t id,uint32_t cmd,bool arg=false,uint32_t value=0){std::array<uint8_t,256>a{};word(a,0,6);word(a,4,arg?13:12);word(a,16,((arg?20u:16u)<<16)|1);word(a,20,id);word(a,32,0x49434653);word(a,36,1);word(a,40,cmd);if(arg)word(a,48,value);return a;}
int main(){
 ProcessMetadata meta{};meta.program_id=0x01006cf00cf60000ULL;
 ProcessSessions p;p.owner=7;p.generation=p.current_generation=1;p.modeled_pid=4096;p.metadata=&meta;p.application_title=meta.program_id;p.application_launch=p.modeled_active_launch=p.foreground_rights_acquired=true;p.application_focus=ApplicationFocus::InFocus;p.application_aruid=p.activation_epoch=1;
 p.sessions.push_back({0x31000,SessionKind::AppletOERoot,true,true,p.modeled_pid});auto &s=p.sessions.front();s.domain_root_id=1;s.next_domain_id=6;s.domain_objects.push_back({3,2,AppletObjectKind::CommonStateGetter,true});s.domain_objects.push_back({4,2,AppletObjectKind::SelfController,true});s.domain_objects.push_back({5,2,AppletObjectKind::ApplicationFunctions,true});
 auto call=[&](uint32_t id,uint32_t cmd,bool arg=false,uint32_t value=0){auto a=request(id,cmd,arg,value);check(transact_ipc(p,7,0x31000,a)==0);};
 auto reject=[&](uint32_t id,uint32_t cmd,bool arg=false,uint32_t value=0){auto a=request(id,cmd,arg,value),before=a;bool failed=false;try{transact_ipc(p,7,0x31000,a);}catch(const Error&e){failed=e.code=="APPLET_UNSUPPORTED_OPERATION";}check(failed && a==before);};
 call(3,13);const auto h=p.applet_events.back().handle;check(!p.event_signaled(7,h));call(3,10);check(p.event_signaled(7,h));call(3,11);check(!p.event_signaled(7,h));call(3,12);check(p.event_signaled(7,h));p.close(7,h);
 for(unsigned i=0;i<40;++i){call(3,13);auto h2=p.applet_events.back().handle;check(p.event_signaled(7,h2));p.close(7,h2);}
 for(unsigned i=0;i<3;++i){call(4,10,true,i);check(p.screenshot_permission==i);}
 reject(4,10,true,3);check(p.screenshot_permission==2);reject(4,10);reject(3,10,true,0);reject(5,10);call(5,65);check(!p.gameplay_recording_requested);call(5,67,true,1);check(p.gameplay_recording_requested);call(5,65);check(p.gameplay_recording_requested);call(5,67,true,0);check(!p.gameplay_recording_requested);
 reject(5,67,true,2);reject(5,67);reject(5,65,true,0);reject(4,67,true,0);reject(5,66);check(!p.gameplay_recording_requested);
 p.foreground_rights_acquired=false;reject(3,10);check(p.sleep_lock_acquired);
 std::printf("PASS %u AM comparisons\n",checks);
 unsigned old=checks;
 Module m;m.name="sdk";m.image_end=m.header_zero_fill_end=0x6000;m.header_zero_fill_begin=0x3000;
 for(unsigned i=0;i<3;++i){m.segments[i].offset=i*4096;m.segments[i].permissions=i==0?5:i==1?1:3;m.segments[i].bytes.resize(4096);}
 LayoutOptions opt;opt.guest_base=0x5000000000;ModuleAddressSpace space({m},opt);ProcessLayout layout{};
 ProcessSynchronization sync(layout,space,4);sync.register_thread(0x40001,32);check(!sync.update_thread_priority(0x40002,20));check(!sync.update_thread_priority(0x40001,-1));check(!sync.update_thread_priority(0x40001,64));
 std::promise<void> parked;auto ready=parked.get_future();SyncReply reply;std::thread worker([&]{reply=sync.wait_unsignaled(0x40001,-1,[&]{parked.set_value();});});ready.wait();
 check(sync.update_thread_priority(0x40001,12));auto obs=sync.try_observe_waiters();check(obs&&obs->size()==1&&obs->front().priority==12);sync.stop_host_waits();worker.join();check(reply.host_stop);check(!sync.update_thread_priority(0x40001,20));sync.unregister_thread(0x40001);
 std::printf("PASS %u priority sync comparisons\n",checks-old);
}
