// Contratos sintéticos do protocolo observado; não equivalem a kernel Nintendo.
#include "nce/ipc.hpp"
#include "nce/romfs.hpp"
#include "nce/local_save.hpp"
#include "nce/host_retry_boundary.hpp"
#include <filesystem>
#include <fstream>
#include <cstdlib>
#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <functional>
#include <iostream>
#include <poll.h>
#include <thread>
#include <unistd.h>
using namespace ns4::nce;
namespace {
unsigned checks=0;
void check(bool value){++checks;if(!value)throw std::runtime_error("contrato IPC divergente");}
void reject(const std::string &code,const std::function<void()> &fn){try{fn();}catch(const Error &e){check(e.code==code);return;}throw std::runtime_error("recusa ausente: "+code);}
void put(std::span<uint8_t> b,size_t pos,uint32_t value){for(unsigned i=0;i<4;++i)b[pos+i]=uint8_t(value>>(8*i));}
uint32_t get(std::span<const uint8_t> b,size_t pos){uint32_t value=0;for(unsigned i=0;i<4;++i)value|=uint32_t(b[pos+i])<<(8*i);return value;}
std::array<uint8_t,256> request(unsigned cmd,bool pid,const std::string &name="") {
  std::array<uint8_t,256> b{};put(b,0,6);put(b,4,10|(pid?0x80000000u:0));if(pid)put(b,8,1);
  size_t raw=pid?32:16;put(b,raw,0x49434653);put(b,raw+4,1);put(b,raw+8,cmd);
  std::copy(name.begin(),name.end(),b.begin()+raw+16);return b;
}
void test_add_on_content_count() {
  ProcessMetadata metadata;
  metadata.program_id=0x01006cf00cf60000;
  metadata.service_access={{"aoc:u",false}};
  metadata.service_restrictions=metadata.service_access;
  ProcessSessions p;
  p.owner=31;p.generation=p.current_generation=7;p.modeled_pid=4096;p.metadata=&metadata;
  p.application_launch=true;p.activation_epoch=1;p.application_title=metadata.program_id;
  p.sessions.push_back({0x30001,SessionKind::ServiceManager,true,true,4096});p.next_handle=0x30002;
  auto sm=request(1,false,"aoc:u");
  check(transact_ipc(p,31,0x30001,sm)==0 && get(sm,12)==0x30002);
  auto count=request(2,true);
  check(transact_ipc(p,31,0x30002,count)==0 && get(count,16)==0x4f434653 &&
        get(count,24)==0 && get(count,32)==0 && get(count,4)==7);
  auto wrong=request(2,false);
  reject("AOC_COUNT_ABI",[&]{transact_ipc(p,31,0x30002,wrong);});
  wrong=request(2,true);put(wrong,48,1);
  const auto unchanged=wrong;
  reject("AOC_COUNT_ABI",[&]{transact_ipc(p,31,0x30002,wrong);});
  check(wrong==unchanged);
  wrong=request(3,true);
  reject("IPC_UNSUPPORTED_SERVICE",[&]{transact_ipc(p,31,0x30002,wrong);});
}
void test_audio_name_admission() {
  std::mutex process_mutex,other_mutex;
  std::unique_lock observer(process_mutex),other(other_mutex);
  HostMutexAdmission admission;
  std::atomic<bool> accessed{false};
  check(!admission.blocks_guest(observer,process_mutex));
  std::thread peer([&]{
    auto lock=admission.acquire(process_mutex,0x1234);
    accessed.store(true,std::memory_order_release);
  });
  const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
  while(!admission.waiting() && std::chrono::steady_clock::now()<deadline)std::this_thread::yield();
  const bool parked=admission.blocks_guest(observer,process_mutex);
  const bool wrong_lock=admission.blocks_guest(other,process_mutex);
  const bool guest_access=accessed.load(std::memory_order_acquire);
  observer.unlock();peer.join();
  check(parked && !wrong_lock && !guest_access && accessed.load(std::memory_order_acquire));
  check(!admission.blocks_guest(observer,process_mutex));
  observer.lock();check(!admission.blocks_guest(observer,process_mutex));
}
void test_paced_audio() {
  const auto standard=AudioOutFormat::negotiate(48000,2);
  const auto libnx=AudioOutFormat::negotiate(48000,2u<<16);
  const auto def=AudioOutFormat::negotiate(0,0);
  check(standard && libnx && def && standard->channels==2 && libnx->channels==2 && def->rate==48000);
  const auto original=AudioOutFormat::negotiate(48000,0xcafe0002u);
  const auto padded=AudioOutFormat::negotiate(48000,0x60002u);
  check(original && original->channels==2 && original->frame_bytes()==4 && padded && padded->channels==2);
  check(!AudioOutFormat::negotiate(48000,0xcafe0009u) && !AudioOutFormat::negotiate(48000,0xcafe0000u) &&
        !AudioOutFormat::negotiate(1,2) && !AudioOutFormat::negotiate(48000,9));
  std::array<uint8_t,256> name{};name.fill(0xff);name[0]=0;
  check(AudioOutFormat::device_name(name));
  std::memcpy(name.data(),"DeviceOut",10);check(AudioOutFormat::device_name(name));
  name[0]='X';check(!AudioOutFormat::device_name(name));name.fill(0xff);check(!AudioOutFormat::device_name(name));
  for(const auto f:{AudioOutFormat{44100,1},AudioOutFormat{48000,6},AudioOutFormat{32000,2}}) {
    PacedAudioOut stream;stream.format=f;const uint64_t bytes=(f.rate/100)*f.frame_bytes();
    check(stream.append(100,7,bytes) && !stream.append(100,8,bytes-1));
    check(stream.start(100) && stream.next_deadline()==10000100 && !stream.ready(10000099));
    stream.refresh(10000100);check(stream.played_frames==f.rate/100 && stream.pop()==7);
  }
  // Tags opacas de 64 bits: nunca truncar VA guest nem reinterpretar como endereço host.
  PacedAudioOut wide;
  constexpr uint64_t tag1=0x404cca6040ull,tag2=0x7002f0e0d0ull;
  check(wide.append(100,tag1,2048) && wide.append(100,tag2,2048) && wide.start(100));
  wide.refresh(100+2*10666667ull);
  check(wide.released.size()==2 && wide.pop()==tag1 && wide.pop()==tag2);
  check(wide.append(100+2*10666667ull,tag1,2048));
  // Regressão 1I v2: SDK+99FBC lê o slot mesmo quando count==0.
  PacedAudioOut polling;
  constexpr uint64_t stamp=1000000000ull,period=10666667ull;
  constexpr uint64_t first=0x7002f0e470ull,second=0x7002f0e498ull;
  std::array<uint8_t,24> slots{};slots.fill(0xa5);
  auto tag_at=[&](size_t pos){return uint64_t(get(slots,pos))|(uint64_t(get(slots,pos+4))<<32);};
  auto one=std::span<uint8_t>(slots).subspan(8,8);
  put(one,0,0x20c49ba5);put(one,4,0);
  check(polling.append(stamp,first,2048) && polling.append(stamp,second,2048) && polling.start(stamp));
  auto empty=polling.release_to(one);
  check(empty && *empty==0 && tag_at(8)==0 && tag_at(0)==0xa5a5a5a5a5a5a5a5ull && tag_at(16)==0xa5a5a5a5a5a5a5a5ull);
  check(polling.pending.size()==2 && polling.completed==0 && polling.played_frames==0);
  polling.refresh(stamp+period);
  auto single=polling.release_to(slots);
  check(single && *single==1 && tag_at(0)==first && tag_at(8)==0 && tag_at(16)==0);
  check(polling.append(stamp+period,first,2048));
  polling.refresh(stamp+3*period);
  auto invalid=polling.release_to(std::span<uint8_t>(slots).first(7));
  check(!invalid && polling.released.size()==2 && tag_at(0)==first);
  auto limited=polling.release_to(one);
  check(limited && *limited==1 && tag_at(8)==second && polling.released.size()==1);
  auto last=polling.release_to(slots);
  check(last && *last==1 && tag_at(0)==first && tag_at(8)==0 && tag_at(16)==0 && polling.released.empty());
  auto again=polling.release_to(slots);
  check(again && *again==0 && tag_at(0)==0 && tag_at(8)==0 && tag_at(16)==0 && polling.played_frames==1536);
  PacedAudioOut a;
  constexpr uint64_t t=1000000000ull;
  check(a.append(t,1,1920) && a.append(t,2,3840) && !a.append(t,1,1920));
  check(!a.ready(t+100000000) && !a.next_deadline());
  check(a.start(t) && !a.start(t) && a.next_deadline()==t+10000000);
  check(!a.ready(t+9999999) && a.ready(t+10000000));
  a.refresh(t+10000000);check(a.played_frames==480 && a.released.size()==1);
  a.clear(t+10000000);check(!a.ready(t+10000000) && a.pop()==1);
  check(a.stop(t+15000000) && !a.ready(t+100000000));
  check(a.start(t+100000000) && a.next_deadline()==t+115000000);
  a.refresh(t+115000000);check(a.pop()==2 && a.played_frames==1440);
  check(a.append(t+115000000,3,1920));
  a.flush(t+115000000);check(a.pop()==3 && a.played_frames==1440);
  check(!a.append(t,0,1920) && !a.append(t,4,3));
  for(unsigned i=1;i<=32;++i)check(a.append(t+115000000,i,1920));
  check(!a.append(t+115000000,33,1920));
  ProcessMetadata metadata;
  metadata.program_id=0x01006cf00cf60000;metadata.service_access={{"audout:u",false}};metadata.service_restrictions=metadata.service_access;
  ProcessSessions p;p.owner=31;p.generation=p.current_generation=7;p.modeled_pid=4096;p.metadata=&metadata;
  p.application_launch=true;p.activation_epoch=1;p.application_title=metadata.program_id;p.application_aruid=1;
  p.sessions.push_back({0x30001,SessionKind::ServiceManager,true,true,4096});p.next_handle=0x30002;
  auto sm=request(1,false,"audout:u");reject("SM_UNAVAILABLE_SERVICE",[&]{transact_ipc(p,31,0x30001,sm);});
  p.audio_paced_null=true;check(!transact_ipc(p,31,0x30001,sm) && get(sm,8)==0x20);
  check(p.resolve(31,get(sm,12)).kind==SessionKind::AudioOutManager);
  p.sessions.push_back({0x30100,SessionKind::AudioOut,true,false,4096});p.sessions.back().audio_out.emplace();
  auto scalar_request=[](uint32_t cmd){auto b=request(cmd,false);put(b,4,8);return b;};
  auto state=scalar_request(0);check(!transact_ipc(p,31,0x30100,state) && get(state,32)==1);
  auto start=scalar_request(1);check(!transact_ipc(p,31,0x30100,start));
  state=scalar_request(0);check(!transact_ipc(p,31,0x30100,state) && !get(state,32));
  auto event=scalar_request(4);check(!transact_ipc(p,31,0x30100,event) && get(event,8)==2);
  const auto h=get(event,12);check(!p.event_signaled(31,h));
  auto &out=*p.resolve(31,0x30100).audio_out;check(out.append(1,1,1920));
  check(p.event_signaled(31,h) && !p.reset_audio_event(31,h) && !p.event_signaled(31,h));
  p.close(31,0x30100);check(!p.event_signaled(31,h));p.close(31,h);
}
void test_audio_renderer_bootstrap() {
  const std::array<uint32_t,13> words{48000,240,8,1,16,1,0,0,0,0,0,0,0x34564552};
  std::array<uint8_t,52> params{};
  for(size_t i=0;i<words.size();++i)put(params,i*4,words[i]);
  auto config=AudioRendererConfig::decode(params);
  check(config && config->words==words && config->diagnostic_work_size()==0x34000);
  auto bad=params;put(bad,48,0xdeadbeef);check(!AudioRendererConfig::decode(bad));
  bad=params;put(bad,16,1024);check(bool(AudioRendererConfig::decode(bad)));
  bad=params;put(bad,16,1025);check(!AudioRendererConfig::decode(bad));
  bad=params;put(bad,32,0xcafe0000);check(bool(AudioRendererConfig::decode(bad)));
  bad=params;put(bad,4,0);check(!AudioRendererConfig::decode(bad));
  check(!AudioRendererConfig::decode(std::span<const uint8_t>(params).first(48)));
  std::array<uint8_t,256> device_name{};
  std::memcpy(device_name.data(),kDiagnosticAudioDevice,sizeof(kDiagnosticAudioDevice));
  check(audio_device_name(device_name));device_name[0]='X';check(!audio_device_name(device_name));
  ProcessMetadata metadata;metadata.program_id=0x01006cf00cf60000;
  metadata.service_access={{"audren:u",false}};metadata.service_restrictions=metadata.service_access;
  ProcessSessions p;p.owner=31;p.generation=p.current_generation=7;p.modeled_pid=4096;p.metadata=&metadata;
  p.application_launch=true;p.activation_epoch=1;p.application_title=metadata.program_id;p.application_aruid=1;
  p.sessions.push_back({0x30001,SessionKind::ServiceManager,true,true,4096});p.next_handle=0x30002;
  auto sm=request(1,false,"audren:u");reject("SM_UNAVAILABLE_SERVICE",[&]{transact_ipc(p,31,0x30001,sm);});
  p.audio_paced_null=true;check(!transact_ipc(p,31,0x30001,sm) && get(sm,8)==0x20);
  auto manager=get(sm,12);check(p.resolve(31,manager).kind==SessionKind::AudioRendererManager);
  auto work=request(1,false);put(work,4,21);std::copy(params.begin(),params.end(),work.begin()+32);
  auto invalid=work;put(invalid,80,0);reject("AUDREN_CONFIG",[&]{transact_ipc(p,31,manager,invalid);});
  auto modern=work;put(modern,80,0x37564552);reject("AUDREN_GRAPH_CONFIG",[&]{transact_ipc(p,31,manager,modern);});
  check(!transact_ipc(p,31,manager,work) && get(work,32)==config->diagnostic_work_size() && !get(work,36));
  // Captura original pacote 8117: REV7 em +32, padding em +36, ARUID em +40.
  auto device=request(4,false);put(device,4,12);put(device,32,0x37564552);put(device,40,1);
  auto wrong=device;put(wrong,40,2);reject("AUDREN_MANAGER_ABI",[&]{transact_ipc(p,31,manager,wrong);});
  wrong=device;put(wrong,44,1);reject("AUDREN_MANAGER_ABI",[&]{transact_ipc(p,31,manager,wrong);});
  wrong=device;put(wrong,32,0xdeadbeef);reject("AUDREN_MANAGER_ABI",[&]{transact_ipc(p,31,manager,wrong);});
  wrong=device;put(wrong,32,1);put(wrong,40,0x37564552);reject("AUDREN_MANAGER_ABI",[&]{transact_ipc(p,31,manager,wrong);});
  wrong=device;put(wrong,4,11);reject("AUDREN_MANAGER_ABI",[&]{transact_ipc(p,31,manager,wrong);});
  auto padded=device;put(padded,36,0xcafe0000);check(!transact_ipc(p,31,manager,padded));p.close(31,get(padded,12));
  auto legacy=request(2,false);put(legacy,32,1);check(!transact_ipc(p,31,manager,legacy));p.close(31,get(legacy,12));
  check(!transact_ipc(p,31,manager,device) && get(device,8)==0x20);
  auto dev=get(device,12);check(p.resolve(31,dev).kind==SessionKind::AudioDevice);
  p.close(31,manager); // filho independente
  auto scalar=[](uint32_t cmd){auto b=request(cmd,false);put(b,4,8);return b;};
  auto channels=scalar(5);check(!transact_ipc(p,31,dev,channels) && get(channels,32)==2);
  auto event=scalar(12);check(!transact_ipc(p,31,dev,event) && get(event,8)==2);
  auto h=get(event,12);check(!p.event_signaled(31,h) && p.audio_event_status(31,h)->live && p.reset_audio_event(31,h)!=0);
  for(auto cmd:{4u,11u}){auto e=scalar(cmd);check(!transact_ipc(p,31,dev,e) && get(e,8)==2);auto other=get(e,12);check(other!=h && !p.event_signaled(31,other));p.close(31,other);}
  p.close(31,dev);check(!p.audio_event_status(31,h)->live && !p.event_signaled(31,h));p.close(31,h);
}
void test_audio_renderer_clock_graph() {
  AudioRendererBootstrap r{};r.config.words={48000,240,2,0,1,1,0,0,0,0,0,0,0x34564552};
  constexpr size_t bytes=64+16+128+0x70+0x170+0x930+0x140+16;
  std::vector<uint8_t> in(bytes),out(512);
  for(auto [o,v]:std::array<std::pair<size_t,uint32_t>,10>{{{0,0x34564552},{4,16},{8,128},{12,0x170},{16,0x70},{24,0x930},{28,0x140},{32,16},{60,bytes},{64,0x34564552}}})put(in,o,v);
  AudioRendererBootstrap::write(in,80,0x4000000000ull,8);AudioRendererBootstrap::write(in,88,4096,8);put(in,96,4);
  const auto v=64+16+128+0x70;in[v+8]=1;in[v+9]=1;in[v+11]=2;put(in,v+12,48000);put(in,v+24,2);put(in,v+0x3c,1);
  AudioRendererBootstrap::write(in,v+0x60,0x4000000000ull,8);AudioRendererBootstrap::write(in,v+0x68,4096,8);put(in,v+0x74,480);
  const auto readable=[](uint64_t a,uint64_t n){return a==0x4000000000ull && n==4096;};
  const auto now=1000000000ull;
  check(r.config.graph_supported() && !r.ready(now));r.start(now);
  check(!r.ready(now+4999999) && r.ready(now+5000000));r.clear(now+5000000);check(!r.ready(now+5000000) && r.frame_deadline==now+10000000);
  check(r.update(in,out,now,readable) && get(out,64)==5 && get(out,128+8)==0);
  in[v+8]=0;put(in,96,5);
  check(r.update(in,out,now+5000000,readable) && get(out,128)==240 && get(out,136)==0);
  check(r.update(in,out,now+10000000,readable) && get(out,128)==480 && get(out,136)==1);
  r.stop();check(!r.ready(now+1000000000));
  check(r.update(in,out,now+1000000000,readable) && get(out,128)==480);
  auto wrong=in;put(wrong,20,1);auto candidate=r;check(!candidate.update(wrong,out,now,readable));
  wrong=in;AudioRendererBootstrap::write(wrong,v+0x60,0x20c49ba5,8);candidate=r;check(!candidate.update(wrong,out,now,readable));
  candidate=r;candidate.config.words[12]=0x37564552;check(!candidate.update(in,out,now,readable));
  // Desanexação só após remover a voz; não contabilizar novo áudio.
  in[v+9]=0;put(in,96,2);check(r.update(in,out,now+1000000000,readable) && get(out,64)==3 && !r.pools[0].attached);
}
void test_audio_renderer_mapped_lifetime() {
  // Synthetic module, but real ModuleAddressSpace, real heap, transfer and IPC.
  Module module;module.name="audren_fixture";module.image_end=0x3000;
  for(size_t i=0;i<3;++i){module.segments[i].offset=i*0x1000;module.segments[i].permissions=std::array<uint32_t,3>{5,1,3}[i];module.segments[i].bytes.resize(0x1000);}
  module.header_zero_fill_begin=module.header_zero_fill_end=0x3000;
  LayoutOptions options;options.guest_base=0x7000000000ull;
  ModuleAddressSpace space({module},options);check(space.map_all());
  ProcessMetadata meta;meta.program_id=0x01006cf00cf60000;meta.address_bits=39;meta.address_space_type=3;
  meta.service_access={{"audren:u",false},{"audout:u",false}};meta.service_restrictions=meta.service_access;
  auto layout=fixture_process_layout(77,options.guest_base,meta,space.plan());bind_module_query_view(layout,space);
  constexpr uint64_t heap=0x4000000000ull;bind_heap_region(layout,space,heap);
  check(space.install_heap(space.generation(),heap,layout.heap_capacity,0x200000));
  ProcessSessions p;p.owner=77;p.generation=p.current_generation=space.generation();p.metadata=&meta;p.layout=&layout;p.address_space=&space;
  p.application_launch=true;p.application_title=meta.program_id;p.activation_epoch=1;p.application_aruid=1;p.modeled_pid=4096;p.audio_paced_null=true;
  p.sessions.push_back({0x30001,SessionKind::ServiceManager,true,true,4096});p.next_handle=0x30002;
  auto sm=request(1,false,"audren:u");check(!transact_ipc(p,77,0x30001,sm));const auto manager=get(sm,12);
  const std::array<uint32_t,13> words{48000,240,2,0,1,1,0,0,0,0,0,0,0x34564552};
  auto work=request(1,false);put(work,4,21);for(size_t i=0;i<words.size();++i)put(work,32+i*4,words[i]);
  check(!transact_ipc(p,77,manager,work));const auto size=get(work,32);check(size && !(size&4095));
  auto tm=space.create_transfer_memory(77,space.generation(),heap,size,0);
  check(query_process_memory(layout,77,heap).permission==0);
  std::array<uint8_t,256> open{};put(open,0,6);put(open,4,0x8000001a);put(open,8,5);put(open,20,tm);put(open,24,0xffff8001u);put(open,32,0x49434653);put(open,36,1);
  for(size_t i=0;i<words.size();++i)put(open,48+i*4,words[i]);
  put(open,104,size);put(open,112,1);
  auto wrong=open;put(wrong,112,2);reject("AUDREN_MANAGER_ABI",[&]{transact_ipc(p,77,manager,wrong);});
  check(!transact_ipc(p,77,manager,open));auto renderer=get(open,12);check(p.resolve(77,renderer).audio_renderer->transfer==tm);
  auto transfer=space.transfer_memory();check(transfer[0].service_references==1 && transfer[0].guest_open);
  check(space.close_transfer_memory(77,space.generation(),tm));check(query_process_memory(layout,77,heap).permission==0);
  // Output names: P5R logical output, switch2pc renderer sink; preserve exact descriptor bounds.
  auto device=request(2,false);put(device,32,1);check(!transact_ipc(p,77,manager,device));const auto dev=get(device,12);
  p.close(77,manager);
  auto mapped=[&](std::span<uint8_t> b,size_t o,uint64_t addr,uint32_t n){put(b,o,n);put(b,o+4,uint32_t(addr));put(b,o+8,uint32_t((addr>>32)&15)<<28|uint32_t((addr>>36)&0x3fffff)<<2);};
  constexpr uint64_t input=heap+0x100000,out=input+0x2000,perf=out+0x1000,pool=perf+0x1000;
  auto mem=[&](uint64_t a,size_t n){return std::span<uint8_t>(const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(a,n))),n);};
  auto name_mem=mem(out,257);std::fill(name_mem.begin(),name_mem.end(),0xa5);
  std::array<uint8_t,256> name{};put(name,0,0x01000006);put(name,4,8);mapped(name,8,out,256);put(name,32,0x49434653);put(name,36,1);put(name,40,13);
  check(!transact_ipc(p,77,dev,name) && !std::memcmp(name_mem.data(),kDiagnosticOutputDevice,sizeof(kDiagnosticOutputDevice)) && name_mem[256]==0xa5);
  p.close(77,dev);
  // Exact legacy layout, 1 voice / 4 pools / 1 channel / 1 mix / 1 sink.
  constexpr size_t in_size=64+16+128+0x70+0x170+0x930+0x140+16;
  auto in=mem(input,in_size);std::fill(in.begin(),in.end(),0);
  for(auto [o,v]:std::array<std::pair<size_t,uint32_t>,10>{{{0,words[12]},{4,16},{8,128},{12,0x170},{16,0x70},{24,0x930},{28,0x140},{32,16},{60,in_size},{64,words[12]}}})put(in,o,v);
  AudioRendererBootstrap::write(in,80,pool,8);AudioRendererBootstrap::write(in,88,4096,8);put(in,96,4);
  const auto v=64+16+128+0x70;in[v+8]=1;in[v+9]=1;in[v+11]=2;put(in,v+12,48000);put(in,v+24,2);put(in,v+0x3c,1);
  AudioRendererBootstrap::write(in,v+0x60,pool,8);AudioRendererBootstrap::write(in,v+0x68,4096,8);put(in,v+0x74,240);
  // Start, UpdateAuto with two B and two empty C, then close renderer.
  auto start=request(5,false);put(start,4,8);check(!transact_ipc(p,77,renderer,start));
  std::array<uint8_t,256> update{};put(update,0,0x02110006);put(update,4,9|(4u<<10));mapped(update,16,input,in_size);mapped(update,28,out,512);mapped(update,40,perf,64);put(update,64,0x49434653);put(update,68,1);put(update,72,10);
  auto result=mem(out,513),performance=mem(perf,65);std::fill(result.begin(),result.end(),0xa5);std::fill(performance.begin(),performance.end(),0xa5);
  auto denied=update;const auto deny=[](uint64_t,size_t,const std::function<void()> &){return false;};
  reject("AUDREN_BUFFER_CONCURRENCY",[&]{transact_ipc(p,77,renderer,denied,nullptr,deny);});
  check(denied==update && result[0]==0xa5 && performance[0]==0xa5 && !p.resolve(77,renderer).audio_renderer->updates);
  bool guarded=false;const auto guard=[&](uint64_t a,size_t n,const std::function<void()> &publish){guarded=a==out && n==perf+64-out;publish();return true;};
  check(!transact_ipc(p,77,renderer,update,nullptr,guard) && guarded && get(result,0)==words[12] && get(result,64)==5 && result[512]==0xa5 && performance[0]==0 && performance[64]==0xa5);
  p.close(77,renderer);check(query_process_memory(layout,77,heap).permission==3);
  check(space.transfer_memory()[0].handle==0);
  // 1J v3: pacote 8122, segundo AudioOut a seis canais. Só as VAs
  // dos descritores são substituídas por memória desta fixture.
  auto audio_sm=request(1,false,"audout:u");check(!transact_ipc(p,77,0x30001,audio_sm));
  const auto audio_manager=get(audio_sm,12);
  auto audio_in=mem(input,256);std::fill(audio_in.begin(),audio_in.end(),0);
  auto audio_name=mem(out,257);std::fill(audio_name.begin(),audio_name.end(),0xa5);
  const std::array<uint8_t,64> captured{{
    0x06,0x00,0x10,0x01,0x0c,0x00,0x00,0x80,0x03,0x00,0x00,0x00,0x2b,0x00,0x03,0x00,
    0x53,0x46,0x43,0x4f,0x01,0x80,0xff,0xff,0x00,0x01,0x00,0x00,0x2e,0xed,0x9e,0x4a,
    0x1c,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x50,0x74,0x00,0xf0,0x1c,0x00,0x00,0x20,
    0x53,0x46,0x43,0x49,0x01,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00}};
  std::array<uint8_t,256> second_open{};std::copy(captured.begin(),captured.end(),second_open.begin());
  put(second_open,64,48000);put(second_open,68,0xcafe0006u);put(second_open,72,1);
  const auto real_req=decode_cmif(second_open,0,false,true);
  check(real_req.send_buffers.size()==1 && real_req.receive_buffers.size()==1 &&
        real_req.send_buffers[0].address==0x704a9eed2eull && real_req.receive_buffers[0].address==0x72f0007450ull);
  mapped(second_open,24,input,256);mapped(second_open,36,out,256);
  auto first_open=second_open;put(first_open,68,0xcafe0002u);
  check(!transact_ipc(p,77,audio_manager,first_open));const auto first_stream=get(first_open,12);
  auto &first=*p.resolve(77,first_stream).audio_out;
  check(first.format.channels==2 && first.append(100,0x123456789ull,2048) && first.start(100));
  std::fill(audio_name.begin(),audio_name.end(),0xa5);
  const auto before=p.next_handle;auto blocked=second_open;
  reject("AUDOUT_BUFFER_CONCURRENCY",[&]{transact_ipc(p,77,audio_manager,blocked,nullptr,deny);});
  check(blocked==second_open && p.next_handle==before && audio_name[0]==0xa5 &&
        p.resolve(77,first_stream).audio_out->pending.size()==1);
  bool name_guard=false;
  const auto name_commit=[&](uint64_t a,size_t n,const std::function<void()> &publish){name_guard=a==out && n==256;publish();return true;};
  check(!transact_ipc(p,77,audio_manager,second_open,nullptr,name_commit) && name_guard);
  const auto second_stream=get(second_open,12);
  check(second_stream!=first_stream && get(second_open,32)==48000 && get(second_open,36)==6 &&
        get(second_open,40)==PacedAudioOut::pcm_format && get(second_open,44)==1 &&
        !std::memcmp(audio_name.data(),"DeviceOut",10) && audio_name[256]==0xa5);
  check(p.resolve(77,first_stream).audio_out->format.channels==2 && p.resolve(77,first_stream).audio_out->pending.size()==1);
  auto &second=*p.resolve(77,second_stream).audio_out;
  check(second.format.channels==6 && second.append(100,0x123456789ull,5760) && !second.append(100,2,2048));
  // 1R: direct AudioOut operations preserve unrelated session objects and
  // stage the released tags until the existing output guard accepts publication.
  std::array<uint8_t,256> release{};put(release,0,0x01000006);put(release,4,8);
  mapped(release,8,out,16);put(release,32,0x49434653);put(release,36,1);put(release,40,8);
  auto tags=mem(out,17);std::fill(tags.begin(),tags.end(),0xa5);
  const auto *other=&p.resolve(77,second_stream);const auto next_handle=p.next_handle;
  auto failed=release;
  reject("AUDOUT_BUFFER_CONCURRENCY",[&]{transact_ipc(p,77,first_stream,failed,nullptr,deny);});
  check(failed==release && tags[0]==0xa5 && tags[16]==0xa5 && p.resolve(77,first_stream).audio_out->pending.size()==1);
  check(!transact_ipc(p,77,first_stream,release) && get(release,32)==1 && get(tags,0)==0x23456789 && get(tags,4)==1 && get(tags,8)==0 && tags[16]==0xa5);
  check(&p.resolve(77,second_stream)==other && p.next_handle==next_handle && p.resolve(77,second_stream).audio_out->pending.size()==1);
  std::array<uint8_t,256> append{};put(append,0,0x00100006);put(append,4,10);mapped(append,8,input,40);
  put(append,32,0x49434653);put(append,36,1);put(append,40,7);put(append,48,0x98765432);put(append,52,2);
  auto desc=mem(input,40);std::fill(desc.begin(),desc.end(),0);
  AudioRendererBootstrap::write(desc,8,pool,8);AudioRendererBootstrap::write(desc,16,4096,8);AudioRendererBootstrap::write(desc,24,2048,8);
  auto invalid=append;AudioRendererBootstrap::write(desc,32,1,8);
  reject("AUDOUT_PCM_RANGE",[&]{transact_ipc(p,77,first_stream,invalid);});
  check(invalid==append && p.resolve(77,first_stream).audio_out->submitted==1);
  AudioRendererBootstrap::write(desc,32,0,8);
  check(!transact_ipc(p,77,first_stream,append) && p.resolve(77,first_stream).audio_out->submitted==2 && &p.resolve(77,second_stream)==other);
  p.close(77,second_stream);check(p.resolve(77,first_stream).audio_out->pending.size()==1);
  p.close(77,first_stream);p.close(77,audio_manager);
}
void test_account_session() {
  ProcessMetadata metadata;
  metadata.program_id=0x01006cf00cf60000;
  metadata.service_access={{"acc:u0",false},{"acc:u1",false}};
  metadata.service_restrictions={{"acc:u0",false}};
  ProcessSessions process;
  process.owner=31;process.generation=process.current_generation=7;
  process.modeled_pid=4096;process.metadata=&metadata;
  process.application_launch=true;
  process.application_title=metadata.program_id;
  process.activation_epoch=1;
  process.sessions.push_back({0x30001,SessionKind::ServiceManager,true,true,4096});
  process.next_handle=0x30002;
  auto privileged=request(1,false,"acc:u1");
  reject("SM_SERVICE_ACCESS",[&]{transact_ipc(process,31,0x30001,privileged);});
  check(process.next_handle==0x30002);
  auto launch=request(1,false,"acc:u0");
  check(!transact_ipc(process,31,0x30001,launch) &&
        get(launch,8)==0x20 && get(launch,24)==0);
  const auto account=get(launch,12);
  check(process.resolve(31,account).kind==SessionKind::AccountApplication);
  auto control=request(3,false);put(control,0,7);put(control,4,8);
  check(!transact_ipc(process,31,account,control) && get(control,24)==0 && !get(control,32));
  control=request(0,false);put(control,0,7);put(control,4,8);
  check(!transact_ipc(process,31,account,control) && get(control,32)==1 &&
        process.resolve(31,account).domain_root_id==1);
  std::array<uint8_t,256> init{};
  put(init,0,6);put(init,4,0x8000000e);put(init,8,1);
  put(init,12,0x12345678); // O campo de PID do cliente não é autoridade.
  put(init,32,0x00180001);put(init,36,1);
  put(init,48,0x49434653);put(init,52,1);put(init,56,140);
  auto malformed=init;put(malformed,64,1);
  reject("ACCOUNT_UNSUPPORTED_COMMAND",[&]{transact_ipc(process,31,account,malformed);});
  check(!process.account_application);
  auto wrong_object=init;put(wrong_object,36,99);
  reject("ACCOUNT_CONTEXT",[&]{transact_ipc(process,31,account,wrong_object);});
  auto reply=init;
  check(!transact_ipc(process,31,account,reply) && get(reply,32)==0x4f434653 && get(reply,40)==0);
  const AccountApplicationBinding bound{31,7,4096,metadata.program_id};
  check(process.account_application==bound);
  reply=init;
  check(!transact_ipc(process,31,account,reply) && get(reply,40)==((41u<<9)|124u) &&
        process.account_application==bound);
  reject("IPC_OWNER_GENERATION",[&]{transact_ipc(process,99,account,control);});
  ++process.current_generation;
  reject("IPC_OWNER_GENERATION",[&]{transact_ipc(process,31,account,control);});
  --process.current_generation;
  // A sessão AM tem lifetime próprio e objetos distintos do storage RomFS.
  const auto applet_handle=process.next_handle++;
  GuestSession applet{applet_handle,SessionKind::AppletOERoot,true,true,4096};
  applet.domain_root_id=1;
  applet.next_domain_id=4;
  applet.domain_objects.push_back({3,2,AppletObjectKind::ApplicationFunctions,true});
  process.sessions.push_back(std::move(applet));
  const auto domain_request=[](uint32_t object,uint32_t command,uint32_t words) {
    std::array<uint8_t,256> bytes{};
    put(bytes,0,6);put(bytes,4,12+words);put(bytes,16,((16+words*4)<<16)|1);
    put(bytes,20,object);put(bytes,32,0x49434653);put(bytes,36,1);put(bytes,40,command);
    return bytes;
  };
  // Evento launchable do SelfController: copy handle e nível de prontidão real.
  auto am_profile=process;
  auto &am_root=am_profile.resolve(31,applet_handle);
  am_root.domain_objects.push_back({4,2,AppletObjectKind::SelfController,true});
  am_root.next_domain_id=5;
  am_profile.modeled_active_launch=true;
  am_profile.application_focus=ApplicationFocus::InFocus;
  am_profile.application_aruid=1;
  auto ready_req=domain_request(4,9,0);
  check(!transact_ipc(am_profile,31,applet_handle,ready_req) && get(ready_req,8)==2 &&
        get(ready_req,32)==0x4f434653 && !get(ready_req,40) && !get(ready_req,16));
  const auto launchable_handle=get(ready_req,12);
  check(!am_profile.event_signaled(31,launchable_handle));
  am_profile.foreground_rights_acquired=true;
  check(am_profile.event_signaled(31,launchable_handle) && am_profile.event_signaled(31,launchable_handle));
  am_profile.application_focus=ApplicationFocus::OutOfFocus;
  check(!am_profile.event_signaled(31,launchable_handle));
  auto bad_event=domain_request(4,9,1);
  reject("APPLET_UNSUPPORTED_OPERATION",[&]{transact_ipc(am_profile,31,applet_handle,bad_event);});
  bad_event=domain_request(3,9,0);
  reject("APPLET_UNSUPPORTED_OPERATION",[&]{transact_ipc(am_profile,31,applet_handle,bad_event);});
  check(am_profile.applet_events.size()==1);
  am_profile.close(31,launchable_handle);
  reject("IPC_EVENT_HANDLE",[&]{am_profile.event_signaled(31,launchable_handle);});
  // Controller applet: CreateLibraryApplet capturado, filas e cancelamento explícito.
  am_profile.application_focus=ApplicationFocus::InFocus;
  am_profile.resolve(31,applet_handle).domain_objects.push_back({5,2,AppletObjectKind::LibraryAppletCreator,true});
  am_profile.resolve(31,applet_handle).next_domain_id=6;
  const auto hid_fixture=am_profile.next_handle++;
  GuestSession hid_controller{hid_fixture,SessionKind::Hid,true,true,4096};
  hid_controller.hid_memory=SharedMemoryBacking::create(31,7,kHidSharedMemorySize,"ns4-controller-fixture");
  hid_controller.hid_aruid=1;hid_controller.hid_npad_revision=3;
  hid_controller.hid_npad_styles=3;hid_controller.hid_npad_ids=0x103;hid_controller.hid_joy_hold=1;
  am_profile.sessions.push_back(std::move(hid_controller));
  auto create_controller=domain_request(5,0,2);put(create_controller,48,0xc);
  auto invalid_controller=create_controller;put(invalid_controller,48,0x10);
  reject("APPLET_CONTROLLER_CREATE",[&]{transact_ipc(am_profile,31,applet_handle,invalid_controller);});
  check(!transact_ipc(am_profile,31,applet_handle,create_controller) && get(create_controller,16)==1 && !get(create_controller,40));
  const auto controller=get(create_controller,48);
  auto controller_event=domain_request(controller,0,0);
  check(!transact_ipc(am_profile,31,applet_handle,controller_event) && get(controller_event,8)==2);
  const auto done=get(controller_event,12);
  check(!am_profile.event_signaled(31,done));
  std::array<std::vector<uint8_t>,3> args{std::vector<uint8_t>(32),std::vector<uint8_t>(20),std::vector<uint8_t>(0x21c)};
  put(args[0],0,1);put(args[0],4,32);put(args[0],8,5);
  put(args[1],0,20);put(args[1],4,0x21c);put(args[1],12,3);put(args[1],16,1);
  args[2][0]=1;args[2][1]=2;args[2][5]=1;
  const auto close_domain=[&](uint32_t id){
    std::array<uint8_t,256> b{};put(b,0,6);put(b,4,8);put(b,16,2);put(b,20,id);
    check(!transact_ipc(am_profile,31,applet_handle,b) && !get(b,40));
  };
  for(const auto &arg:args) {
    auto alloc=domain_request(5,10,2);put(alloc,48,uint32_t(arg.size()));
    check(!transact_ipc(am_profile,31,applet_handle,alloc) && get(alloc,16)==1);
    const auto sid=get(alloc,48);
    auto &objects=am_profile.resolve(31,applet_handle).domain_objects;
    auto blob=std::find_if(objects.begin(),objects.end(),[&](const auto &o){return o.id==sid;});
    check(blob!=objects.end() && blob->controller_storage.size()==arg.size());
    // Fixture de bytes: teste da fila e do lifetime; a escrita A/B real é validada no dispositivo.
    blob->controller_storage=arg;
    auto access=domain_request(sid,0,0);
    check(!transact_ipc(am_profile,31,applet_handle,access) && get(access,16)==1);
    const auto aid=get(access,48);auto size_req=domain_request(aid,0,0);
    check(!transact_ipc(am_profile,31,applet_handle,size_req) && get(size_req,48)==arg.size());
    close_domain(aid);
    auto push=domain_request(controller,100,0);put(push,4,13);put(push,16,0x00100101);put(push,48,sid);
    reject("CMIF_DOMAIN_HEADER",[&]{decode_cmif(push,1,true);});
    const auto parsed=decode_cmif(push,1,true,true,true,true);
    check(parsed.domain_input_objects==std::vector<uint32_t>{sid} && parsed.arguments.empty());
    auto bad_push=push;put(bad_push,48,999);
    reject("APPLET_CONTROLLER_INPUT",[&]{transact_ipc(am_profile,31,applet_handle,bad_push);});
    check(!transact_ipc(am_profile,31,applet_handle,push) && !get(push,40));
    close_domain(sid);
  }
  auto start_controller=domain_request(controller,10,0);
  reject("APPLET_CONTROLLER_INPUT_REQUIRED",[&]{transact_ipc(am_profile,31,applet_handle,start_controller);});
  check(!am_profile.event_signaled(31,done) && !am_profile.controller_cancel_consumed);
  am_profile.controller_headless_cancel=true;
  check(!transact_ipc(am_profile,31,applet_handle,start_controller) && !get(start_controller,40));
  check(am_profile.event_signaled(31,done) && am_profile.controller_cancel_consumed);
  auto pop_controller=domain_request(controller,101,0);
  check(!transact_ipc(am_profile,31,applet_handle,pop_controller) && get(pop_controller,16)==1);
  const auto sid=get(pop_controller,48);
  const auto &objects=am_profile.resolve(31,applet_handle).domain_objects;
  const auto blob=std::find_if(objects.begin(),objects.end(),[&](const auto &o){return o.id==sid;});
  check(blob!=objects.end() && blob->controller_output && blob->controller_storage.size()==12 &&
        get(blob->controller_storage,0)==0 && get(blob->controller_storage,4)==UINT32_MAX && get(blob->controller_storage,8)==2);
  pop_controller=domain_request(controller,101,0);
  check(!transact_ipc(am_profile,31,applet_handle,pop_controller) && get(pop_controller,40)==0x2a80 && !get(pop_controller,16));
  close_domain(sid);am_profile.close(31,done);close_domain(controller);
  // Second request after cancel-once: asynchronous Start, no fabricated
  // event or player until a new explicit live action reaches the HID publisher.
  am_profile.controller_live_input=true;
  auto live_create=domain_request(5,0,2);put(live_create,48,0xc);
  check(!transact_ipc(am_profile,31,applet_handle,live_create));
  const auto live_id=get(live_create,48);
  auto &live_objects=am_profile.resolve(31,applet_handle).domain_objects;
  auto live_object=std::find_if(live_objects.begin(),live_objects.end(),[&](const auto &o){return o.id==live_id;});
  check(live_object!=live_objects.end() && live_object->controller);
  // The storage ABI is exercised above; reuse captured fixture blobs here.
  for(const auto &arg:args)check(live_object->controller->push(arg));
  auto live_event=domain_request(live_id,0,0);
  check(!transact_ipc(am_profile,31,applet_handle,live_event));
  const auto live_done=get(live_event,12);
  auto live_start=domain_request(live_id,10,0);
  check(!transact_ipc(am_profile,31,applet_handle,live_start) && !get(live_start,40));
  check(!am_profile.event_signaled(31,live_done));
  auto premature=domain_request(live_id,101,0);
  check(!transact_ipc(am_profile,31,applet_handle,premature) && get(premature,40)==0x2a80);
  auto first=LivePadSample{100,0,0,{},0};
  check(!am_profile.update_live_pad(first) && !am_profile.event_signaled(31,live_done));
  first.sequence=101;first.action_sequence=101;first.action=1;
  check(am_profile.update_live_pad(first) && am_profile.event_signaled(31,live_done));
  auto live_pop=domain_request(live_id,101,0);
  check(!transact_ipc(am_profile,31,applet_handle,live_pop) && get(live_pop,16)==1);
  check(am_profile.live_controller_pop_count==1);
  const auto live_sid=get(live_pop,48);
  const auto &live_final=am_profile.resolve(31,applet_handle).domain_objects;
  const auto live_blob=std::find_if(live_final.begin(),live_final.end(),[&](const auto &o){return o.id==live_sid;});
  check(live_blob!=live_final.end() && live_blob->controller_output && live_blob->controller_storage.size()==12 &&
        get(live_blob->controller_storage,0)==1 && !get(live_blob->controller_storage,4) && !get(live_blob->controller_storage,8));
  check(!am_profile.update_live_pad({}));
  close_domain(live_sid);am_profile.close(31,live_done);close_domain(live_id);
  am_profile.controller_live_input=false;
  auto switch_policy=domain_request(1,150,0);
  check(!transact_ipc(process,31,account,switch_policy) &&
        get(switch_policy,40)==0 && get(switch_policy,48)==0);
  auto pop=domain_request(3,1,1);put(pop,48,2);
  auto no_binding=process;no_binding.account_application.reset();
  reject("APPLET_LAUNCH_USER_BINDING",[&]{transact_ipc(no_binding,31,applet_handle,pop);});
  check(!no_binding.launch_parameter_user);
  auto other=process;other.owner=other.account_application->owner=32;
  auto response=pop;
  check(!transact_ipc(process,31,applet_handle,response) && !get(response,40) &&
        get(response,16)==1 && process.launch_parameter_user.has_value());
  const auto storage=get(response,48);
  response=pop;
  check(!transact_ipc(process,31,applet_handle,response) && get(response,40)==0x2a80 &&
        get(response,16)==0);
  response=pop;
  check(!transact_ipc(other,32,applet_handle,response) && !get(response,40) &&
        other.launch_parameter_user==process.launch_parameter_user);
  // GetUserExistence consulta a mesma identidade já selecionada pelo AM.
  auto existence=domain_request(1,1,4);
  for(size_t i=0;i<2;++i) {
    const auto uid=(*process.launch_parameter_user)[i];
    put(existence,48+i*8,uint32_t(uid));put(existence,52+i*8,uint32_t(uid>>32));
  }
  const auto selected=process.launch_parameter_user;
  const auto before_objects=process.resolve(31,account).domain_objects.size();
  auto query=existence;
  check(!transact_ipc(process,31,account,query) && get(query,32)==0x4f434653 &&
        !get(query,40) && get(query,48)==1 && !get(query,16) && get(query,4)==11);
  query=existence;put(query,48,get(query,48)^1);
  check(!transact_ipc(process,31,account,query) && !get(query,40) && !get(query,48));
  query=existence;put(query,56,get(query,56)^1);
  check(!transact_ipc(process,31,account,query) && !get(query,40) && !get(query,48));
  query=domain_request(1,1,4);
  check(!transact_ipc(process,31,account,query) && !get(query,40) && !get(query,48));
  query=domain_request(1,1,2);
  reject("ACCOUNT_UNSUPPORTED_COMMAND",[&]{transact_ipc(process,31,account,query);});
  auto unselected=process;unselected.launch_parameter_user.reset();query=existence;
  reject("ACCOUNT_UNSUPPORTED_COMMAND",[&]{transact_ipc(unselected,31,account,query);});
  query=existence;put(query,20,99);
  reject("ACCOUNT_CONTEXT",[&]{transact_ipc(process,31,account,query);});
  check(process.account_application==bound && process.launch_parameter_user==selected &&
        process.resolve(31,account).domain_objects.size()==before_objects);
  // EnsureSaveData original: diretório real por título/UID, idempotente.
  char temp_root[]="/tmp/ns4-save-contract-XXXXXX";
  check(::mkdtemp(temp_root)!=nullptr);
  struct Cleanup {std::filesystem::path path;~Cleanup(){std::error_code ec;std::filesystem::remove_all(path,ec);}} cleanup{temp_root};
  auto ensure=domain_request(3,20,4);
  std::copy(existence.begin()+48,existence.begin()+64,ensure.begin()+48);
  auto save_req=ensure;
  reject("APPLET_SAVE_ROOT",[&]{transact_ipc(process,31,applet_handle,save_req);});
  process.local_save_root=temp_root;
  save_req=ensure;put(save_req,48,get(save_req,48)^1);
  reject("APPLET_SAVE_USER",[&]{transact_ipc(process,31,applet_handle,save_req);});
  check(std::filesystem::is_empty(temp_root));
  auto unbound_save=process;unbound_save.account_application.reset();save_req=ensure;
  reject("APPLET_SAVE_USER",[&]{transact_ipc(unbound_save,31,applet_handle,save_req);});
  save_req=ensure;check(!transact_ipc(process,31,applet_handle,save_req) &&
      get(save_req,32)==0x4f434653 && !get(save_req,40) && !get(save_req,48) && !get(save_req,52));
  const auto user_dir=std::filesystem::path(temp_root)/"01006cf00cf60000"/"92ea0b3c7fc54ad6b761e348f592c0a1";
  check(std::filesystem::is_directory(user_dir));
  {std::ofstream file(user_dir/"existing.bin");file<<"keep";}
  save_req=ensure;check(!transact_ipc(process,31,applet_handle,save_req) && !get(save_req,40));
  {std::ifstream file(user_dir/"existing.bin");std::string value;file>>value;check(value=="keep");}
  auto bad_root=process;bad_root.local_save_root=(user_dir/"missing").string();save_req=ensure;
  reject("APPLET_SAVE_HOST",[&]{transact_ipc(bad_root,31,applet_handle,save_req);});
  check(save_req==ensure);
  // Os componentes fixos do caminho também rejeitam links e arquivos.
  const auto root_path=std::filesystem::path(temp_root);
  std::filesystem::create_directory_symlink(user_dir,root_path/"link");
  check(ensure_local_save((root_path/"link").string(),metadata.program_id,*selected).error!=0);
  std::filesystem::create_directory_symlink(user_dir,root_path/"0000000000000002");
  check(ensure_local_save(temp_root,2,*selected).error!=0);
  {std::ofstream file(root_path/"0000000000000003");file<<"keep";}
  check(ensure_local_save(temp_root,3,*selected).error!=0);
  check(ensure_local_save(temp_root,metadata.program_id,{0,0}).error==EINVAL);
  check(!ensure_local_save(temp_root,metadata.program_id,{(*selected)[0],(*selected)[1]^1}).error);
  check(!ensure_local_save(temp_root,4,*selected).error);
  // Montagem FSP real pela raiz registrada e clone, sem recriar SaveData.
  const auto fs_handle=process.next_handle++;
  GuestSession fs{fs_handle,SessionKind::FileSystemProxy,true,true,4096};
  fs.domain_root_id=1;fs.next_domain_id=2;fs.registered=true;
  process.sessions.push_back(std::move(fs));
  auto clone_req=request(2,false);put(clone_req,0,7);put(clone_req,4,8);
  check(!transact_ipc(process,31,fs_handle,clone_req));
  const auto fs_clone=get(clone_req,12);
  auto mount=domain_request(1,51,18);put(mount,48,1);put(mount,88,1);
  std::copy(existence.begin()+48,existence.begin()+64,mount.begin()+64);
  auto bad_mount=mount;put(bad_mount,64,get(mount,64)^1);
  reject("FSP_SAVE_ATTRIBUTE",[&]{transact_ipc(process,31,fs_clone,bad_mount);});
  bad_mount=mount;put(bad_mount,56,1);
  reject("FSP_SAVE_ATTRIBUTE",[&]{transact_ipc(process,31,fs_clone,bad_mount);});
  bad_mount=mount;put(bad_mount,88,3);
  reject("FSP_SAVE_ATTRIBUTE",[&]{transact_ipc(process,31,fs_clone,bad_mount);});
  auto missing=process;missing.local_save_root=(root_path/"absent").string();bad_mount=mount;
  check(!transact_ipc(missing,31,fs_clone,bad_mount) && get(bad_mount,40)==0x202 && !get(bad_mount,16));
  check(!std::filesystem::exists(missing.local_save_root));
  auto mount_reply=mount;
  check(!transact_ipc(process,31,fs_clone,mount_reply) && !get(mount_reply,40) && get(mount_reply,16)==1);
  const auto mounted=get(mount_reply,48);
  check(process.resolve(31,fs_handle).domain_objects.back().kind==AppletObjectKind::SaveFileSystem);
  bad_mount=mount;reject("FSP_SAVE_MOUNT_BUSY",[&]{transact_ipc(process,31,fs_handle,bad_mount);});
  {
    const auto &lease=process.resolve(31,fs_handle).domain_objects.back().save_directory;
    auto entry=open_save_entry(*lease,"/existing.bin",true);check(!entry.error && entry.lease);
    uint64_t size=0;check(!local_save_size(*entry.lease,size) && size==4);
    std::array<uint8_t,8> bytes{};size_t done=0;
    check(!read_local_save(*entry.lease,1,bytes,done) && done==3 && std::string(bytes.begin(),bytes.begin()+3)=="eep");
    check(open_save_entry(*lease,"/missing").error==ENOENT);
    check(open_save_entry(*lease,"/../existing.bin").error==EINVAL);
    std::filesystem::create_symlink(root_path/"0000000000000003",user_dir/"escape");
    check(open_save_entry(*lease,"/escape").error!=0);
    check(!open_save_entry(*lease,"/").error);
  }
  auto unmount=domain_request(mounted,0,0);put(unmount,4,8);put(unmount,16,2);put(unmount,32,0);put(unmount,36,0);
  check(!transact_ipc(process,31,fs_clone,unmount) && !get(unmount,40));
  mount_reply=mount;check(!transact_ipc(process,31,fs_clone,mount_reply) && get(mount_reply,16)==1);
  process.close(31,fs_handle);process.close(31,fs_clone);
  auto malformed_save=domain_request(3,20,2);
  reject("APPLET_UNSUPPORTED_OPERATION",[&]{transact_ipc(process,31,applet_handle,malformed_save);});
  auto manager_request=domain_request(1,101,4);
  auto invalid_uid=manager_request;put(invalid_uid,48,9);
  check(!transact_ipc(process,31,account,invalid_uid) &&
        get(invalid_uid,40)==((100u<<9)|124u) && !get(invalid_uid,16));
  for(size_t i=0;i<2;++i){
    const auto uid=(*process.launch_parameter_user)[i];
    put(manager_request,48+i*8,uint32_t(uid));put(manager_request,52+i*8,uint32_t(uid>>32));
  }
  check(!transact_ipc(process,31,account,manager_request) && !get(manager_request,40) &&
         get(manager_request,16)==1);
  auto availability=domain_request(get(manager_request,48),0,0);
  check(!transact_ipc(process,31,account,availability) && !get(availability,40) && !get(availability,48));
  auto open=domain_request(storage,0,0);
  check(!transact_ipc(process,31,applet_handle,open) && !get(open,40) && get(open,16)==1);
  const auto accessor=get(open,48);
  auto size=domain_request(accessor,0,0);
  check(!transact_ipc(process,31,applet_handle,size) && get(size,48)==0x88);
  const auto invalid_read=[&](uint32_t offset,uint32_t length,bool auto_buffer=false) {
    std::array<uint8_t,256> read{};
    put(read,0,0x01000006);put(read,4,auto_buffer?0xc0f:14);put(read,8,length);put(read,12,0x404000);
    put(read,32,0x00180001);put(read,36,accessor);put(read,48,0x49434653);put(read,52,1);
    put(read,56,11);put(read,64,offset);
    check(!transact_ipc(process,31,applet_handle,read) && get(read,40)==0x3e880);
  };
  invalid_read(0x89,0);
  invalid_read(0x88,1);
  invalid_read(0,0xffffffffu);
  invalid_read(0x88,1,true);
  auto close=domain_request(storage,0,0);put(close,4,8);put(close,16,2);put(close,32,0);put(close,36,0);
  check(!transact_ipc(process,31,applet_handle,close) && get(close,40)==0);
  auto expired=domain_request(storage,0,0);
  reject("APPLET_DOMAIN_OBJECT",[&]{transact_ipc(process,31,applet_handle,expired);});
  size=domain_request(accessor,0,0);
  check(!transact_ipc(process,31,applet_handle,size) && get(size,48)==0x88);
  process.close(31,account);
  reject("IPC_SESSION_HANDLE",[&]{process.resolve(31,account);});
}
void test_romfs_reconnect() {
  const int listener=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
  check(listener>=0);
  sockaddr_in address{};
  address.sin_family=AF_INET;
  address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
  socklen_t length=sizeof(address);
  check(bind(listener,reinterpret_cast<sockaddr *>(&address),length)==0 && listen(listener,2)==0 &&
        getsockname(listener,reinterpret_cast<sockaddr *>(&address),&length)==0);
  const std::string token(32,'a');
  constexpr uint64_t title=0x01006cf00cf60000;
  const std::array<uint64_t,2> identity{title,4096};
  const std::array<uint8_t,4> payload{1,3,5,7};
  bool verified=false;
  std::thread server([&]{
    for(unsigned attempt=0;attempt<2;++attempt) {
      pollfd ready{listener,POLLIN,0};
      if(poll(&ready,1,3000)!=1)return;
      const int peer=accept(listener,nullptr,nullptr);
      if(peer<0)return;
      const timeval timeout{3,0};
      setsockopt(peer,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
      std::array<char,32> received{};
      std::array<uint64_t,2> query{};
      const uint64_t count=payload.size();
      const size_t reply=attempt?payload.size():1;
      const bool ok=recv(peer,received.data(),received.size(),MSG_WAITALL)==ssize_t(received.size()) &&
        std::string_view(received.data(),received.size())==token &&
        send(peer,identity.data(),sizeof(identity),MSG_NOSIGNAL)==ssize_t(sizeof(identity)) &&
        recv(peer,query.data(),sizeof(query),MSG_WAITALL)==ssize_t(sizeof(query)) &&
        query==std::array<uint64_t,2>{17,count} &&
        send(peer,&count,sizeof(count),MSG_NOSIGNAL)==ssize_t(sizeof(count)) &&
        send(peer,payload.data(),reply,MSG_NOSIGNAL)==ssize_t(reply);
      close(peer);
      if(!ok)return;
    }
    verified=true;
  });
  std::array<uint8_t,4> result{};
  bool read=false;
  try {
    const auto storage=connect_romfs(ntohs(address.sin_port),token,title);
    read=storage->read(17,result);
  }catch(...) {
    server.join();
    close(listener);
    throw;
  }
  server.join();
  close(listener);
  check(verified && read && result==payload);
}
void test_romfs_read_ahead() {
  constexpr uint64_t block=256u<<10,length=40u<<20,title=0x01006cf00cf60000;
  constexpr uint64_t rejected_base=39u<<20;
  const std::string token(32,'b');
  const int listener=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
  check(listener>=0);
  sockaddr_in address{};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
  socklen_t addrlen=sizeof(address);
  check(!bind(listener,reinterpret_cast<sockaddr*>(&address),addrlen) && !listen(listener,1) &&
        !getsockname(listener,reinterpret_cast<sockaddr*>(&address),&addrlen));
  auto byte=[](uint64_t offset){return uint8_t((offset*13)^(offset>>12)^(offset>>20));};
  bool verified=false;
  std::thread server([&]{
    pollfd ready{listener,POLLIN,0};if(poll(&ready,1,3000)!=1)return;
    const int peer=accept(listener,nullptr,nullptr);if(peer<0)return;
    const timeval timeout{5,0};setsockopt(peer,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    auto exchange=[&](void *data,size_t size,bool output){
      auto *p=static_cast<uint8_t*>(data);
      while(size){auto n=output?send(peer,p,size,MSG_NOSIGNAL):recv(peer,p,size,0);
        if(n<=0)return false;
        p+=n;size-=n;}
      return true;
    };
    std::array<char,32> credential{};std::array<uint64_t,2> identity{title,length},query{};
    bool ok=exchange(credential.data(),credential.size(),false) && std::string_view(credential.data(),credential.size())==token && exchange(identity.data(),sizeof(identity),true);
    while(ok && exchange(query.data(),sizeof(query),false)){
      const auto [offset,size]=query;
      if(offset>length || size>length-offset || size>kRomfsReadLimit){ok=false;break;}
      uint64_t result=offset==rejected_base && size==block?UINT64_MAX:size;
      if(!exchange(&result,8,true)){ok=false;break;}
      if(result==UINT64_MAX)continue;
      std::vector<uint8_t> data(size);
      for(size_t i=0;i<data.size();++i)data[i]=byte(offset+i);
      if(!exchange(data.data(),data.size(),true)){ok=false;break;}
    }
    verified=ok;close(peer);
  });
  try {
    auto storage=connect_romfs(ntohs(address.sin_port),token,title);
    auto read=[&](uint64_t offset,size_t size){std::vector<uint8_t> bytes(size);check(storage->read(offset,bytes));
      bool exact=true;for(size_t i=0;i<bytes.size();++i)exact &= bytes[i]==byte(offset+i);check(exact);};
    // Sequência sintética com a distribuição dominante do log 1R; bytes fictícios.
    uint64_t pos=block-512;
    for(size_t i=0;i<1730;++i){const auto size=i%2==0?1024u:i<1104?7160u:6000u;read(pos,size);pos+=size;}
    auto st=storage->stats();
    check(st.calls==1730 && st.completed_bytes==pos-(block-512) && st.network_requests<64 && st.cache_hits>1600 && !st.failures);
    std::cout<<"ROMFS_SEQUENCE_TEST calls="<<st.calls<<" requests="<<st.network_requests<<" hits="<<st.cache_hits<<" bytes="<<st.completed_bytes<<" fetched="<<st.network_bytes<<'\n';
    // Leitura aleatória exata, falha do read-ahead, fallback exato, tail e bounds.
    read(rejected_base,1024);read(rejected_base+1024,7160);
    st=storage->stats();check(st.prefetch_fallbacks==1 && !st.failures);
    read(length-1024,512);read(length-512,512);
    std::array<uint8_t,2> invalid{};check(!storage->read(length-1,invalid));
    // Limite LRU: mais de 128 blocos verificados, não reter o início.
    read(0,1);read(1,1);for(uint64_t i=1;i<130;++i){read(i*block-1,1);read(i*block,1);}
    auto before=storage->stats();read(0,1);check(storage->stats().network_requests==before.network_requests+1);
    // Grande leitura bypassa cache e mantém o conteúdo correto.
    before=storage->stats();read(2*block,block);check(storage->stats().network_requests==before.network_requests+1);
  } catch(...) {server.join();close(listener);throw;}
  server.join();close(listener);check(verified);
}
}
int main(int argc,char **argv){
  test_romfs_reconnect();
  test_romfs_read_ahead();
  test_account_session();
  test_add_on_content_count();
  test_audio_name_admission();
  test_paced_audio();
  test_audio_renderer_bootstrap();
  test_audio_renderer_clock_graph();
  test_audio_renderer_mapped_lifetime();
  std::array<uint8_t,4> name{'s','m',':',0};check(checked_named_port(name)=="sm:");
  reject("IPC_PORT_TERMINATOR",[&]{checked_named_port(std::span(name).first(3));});
  name[0]='x';reject("IPC_NAMED_PORT",[&]{checked_named_port(name);});
  ProcessMetadata meta;meta.service_access={{"lm",false}};meta.service_restrictions={{"lm",false}};
  check(service_access_allowed(meta,"lm") && !service_access_allowed(meta,"fsp-srv"));
  ProcessSessions p;p.owner=77;p.generation=p.current_generation=7;p.modeled_pid=4096;p.metadata=&meta;
  p.sessions.push_back({0x30001,SessionKind::ServiceManager,true,false,0});p.next_handle=0x30002;
  reject("IPC_OWNER_GENERATION",[&]{p.resolve(78,0x30001);});
  p.current_generation=8;reject("IPC_OWNER_GENERATION",[&]{p.resolve(77,0x30001);});p.current_generation=7;
  reject("IPC_SESSION_HANDLE",[&]{p.resolve(77,0x20001);});
  auto reg=request(0,true);auto bad=reg;put(bad,4,0x800003ff);reject("HIPC_RAW_BOUNDS",[&]{decode_cmif(bad);});
  bad=reg;put(bad,0,0x10006);reject("HIPC_UNSUPPORTED_FORMAT",[&]{decode_cmif(bad);});
  bad=reg;put(bad,8,3);reject("HIPC_COPY_HANDLE",[&]{decode_cmif(bad);});
  bad=reg;put(bad,32,0);reject("CMIF_HEADER",[&]{decode_cmif(bad);});
  bad=reg;put(bad,48,1);auto saved=bad;
  reject("SM_REGISTER_CLIENT",[&]{transact_ipc(p,77,0x30001,bad);});
  check(bad==saved && !p.sessions[0].registered && p.sessions.size()==1);
  std::array<uint8_t,512> tlr;tlr.fill(0xa5);std::copy(reg.begin(),reg.end(),tlr.begin());
  // Placeholder PID falso não se torna identidade: transporte injeta owner modelado.
  put(tlr,12,0xdeadbeef);transact_ipc(p,77,0x30001,std::span(tlr).first(256));
  check(p.sessions[0].registered && p.sessions[0].client_pid==4096);
  check(get(tlr,4)==6 && get(tlr,16)==0x4f434653 && get(tlr,24)==0);
  check(std::all_of(tlr.begin()+256,tlr.end(),[](auto v){return v==0xa5;}));
  auto service=request(1,false,"lm");transact_ipc(p,77,0x30001,service);
  check(get(service,4)==0x80000004u && get(service,8)==0x20 && get(service,12)==0x30002);
  check(get(service,16)==0x4f434653 && p.resolve(77,0x30002).kind==SessionKind::LogManager);
  auto denied=request(1,false,"fsp-srv");saved=denied;auto count=p.sessions.size();auto next=p.next_handle;
  reject("SM_SERVICE_ACCESS",[&]{transact_ipc(p,77,0x30001,denied);});
  check(denied==saved && p.sessions.size()==count && p.next_handle==next);
  meta.service_access.push_back({"fsp-srv",false});
  meta.service_restrictions.push_back({"fsp-srv",false});
  p.activation_epoch=1;
  auto fs=request(1,false,"fsp-srv");check(!transact_ipc(p,77,0x30001,fs));const auto fsp=get(fs,12);
  auto fs_pointer_query=request(3,false);put(fs_pointer_query,0,7);put(fs_pointer_query,4,8);
  auto pointer_reply=fs_pointer_query;
  check(!transact_ipc(p,77,fsp,pointer_reply) && get(pointer_reply,4)==7 &&
        get(pointer_reply,24)==0 && get(pointer_reply,32)==0x800);
  auto set_process=request(1,true);auto bad_fs=set_process;put(bad_fs,48,1);
  auto log_mode=request(1005,false);put(log_mode,4,8);
  reject("FSP_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,fsp,log_mode);});
  reject("FSP_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,fsp,bad_fs);});
  check(!p.resolve(77,fsp).registered && !transact_ipc(p,77,fsp,set_process) && p.resolve(77,fsp).registered);
  check(!transact_ipc(p,77,fsp,log_mode) && get(log_mode,24)==0 && get(log_mode,32)==0);
  auto unsupported_fs=request(200,false);
  reject("FSP_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,fsp,unsupported_fs);});
  auto fs_domain=request(0,false);put(fs_domain,0,7);put(fs_domain,4,8);
  check(!transact_ipc(p,77,fsp,fs_domain) && get(fs_domain,32)==1);
  auto fs_clone=request(2,false);put(fs_clone,0,7);put(fs_clone,4,8);
  check(!transact_ipc(p,77,fsp,fs_clone));
  const auto fsp_clone=get(fs_clone,12);
  pointer_reply=fs_pointer_query;
  check(!transact_ipc(p,77,fsp_clone,pointer_reply) && get(pointer_reply,32)==0x800);
  check(p.resolve(77,fsp_clone).kind==SessionKind::FileSystemProxy && p.resolve(77,fsp_clone).domain_session_root_handle==fsp);
  p.close(77,fsp);
  std::array<uint8_t,256> domain_log{};put(domain_log,0,6);put(domain_log,4,12);
  put(domain_log,16,0x100001);put(domain_log,20,1);put(domain_log,32,0x49434653);put(domain_log,36,1);put(domain_log,40,1005);
  check(!transact_ipc(p,77,fsp_clone,domain_log) && get(domain_log,40)==0 && get(domain_log,48)==0);
  p.close(77,fsp_clone);p.activation_epoch=0;
  auto unknown=request(99,false);saved=unknown;
  reject("IPC_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,0x30001,unknown);});check(unknown==saved);
  reject("HIPC_BUFFER_SIZE",[&]{transact_ipc(p,77,0x30001,std::span(unknown).first(128));});
  auto logger=request(0,true);transact_ipc(p,77,0x30002,logger);
  const auto logger_handle=get(logger,12);
  check(p.resolve(77,logger_handle).kind==SessionKind::Logger);
  auto close=request(0,false);put(close,0,2);put(close,4,0);
  check(transact_ipc(p,77,0x30002,close)==0xf601 && p.sessions[1].remote_closed);
  reject("IPC_REMOTE_CLOSED",[&]{transact_ipc(p,77,0x30002,close);});
  p.close(77,logger_handle);reject("IPC_SESSION_HANDLE",[&]{p.resolve(77,logger_handle);});
  auto ssl=request(1,false,"ssl");saved=ssl;
  meta.service_access.push_back({"ssl",false});
  next=p.next_handle;count=p.sessions.size();
  reject("SM_SERVICE_ACCESS",[&]{transact_ipc(p,77,0x30001,ssl);});
  check(ssl==saved && p.next_handle==next && p.sessions.size()==count);
  meta.service_restrictions.push_back({"ssl",false});
  check(transact_ipc(p,77,0x30001,ssl)==0 && get(ssl,4)==0x80000004u);
  const auto ssl_handle=get(ssl,12);
  check(ssl_handle==next && get(ssl,8)==0x20 && get(ssl,24)==0);
  check(p.resolve(77,ssl_handle).kind==SessionKind::SslService && p.resolve(77,ssl_handle).client_pid==p.modeled_pid);
  auto control=request(3,false);put(control,0,7);put(control,4,8);
  auto malformed=control;put(malformed,0,0x10007);saved=malformed;
  reject("HIPC_UNSUPPORTED_FORMAT",[&]{transact_ipc(p,77,ssl_handle,malformed);});
  check(malformed==saved && !p.resolve(77,ssl_handle).domain_root_id);
  check(transact_ipc(p,77,ssl_handle,control)==0 && get(control,4)==7);
  check(get(control,16)==0x4f434653 && get(control,24)==0 && get(control,32)==0);
  auto convert=request(0,false);put(convert,0,7);put(convert,4,8);
  check(transact_ipc(p,77,ssl_handle,convert)==0 && get(convert,32)==1);
  auto clone=request(2,false);put(clone,0,7);put(clone,4,8);
  check(transact_ipc(p,77,ssl_handle,clone)==0 && get(clone,8)==32);
  const auto clone_handle=get(clone,12);
  check(clone_handle!=ssl_handle && p.resolve(77,clone_handle).domain_session_root_handle==ssl_handle);
  std::array<uint8_t,256> version{};put(version,0,6);put(version,4,13);
  put(version,16,0x00140001);put(version,20,1);put(version,32,0x49434653);
  put(version,36,1);put(version,40,5);put(version,48,3);
  auto invalid_version=version;put(invalid_version,48,4);saved=invalid_version;
  reject("SSL_INTERFACE_VERSION",[&]{transact_ipc(p,77,clone_handle,invalid_version);});
  check(saved==invalid_version && !p.resolve(77,ssl_handle).ssl_interface_version);
  auto wrong_object=version;put(wrong_object,20,2);
  reject("CMIF_DOMAIN_HEADER",[&]{transact_ipc(p,77,clone_handle,wrong_object);});
  auto stale=version;p.current_generation++;
  reject("IPC_OWNER_GENERATION",[&]{transact_ipc(p,77,clone_handle,stale);});
  p.current_generation--;check(stale==version);
  auto first_version=version;
  check(transact_ipc(p,77,clone_handle,first_version)==0 && get(first_version,32)==0x4f434653 && get(first_version,40)==0);
  check(p.resolve(77,ssl_handle).ssl_interface_version==3);
  p.close(77,ssl_handle);
  check(transact_ipc(p,77,clone_handle,version)==0 && get(version,40)==0);
  p.close(77,clone_handle);
  reject("IPC_SESSION_HANDLE",[&]{transact_ipc(p,77,ssl_handle,control);});
  meta.service_access.push_back({"time:u",false});
  meta.service_restrictions.push_back({"time:u",false});
  p.activation_epoch=1;
  auto time=request(1,false,"time:u");
  check(!transact_ipc(p,77,0x30001,time));
  const auto service_time=get(time,12);
  auto user_clock=request(0,false);put(user_clock,4,8);
  check(!transact_ipc(p,77,service_time,user_clock));
  const auto clock=get(user_clock,12);
  auto now=request(0,false);put(now,4,8);
  const auto before_now=std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
  check(!transact_ipc(p,77,clock,now) && get(now,24)==0);
  const auto actual_now=int64_t(get(now,32)|(uint64_t(get(now,36))<<32));
  const auto after_now=std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
  check(actual_now>=before_now-1 && actual_now<=after_now+1);
  auto time_domain=request(0,false);put(time_domain,0,7);put(time_domain,4,8);
  check(!transact_ipc(p,77,service_time,time_domain) && get(time_domain,32)==1);
  auto open_clock=domain_log;
  put(open_clock,0,6);put(open_clock,4,12);put(open_clock,16,0x100001);put(open_clock,20,1);
  put(open_clock,32,0x49434653);put(open_clock,36,1);put(open_clock,40,0);
  auto domain_now=open_clock;
  check(!transact_ipc(p,77,service_time,open_clock) && get(open_clock,16)==1 && get(open_clock,48)==2);
  put(domain_now,20,2);
  check(!transact_ipc(p,77,service_time,domain_now) && get(domain_now,40)==0 && get(domain_now,48)>0);
  auto shared=domain_now;
  std::fill(shared.begin()+48,shared.end(),0);
  put(shared,0,6);put(shared,4,12);put(shared,16,0x100001);put(shared,20,1);
  put(shared,32,0x49434653);put(shared,36,1);put(shared,40,20);
  auto failed=shared;
  put(failed,20,2);
  const auto saved_copy=failed;
  const auto next_handle=p.next_handle;
  reject("TIME_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,service_time,failed);});
  check(p.next_handle==next_handle && p.shared_handles.empty() && failed==saved_copy);
  auto duplicate=shared;
  check(!transact_ipc(p,77,service_time,shared) && get(shared,4)==0x80000008 &&
        get(shared,8)==2 && get(shared,16)==0 && get(shared,32)==0x4f434653 && get(shared,40)==0);
  const auto copy_handle=get(shared,12);
  auto object=p.resolve_shared(77,copy_handle);
  check(!transact_ipc(p,77,service_time,duplicate) && get(duplicate,12)!=copy_handle &&
        p.resolve_shared(77,get(duplicate,12))==object);
  reject("IPC_OWNER_GENERATION",[&]{p.resolve_shared(78,copy_handle);});
  ++p.current_generation;
  reject("IPC_OWNER_GENERATION",[&]{p.resolve_shared(77,copy_handle);});
  --p.current_generation;
  const auto &time_object=p.time_memory;
  const auto tick=time_object->anchor_tick;
  check(tick!=0 && read_time_snapshot(time_object->page,tick+kGuestTickFrequency*7)==time_object->anchor_utc+7);
  check(time_object->page.steady.values[0].source==time_object->page.steady.values[1].source &&
        time_object->page.local.values[0].offset_seconds==time_object->page.local.values[1].offset_seconds &&
        time_object->page.network.values[0].source==time_object->page.local.values[0].source);
  auto bad_page=time_object->page;
  bad_page.local.values[0].source[0]^=1;
  reject("TIME_SOURCE_ID",[&]{read_time_snapshot(bad_page,tick);});
  bad_page.local.counter=1;
  reject("TIME_COUNTER",[&]{read_time_snapshot(bad_page,tick);});
  p.close(77,copy_handle);
  reject("SHARED_HANDLE",[&]{p.resolve_shared(77,copy_handle);});
  check(p.resolve_shared(77,get(duplicate,12))==object);
  p.close(77,get(duplicate,12));
  p.close(77,clock);p.close(77,service_time);p.activation_epoch=0;
  p.application_launch=true;
  p.application_title=meta.program_id=0x01006cf00cf60000ull;
  p.activation_epoch=1;
  meta.service_access.push_back({"vi:u",false});
  auto vi=request(1,false,"vi:u");
  const auto vi_next=p.next_handle;
  reject("SM_SERVICE_ACCESS",[&]{transact_ipc(p,77,0x30001,vi);});
  check(p.next_handle==vi_next);
  meta.service_restrictions.push_back({"vi:u",false});
  for(const auto name:{"vi:m","vi:s"}) {
    auto denied=request(1,false,name);
    check(!transact_ipc(p,77,0x30001,denied) && get(denied,24)==0x1015 &&
          !(get(denied,4)>>31) && p.next_handle==vi_next);
  }
  check(!transact_ipc(p,77,0x30001,vi) && get(vi,8)==0x20);
  const auto vi_root=get(vi,12);
  auto root_display=request(0,false);put(root_display,4,9);
  auto policy=root_display;put(policy,32,1);
  reject("VI_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,vi_root,policy);});
  check(policy[32]==1 && p.next_handle==vi_root+1);
  check(!transact_ipc(p,77,vi_root,root_display) && get(root_display,8)==0x20);
  const auto vi_app=get(root_display,12);
  check(p.resolve(77,vi_app).kind==SessionKind::ViApplication);
  auto manager=request(102,false);put(manager,4,8);
  reject("VI_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,vi_app,manager);});
  auto vi_relay=request(100,false);put(vi_relay,4,8);
  p.close(77,vi_root);
  check(!transact_ipc(p,77,vi_app,vi_relay) && p.resolve(77,get(vi_relay,12)).kind==SessionKind::ViRelay);
  auto display=request(1010,false);put(display,4,24);
  std::copy_n("Default",7,display.begin()+32);
  auto wrong_display=display;wrong_display[39]=1;
  reject("VI_DISPLAY_NAME",[&]{transact_ipc(p,77,vi_app,wrong_display);});
  check(!p.resolve(77,vi_app).vi_display);
  check(!transact_ipc(p,77,vi_app,display) && get(display,32)!=0);
  const auto display_id=get(display,32);
  auto resolution=request(1102,false);put(resolution,32,display_id);
  check(!transact_ipc(p,77,vi_app,resolution) && get(resolution,32)==1280 && get(resolution,40)==720);
  auto vsync=request(5202,false);put(vsync,32,display_id);
  check(!transact_ipc(p,77,vi_app,vsync) && get(vsync,8)==2);
  const auto refresh=get(vsync,12);
  const auto relay=get(vi_relay,12);
  p.vi_layer=ViManagedLayer{1,display_id,p.application_aruid,2,0,0,true};
  auto ref=request(1,false);put(ref,4,11);put(ref,32,2);put(ref,36,UINT32_MAX);put(ref,40,1);
  reject("VI_BINDER_REF",[&]{transact_ipc(p,77,relay,ref);});
  check(!p.vi_layer->strong);
  put(ref,36,1);
  check(!transact_ipc(p,77,relay,ref) && p.vi_layer->strong==1);
  auto buffer_event=request(2,false);put(buffer_event,32,2);put(buffer_event,36,0xf);
  check(!transact_ipc(p,77,relay,buffer_event) && get(buffer_event,8)==2 && get(buffer_event,12)!=refresh);
  const auto available=get(buffer_event,12);
  check(!p.event_signaled(77,available));
  p.vi_vsync_deadline_ns=1;
  check(p.event_signaled(77,refresh) && !p.event_signaled(77,available));
  check(p.reset_vi_vsync(77,available)==((114u<<9)|1) && p.vi_vsync_deadline_ns==1);
  check(!p.reset_vi_vsync(77,refresh) && p.vi_vsync_deadline_ns>1 &&
        (p.vi_vsync_deadline_ns-1)%16666667==0);
  p.vi_layer->producer_api=1;
  p.vi_layer->slots[0].nvmap_id=3;
  check(p.event_signaled(77,available));
  p.vi_layer->slots[0].state=ViSlotState::Dequeued;
  check(!p.event_signaled(77,available));
  p.close(77,available);
  reject("IPC_EVENT_HANDLE",[&]{p.event_signaled(77,available);});
  {
    auto hid=request(1,false,"hid");
    meta.service_access.push_back({"hid",false});
    reject("SM_SERVICE_ACCESS",[&]{transact_ipc(p,77,0x30001,hid);});
    meta.service_restrictions.push_back({"hid",false});
    check(!transact_ipc(p,77,0x30001,hid) && get(hid,8)==0x20);
    const auto server=get(hid,12);
    p.application_aruid=1;
    auto create=request(0,true);
    put(create,48,2);
    reject("HID_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,server,create);});
    check(!p.resolve(77,server).hid_memory);
    put(create,48,1);
    check(!transact_ipc(p,77,server,create) && get(create,8)==0x20);
    const auto resource=get(create,12);
    check(p.resolve(77,resource).kind==SessionKind::HidAppletResource);
    const auto producer=p.resolve(77,resource).hid_memory->producer();
    auto activate=request(109,true);
    put(activate,4,0x8000000c);put(activate,48,3);put(activate,56,1);
    auto unsupported=activate;put(unsupported,48,9);
    reject("HID_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,server,unsupported);});
    constexpr size_t ext_ring=0x9a00+8*0x5000+40+6*0x350;
    check(get(producer,ext_ring+8)==0);
    auto style_query=request(101,true);put(style_query,48,1);
    auto uninitialized_query=style_query;
    reject("HID_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,server,uninitialized_query);});
    auto repeat=activate;
    check(!transact_ipc(p,77,server,activate) && p.resolve(77,server).hid_npad_revision==3);
    check(get(producer,ext_ring+8)==17 && get(producer,ext_ring+16)==1 && get(producer,ext_ring+24)==1);
    check(get(producer,ext_ring+32+48)==1 && get(producer,ext_ring+32+48+8)==1 &&
          get(producer,ext_ring+32+48+40)==0 && get(producer,0x9a00+8*0x5000)==0);
    check(!transact_ipc(p,77,server,repeat) && get(producer,ext_ring+16)==2 &&
          get(producer,ext_ring+32+2*48)==2);
    auto styles=request(100,true);put(styles,4,0x8000000c);put(styles,48,3);put(styles,56,1);
    check(!transact_ipc(p,77,server,styles) && p.resolve(77,server).hid_npad_styles==3);
    auto hold=request(120,true);put(hold,4,0x8000000c);put(hold,48,1);put(hold,56,1);
    check(!transact_ipc(p,77,server,hold) && p.resolve(77,server).hid_joy_hold==1);
    auto wrong_aruid=style_query;put(wrong_aruid,48,2);
    reject("HID_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,server,wrong_aruid);});
    auto no_pid=request(101,false);put(no_pid,32,1);
    reject("HID_UNSUPPORTED_COMMAND",[&]{transact_ipc(p,77,server,no_pid);});
    auto bad_token=style_query;put(bad_token,44,1);
    reject("HID_CLIENT",[&]{transact_ipc(p,77,server,bad_token);});
    auto style_reply=style_query;
    check(!transact_ipc(p,77,server,style_reply) && get(style_reply,4)==7 &&
          get(style_reply,16)==0x4f434653 && !get(style_reply,24) && get(style_reply,32)==3);
    auto hold_query=request(121,true);put(hold_query,48,1);
    check(!transact_ipc(p,77,server,hold_query) && get(hold_query,4)==8 &&
          !get(hold_query,24) && get(hold_query,32)==1 && !get(hold_query,36));
    auto change_styles=request(100,true);put(change_styles,4,0x8000000c);put(change_styles,48,1);put(change_styles,56,1);
    check(!transact_ipc(p,77,server,change_styles));
    style_reply=style_query;
    check(!transact_ipc(p,77,server,style_reply) && get(style_reply,32)==1 &&
          p.resolve(77,server).hid_npad_styles==1 && get(producer,ext_ring+16)==2);
    auto ids=request(102,true);put(ids,0,0x10006);put(ids,20,0xc0100);put(ids,24,0xc76cf8);put(ids,48,1);
    reject("HIPC_UNSUPPORTED_FORMAT",[&]{decode_cmif(ids);});
    const auto decoded=decode_cmif(ids,0,false,false,true);
    check(decoded.pointer_inputs.size()==1 && decoded.pointer_inputs[0].size==12 &&
          decoded.pointer_inputs[0].address==0x4000c76cf8ull);
    put(ids,20,0xc0101);
    reject("HIPC_STATIC_BUFFER",[&]{decode_cmif(ids,0,false,false,true);});
    p.close(77,server);
    auto shared=request(0,false);
    put(shared,4,8);
    auto again=shared;
    check(!transact_ipc(p,77,resource,shared) && get(shared,8)==2);
    check(!transact_ipc(p,77,resource,again) && get(again,8)==2 && get(shared,12)!=get(again,12));
    const auto backing=p.resolve_shared(77,get(shared,12));
    check(backing->size==kHidSharedMemorySize && backing==p.resolve_shared(77,get(again,12)));
    p.close(77,resource);
    p.close(77,get(shared,12));
    check(p.resolve_shared(77,get(again,12))==backing);
  }
  Context c{};c.pc=0x1000;c.x[18]=12;c.tpidr=3;c.tpidrro=4;c.set_nzcv(0xa0000000);
  Site svc{SiteKind::Svc,c.pc,0x1f,0,0xd40003e1,{}};auto before=c;apply_ipc_svc_reply(c,svc,0,0x30001);
  check(c.x[0]==0 && c.x[1]==0x30001 && c.pc==0x1004 && c.x[18]==before.x[18] && c.tpidr==3 && c.tpidrro==4 && c.nzcv()==before.nzcv());
  if(argc==3) {
    auto module=load_nso(argv[1],argv[2],"sdk");LayoutOptions options;options.guest_base=0x7000000000;
    ModuleAddressSpace space({module},options);check(space.map_all());
    auto image_base=space.plan()[0].guest_base;
    ProcessMetadata process;process.address_bits=39;process.address_space_type=3;
    auto layout=fixture_process_layout(77,options.guest_base,process,space.plan());bind_module_query_view(layout,space);
    ProcessSessions sessions;sessions.owner=77;sessions.generation=sessions.current_generation=space.generation();sessions.thread_handle=0x20001;
    Context connect{};connect.pc=image_base+0x389940;connect.x[1]=image_base+0xa83e49;
    Site entry{SiteKind::Svc,connect.pc,0x1f,0,0xd40003e1,{}};
    check(connect_sm(sessions,layout,space,connect,entry)==0x30001);
    auto invalid=connect;invalid.x[1]=0;reject("IPC_PORT_READ",[&]{connect_sm(sessions,layout,space,invalid,entry);});
    sessions.current_generation++;reject("IPC_OWNER_GENERATION",[&]{connect_sm(sessions,layout,space,connect,entry);});sessions.current_generation--;
    auto image=space.image(0);uint32_t flag=1;memcpy(image->writable_data(0xc1a6cc,4),&flag,4);
    MainThreadBinding thread;thread.owner=77;thread.valid=thread.fixture_initial_main_thread=true;thread.generation=thread.current_generation=1;
    Context signal{};signal.pc=image_base+0x389934;signal.x[0]=image_base+0xc1a6cc;signal.x[1]=UINT32_MAX;signal.x[18]=12;
    Site notify{SiteKind::Svc,signal.pc,0x1d,0,0xd40003a1,{}};
    reject("SIGNAL_EMPTY_CONTRACT",[&]{signal_empty_process_key(layout,space,thread,signal,notify,false);});
    signal_empty_process_key(layout,space,thread,signal,notify,true);memcpy(&flag,image->at(0xc1a6cc,4),4);check(flag==0 && signal.x[18]==12 && signal.pc==notify.pc+4);
    space.clear();reject("IPC_IMAGE_GENERATION",[&]{connect_sm(sessions,layout,space,connect,entry);});
  }
  std::cout<<"{\"status\":\"PASS\",\"checks\":"<<checks<<"}\n";
}
