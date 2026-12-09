#include "nce/ipc.hpp"
#include <algorithm>
#include <cassert>
#include <cstdio>
#include <functional>
using namespace ns4::nce;
namespace {
void put(std::span<uint8_t> b,size_t off,uint32_t v){for(size_t i=0;i<4;++i)b[off+i]=uint8_t(v>>(8*i));}
uint32_t get(std::span<const uint8_t> b,size_t off){uint32_t v=0;for(size_t i=0;i<4;++i)v|=uint32_t(b[off+i])<<(8*i);return v;}
using Packet=std::array<uint8_t,256>;
Packet request(uint32_t cmd,size_t bytes=0,bool pid=false){Packet b{};put(b,0,6);put(b,4,uint32_t(8+bytes/4)|(pid?0x80000000u:0));if(pid)put(b,8,1);const auto raw=pid?32:16;put(b,raw,0x49434653);put(b,raw+4,1);put(b,raw+8,cmd);return b;}
void reject(const char *code,const std::function<void()> &fn){try{fn();}catch(const Error &e){assert(e.code==code);return;}std::abort();}
}
int main(){
  Module m;m.name="hid_vibration_fixture";m.image_end=0x3000;
  for(size_t i=0;i<3;++i){m.segments[i].offset=i*0x1000;m.segments[i].permissions=std::array<uint32_t,3>{5,1,3}[i];m.segments[i].bytes.resize(0x1000);}
  m.header_zero_fill_begin=m.header_zero_fill_end=0x3000;
  LayoutOptions opts;opts.guest_base=0x7000000000ull;ModuleAddressSpace space({m},opts);assert(space.map_all());
  ProcessMetadata meta;meta.program_id=0x01006cf00cf60000;meta.address_bits=39;meta.address_space_type=3;
  auto layout=fixture_process_layout(77,opts.guest_base,meta,space.plan());bind_module_query_view(layout,space);
  constexpr uint64_t heap=0x4000000000ull;bind_heap_region(layout,space,heap);assert(space.install_heap(space.generation(),heap,layout.heap_capacity,0x200000));
  ProcessSessions p;p.owner=77;p.generation=p.current_generation=space.generation();p.metadata=&meta;p.layout=&layout;p.address_space=&space;
  p.application_launch=true;p.application_title=meta.program_id;p.activation_epoch=1;p.application_aruid=1;p.modeled_pid=4096;
  p.controller_live_input=true;p.audio_paced_null=true;
  constexpr uint32_t hid=0x30001;GuestSession server{hid,SessionKind::Hid,true,false,4096};
  server.hid_aruid=1;server.hid_npad_revision=3;server.hid_npad_styles=3;server.hid_npad_ids=0x103;
  server.hid_memory=SharedMemoryBacking::create(77,p.generation,kHidSharedMemorySize,"ns4-vibration-fixture");
  p.sessions.push_back(server);p.next_handle=hid+1;
  auto create=request(203);auto bad=create;put(bad,4,9);
  reject("HID_VIBRATION_ABI",[&]{transact_ipc(p,77,hid,bad);});assert(p.sessions.size()==1 && p.next_handle==hid+1);
  assert(!transact_ipc(p,77,hid,create) && get(create,8)==0x20 && get(create,24)==0);
  const auto list=get(create,12);assert(p.resolve(77,list).kind==SessionKind::HidVibrationList && p.resolve(77,list).hid_vibration_parent==hid);
  auto control=request(3);put(control,0,7);assert(!transact_ipc(p,77,list,control) && get(control,4)==7 && get(control,32)==0);
  for(auto raw:{3u,0x10003u,0x2004u,0x12004u}){auto activate=request(0,4);put(activate,32,raw);assert(!transact_ipc(p,77,list,activate));}
  assert(p.resolve(77,list).hid_vibration_mask==0x30003);
  auto activate=request(0,4);put(activate,32,0x20003);auto old=activate;
  reject("HID_VIBRATION_HANDLE",[&]{transact_ipc(p,77,list,activate);});assert(activate==old && p.resolve(77,list).hid_vibration_mask==0x30003);
  auto info=request(200,4);put(info,32,0x10003);assert(!transact_ipc(p,77,hid,info) && get(info,32)==1 && get(info,36)==2);
  auto mounted=request(211,16,true);put(mounted,48,3);put(mounted,56,1);assert(!transact_ipc(p,77,hid,mounted) && get(mounted,32)==0);
  auto actual=request(202,16,true);put(actual,48,3);put(actual,56,1);assert(!transact_ipc(p,77,hid,actual) && get(actual,4)==10 && get(actual,32)==0 && get(actual,44)==0);
  auto permit=request(204,4);assert(!transact_ipc(p,77,hid,permit));auto permission=request(205);assert(!transact_ipc(p,77,hid,permission) && get(permission,32)==0);
  auto send=request(201,32,true);put(send,48,3);put(send,52,0x3f000000);put(send,56,0x43200000);put(send,60,0x3f800000);put(send,64,0x43a00000);put(send,72,1);
  auto invalid=send;put(invalid,72,2);reject("HID_VIBRATION_ABI",[&]{transact_ipc(p,77,hid,invalid);});
  invalid=send;put(invalid,52,0x7fc00000);reject("HID_VIBRATION_VALUE",[&]{transact_ipc(p,77,hid,invalid);});
  assert(!p.resolve(77,hid).hid_vibration_discarded);assert(!transact_ipc(p,77,hid,send) && p.resolve(77,hid).hid_vibration_discarded==1);
  // HIPC two X descriptors, real mapped backing, and atomic refusal before count publication.
  auto memory=std::span<uint8_t>(const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(heap,64))),64);
  put(memory,0,3);put(memory,4,0x10003);std::fill(memory.begin()+8,memory.end(),0);
  Packet batch{};put(batch,0,0x20006);put(batch,4,10);
  const auto descriptor=[&](size_t offset,uint64_t address,uint32_t size,uint32_t index){put(batch,offset,(size<<16)|uint32_t((address>>32)&15)<<12|uint32_t((address>>36)&63)<<6|index);put(batch,offset+4,uint32_t(address));};
  descriptor(8,heap,8,0);descriptor(16,heap+8,32,1);put(batch,32,0x49434653);put(batch,36,1);put(batch,40,206);put(batch,48,1);
  const auto deny=[](uint64_t,size_t,const std::function<void()> &){return false;};auto snapshot=batch;
  reject("HID_BUFFER_CONCURRENCY",[&]{transact_ipc(p,77,hid,batch,nullptr,deny);});assert(batch==snapshot && p.resolve(77,hid).hid_vibration_discarded==1);
  bool guarded=false;const auto guard=[&](uint64_t base,size_t size,const std::function<void()> &read){guarded=base==heap && size==40;read();return true;};
  assert(!transact_ipc(p,77,hid,batch,nullptr,guard) && guarded && p.resolve(77,hid).hid_vibration_discarded==3);
  batch=snapshot;put(memory,24,0x7fc00000);reject("HID_VIBRATION_VALUE",[&]{transact_ipc(p,77,hid,batch,nullptr,guard);});assert(batch==snapshot && p.resolve(77,hid).hid_vibration_discarded==3);
  p.close(77,hid);activate=request(0,4);put(activate,32,3);reject("HID_VIBRATION_LIST_ABI",[&]{transact_ipc(p,77,list,activate);});p.close(77,list);
  std::puts("HID vibration: typed session, activation, no actuator, guarded two-X batch, invalid ABI and lifetime PASS");
}
