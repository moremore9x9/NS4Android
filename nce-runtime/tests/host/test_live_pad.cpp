#include "nce/ipc.hpp"
#include "nce/live_pad_file.hpp"
#include <cassert>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <sys/mman.h>
using namespace ns4::nce;
namespace {
uint32_t word(std::span<const uint8_t> b,size_t off) {
  uint32_t v;std::memcpy(&v,b.data()+off,4);return v;
}
uint64_t qword(std::span<const uint8_t> b,size_t off) {
  uint64_t v;std::memcpy(&v,b.data()+off,8);return v;
}
void put(std::vector<uint8_t> &b,size_t off,uint32_t value) {std::memcpy(b.data()+off,&value,4);}
ControllerAppletState args() {
  ControllerAppletState state;
  std::vector<uint8_t> common(32),priv(20),arg(1072);
  put(common,0,1);put(common,4,32);put(common,8,7);
  put(priv,0,20);put(priv,4,1072);put(priv,12,3);put(priv,16,1);
  arg[1]=4;arg[5]=1;
  assert(state.push(common)&&state.push(priv)&&state.push(arg));return state;
}
}
int main() {
  const auto sample=parse_live_pad("NS4PAD1 100 0 0 1 -32767 32767 0 0\n");
  assert(sample && live_pad_buttons(*sample)==(1|1u<<16|1u<<17));
  for(const char *bad:{"NS4PAD1 0 0 0 0 0 0 0 0", "NS4PAD1 1 2 1 0 0 0 0 0", "NS4PAD1 1 0 1 0 0 0 0 0", "NS4PAD1 1 0 0 65536 0 0 0 0", "NS4PAD1 1 0 0 0 -32768 0 0 0", "NS4PAD1 1 0 0 0 0 0 0 0 extra"})assert(!parse_live_pad(bad));
  char dir[]="/tmp/ns4-pad-test-XXXXXX";assert(mkdtemp(dir));
  const auto path=std::string(dir)+"/state",link=std::string(dir)+"/link";
  const int fd=open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL,0600);assert(fd>=0);
  constexpr char content[]="NS4PAD1 100 0 0 1 -32767 32767 0 0\n";
  assert(write(fd,content,sizeof(content)-1)==ssize_t(sizeof(content)-1));
  assert(read_live_pad_file(path.c_str())==sample);
  assert(symlink(path.c_str(),link.c_str())==0 && !read_live_pad_file(link.c_str()));
  assert(fchmod(fd,0644)==0 && !read_live_pad_file(path.c_str()));
  assert(fchmod(fd,0600)==0);
  timespec stale[2]{{1,0},{1,0}};assert(futimens(fd,stale)==0 && !read_live_pad_file(path.c_str()));
  close(fd);unlink(link.c_str());unlink(path.c_str());rmdir(dir);
  ProcessSessions p;p.owner=1;p.generation=p.current_generation=7;p.modeled_pid=4096;
  p.application_launch=p.modeled_active_launch=p.foreground_rights_acquired=true;
  p.activation_epoch=1;p.application_aruid=1;p.application_focus=ApplicationFocus::InFocus;
  p.controller_live_input=true;p.controller_headless_cancel=true;
  GuestSession hid;hid.handle=0x30001;hid.open=true;hid.kind=SessionKind::Hid;hid.client_pid=4096;
  hid.hid_aruid=1;hid.hid_npad_revision=3;hid.hid_npad_styles=3;hid.hid_npad_ids=0x103;hid.hid_joy_hold=1;
  auto backing=SharedMemoryBacking::create(1,7,kHidSharedMemorySize,"ns4-live-pad-test");hid.hid_memory=backing;
  p.sessions.push_back(hid);
  GuestSession am;am.handle=0x30002;am.open=true;am.kind=SessionKind::AppletOERoot;
  AppletDomainObject app;app.id=25;app.open=true;app.kind=AppletObjectKind::ControllerApplet;app.controller=args();
  assert(app.controller->begin_live());assert(!app.controller->begin_live());
  am.domain_objects.push_back(app);p.sessions.push_back(am);
  p.applet_events.push_back({0x30003,true,AppletEventKind::ControllerAppletDone,0x30002,25});
  auto bytes=backing->producer();
  constexpr size_t npad=0x9a00,full=npad+40,ext=full+6*0x350;
  assert(!p.update_live_pad(sample) && !p.live_pad_connected && !word(bytes,npad));
  p.controller_cancel_consumed=true;
  assert(!p.update_live_pad(sample) && p.live_pad_connected && word(bytes,npad)==1);
  assert(word(bytes,npad+16776)==1 && qword(bytes,full+8)==17 && qword(bytes,full+24)==1);
  size_t slot=full+32+48*qword(bytes,full+16);
  assert(qword(bytes,slot)==qword(bytes,slot+8) && qword(bytes,slot+16)==live_pad_buttons(*sample));
  assert(word(bytes,slot+24)==uint32_t(-32767) && word(bytes,slot+40)==3);
  assert(qword(bytes,ext+16)==qword(bytes,full+16));
  for(unsigned i=0;i<3;++i)assert(word(bytes,npad+16796+i*4)==4);
  assert(word(bytes,ext+32+48*qword(bytes,ext+16)+40)==3);
  assert(!p.event_signaled(1,0x30003));
  auto confirm=*sample;confirm.sequence=101;confirm.action_sequence=101;confirm.action=1;
  assert(p.update_live_pad(confirm) && p.event_signaled(1,0x30003));
  assert(!p.update_live_pad(confirm));
  auto &state=*p.sessions[1].domain_objects[0].controller;
  assert(state.completed && state.output_pending && state.output[0]==1 && state.output[4]==0 && state.output[8]==0);
  assert(!p.update_live_pad({}) && !p.live_pad_connected && word(bytes,npad)==0);
  slot=full+32+48*qword(bytes,full+16);assert(!qword(bytes,slot+16) && !word(bytes,slot+40));
  for(unsigned i=0;i<3;++i)assert(!word(bytes,npad+16796+i*4));
  // No old action may complete a new applet; require a new confirmation.
  state=args();assert(state.begin_live());
  assert(!p.update_live_pad(confirm) && !p.event_signaled(1,0x30003));
  confirm.sequence=102;confirm.action_sequence=102;confirm.action=2;
  assert(p.update_live_pad(confirm) && state.output[0]==0 && state.output[4]==255 && state.output[8]==2);
  for(unsigned i=0;i<40;++i)assert(!p.update_live_pad(confirm));
  assert(qword(bytes,full+24)==16 && qword(bytes,full+16)<17);
  p.sessions[0].open=false;assert(!p.update_live_pad(confirm) && !word(bytes,npad));
  std::puts("live-pad: parser, private file, real shared backing, applet, freshness and ring PASS");
}
