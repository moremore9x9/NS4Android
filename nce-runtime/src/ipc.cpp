#include "nce/ipc.hpp"
#include "nce/host_retry_boundary.hpp"
#include "nce/maxwell_depth.hpp"
#include "nce/maxwell_bc3.hpp"
#include "nce/maxwell_ui_shader.hpp"
#include "nce/maxwell_ui_blend.hpp"
#include "nce/maxwell_native_fast.hpp"
#include "nce/native_surface_kernels.hpp"
#include "nce/native_transfer.hpp"
#include "nce/native_schedule.hpp"
#include "nce/native_journal_publish.hpp"
#include "nce/maxwell_ui_atlas2.hpp"
#include "nce/maxwell_replay.hpp"
#include "nce/maxwell_batch_capture.hpp"
#include "nce/maxwell_texture_view.hpp"
#include "nce/maxwell_mrt_shader.hpp"
#include "nce/maxwell_1y_shader_proof.hpp"
#include "nce/maxwell_textured_shader.hpp"
#include "nce/vi_color_provenance.hpp"
#include "nce/local_save.hpp"
#include <algorithm>
#include <cstring>
#include <chrono>
#include <bit>
#include <type_traits>
#include <thread>
#include <sstream>
#include <new>
#include <cmath>
#include <cstdio>
#include <cinttypes>
#include <tuple>
#include <set>
namespace ns4::nce {
namespace {
// Ordenação e LanguageCode de runtime/src/svc_set.cpp + language.h (P5R MIT).
constexpr std::array<std::string_view,18> languages{
  "ja","en-US","fr","de","it","es","zh-CN","ko","nl","pt","ru","zh-TW","en-GB","fr-CA","es-419","zh-Hans","zh-Hant","pt-BR"};
constexpr uint64_t pack_language(std::string_view language) {
  uint64_t code=0;
  for(size_t j=0;j<language.size();++j)code|=uint64_t(uint8_t(language[j]))<<(j*8);
  return code;
}
constexpr uint64_t vi_default_display=1;
constexpr uint32_t vi_width=1280,vi_height=720;
bool vi_default_name(std::span<const uint8_t> name) {
  constexpr std::string_view expected="Default";
  return name.size()==64 && std::equal(expected.begin(),expected.end(),name.begin()) &&
         std::all_of(name.begin()+expected.size(),name.end(),[](uint8_t c){return c==0;});
}
constexpr uint64_t launch_language=pack_language(languages[1]);
struct HidLifoHeader {uint64_t reserved,capacity,tail,count;};
struct HidNpadSample {
  uint64_t sequence,sampling,buttons;
  std::array<int32_t,4> sticks;
  uint32_t attributes,reserved;
};
struct HidNpadLifo {HidLifoHeader header;std::array<HidNpadSample,17> storage;};
struct HidNpadEntry {
  uint32_t styles,assignment;
  std::array<uint8_t,32> colors;
  std::array<HidNpadLifo,7> lifos;
  std::array<uint8_t,0x5000-40-7*sizeof(HidNpadLifo)> remaining;
};
constexpr size_t hid_npad_offset=0x9a00;
static_assert(sizeof(HidLifoHeader)==32 && sizeof(HidNpadSample)==48 && sizeof(HidNpadLifo)==0x350);
static_assert(offsetof(HidNpadEntry,lifos)==40 && sizeof(HidNpadEntry)==0x5000 &&
              hid_npad_offset+10*sizeof(HidNpadEntry)<=kHidSharedMemorySize);

// Same 17-entry release-published LIFO as 11AA; FullKey and SystemExt
// share the original sampling order, never write through guest RO mapping.
void push_npad_sample(HidNpadLifo &lifo,uint64_t sample,uint64_t buttons,
                      const std::array<int32_t,4> &sticks,uint32_t attributes) noexcept {
  __atomic_store_n(&lifo.header.capacity,uint64_t(lifo.storage.size()),__ATOMIC_RELEASE);
  const auto tail=__atomic_load_n(&lifo.header.tail,__ATOMIC_RELAXED);
  const auto count=__atomic_load_n(&lifo.header.count,__ATOMIC_RELAXED);
  const auto next=(tail+1)%lifo.storage.size();auto &slot=lifo.storage[next];
  __atomic_store_n(&slot.sampling,sample,__ATOMIC_RELAXED);
  __atomic_store_n(&slot.buttons,buttons,__ATOMIC_RELAXED);
  for(unsigned i=0;i<4;++i)__atomic_store_n(&slot.sticks[i],sticks[i],__ATOMIC_RELAXED);
  __atomic_store_n(&slot.attributes,attributes,__ATOMIC_RELAXED);
  __atomic_store_n(&slot.reserved,0u,__ATOMIC_RELAXED);
  __atomic_store_n(&slot.sequence,sample,__ATOMIC_RELEASE);
  __atomic_store_n(&lifo.header.tail,next,__ATOMIC_RELEASE);
  __atomic_store_n(&lifo.header.count,std::min<uint64_t>(count+1,lifo.storage.size()-1),__ATOMIC_RELEASE);
}
uint64_t last_npad_sample(const HidNpadLifo &lifo) noexcept {
  return __atomic_load_n(&lifo.storage[__atomic_load_n(&lifo.header.tail,__ATOMIC_RELAXED)].sequence,__ATOMIC_RELAXED);
}
void publish_disconnected_npad(std::span<uint8_t> producer) noexcept {
  auto *entries=reinterpret_cast<HidNpadEntry *>(producer.data()+hid_npad_offset);
  for(size_t i=0;i<10;++i) {
    auto &entry=entries[i];
    for(auto &lifo:entry.lifos)__atomic_store_n(&lifo.header.capacity,uint64_t(lifo.storage.size()),__ATOMIC_RELEASE);
    auto &lifo=entry.lifos.back();
    push_npad_sample(lifo,last_npad_sample(lifo)+1,0,{},0);
  }
}
void publish_live_fullkey(std::span<uint8_t> producer,const LivePadSample *pad) noexcept {
  auto &entry=*reinterpret_cast<HidNpadEntry *>(producer.data()+hid_npad_offset);
  auto &full=entry.lifos.front(),&system=entry.lifos.back();
  const auto sample=std::max(last_npad_sample(full),last_npad_sample(system))+1;
  const auto buttons=pad?live_pad_buttons(*pad):0;
  const auto sticks=pad?pad->sticks:std::array<int32_t,4>{};
  // Physical-style metadata offsets verified in switch2pc input_state.c.
  auto *bytes=reinterpret_cast<uint8_t *>(&entry);
  __atomic_store_n(reinterpret_cast<uint32_t *>(bytes+16776),pad?1u:0u,__ATOMIC_RELEASE);
  // switch2pc input_state.c::npad_init/lifo_push (MIT, aef4fccb...):
  // modeled wired FullKey, battery level 4. Not a claim about phone battery.
  __atomic_store_n(&entry.assignment,0u,__ATOMIC_RELEASE);
  for(unsigned i=0;i<3;++i)
    __atomic_store_n(reinterpret_cast<uint32_t *>(bytes+16796+i*4),pad?4u:0u,__ATOMIC_RELEASE);
  push_npad_sample(full,sample,buttons,sticks,pad?3u:0u);
  push_npad_sample(system,sample,buttons,sticks,pad?3u:0u);
  __atomic_store_n(&entry.styles,pad?1u:0u,__ATOMIC_RELEASE);
}

void lifetime(const ProcessSessions &p,uint64_t owner) {
  if(!owner || p.owner!=owner || !p.generation || p.generation!=p.current_generation)
    throw Error("IPC_OWNER_GENERATION","ipc",0,"owner/geração de sessão inválidos");
}
uint32_t append_session(ProcessSessions &p,SessionKind kind,uint64_t pid) {
  auto h=p.next_handle;
  if(p.sessions.size()>=(p.audio_paced_null?64u:32u) || !h || h>=0xffff8000 || h==p.thread_handle ||
      std::any_of(p.sessions.begin(),p.sessions.end(),[&](const auto &s){return s.handle==h;}))
    throw Error("IPC_SESSION_LIMIT","ipc",h,"capacidade/colisão ou reutilização de handle");
  GuestSession session;session.handle=h;session.kind=kind;session.open=true;session.client_pid=pid;p.sessions.push_back(std::move(session));++p.next_handle;return h;
}
uint32_t append_shared_handle(ProcessSessions &p,std::shared_ptr<const SharedMemoryBacking> backing) {
  const auto handle=p.next_handle;
  if(!backing || backing->owner!=p.owner || backing->generation!=p.generation ||
     p.shared_handles.size()>=16 || !handle || handle>=0xffff8000 || handle==p.thread_handle)
    throw Error("SHARED_HANDLE_LIMIT","ipc",handle,"capacidade ou identidade do handle");
  p.shared_handles.push_back({handle,std::move(backing)});
  ++p.next_handle;
  return handle;
}
uint64_t vi_monotonic_ns() {
  return uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count());
}
constexpr uint64_t vi_refresh_ns=16666667;
void consume_vi_buffer(ProcessSessions &p);
uint32_t append_readable_event(ProcessSessions &p,AppletEventKind kind) {
  const auto handle=p.next_handle;
  // Keep the original non-fence limit; allow 64 live fence slots plus copies.
  std::erase_if(p.applet_events,[](const auto &e){return !e.open && (e.kind==AppletEventKind::NvHostFence || e.kind==AppletEventKind::AcquiredSleepLock);});
  const auto ordinary=std::count_if(p.applet_events.begin(),p.applet_events.end(),[](const auto &e){return e.kind!=AppletEventKind::NvHostFence;});
  if((kind==AppletEventKind::NvHostFence?p.applet_events.size()>=160:ordinary>=32) || !handle || handle>=0xffff8000u || handle==p.thread_handle ||
     std::any_of(p.sessions.begin(),p.sessions.end(),[&](const auto &s){return s.handle==handle;}) ||
     std::any_of(p.applet_events.begin(),p.applet_events.end(),[&](const auto &e){return e.handle==handle;}))
    throw Error("APPLET_EVENT_LIMIT","ipc",0,"handle ou capacidade de evento inválido");
  p.applet_events.push_back({handle,true,kind});
  ++p.next_handle;
  return handle;
}
// CloneCurrentObject do P5R conserva a identidade de domínio (aviso P4G-MIT.txt).
// O handle canônico mantém o estado na própria transação copiável do processo.
GuestSession &session_root(ProcessSessions &p,GuestSession &s) {
  const auto root_handle=s.domain_session_root_handle?s.domain_session_root_handle:s.nv_root_handle;
  if(!root_handle)return s;
  auto root=std::find_if(p.sessions.begin(),p.sessions.end(),[&](const auto &candidate){
    return candidate.handle==root_handle && candidate.kind==s.kind && !candidate.domain_session_root_handle && !candidate.nv_root_handle;
  });
  if(root==p.sessions.end())throw Error("IPC_SESSION_ROOT","ipc",s.handle,"clone sem sessão proprietária");
  return *root;
}

void release_session_objects(ProcessSessions &p,GuestSession &s) {
  auto &root=session_root(p,s);
  if((root.kind==SessionKind::SslService || root.kind==SessionKind::NvDriver || root.kind==SessionKind::FileSystemProxy || root.kind==SessionKind::TimeService) &&
     std::any_of(p.sessions.begin(),p.sessions.end(),[&](const auto &candidate){
       return candidate.open && !candidate.remote_closed &&
           (candidate.handle==root.handle || candidate.domain_session_root_handle==root.handle || candidate.nv_root_handle==root.handle);
     }))return;
  if(root.nv_transfer) {
    p.address_space->release_transfer_memory(p.owner,p.generation,root.nv_transfer);
    root.nv_transfer=0;root.nv_client_aruid=0;root.nv_firmware_margin_requested=false;root.nv_devices={};++p.nv_resource_epoch;
  }
  if(root.kind==SessionKind::NvDriver){
    for(auto &event:p.applet_events)if(event.open && event.kind==AppletEventKind::NvHostFence && event.root_handle==root.handle){event.open=false;++p.nv_fence_epoch;}
  }
  if(root.kind==SessionKind::NvDriver && p.vi_layer)
    for(auto &slot:p.vi_layer->slots)if(slot.nv_root==root.handle)slot={};
  if(root.copyright_framebuffer) {
    p.address_space->release_transfer_memory(p.owner,p.generation,root.copyright_framebuffer->transfer_handle);
    root.copyright_framebuffer.reset();
  }
  root.hid_memory.reset();
  root.hid_vibration_mask=0;root.hid_vibration_override=false;
  root.audio_out.reset();
  if(root.audio_renderer) {
    p.address_space->release_transfer_memory(p.owner,p.generation,root.audio_renderer->transfer);
    root.audio_renderer.reset();
  }
  root.domain_objects.clear();
  root.ssl_interface_version=0;
  root.registered=false;
}

}
GuestSession &ProcessSessions::resolve(uint64_t owner,uint32_t handle) {
  lifetime(*this,owner);
  for(auto &s:sessions)if(s.handle==handle && s.open)return s;
  throw Error("IPC_SESSION_HANDLE","ipc",handle,"sessão inválida ou fechada");
}
std::optional<AudioEventStatus> ProcessSessions::audio_event_status(uint64_t owner,uint32_t handle) const {
  lifetime(*this,owner);
  for(const auto &e:applet_events)if(e.open && e.handle==handle && e.kind==AppletEventKind::AudioOutReleased) {
    const auto stream=std::find_if(sessions.begin(),sessions.end(),[&](const auto &s){
      return s.handle==e.root_handle && s.open && !s.remote_closed && s.kind==SessionKind::AudioOut && s.audio_out;
    });
    if(stream==sessions.end())return AudioEventStatus{false,0,false};
    return AudioEventStatus{stream->audio_out->ready(vi_monotonic_ns()),stream->audio_out->next_deadline()};
  }
  for(const auto &e:applet_events)if(e.open && e.handle==handle &&
      (e.kind==AppletEventKind::AudioRendererFrame || e.kind==AppletEventKind::AudioDeviceChanged)) {
    const bool live=std::any_of(sessions.begin(),sessions.end(),[&](const auto &s){
      return s.handle==e.root_handle && s.open && !s.remote_closed &&
             (e.kind==AppletEventKind::AudioRendererFrame?s.kind==SessionKind::AudioRenderer && bool(s.audio_renderer):s.kind==SessionKind::AudioDevice);
    });
    if(live && e.kind==AppletEventKind::AudioRendererFrame) {
      const auto it=std::find_if(sessions.begin(),sessions.end(),[&](const auto &s){return s.handle==e.root_handle && s.open && !s.remote_closed && s.audio_renderer;});
      if(it!=sessions.end())return AudioEventStatus{it->audio_renderer->ready(vi_monotonic_ns()),it->audio_renderer->frame_deadline};
    }
    return AudioEventStatus{false,0,live};
  }
  return {};
}
uint32_t ProcessSessions::reset_audio_event(uint64_t owner,uint32_t handle) {
  lifetime(*this,owner);
  for(const auto &e:applet_events)if(e.open && e.handle==handle && e.kind==AppletEventKind::AudioOutReleased) {
    for(auto &s:sessions)if(s.handle==e.root_handle && s.open && !s.remote_closed && s.audio_out) {
      const auto now=vi_monotonic_ns();
      if(!s.audio_out->ready(now))return (125u<<9)|1;
      s.audio_out->clear(now);return 0;
    }
  }
  for(const auto &e:applet_events)if(e.open && e.handle==handle && e.kind==AppletEventKind::AudioRendererFrame) {
    for(auto &s:sessions)if(s.handle==e.root_handle && s.open && !s.remote_closed && s.audio_renderer) {
      const auto now=vi_monotonic_ns();if(!s.audio_renderer->ready(now))return (125u<<9)|1;
      s.audio_renderer->clear(now);return 0;
    }
  }
  if(const auto status=audio_event_status(owner,handle);status && status->live)return (125u<<9)|1;
  return (114u<<9)|1;
}
bool ProcessSessions::update_live_pad(const std::optional<LivePadSample> &sample) {
  if(!controller_live_input)return false;
  auto hid=std::find_if(sessions.begin(),sessions.end(),[&](const auto &h){
    return h.open && !h.remote_closed && h.kind==SessionKind::Hid && h.client_pid==modeled_pid &&
      h.hid_memory && h.hid_aruid==application_aruid && h.hid_npad_revision;
  });
  const bool current=sample && valid_live_pad(*sample) &&
      (sample->sequence>live_pad_cursor.sequence || sample==live_pad_last_sample) &&
      sample->action_sequence>=live_pad_cursor.action_sequence &&
      (!live_pad_last_sample || sample->action_sequence!=live_pad_cursor.action_sequence ||
       sample->action==live_pad_last_sample->action);
  const auto action=current?live_pad_cursor.advance(*sample):0u;
  if(current)live_pad_last_sample=sample;
  const bool connected=current && (!controller_headless_cancel || controller_cancel_consumed) &&
      library_applet_launchable() && hid!=sessions.end() && (hid->hid_npad_styles&1) && (hid->hid_npad_ids&1);
  const auto backing=connected?hid->hid_memory:nullptr;
  if(live_pad_backing && live_pad_backing!=backing)publish_live_fullkey(live_pad_backing->producer(),nullptr);
  live_pad_backing=backing;
  if(backing)publish_live_fullkey(backing->producer(),&*sample);
  if(connected!=live_pad_connected)std::fprintf(stderr,"HID_LIVE_CONNECTION connected=%u id=0 style=FullKey\n",unsigned(connected));
  const auto buttons=connected?live_pad_buttons(*sample):0;
  if(buttons!=live_pad_last_buttons)std::fprintf(stderr,"HID_LIVE_BUTTONS buttons=%llx\n",static_cast<unsigned long long>(buttons));
  live_pad_connected=connected;live_pad_last_buttons=buttons;
  for(auto &root:sessions)if(root.open && !root.remote_closed && root.kind==SessionKind::AppletOERoot)
    for(auto &object:root.domain_objects)if(object.open && object.controller && object.controller->started && !object.controller->completed) {
      if(!connected){object.controller->live_armed=false;return false;}
      if(!object.controller->live_armed){
        object.controller->live_armed=true;
        std::fprintf(stderr,"AM_CONTROLLER_INPUT_ARMED object=%u id=0 style=FullKey\n",object.id);
        return false; // Discard any action already present at the first live sample.
      }
      if(!action)return false;
      const auto a=object.controller->arguments();
      if(!a || hid==sessions.end() || a->styles!=hid->hid_npad_styles || a->hold!=hid->hid_joy_hold)return false;
      if(!object.controller->finish_live(action==1))return false;
      std::fprintf(stderr,"AM_CONTROLLER_COMPLETED object=%u outcome=%s players=%u result=%u action_seq=%llu\n",
        object.id,action==1?"live_selected":"live_cancel",action==1?1u:0u,action==1?0u:2u,
        static_cast<unsigned long long>(sample->action_sequence));
      return true;
    }
  return false;
}
bool ProcessSessions::event_signaled(uint64_t owner,uint32_t handle) const {
  lifetime(*this,owner);
  for(const auto &event:applet_events)if(event.open && event.handle==handle) {
    switch(event.kind) {
      case AppletEventKind::SuspendedTickChanged:return suspension_epoch!=suspension_cleared_epoch;
      case AppletEventKind::CommonStateMessage:return !applet_messages.empty();
      case AppletEventKind::LibraryAppletLaunchable:return library_applet_launchable();
      case AppletEventKind::AcquiredSleepLock:return sleep_lock_acquired;
      case AppletEventKind::ControllerAppletDone:
      case AppletEventKind::ControllerAppletOutput: {
        const auto root=std::find_if(sessions.begin(),sessions.end(),[&](const auto &s){
          return s.open && !s.remote_closed && s.handle==event.root_handle && s.kind==SessionKind::AppletOERoot;
        });
        if(root==sessions.end())return false;
        const auto app=std::find_if(root->domain_objects.begin(),root->domain_objects.end(),[&](const auto &o){
          return o.open && o.id==event.object_id && o.kind==AppletObjectKind::ControllerApplet && o.controller;
        });
        return app!=root->domain_objects.end() && (event.kind==AppletEventKind::ControllerAppletDone?
                 app->controller->completed:app->controller->output_pending);
      }
      case AppletEventKind::AudioRendererFrame:
      case AppletEventKind::AudioDeviceChanged:
      case AppletEventKind::AudioOutReleased:return audio_event_status(owner,handle)->ready;
      case AppletEventKind::GpuErrorDetected:return gpu_error_epoch!=gpu_error_cleared_epoch;
      case AppletEventKind::ViVsync:return vi_vsync_deadline_ns && vi_monotonic_ns()>=vi_vsync_deadline_ns;
      case AppletEventKind::ViBufferAvailable:
        return vi_layer && vi_layer->strong && vi_layer->producer_api &&
            std::any_of(vi_layer->slots.begin(),vi_layer->slots.end(),[](const auto &slot){
              return slot.nvmap_id && slot.state==ViSlotState::Free;
            });
      case AppletEventKind::NvChannelError: // Nenhum erro foi publicado neste canal.
      case AppletEventKind::NvCtrlGpuEvent2:return false;
      case AppletEventKind::NvHostFence: {
        const auto root=std::find_if(sessions.begin(),sessions.end(),[&](const auto &s){return s.handle==event.root_handle && s.kind==SessionKind::NvDriver && s.nv_transfer;});
        const auto fd=event.object_id>>16,slot=event.object_id&0xffff;
        if(root==sessions.end() || !fd || fd>root->nv_devices.size() || slot>=64)return false;
        const auto &device=root->nv_devices[fd-1];
        if(device.type!=NvDevice::HostCtrl || !(device.host_events&(uint64_t(1)<<slot)))return false;
        return std::any_of(device.fence_slots.begin(),device.fence_slots.end(),[&](const auto &entry){return entry.slot==slot && entry.signaled;});
      }
    }
  }
  throw Error("IPC_EVENT_HANDLE","ipc",handle,"evento legível inválido/fechado");
}
bool ProcessSessions::is_nv_fence_event(uint64_t owner,uint32_t handle) const {
  lifetime(*this,owner);
  return std::any_of(applet_events.begin(),applet_events.end(),[&](const auto &e){return e.open && e.handle==handle && e.kind==AppletEventKind::NvHostFence;});
}
uint32_t ProcessSessions::reset_nv_fence_event(uint64_t owner,uint32_t handle) {
  if(!is_nv_fence_event(owner,handle))return (114u<<9)|1;
  if(!event_signaled(owner,handle))return (125u<<9)|1;
  const auto e=*std::find_if(applet_events.begin(),applet_events.end(),[&](const auto &e){return e.open && e.handle==handle;});
  for(auto &root:sessions)if(root.handle==e.root_handle){
    auto &slots=root.nv_devices[(e.object_id>>16)-1].fence_slots;
    std::erase_if(slots,[&](const auto &s){return s.slot==(e.object_id&0xffff);});return 0;
  }
  return (114u<<9)|1;
}
uint32_t ProcessSessions::reset_vi_vsync(uint64_t owner,uint32_t handle) {
  lifetime(*this,owner);
  if(std::none_of(applet_events.begin(),applet_events.end(),[&](const auto &event){
       return event.open && event.handle==handle && event.kind==AppletEventKind::ViVsync;
     }))return (114u<<9)|1;
  const auto now=vi_monotonic_ns();
  if(!vi_vsync_deadline_ns || now<vi_vsync_deadline_ns)return (125u<<9)|1;
  consume_vi_buffer(*this);
  // Rearma no primeiro refresh futuro, mantendo a fase do relógio VI.
  vi_vsync_deadline_ns=now+vi_refresh_ns-(now-vi_vsync_deadline_ns)%vi_refresh_ns;
  return 0;
}
std::shared_ptr<const SharedMemoryBacking> ProcessSessions::resolve_shared(uint64_t expected_owner,uint32_t handle) const {
  lifetime(*this,expected_owner);
  for(const auto &entry:shared_handles)if(entry.handle==handle &&
      entry.object->generation==generation && entry.object->owner==owner)return entry.object;
  throw Error("SHARED_HANDLE","process",handle,"handle de memória compartilhada inválido");
}
void map_guest_shared(ProcessSessions &p,uint64_t owner,uint32_t handle,uint64_t address,uint64_t size,uint32_t permission) {
  const auto object=p.resolve_shared(owner,handle);
  if(!p.layout || !p.address_space || p.layout->query_source!=p.address_space ||
     p.layout->query_generation!=p.generation || p.address_space->generation()!=p.generation)
    throw Error("SHARED_LAYOUT","process",address,"layout fora da geração");
  const auto &l=*p.layout;
  const auto limit=l.aslr_start+l.aslr_size;
  if(size!=object->size || permission!=1 || address%kSharedPageSize ||
     address<l.aslr_start || address>=limit || size>limit-address)
    throw Error("SHARED_RANGE","process",address,"mapeamento exige extensão exata e ASLR somente leitura");
  const auto overlaps=[&](uint64_t begin,uint64_t end){return begin<end && address<end && begin<address+size;};
  for(const auto &m:l.modules)if(overlaps(m.reservation_begin,m.reservation_end))
    throw Error("SHARED_RESERVED","process",address,"reserva de módulo");
  for(const auto &a:l.auxiliary)if(overlaps(a.begin,a.end))
    throw Error("SHARED_RESERVED","process",address,"reserva auxiliar");
  if(overlaps(l.heap_start,l.heap_start+l.heap_capacity) || overlaps(l.alias_start,l.alias_start+l.alias_size) ||
     overlaps(l.kernel_map_start,l.kernel_map_start+l.kernel_map_size))
    throw Error("SHARED_RESERVED","process",address,"reserva de heap, alias ou kernel");
  const auto region=query_process_memory(l,owner,address);
  if(region.type || region.permission || size>region.size-(address-region.base))
    throw Error("SHARED_NOT_FREE","process",address,"página logicamente ocupada");
  p.address_space->project_shared_memory(address,object);
}
void unmap_guest_shared(ProcessSessions &p,uint64_t owner,uint32_t handle,uint64_t address,uint64_t size) {
  const auto object=p.resolve_shared(owner,handle);
  if(!p.address_space || size!=object->size || address%kSharedPageSize)
    throw Error("SHARED_RANGE","process",address,"UnmapSharedMemory exige a lease exata");
  p.address_space->remove_shared_memory(address,*object);
}
void ProcessSessions::close(uint64_t owner,uint32_t handle) {
  lifetime(*this,owner);
  for(auto &event:applet_events)if(event.open && event.handle==handle){event.open=false;return;}
  const auto shared=std::find_if(shared_handles.begin(),shared_handles.end(),[&](const auto &h){return h.handle==handle;});
  if(shared!=shared_handles.end()){shared_handles.erase(shared);return;}
  auto &s=resolve(owner,handle);s.open=false;s.client_pid=0;release_session_objects(*this,s);
}
void apply_cache_mode_reply(Context &c,const Site &s,uint32_t result) {
  if(s.kind!=SiteKind::Svc || s.id!=3 || s.original!=0xd4000061 || c.pc!=s.pc)
    throw Error("MEMORY_ATTRIBUTE_ABI","svc",s.pc,"SetMemoryAttribute inválido");
  c.x[0]=result;
  c.pc=s.pc+4;
}

uint32_t set_nvmap_cache_mode(ProcessSessions &p,uint64_t owner,const Context &c,const Site &site) {
  auto abi=c;
  apply_cache_mode_reply(abi,site,0);
  const auto address=c.x[0],size=c.x[1];
  const auto mask=uint32_t(c.x[2]),attribute=uint32_t(c.x[3]);
  if(address&4095)return 0xcc01; // InvalidAddress.
  if(!size || (size&4095))return 0xca01; // InvalidSize.
  constexpr uint64_t limit=1ull<<39;
  if(address>=limit || size>limit-address)return 0xd401;
  if(mask!=kModeledUncachedCpuOnly || (attribute&~mask))return 0xe801; // InvalidCombination.
  if(owner!=p.owner || p.generation!=p.current_generation || !p.address_space || !p.layout ||
     owner!=p.layout->owner || p.layout->query_source!=p.address_space ||
     p.layout->query_generation!=p.generation || p.layout->query_current_generation!=p.generation ||
     p.address_space->generation()!=p.generation)return 0xd401;
  // O nome histórico do provider (11R) fica por compatibilidade com os probes.
  // SVC03 atua sobre o mapa do processo; o registro NVMap não é requisito Horizon.
  // Semântica consultada: Mesosphere 6bfe5b8b26dd3fa1b5d739fda75cd501bfd23138,
  // kern_svc_memory.cpp e KPageTableBase::SetMemoryAttribute (não importa código GPL).
  // Perfil limitado a Normal/CodeData RW e Uncached lógico CPU-only, não cache físico.
  // Validar a extensão inteira antes de qualquer alteração; o mapper revalida leases.
  const auto end=address+size;
  for(auto cursor=address;cursor<end;) {
    const auto state=query_process_memory(*p.layout,owner,cursor);
    if((state.type!=5 && state.type!=4) || !state.can_change_attribute || state.permission!=3 ||
       state.ipc_refs || state.device_refs || (state.attribute&~(kModeledUncachedCpuOnly|4u)))return 0xd401;
    if(state.base>cursor || !state.size || state.size>limit-state.base || cursor-state.base>=state.size)return 0xd401;
    cursor=state.base+state.size;
  }
  return p.address_space->set_cpu_cache_mode(p.generation,address,size,attribute!=0);
}

void bind_application_launch(ProcessSessions &p,const ProcessLayout &l) {
  lifetime(p,l.owner);
  if(p.application_launch || !p.sessions.empty() || !p.modeled_pid || !p.metadata ||
     p.metadata->program_id!=0x01006cf00cf60000ull ||
     l.accounting.system_resource_kind!=SystemResourceKind::SharedDefaultApplication ||
     l.accounting.owner!=p.owner || l.accounting.generation!=p.generation ||
     l.accounting.current_generation!=p.current_generation)
    throw Error("APPLET_LAUNCH","appletOE",0,"launch de aplicação compartilhado não estabelecido antes do boot");
  // Namespace ARUID controlado de uma aplicação; não deriva de PID/title/ponteiro host.
  if(!p.next_application_resource_id || p.next_application_resource_id==UINT64_MAX)
    throw Error("APPLET_RESOURCE_ID","appletOE",0,"identidade esgotada");
  p.application_aruid=p.next_application_resource_id++;
  p.application_title=p.metadata->program_id;p.application_launch=true;p.modeled_active_launch=true;
  p.application_focus=ApplicationFocus::OutOfFocus;
}
bool activate_application(ProcessSessions &p,uint64_t owner,uint64_t generation,uint64_t title) {
  lifetime(p,owner);
  if(!p.application_launch || p.generation!=generation || p.application_title!=title)
    throw Error("APPLET_ACTIVATION","appletOE",0,"ativação de outra aplicação ou geração");
  if(p.activation_epoch) return false;
  if(p.application_focus!=ApplicationFocus::OutOfFocus || p.applet_messages.size()>=8)
    throw Error("APPLET_ACTIVATION","appletOE",0,"transição ou capacidade inválida");
  // Fila/readiness adaptadas de P5R svc_am.cpp (MIT, notice P4G-MIT.txt).
  p.applet_messages.push_back(15); // FocusStateChanged
  p.application_focus=ApplicationFocus::InFocus;
  p.activation_epoch=1;
  return true;
}
std::string checked_named_port(std::span<const uint8_t> bytes) {
  std::string value;
  for(size_t i=0;i<12 && i<bytes.size();++i) {
    if(!bytes[i]) {
      if(value!="sm:")throw Error("IPC_NAMED_PORT","ipc",0,"porta não suportada");
      return value;
    }
    value+=char(bytes[i]);
  }
  throw Error("IPC_PORT_TERMINATOR","ipc",0,"nome sem NUL em até12 bytes");
}
uint32_t connect_sm(ProcessSessions &p,const ProcessLayout &l,const ModuleAddressSpace &space,
                    const Context &c,const Site &s) {
  lifetime(p,l.owner);validate_process_layout(l,p.owner);
  if(s.kind!=SiteKind::Svc || s.id!=0x1f || s.original!=0xd40003e1 || c.pc!=s.pc)
    throw Error("IPC_CONNECT_ABI","ipc",s.pc,"SVC1F/contexto divergente");
  if(space.generation()!=p.generation)throw Error("IPC_IMAGE_GENERATION","ipc",s.pc,"imagem obsoleta");
  std::array<uint8_t,12> name{};size_t used=0;
  for(;used<name.size();++used) {
    if(c.x[1]>UINT64_MAX-used)throw Error("IPC_PORT_BOUNDS","ipc",c.x[1],"overflow");
    auto address=c.x[1]+used;auto region=query_process_memory(l,p.owner,address);
    if(!(region.permission&1))throw Error("IPC_PORT_READ","ipc",address,"ponteiro sem leitura");
    name[used]=*static_cast<const uint8_t*>(space.resolve(address,1));
    if(!name[used]){++used;break;}
  }
  (void)checked_named_port(std::span<const uint8_t>(name.data(),used));
  return append_session(p,SessionKind::ServiceManager,0);
}
void apply_ipc_svc_reply(Context &c,const Site &s,uint32_t result,uint32_t handle) {
  if(s.kind!=SiteKind::Svc || (s.id!=0x1f && s.id!=0x21 && s.id!=0x16 && s.id!=0x15 && s.id!=0x13 && s.id!=0x14) ||
      s.original!=(0xd4000001u | s.id<<5) || c.pc!=s.pc)
    throw Error("IPC_SVC_ABI","ipc",s.pc,"opcode/contexto fora da fronteira");
  c.x[0]=result;c.x[1]=(s.id==0x1f || s.id==0x15)?handle:0;
  for(unsigned i=2;i<18;++i)c.x[i]=0;
  c.pc=s.pc+4;
}
} // namespace ns4::nce
namespace ns4::nce {
namespace {
uint32_t get32(std::span<const uint8_t> b,size_t at) {
  if(at>b.size() || b.size()-at<4)throw Error("HIPC_BOUNDS","ipc",at,"word fora do buffer");
  return uint32_t(b[at])|uint32_t(b[at+1])<<8|uint32_t(b[at+2])<<16|uint32_t(b[at+3])<<24;
}
uint64_t get64(std::span<const uint8_t> b,size_t at) {return get32(b,at)|(uint64_t(get32(b,at+4))<<32);}
void put32(std::span<uint8_t> b,size_t at,uint32_t v) {
  if(at>b.size() || b.size()-at<4)throw Error("HIPC_BOUNDS","ipc",at,"resposta fora do buffer");
  for(unsigned i=0;i<4;++i)b[at+i]=uint8_t(v>>(8*i));
}
std::span<const uint8_t> producer_payload(std::span<const uint8_t> parcel) {
  // parcel_reader_init/take de switch2pc (MIT), com token e extent validados.
  constexpr size_t header=16;
  constexpr std::string_view token="android.gui.IGraphicBufferProducer";
  constexpr size_t token_end=8+2*(token.size()+1);
  constexpr size_t aligned_token_end=(token_end+3)&~size_t(3);
  if(parcel.size()<header+aligned_token_end || get32(parcel,4)!=header ||
     get32(parcel,0)!=parcel.size()-header || get32(parcel,8) || get32(parcel,12)!=parcel.size())
    throw Error("VI_BINDER_PARCEL","dispdrv",0,"Parcel sem objetos e com extent exato exigido");
  const auto payload=parcel.subspan(header);
  if(get32(payload,0)!=0x100 || get32(payload,4)!=token.size())
    throw Error("VI_BINDER_TOKEN","dispdrv",0,"interface IGraphicBufferProducer inválida");
  for(size_t i=0;i<token.size();++i)
    if(payload[8+2*i]!=uint8_t(token[i]) || payload[9+2*i])
      throw Error("VI_BINDER_TOKEN","dispdrv",i,"token UTF-16 inválido");
  for(size_t i=8+2*token.size();i<aligned_token_end;++i)
    if(payload[i])throw Error("VI_BINDER_TOKEN","dispdrv",i,"terminador ou padding inválido");
  return payload.subspan(aligned_token_end);
}
std::span<uint8_t> nv_memory(const ProcessSessions &p,const IpcMappedBuffer &b,bool write) {
  if(!p.address_space || p.address_space->generation()!=p.generation || !p.layout ||
     p.layout->query_source!=p.address_space || p.layout->query_generation!=p.generation ||
     b.mode || !b.size || b.address>=(1ull<<39) || b.size>(1ull<<39)-b.address)
    throw Error("NVDRV_BUFFER","nvdrv",b.address,"descritor ou geração inválidos");
  const uint32_t permission=write?3:1;
  for(auto cursor=b.address,end=b.address+b.size;cursor<end;) {
    const auto region=query_process_memory(*p.layout,p.owner,cursor);
    if(region.owner!=p.owner || (region.permission&permission)!=permission)
      throw Error("NVDRV_BUFFER","nvdrv",cursor,"faixa sem backing acessível");
    cursor=region.base+region.size;
  }
  const auto &call=p.call_memory;
  if(call.owner==p.owner && b.address>=call.base && b.size<=call.bytes.size() &&
     b.address-call.base<=call.bytes.size()-b.size)
    return call.bytes.subspan(b.address-call.base,b.size);
  return {const_cast<uint8_t*>(static_cast<const uint8_t*>(p.address_space->resolve(b.address,b.size))),size_t(b.size)};
}
uint64_t block_linear_offset(uint32_t x,uint32_t y,uint32_t pitch,uint32_t block_height);
void consume_vi_buffer(ProcessSessions &p) {
  if(!p.vi_layer)return;
  ViBufferSlot *oldest=nullptr;
  for(auto &slot:p.vi_layer->slots)
    if(slot.state==ViSlotState::Queued && (!oldest || slot.pending.sequence<oldest->pending.sequence))
      oldest=&slot;
  if(!oldest)return;
  auto acquired=oldest->pending;
  static const bool profile_enabled=std::getenv("NS4_PROFILE_RUNTIME")!=nullptr;
  const bool profile=profile_enabled && (acquired.sequence%16==0 || acquired.sequence==40);
  const auto started=profile?vi_monotonic_ns():0;
  const auto backing=nv_memory(p,{acquired.cpu_va,acquired.span,0},false);
  // Reutilizar a mesma cópia que o SHA-256 já exigia. O frame_sink lê os
  // bytes verificados, não uma segunda leitura do backing guest.
  const std::vector<uint8_t> verified(backing.begin(),backing.end());
  const auto digest=sha256_bytes(verified);
  const auto verified_at=profile?vi_monotonic_ns():0;
  auto detiled_at=verified_at;
  if(digest!=acquired.sha256)
    throw Error("VI_BUFFER_CONTENT","dispdrv",acquired.slot,"backing mudou entre queue e aquisição VI");
  // Consumidor offscreen síncrono no relógio VI. A última leitura do
  // backing antecede o release. Não há leitor Android/Surface neste fluxo.
  oldest->state=ViSlotState::Acquired;
  if(p.frame_sink || p.owned_frame_sink) {
    // A cópia de apresentação termina antes de devolver o slot ao produtor.
    const auto descriptor=std::span(oldest->flattened);
    const auto width=get32(descriptor,4),height=get32(descriptor,8);
    const auto pitch=get32(descriptor,0x70),shift=get32(descriptor,0x80);
    const auto offset=get32(descriptor,0x78);
    if(get32(descriptor,0x10)==1 && width && height && width<=2048 && height<=2048 &&
       pitch>=width*4 && !(pitch%64) && shift<=5 &&
       uint64_t(width)*height*4<=0x800000 &&
       block_linear_offset(width*4-1,height-1,pitch,1u<<shift)<backing.size()) {
      try {
        std::vector<uint8_t> linear(size_t(width)*height*4);
        if((native_fast_enabled()?native_detile(verified,linear,width,height,pitch,shift,4):maxwell_detile_texels(verified,linear,width,height,pitch,shift))) {
          if(profile)detiled_at=vi_monotonic_ns();
          if(p.owned_frame_sink)
            p.owned_frame_sink({acquired,width,height,pitch,offset,std::move(linear)});
          else p.frame_sink({acquired,width,height,pitch,offset,linear});
        }
      } catch(const std::exception &) {
        // Uma falha no visualizador de depuração não altera o consumo VI.
      }
    }
  }
  p.last_vi_consumed=std::move(acquired);
  oldest->pending={};
  oldest->state=ViSlotState::Free;
  // A última receipt pode avançar no mesmo boot. Registrar a aquisição
  // histórica efetiva depois do digest e do release, não apenas QueueBuffer.
  const auto &done=p.last_vi_consumed;
  if(profile) {
    const auto released=vi_monotonic_ns();
    std::fprintf(stderr,"VI_ACQUIRE_COST seq=%" PRIu64 " acquired_ns=%" PRIu64 " released_ns=%" PRIu64
                 " copy_verify_us=%" PRIu64 " detile_us=%" PRIu64 " sink_release_us=%" PRIu64 "\n",
                 done.sequence,started,released,(verified_at-started)/1000,(detiled_at-verified_at)/1000,
                 (released-detiled_at)/1000);
  }
  if(done.historical_decompression)
    std::fprintf(stderr,"VI_HISTORICAL_CONSUMED seq=%" PRIu64 " slot=%u nvmap=%u fence=%u:%u sha256=%s\n",
                 done.sequence,done.slot,done.nvmap,done.fence_id,done.fence_value,done.sha256.c_str());
}
constexpr uint64_t zcull_separate_buffer_size=0x9900;
struct GpuSpan {
  std::span<uint8_t> bytes;
  uint64_t cpu_va;
  uint32_t map_id;
  uint8_t kind;
};
using ReplayBacking=std::function<std::span<uint8_t>(uint64_t,uint64_t,bool)>;
GpuSpan resolve_gpu_span(const ProcessSessions &p,const NvDeviceRecord &space,const NvDeviceRecord &nvmap,
                         uint64_t va,uint64_t size,bool write,const ReplayBacking &backing={},const NativeGpuIndex<NvVaMapping,NvMapRecord> *index=nullptr) {
  const auto *binding=index?index->mapping(va,size):native_find_mapping(std::span<const NvVaMapping>(space.mappings),va,size);
  if(!binding)
    throw Error("NVDRV_SUBMIT_GPU_VA","nvdrv",va,"faixa fora de associação GPU");
  const auto *map=index?index->map(binding->map_id):native_find_map(std::span<const NvMapRecord>(nvmap.maps),binding->map_id);
  const auto offset=binding->offset+(va-binding->address);
  if(!map || !map->backing || offset>=map->size || size>map->size-offset)
    throw Error("NVDRV_SUBMIT_BACKING","nvdrv",va,"NVMap canônico indisponível");
  const auto cpu=map->backing+offset;
  auto bytes=backing?backing(cpu,size,write):nv_memory(p,{cpu,size,0},write);
  if(bytes.size()!=size) {
    std::ostringstream detail;
    detail<<"faixa GPU não consta na captura privada cpu=0x"<<std::hex<<cpu
          <<" bytes=0x"<<size<<std::dec<<" map="<<map->id<<" write="<<write;
    throw Error("NVDRV_REPLAY_BACKING","nvdrv",va,detail.str());
  }
  return {bytes,cpu,map->id,binding->kind};
}
struct GpuMethod {
  uint64_t va,word;
  uint32_t packet,subchannel,method,value;
};
struct GpuDecodeMemo {
  std::vector<uint8_t> entries, stream;
  std::vector<GpuMethod> methods;
  std::string digest;
  uint32_t words=0;

  bool matches(const ProcessSessions &p,const NvDeviceRecord &space,const NvDeviceRecord &map,
               std::span<const uint8_t> current) const {
    if(entries.empty() || !std::equal(entries.begin(),entries.end(),current.begin(),current.end()))return false;
    size_t offset=0;
    // Só entradas já decodificadas chegam aqui. Toda view é resolvida de
    // novo e os bytes canônicos são comparados, inclusive após um wait.
    for(size_t i=0;i<entries.size();i+=8) {
      const auto entry=get64(entries,i);
      const auto size=((entry>>42)&0x1fffff)*4;
      const auto live=resolve_gpu_span(p,space,map,entry&0xfffffffffcull,size,false);
      if(std::memcmp(live.bytes.data(),stream.data()+offset,size)!=0)return false;
      offset+=size;
    }
    return true;
  }
};
struct GpuWrite {
  GpuSpan dst;
  uint32_t value,width;
  uint64_t timestamp;
  MaxwellSurfacePayload surface_bytes{};
  bool delta_only=false;
  std::optional<CanonicalColorView> color_proof{};
  bool persist_color_proof=false;
  bool non_rgba_color=false;
  // NvNotification has timestamp first and status last, unlike NvGpuSemaphore.
  std::optional<uint64_t> notification_va{};
  bool notification_awaken=false;
};
// switch2pc::swizzle_offset (MIT), layout GOB Fermi/Maxwell.
uint64_t block_linear_offset(uint32_t x,uint32_t y,uint32_t pitch,uint32_t block_height) {
  return maxwell_gob_offset(x,y,pitch,block_height);
}
std::vector<GpuMethod> decode_gpu_methods(const ProcessSessions &p,const NvDeviceRecord &space,
                              const NvDeviceRecord &nvmap,std::span<const uint8_t> entries,GuestGpuCompletion &audit,
                              std::vector<uint8_t>* capture=nullptr,const ReplayBacking &backing={}) {
  std::vector<GpuMethod> methods;
  std::vector<uint8_t> stream;
  GpuMethod pending{};
  uint32_t remaining=0,type=0;

  for(size_t index=0;index<entries.size();index+=8) {
    // Layout e framing adaptados de switch2pc::gpu_submit/run_pushbuffer.
    const auto entry=get64(entries,index);
    const uint64_t va=entry&0xfffffffffcull,words=(entry>>42)&0x1fffff;
    // O campo de comprimento por entrada tem 21 bits. O teto agregado
    // mantém o preflight limitado e admite o upload original de 262.629 words.
    constexpr uint32_t max_batch_words=0x80000;
    if((entry&(3ull|(1ull<<40))) || !words || words>max_batch_words-audit.words) {
      std::ostringstream detail;
      detail<<"entry="<<std::hex<<entry<<" flags="<<(entry&(3ull|(3ull<<40)|(1ull<<63)))
            <<std::dec<<" index="<<index/8<<" entry_words="<<words
            <<" preceding_words="<<audit.words<<" fd="<<audit.fd;
      throw Error("NVDRV_SUBMIT_WORDS","nvdrv",va,detail.str());
    }
    audit.words+=words;
    const auto canonical=resolve_gpu_span(p,space,nvmap,va,words*4,false,backing);
    const auto start=stream.size();
    stream.insert(stream.end(),canonical.bytes.begin(),canonical.bytes.end());
    const auto push=std::span(stream).subspan(start);
    // O DMA conserva o payload pendente entre GPFIFO entries. A última
    // palavra de um segmento pode abrir um pacote alimentado pelo próximo.
    for(uint64_t cursor=0;cursor<words;++cursor) {
      const auto word=get32(push,cursor*4);
      if(remaining) {
        pending.value=word;
        methods.push_back(pending);
        --remaining;
        if(type==1 || type==5)++pending.method;
        if(type==5)type=3;
        continue;
      }
      if(!word)continue;
      type=word>>29;
      const auto field=(word>>16)&0x1fff, subchannel=(word>>13)&7, method=word&0x1fff;
      if(type!=1 && type!=3 && type!=4 && type!=5)
        throw Error("NVDRV_PUSHBUFFER_PACKET","nvdrv",va+cursor*4,"opcode de pacote desconhecido");
      pending={va,cursor,word,subchannel,method,0};
      if(type==4) {
        pending.value=field;
        methods.push_back(pending);
        continue;
      }
      const auto increment=type==1 && field?field-1:unsigned(type==5 && field>1);
      if(method+increment>0x1fff)
        throw Error("NVDRV_PUSHBUFFER_PACKET","nvdrv",va+cursor*4,"pacote ultrapassa faixa de métodos");
      remaining=field;
    }
  }
  if(remaining)
    throw Error("NVDRV_PUSHBUFFER_PACKET","nvdrv",pending.va+pending.word*4,"payload truncado após a última entry");
  audit.sha256=sha256_bytes(stream);
  audit.methods=methods.size();
  if(capture)*capture=std::move(stream);
  return methods;
}
// Explicit initial profile, not a blanket zero for unobserved registers.
// NVIDIA clb197 defines the encodings; Yuzu InitializeRegisterDefaults
// (0f451229 / 37845e12) models both polygon modes as FILL and MRT enabled;
// Ryujinx GpuState.InitializeDefaultState (4594c3b3) models stencil/CT masks.
constexpr std::optional<uint32_t> maxwell_initial_register(uint32_t m) {
  if(m==0x36b || m==0x36c)return 0x1b02;
  if(m==0x3eb)return 1;
  if(m==0x4e7)return 0xff;
  // deko3d SetProgram::Config: optional stages unbound, with their StageId
  // retained (cmd_bind_common.cpp). Model the inactive stage, not a measured
  // Tegra reset value; explicit driver writes always take precedence.
  if(m==0x820 || m==0x830 || m==0x840)return (m-0x800);
  if(m>=0x680 && m<=0x687)return 0x1111;
  return std::nullopt;
}
bool gpu_state_register(uint32_t cls,uint32_t m) {
  // Grupos de estado 3D/2D corroborados por clb197 e deko3d. Métodos
  // acionadores, macros e outros efeitos ficam fora da lista.
  if(cls==0x902d)return m==0x41 || m==0x42 || (m>=0x80 && m<=0x89) ||
      (m>=0x8c && m<=0x8f) || (m>=0x92 && m<=0x95) ||
      m==0x223 || (m>=0x22c && m<=0x236) ||
      (m>=0xa0 && m<=0xa4) || m==0xa7 || m==0xab || m==0xae || m==0xba ||
      m==0x9b || m==0xb5 || m==0xb7 || m==0x150 || m==0x160 || m==0x161 || m==0x221;
  if(cls==0xb1c0) // clb1c0: memória local de shader e descritores TIC/TSC.
    return (m>=0xb9 && m<=0xbe) || m==0x1e4 || m==0x1e5 ||
           (m>=0x557 && m<=0x559) || (m>=0x55d && m<=0x55f) ||
           m==0x85 || m==0xc4 || m==0x1df || m==0x54a || m==0x582 || m==0x583 || m==0x982;
  if(cls!=0xb197)return false;
  if(maxwell_zcull_config_register(m) || maxwell_startup_state_register(m))return true;
  if((m>=0x340 && m<=0x34f) || (m>=0x380 && m<0x3c0 && (m&3)<3) ||
     (m>=0x280 && m<0x300 && (m&7)<7) || (m>=0x300 && m<0x340) ||
     (m>=0x620 && m<=0x62f) || (m>=0x557 && m<=0x559) || (m>=0x55d && m<=0x55f) ||
     (m>=0x700 && m<0x740 && (m&3)<=2) || (m>=0x7c0 && m<0x7e0) ||
     (m>=0x3d6 && m<=0x3dc) || (m>=0x3ef && m<=0x3f2) || (m>=0xd00 && m<=0xd7f) ||
     (m>=0x4e0 && m<=0x4e7) || (m>=0x565 && m<=0x569) ||
     (m>=0x1e4 && m<=0x1e7) || (m>=0x3e1 && m<=0x3e3) ||
     (m>=0x582 && m<=0x583) || (m>=0x8e0 && m<=0x8e3))return true;
  // clb197: descritores de color target, valores de clear e blend por alvo.
  if((m>=0x200 && m<0x280 && (m&15)<=8) ||
     (m>=0x360 && m<=0x364) || m==0x368 ||
     (m>=0x448 && m<=0x44b) || (m>=0x458 && m<=0x47b) || (m>=0x4c7 && m<=0x4ca) ||
     (m>=0x5f2 && m<=0x5f6) ||
     (m>=0x4cf && m<=0x4df && m!=0x4d5) || (m>=0x678 && m<=0x687) ||
     (m>=0x780 && m<0x7c0 && (m&7)<=6) ||
     // Shader, programa, contagem de registradores e grupo por estágio.
     (m>=0x800 && m<0x860 && (m&15)<=4))return true;
  switch(m) {
  case 0x54: case 0x55: // Marcadores de instrumentação, mantidos como estado.
  case 0x37e: case 0x37f: case 0x653: case 0x65f: case 0x3eb: case 0x482:
  case 0x35f: case 0x367: case 0x3c7: case 0x3d0: case 0x3ed: case 0x3f6:
  case 0x44d: case 0x452: case 0x47e: case 0x48c: case 0x4b9:
  case 0x4eb: case 0x544: case 0x545:
  case 0x546: case 0x548: case 0x579: case 0x581: case 0x5ad:
  case 0x50d: case 0x591: case 0x592: case 0x644: case 0x64b: case 0x64f: case 0x651:
  case 0x671: case 0x672: case 0x673:
  case 0x83: case 0x84: case 0x86: case 0xbb: case 0xc0: case 0xc3: case 0xc4: case 0xdd: case 0xdf:
  case 0xd8: case 0xd9: // Frações de recursos por subtile (clb197).
  case 0x1d0: case 0x1d1: case 0x1d2: case 0x1d3: case 0x1d5: case 0x1df: case 0x1e9: case 0x1ea: case 0x359: case 0x35a: case 0x376: case 0x37a:
  case 0x3f7: case 0x400: case 0x433: case 0x438: case 0x439: case 0x43b:
  case 0x43c: case 0x43e: case 0x43f: case 0x442: case 0x44c: case 0x450:
  case 0x488: case 0x48d: case 0x4a4: case 0x4b6: case 0x4b7: case 0x4cc:
  case 0x4cd: case 0x514: case 0x547: case 0x54a: case 0x54d: case 0x54f:
  case 0x564: case 0x56d: case 0x573: case 0x574: case 0x584: case 0x593:
  case 0x597: case 0x5a1: case 0x5aa: case 0x5e5: case 0x65a: case 0x66f: case 0x670: case 0x982:
  case 0xba: // ZCull subregion e parâmetros de depth/stencil.
  case 0x1f0: case 0x1f1: case 0x1f2: case 0x1f3: case 0x1f8: case 0x1f9:
  case 0x3f8: case 0x3f9: case 0x3fa: case 0x3fb: case 0x3fc: case 0x3fd: case 0x3fe:
  case 0x489: case 0x48a: case 0x48b: case 0x3d5: case 0x4b3: case 0x4ba: case 0x4c3:
  case 0x54e: case 0x55b: case 0x56f: case 0x572:
  case 0x554: case 0x555: case 0x556: // SET_RENDER_ENABLE_A/B/C.
  case 0x57f: case 0x580: case 0x61f:
  case 0x36b: case 0x36c: case 0x370: case 0x371: case 0x372: case 0x374: case 0x487:
  case 0x3c5: // SET_VPC_PERF_KNOB: política física de escalonamento VPC.
  case 0x4b8: case 0x4bb: case 0x646: case 0x647: case 0x648:
  case 0x6c0: case 0x6c1: case 0x6c2:
    return true;
  default:return false;
  }
}
// Adaptado de switch2pc::mme_execute. A VM só envia métodos ao preflight.
// READ usa o operando A conforme MacroInterpreter do Ryujinx.
template<class Emit,class Read>
void run_gpu_macro(const MaxwellChannel &state,uint32_t slot,std::span<const uint32_t> params,
                   uint64_t &budget,Emit emit,Read read) {
  auto fail=[&](uint64_t at,const char *message) {
    throw Error("NVDRV_MME_PROGRAM","nvdrv",at,"macro "+std::to_string(slot)+": "+message);
  };
  const auto start=state.mme_start.find(slot);
  if(start==state.mme_start.end())fail(slot,"entrada não carregada");
  std::array<uint32_t,8> regs{};
  uint32_t carry=0,address=0;
  size_t param=0;
  auto fetch=[&] {
    if(param>=params.size())fail(slot,"parâmetros esgotados");
    return params[param++];
  };
  int64_t pc=start->second;
  auto send=[&](uint32_t value) {
    emit(address&0xfff,value,uint32_t(pc));
    const auto increment=(address>>12)&0x3f;
    address=(address&~0xfffu)|((address+increment)&0xfff);
  };
  regs[1]=fetch();
  std::optional<int64_t> jump;
  bool exiting=false;
  while(budget) {
    --budget;
    if(pc<0 || pc>=0x2000 || !state.mme_code.contains(uint32_t(pc)))fail(pc,"instrução não carregada");
    const auto insn=state.mme_code.at(uint32_t(pc)),op=insn&7,assignment=(insn>>4)&7,dst=(insn>>8)&7;
    const auto a=regs[(insn>>11)&7],b=regs[(insn>>14)&7];
    const int32_t imm=int32_t(insn)>>14;
    auto next=pc+1;
    if(op==7) {
      if(jump || exiting)fail(pc,"branch no delay slot fora do perfil");
      if(bool(insn&16)==bool(a)) {
        if(insn&32)next=pc+imm;
        else jump=pc+imm;
        pc=next;
        continue;
      }
    } else {
      const auto src=(insn>>17)&31,size=(insn>>22)&31,dest=(insn>>27)&31;
      const auto mask=(uint32_t(1)<<size)-1;
      uint32_t result=0;
      switch(op) {
      case 0: {
        if(src<=1) {
          const auto wide=uint64_t(a)+b+(src==1?carry:0);
          result=uint32_t(wide);carry=uint32_t(wide>>32);
        } else if(src<=3) {
          const auto right=uint64_t(b)+(src==3 && !carry);
          result=uint32_t(uint64_t(a)-right);carry=a>=right;
        } else switch(src) {
          case 8:result=a^b;break;
          case 9:result=a|b;break;
          case 10:result=a&b;break;
          case 11:result=a&~b;break;
          case 12:result=~(a&b);break;
          default:fail(pc,"ALU não suportada");
        }
        break;
      }
      case 1:result=a+uint32_t(imm);break;
      case 2:result=(a&~(mask<<dest))|(((b>>src)&mask)<<dest);break;
      case 3:result=((b>>(a&31))&mask)<<dest;break;
      case 4:result=((b>>src)&mask)<<(a&31);break;
      case 5:result=read(a+uint32_t(imm),uint32_t(pc));break;
      default:fail(pc,"opcode MME não suportado");
      }
      const auto reg=(assignment==0 || assignment==3 || assignment==5)?fetch():result;
      if(dst)regs[dst]=reg;
      if(assignment==2 || assignment>=5)address=result;
      if(assignment==3 || assignment==4)send(result);
      else if(assignment==6)send(fetch());
      else if(assignment==7)send((result>>12)&0x3f);
    }
    if(exiting)return;
    if(jump){pc=*jump;jump.reset();continue;}
    exiting=bool(insn&128);
    pc=next;
  }
  fail(pc,"orçamento MME excedido");
}
struct MaxwellGrField {
  uint32_t address,mask,value;
  bool deferred=true;
};
// Campos escritos nos lotes originais. Os campos deferidos admitem os
// valores efetivos observados, sem supor reset ou efeito físico.
constexpr MaxwellGrField gr_fields[]{
  {0x418800,0x1,0x1}, {0x418800,0x1800000,0}, {0x419a08,0x10,0x0}, {0x419f78,0x8,0x0,false},
  {0x404468,0x3fffffff,0x07ffffff}, {0x419a04,0x1,0x1}, {0x419a04,0x2,0x2},
  {0x418e40,0xf,0x7}, {0x418e40,0xf0,0x70}, {0x418e40,0xf00,0x700},
  {0x418e40,0xf000,0x7000}, {0x418e40,0xf0000,0x70000}, {0x418e40,0xf00000,0x700000},
  {0x418e50,0x3,0}, {0x418e50,0xc,0}, {0x418e50,0x30,0},
  {0x418e50,0xc0,0}, {0x418e50,0x300,0}, {0x418e50,0xc00,0},
  {0x418e58,0xffff,0x683}, {0x418e58,0xffff0000,0x840000},
  {0x418e5c,0xffff,0x85}, {0x418e5c,0xffff0000,0x860000},
  {0x418e60,0xffff,0x5d4}, {0x418e60,0xffff0000,0x05270000},
  // Valores e máscaras do segundo canal, consumidos pela macro 5.
  {0x418e40,0xf000000,0x7000000}, {0x418e40,0xf0000000,0x70000000},
  {0x418e44,0xf,0x7}, {0x418e44,0xf0,0x70}, {0x418e44,0xf00,0x700},
  {0x418e58,0xffff,0x842}, {0x418e58,0xffff0000,0x04f10000},
  {0x418e5c,0xffff,0x53}, {0x418e5c,0xffff0000,0x00e90000},
  {0x418e60,0xffff,0xea}, {0x418e60,0xffff0000,0x00eb0000},
  {0x418e64,0xffff,0x208}, {0x418e64,0xffff0000,0x02090000},
  {0x418e68,0xffff,0x20a}, {0x418e68,0xffff0000,0x020b0000},
  {0x418e6c,0xffff,0x644},
};
struct DrawSnapshot {
  VulkanDrawInput input;
  uint64_t owner=0,generation=0,va=0,cpu=0,site=0;
  uint32_t map=0,span=0;
  uint64_t guard_cpu=0,guard_size=0;
  std::string stream;
  // Raw identity is retained even when a certified effective profile is used.
  std::array<std::string,2> raw_shader_windows{};
  bool live_1y_budget=false;
  std::vector<uint64_t> leases;
  bool operator==(const DrawSnapshot &) const = default;
};
struct DrawPending {DrawSnapshot snapshot;};
struct DrawReplay {DrawSnapshot snapshot;VulkanDrawOutput output;};
struct GpuSubmitProfile {
  using Clock=std::chrono::steady_clock;
  struct Interval {
    uint64_t *elapsed;
    Clock::time_point started=elapsed?Clock::now():Clock::time_point{};
    ~Interval(){
      if(elapsed)*elapsed+=std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-started).count();
    }
  };
  uint64_t passes=0,methods=0,copy_us=0,decode_us=0,plan_us=0,gpu_us=0;
  uint64_t decode_reused=0;
  uint64_t surface_read_us=0,detile_us=0,retile_us=0,color_hash_us=0,blit_us=0;
  uint64_t publish_delta_us=0,publish_delta_bytes=0,publish_delta_changed_words=0;
  uint64_t color_hash_bytes=0,color_reused_bytes=0;
  MaxwellExactDigestCache surface_digests;
  uint64_t surface_digest_hits=0,surface_digest_reused_bytes=0,detile_memo_hits=0,detile_memo_bytes=0;
  uint64_t journal_peak_bytes=0,journal_logical_peak_bytes=0,journal_reused_bytes=0;
};
using DrawReplayBatch=MaxwellReplayBatch<DrawReplay>;
// O planner continua após o END, sem reexecutar prefixos. Os resultados
// continuam privados até a validação do lote inteiro.
static size_t draw_replay_charge(const VulkanDrawInput &in) {
  return (in.color.size()+in.color2.size())*2+(in.depth.size()+in.stencil.size())*(in.zeta_write()?2u:1u)+
    in.texture.size()+in.texture2.size()+in.extra_textures[0].bytes.size()+in.extra_textures[1].bytes.size()+
    in.vertices.size()+in.vertex_constants.size()+in.fragment_constants.size()+in.vertex_constants2.size()+in.indices.size();
}
struct PrivateDrawStream {
  std::function<VulkanDrawOutput(const VulkanDrawInput &)> execute;
  GpuSubmitProfile *profile;
  size_t draws=0,bytes=0;
  bool exploration=false;
  bool live=false;
  VulkanDrawOutput run(const DrawSnapshot &snapshot) {
    const auto &in=snapshot.input;
    const auto charge=draw_replay_charge(in);
    // Exploração só aumenta trabalho cumulativo da captura, não retenção.
    const bool fits=live ? draws<DrawReplayBatch::max_draws && charge && charge<=DrawReplayBatch::max_bytes
                         : maxwell_private_stream_fits(draws,bytes,charge,exploration);
    if(!execute || !fits) {
      std::fprintf(stderr,"MAXWELL_DRAW_REPLAY_BUDGET draws=%zu staged=%zu target=%zu draw_limit=%zu byte_limit=%zu\n",
        draws,bytes,charge,DrawReplayBatch::max_draws,exploration?256u*size_t(1024)*1024:DrawReplayBatch::max_bytes);
      throw Error("NVDRV_DRAW_BATCH_LIMIT","nvdrv",snapshot.va,"orçamento de replay privado excedido");
    }
    auto out=[&]{GpuSubmitProfile::Interval measure{profile?&profile->gpu_us:nullptr};return execute(in);}();
    if(out.color.size()!=in.color.size() || out.color2.size()!=in.color2.size() || out.depth.size()!=(in.zeta_write()?in.depth.size():0) ||
       out.stencil.size()!=(in.zeta_write()?in.stencil.size():0))
      throw Error("NVDRV_DRAW_READBACK","nvdrv",snapshot.va,"dimensões privadas divergentes");
    ++draws;bytes+=charge;
    if(!live)std::fprintf(stderr,"MAXWELL_PRIVATE_BATCH_DRAW ordinal=%zu bytes=%zu\n",draws,bytes);
    return out;
  }
};
struct DrawGuardExpansion {
  uint64_t cpu,size;
  std::vector<HostRetryRange> additional{};
};
struct BatchCaptureGuardBusy {};
// A distinct planner invocation for discovery only. Raster results are NOT
// simulated; later candidates may depend on missing draw writes. No journal
// or fence generated by this invocation is returned to the real replay.
struct PrivateShaderInventory {
  std::set<std::array<std::string,4>> seen;
  size_t markers=0,unresolved=0,limited=0,disabled=0;
};

std::vector<GpuWrite> plan_gpu_effects(const ProcessSessions &p,const NvDeviceRecord &space,
                             const NvDeviceRecord &nvmap,MaxwellChannel &state,std::span<const GpuMethod> methods,
                             GuestGpuCompletion &audit,uint32_t explicit_increments,uint64_t zcull_va,
                             const StorageCommitGuard &guard,DrawReplayBatch *replay,GpuSubmitProfile *profile,
                             const ReplayBacking &backing={},PrivateDrawStream *private_stream=nullptr,
                             bool private_candidate=false,PrivateShaderInventory *inventory=nullptr) {
  if(inventory && (!backing || !replay || private_stream || !p.draw_resource_probe))throw std::logic_error("private inventory isolation");
  if(private_stream && (!backing || !replay))throw std::logic_error("private replay requires captured backing");
  const bool live_stream=private_stream && private_stream->live;
  const auto reference_draws=maxwell_1y_reference_draws(audit.words,audit.methods,p.gpu_single_pass);
  const bool live_1y_scope=p.live_1y_candidate && (!backing || live_stream) &&
                           (reference_draws || live_stream);
  bool live_1y_sequence=true,live_1y_used=false;
  const bool candidate_enabled=(private_candidate && bool(backing)) || (live_1y_scope && replay);
  std::vector<GpuWrite> writes;
  const bool fast=native_fast_enabled();
  const bool kernels=native_kernels_enabled();
  const bool continuity=kernels && !std::getenv("NS4_NATIVE_REFERENCE_CONTINUITY");
  const bool transfer_fast=continuity && !std::getenv("NS4_NATIVE_REFERENCE_TRANSFER");
  const bool schedule_fast=transfer_fast && !std::getenv("NS4_NATIVE_REFERENCE_SCHEDULE");
  NativeJournalDetileMemo journal_detile;
  const bool detail=!live_stream || !std::getenv("NS4_NATIVE_QUIET_GRAPHICS");
  const NativeGpuIndex<NvVaMapping,NvMapRecord> index(space.mappings,nvmap.maps,fast);
  const auto resolve=[&](uint64_t va,uint64_t bytes,bool write) {
    return resolve_gpu_span(p,space,nvmap,va,bytes,write,backing,&index);
  };
  const auto initial_classes=state.classes;
  const auto stamp=[] {
    return uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
  };
  std::map<uint64_t,uint32_t> staged_words;
  // Mantém os tetos 1W. Os efeitos/recibos não são coalescidos: apenas
  // payloads privados com igualdade integral (inclusive padding) compartilham
  // armazenamento. A guarda e a publicação em ordem continuam obrigatórias.
  const size_t surface_budget=replay?0x3000000u:0x1000000u;
  MaxwellSurfaceJournal surface_journal(surface_budget);
  const auto report_surface_budget=[&](size_t target) {
    std::fprintf(stderr,"MAXWELL_SURFACE_BUDGET staged=%zu target=%zu limit=%zu logical=%zu reused=%zu\n",
      surface_journal.used(),target,surface_budget,surface_journal.logical(),surface_journal.reused());
  };
  const auto surface_may_fit=[&](size_t size) {
    if(surface_journal.may_fit(size))return true;
    report_surface_budget(size);
    return false;
  };
  std::vector<size_t> staged_surfaces;
  const auto stage_surface=[&](GpuWrite write) {
    const auto bytes=write.surface_bytes.size();
    const auto old_reused=surface_journal.reused();
    try {
      write.surface_bytes=surface_journal.retain(std::move(write.surface_bytes));
    } catch(const std::length_error &) {
      report_surface_budget(bytes);
      throw Error("NVDRV_PUSHBUFFER_BACKEND","nvdrv",write.dst.cpu_va,
                  "orçamento do journal de superfícies Vulkan (payload novo)");
    }
    if(profile) {
      profile->journal_peak_bytes=std::max<uint64_t>(profile->journal_peak_bytes,surface_journal.used());
      profile->journal_logical_peak_bytes=std::max<uint64_t>(profile->journal_logical_peak_bytes,surface_journal.logical());
      profile->journal_reused_bytes+=surface_journal.reused()-old_reused;
    }
    staged_surfaces.push_back(writes.size());
    writes.push_back(std::move(write));
  };
  const auto staged_value=[&](const GpuSpan &span,size_t offset) {
    const auto address=span.cpu_va+offset;
    const auto previous=staged_words.find(address);
    if(previous!=staged_words.end())return previous->second;
    // Os reports e CBUFs escalares já estão em staged_words. Percorrer
    // só os payloads de superfície preserva a ordem sem reler o lote todo
    // para cada texel ou pixel de um attachment.
    for(auto it=staged_surfaces.rbegin();it!=staged_surfaces.rend();++it) {
      const auto &surface=writes[*it];
      if(address>=surface.dst.cpu_va && address-surface.dst.cpu_va<=surface.surface_bytes.size()-4)
        return get32(surface.surface_bytes,address-surface.dst.cpu_va);
    }
    return get32(span.bytes,offset);
  };
  const auto read_staged_range=[&](const GpuSpan &source,std::span<uint8_t> output) {
    GpuSubmitProfile::Interval measure{profile && output.size()>=0x1000?&profile->surface_read_us:nullptr};
    const auto begin=source.cpu_va,end=begin+output.size();
    std::span<const uint8_t> initial=source.bytes;
    size_t next_surface=0;
    for(size_t i=staged_surfaces.size();i>0;--i) {
      const auto &surface=writes[staged_surfaces[i-1]];
      if(surface.dst.cpu_va<=begin && surface.dst.cpu_va+surface.surface_bytes.size()>=end) {
        initial=surface.surface_bytes.view().subspan(begin-surface.dst.cpu_va);
        next_surface=i;
        break;
      }
    }
    std::copy_n(initial.begin(),output.size(),output.begin());
    for(;next_surface<staged_surfaces.size();++next_surface) {
      const auto &surface=writes[staged_surfaces[next_surface]];
      const auto first=std::max(begin,surface.dst.cpu_va);
      const auto last=std::min(end,surface.dst.cpu_va+surface.surface_bytes.size());
      if(first<last)
        std::copy_n(surface.surface_bytes.begin()+(first-surface.dst.cpu_va),
                    last-first,output.begin()+(first-begin));
    }
    // Cada escrita de superfície elimina as words que ela sobrescreve.
    // As words restantes são mais recentes que qualquer superfície sobreposta.
    for(auto it=staged_words.lower_bound(begin);it!=staged_words.end() && it->first<end;++it)
      put32(output,it->first-begin,it->second);
  };
  const auto exact_surface_hash=[&](std::span<const uint8_t> bytes) {
    if(!profile || bytes.size()<4096)return sha256_bytes(bytes);
    bool reused=false;
    auto hash=[&]{
      const auto compute=[](std::span<const uint8_t> data){return sha256_bytes(data);};
      if(continuity){auto &memo=native_surface_memo();std::lock_guard lock(memo.mutex);return memo.digest.digest(bytes,compute,reused);}
      return profile->surface_digests.digest(bytes,compute,reused);
    }();
    if(reused){++profile->surface_digest_hits;profile->surface_digest_reused_bytes+=bytes.size();}
    return hash;
  };
  const auto color_hash=[&](std::span<const uint8_t> bytes,std::string_view exact={}) {
    if(!exact.empty()) {
      if(profile)profile->color_reused_bytes+=bytes.size();
      return std::string(exact);
    }
    if(profile)profile->color_hash_bytes+=bytes.size();
    GpuSubmitProfile::Interval measure{profile?&profile->color_hash_us:nullptr};
    return exact_surface_hash(bytes);
  };
  auto stage_resolved=[&](GpuSpan dst,uint64_t va,uint32_t width,uint32_t value,bool record,uint64_t timestamp=0) {
    if(va%width || writes.size()>=65536)throw Error("NVDRV_GPU_REPORT_RANGE","nvdrv",va,"escrita desalinhada ou limite excedido");
    const auto before=staged_value(dst,0);
    staged_words[dst.cpu_va]=value;
    if(width==16) {
      staged_words[dst.cpu_va+4]=0;
      staged_words[dst.cpu_va+8]=uint32_t(timestamp);
      staged_words[dst.cpu_va+12]=uint32_t(timestamp>>32);
    }
    if(record)audit.effects.push_back({va,dst.cpu_va,before,value,dst.map_id,width,value,timestamp});
    writes.push_back({dst,value,width,timestamp});
  };
  auto stage=[&](uint64_t va,uint32_t width,uint32_t value) {
    stage_resolved(resolve(va,width,true),va,width,value,true,width==16?stamp():0);
  };
  // A prova nasce junto com a escrita de cor validada, nunca de um
  // tamanho de DMA, de um attachment de depth ou de um hash sem identidade.
  const auto tag_color=[&](GpuWrite &write,uint64_t va,uint32_t width,uint32_t height,
                           uint32_t layout,const std::string &hash,bool persistent) {
    const auto *map=index.map(write.dst.map_id);
    if(!map || !map->backing || write.dst.cpu_va<map->backing ||
       write.dst.cpu_va-map->backing>=map->size || write.width>map->size-(write.dst.cpu_va-map->backing) ||
       canonical_color_span(width,height,layout)!=write.width ||
       (write.dst.kind!=0xdb && write.dst.kind!=0xfe) || !vi_color_digest_valid(hash))
      throw Error("NVDRV_DRAW_STALE","nvdrv",va,"identidade da view de cor inválida");
    write.color_proof=CanonicalColorView{va,write.dst.cpu_va,write.dst.cpu_va-map->backing,
      write.width,width,height,layout,write.dst.kind,audit.fence_id,0,write.dst.map_id,hash};
    write.persist_color_proof=persistent;
  };
  uint64_t inline_va=0,inline_left=0;
  uint32_t inline_channel=0,inline_class=0;
  bool inline_flush=false;
  std::optional<GpuSpan> inline_bulk;
  struct InlineTiledSlice {
    uint32_t width,rows,y,block_height;
  };
  std::optional<InlineTiledSlice> inline_tiled;
  std::vector<uint8_t> inline_payload;
  std::vector<HostRetryRange> inline_ranges;
  // switch2pc::draw_method (MIT): BEGIN delimita a primitiva e END
  // consome o estado de contagem. O lote continua privado até o commit.
  struct PendingDraw {
    GpuMethod begin;
    std::optional<GpuMethod> count;
  };
  std::array<std::optional<PendingDraw>,8> pending_draws;
  // 902D RECTS: the final Y is the trigger; coordinates must belong to
  // this primitive rather than stale registers from an earlier rectangle.
  std::array<unsigned,8> rectangle_fields{};
  std::optional<uint32_t> active_macro;
  std::optional<uint32_t> active_pc;
  bool falcon_idle=false;
  uint32_t falcon_argument_count=0;
  std::optional<GpuMethod> pending_falcon;
  constexpr uint32_t falcon_status=0xd00,falcon_value=0xd01,falcon_mask=0xd02,falcon_mode=0xd1a;
  auto reg=[&](uint32_t method,uint32_t cls=0xb197)->std::optional<uint32_t> {
    const auto it=state.registers.find({cls,method});
    if(it==state.registers.end())return cls==0xb197?maxwell_initial_register(method):std::nullopt;
    return it->second;
  };
  const auto render_enabled=[&]()->std::optional<bool> {
    // NVB197_SET_RENDER_ENABLE_OVERRIDE: override local precede modo C.
    switch(reg(0x651).value_or(0)) {
    case 1:return true;
    case 2:return false;
    case 0:
      // Ryujinx ThreedClass inicia o predicado efetivo em Condition.Always.
      switch(reg(0x556).value_or(1)) {
      case 0:return false;
      case 1:return true;
      default:return std::nullopt; // Comparação em memória requer lease e leitura ordenada.
      }
    default:return std::nullopt;
    }
  };
  const auto draw_read=[&](uint64_t va,std::span<uint8_t> destination) {
    constexpr uint64_t limit=1ull<<40;
    if(va>=limit || destination.size()>limit-va || va%4 || destination.empty() || destination.size()%4)
      throw Error("NVDRV_DRAW_RESOURCE","nvdrv",va,"faixa de leitura do draw inválida");
    const auto source=resolve(va,destination.size(),false);
    read_staged_range(source,destination);
    return source.map_id;
  };
  auto falcon_blocked=[&](const GpuMethod &op,const char *reason,std::optional<uint32_t> read_pc={}) {
    const auto scratch=[&](uint32_t method) {
      const auto value=reg(method);
      if(!value)return std::string("unknown");
      std::ostringstream out;
      out<<std::hex<<*value;
      return out.str();
    };
    std::ostringstream detail;
    detail<<std::hex<<"gpu_va="<<op.va<<" word="<<op.word<<" packet="<<op.packet
          <<" subchannel="<<op.subchannel<<" class=b197 method="<<op.method
          <<" register="<<op.value<<" mailbox="<<scratch(falcon_status)
          <<" write_value="<<scratch(falcon_value)<<" mask="<<scratch(falcon_mask)
          <<" scratch_d1a="<<scratch(falcon_mode);
    if(active_macro)detail<<std::dec<<" macro="<<*active_macro<<" start=0x"<<std::hex<<state.mme_start.at(*active_macro);
    if(active_pc)detail<<" call_pc=0x"<<*active_pc;
    if(read_pc)detail<<" read_pc=0x"<<*read_pc<<" read_method=0xd00";
    detail<<std::dec<<" words="<<audit.words<<" methods="<<audit.methods<<" sha256="<<audit.sha256<<" "<<reason;
    if(explicit_increments && active_macro==5) {
      detail<<std::hex<<" argumentos_macro5=";
      size_t logged=0;
      for(size_t i=0;i+2<methods.size() && logged<48;++i) {
        const auto &call=methods[i];
        if(call.packet==0xa0030e0a && call.method==0xe0a &&
           methods[i+1].method==0xe0b && methods[i+2].method==0xe0b) {
          detail<<call.value<<'/'<<methods[i+1].value<<'/'<<methods[i+2].value<<',';
          ++logged;
        }
      }
    }
    throw Error("NVDRV_FALCON_BACKEND","nvdrv",op.va+op.word*4,detail.str());
  };
  auto apply=[&](const GpuMethod &op) {
    if(pending_falcon)falcon_blocked(*pending_falcon,"método posterior depende da operação GR pendente");
    const auto m=op.method,cls=state.classes[op.subchannel];
    auto v=op.value;
    auto &draw=pending_draws[op.subchannel];
    auto unsupported=[&](const char *reason) {
      std::ostringstream detail;
      detail<<std::hex<<"gpu_va="<<op.va<<" word="<<op.word<<" packet="<<op.packet
            <<" subchannel="<<op.subchannel<<" class="<<cls<<" method="<<m<<" value="<<v<<" "<<reason;
      // Operações fora do subconjunto CPU não podem consumir estado GR
      // deferido. A exceção descarta também o fence e a resposta deste lote.
      if(!state.gr_deferred_effects.empty()) {
        const auto &gr=state.gr_deferred_effects.begin()->second;
        detail<<" gr_deferred_fields="<<std::dec<<state.gr_deferred_effects.size()<<std::hex
              <<" gr_address="<<gr.address<<" gr_mask="<<gr.mask<<" gr_origin="<<gr.packet_gpu_va;
      }
      if(active_macro)detail<<std::dec<<" macro="<<*active_macro<<std::hex;
      if(active_pc)detail<<" mme_pc="<<*active_pc;
      if(draw) {
        detail<<" draw_begin="<<draw->begin.value<<" begin_va="<<draw->begin.va+draw->begin.word*4;
        if(draw->count)
          detail<<" count_method="<<draw->count->method<<" count="<<draw->count->value;
        constexpr std::array draw_regs{
          0x35du,0x35fu,0x5f7u,0x582u,0x583u,0x200u,0x201u,0x202u,0x203u,0x204u,0x205u,
          0x3f8u,0x3f9u,0x3fau,0x3fbu,0x487u,0x557u,0x558u,0x559u,0x55du,0x55eu,0x55fu,
          0x5f2u,0x5f3u,0x5f4u,0x5f5u,0x5f6u,0x48du,0x982u,0x50du,0x591u,0x592u};
        for(const auto r:draw_regs)
          if(const auto found=reg(r))detail<<" r"<<r<<'='<<*found;
        for(unsigned i=0;i<16;++i) {
          const uint32_t r=0x700+4*i;
          if(const auto format=reg(r);format && (*format&0x1000))
            detail<<" vs"<<i<<'='<<*format<<':'<<reg(r+1).value_or(0)<<':'<<reg(r+2).value_or(0);
        }
        for(unsigned stage=0;stage<state.constant_buffers.size();++stage)
          for(unsigned slot=0;slot<state.constant_buffers[stage].size();++slot) {
            const auto &binding=state.constant_buffers[stage][slot];
            if(binding.size)detail<<" cb"<<stage<<'.'<<slot<<'='<<binding.gpu_va<<':'<<binding.size;
          }
        const auto hi=reg(0x582),lo=reg(0x583);
        bool captured_fragment=false;
        for(unsigned j=0;j<6;++j) {
          const auto method=0x800+j*16;
          const auto enable=reg(method),offset=reg(method+1);
          const auto print_word=[&](const std::optional<uint32_t> &word) {
            if(word)detail<<*word;
            else detail<<"unset";
          };
          detail<<" pipe"<<j<<'=';
          print_word(enable);
          detail<<':';
          print_word(offset);
          for(const auto r:{method,method+1}) {
            if(const auto it=state.pipeline_writes.find(r);it!=state.pipeline_writes.end()) {
              const auto &write=it->second;
              detail<<" pipe_write"<<r<<'='<<write.batch<<':'<<write.gpu_va<<':'
                    <<write.shadow_mode<<':'<<write.incoming<<':';
              print_word(write.macro);
              detail<<':';print_word(write.pc);
            }
            if(const auto saved=state.shadow_registers.find(r);saved!=state.shadow_registers.end())
              detail<<" pipe_shadow"<<r<<'='<<saved->second;
          }
          // StateUpdater::UpdateShaderState (Ryubing, MIT): VertexB
          // é obrigatório inclusive com Control/Offset em reset.
          if((j!=1 && (!enable || !(*enable&1) || !offset)) || !hi || *hi>0xff || !lo)continue;
          const auto va=((uint64_t(*hi)<<32)|*lo)+offset.value_or(0);
          detail<<" shader"<<j<<'='<<va;
          try {
            const auto mapped=std::find_if(space.mappings.begin(),space.mappings.end(),[&](const auto &mapping){
              return va>=mapping.address && va-mapping.address<mapping.size;
            });
            if(mapped==space.mappings.end())continue;
            const auto probe_size=std::min<uint64_t>(0x4000,mapped->size-(va-mapped->address))&~3ull;
            if(probe_size<0x58)continue;
            std::vector<uint8_t> bytes(probe_size);
            const auto map=draw_read(va,bytes);
            const auto digest=sha256_bytes(bytes);
            detail<<':'<<map<<':'<<get32(bytes,0)<<':'<<probe_size<<':'<<digest;
            if(j==5)detail<<" fs_omap="<<get32(bytes,18*4);
            // O probe 11AE identificou um handle combinado no word 8 e
            // c[3][0x60]. Vincule somente o programa que produziu essa ABI.
            captured_fragment|=j==5 &&
              digest=="4e7cab21a3919c9a2d461741c35de9bf198e021b077bb6823547f5761f907898";
            if(p.draw_resource_probe && !captured_fragment)
              p.draw_resource_probe("shader-"+std::to_string(j),va,bytes);
          } catch(const Error &) {
            detail<<":unresolved";
          }
        }
        if(draw->count && draw->count->method==0x5f8 && p.draw_resource_probe) {
          const auto hi=reg(0x5f2),lo=reg(0x5f3),end_hi=reg(0x5f4),end_lo=reg(0x5f5);
          const auto format=reg(0x5f6),first=reg(0x5f7);
          const auto count=draw->count->value;
          if(hi && lo && end_hi && end_lo && *hi<=0xff && *end_hi<=0xff &&
             format && *format==1 && first && count && count<=4096) {
            const auto address=((uint64_t(*hi)<<32)|*lo)+uint64_t(*first)*2;
            const auto limit=(uint64_t(*end_hi)<<32)|*end_lo;
            const auto bytes=count*2;
            if(address%4==0 && bytes%4==0 && address<=limit && bytes-1<=limit-address)try {
              std::vector<uint8_t> indices(bytes);
              const auto map=draw_read(address,indices);
              detail<<" indices="<<address<<':'<<map<<':'<<bytes<<':'<<sha256_bytes(indices);
              p.draw_resource_probe("draw-index16",address,indices);
            }catch(const Error &) {detail<<" indices=unresolved";}
          }
          for(unsigned i=0;i<16;++i)
            if(const auto format=reg(0x458+i))detail<<" attr"<<i<<'='<<*format;
        }
        if(draw->count && draw->count->method==0x35e && draw->count->value<=6) {
          const auto first=reg(0x35d);
          for(unsigned attr=0;first && attr<32;++attr) {
            const auto fmt=reg(0x458+attr);
            if(!fmt || (*fmt&0x40))continue;
            const auto stream=*fmt&31;
            const auto offset=(*fmt>>7)&0x3fff;
            const auto descriptor=0x700+4*stream;
            const auto control=reg(descriptor),upper=reg(descriptor+1),lower=reg(descriptor+2);
            const auto limit_hi=reg(0x7c0+2*stream),limit_lo=reg(0x7c1+2*stream);
            const auto width=(*fmt>>21)&63,type=(*fmt>>27)&7;
            // fetch_attribs de switch2pc (MIT), subconjunto de formatos
            // já conhecido. Nenhum default para memória ou componentes.
            unsigned size=0;
            if(type==7) {
              switch(width) {
                case 1:size=16;break;
                case 2:size=12;break;
                case 4:size=8;break;
                case 0x12:size=4;break;
              }
            } else if(type==2 && width==0x0a)size=4;
            detail<<" attr"<<attr<<'='<<*fmt;
            if(stream>=16 || !control || !(*control&0x1000) || !upper || *upper>0xff || !lower || !size) {
              detail<<":unsupported";
              continue;
            }
            const auto stride=*control&0xfff;
            const auto address=(uint64_t(*upper)<<32)|*lower;
            for(uint32_t i=0;i<draw->count->value;++i) {
              const auto va=address+(uint64_t(*first)+i)*stride+offset;
              detail<<" attr_fetch"<<attr<<'.'<<i<<'='<<va<<':'<<size;
              try {
                if(limit_hi && limit_lo) {
                  const auto limit=(uint64_t(*limit_hi)<<32)|*limit_lo;
                  if(va>limit || size-1>limit-va)
                    throw Error("NVDRV_DRAW_RESOURCE","nvdrv",va,"atributo fora do limite do stream");
                }
                std::vector<uint8_t> bytes(size);
                const auto map=draw_read(va,bytes);
                detail<<':'<<map<<':'<<sha256_bytes(bytes);
                if(p.draw_resource_probe)
                  p.draw_resource_probe("vertex-"+std::to_string(attr),va,bytes);
              } catch(const Error &e) {
                detail<<':'<<e.code;
              }
            }
          }
        }
        if(captured_fragment) {
          const auto vertex_binding=state.constant_buffers[0][3];
          try {
            if(vertex_binding.size<0x60)
              throw Error("NVDRV_DRAW_RESOURCE","nvdrv",vertex_binding.gpu_va,"CBUF3 de VertexB incompleto");
            std::vector<uint8_t> bytes(0x60);
            const auto map=draw_read(vertex_binding.gpu_va,bytes);
            detail<<" vs_cb3="<<vertex_binding.gpu_va<<':'<<map<<':'<<sha256_bytes(bytes);
            if(p.draw_resource_probe)p.draw_resource_probe("vertex-cbuf3",vertex_binding.gpu_va,bytes);
          } catch(const Error &e) {
            detail<<" vs_cbuf_error="<<e.what();
          }
          const auto read_constant=[&](uint32_t slot,uint32_t byte_offset) {
            const auto binding=state.constant_buffers[4][slot];
            if(byte_offset>binding.size || binding.size-byte_offset<4)
              throw Error("NVDRV_DRAW_RESOURCE","nvdrv",binding.gpu_va,"leitura excede CBUF do fragment shader");
            std::array<uint8_t,4> word{};
            auto va=binding.gpu_va+byte_offset;
            auto map=draw_read(va,word);
            detail<<" fs_cb"<<slot<<'.'<<byte_offset<<'='<<va<<':'<<map;
            return get32(word,0);
          };
          try {
            const auto alpha=read_constant(3,0x60);
            detail<<" fs_alpha_word="<<alpha;
          } catch(const Error &e) {
            detail<<" fs_cbuf_error="<<e.what();
          }
          try {
            const auto slot=reg(0x982),sampler=reg(0x48d);
            if(!slot || *slot>=32 || !sampler || *sampler>1)
              throw Error("NVDRV_DRAW_RESOURCE","nvdrv",0x982,"seleção de CBUF ou modo de sampler não resolvido");
            const auto handle=read_constant(*slot,8*4);
            const auto tic=handle&0xfffff,tsc=*sampler?tic:handle>>20;
            detail<<" texture_handle="<<handle<<" tic_id="<<tic<<" tsc_id="<<tsc;
            std::array<uint32_t,8> image{};
            for(const auto &[pool,id]:{std::pair{0x55du,tic},std::pair{0x557u,tsc}}) {
              const auto upper=reg(pool),lower=reg(pool+1),limit=reg(pool+2);
              if(!upper || *upper>0xff || !lower || !limit || id>*limit)
                throw Error("NVDRV_DRAW_RESOURCE","nvdrv",pool,"pool ou ID inválido");
              const auto va=((uint64_t(*upper)<<32)|*lower)+uint64_t(id)*32;
              std::vector<uint8_t> bytes(32);
              const auto map=draw_read(va,bytes);
              detail<<(pool==0x55d?" tic=":" tsc=")<<va<<':'<<map<<':'<<sha256_bytes(bytes);
              if(pool==0x55d)
                for(size_t i=0;i<image.size();++i)image[i]=get32(bytes,i*4);
              else
                detail<<" sampler_modes="<<(get32(bytes,0)&0x1ff)<<':'<<(get32(bytes,4)&0xff);
            }
            const auto va=((uint64_t(image[2])&0xffff)<<32)|image[1];
            const auto format=image[0]&0x7f,layout=(image[2]>>21)&7;
            const auto width=(image[4]&0xffff)+1,height=(image[5]&0xffff)+1;
            const auto tile_shift=(image[3]>>3)&7,mip_last=(image[3]>>28)&15;
            const auto type=(image[4]>>23)&15;
            detail<<" image="<<va<<':'<<format<<':'<<layout<<':'<<width<<':'<<height<<':'
                  <<tile_shift<<':'<<mip_last<<':'<<type<<':'<<(image[7]&0xff)
                  <<" image_components="<<(image[0]>>7)<<':'<<((image[4]>>22)&1);
            // gpu_tex_init de switch2pc (MIT): extensão do mip base
            // block-linear RGBA8. Outros formatos exigem outro consumidor.
            if(format!=8 || layout!=3 || tile_shift>5 || mip_last || (image[7]&0xff))
              throw Error("NVDRV_DRAW_RESOURCE","nvdrv",va,"TIC fora do perfil RGBA8 block-linear de mip único");
            const uint64_t pitch=(width*4+63)&~63u;
            const uint32_t rows_per_block=8u<<tile_shift;
            const uint64_t extent=pitch*((height+rows_per_block-1)&~(rows_per_block-1));
            if(extent>0x800000)
              throw Error("NVDRV_DRAW_RESOURCE","nvdrv",va,"textura excede orçamento do draw");
            std::vector<uint8_t> bytes(extent);
            const auto map=draw_read(va,bytes);
            const auto nonzero=std::count_if(bytes.begin(),bytes.end(),[](uint8_t byte){return byte!=0;});
            detail<<" image_backing="<<map<<':'<<extent<<':'<<sha256_bytes(bytes)<<':'<<nonzero;
          } catch(const Error &e) {
            detail<<" fs_texture_error="<<e.what();
          }
        }
        constexpr std::array raster{
          0x280u,0x281u,0x282u,0x283u,0x284u,0x285u,0x380u,0x381u,0x382u,
          0x48au,0x48bu,0x48cu,0x3fcu,0x54eu,0x4b3u,0x4b6u,0x4b7u,0x4b8u,0x4bau,0x4bbu,0x4c3u,
          0x4d8u,0x4e0u,0x574u,0x646u,0x647u,0x648u,0x64bu,0x64fu,0x651u,0x66fu,0x671u,0x680u};
        for(const auto r:raster)
          if(const auto found=reg(r))detail<<" r"<<r<<'='<<*found;
        // Estado que decide a admissão UI: registrar ausências, não só valores presentes.
        const auto blend_field=[&](uint32_t r) {
          detail<<" blend_r"<<r<<'=';
          if(const auto found=reg(r))detail<<*found;
          else detail<<"unset";
        };
        for(uint32_t r:{0x4b9u,0x4cfu,0x4d0u,0x4d1u,0x4d2u,0x4d3u,0x4d4u,0x4d6u})blend_field(r);
        if(const auto target=reg(0x487u)) {
          const auto rt=(*target>>4)&7;
          blend_field(0x4d8u+rt);
          for(uint32_t r=0x780u+rt*8;r<=0x786u+rt*8;++r)blend_field(r);
        }
      }
      if(cls==0xb197 && (m==0xb8 || m==0x4b2 || m==0x674)) {
        const auto field=[&](uint32_t r) {
          const auto found=reg(r);
          if(found)detail<<std::hex<<*found;
          else detail<<"unset";
        };
        if(m!=0x4b2) {
          const auto slot=m==0xb8?v&7:(v>>6)&15;
          const auto target=0x200+slot*16;
          detail<<" rt_slot="<<slot<<" rt_hi=";field(target);
          detail<<" rt_lo=";field(target+1);
          detail<<" rt_width=";field(target+2);
          detail<<" rt_height=";field(target+3);
          detail<<" rt_format=";field(target+4);
          detail<<" rt_layout=";field(target+5);
        }
        detail<<" zt_hi=";field(0x3f8);
        detail<<" zt_lo=";field(0x3f9);
        detail<<" zt_format=";field(0x3fa);
        detail<<" zt_layout=";field(0x3fb);
        if(m==0x674) {
          detail<<" ct_select=";field(0x487);
          detail<<" clear_control=";field(0x43e);
          detail<<" zt_width=";field(0x48a);
          detail<<" zt_height=";field(0x48b);
          detail<<" samples=";field(0x574);
          detail<<" zcompression=";field(0x673);
        }
        if(m==0x4b2) {
          detail<<" zcull_va="<<zcull_va<<" zcull_region=";field(0x564);
          detail<<" zcull_location=";field(0x1f8);
        }
      }
      detail<<std::dec<<" words="<<audit.words<<" methods="<<audit.methods<<" sha256="<<audit.sha256;
      // Even when driver increments the fence, preserve bounded ordered raw
      // context; not a second boot just to discover adjacent method values.
      const auto at=std::find_if(methods.begin(),methods.end(),[&](const GpuMethod &entry){return entry.va==op.va && entry.word==op.word;});
      if(at!=methods.end()) {
        const auto idx=size_t(at-methods.begin());
        detail<<" packet_context="<<std::hex;
        for(size_t i=idx>4?idx-4:0;i<std::min(methods.size(),idx+17);++i)
          detail<<methods[i].subchannel<<'/'<<methods[i].method<<':'<<methods[i].value<<',';
      }
      if(explicit_increments || cls==0xb197) {
        auto classes=initial_classes;
        std::map<std::pair<uint32_t,uint32_t>,std::pair<uint32_t,uint32_t>> methods_to_check;
        for(const auto &command:methods) {
          auto &selected=classes[command.subchannel];
          if(!command.method)selected=command.value;
          else if(selected==0xb1c0 ||
                  (command.method>=0x40 && command.method<0xe00 && !gpu_state_register(selected,command.method))) {
            auto &entry=methods_to_check[{selected,command.method}];
            ++entry.first;
            entry.second=command.value;
          }
        }
        detail<<" method_inventory="<<std::hex;
        size_t logged=0;
        for(const auto &[key,entry]:methods_to_check) {
          if(logged++==120){detail<<"...";break;}
          detail<<key.first<<'/'<<key.second<<':'<<entry.first<<'/'<<entry.second<<',';
        }
      }
      throw Error("NVDRV_PUSHBUFFER_BACKEND","nvdrv",op.va+op.word*4,detail.str());
    };
    // Adaptado de Ryujinx GpuState::CallMethod. Só registradores
    // persistentes reconhecidos participam do replay de contexto.
    const bool shadowable=cls==0xb197 && m>=0x80 && m<0xd00 &&
                          !(m>=0x6c0 && m<=0x6c2) && !(m>=0x8e0 && m<=0x8e3) &&
                          gpu_state_register(cls,m);
    const auto shadow_mode=reg(0x49).value_or(0);
    if(cls==0xb197 && m>=0x800 && m<0x860 && (m&15)<2)
      state.pipeline_writes.insert_or_assign(m,MaxwellChannel::PipelineWrite{
        state.batches,op.va+op.word*4,v,shadow_mode,active_macro,active_pc});
    if(shadowable && shadow_mode==3) {
      const auto saved=state.shadow_registers.find(m);
      if(saved==state.shadow_registers.end()) {
        // The initial profile also applies to the shadow bank. Erasing a
        // passthrough write restores the modeled default (or remains unknown).
        state.registers.erase({cls,m});
        return;
      }
      v=saved->second;
    } else if(shadowable && shadow_mode<2) {
      state.shadow_registers.insert_or_assign(m,v);
    }
    if(m==2)return; // B06F NOP. O handle é um marcador, sem efeito em memória.
    if(!m) {
      if(v!=0xb197 && v!=0x902d && v!=0xa140 && v!=0xb0b5 && v!=0xb1c0)unsupported("classe sem estado");
      state.classes[op.subchannel]=v;
    } else if(m>=4 && m<=6) {
      state.semaphore[m-4]=v;
    } else if(m==7) {
      if(state.semaphore[0]>0xff)unsupported("endereço do semáforo excede 40 bits");
      const auto va=(uint64_t(state.semaphore[0])<<32)|state.semaphore[1];
      if(v==0x1004) {
        // NVB06F ACQ_GEQ com troca de canal habilitada. A fila síncrona
        // admite o predicado satisfeito, que dispensa suspender o canal.
        if(va%4)unsupported("ACQ_GEQ desalinhado");
        const auto source=resolve(va,4,false);
        if(!replay)throw DrawGuardExpansion{source.cpu_va,4};
        if(!guard(source.cpu_va,4,[]{}))
          throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",va,"ACQ_GEQ fora da guarda");
        const auto observed=staged_value(source,0),threshold=state.semaphore[2];
        if((observed|threshold)&0x80000000u)
          unsupported("ACQ_GEQ fora do intervalo de comparações representável");
        if(observed<threshold)
          throw Error("NVDRV_SEMAPHORE_PENDING","nvdrv",va,
                      "ACQ_GEQ valor="+std::to_string(observed)+" limiar="+std::to_string(threshold));
      } else {
        // Release de switch2pc com layout e publicação de payload verificados.
        if((v&~0x01000000u)!=2)unsupported("operação do semáforo host fora do perfil");
        stage(va,v&0x01000000u?4:16,state.semaphore[2]);
      }
    } else if(cls==0xb197 && m==0x40) {
      // NVB197_NO_OPERATION: método sem efeito, V é dado ignorado.
    } else if(cls==0xb197 && (m==0x41 || m==0x42)) {
      if(m==0x41 && v>0xff)unsupported("SET_NOTIFY_A excede 40 bits");
      state.registers.insert_or_assign({cls,m},v);
    } else if(cls==0xb197 && m==0x43) {
      // NVIDIA clb197.h: WRITE_ONLY / WRITE_THEN_AWAKEN.
      // Tegra gk20a GR notify: wake notifier wait queue, not channel error.
      // Synchronous backend publishes status before modeled wake at commit.
      const auto hi=reg(0x41),lo=reg(0x42);
      if(v>1 || !hi || !lo || *hi>0xff)unsupported("NOTIFY modo ou endereço não suportado");
      const auto va=(uint64_t(*hi)<<32)|*lo;
      if(va%16 || writes.size()>=65536)unsupported("NOTIFY desalinhado ou limite de journal");
      const auto dst=resolve(va,16,true);
      if(dst.cpu_va%16)unsupported("NOTIFY backing desalinhado");
      // Todos os efeitos anteriores já foram planejados; só serão publicados
      // em ordem após validar o lote inteiro e o replay privado, antes da fence.
      const auto ts=stamp();
      const auto before=staged_value(dst,0);
      staged_words[dst.cpu_va]=uint32_t(ts);
      staged_words[dst.cpu_va+4]=uint32_t(ts>>32);
      staged_words[dst.cpu_va+8]=0;
      staged_words[dst.cpu_va+12]=0;
      audit.effects.push_back({va,dst.cpu_va,before,uint32_t(ts),dst.map_id,16,0,ts});
      GpuWrite write{dst,0,16,ts};write.notification_va=va;write.notification_awaken=v==1;
      writes.push_back(std::move(write));
    } else if(cls==0xb197 && m==0xb2) {
      // INCREMENT_SYNC_POINT na condição ROP_WRITES_DONE. O executor
      // só chega aqui após validar os efeitos anteriores do lote.
      constexpr uint32_t clean_l2=1u<<16;
      if((v&~clean_l2)!=(audit.fence_id|(1u<<20)) || audit.fence_after-audit.fence_before>=explicit_increments)
        unsupported("INCREMENT_SYNC_POINT fora do fence explícito do canal");
      if(v&clean_l2)++state.flush_epoch;
      ++audit.fence_after;
    } else if(m==0x14) {
      state.reference=v;
    } else if(cls==0xb0b5 && ((m>=0x100 && m<=0x107) || (m>=0x1c3 && m<=0x1c8))) {
      state.registers[{cls,m}]=v;
    } else if(cls==0xb0b5 && m==0xc0) {
      // ABI NVB0B5, cópia virtual multilinha de pitch para block-linear.
      const auto value=[&](uint32_t method) {
        const auto it=state.registers.find({cls,method});
        if(it==state.registers.end())unsupported("descritor DMA incompleto");
        return it->second;
      };
      const auto src_hi=value(0x100),dst_hi=value(0x102);
      const auto width=value(0x106),rows=value(0x107),pitch=value(0x104),block=value(0x1c3);
      const auto destination_width=value(0x1c4),destination_height=value(0x1c5);
      const auto height_log2=(block>>4)&15;
      if(v!=0x286 || src_hi>0xff || dst_hi>0xff || !width || width%4 || !rows ||
         height_log2>5 || block!=(0x1000|(height_log2<<4)) ||
         pitch%4 || pitch<width ||
         destination_width<width || destination_width>65536 || destination_height<rows ||
         value(0x1c6)!=1 ||
         value(0x1c7) || value(0x1c8) || uint64_t(width)*rows>surface_budget ||
         audit.dma_copies.size()>=32)
        unsupported("modo ou geometria de cópia DMA sem contrato");
      const auto src_va=(uint64_t(src_hi)<<32)|value(0x101);
      const auto dst_va=(uint64_t(dst_hi)<<32)|value(0x103);
      if(src_va%4 || dst_va%512)unsupported("alinhamento de cópia DMA inválido");
      const auto bytes=size_t(width)*rows;
      const auto block_height=1u<<height_log2;
      // Ryubing DmaClass::DmaCopy/Copy<byte>: copy the rectangle, not the
      // padding in the final GOB. Keep the bounded whole-tile audit footprint.
      const auto tile_rows=8u*block_height;
      const auto storage_rows=(uint64_t(rows)+tile_rows-1)/tile_rows*tile_rows;
      const auto destination_pitch=(destination_width+63)&~63u;
      const auto span=uint64_t(destination_pitch)*storage_rows;
      const bool bulk=span>0x10000;
      const auto source_span=uint64_t(rows-1)*pitch+width;
      if(span>surface_budget || (bulk && source_span>surface_budget))
        unsupported("footprint DMA excede limite");
      const auto src=resolve(src_va,source_span,false);
      const auto dst=resolve(dst_va,span,true);
      if(src.kind!=0 || dst.kind!=0xfe)unsupported("kinds DMA fora do perfil linear/block-linear");
      if(bulk) {
        if(!replay)throw DrawGuardExpansion{src.cpu_va,source_span,{{dst.cpu_va,span}}};
        if(!guard(src.cpu_va,source_span,[]{}) || !guard(dst.cpu_va,span,[]{}))
          throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",dst_va,"cópia DMA de superfície exige exclusão da origem e do destino");
        if(!surface_may_fit(span) || writes.size()>=65536)unsupported("journal DMA sem capacidade");
      }
      std::vector<uint8_t> source(bytes),before(span),tiled(span);
      // Read all backing bytes before generating any writes, including aliased
      // source data and untouched padding. The overlay includes prior DMA.
      read_staged_range(dst,before);
      // swizzle_offset de switch2pc (MIT), aplicado no sentido de escrita.
      if(bulk) {
        if(pitch==width)read_staged_range(src,source);
        else for(uint32_t y=0;y<rows;++y) {
          const auto offset=uint64_t(y)*pitch;
          read_staged_range({src.bytes.subspan(offset,width),src.cpu_va+offset,src.map_id,src.kind},
                            std::span(source).subspan(uint64_t(y)*width,width));
        }
        // Ryubing DmaCopy preserva os bytes fora da região. O último
        // grupo vertical ou setor pode conter padding do backing original.
        if(span!=bytes)tiled=before;
        // Inverso da leitura por setores usada em maxwell_detile_texels.
        for(uint32_t y=0;y<rows;++y)for(uint32_t x=0;x<width;x+=16)
          std::memcpy(tiled.data()+block_linear_offset(x,y,destination_pitch,block_height),
                      source.data()+uint64_t(y)*width+x,std::min(16u,width-x));
        // O payload retém o overlay das escritas que tocaram esse backing.
        staged_words.erase(staged_words.lower_bound(dst.cpu_va),staged_words.lower_bound(dst.cpu_va+span));
      } else {
        tiled=before;
        for(uint32_t y=0;y<rows;++y)for(uint32_t x=0;x<width;x+=4) {
          const auto offset=block_linear_offset(x,y,destination_pitch,block_height);
          const auto word=staged_value(src,uint64_t(y)*pitch+x);
          put32(source,size_t(y)*width+x,word);
          put32(tiled,offset,word);
        }
        if(span==bytes) {
          // Preserva a ordem histórica do journal para GOBs inteiros pequenos.
          for(size_t i=0;i<bytes;i+=4)
            stage_resolved({dst.bytes.subspan(i,4),dst.cpu_va+i,dst.map_id,dst.kind},
                           dst_va+i,4,get32(tiled,i),false);
        } else {
          // Publica somente as palavras tocadas, preservando todo o padding.
          for(uint32_t y=0;y<rows;++y)for(uint32_t x=0;x<width;x+=4) {
            const auto i=block_linear_offset(x,y,destination_pitch,block_height);
            stage_resolved({dst.bytes.subspan(i,4),dst.cpu_va+i,dst.map_id,dst.kind},
                           dst_va+i,4,get32(tiled,i),false);
          }
        }
      }
      audit.dma_copies.push_back({src_va,dst_va,dst.cpu_va,src.map_id,dst.map_id,width,rows,pitch,block_height,
                                  sha256_bytes(source),sha256_bytes(before),sha256_bytes(tiled),uint32_t(span)});
      if(bulk)stage_surface({dst,0,uint32_t(span),0,std::move(tiled),span!=bytes});
      ++state.flush_epoch;
    } else if(m==0xb && (v==0x80000000u || v==0x70000000u)) {
      // MemOpB L2FlushDirty. A superfície CPU não possui cache privado de dispositivo.
      // A publicação síncrona mantém a ordem entre os releases deste lote.
      ++state.flush_epoch;
    } else if((m==0x1e && v==1) || (cls==0xb197 && m==0x44 && v==0)) {
      // WFI de todos os motores, sem trabalho assíncrono neste executor CPU.
      ++state.flush_epoch;
      if(active_macro && m==0x44) {
        falcon_idle=true;
        falcon_argument_count=0;
      }
    } else if(cls==0xb197 && ((m==0x369 && !(v&~0x1011u)) ||
                                  ((m==0x378 || m==0x3e0 || m==0x451 || m==0x68b) && v==0))) {
      // Invalidação, flush ou NOP na fila CPU. Não há cache de renderização
      // nem comando assíncrono anterior neste subconjunto.
      if(m!=0x68b)++state.flush_epoch;
    } else if(cls==0xb197 && m==0x87 && !(v&~0x1017u)) {
      // INVALIDATE_SHADER_CACHES: executor hash-addressed, no resident GPU cache.
      ++state.flush_epoch;
    } else if(cls==0xb197 && m==0x689) {
      // envytools gf100_3d.xml: DELAY (0x1a24). O executor conclui os
      // comandos Vulkan sincronicamente; os efeitos CPU mantêm a ordem no
      // journal. Preservar o pedido no recibo, sem derivar tempo físico
      // ou adiantar o syncpoint. DELAY não é registrador de shadow.
      ++audit.pipeline_delays;
      audit.pipeline_delay_payload+=v;
    } else if(cls==0xb197 && m==0x87) {
      // O draw lê código e constantes do journal a cada consumo.
      // A invalidação com WFI ordena o uso depois dos uploads anteriores.
      if(v&~0x1011u)unsupported("INVALIDATE_SHADER_CACHES fora do perfil");
      ++state.flush_epoch;
    } else if(cls==0xb197 && (m==0x3dd || m==0x4a2 || m==0x509 || m==0x50a || m==0x4ce) && v==0) {
      // deko3d distingue a invalidação de textura com WFI (0x3dd) e sem WFI.
      if(m==0x3dd)++state.flush_epoch;
      if(m==0x509)++state.sampler_epoch;
      else ++state.texture_epoch;
    } else if(cls==0xb197 && m==0x6c3) {
      const auto hi=state.registers[{cls,0x6c0}],lo=state.registers[{cls,0x6c1}];
      if(hi>0xff)unsupported("endereco de relatorio ultrapassa 40 bits");
      const auto address=(uint64_t(hi)<<32)|lo;
      if(v==0x1000f010) {
        stage(address,4,state.registers[{cls,0x6c2}]);
      } else if(v==0xf002 && state.registers[{cls,0x6c2}]==0) {
        // REPORT_ONLY / NONE / ALL: par {zero, timestamp} em quatro palavras.
        const auto ns=stamp();
        const auto ticks=nvn_report_ticks(ns);
        stage_resolved(resolve(address,16,true),address,16,0,true,ticks);
      } else unsupported("modo de relatorio B197 sem produtor implementado");
    } else if(cls==0xb197 && m>=0x8e4 && m<=0x8f3) {
      // LoadConstbufData incrementa o cursor; o destino é resolvido a cada palavra.
      const auto hi=state.registers[{cls,0x8e1}],lo=state.registers[{cls,0x8e2}];
      const auto size=state.registers[{cls,0x8e0}]&0x1ffff;
      auto &offset=state.registers[{cls,0x8e3}];
      if(hi>0xff || offset>size || size-offset<4)unsupported("escrita excede constant buffer");
      stage(((uint64_t(hi)<<32)|lo)+offset,4,v);
      offset+=4;
    } else if(cls==0xb197 && m>=0x904 && m<=0x924 && (m&7)==4) {
      // ConstantBufferUpdater::Bind (Ryujinx, MIT). O binding captura o
      // descritor atual por estágio e slot. O consumidor deve resolver a VA.
      if(v&~0x1f1u)unsupported("campos reservados no binding de constant buffer");
      auto &binding=state.constant_buffers[(m-0x904)/8][(v>>4)&31];
      if(v&1) {
        const auto hi=state.registers.find({cls,0x8e1});
        const auto lo=state.registers.find({cls,0x8e2});
        const auto size=state.registers.find({cls,0x8e0});
        if(hi==state.registers.end() || lo==state.registers.end() || size==state.registers.end() ||
           hi->second>0xff || !size->second || size->second>0x1ffff)
          unsupported("descritor de constant buffer inválido ou incompleto");
        const auto va=(uint64_t(hi->second)<<32)|lo->second;
        if(size->second>(1ull<<40)-va)unsupported("constant buffer excede endereço de 40 bits");
        // Bind registra a janela de acesso do shader. O GMMU resolve os
        // bytes de cada acesso quando o consumidor os solicitar.
        resolve(va,sizeof(uint32_t),false);
        binding={va,size->second};
      } else binding={};
    } else if(cls==0xb197 && maxwell_zcull_config_register(m)) {
      // Same conservative model as CLEAR_ZCULL_REGION from 11AB. Host
      // Vulkan uses the ordinary exact depth test; no virtual Hi-Z metadata
      // is read or fabricated. Shadow replay already selected effective v.
      if(!maxwell_zcull_config_valid(m,v))unsupported("campos reservados na configuração ZCull/ ZT_MARK");
      if(m==0xbe)state.zcull_subregions.insert_or_assign(v&0xffu,v);
      state.registers[{cls,m}]=v;
      std::fprintf(stderr,"MAXWELL_ZCULL_CONFIG method=%x value=%x shadow=%u mode=conservative\n",m,v,shadow_mode);
    } else if(cls==0xb197 && (m==0x564 || m==0x65b)) {
      // Seleção de região e limites ZCull são estado. Draw continua a exigir
      // um consumidor que implemente esse estado.
      if(v&~(m==0x564?0x3fu:0x11u))unsupported("campos reservados no estado ZCull");
      state.registers[{cls,m}]=v;
    } else if(((cls==0xa140 || cls==0xb197) && m>=0x60 && m<=0x63) ||
              (cls==0xa140 && m>=0x65 && m<=0x6b)) {
      state.registers[{cls,m}]=v;
    } else if((cls==0xa140 || cls==0xb197) && m==0x6c) {
      const auto hi=state.registers[{cls,0x62}],lo=state.registers[{cls,0x63}];
      const auto width=state.registers[{cls,0x60}],rows=state.registers[{cls,0x61}];
      if(inline_left || hi>0xff || (width&3) || !width || !rows)
        unsupported("modo inline DMA não suportado");
      inline_va=(uint64_t(hi)<<32)|lo;
      inline_left=uint64_t(width)*rows;inline_channel=op.subchannel;inline_class=cls;inline_flush=(v&0x10)!=0;
      if(cls==0xa140 && v==0x1000) {
        // InlineToMemoryClass::FinishDma (Ryujinx, MIT): origem em bytes
        // e linhas. O perfil usa a largura inteira de uma camada GOB.
        const auto block=reg(0x65,cls),dst_width=reg(0x66,cls),height=reg(0x67,cls),y=reg(0x6b,cls);
        if(!block || (*block&~0x70u) || (*block>>4)>5 || dst_width!=width ||
           width%64 || !height || !*height || !y || *y>=*height || rows>*height-*y ||
           reg(0x68,cls)!=1 || reg(0x69,cls)!=0 || reg(0x6a,cls)!=0 || inline_va%512)
          unsupported("geometria A140 block-linear fora do perfil");
        const auto block_height=1u<<(*block>>4),band_rows=8u*block_height;
        const auto band_bytes=uint64_t(width)*band_rows;
        const auto first_band=*y/band_rows,last_band=(*y+rows-1)/band_rows;
        if((uint64_t(*height)+band_rows-1)/band_rows>(0x800000u/band_bytes))
          unsupported("superfície A140 excede o limite de staging");
        const auto span=(uint64_t(*height)+band_rows-1)/band_rows*band_bytes;
        const auto target=resolve(inline_va,span,true);
        if(target.kind!=0 && target.kind!=0xfe)
          unsupported("kind A140 incompatível com escrita block-linear");
        if(!replay)throw DrawGuardExpansion{target.cpu_va,span};
        if(!guard(target.cpu_va,span,[]{}))
          throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",inline_va,"upload A140 fora da guarda");
        const auto offset=first_band*band_bytes,size=(last_band-first_band+1)*band_bytes;
        if(!surface_may_fit(size) || writes.size()>=65536)
          unsupported("upload block-linear excede o orçamento do journal");
        inline_bulk=GpuSpan{target.bytes.subspan(offset,size),target.cpu_va+offset,target.map_id,target.kind};
        inline_tiled=InlineTiledSlice{width,rows,*y%band_rows,block_height};
        inline_payload.resize(size);
        read_staged_range(*inline_bulk,inline_payload);
      } else if((v==0x1001 || v==0x1011) && rows==1) {
        if(width>=4096) {
          if(inline_va%4 || !surface_may_fit(width) || writes.size()>=65536)
            unsupported("upload inline excede alinhamento ou orçamento do journal");
          inline_bulk=resolve(inline_va,width,true);
          inline_payload.resize(width);
        }
      } else unsupported("modo inline DMA não suportado");
    } else if((cls==0xa140 || cls==0xb197) && m==0x6d) {
      if(inline_left<4 || inline_channel!=op.subchannel || inline_class!=cls)unsupported("dados inline sem DMA correspondente");
      if(inline_tiled) {
        const auto [width,rows,y,block_height]=*inline_tiled;
        const auto offset=uint64_t(width)*rows-inline_left;
        put32(inline_payload,block_linear_offset(offset%width,y+offset/width,width,block_height),v);
      } else if(inline_bulk)put32(inline_payload,inline_payload.size()-inline_left,v);
      else stage(inline_va,4,v);
      inline_va+=4;inline_left-=4;
      if(!inline_left && inline_bulk) {
        const auto &target=*inline_bulk;
        const auto bytes=uint32_t(inline_payload.size());
        if(!replay)inline_ranges.push_back({target.cpu_va,bytes});
        staged_words.erase(staged_words.lower_bound(target.cpu_va),staged_words.lower_bound(target.cpu_va+bytes));
        audit.inline_upload_bytes+=inline_tiled?uint64_t(inline_tiled->width)*inline_tiled->rows:bytes;
        stage_surface({target,0,bytes,0,std::move(inline_payload)});

        inline_bulk.reset();
        inline_tiled.reset();
      }
      if(!inline_left && inline_flush)++state.flush_epoch;
    } else if(cls==0xb197 && m==0x8c4) {
      // Fluxo de mme_set_priv_reg do NVK: idle, scratch inicial e
      // argumentos, operação GR e só depois a confirmação no scratch.
      const auto mode=reg(falcon_mode);
      if(!active_macro || !falcon_idle || falcon_argument_count!=3 || reg(falcon_status)!=0u ||
         !mode || (*mode&0xff) || (v&3) || reg(falcon_mask)==0u)
        falcon_blocked(op,"sequência Falcon fora do perfil modelado");
      falcon_idle=false;
      const auto mask=*reg(falcon_mask);
      const auto value=*reg(falcon_value)&mask;
      const auto field=std::find_if(std::begin(gr_fields),std::end(gr_fields),[&](const auto &candidate){
        return candidate.address==v && candidate.mask==mask &&
               (!candidate.deferred || candidate.value==value);
      });
      if(field==std::end(gr_fields)) {
        pending_falcon=op;
        return;
      }
      if(audit.gr_writes.size()>=256)falcon_blocked(op,"limite de escritas GR por lote");
      const bool deferred=field->deferred;
      const MaxwellGrWrite write{op.va+op.word*4,v,mask,value,*active_macro,*active_pc,deferred};
      state.gr_registers[v].update(value,mask);
      if(deferred)state.gr_deferred_effects[{v,mask}]=write;
      audit.gr_writes.push_back(write);
      // A confirmação é da escrita de contexto virtual. Releases de CPU
      // seguem o protocolo próprio. Consumo gráfico continua bloqueado.
      state.registers.at({cls,falcon_status})=1;
    } else if(cls==0xb197 && m==0x49 && v<=3) {
      // O modo muda imediatamente. PASSTHROUGH preserva o shadow salvo.
      state.registers[{cls,m}]=v;
    } else if(cls==0xb197 && m>=0x45 && m<=0x48) {
      // Upload e bindings da MME, adaptados de switch2pc::mme_method.
      if(m==0x45) {
        if(v>=0x2000)unsupported("ponteiro da RAM MME");
        state.mme_code_cursor=v;
      } else if(m==0x46) {
        if(state.mme_code_cursor>=0x2000)unsupported("RAM de instruções MME cheia");
        state.mme_code[state.mme_code_cursor++]=v;
      } else if(m==0x47) {
        if(v>=0x80)unsupported("ponteiro de entrada MME");
        state.mme_start_cursor=v;
      } else {
        if(v>=0x2000 || state.mme_start_cursor>=0x80)unsupported("entrada de macro fora da RAM");
        state.mme_start[state.mme_start_cursor++]=v;
      }
    } else if(cls==0x902d && m>=0x22c && m<=0x237) {
      // switch2pc gpu_2d_blit/blit_rows: SET_PIXELS_FROM_MEMORY_SRC_Y0_INT
      // dispara a cópia. Usar VA canônica e o journal para ambos os lados.
      state.registers[{cls,m}]=v;
      if(m!=0x237)return;
      const auto get=[&](uint32_t method)->std::optional<uint32_t>{
        const auto it=state.registers.find({cls,method});
        if(it==state.registers.end())return {};
        return it->second;
      };
      const auto required=[&](uint32_t method)->uint32_t{
        const auto val=get(method);
        if(!val)unsupported("902D blit sem descritor completo");
        return *val;
      };
      const auto mode=get(0xb7).value_or(0);
      if(mode==2 || (mode==0 && get(0x9b)==0u))return;
      if(mode>2 || (mode==0 && get(0x9b).value_or(1)!=1))
        unsupported("902D blit com predicado de memória");
      if(required(0xab)!=3 || get(0xa4)!=0u || get(0xae).value_or(0) ||
         get(0xa7).value_or(0) || required(0x223)>1 ||
         required(0x230) || required(0x232))
        unsupported("902D blit fora de SRCCOPY RGBA8 point sem clip");
      // Ambos os modos carregam a fração como parte da posição, ainda
      // que o filtro point e os passos inteiros só consumam seu floor.
      (void)required(0x234);
      (void)required(0x236);
      const auto du=std::bit_cast<int32_t>(required(0x231));
      const auto dv=std::bit_cast<int32_t>(required(0x233));
      if((du!=1 && du!=-1) || (dv!=1 && dv!=-1))
        unsupported("902D blit com escala fora do perfil");
      const auto surface=[&](uint32_t base,bool write){
        const auto block=required(base+2),hi=required(base+8);
        const auto w=required(base+6),h=required(base+7);
        if(required(base)!=0xd5 || required(base+1) || (block&~0x70u) ||
           required(base+3)!=1 || hi>0xff || (write && required(0x84)))
          unsupported("902D blit exige superfície RGBA8 block-linear de uma camada");
        const auto geometry=DepthGeometry::make(w,h,block>>4);
        const auto va=(uint64_t(hi)<<32)|required(base+9);
        if(!geometry || geometry->span>0x800000 || !va || va%512)
          unsupported("902D blit geometria ou alinhamento inválido");
        auto backing=resolve(va,geometry->span,write);
        if(backing.kind!=0xdb && backing.kind!=0xfe)unsupported("902D blit kind não suportado");
        return std::tuple{va,*geometry,backing};
      };
      const auto [source_va,src_geometry,src]=surface(0x8c,false);
      const auto [destination_va,dst_geometry,dst]=surface(0x80,true);
      const auto dx=required(0x22c),dy=required(0x22d),width=required(0x22e),height=required(0x22f);
      if(!width || !height || uint64_t(dx)+width>dst_geometry.width ||
         uint64_t(dy)+height>dst_geometry.height ||
         !surface_may_fit(dst_geometry.span) ||
         canonical_ranges_overlap(src.cpu_va,src_geometry.span,dst.cpu_va,dst_geometry.span))
        unsupported("902D blit retângulo, sobreposição ou orçamento fora do perfil");
      // O passo inteiro mantém a fração 32.32 em todos os pixels. O word
      // inteiro assinado já é floor da posição de amostragem. O SDK fornece
      // a posição do primeiro centro no modo corner, como dkCmdBufBlitImage.
      const auto sx=std::bit_cast<int32_t>(required(0x235));
      const auto sy=std::bit_cast<int32_t>(required(0x237));
      if(!replay)throw DrawGuardExpansion{src.cpu_va,src_geometry.span};
      if(!guard(src.cpu_va,src_geometry.span,[]{}))
        throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",source_va,"902D blit exige lease da fonte");
      if(!guard(dst.cpu_va,dst_geometry.span,[&]{
        GpuSubmitProfile::Interval measure{profile?&profile->blit_us:nullptr};
        std::vector<uint8_t> staged(dst_geometry.span);
        read_staged_range(dst,staged);
        const auto before=color_hash(staged,vi_exact_journal_digest(writes,dst.cpu_va,dst_geometry.span));
        const auto *last=last_overlapping_gpu_write(writes,src.cpu_va,src_geometry.span);
        auto source=last?vi_last_complete_surface(writes,src.cpu_va,src_geometry.span):
          std::span<const uint8_t>(src.bytes);
        std::vector<uint8_t> overlay;
        if(source.empty()) {
          overlay.resize(src_geometry.span);
          read_staged_range(src,overlay);
          source=overlay;
        }
        uint32_t changed=0;
        const bool direct=du==1 && dv==1 && sx>=0 && sy>=0 && uint64_t(sx)+width<=src_geometry.width &&
          uint64_t(sy)+height<=src_geometry.height && (dx&3u)==(uint32_t(sx)&3u);
        const bool same_backing_bytes=direct && sx==0 && sy==0 && dx==0 && dy==0 &&
          src_geometry.pitch==dst_geometry.pitch && src_geometry.shift==dst_geometry.shift &&
          source.size()==staged.size() && std::memcmp(source.data(),staged.data(),staged.size())==0;
        if(direct && !same_backing_bytes && fast) {
          changed=kernels?native_aligned_blit(source,staged,src_geometry,dst_geometry,uint32_t(sx),uint32_t(sy),dx,dy,width,height):
            native_direct_blit(source,staged,src_geometry.pitch,src_geometry.shift,dst_geometry.pitch,dst_geometry.shift,
                              uint32_t(sx),uint32_t(sy),dx,dy,width,height);
        } else if(direct && !same_backing_bytes) {
          // switch2pc blit_rows: copiar o trecho contíguo, aqui limitado ao
          // setor GOB de ambos os lados. Padding permanece no backing original.
          for(uint32_t y=0;y<height;++y)for(uint32_t x=0;x<width;) {
            const auto texels=std::min(width-x,4u-((dx+x)&3u));
            const auto src_offset=block_linear_offset((uint32_t(sx)+x)*4,uint32_t(sy)+y,
                                                       src_geometry.pitch,1u<<src_geometry.shift);
            const auto dst_offset=block_linear_offset((dx+x)*4,dy+y,dst_geometry.pitch,1u<<dst_geometry.shift);
            const auto *in=source.data()+src_offset;
            auto *out=staged.data()+dst_offset;
            if(std::memcmp(in,out,texels*4)!=0) {
              for(uint32_t i=0;i<texels;++i)
                changed+=get32({in,texels*4},i*4)!=get32({out,texels*4},i*4);
              std::memcpy(out,in,texels*4);
            }
            x+=texels;
          }
        } else if(!direct && continuity) {
          changed=native_signed_blit(source,staged,src_geometry,dst_geometry,sx,sy,du,dv,dx,dy,width,height);
        } else if(!direct) {
          for(uint32_t y=0;y<height;++y)for(uint32_t x=0;x<width;++x) {
            const auto u=int64_t(sx)+int64_t(x)*du,w=int64_t(sy)+int64_t(y)*dv;
            const auto dest=block_linear_offset((dx+x)*4,dy+y,dst_geometry.pitch,1u<<dst_geometry.shift);
            // Point fora da extensão segue a borda transparente de blit_rows.
            const auto pixel=u>=0 && w>=0 && u<src_geometry.width && w<src_geometry.height ?
              get32(source,block_linear_offset(uint32_t(u)*4,uint32_t(w),src_geometry.pitch,1u<<src_geometry.shift)):0;
            changed+=get32(staged,dest)!=pixel;
            put32(staged,dest,pixel);
          }
        }
        const auto after=color_hash(staged,changed?std::string_view{}:std::string_view(before));
        staged_words.erase(staged_words.lower_bound(dst.cpu_va),staged_words.lower_bound(dst.cpu_va+dst_geometry.span));
        stage_surface({dst,0,dst_geometry.span,0,std::move(staged),true});
        tag_color(writes.back(),destination_va,dst_geometry.width,dst_geometry.height,
                  dst_geometry.shift<<4,after,dx==0 && dy==0 && width==dst_geometry.width && height==dst_geometry.height);
        audit.blits.push_back({source_va,destination_va,width,height,changed,before,after});
        if(live_stream) {static thread_local uint64_t blits=0;if((++blits&127u)==1u)
          std::fprintf(stderr,"NS4_902D_GEOMETRY sx=%d sy=%d du=%d dv=%d dx=%u dy=%u w=%u h=%u fast_signed=%u\n",sx,sy,du,dv,dx,dy,width,height,unsigned(!direct && continuity));}

      }))throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",destination_va,"902D blit exige lease do destino");
    } else if(cls==0x902d && m>=0x180 && m<=0x183) {
      // NVIDIA cl902d: RENDER_SOLID_PRIM_POINT_SET_X/Y(0,1), RECTS.
      // deko3d engine_2d.def: SRCCOPY, block-linear descriptor.
      // The observed Zeta fill is a packed all-ones or zero word, not a
      // synthesized RGBA frame. Reuse the canonical GOB and journal.
      auto &fields=rectangle_fields[op.subchannel];
      const unsigned index=m-0x180;
      if(fields!=((1u<<index)-1))unsupported("902D rectangle coordinate sequence incomplete");
      state.registers[{cls,m}]=v;fields|=1u<<index;
      if(index!=3)return;
      fields=0;
      const auto get=[&](uint32_t method)->std::optional<uint32_t>{
        const auto it=state.registers.find({cls,method});
        if(it==state.registers.end())return {};
        return it->second;
      };
      const auto required=[&](uint32_t method)->uint32_t{
        const auto val=get(method);if(!val)unsupported("902D rectangle descriptor incomplete");return *val;
      };
      const auto format=required(0x80),block=required(0x82),width=required(0x86),height=required(0x87);
      const auto upper=required(0x88),lower=required(0x89),zeta=required(0xae),pixel=required(0x150);
      if(required(0x81)!=0 || required(0x83)!=1 || required(0x84)!=0 || upper>0xff ||
         (block&~0x70u) || (block>>4)>5 || required(0x160)!=4 || required(0x161)!=format ||
         required(0xab)!=3 || (format!=0xcf && format!=0xd5) || zeta>1 ||
         (zeta && (format!=0xcf || (pixel!=0 && pixel!=0xffffffffu))) ||
         get(0xa7).value_or(0)!=0 || get(0xb5).value_or(0)>1)
        unsupported("902D rectangle format, layout, or operation unsupported");
      const auto override_mode=get(0xb7).value_or(0);
      if(override_mode==2 || (override_mode==0 && get(0x9b)==0u))return;
      if(override_mode>2 || (override_mode==0 && get(0x9b).value_or(1)!=1))
        unsupported("902D conditional rendering unsupported");
      const auto geometry=DepthGeometry::make(width,height,block>>4);
      if(!geometry || !surface_may_fit(geometry->span))
        unsupported("902D rectangle geometry or surface budget");
      const auto va=(uint64_t(upper)<<32)|lower;
      if(!va || va%512)unsupported("902D rectangle destination alignment");
      const auto dst=resolve(va,geometry->span,true);
      if(zeta?!maxwell_z24s8_kind(dst.kind):(dst.kind!=0xdb && dst.kind!=0xfe))
        unsupported("902D rectangle destination kind");
      auto x0=std::max<int64_t>(0,std::bit_cast<int32_t>(required(0x180)));
      auto y0=std::max<int64_t>(0,std::bit_cast<int32_t>(required(0x181)));
      auto x1=std::min<int64_t>(width,std::bit_cast<int32_t>(required(0x182)));
      auto y1=std::min<int64_t>(height,std::bit_cast<int32_t>(required(0x183)));
      const auto clip=get(0xa4);
      if(!clip || *clip>1)unsupported("902D clip enable state absent or invalid");
      if(*clip) {
        const int64_t cx=std::bit_cast<int32_t>(required(0xa0)),cy=std::bit_cast<int32_t>(required(0xa1));
        x0=std::max(x0,cx);y0=std::max(y0,cy);
        x1=std::min(x1,cx+required(0xa2));y1=std::min(y1,cy+required(0xa3));
      }
      if(x0>=x1 || y0>=y1)return;
      // Even a CPU rectangle writes a large GPU surface. Use the same
      // transaction lease as the existing depth clear, never an unguarded fill.
      if(!replay)throw DrawGuardExpansion{dst.cpu_va,geometry->span};
      if(!guard(dst.cpu_va,geometry->span,[&]{
        std::vector<uint8_t> staged(geometry->span);
        read_staged_range(dst,staged);
        const auto before=kernels?exact_surface_hash(staged):sha256_bytes(staged);
        uint32_t changed=0;
        if(zeta) {
          // Reuse the 1M canonical Z24S8 clear: both observed packed
          // extreme values are invariant under channel interpretation.
          auto result=(kernels?native_depth_clear:stage_depth_clear)(*geometry,staged,{uint32_t(x0),uint32_t(y0),uint32_t(x1-x0),uint32_t(y1-y0)},
            pixel>>8,uint8_t(pixel),0xff);
          if(!result)unsupported("902D Zeta rectangle outside bounds");
          changed=result->changed_pixels;staged=std::move(result->bytes);
        } else if(kernels) {
          changed=native_masked_rect(staged,*geometry,uint32_t(x0),uint32_t(y0),uint32_t(x1),uint32_t(y1),0xffffffffu,pixel);
        } else {
          for(uint32_t y=uint32_t(y0);y<uint32_t(y1);++y)for(uint32_t x=uint32_t(x0);x<uint32_t(x1);++x){
            const auto offset=block_linear_offset(x*4,y,geometry->pitch,1u<<geometry->shift);
            if(get32(staged,offset)!=pixel){put32(staged,offset,pixel);++changed;}
          }
        }
        const auto after=kernels?(changed?exact_surface_hash(staged):before):sha256_bytes(staged);
        staged_words.erase(staged_words.lower_bound(dst.cpu_va),staged_words.lower_bound(dst.cpu_va+geometry->span));
        stage_surface({dst,0,geometry->span,0,std::move(staged),true});
        if(zeta) audit.depth_writes.push_back({va,dst.cpu_va,dst.map_id,geometry->span,width,height,block,changed,before,after,{},true});
        // CF is BGRA, not the canonical RGBA8 (D5) VI format; never tag it.
        else if(format==0xd5)tag_color(writes.back(),va,width,height,block,after,x0==0 && y0==0 && x1==width && y1==height);
        audit.rectangles.push_back({va,dst.map_id,width,height,format,block,pixel,changed,bool(zeta),before,after});

      }))throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",va,"902D rectangle requires surface lease");
    } else if(cls==0xb197 && m==0x586) {
      if(draw || (v&0xb2ff0000u) || (v&0xffff)>0xe)
        unsupported("BEGIN fora do perfil de primitiva");
      draw=PendingDraw{op,{}};
    } else if(cls==0xb197 && (m==0x35d || m==0x35e || m==0x5f7 || m==0x5f8)) {
      state.registers[{cls,m}]=v;
      if(m==0x35e || m==0x5f8) {
        if(!draw)unsupported("contagem sem BEGIN neste perfil");
        if(draw->count)unsupported("mais de uma contagem dentro da primitiva");
        draw->count=op;
      }
    } else if(cls==0xb197 && m==0x585) {
      if(v || !draw || !draw->count)unsupported("END sem primitiva e contagem resolvidas");
      const auto enabled=render_enabled();
      if(!enabled)unsupported("draw com predicado de memória não implementado");
      if(!*enabled){if(inventory)++inventory->disabled;draw.reset();return;}
      if(inventory) {
        // Same effective MME, shadow, binding and non-draw journal logic as
        // real planning. No call to executor, no synthetic draw or receipt.
        ++inventory->markers;
        if(inventory->seen.size()>=32)++inventory->limited;
        else try {
          const auto hi=reg(0x582),lo=reg(0x583),vs=reg(0x811),fs=reg(0x851);
          if(!hi || *hi>0xff || !lo || !vs || !fs || reg(0x800)!=0u || reg(0x850)!=0x51u ||
             (reg(0x820).value_or(0)&1) || (reg(0x830).value_or(0)&1) || (reg(0x840).value_or(0)&1))
            throw std::runtime_error("inventory shader slots");
          const uint64_t code=(uint64_t(*hi)<<32)|*lo;
          const std::array<uint64_t,2> va{code+*vs,code+*fs};
          const std::array<MaxwellConstantBuffer,2> cb{state.constant_buffers[0][1],state.constant_buffers[4][1]};
          std::array<std::vector<uint8_t>,2> sh,cbuf;
          std::array<std::string,4> hashes;
          for(size_t j=0;j<2;++j) {
            if(va[j]>=(1ull<<40) || cb[j].gpu_va<va[j]+80 || cb[j].gpu_va>va[j]+4032 || (cb[j].gpu_va-va[j])%8)
              throw std::runtime_error("inventory CBUF1 position");
            const auto off=cb[j].gpu_va-va[j],n=std::min<uint64_t>(cb[j].size,4048-off);
            if(n<16 || n%4)throw std::runtime_error("inventory CBUF1 size");
            sh[j].resize(4048);cbuf[j].resize(n);
            (void)draw_read(va[j],sh[j]);(void)draw_read(cb[j].gpu_va,cbuf[j]);
            if(((get32(sh[j],0)>>10)&15)!=(j?5u:1u) || !std::equal(cbuf[j].begin(),cbuf[j].end(),sh[j].begin()+off))
              throw std::runtime_error("inventory shader header/overlap");
            hashes[j]=sha256_bytes(sh[j]);hashes[j+2]=sha256_bytes(cbuf[j]);
          }
          if(inventory->seen.insert(hashes).second) {
            p.draw_resource_probe("inventory-vertexb",va[0],sh[0]);p.draw_resource_probe("inventory-fragment",va[1],sh[1]);
            p.draw_resource_probe("inventory-cb0-1",cb[0].gpu_va,cbuf[0]);p.draw_resource_probe("inventory-cb4-1",cb[1].gpu_va,cbuf[1]);
            std::fprintf(stderr,"MAXWELL_INVENTORY_PAIR id=%zu marker=%" PRIx64 " vs=%s fs=%s vva=%" PRIu64 " fva=%" PRIu64 " vcbva=%" PRIu64 " vcbsha=%s vcbbytes=%zu fcbva=%" PRIu64 " fcbsha=%s fcbbytes=%zu source=planner_without_draws\n",
              inventory->seen.size(),op.va+op.word*4,hashes[0].c_str(),hashes[1].c_str(),va[0],va[1],cb[0].gpu_va,hashes[2].c_str(),cbuf[0].size(),cb[1].gpu_va,hashes[3].c_str(),cbuf[1].size());
          }
          std::fprintf(stderr,"MAXWELL_INVENTORY_DRAW ordinal=%zu marker=%" PRIx64 " vs=%s fs=%s omap=%x count=%u source=planner_without_draws\n",
            inventory->markers,op.va+op.word*4,hashes[0].c_str(),hashes[1].c_str(),get32(sh[1],72),draw->count->value);
          // Raw state hints from isolated inventory, not admission evidence.
          std::fprintf(stderr,"MAXWELL_INVENTORY_RESOURCES ordinal=%zu source=planner_without_draws",inventory->markers);
          for(uint32_t r:{0x200u,0x201u,0x202u,0x203u,0x204u,0x205u,0x210u,0x211u,0x214u,0x487u,0x54eu,0x3f8u,0x3f9u,0x4bau,0x4c3u,0x4e0u,0x64fu,0x680u,0x681u,0x982u,0x48du}) {
            if(auto value=reg(r))std::fprintf(stderr," r%x=%x",r,*value);
          }
          for(unsigned stage:{0u,4u})for(unsigned slot:{1u,2u,3u,8u}) {
            const auto &b=state.constant_buffers[stage][slot];
            if(b.size)std::fprintf(stderr," cb%u.%u=%" PRIx64 ":%x",stage,slot,b.gpu_va,b.size);
          }
          std::fputc('\n',stderr);
          // Possible handle words are hints, not claims that the shader reads them.
          if(auto h=reg(0x982);h && *h<32 && reg(0x48d)==0u) {
            const auto &b=state.constant_buffers[4][*h];
            for(unsigned word:{8u,10u,12u,14u}) {
              if(b.size<word*4+4 || b.gpu_va>=(1ull<<40)-word*4)continue;
              try {
                std::array<uint8_t,4> raw{}; (void)draw_read(b.gpu_va+word*4,raw);
                const auto handle=get32(raw,0),tic=handle&0xfffff,tsc=handle>>20;
                if(!reg(0x55f) || tic>*reg(0x55f) || !reg(0x559) || tsc>*reg(0x559))continue;
                const auto th=reg(0x55d),tl=reg(0x55e),shigh=reg(0x557),sl=reg(0x558);
                if(!th||!tl||!shigh||!sl||*th>255||*shigh>255)continue;
                std::array<uint8_t,32> t{},sampler{};
                (void)draw_read(((uint64_t(*th)<<32)|*tl)+uint64_t(tic)*32,t);
                (void)draw_read(((uint64_t(*shigh)<<32)|*sl)+uint64_t(tsc)*32,sampler);
                std::fprintf(stderr,"MAXWELL_INVENTORY_TEXTURE_HINT ordinal=%zu word=%u handle=%08x tic=%u tsc=%u",inventory->markers,word,handle,tic,tsc);
                for(unsigned i=0;i<8;++i)std::fprintf(stderr," tic%u=%08x",i,get32(t,i*4));
                for(unsigned i=0;i<8;++i)std::fprintf(stderr," tsc%u=%08x",i,get32(sampler,i*4));
                std::fprintf(stderr," source=planner_without_draws\n");
              }catch(const std::runtime_error &){ /* Optional hint only. */ }
            }
          }

        }catch(const std::runtime_error &){++inventory->unresolved;}
        draw.reset();return;
      }
      if(!p.draw_executor || !guard)
        unsupported("END exige executor de shader e rasterização");
      const bool indexed=draw->count->method==0x5f8;
      const bool composed=!indexed && reg(0x64f)==0x281cu;
      const bool ui=indexed || composed;
      const auto depth_compare=maxwell_depth_compare(reg(0x4c3).value_or(0));
      const auto depth_write=reg(0x4ba);
      const auto stencil_enable=reg(0x4e0);
      const auto ui_selection=reg(0x487);
      const auto ui_blend=(ui && ui_selection)?maxwell_ui_blend(reg,(*ui_selection>>4)&7):std::nullopt;
      const bool triangle_strip=draw->begin.value==5;
      if((draw->begin.value!=4 && !triangle_strip) || !draw->count->value ||
         (triangle_strip && (ui || draw->count->value<3)) ||
         reg(0x64b)!=1u || reg(0x36b)!=0x1b02u || reg(0x36c)!=0x1b02u ||
         !depth_write || *depth_write>1 || !stencil_enable || *stencil_enable>1 || reg(0x574)!=0u ||
         reg(0x646)!=0u || reg(0x4bb)!=0u || reg(0x4d7).value_or(0)!=0 ||
         reg(0x671)!=0u || reg(0x66f).value_or(0)!=0u || (reg(0x3ee) && reg(0x3ed).value_or(0)!=0u))
        unsupported("draw fora do perfil Vulkan de triângulos RGBA8/D24S8");
      if(indexed && (!reg(0x5f7) || reg(0x5f6)!=1u || reg(0x591)!=0u ||
                     reg(0x50d).value_or(0)!=0 || draw->count->value>4096 || draw->count->value%6))
        unsupported("draw indexado fora do perfil u16, sem restart");
      if(composed && (draw->count->method!=0x35e || !reg(0x35d) || draw->count->value>64 ||
                       reg(0x35f)!=0u || !ui_blend || ui_blend->destination_one))
        unsupported("draw de composição fora do perfil de arrays");
      if(ui) {
        if(reg(0x64f)!=0x281cu || reg(0x4b3)!=0u || *depth_write!=0 || *stencil_enable || !ui_blend)
          unsupported("draw de UI fora do perfil de depth e blend efetivo");
      } else if(draw->count->method!=0x35e || !reg(0x35d) || draw->count->value>64 ||
                reg(0x35f)!=0u || reg(0x64f)!=0x181du || reg(0x4b3)!=1u || !depth_compare) {
        unsupported("draw de arrays fora do perfil Vulkan");
      }
      const auto addr=[&](uint32_t hi,uint32_t lo) {
        const auto h=reg(hi),l=reg(lo);
        if(!h || *h>0xff || !l)unsupported("VA de recurso Vulkan incompleta");
        return (uint64_t(*h)<<32)|*l;
      };
      const auto selection=reg(0x487);
      if(!selection || !maxwell_single_output(*selection,0xf) || ((*selection&15)>1 && reg(0x3eb)==0u))unsupported("CT_SELECT fora do roteamento suportado");
      // A confirmação do omap real ocorre sob a guarda após ler o shader autenticado.
      const auto rt_index=(*selection>>4)&7;
      const auto ct_write=reg(0x680+rt_index);
      const auto color_mask=ct_write?maxwell_color_write_mask(*ct_write):std::nullopt;
      if(!color_mask || reg(0x4d8+rt_index)!=uint32_t(ui || triangle_strip))
        unsupported("máscara/blend do color target selecionado divergente");
      if(triangle_strip) {
        // StateUpdater::UpdateBlendState (Ryubing, MIT): com blend
        // independente, selecione os coeficientes do RT físico roteado.
        const auto blend=0x781+8*rt_index;
        if(reg(0x4b9)!=1u || reg(blend)!=1u || reg(blend+1)!=5u || reg(blend+2)!=6u ||
           reg(blend+3)!=1u || reg(blend+4)!=5u || reg(blend+5)!=6u)
          unsupported("strip exige ADD com SRC_ALPHA e ONE_MINUS_SRC_ALPHA no RT selecionado");
      }
      const auto rt=0x200+16*((*selection>>4)&7);
      const auto va=addr(rt,rt+1);
      const auto width=reg(rt+2),height=reg(rt+3),layout=reg(rt+5);
      if(!width || !height || !layout || !*width || !*height || *width>4096 || *height>4096 ||
         reg(rt+4)!=0xd5u || reg(rt+6)!=1u || (*layout&~0x70u) || (*layout>>4)>5)
        unsupported("RT Vulkan fora do perfil RGBA8 block-linear");
      const auto bytes_for_surface=[](uint32_t w,uint32_t h,uint32_t shift) {
        const uint64_t b=8u<<shift;
        return ((uint64_t(w)*4+63)&~63ull)*((h+b-1)&~(b-1));
      };
      const auto span=bytes_for_surface(*width,*height,*layout>>4);
      if(span>0x800000)unsupported("extensão do RT Vulkan");
      if(!surface_may_fit(span))unsupported("orçamento do journal de superfícies Vulkan");
      const auto dst=resolve(va,span,true);
      if(dst.kind!=0xdb && dst.kind!=0xfe)unsupported("kind do RT Vulkan");
      GpuSpan dst2{};uint64_t va2=0,span2=0;uint32_t layout2=0;
      auto snapshot=DrawSnapshot{};
      auto &input=snapshot.input;
      input.width=*width;input.height=*height;
      input.triangle_strip=triangle_strip;
      input.color_write_mask=*color_mask;
      // NVB197_SET_BLEND_{COLOR,ALPHA}_DEST_COEFF: OGL_ONE=0x4001.
      input.additive_destination=indexed && ui_blend && ui_blend->destination_one;
      // StateUpdater::UpdateBlendState: seleciona banco global ou RT físico.
      input.color_source_one=ui && ui_blend && ui_blend->color_one;
      input.alpha_source_one=ui && ui_blend && ui_blend->alpha_one;
      if(ui_blend)input.ui_blend_factors=ui_blend->explicit_factors;
      input.depth_compare=ui?7:*depth_compare;input.depth_write=*depth_write==1;
      if(*stencil_enable) {
        const auto two_sided=reg(0x565),front_face=reg(0x647);
        if(!two_sided || *two_sided>1 || reg(0x4eb)!=0u ||
           (front_face!=0x900u && front_face!=0x901u))
          unsupported("orientação de stencil Vulkan sem estado confirmado");
        // Mesmo contrato de StateUpdater::UpdateStencilTestState no Ryubing.
        // A face traseira herda a dianteira com TWO_SIDED desativado.
        const auto face=[&](uint32_t op,uint32_t ref,uint32_t test_mask,uint32_t write_mask) {
          const auto fail=maxwell_stencil_op(reg(op).value_or(UINT32_MAX));
          const auto zfail=maxwell_stencil_op(reg(op+1).value_or(UINT32_MAX));
          const auto pass=maxwell_stencil_op(reg(op+2).value_or(UINT32_MAX));
          const auto cmp=maxwell_depth_compare(reg(op+3).value_or(UINT32_MAX));
          VulkanStencilFace result{fail.value_or(8),pass.value_or(8),zfail.value_or(8),cmp.value_or(8),
            reg(test_mask).value_or(256),reg(write_mask).value_or(256),reg(ref).value_or(256)};
          if(!result.valid())unsupported("estado de face de stencil Vulkan incompleto");
          return result;
        };
        const auto front=face(0x4e1,0x4e5,0x4e6,0x4e7);
        const auto back=*two_sided?face(0x566,0x3d5,0x3d7,0x3d6):front;
        input.stencil_test=VulkanStencilState{{front,back},front_face==0x900u};
      }
      input.first=indexed?0:*reg(0x35d);input.count=draw->count->value;
      if(!indexed && uint64_t(input.first)+input.count>64)unsupported("janela de vértices fora do orçamento");
      snapshot.owner=p.owner;snapshot.generation=p.generation;snapshot.va=va;snapshot.site=op.va+op.word*4;
      snapshot.cpu=dst.cpu_va;snapshot.map=dst.map_id;snapshot.span=uint32_t(span);snapshot.stream=audit.sha256;
      snapshot.leases.insert(snapshot.leases.end(),{va,dst.cpu_va,dst.map_id,dst.kind,span});
      snapshot.guard_cpu=dst.cpu_va;snapshot.guard_size=span;
      const auto zw=reg(0x48a),zh=reg(0x48b),zl=reg(0x3fb);
      const auto zeta_count=reg(0x54e).value_or(1);
      std::optional<DepthGeometry> zgeometry;
      uint64_t zva=0;
      uint32_t zspan=0;
      GpuSpan ztarget{};
      if(!ui) {
        const auto effective=maxwell_effective_depth(zeta_count,input.depth_compare,
            input.depth_write,bool(input.stencil_test));
        if(!effective)unsupported("seleção Zeta ou stencil sem attachment fora do perfil Vulkan");
        if(!zeta_count && (input.depth_write || input.depth_compare!=7) && (!replay || !replay->current()))
          std::fprintf(stderr,"MAXWELL_ZETA_DISABLED raw_compare=%u raw_write=%u effective_compare=%u effective_write=%u\n",
            input.depth_compare,unsigned(input.depth_write),effective->compare,unsigned(effective->write));
        input.depth_compare=effective->compare;input.depth_write=effective->write;
      }
      if(!ui && zeta_count==1) {
        if(!zw || !zh || !zl || reg(0x3fa)!=0x14u || (*zl&~0x70u) ||
           ((input.zeta_write() || input.stencil_test || input.depth_compare!=7) && reg(0x48c)!=1u))
          unsupported("attachment Z24S8 fora do perfil Vulkan");
        zgeometry=DepthGeometry::make(*zw,*zh,*zl>>4);
        if(!zgeometry || *zw<*width || *zh<*height)unsupported("geometria Z24S8 inválida");
        zva=addr(0x3f8,0x3f9);zspan=zgeometry->span;
        ztarget=resolve(zva,zspan,input.zeta_write());
        if(input.depth_write)std::fprintf(stderr,"MAXWELL_DEPTH_TARGET va=%" PRIx64 " kind=%x width=%u height=%u span=%u compare=%u\n",zva,unsigned(ztarget.kind),*zw,*zh,zspan,input.depth_compare);
        if((input.zeta_write() || input.stencil_test || input.depth_compare!=7) && !maxwell_z24s8_kind(ztarget.kind))
          unsupported("kind Z24S8 sem representação canônica suportada");
      } // No Zeta: no resolve, lease, upload or depth/stencil writeback.
      if(input.zeta_write()) {
        if(zva%512 ||
           canonical_ranges_overlap(dst.cpu_va,span,ztarget.cpu_va,zspan) ||
           !surface_may_fit(zspan))
          unsupported("backing Z24S8 não suportado para writeback");
        snapshot.guard_cpu=std::min(dst.cpu_va,ztarget.cpu_va);
        snapshot.guard_size=std::max<uint64_t>(dst.cpu_va+span,ztarget.cpu_va+zspan)-snapshot.guard_cpu;
      }
      const auto sx=reg(0x381),sy=reg(0x382),clip_x=reg(0x3fd),clip_y=reg(0x3fe);
      if(reg(0x380)!=1u || !sx || !sy || !clip_x || !clip_y)
        unsupported("scissor e clip Vulkan não resolvidos");
      const auto x0=std::max(*sx&0xffffu,*clip_x&0xffffu),y0=std::max(*sy&0xffffu,*clip_y&0xffffu);
      const auto x1=std::min({*width,*sx>>16,(*clip_x&0xffffu)+(*clip_x>>16)});
      const auto y1=std::min({*height,*sy>>16,(*clip_y&0xffffu)+(*clip_y>>16)});
      if(x0>=x1 || y0>=y1)unsupported("scissor Vulkan vazio");
      input.scissor={x0,y0,x1-x0,y1-y0};
      std::array<float,6> vp{};
      for(unsigned i=0;i<vp.size();++i) {
        const auto word=reg(0x280+i);
        if(!word)unsupported("viewport Vulkan incompleto");
        vp[i]=std::bit_cast<float>(*word);
        if(!std::isfinite(vp[i]))unsupported("viewport Vulkan não finito");
      }
      if(vp[0]<=0 || (ui?vp[1]<=0:vp[1]>=0) || vp[2]!=0.5f || vp[5]!=0.5f)
        unsupported("viewport Vulkan fora do perfil de escala e translação");
      input.viewport={vp[3]-vp[0],vp[4]-vp[1],2*vp[0],2*vp[1],0,1};
      const auto guarded_snapshot=[&]{
        const auto remember=[&](GpuSpan source,uint64_t address,size_t bytes) {
          snapshot.leases.insert(snapshot.leases.end(),{address,source.cpu_va,source.map_id,source.kind,bytes});
        };
        const auto read_into=[&](uint64_t address,std::span<uint8_t> bytes) {
          const auto source=resolve(address,bytes.size(),false);
          remember(source,address,bytes.size());
          read_staged_range(source,bytes);
        };
        const auto code=addr(0x582,0x583);
        const auto vertex_offset=reg(0x811),fragment_offset=reg(0x851);
        if(reg(0x800)!=0u || !vertex_offset || !fragment_offset || reg(0x850)!=0x51u ||
           (reg(0x820).value_or(0)&1) || (reg(0x830).value_or(0)&1) || (reg(0x840).value_or(0)&1))
          unsupported("slots de shader Vulkan fora do perfil VertexB/FS");
        const std::array<uint32_t,2> offsets{*vertex_offset,*fragment_offset};
        // Identidade é conteúdo original + layout: nunca presumir que o shader
        // do draw 8074 é o mesmo do próximo END (8086 usa VertexB/FS novos).
        uint32_t fragment_omap=0;
        const MaxwellUiShader *ui_shader=nullptr;
        std::array<std::vector<uint8_t>,2> shader_windows;
        if(ui) {
          // As seções A140 podem compartilhar VertexB com fragments diferentes.
          for(const auto *shader:ui_shaders) {
            if(shader->arrays!=composed || (shader==&indexed_atlas2_shader &&
               (shader->spirv_sha256[0].empty() || (!p.live_1y_candidate && !private_candidate))))continue;
            std::vector<uint8_t> vertex_code(shader->section_bytes[0]);
            read_into(code+offsets[0],vertex_code);
            if(sha256_bytes(vertex_code)!=shader->maxwell_sha256[0])continue;
            std::vector<uint8_t> fragment_code(shader->section_bytes[1]);
            read_into(code+offsets[1],fragment_code);
            if(sha256_bytes(fragment_code)!=shader->maxwell_sha256[1])continue;
            ui_shader=shader;
            for(size_t i=0;i<2;++i)input.shader_windows_sha256[i]=shader->maxwell_sha256[i];
            fragment_omap=get32(fragment_code,18*4);
            break;
          }
          if(!ui_shader)unsupported("par de shader sem perfil de UI");
        } else {
          for(size_t i=0;i<offsets.size();++i) {
            auto &bytes=shader_windows[i];bytes.resize(0xfd0);
            read_into(code+offsets[i],bytes);
            input.shader_windows_sha256[i]=sha256_bytes(bytes);
            if(p.draw_resource_probe && (!replay || !replay->current()))
              p.draw_resource_probe(i==0?"draw-vertexb":"draw-fragment",code+offsets[i],bytes);
            if(i==1)fragment_omap=get32(bytes,18*4);
          }
        }
        // Perfis de recursos comprovados pelo código Maxwell e reflexão SPIR-V.
        // Outros pares continuam fail-closed, não herdam bindings do 8074.
        const auto ordinal=audit.draws.size()+1;
        const auto expected_pair=[&](std::string_view v,std::string_view f) {
          return ordinal==6?is_mrt_pair(v,f):maxwell_1y_textured_ordinal(ordinal,v,f);
        };
        snapshot.raw_shader_windows=input.shader_windows_sha256;
        // Only the previously supported family and expected ordinal. Never infer
        // a profile from length or a shader prefix alone. CBUF1 dependencies are
        // checked through the same staged reads/leases as other draw resources.
        if(!ui && candidate_enabled && (reference_draws || live_stream || private_candidate) &&
           (!live_1y_scope || live_1y_sequence) &&
           !expected_pair(input.shader_windows_sha256[0],input.shader_windows_sha256[1])) {
          const Maxwell1yPairProof *match=nullptr;
          for(const auto &proof:maxwell_1y_proofs) {
            if(proof.ordinal!=ordinal || !expected_pair(proof.canonical[0],proof.canonical[1]))continue;
            bool ok=true;
            for(size_t j=0;j<2 && ok;++j) {
              const auto &stage=proof.stages[j];
              const auto binding=state.constant_buffers[j?4:0][1];
              const uint64_t start=code+offsets[j];
              if(binding.gpu_va<start || stage.prefix_bytes>shader_windows[j].size()) {ok=false;break;}
              const auto prefix=std::span(shader_windows[j]).first(stage.prefix_bytes);
              try {
                ok=maxwell_1y_stage_proof_matches(stage,binding.gpu_va-start,binding.size,sha256_bytes(prefix),[&](uint32_t off) {
                  std::array<uint8_t,4> word{};read_into(binding.gpu_va+off,word);return get32(word,0);
                });
              } catch(const Error &) {ok=false;}
            }
            if(ok) {
              if(match){match=nullptr;break;} // ambiguous certificates fail closed
              match=&proof;
            }
          }
          if(match) {
            for(size_t j=0;j<2;++j)input.shader_windows_sha256[j]=match->canonical[j];
            if(!replay || !replay->current())
              std::fprintf(stderr,"MAXWELL_1Y_CERTIFIED_PAIR ordinal=%zu raw_vs=%s raw_fs=%s effective_vs=%s effective_fs=%s\n",ordinal,
                snapshot.raw_shader_windows[0].c_str(),snapshot.raw_shader_windows[1].c_str(),
                input.shader_windows_sha256[0].c_str(),input.shader_windows_sha256[1].c_str());
          }
        }
        const auto &ids=input.shader_windows_sha256;
        const bool solid=ids[0]=="c9660d471073c4100ed36acecde53b0b1e428571222dc8475b881958fd5010e4" &&
                         ids[1]=="74aedbd71402661a680fcd0e8e97afe55e74100234585ae997e0614730969b7a";
        const auto *textured_shader=find_textured_shader(ids[0],ids[1]);
        const bool strip_shader=textured_shader==&textured_strip;
        if(input.triangle_strip!=strip_shader)unsupported("topologia diverge do perfil de shader");
        const bool unpack=textured_shader==&textured_1y_unpack;
        const bool dual=textured_shader==&textured_1y_dual;
        const bool post=textured_shader==&textured_1y_post;
        const bool prefix_sequence=live_1y_sequence;
        if(live_1y_scope)live_1y_sequence=live_1y_sequence && (ordinal==6?is_mrt_pair(ids[0],ids[1]):maxwell_1y_textured_ordinal(ordinal,ids[0],ids[1]));
        snapshot.live_1y_budget=reference_draws && live_1y_scope && live_1y_sequence;
        const bool allow_candidate=candidate_enabled && (!live_1y_scope || live_1y_sequence);
        const bool textured=textured_shader && (!textured_shader->private_candidate || allow_candidate);
        const bool mrt=allow_candidate && !ui && is_mrt_pair(ids[0],ids[1]);
        if(live_1y_scope && ((textured && textured_shader->private_candidate) || mrt))live_1y_used=true;
        const bool atlas=ui_shader!=nullptr;
        const bool dynamic_cbuf=atlas && ui_shader->dynamic_cbuf;
        const auto vertex_mask=strip_shader?0xf37u:atlas?ui_shader->active_vertex_mask:solid?7u:(textured || mrt)?0x33u:0;
        if(reg(0x448).value_or(0)&vertex_mask)
          unsupported("mask DA suprime componentes ativos do shader");
        if(!textured && !mrt && p.draw_resource_probe && (!replay || !replay->current())) {
          if(!solid && !atlas) {
            std::fprintf(stderr,"MAXWELL_FRONTIER_BEGIN vs=%s fs=%s words=%u methods=%u ordinal=%zu live_policy=%u live_scope=%u sequence=%u prefix_sequence=%u\n",
              ids[0].c_str(),ids[1].c_str(),audit.words,audit.methods,ordinal,unsigned(p.live_1y_candidate),unsigned(live_1y_scope),unsigned(live_1y_sequence),unsigned(prefix_sequence));
            for(size_t i=0;i<offsets.size();++i) {
              std::vector<uint8_t> bytes(0xfd0);
              read_into(code+offsets[i],bytes);
              p.draw_resource_probe(i==0?"draw-vertexb":"draw-fragment",code+offsets[i],bytes);
            }
          }
          // Captura diagnóstica de prefixos mapeados, não inventa CBUF1 integral.
          for(unsigned stage:{0u,4u})for(unsigned slot=0;slot<state.constant_buffers[stage].size();++slot) {
            // Para um par desconhecido, preservar os prefixos dos bindings
            // ativos no END. A reflexão determina o consumo real depois.
            if((solid || atlas) && slot!=1 && slot!=8)continue;
            const auto binding=state.constant_buffers[stage][slot];
            if(!binding.size)continue;
            const auto mapping=std::find_if(space.mappings.begin(),space.mappings.end(),[&](const auto &m){
              return binding.gpu_va>=m.address && binding.gpu_va-m.address<m.size;
            });
            if(mapping==space.mappings.end())continue;
            const auto length=std::min({uint64_t(binding.size),uint64_t(4096),uint64_t(mapping->size-(binding.gpu_va-mapping->address))})&~3ull;
            if(!length)continue;
            try {
              std::vector<uint8_t> bytes(length);
              (void)draw_read(binding.gpu_va,bytes);
              const auto label="cb-prefix-"+std::to_string(stage)+"-"+std::to_string(slot);
              p.draw_resource_probe(label,binding.gpu_va,bytes);
            }catch(const Error &) { /* Diagnóstico opcional; não fabrica dados. */ }
          }
        }
        if(!solid && !textured && !atlas && !mrt) {
          std::fprintf(stderr,"MAXWELL_SHADER_PROFILE_MISS vs=%s fs=%s va=%" PRIx64 " target=%ux%u\n",
            ids[0].c_str(),ids[1].c_str(),va,*width,*height);
          unsupported("par Maxwell sem perfil de recursos implementado");
        }
        if(mrt) {
          const auto route=maxwell_two_outputs(*selection,fragment_omap);
          if(!route || (*route)[0]!=rt_index || reg(0x3eb)==0u)unsupported("MRT SPH/CT_SELECT inválido");
          const auto idx=(*route)[1],second=0x200+16*idx;
          const auto w=reg(second+2),h=reg(second+3),l=reg(second+5),fmt=reg(second+4),mask=reg(0x680+idx);
          std::fprintf(stderr,"MAXWELL_MRT_ROUTE selection=%x omap=%x index0=%u index1=%u fmt1=%x width1=%u height1=%u layout1=%x mask1=%x\n",*selection,fragment_omap,rt_index,idx,fmt.value_or(0),w.value_or(0),h.value_or(0),l.value_or(0),mask.value_or(0));
          const auto m=mask?maxwell_color_write_mask(*mask):std::nullopt;
          if(!w || !h || !l || !fmt || *w!=*width || *h!=*height || (*l&~0x70u) || (*l>>4)>5 ||
             (*fmt!=0xd5 && *fmt!=0xde) || reg(second+6)!=1u || !m || reg(0x4d8+idx)!=0u)
            unsupported("MRT segundo attachment fora de RGBA8/RG16F, dimensões iguais, blend off");
          va2=addr(second,second+1);layout2=*l;span2=bytes_for_surface(*w,*h,*l>>4);
          if(!va2 || va2%512 || span2>0x800000 || !surface_may_fit(span2))unsupported("MRT backing/budget");
          dst2=resolve(va2,span2,true);
          if((dst2.kind!=0xdb && dst2.kind!=0xfe) || canonical_ranges_overlap(dst2.cpu_va,span2,dst.cpu_va,span) ||
             (zgeometry && canonical_ranges_overlap(dst2.cpu_va,span2,ztarget.cpu_va,zspan)))unsupported("MRT backing alias/kind");
          // In live mode the guard is the covered-range view, not a nested lock.
          if(live_1y_scope && !guard(dst2.cpu_va,span2,[]{}))
            throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",va2,"MRT attachment outside live guard");
          remember(dst2,va2,span2);input.color2_write_mask=*m;input.color2_rg16f=*fmt==0xde;
        } else {
          if((*selection&15)>1 && !maxwell_single_output(*selection,fragment_omap))
            unsupported("MRT exige saída RGBA única autenticada (SPH word 18)");
          if((*selection&15)>1 && (!replay || !replay->current()))std::fprintf(stderr,"MAXWELL_SINGLE_OUTPUT_ROUTE count=%u selection=%x omap=%x\n",*selection&15,*selection,fragment_omap);
        }
        if(solid && (reg(0x4b6)!=0x10u || reg(0x4b7)!=0x10u || reg(0x4b8)!=1u ||
                     reg(0x647)!=0x900u || reg(0x648)!=0x405u || reg(0x48c)!=1u))
          unsupported("estado de rasterização do perfil CBUF8 divergente");
        input.profile=mrt?VulkanDrawProfile::MultiTextureMrt:composed?VulkanDrawProfile::CompositedUi:atlas?VulkanDrawProfile::IndexedTextured:
          solid?VulkanDrawProfile::SolidCbuf8:VulkanDrawProfile::TexturedCbuf3;
        uint32_t vertex_end=input.first+input.count;
        if(indexed) {
          const auto address=addr(0x5f2,0x5f3)+uint64_t(*reg(0x5f7))*2;
          const auto limit=addr(0x5f4,0x5f5);
          const uint32_t bytes=input.count*2;
          if(address%4 || address>limit || bytes-1>limit-address)
            unsupported("índices u16 excedem limite ou alinhamento");
          input.indices.resize(bytes);
          read_into(address,input.indices);
          vertex_end=0;
          for(size_t i=0;i<bytes;i+=2)
            vertex_end=std::max(vertex_end,1u+uint32_t(input.indices[i])+(uint32_t(input.indices[i+1])<<8));
          if(vertex_end>4096)unsupported("janela indexada de vértices excede orçamento");
        }
        // AttributeFormatTable do Ryujinx: 0x38800000=float2,
        // 0x38400000=float3. Empacota os streams em uma única binding Vulkan,
        // preservando seus strides e as posições por location.
        struct AttributeSource {uint64_t start;uint32_t source_stride,size;uint32_t location,packed_offset;};
        std::vector<AttributeSource> sources;
        uint32_t packed_stride=0;
        for(unsigned attribute=0;attribute<16;++attribute) {
          const auto base=0x700+4*attribute;
          const auto stream=reg(base);
          // Registros de formato podem conservar valores antigos mesmo
          // quando o stream correspondente está desabilitado.
          if(!stream || !(*stream&0x1000u))continue;
          const auto format=reg(0x458+attribute);
          if(!format || !*format)unsupported("stream habilitado sem formato de atributo");
          const auto raw=*format&~0x1fu;
          const uint32_t bytes=raw==0x38800000u?8:raw==0x38400000u?12:(strip_shader && raw==0x38200000u)?16:
            (atlas && (raw==0x31e00000u || raw==0x11400000u || raw==0x29400000u))?4:0;
          if(!bytes || (*format&0x1fu)!=attribute)
            unsupported("formato de atributo Maxwell ainda não implementado");
          if((*stream&~0x1fffu)!=0 ||
             (*stream&0xfffu)<bytes || (*stream&0xfffu)>1024 ||
             reg(0x620+attribute).value_or(0)!=0 || packed_stride>1024-bytes)
            unsupported("stream/instancing de atributo Vulkan não suportado");
          sources.push_back({addr(base+1,base+2),*stream&0xfffu,bytes,attribute,packed_stride});
          input.vertex_attributes.push_back({attribute,*format,packed_stride});
          packed_stride+=bytes;
        }
        if(sources.empty())unsupported("draw sem atributos de vértice autenticados");
        input.vertex_stride=packed_stride;
        if((textured || mrt) && vertex_layout_tag(input.vertex_stride,input.vertex_attributes)!=
            (strip_shader?textured_strip_layout:textured_float2_layout))
          unsupported("layout do VertexB CBUF3 divergente");
        if(unpack && (ui || zeta_count || input.stencil_test || input.depth_write || input.depth_compare!=7))
          unsupported("candidato unpack exige arrays sem Zeta");
        if(solid && vertex_layout_tag(input.vertex_stride,input.vertex_attributes)!="s12-a0_38400000_o0")
          unsupported("layout do VertexB CBUF8 divergente");
        if(atlas && vertex_layout_tag(input.vertex_stride,input.vertex_attributes)!=ui_shader->layout)
          unsupported("layout indexado de posição/cor divergente");
        input.vertices.resize(uint64_t(vertex_end)*packed_stride);
        for(const auto &a:sources) {
          const auto limit_hi=reg(0x7c0+2*a.location),limit_lo=reg(0x7c1+2*a.location);
          for(uint32_t i=input.first;i<vertex_end;++i) {
            if(uint64_t(i)>(UINT64_MAX-a.start)/a.source_stride)
              unsupported("overflow do endereço de stream");
            const auto address=a.start+uint64_t(a.source_stride)*i;
            if(limit_hi && limit_lo) {
              const auto limit=(uint64_t(*limit_hi)<<32)|*limit_lo;
              if(address>limit || limit-address<a.size-1)unsupported("stream ultrapassa limite");
            }
            read_into(address,std::span(input.vertices).subspan(uint64_t(i)*packed_stride+a.packed_offset,a.size));
          }
        }
        const auto load_cb=[&](unsigned stage,unsigned slot,uint32_t offset,uint32_t length) {
          const auto binding=state.constant_buffers[stage][slot];
          if(offset>binding.size || length>binding.size-offset)unsupported("faixa CBUF Vulkan inválida");
          std::vector<uint8_t> cb(length);
          read_into(binding.gpu_va+offset,cb);
          return cb;
        };
        const auto tiled=[&](uint64_t address,uint32_t w,uint32_t h,uint32_t l,uint32_t texel_bytes=4) {
          GpuSubmitProfile::Interval measure{profile?&profile->detile_us:nullptr};
          if(l>5 || !w || !h || w>4096 || h>4096)unsupported("extensão/tiling de imagem Vulkan");
          const auto pitch=(w*texel_bytes+63)&~63u;
          const uint64_t rows=8u<<l;
          const auto size=uint64_t(pitch)*((h+rows-1)&~(rows-1));
          if(size>0x800000)unsupported("backing de imagem excede orçamento");
          auto source=resolve(address,size,false);
          remember(source,address,size);
          const auto *last=last_overlapping_gpu_write(writes,source.cpu_va,size);
          const std::span<const uint8_t> coherent=last?
              vi_last_complete_surface(writes,source.cpu_va,size):std::span<const uint8_t>(source.bytes);
          // Compor os efeitos parciais uma vez sobre o backing permite usar o
          // mesmo detile por setor, sem procurar o journal a cada texel.
          std::vector<uint8_t> overlay;
          if(coherent.empty()) {
            overlay.resize(size);
            read_staged_range(source,overlay);
          }
          std::vector<uint8_t> linear(uint64_t(w)*h*texel_bytes);
          const auto raw=overlay.empty()?coherent:std::span<const uint8_t>(overlay);
          const auto converted=[&]{
            if(transfer_fast){
              // Only reuse an immutable, fully covering last journal payload.
              // Base guest and mixed overlays bypass the expensive global memo.
              if(last && !coherent.empty()){
                bool hit=false;const bool ok=journal_detile.transform(last->surface_bytes,source.cpu_va-last->dst.cpu_va,size,linear,w,h,pitch,l,texel_bytes,hit);
                if(hit && profile){++profile->detile_memo_hits;profile->detile_memo_bytes+=raw.size();}return ok;
              }
              return native_detile(raw,linear,w,h,pitch,l,texel_bytes);
            }
            if(continuity){auto &memo=native_surface_memo();std::lock_guard lock(memo.mutex);bool hit=false;
              const bool ok=memo.detile.transform(raw,linear,w,h,pitch,l,texel_bytes,hit);
              if(hit && profile){++profile->detile_memo_hits;profile->detile_memo_bytes+=raw.size();}return ok;}
            return fast?native_detile(raw,linear,w,h,pitch,l,texel_bytes):maxwell_detile_texels(raw,linear,w,h,pitch,l,texel_bytes);
          }();
          if(!converted)
            unsupported("extent GOB incompatível com o recurso");
          return linear;
        };
        bool feedback_snapshot=false;
        if(solid) {
          // VS usa c[8][0x00..0x3f]; FS usa c[8][0x40..0x4f].
          // Nenhum TIC/TSC é consumido por este par. Preserve o backing original.
          input.vertex_constants=load_cb(0,8,0,0x40);
          input.fragment_constants=load_cb(4,8,0,0x50);
          if(p.draw_resource_probe && (!replay || !replay->current())) {
            p.draw_resource_probe("vertex-cbuf8",state.constant_buffers[0][8].gpu_va,input.vertex_constants);
            p.draw_resource_probe("fragment-cbuf8",state.constant_buffers[4][8].gpu_va,input.fragment_constants);
            p.draw_resource_probe("vertices-cbuf8",sources.front().start,input.vertices);
          }
        } else {
          if(dynamic_cbuf) {
            input.vertex_constants=load_cb(0,1,0,ui_shader->vertex_cb_size);
            const auto cb2_size=state.constant_buffers[0][2].size;
            const bool bound=ui_shader==&indexed_atlas2_shader
              ? atlas2_indexed_range(input.vertex_constants,cb2_size,input.vertices,input.indices)
              : atlas_dynamic_range(input.vertex_constants,cb2_size,ui_shader->vertex_cb_size/4);
            if(!bound)
              unsupported("faixa dinâmica CBUF2 do VertexB excede binding");
            input.vertex_constants2=load_cb(0,2,0,cb2_size);
          } else if(composed) {
            const auto size=state.constant_buffers[0][2].size;
            if(!ui_array_cb2_range(*ui_shader,input.vertices,input.first,input.count,size))
              unsupported("faixa dinâmica CBUF2 de composição excede binding");
            input.vertex_constants2=load_cb(0,2,0,size);
            if(ui_shader->fragment_cb_size)
              input.fragment_constants=load_cb(4,2,0,ui_shader->fragment_cb_size);
          } else if(atlas) {
            input.vertex_constants2=load_cb(0,2,0,ui_shader->vertex_cb2_span);
          } else if(mrt) {
            input.vertex_constants=load_cb(0,3,0,mrt_vertex_bytes);
            input.fragment_constants=load_cb(4,1,0,mrt_fragment_bytes);
          } else if(post) {
            input.vertex_constants=load_cb(0,3,0,post_vertex_bytes);
            input.fragment_constants=load_cb(4,1,0,post_fragment1_bytes);
            // Capture V9 secondary storage; for this exact profile it is FS CBUF3 (binding 22).
            input.vertex_constants2=load_cb(4,3,0,post_fragment3_bytes);
          } else {
            input.vertex_constants=load_cb(0,3,0,textured_shader->vertex_bytes);
            if(textured_shader->fragment_bytes)input.fragment_constants=load_cb(4,3,0,textured_shader->fragment_bytes);
            if(unpack || dual || strip_shader) {
              // Acessos estáticos CBUF3 até +68. Divisor UV vem dos dois floats de +64/+68.
              for(unsigned i:{64u,68u}) {const auto f=std::bit_cast<float>(get32(input.vertex_constants,i));
                if(!std::isfinite(f) || f==0)unsupported("divisor UV unpack inválido");}
            }
          }
          const auto handle_slot=reg(0x982);
          if(!handle_slot || *handle_slot>=32 || (composed && *handle_slot!=2) || reg(0x48d)!=uint32_t(atlas))
            unsupported("seletor de textura ou sampler Vulkan");
          // Decode all MRT slots before any texel materialization, with the
          // same staged bytes and leases used by the later upload.
          std::array<std::optional<MaxwellMrtSampleDescriptor>,4> mrt_descriptors{};
          const std::span<const uint32_t> sample_words=mrt?std::span<const uint32_t>(mrt_texture_words):dual?std::span<const uint32_t>(dual_texture_words):post?std::span<const uint32_t>(post_texture_words):std::span<const uint32_t>{};
          if(!sample_words.empty()) {
            bool valid=true;
            for(size_t slot=0;slot<sample_words.size();++slot) {
              const auto handle=get32(load_cb(4,*handle_slot,sample_words[slot]*4,4),0);
              const auto tic_id=handle&0xfffff,tsc_id=handle>>20;
              if(!reg(0x55f) || tic_id>*reg(0x55f) || !reg(0x559) || tsc_id>*reg(0x559))unsupported("MRT descriptor index");
              std::array<uint8_t,32> tic{},tsc{};
              read_into(addr(0x55d,0x55e)+uint64_t(tic_id)*32,tic);read_into(addr(0x557,0x558)+uint64_t(tsc_id)*32,tsc);
              std::array<uint32_t,8> tw{},sw{};
              for(unsigned i=0;i<8;++i){tw[i]=get32(tic,4*i);sw[i]=get32(tsc,4*i);}
              mrt_descriptors[slot]=maxwell_mrt_sample_descriptor(tw,sw);
              if(detail || !mrt_descriptors[slot]) {
                std::fprintf(stderr,"MAXWELL_MRT_TEXTURE binding=%zu word=%u handle=%08x tic=%u tsc=%u",128+slot,sample_words[slot],handle,tic_id,tsc_id);
                for(unsigned i=0;i<8;++i)std::fprintf(stderr," tic%u=%08x",i,get32(tic,i*4));
                for(unsigned i=0;i<8;++i)std::fprintf(stderr," tsc%u=%08x",i,get32(tsc,i*4));
                std::fputc('\n',stderr);
              }
              if(!mrt_descriptors[slot]) {
                valid=false;
                std::fprintf(stderr,"MAXWELL_MRT_DESCRIPTOR_MISS binding=%zu tic=%u tsc=%u\n",128+slot,tic_id,tsc_id);
              } else {
                const auto &d=*mrt_descriptors[slot];
                if(detail)std::fprintf(stderr,"MAXWELL_MRT_DESCRIPTOR_PASS binding=%zu va=%" PRIx64 " width=%u height=%u pitch=%u shift=%u span=%" PRIu64 "\n",128+slot,d.address,d.width,d.height,d.pitch,d.shift,d.span);
              }
            }
            if(!valid)unsupported("MRT descriptor 2D fora do contrato suportado");
          }
          const auto load_texture=[&](uint32_t word_offset,uint32_t &texture_width,
                                        uint32_t &texture_height,std::vector<uint8_t> &texture,VulkanTextureView &view) {
            const auto handle=get32(load_cb(4,*handle_slot,word_offset*4,4),0);
            // Ryubing StateUpdater::UpdateSamplerPoolState e TextureBindingsManager.
            // ViaHeaderIndex compartilha índice e limite com o pool TIC.
            const auto tic_id=handle&0xfffff,tsc_id=atlas?tic_id:handle>>20;
            const auto sampler_limit=reg(atlas?0x55f:0x559);
            if(!reg(0x55f) || tic_id>*reg(0x55f) || !sampler_limit || tsc_id>*sampler_limit)
              unsupported("ID TIC/TSC excede pool");
            std::array<uint8_t,32> tic{},tsc{};
            read_into(addr(0x55d,0x55e)+uint64_t(tic_id)*32,tic);
            read_into(addr(0x557,0x558)+uint64_t(tsc_id)*32,tsc);
            const auto t0=get32(tic,0),t1=get32(tic,4),t2=get32(tic,8),t3=get32(tic,12),t4=get32(tic,16);
            const bool rgba8=t0==0x58d24908u;
            auto texture_view=maxwell_sampled_texture_view(t0);
            const auto tsc0=get32(tsc,0),tsc1=get32(tsc,4);
            if(unpack && (!replay || !replay->current())) {
              std::fprintf(stderr,"MAXWELL_UNPACK_BIND tic=%u tsc=%u handle=%08x tic0=%08x tic1=%08x tic2=%08x tic3=%08x tic4=%08x tic5=%08x tic7=%08x tsc0=%08x tsc1=%08x tsc2=%08x\n",tic_id,tsc_id,handle,t0,t1,t2,t3,t4,get32(tic,20),get32(tic,28),tsc0,tsc1,get32(tsc,8));
              if(p.draw_resource_probe){p.draw_resource_probe("unpack-tic",addr(0x55d,0x55e)+uint64_t(tic_id)*32,tic);p.draw_resource_probe("unpack-tsc",addr(0x557,0x558)+uint64_t(tsc_id)*32,tsc);}
            }
            if(!texture_view ||
               !maxwell_single_mip_filters(tsc1,texture_view->view) ||
               ((t2>>21)&7)!=3 || t3>>28 || ((t4>>22)&0x1f)!=2 || (get32(tic,28)&0xff) ||
               (atlas?(tsc0!=0x26012 || (tsc1&~0xf3u)!=0x300u || get32(tsc,8)!=0xf00000):
                  (!maxwell_2d_clamp_sampler(tsc0,mrt || dual || post) || (tsc1&0x0c)))) {
              std::fprintf(stderr,"MAXWELL_TEXTURE_PROFILE_MISS tic=%u tsc=%u tic0=%08x tic2=%08x tic3=%08x tic4=%08x tsc0=%08x tsc1=%08x tsc2=%08x\n",
                tic_id,tsc_id,t0,t2,t3,t4,get32(tsc,0),get32(tsc,4),get32(tsc,8));
              unsupported("TIC/TSC fora do perfil de formato, mip único e clamp");
            }
            view=texture_view->view;
            const bool r32=view.format==VulkanTextureFormat::R32Float || view.format==VulkanTextureFormat::R32Uint;
            if((view.format==VulkanTextureFormat::R8 && !atlas) ||
               (r32 && !unpack && !mrt && !dual && !post) || (!mrt && !dual && !post && view.format==VulkanTextureFormat::Rg16Float) ||
               ((mrt || dual || post) && view.format==VulkanTextureFormat::R32Uint) || ((unpack || mrt || dual || post) && ((get32(tic,20)&0xbfff0000u)!=0x80000000u ||
                (view.format==VulkanTextureFormat::R32Uint && ((!view.nearest_min || !view.nearest_mag) ||
                 (view.components[0]!=VulkanTextureComponent::Identity && view.components[0]!=VulkanTextureComponent::Red))))))
              unsupported("unpack exige textura normalizada e filtro/canal inteiro válido");
            const auto block_bytes=texture_view->block_bytes;
            const auto aspect=texture_view->aspect;
            if(aspect!=MaxwellSampleAspect::Color && ((!unpack && !mrt && !dual && !post) ||
                tsc0!=0x26012 || tsc1!=0x351 || get32(tsc,8)!=0xf00000 ||
                !view.nearest_min || !view.nearest_mag))
              unsupported("aspecto Z24S8 exige sampler nearest clamp sem comparação");
            const auto texel_bytes=view.texel_bytes();
            texture_width=(t4&0xffff)+1;texture_height=(get32(tic,20)&0xffff)+1;
            const auto texture_va=(uint64_t(t2&0xffff)<<32)|t1;
            const auto tw=texture_width,th=texture_height,tile=(t3>>3)&7;
            if(tile>5 || tw>4096 || th>4096 || uint64_t(tw)*th>0x200000)
              unsupported("extensão/tiling da textura Vulkan");
            const auto rows=block_bytes?(th+3)/4:th;
            const auto pitch=((block_bytes?((tw+3)/4)*block_bytes:tw*texel_bytes)+63)&~63u;
            unsigned gob_height=1u<<tile;
            if(atlas || block_bytes || texel_bytes==2 || !rgba8 || unpack || mrt || dual || post) {
              if(t3&0x1dc7u || (get32(tic,20)&0xbfff0000u)!=0x80000000u)
                unsupported("TIC fora de textura 2D normalizada com uma camada");
              // Ryubing SizeCalculator: reduz em linhas do formato, inclusive blocos BC.
              while(gob_height>1 && rows<=4*gob_height)gob_height/=2;
            }
            const uint64_t texture_span=uint64_t(pitch)*((rows+8*gob_height-1)&~(8*gob_height-1));
            if(texture_span>0x800000)unsupported("backing de textura excede orçamento");
            if(mrt || dual || post) {
              const auto it=std::find(sample_words.begin(),sample_words.end(),word_offset);
              if(it==sample_words.end())unsupported("MRT binding sem slot autenticado");
              const auto &d=*mrt_descriptors[size_t(it-sample_words.begin())];
              if(d.address!=texture_va || d.width!=tw || d.height!=th || d.span!=texture_span ||
                 d.pitch!=pitch || (1u<<d.shift)!=gob_height || d.texture.view!=view ||
                 d.texture.aspect!=aspect || d.texture.block_bytes!=block_bytes)
                unsupported("MRT descriptor preflight/upload divergente");
            }
            const auto texture_source=resolve(texture_va,texture_span,false);
            if(aspect!=MaxwellSampleAspect::Color && !maxwell_z24s8_kind(texture_source.kind)) {
              std::fprintf(stderr,"MAXWELL_Z24_SAMPLE_KIND_MISS va=%" PRIx64 " kind=%02x\n",texture_va,unsigned(texture_source.kind));
              unsupported("kind da textura Z24S8 sem representação canônica suportada");
            }
            const bool color_alias=canonical_ranges_overlap(texture_source.cpu_va,texture_span,dst.cpu_va,span);
            // A private candidate may consume the pre-draw journal version of
            // the very same RGBA8 image. Vulkan uploads sampled and attachment
            // images separately; no live feedback or guest mutation is implied.
            const bool feedback=color_alias && private_feedback_snapshot(allow_candidate && dual && word_offset==8,
              texture_source.cpu_va,dst.cpu_va,texture_span,span,tw,th,*width,*height,std::countr_zero(gob_height),*layout>>4,
              rgba8 && aspect==MaxwellSampleAspect::Color && texture_source.kind==dst.kind);
            if((color_alias && !feedback) ||
               (mrt && canonical_ranges_overlap(texture_source.cpu_va,texture_span,dst2.cpu_va,span2)) ||
               (input.zeta_write() && canonical_ranges_overlap(texture_source.cpu_va,texture_span,ztarget.cpu_va,zspan)))
              unsupported("RT e textura sobrepostos");
            if(feedback){feedback_snapshot=true;std::fprintf(stderr,"MAXWELL_%s_FEEDBACK_SNAPSHOT va=%" PRIx64 " bytes=%" PRIu64 " binding=128 guest_commit=0\n",backing?"PRIVATE":"LIVE_PREPARED",texture_va,texture_span);}
            if(block_bytes) {
              remember(texture_source,texture_va,texture_span);
              const bool bulk_bc=fast && !(texture_source.cpu_va&3u) && std::all_of(staged_surfaces.begin(),staged_surfaces.end(),[&](size_t i){
                const auto &surface=writes[i];
                return !canonical_ranges_overlap(texture_source.cpu_va,texture_span,surface.dst.cpu_va,surface.surface_bytes.size()) ||
                  (!(surface.dst.cpu_va&3u) && !(surface.surface_bytes.size()&3u));
              });
              if(bulk_bc) {
                std::vector<uint8_t> raw(texture_span);
                read_staged_range(texture_source,raw);
                texture=native_bc_texture(raw,tw,th,pitch,gob_height,block_bytes);
              } else {
              texture.resize(uint64_t(tw)*th*4);
              for(uint32_t y=0;y<rows;++y)for(uint32_t x=0;x<(tw+3)/4;++x) {
                const auto offset=block_linear_offset(x*block_bytes,y,pitch,gob_height);
                std::array<uint8_t,16> block{};
                for(unsigned i=0;i<block_bytes;i+=4)put32(block,i,staged_value(texture_source,offset+i));
                const auto pixels=block_bytes==8?decode_bc_color_block(std::span(block).first<8>(),false):decode_bc3_block(block);
                const auto count=std::min(4u,tw-x*4)*4;
                for(uint32_t row=0;row<std::min(4u,th-y*4);++row)
                  std::copy_n(pixels.data()+row*16,count,texture.data()+(uint64_t(y*4+row)*tw+x*4)*4);
              }
              }
              if(detail && (!replay || !replay->current()))
                std::fprintf(stderr,"MAXWELL_BC%u_BIND tic=%u tsc=%u va=%" PRIx64 " map=%u span=%" PRIu64 " rgba_sha256=%s\n",
                  block_bytes==8?1u:3u,tic_id,tsc_id,texture_va,texture_source.map_id,texture_span,sha256_bytes(texture).c_str());
            } else {
              texture=tiled(texture_va,tw,th,std::countr_zero(gob_height),texel_bytes);
              if(aspect!=MaxwellSampleAspect::Color) {
                // tiled() lê a versão coerente do journal, inclusive aliases e
                // writes parciais. A conversão afeta apenas a cópia de upload.
                const bool log_aspect=detail && (!replay || !replay->current());
                const auto raw_hash=log_aspect?sha256_bytes(texture):std::string{};
                if(!(kernels?native_sample_aspect(texture,aspect):maxwell_materialize_sample_aspect(texture,aspect)))unsupported("aspecto Z24S8 inválido");
                if(log_aspect)
                  std::fprintf(stderr,"MAXWELL_Z24_SAMPLE aspect=%s va=%" PRIx64 " kind=%02x map=%u width=%u height=%u span=%" PRIu64 " raw_sha256=%s sample_sha256=%s\n",
                    aspect==MaxwellSampleAspect::Z24Depth?"depth":"stencil",texture_va,unsigned(texture_source.kind),texture_source.map_id,tw,th,texture_span,raw_hash.c_str(),sha256_bytes(texture).c_str());
              }
            }
          };
          load_texture(mrt?mrt_texture_words[0]:atlas?ui_shader->texture_words[0]:8,input.texture_width,input.texture_height,input.texture,input.texture_views[0]);
          if(mrt) {
            load_texture(mrt_texture_words[1],input.texture2_width,input.texture2_height,input.texture2,input.texture_views[1]);
            for(size_t i=0;i<input.extra_textures.size();++i){auto &t=input.extra_textures[i];load_texture(mrt_texture_words[i+2],t.width,t.height,t.bytes,t.view);}
          } else if(dual)
            load_texture(dual_texture_words[1],input.texture2_width,input.texture2_height,input.texture2,input.texture_views[1]);
          else if(composed && ui_shader->texture_words[1])
            load_texture(ui_shader->texture_words[1],input.texture2_width,input.texture2_height,input.texture2,input.texture_views[1]);
        }
        input.color=tiled(va,*width,*height,*layout>>4);
        if(feedback_snapshot) {
          if(input.texture!=input.color)unsupported("feedback snapshot e attachment divergentes");
          if(detail)std::fprintf(stderr,"MAXWELL_PRIVATE_DUAL_COLOR_EQUAL sha256=%s\n",sha256_bytes(input.color).c_str());
        }
        if(mrt)input.color2=tiled(va2,*width,*height,layout2>>4);
        if(zgeometry) {
          input.depth_width=*zw;input.depth_height=*zh;
          input.depth=tiled(zva,*zw,*zh,*zl>>4);
          input.stencil.resize(input.depth.size()/4);
          if(kernels)native_unpack_zeta(input.depth,input.stencil);
          else for(size_t i=0;i<input.stencil.size();++i) {
            const auto packed=get32(input.depth,i*4);
            input.stencil[i]=uint8_t(packed);
            put32(input.depth,i*4,packed>>8);
          }
        }
      };
      // A guarda do replay é uma view da exclusão externa: não readquire
      // ProcessSynchronization::mutex. Expande a região antes de ler outro RT.
      if(!guard(snapshot.guard_cpu,snapshot.guard_size,guarded_snapshot))
        throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",va,"workers não estacionados no snapshot");
      std::optional<VulkanDrawOutput> private_output;
      const VulkanDrawOutput *result=nullptr;
      if(private_stream) {
        // O executor recebe cópias privadas. O chamador live revalida a
        // memória original antes de publicar o journal.
        private_output=private_stream->run(snapshot);
        result=&*private_output;
      } else {
        const auto *retired=replay?replay->current():nullptr;
        if(!retired)throw DrawPending{std::move(snapshot)};
        if(!(snapshot==retired->snapshot) || retired->output.color.size()!=input.color.size() || retired->output.color2.size()!=input.color2.size())
          throw Error("NVDRV_DRAW_STALE","nvdrv",va,"snapshot ou readback alterado antes do commit");
        result=&retired->output;
      }
      std::optional<DepthReadback> depth_result;
      std::string depth_before,depth_after;
      if(input.zeta_write()) {
        std::vector<uint8_t> zstaged(zspan);
        read_staged_range(ztarget,zstaged);
        const auto depth_readback=kernels?native_verified_zeta_readback:(fast?native_depth_readback:stage_depth_readback);
        depth_result=depth_readback(*zgeometry,zstaged,input.depth,input.stencil,
              result->depth,result->stencil,input.scissor,input.depth_write,
              input.stencil_test?input.stencil_test->write_mask():0);
        if(!depth_result)throw Error("NVDRV_DRAW_READBACK","nvdrv",zva,"readback Z24S8 inválido ou stencil/scissor alterados");
        depth_before=exact_surface_hash(zstaged);
        depth_after=depth_result->bytes==zstaged?depth_before:exact_surface_hash(depth_result->bytes);
      } else if(!result->depth.empty() || !result->stencil.empty())
        throw Error("NVDRV_DRAW_READBACK","nvdrv",zva,"readback de depth sem escrita autorizada");
      if(!private_stream)replay->advance();
      // O draw REAL já terminou. Se o último produtor do journal cobre exatamente
      // o attachment e o readback é integralmente idêntico, compartilhe seu payload.
      // Nenhum resultado GPU é memorizado/omitido. Nenhum ponteiro guest é retido.
      MaxwellSurfacePayload unchanged_payload;
      const auto unchanged_geometry=schedule_fast?DepthGeometry::make(*width,*height,*layout>>4):std::nullopt;
      if(unchanged_geometry && unchanged_geometry->span==span && input.color.size()==size_t(*width)*(*height)*4 &&
         x0<=x1 && y0<=y1 && x1<=*width && y1<=*height && input.color==result->color){
        if(const auto *last=last_overlapping_gpu_write(writes,dst.cpu_va,span);
           last && last->dst.cpu_va==dst.cpu_va && last->width==span && last->surface_bytes.size()==span)
          unchanged_payload=last->surface_bytes;
      }
      std::vector<uint8_t> staged;
      if(unchanged_payload.empty()){staged.resize(span);read_staged_range(dst,staged);}
      const auto before=color_hash(unchanged_payload.empty()?std::span<const uint8_t>(staged):unchanged_payload.view(),vi_exact_journal_digest(writes,dst.cpu_va,uint32_t(span)));
      uint32_t changed=0;
      const auto pitch=(*width*4+63)&~63u;
      const size_t row_bytes=size_t(*width)*4;
      if(unchanged_payload.empty()) {
        GpuSubmitProfile::Interval measure{profile?&profile->retile_us:nullptr};
        if(kernels) {
          const auto g=DepthGeometry::make(*width,*height,*layout>>4);
          const auto count=g?native_color_readback(staged,input.color,result->color,*g,{x0,y0,x1,y1},input.color_write_mask,false):std::nullopt;
          if(!count)throw Error("NVDRV_DRAW_READBACK","nvdrv",va,"readback color inválido: scissor ou máscara");
          changed=*count;
        } else for(uint32_t y=0;y<*height;++y) {
          const size_t row=size_t(y)*row_bytes;
          // A linha inteira é comparada, incluindo pixels fora do scissor.
          if(std::memcmp(input.color.data()+row,result->color.data()+row,row_bytes)==0)continue;
          for(uint32_t x=0;x<*width;++x) {
            const size_t linear=row+size_t(x)*4;
            const auto old_pixel=get32(input.color,linear);
            const auto new_pixel=get32(result->color,linear);
            if(old_pixel==new_pixel)continue;
            if(x<x0 || y<y0 || x>=x1 || y>=y1)
              throw Error("NVDRV_DRAW_READBACK","nvdrv",va,"LOAD não preservou pixel fora do scissor");
            for(unsigned b=0;b<4;++b)if(uint8_t(old_pixel>>(b*8))!=uint8_t(new_pixel>>(b*8))) {
              if(!(input.color_write_mask&(1u<<b)))
                throw Error("NVDRV_DRAW_READBACK","nvdrv",va,"readback alterou canal sem permissão de escrita");
              ++changed;
            }
            put32(staged,block_linear_offset(x*4,y,pitch,1u<<(*layout>>4)),new_pixel);
          }
        }
      }
      const auto after=unchanged_payload.empty()?color_hash(staged,changed?std::string_view{}:std::string_view(before)):before;
      audit.draws.push_back({va,dst.cpu_va,dst.map_id,uint32_t(span),*width,*height,*layout,
                             changed,result->samples,result->precise,before,after});
      staged_words.erase(staged_words.lower_bound(dst.cpu_va),staged_words.lower_bound(dst.cpu_va+span));
      stage_surface({dst,0,uint32_t(span),0,unchanged_payload.empty()?MaxwellSurfacePayload(std::move(staged)):unchanged_payload,true});
      tag_color(writes.back(),va,*width,*height,*layout,audit.draws.back().after_hash,true);

      if(!input.color2.empty()) {
        if(!candidate_enabled || result->color2.size()!=input.color2.size())
          throw Error("NVDRV_DRAW_READBACK","nvdrv",va2,"MRT readback outside admitted candidate");
        std::vector<uint8_t> second(span2);read_staged_range(dst2,second);
        const auto second_before=exact_surface_hash(second);uint32_t second_changed=0;
        if(kernels) {
          const auto g=DepthGeometry::make(*width,*height,layout2>>4);
          const auto count=g?native_color_readback(second,input.color2,result->color2,*g,{x0,y0,x1,y1},input.color2_write_mask,input.color2_rg16f):std::nullopt;
          if(!count)throw Error("NVDRV_DRAW_READBACK","nvdrv",va2,"MRT readback inválido: scissor ou máscara");
          second_changed=*count;
        } else for(uint32_t y=0;y<*height;++y) {
          const size_t row=size_t(y)*row_bytes;
          if(std::memcmp(input.color2.data()+row,result->color2.data()+row,row_bytes)==0)continue;
          for(uint32_t x=0;x<*width;++x) {
            const size_t off=(uint64_t(y)*(*width)+x)*4;
            const auto old=get32(input.color2,off),value=get32(result->color2,off);
            if(old==value)continue;
            if(x<x0 || y<y0 || x>=x1 || y>=y1)throw Error("NVDRV_DRAW_READBACK","nvdrv",va2,"MRT pixel outside scissor");
            for(unsigned b=0;b<4;++b)if(uint8_t(old>>(8*b))!=uint8_t(value>>(8*b))) {
              if(!(input.color2_write_mask&(1u<<(input.color2_rg16f?b/2:b))))throw Error("NVDRV_DRAW_READBACK","nvdrv",va2,"MRT masked channel");
              ++second_changed;
            }
            put32(second,block_linear_offset(x*4,y,pitch,1u<<(layout2>>4)),value);
          }
        }
        const auto second_after=second_changed?exact_surface_hash(second):second_before;
        staged_words.erase(staged_words.lower_bound(dst2.cpu_va),staged_words.lower_bound(dst2.cpu_va+span2));
        stage_surface({dst2,0,uint32_t(span2),0,std::move(second),true});
        if(input.color2_rg16f)writes.back().non_rgba_color=true;
        else tag_color(writes.back(),va2,*width,*height,layout2,second_after,true);
        std::fprintf(stderr,"MAXWELL_PRIVATE_MRT_RECEIPT ordinal=%zu va=%" PRIx64 " before=%s after=%s changed=%u rg16f=%u\n",audit.draws.size(),va2,second_before.c_str(),second_after.c_str(),second_changed,unsigned(input.color2_rg16f));
      }
      if(depth_result) {
        const auto changed_depth=depth_result->changed_pixels;
        staged_words.erase(staged_words.lower_bound(ztarget.cpu_va),staged_words.lower_bound(ztarget.cpu_va+zspan));
        stage_surface({ztarget,0,zspan,0,std::move(depth_result->bytes),true});

        audit.depth_writes.push_back({zva,ztarget.cpu_va,ztarget.map_id,zspan,*zw,*zh,*zl,
                                     changed_depth,depth_before,depth_after});
      }
      if(backing && !live_stream && std::getenv("NS4_PRIVATE_REPLAY_COMPARE")) {
        // Digest já comprovado pelo journal; nenhum byte privado é exportado.
        std::fprintf(stderr,"MAXWELL_PRIVATE_DRAW_RECEIPT ordinal=%zu va=%" PRIx64
          " color_before=%s color_after=%s depth_before=%s depth_after=%s changed=%u samples=%" PRIu64 " precise=%u\n",
          audit.draws.size(),va,before.c_str(),after.c_str(),depth_before.empty()?"-":depth_before.c_str(),
          depth_after.empty()?"-":depth_after.c_str(),changed,result->samples,unsigned(result->precise));
      }
      draw.reset();
    } else if(cls==0xb197 && m==0x674) {
      // clear_surface do switch2pc (MIT): MRT selecionado, scissor e máscara.
      // Cor e Z24S8 compartilham o journal; MSAA e camadas adicionais
      // continuam fora deste perfil.
      // NVB197_CLEAR_SURFACE: máscara vazia desliga Z, stencil e RGBA.
      if(!(v&0x3fu) && !(v&0xfc000000u))return;
      const auto enabled=render_enabled();
      if(!enabled)unsupported("clear com predicado de memória não implementado");
      if(!*enabled)return;
      const auto control=reg(0x43e);
      if((v&~0x3ffu) || !(v&0x3f) || !control || (*control&~0x101u) || reg(0x574)!=0u)
        unsupported("clear fora do perfil de attachments 1x, camada zero");
      std::optional<GpuSpan> depth_clear_target;
      if(v&3) {
        const auto hi=reg(0x3f8),lo=reg(0x3f9),width=reg(0x48a),height=reg(0x48b),layout=reg(0x3fb);
        if(!hi || *hi>0xff || !lo || !width || !height || !layout || (*layout&~0x70u) ||
           reg(0x3fa)!=0x14u || !maxwell_single_zeta_layer(reg(0x48c).value_or(0),reg(0x5e7).value_or(0)) || reg(0x54e)!=1u)
          unsupported("descritor Z24S8 do clear inválido");
        const auto geometry=DepthGeometry::make(*width,*height,*layout>>4);
        if(!geometry || !surface_may_fit(geometry->span))
          unsupported("geometria/orçamento Z24S8 do clear");
        const auto va=(uint64_t(*hi)<<32)|*lo;
        if(!va || va%512)unsupported("ZT do clear desalinhado");
        const auto target=resolve(va,geometry->span,true);
        if(!maxwell_z24s8_kind(target.kind))unsupported("kind Z24S8 do clear");
        depth_clear_target=target;
        const auto clip_x=reg(0x3fd),clip_y=reg(0x3fe);
        if(!clip_x || !clip_y)unsupported("clip Z24S8 do clear ausente");
        auto x0=*clip_x&0xffffu,y0=*clip_y&0xffffu;
        auto x1=std::min(*width,x0+(*clip_x>>16)),y1=std::min(*height,y0+(*clip_y>>16));
        if(*control&0x100) {
          const auto enabled=reg(0x380);
          if(!enabled || *enabled>1)unsupported("Scissor0 do clear Z24S8 ausente");
          if(*enabled) {
            const auto sx=reg(0x381),sy=reg(0x382);
            if(!sx || !sy)unsupported("limites Scissor0 do clear Z24S8 ausentes");
            x0=std::max(x0,*sx&0xffffu);x1=std::min(x1,*sx>>16);
            y0=std::max(y0,*sy&0xffffu);y1=std::min(y1,*sy>>16);
          }
        }
        std::optional<uint32_t> depth;
        if(v&1) {
          const auto raw=reg(0x364);
          if(!raw || !(depth=quantize_z24(std::bit_cast<float>(*raw))))
            unsupported("valor Z do clear inválido");
        }
        uint8_t stencil=0,mask=0;
        if(v&2) {
          const auto raw=reg(0x368),write_mask=reg(0x4e7);
          if(!raw || (*control&1 && (!write_mask || *write_mask>0xff)))
            unsupported("valor/máscara stencil do clear ausente");
          stencil=uint8_t(*raw);mask=*control&1?uint8_t(*write_mask):uint8_t(0xff);
        }
        if(x0<x1 && y0<y1 && (depth || mask)) {
          // CPU clear also needs a lease through final commit; no Vulkan
          // submission is required for this explicit original method.
          if(!replay)throw DrawGuardExpansion{target.cpu_va,geometry->span};
          if(!guard(target.cpu_va,geometry->span,[&]{
            std::vector<uint8_t> staged(geometry->span);
            read_staged_range(target,staged);
            auto result=(kernels?native_depth_clear:stage_depth_clear)(*geometry,staged,{x0,y0,x1-x0,y1-y0},depth,stencil,mask);
            if(!result)unsupported("clear Z24S8 fora dos limites");
            const auto before=exact_surface_hash(staged);
            const auto after=result->changed_pixels?exact_surface_hash(result->bytes):before;
            audit.depth_writes.push_back({va,target.cpu_va,target.map_id,geometry->span,*width,*height,*layout,
                result->changed_pixels,before,after,{},true});
            staged_words.erase(staged_words.lower_bound(target.cpu_va),staged_words.lower_bound(target.cpu_va+geometry->span));
            stage_surface({target,0,geometry->span,0,std::move(result->bytes),true});

          }))throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",va,"clear Z24S8 exige exclusão");
        }
      }
      if(!(v&0x3c))return;
      const auto selection=reg(0x487);
      const auto mrt=(v>>6)&15;
      if(!selection || mrt>=8 || mrt>=(*selection&15) || (mrt && reg(0x3eb)==0u))
        unsupported("MRT do clear fora do conjunto de color targets");
      const auto target=0x200+16*((*selection>>(4+3*mrt))&7);
      const auto hi=reg(target),lo=reg(target+1),width=reg(target+2),height=reg(target+3);
      const auto layout=reg(target+5),layers=reg(target+6),stride=reg(target+7);
      const auto format=reg(target+4).value_or(0);
      const bool half_rg=format==0xde; // NVB197 RF16_GF16, R nos 16 bits baixos.
      if(!hi || *hi>0xff || !lo || !width || !*width || *width>4096 ||
         !height || !*height || *height>4096 || (format!=0xd5 && !half_rg) ||
         !layout || (*layout&~0x70u) || (*layout>>4)>5 || layers!=1u || !stride)
        unsupported("descritor de cor do clear fora do perfil block-linear");
      const auto pitch=(*width*4+63)&~63u;
      const auto block_height=1u<<(*layout>>4);
      const auto tile_height=8*block_height;
      const auto span=uint64_t(pitch)*((*height+tile_height-1)&~(tile_height-1));
      if(span>0x800000 || (*stride && uint64_t(*stride)*4<span) || !surface_may_fit(span))
        unsupported("extensão ou orçamento do clear excedido");
      const auto va=(uint64_t(*hi)<<32)|*lo;
      if(!va || va%512)unsupported("color target do clear desalinhado");
      auto dst=resolve(va,span,true);
      if(depth_clear_target && canonical_ranges_overlap(dst.cpu_va,span,depth_clear_target->cpu_va,depth_clear_target->bytes.size()))
        unsupported("clear combinado com backing de cor e Z24S8 sobreposto");
      if(replay && !guard(dst.cpu_va,span,[]{}))
        throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",va,"clear de cor exige exclusão no replay");
      // GM20B usa a tabela de kinds GM200: DB tem view sem compressão FE.
      // Todos os produtores deste executor mantêm bytes sem tags de compressão.
      if(dst.kind!=0xfe && dst.kind!=0xdb)
        unsupported("kind do clear sem equivalente block-linear de 32 bits");
      const auto clip_x=reg(0x3fd),clip_y=reg(0x3fe);
      if(!clip_x || !clip_y)unsupported("limites de superfície do clear ausentes");
      auto x0=*clip_x&0xffffu,y0=*clip_y&0xffffu;
      auto x1=std::min(*width,x0+(*clip_x>>16)),y1=std::min(*height,y0+(*clip_y>>16));
      if(*control&0x100) {
        const auto enabled=reg(0x380);
        if(!enabled || *enabled>1)unsupported("estado Scissor0 do clear ausente");
        if(*enabled) {
          const auto sx=reg(0x381),sy=reg(0x382);
          if(!sx || !sy)unsupported("limites Scissor0 do clear ausentes");
          x0=std::max(x0,*sx&0xffffu);x1=std::min(x1,*sx>>16);
          y0=std::max(y0,*sy&0xffffu);y1=std::min(y1,*sy>>16);
        }
      }
      uint32_t color=0,mask=0;
      const unsigned channels=(v>>2)&(half_rg?3u:15u);
      for(unsigned c=0;c<(half_rg?2u:4u);++c) {
        if(half_rg && !(channels&(1u<<c)))continue;
        const auto raw=reg(0x360+c);
        if(!raw)unsupported("valor de cor de clear ausente");
        if(half_rg) {
          const auto half=maxwell_exact_half(*raw);
          if(!half)unsupported("clear RG16F requer arredondamento float16");
          color|=uint32_t(*half)<<(16*c);
          mask|=0xffffu<<(16*c);
        } else {
          const auto f=std::bit_cast<float>(*raw);
          const auto byte=!(f>0.0f)?0u:f>=1.0f?255u:uint32_t(f*255.0f+0.5f);
          color|=byte<<(8*c);
          if(channels&(1u<<c))mask|=0xffu<<(8*c);
        }
      }
      if(!mask || x0>=x1 || y0>=y1)return;
      std::vector<uint8_t> staged(dst.bytes.begin(),dst.bytes.end());
      if(surface_journal.used() || !staged_words.empty())
        read_staged_range(dst,staged);
      const auto before=color_hash(staged,vi_exact_journal_digest(writes,dst.cpu_va,uint32_t(span)));
      uint32_t changed=0;
      const auto clear_bits=color&mask;
      // Quatro pixels consecutivos são contíguos no setor GOB de 16 bytes.
      // Começar e terminar no recorte mantém scissor, máscara e padding.
      if(kernels) {
        const auto g=DepthGeometry::make(*width,*height,*layout>>4);
        if(!g || g->pitch!=pitch || g->span!=span)unsupported("geometria de clear incompatível");
        changed=native_masked_rect(staged,*g,x0,y0,x1,y1,mask,clear_bits);
      } else for(uint32_t y=y0;y<y1;++y)for(uint32_t x=x0;x<x1;) {
        const auto sector_pixels=std::min(x1-x,4-(x&3));
        auto offset=block_linear_offset(x*4,y,pitch,block_height);
        for(uint32_t i=0;i<sector_pixels;++i,offset+=4) {
          const auto old=get32(staged,offset),pixel=(old&~mask)|clear_bits;
          if(old==pixel)continue;
          ++changed;
          put32(staged,offset,pixel);
        }
        x+=sector_pixels;
      }
      audit.color_clears.push_back({va,dst.cpu_va,dst.map_id,format,dst.kind,*layout,*width,*height,
                                   uint32_t(span),color,channels,changed,
                                   uint32_t(block_linear_offset(x0*4,y0,pitch,block_height)),
                                   {x0,y0,x1,y1},before,color_hash(staged,changed?std::string_view{}:std::string_view(before))});
      staged_words.erase(staged_words.lower_bound(dst.cpu_va),staged_words.lower_bound(dst.cpu_va+span));
      // Clear parcial continua válido no mesmo lote (como desde 11AB).
      // Só promove prova persistente se integral ou se prolonga produtor exato.
      const auto *previous=last_overlapping_gpu_write(writes,dst.cpu_va,span);
      const auto map=std::find_if(nvmap.maps.begin(),nvmap.maps.end(),[&](const auto &m){return m.id==dst.map_id;});
      const bool inherited=previous && previous->persist_color_proof && map!=nvmap.maps.end() &&
        journal_color_matches(*previous,va,dst.cpu_va,map->backing,dst.map_id,uint32_t(span),*width,*height,*layout,dst.kind);
      stage_surface({dst,0,uint32_t(span),0,std::move(staged)});
      if(half_rg)writes.back().non_rgba_color=true;
      else
        tag_color(writes.back(),va,*width,*height,*layout,audit.color_clears.back().expected_hash,
                  inherited || (mask==0xffffffffu && x0==0 && y0==0 && x1==*width && y1==*height));

    } else if(cls==0xb197 && m==0xb8) {
      // deko3d Queue::decompressSurface seleciona o attachment temporário.
      // Esta view é canônica e sem tags em todo o executor CPU. O clear
      // anterior mantém esse contrato também fora do scissor.
      const auto hi=reg(0x200),lo=reg(0x201),width=reg(0x202),height=reg(0x203);
      if(v!=0 || shadow_mode!=2 || !hi || *hi>0xff || !lo || !width || !height ||
         reg(0x204)!=0xd5 || reg(0x574)!=0)
        unsupported("DECOMPRESS_SURFACE fora do perfil de cor sem tags");
      const auto va=(uint64_t(*hi)<<32)|*lo;
      const auto layout=reg(0x205);
      const auto span=layout?canonical_color_span(*width,*height,*layout):std::nullopt;
      if(!span || !va || va%512)unsupported("DECOMPRESS_SURFACE geometria inválida");
      const auto surface=resolve(va,*span,true);
      const auto map=std::find_if(nvmap.maps.begin(),nvmap.maps.end(),[&](const auto &obj){return obj.id==surface.map_id;});
      if(map==nvmap.maps.end())unsupported("DECOMPRESS_SURFACE NVMap ausente");
      // deko3d Queue::decompressSurface: o produtor pode estar neste lote
      // ou ter sido aposentado antes. O modelo canônico não tem tags físicas.
      // P5R nvn_frames.cpp: consumidores respeitam write-backs em ordem.
      const auto *last=last_overlapping_gpu_write(writes,surface.cpu_va,*span);
      if(last) {
        if(!journal_color_matches(*last,va,surface.cpu_va,map->backing,map->id,*span,*width,*height,*layout,surface.kind)) {
          std::fprintf(stderr,"MAXWELL_DECOMPRESS_CONFLICT va=%" PRIx64 " cpu=%" PRIx64 " map=%u span=%u last_cpu=%" PRIx64 " last_span=%u last_map=%u typed=%u last_va=%" PRIx64 "\n",
            va,surface.cpu_va,map->id,*span,last->dst.cpu_va,last->width,last->dst.map_id,unsigned(bool(last->color_proof)),last->color_proof?last->color_proof->gpu_va:uint64_t(0));
          unsupported("DECOMPRESS_SURFACE último efeito sobreposto não é produtor RGBA8 exato");
        }
        // O snapshot privado já inclui os efeitos anteriores. Não reler
        // o backing ainda não publicado como se fosse o resultado do draw.
        if(guard && !guard(surface.cpu_va,*span,[]{}))
          throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",va,"view local fora da guarda de replay");
        audit.local_decompressions.push_back(*last->color_proof);
      } else {
        const auto proof=std::find_if(map->canonical_colors.begin(),map->canonical_colors.end(),[&](const auto &view){
          return view.map_id==map->id && canonical_color_matches(view,va,surface.cpu_va,map->backing,*span,*width,*height,*layout,surface.kind);
        });
        if(proof==map->canonical_colors.end() || !vi_color_digest_valid(proof->sha256))
          unsupported("DECOMPRESS_SURFACE sem prova histórica canônica para esta view");
        bool digest_matches=false;
        const auto verify=[&]{digest_matches=sha256_bytes({surface.bytes.begin(),surface.bytes.end()})==proof->sha256;};
        if(guard) {
          if(!guard(surface.cpu_va,*span,verify))
            throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",va,"verificação da view histórica exige exclusão dos workers");
        } else verify();
        if(!digest_matches)unsupported("DECOMPRESS_SURFACE hash do backing histórico divergente");
        audit.historical_decompressions.push_back(*proof);
      }
      ++state.flush_epoch;
      audit.uncompressed_surfaces.push_back(va);
    } else if(cls==0xb197 && m==0x4b2) {
      const auto region=reg(0x564),location=reg(0x1f8),hi=reg(0x3f8),lo=reg(0x3f9);
      const auto format=reg(0x3fa),layout=reg(0x3fb),pitch=reg(0x3fc);
      if(v!=0x19 || !region || *region>=0x3f || !location || !(*location>>16) ||
         !hi || *hi>0xff || !lo || format!=0x14 || layout!=0x40 || !pitch || !*pitch || !zcull_va)
        unsupported("configuração CLEAR_ZCULL_REGION fora do perfil conservador");
      const auto depth_va=(uint64_t(*hi)<<32)|*lo;
      if(!depth_va || depth_va%4096 || zcull_va%256)
        unsupported("alinhamento do alvo ZT ou storage ZCull");
      const auto metadata=resolve(zcull_va,zcull_separate_buffer_size,true);
      const auto depth=resolve(depth_va,uint64_t(*pitch)*4,true);
      if(metadata.kind!=0 || metadata.map_id==depth.map_id ||
         (depth.cpu_va<metadata.cpu_va+metadata.bytes.size() && metadata.cpu_va<depth.cpu_va+depth.bytes.size()))
        unsupported("storage ZCull separado exige backing linear próprio");
      // O attachment e os bytes proprietários de ZCull ficam fora do journal.
      const MaxwellZCullRegion conservative{zcull_va,depth_va,metadata.map_id,depth.map_id,*location,v};
      state.conservative_zcull.insert_or_assign(*region,conservative);
      audit.zcull_invalidations.emplace_back(*region,conservative);
    } else if(cls==0xb197 && (m==0x519 || m==0x540)) {
      // Conservative 11AB model: exact depth, no physical hierarchy.
      // Only a validated virtual receipt, never invented metadata bytes.
      const auto hi=reg(0x1fa),lo=reg(0x1fb),end_hi=reg(0x1fc),end_lo=reg(0x1fd);
      if(v || !hi || !lo || !end_hi || !end_lo || *hi>0xff || *end_hi>0xff)
        unsupported("storage ZCull sem endereço/limite válido");
      const uint64_t va=(uint64_t(*hi)<<32)|*lo,end=(uint64_t(*end_hi)<<32)|*end_lo;
      if(!va || end<=va || va%256 || end%256 || end-va>0x800000)
        unsupported("storage ZCull fora do perfil virtual");
      const auto storage=resolve(va,end-va,true);
      if(storage.kind!=0)unsupported("storage ZCull requer backing linear");
      const auto disjoint=[&](uint32_t h,uint32_t l,uint64_t size){
        const auto a=reg(h),b=reg(l);
        if(!a || !b || !size || *a>0xff)return;
        const auto address=(uint64_t(*a)<<32)|*b;
        if(!address)return;
        if(canonical_ranges_overlap(va,end-va,address,size))unsupported("storage ZCull sobrepõe alvo ativo");
        const auto target=resolve(address,1,false);
        if(canonical_ranges_overlap(storage.cpu_va,end-va,target.cpu_va,size))unsupported("storage ZCull backing sobreposto");
      };
      if(reg(0x3fa).value_or(0)==0x14) {
        const auto g=DepthGeometry::make(reg(0x48a).value_or(0),reg(0x48b).value_or(0),reg(0x3fb).value_or(0)>>4);
        if(g)disjoint(0x3f8,0x3f9,g->span);
      }
      for(uint32_t t=0x200;t<0x280;t+=16)if(reg(t+4).value_or(0)) {
        const auto g=DepthGeometry::make(reg(t+2).value_or(0),reg(t+3).value_or(0),reg(t+5).value_or(0)>>4);
        if(g)disjoint(t,t+1,g->span);
      }
      for(const auto &w:writes)if(canonical_ranges_overlap(storage.cpu_va,end-va,w.dst.cpu_va,w.width))
        unsupported("storage ZCull sobrepõe escrita do lote");
      const MaxwellZCullStorage receipt{va,end-va,storage.cpu_va,storage.map_id};
      if(m==0x519) {
        state.virtual_zcull_store=receipt;
        audit.virtual_zcull_stores.push_back(receipt);
      } else {
        const auto &saved=state.virtual_zcull_store;
        if(!saved || saved->va!=receipt.va || saved->size!=receipt.size ||
           saved->cpu!=receipt.cpu || saved->map!=receipt.map)
          unsupported("LOAD_ZCULL sem STORE virtual no mesmo intervalo e backing");
        // A hierarquia restaurada permanece desativada. O teste exato
        // carrega o attachment Z24S8 quando o pipeline realmente o usa.
        state.conservative_zcull.clear();
        audit.virtual_zcull_loads.push_back(receipt);
      }
    } else if(cls==0xb197 && m==0x656) {
      if(v)unsupported("INVALIDATE_ZCULL campos reservados");
      state.conservative_zcull.clear();++state.flush_epoch;++audit.virtual_zcull_invalidations;
    } else if(cls==0xb197 && m==0x54c) {
      if(v!=2)unsupported("CLEAR_REPORT_VALUE sem contador implementado");
      ++state.zcull_stats_epoch;++audit.virtual_zcull_stats_resets;
    } else if(gpu_state_register(cls,m)) {
      // Observed neutral window offsets, inclusive clip type and disabled clip ID.
      // Non-neutral values need an actual consumer, including shadow replay.
      if(cls==0xb197 && maxwell_startup_state_register(m) && !maxwell_startup_state_valid(m,v))
        unsupported("estado de rasterização fora do perfil startup");
      if(cls==0xb197 && m==0x3eb && v>1)unsupported("CT_MRT_ENABLE reserved bits");
      // O banco global e o shadow preservam os fatores até o END.
      // O consumidor valida o modo de blend efetivo antes de desenhar.
      if(cls==0xb197 && m>=0x4d7 && m<=0x4df && v>1)
        unsupported("campos reservados no controle ROP/blend");
      if(cls==0xb197 && ((m==0x591 && v>1) || ((m==0x5f2 || m==0x5f4) && v>0xff) ||
                         (m==0x5f6 && v>2)))
        unsupported("estado de indexação fora da ABI Maxwell");
      if(cls==0xb197 && (m==0x36b || m==0x36c) && (v<0x1b00 || v>0x1b02))
        unsupported("polygon mode outside Maxwell enum");
      // SET_POLY_OFFSET_POINT / LINE. O perfil atual rasteriza só FILL.
      if(cls==0xb197 && (m==0x370 || m==0x371) && v>1)
        unsupported("polygon offset enable reserved bits");
      if(cls==0xb197 && ((m==0x651 && v>2) || (m==0x554 && v>0xff) || (m==0x556 && v>4)))
        unsupported("render-enable reserved fields");
      if(cls==0xb197 && m==0x482 && v)unsupported("sparse Zeta not implemented");
      if(cls==0x902d && (((m==0xa4 || m==0xae || m==0xa7 || m==0xb5) && v>1) ||
          (m==0xab && v>6) || (m==0xba && v>6) || (m==0xb7 && v>2) || (m==0x9b && v>4)))
        unsupported("902D state reserved bits");
      if(cls==0xb197 && (m==0x37e || m==0x37f || m==0x653 || m==0x65f) && v)
        unsupported("window offset/clip ID fora do perfil neutro");
      if(cls==0xb197 && m>=0x700 && m<0x740 && !(m&3) && (v&~0x1fffu))
        unsupported("stride/enable de vertex stream com campos reservados");
      if(cls==0xb197 && m==0xd9 && v>0xff)
        unsupported("campos reservados no limite de primitivas por subtile");
      if((m==0x5aa && v!=0x30003) || (m==0x5e5 && v!=0x20002))unsupported("versao Maxwell fora do perfil");
      if(m==0x4cc)++state.sampler_epoch;
      if(m==0x4cd)++state.texture_epoch;
      state.registers[{cls,m}]=v;
      if(falcon_idle && cls==0xb197 && m>=falcon_status && m<=falcon_mask) {
        falcon_idle=m==falcon_status+falcon_argument_count;
        ++falcon_argument_count;
      }
    } else unsupported("efeito Maxwell sem executor");
  };
  uint64_t mme_budget=1000000;
  for(size_t i=0;i<methods.size();++i) {
    const auto &op=methods[i];
    if(inline_bulk && (op.subchannel!=inline_channel || op.method!=0x6d))
      throw Error("NVDRV_INLINE_DMA","nvdrv",inline_va,"upload contíguo interrompido");
    if(op.method<0xe00 || op.method>=0xf00 || state.classes[op.subchannel]!=0xb197) {
      apply(op);
      continue;
    }
    const auto slot=(op.method-0xe00)>>1;
    if(op.method&1)throw Error("NVDRV_MME_PROGRAM","nvdrv",op.va+op.word*4,"parâmetro MME sem chamada");
    std::vector<uint32_t> params{op.value};
    while(i+1<methods.size() && methods[i+1].method==op.method+1 && methods[i+1].subchannel==op.subchannel)
      params.push_back(methods[++i].value);
    active_macro=slot;
    falcon_idle=false;
    falcon_argument_count=0;
    // Preserve MME expansion context across failures without executing a
    // guessed continuation. Fixed ring, no per-instruction heap allocation.
    struct MmeTrace {uint32_t pc,method,value;char kind;};
    std::array<MmeTrace,64> trace{};
    size_t trace_count=0;
    const auto trace_op=[&](uint32_t pc,uint32_t method,uint32_t value,char kind){
      trace[trace_count++%trace.size()]={pc,method,value,kind};
    };
    try {run_gpu_macro(state,slot,params,mme_budget,[&](uint32_t method,uint32_t value,uint32_t pc){
      trace_op(pc,method,value,'W');
      if(method>=0xe00)throw Error("NVDRV_MME_PROGRAM","nvdrv",method,"macro gerou uma chamada aninhada");
      if(!pending_falcon)active_pc=pc;
      auto emitted=op;emitted.method=method;emitted.value=value;apply(emitted);
    },[&](uint32_t method,uint32_t pc){
      if(pending_falcon && method==falcon_status)
        falcon_blocked(*pending_falcon,"operação GR sem produtor de status",pc);
      if(method>=0x1000)throw Error("NVDRV_MME_READ","nvdrv",method,"leitura fora dos registradores");
      active_pc=pc;
      // Ryujinx ThreedClass::RenderEnableCondition lê zero. O valor
      // utilizado no raster vem do latch privado, inclusive no shadow.
      if(method==0x556){trace_op(pc,method,0,'Z');return uint32_t(0);}
      auto value=reg(method);
      // deko3d names D00..D07 firmware arguments and D08..D17 scratch.
      // switch2pc models initial scratch as zero; leave D00..D03 mailbox
      // and all actual Falcon status paths subject to explicit evidence.
      if(!value && method>=0xd04 && method<=0xd17){trace_op(pc,method,0,'Z');return uint32_t(0);}
      if(!value){trace_op(pc,method,0,'?');throw Error("NVDRV_MME_READ","nvdrv",method,"valor Maxwell sem estado conhecido");}
      trace_op(pc,method,*value,state.registers.contains({0xb197,method})?'R':'D');
      return *value;
    });} catch(const Error &e) {
      // Same error code and rollback; append bounded actual macro evidence.
      std::ostringstream detail;
      detail<<e.what()<<" mme_slot="<<std::dec<<slot<<std::hex
            <<" mme_entry="<<(state.mme_start.contains(slot)?state.mme_start.at(slot):UINT32_MAX)<<" call_va="<<op.va+op.word*4
            <<" call_packet="<<op.packet<<" call_method="<<op.method
            <<" shadow_mode="<<reg(0x49).value_or(0)<<" params=";
      for(size_t j=0;j<std::min<size_t>(params.size(),32);++j)detail<<params[j]<<',';
      detail<<" params_count="<<std::dec<<params.size()<<" trace_count="<<trace_count<<" mme_trace="<<std::hex;
      for(size_t j=trace_count>trace.size()?trace_count-trace.size():0;j<trace_count;++j) {
        const auto &t=trace[j%trace.size()];detail<<t.kind<<':'<<t.pc<<':'<<t.method<<':'<<t.value<<',';
      }
      detail<<" batch_sha256="<<audit.sha256;
      throw Error(e.code,e.module,e.offset,detail.str(),e.symbol,e.relocation_type);
    }
    if(pending_falcon)falcon_blocked(*pending_falcon,"macro terminou com operação GR pendente");
    active_macro.reset();
    active_pc.reset();
  }
  if(std::any_of(rectangle_fields.begin(),rectangle_fields.end(),[](unsigned mask){return mask!=0;}))
    throw Error("NVDRV_PUSHBUFFER_BACKEND","nvdrv",0,"902D rectangle incomplete at end of batch");
  if(inline_left)throw Error("NVDRV_INLINE_DMA","nvdrv",inline_va,"upload incompleto no fim do lote");
  if(!inline_ranges.empty()) {
    const auto first=inline_ranges.front();
    throw DrawGuardExpansion{first.address,first.size,std::move(inline_ranges)};
  }
  for(const auto &draw:pending_draws)
    if(draw)throw Error("NVDRV_PUSHBUFFER_BACKEND","nvdrv",draw->begin.va+draw->begin.word*4,
                        "lote termina com primitiva sem END");
  for(const auto &z:audit.virtual_zcull_stores)
    for(const auto &w:writes)if(canonical_ranges_overlap(z.cpu,z.size,w.dst.cpu_va,w.width))
      throw Error("NVDRV_PUSHBUFFER_BACKEND","nvdrv",z.va,"STORE_ZCULL storage sobrepõe escrita no journal final");
  // A prova final é da última escrita sobreposta, inclusive clear posterior.
  // Um digest só pode ser reutilizado para os mesmos bytes do journal.
  std::map<std::pair<uint64_t,uint32_t>,std::string> final_color_hashes;
  for(auto &draw:audit.draws) {
    const auto surface=resolve(draw.gpu_va,draw.span,false);
    if(surface.map_id!=draw.map_id || surface.cpu_va!=draw.cpu_va ||
       (surface.kind!=0xdb && surface.kind!=0xfe))
      throw Error("NVDRV_DRAW_STALE","nvdrv",draw.gpu_va,"view de cor mudou antes da conclusão do journal");
    if(const auto *last=last_overlapping_gpu_write(writes,draw.cpu_va,draw.span);last && last->non_rgba_color)
      continue;
    auto [hash,fresh]=final_color_hashes.try_emplace({draw.cpu_va,draw.span});
    if(fresh) {
      if(const auto final_view=vi_last_complete_surface(writes,draw.cpu_va,draw.span);!final_view.empty()) {
        hash->second=color_hash(final_view,vi_exact_journal_digest(writes,draw.cpu_va,draw.span));
      } else {
        std::vector<uint8_t> canonical(draw.span);
        read_staged_range(surface,canonical);
        hash->second=color_hash(canonical);
      }
    }
    draw.canonical_final_hash=hash->second;
  }
  std::map<std::pair<uint64_t,uint32_t>,std::string> final_depth_hashes;
  for(auto &z:audit.depth_writes) {
    const auto surface=resolve(z.gpu_va,z.span,false);
    if(surface.cpu_va!=z.cpu_va || surface.map_id!=z.map_id || !maxwell_z24s8_kind(surface.kind))
      throw Error("NVDRV_DRAW_STALE","nvdrv",z.gpu_va,"view Z24S8 alterada antes da conclusão do journal");
    auto [hash,fresh]=final_depth_hashes.try_emplace({z.cpu_va,z.span});
    if(fresh) {
      if(const auto final_view=vi_last_complete_surface(writes,z.cpu_va,z.span);!final_view.empty()) {
        hash->second=exact_surface_hash(final_view);
      } else {
        std::vector<uint8_t> canonical(z.span);
        read_staged_range(surface,canonical);
        hash->second=exact_surface_hash(canonical);
      }
    }
    z.canonical_final_hash=hash->second;
  }
  if(replay)for(const auto &write:writes)if(!write.surface_bytes.empty()) {
    if(!guard(write.dst.cpu_va,write.width,[]{}))
      throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",write.dst.cpu_va,"surface fora da guarda final do replay");
  }
  if((live_1y_used || (live_1y_scope && replay && replay->bytes()>DrawReplayBatch::max_bytes)) &&
     (!live_1y_sequence || (live_stream?(audit.draws.size()!=12 && audit.draws.size()!=13):
                                      audit.draws.size()!=reference_draws)))
    throw Error("NVDRV_DRAW_STALE","nvdrv",0,"1Y live sequence or count changed");
  audit.live_1y_candidate_used=live_1y_used;
  ++state.batches;
  return writes;
}
// Mesmo princípio de P5R/P4G apply_write_backs/retire_oldest (MIT):
// publicar apenas efeitos de um lote concluído, em ordem. O candidato next
// pertence à mesma transação; falha posterior descarta também os metadados.
void update_canonical_colors(NvDeviceRecord &candidate,GuestGpuCompletion &audit,
                             const std::vector<GpuWrite> &writes,uint64_t output,uint64_t output_size) {
  for(auto &map:candidate.maps) {
    std::erase_if(map.canonical_colors,[&](const auto &view){
      return canonical_ranges_overlap(view.cpu_va,view.span,output,output_size) ||
             last_overlapping_gpu_write(writes,view.cpu_va,view.span)!=nullptr;
    });
  }
  // Só o último produtor tipado exato sobrevive ao lote. Nem mesmo um
  // digest igual autoriza atravessar uma escrita posterior sem proveniência.
  for(const auto &write:writes) {
    if(!write.persist_color_proof || !write.color_proof)continue;
    const auto map=std::find_if(candidate.maps.begin(),candidate.maps.end(),[&](const auto &obj){return obj.id==write.color_proof->map_id;});
    if(map==candidate.maps.end())continue;
    auto view=final_journal_color(writes,write,map->backing,map->size,audit.fence_id,audit.fence_after,output,output_size);
    if(!view)continue;
    audit.committed_color_views.push_back(*view);
    remember_canonical_color(map->canonical_colors,std::move(*view));
  }
}
// Layout e perfil GM20B adaptados de switch2pc::write_characteristics (MIT),
// conferidos com o registro Switch-1 documentado em Switchbrew NV services.
constexpr uint64_t gpu_small_base=0x4000000,gpu_big_base=0x400000000,gpu_end=0x10000000000;
constexpr size_t nvmap_descriptor_limit=4096,gpu_mapping_limit=8192;
// first-fit por alinhamento (switch2pc::va_alloc, MIT), dentro da AS do processo.
uint64_t first_gpu_va(const NvDeviceRecord &as,uint64_t size,uint64_t align,uint64_t base) {
  auto address=(base+align-1)&~(align-1);
  std::vector<NvVaReservation> occupied=as.reservations;
  for(const auto &map:as.mappings)occupied.push_back({map.address,map.occupied_size()});
  std::sort(occupied.begin(),occupied.end(),[](const auto &a,const auto &b){return a.address<b.address;});
  for(const auto &entry:occupied) {
    if(entry.address>=address && size<=entry.address-address)break;
    if(entry.address+entry.size>address)address=(entry.address+entry.size+align-1)&~(align-1);
  }
  return address;
}
void gm20b_characteristics(std::span<uint8_t> out) {
  constexpr std::array<uint32_t,40> words{
    0x120,0xb,0xa1,1, 0x40000,0,0,0, 2,0x20,0x20000,0x20000,
    0x1b,0x30000,1,0x503, 0x503,0x80,0x28,0, 0x55,0,0x902d,0xb197,
    0xb1c0,0xb06f,0xa140,0xb0b5, 1,0,2,1, 0,1,0x21d70,0, 0x30326d67,0x62,0,0};
  for(size_t j=0;j<words.size();++j)put32(out,j*4,words[j]);
}

// Os lotes de UI carregam atlas junto dos comandos. A captura ainda
// obedece ao teto de bytes canônicos do formato NS4GPUB2.
constexpr uint32_t max_rejected_capture_words=0x20000;

bool capture_gpu_batch(const ProcessSessions &p,const NvDeviceRecord &space,const NvDeviceRecord &nvmap,
                       const NvDeviceRecord &channel,std::span<uint8_t> entries,const GuestGpuCompletion &audit,
                       uint32_t explicit_increments,uint32_t driver_increments,const StorageCommitRangesGuard *guard,bool rejected=false) {
  static const uint64_t requested_words=[] {
    const char *text=std::getenv("NS4_GPU_BATCH_CAPTURE_WORDS");
    if(!text)return uint64_t(0);
    char *end=nullptr;
    const auto value=std::strtoull(text,&end,10);
    return uint64_t(end!=text && !*end && value<=0x80000?value:0);
  }();
  // Chamado sob o mutex do processo, com a mesma exclusão do replay vivo
  // para copiar os bytes. O envio do arquivo ocorre depois de liberar peers.
  static std::atomic<bool> captured=false;
  const char *family_opt=std::getenv("NS4_GPU_BATCH_CAPTURE_1Y_FAMILY");
  // Diagnostic selection is independent of experimental shader admission.
  // A small UI batch can fail before the 1Y family is reached.
  const bool rejected_mode=family_opt && std::string_view(family_opt)=="1" && p.live_1y_candidate;
  const bool eligible_rejection=rejected_mode && audit.words && audit.words<=max_rejected_capture_words &&
      audit.methods && audit.methods<=audit.words;
  if((rejected?!eligible_rejection:(rejected_mode || !requested_words || requested_words!=audit.words)) || captured ||
     !guard || !*guard || !p.draw_resource_probe)return true;
  try {
    MaxwellBatchCapture snapshot{};
    snapshot.fd=audit.fd;snapshot.fence_id=audit.fence_id;snapshot.fence=audit.fence_before;
    snapshot.explicit_increments=explicit_increments;snapshot.driver_increments=driver_increments;
    snapshot.zcull_va=channel.zcull_va;snapshot.stream_sha256=audit.sha256;
    snapshot.space.mappings=space.mappings;snapshot.nvmap.maps=nvmap.maps;
    snapshot.channel=channel.maxwell;
    // O descritor pertence ao pedido atual; a cópia não sobrevive ao callback.
    std::vector<uint8_t> entry_copy(entries.begin(),entries.end());
    snapshot.entries=entry_copy;
    std::vector<HostRetryRange> candidates;
    for(const auto &binding:space.mappings) {
      const auto map=std::find_if(nvmap.maps.begin(),nvmap.maps.end(),[&](const auto &item){return item.id==binding.map_id;});
      if(map!=nvmap.maps.end() && map->backing && binding.size && binding.offset<=map->size &&
         binding.size<=map->size-binding.offset)
        candidates.push_back({map->backing+binding.offset,binding.size});
    }
    std::sort(candidates.begin(),candidates.end(),[](const auto &a,const auto &b){return a.address<b.address;});
    std::vector<HostRetryRange> canonical;
    for(const auto &item:candidates) {
      if(!canonical.empty() && item.address<canonical.back().address+canonical.back().size) {
        auto &last=canonical.back();
        last.size=std::max(last.size,item.address+item.size-last.address);
      } else canonical.push_back(item);
    }
    // Priorizar os objetos pequenos: programas, descritores e comandos.
    // O arquivo mantém o mapa inteiro, mesmo quando o orçamento omite bytes.
    std::stable_sort(canonical.begin(),canonical.end(),[](const auto &a,const auto &b){return a.size<b.size;});
    size_t total=0;
    std::vector<HostRetryRange> covered;
    for(const auto &item:canonical) {
      if(item.size>maxwell_batch_backing_limit-total)continue;
      try {
        auto bytes=nv_memory(p,{item.address,item.size,0},false);
        bool writable=true;
        try {(void)nv_memory(p,{item.address,item.size,0},true);}
        catch(const Error &){writable=false;}
        snapshot.ranges.push_back({item.address,writable,bytes});
        covered.push_back(item);
        total+=item.size;
      } catch(const Error &) { /* Um backing inacessível permanece ausente. */ }
    }
    std::sort(snapshot.ranges.begin(),snapshot.ranges.end(),[](const auto &a,const auto &b){return a.cpu<b.cpu;});
    std::vector<uint8_t> copy;
    if(covered.empty()) {
      std::fprintf(stderr,"MAXWELL_BATCH_CAPTURE_SKIPPED reason=no-accessible-backing words=%u\n",audit.words);
      return true;
    }
    if(!(*guard)(covered,[&]{
      const auto priority=prioritize_maxwell_batch_capture(snapshot,p.draw_executor);
      copy=encode_maxwell_batch_capture(snapshot);
      std::fprintf(stderr,"MAXWELL_CAPTURE_PRIORITY frontier=%s pages=%zu virtual_bytes=%zu\n",
        priority.frontier.c_str(),priority.pages,total);
    }))return false;
    if(captured.exchange(true))return true;
    p.draw_resource_probe("kickoff-batch",audit.words,copy);
    std::fprintf(stderr,"MAXWELL_BATCH_CAPTURE words=%u bytes=%zu ranges=%zu omitted=%zu stream=%s\n",
      audit.words,copy.size(),covered.size(),canonical.size()-covered.size(),audit.sha256.c_str());
  } catch(const std::exception &error) {
    std::fprintf(stderr,"MAXWELL_BATCH_CAPTURE_SKIPPED reason=%s words=%u\n",error.what(),audit.words);
  }
  return true;
}

}
MaxwellCapturePriorityReceipt prioritize_maxwell_batch_capture(MaxwellBatchCapture &snapshot,
    VulkanDrawOutput (*execute)(const VulkanDrawInput &)) {
  // Usa o decoder/planner existentes, sem backend GPU ou publicação. O
  // ponteiro executor é somente a condição de admissão no END. A primeira
  // DrawPending encerra a descoberta; draws futuros não são simulados.
  ProcessSessions probe_process{};
  probe_process.draw_executor=execute;
  const ReplayBacking required=[&](uint64_t cpu,uint64_t size,bool write)->std::span<uint8_t> {
    const auto it=std::upper_bound(snapshot.ranges.begin(),snapshot.ranges.end(),cpu,
        [](uint64_t address,const auto &range){return address<range.cpu;});
    if(it==snapshot.ranges.begin())return {};
    auto &range=*std::prev(it);
    const auto offset=cpu-range.cpu;
    if((write && !range.writable) || !range.require(offset,size))return {};
    return range.bytes.subspan(offset,size);
  };
  GuestGpuCompletion discovery{};
  discovery.fd=snapshot.fd;discovery.fence_id=snapshot.fence_id;
  discovery.fence_before=discovery.fence_after=snapshot.fence;
  const auto methods=decode_gpu_methods(probe_process,snapshot.space,snapshot.nvmap,
                                        snapshot.entries,discovery,nullptr,required);
  if(discovery.sha256!=snapshot.stream_sha256)
    throw Error("NVDRV_REPLAY_STREAM","nvdrv",0,"stream mudou antes da captura protegida");
  auto state=snapshot.channel;
  DrawReplayBatch empty;
  const StorageCommitGuard private_guard=[](uint64_t,size_t,const auto &apply){apply();return true;};
  MaxwellCapturePriorityReceipt receipt{0,"complete_without_draw"};
  try {
    (void)plan_gpu_effects(probe_process,snapshot.space,snapshot.nvmap,state,methods,discovery,
      snapshot.explicit_increments,snapshot.zcull_va,private_guard,&empty,nullptr,required);
  } catch(const DrawPending &) {receipt.frontier="first_draw";}
  catch(const DrawGuardExpansion &) {receipt.frontier="guard_expansion";}
  catch(const Error &error) {
    receipt.frontier="rejected_prefix";
    std::fprintf(stderr,"MAXWELL_CAPTURE_PREFIX_REJECT code=%s va=%" PRIx64 " detail=%s\n",
      error.code.c_str(),error.offset,error.what());
  }
  for(const auto &range:snapshot.ranges)
    receipt.pages+=std::count(range.required_pages.begin(),range.required_pages.end(),uint8_t(1));
  return receipt;
}
GuestGpuCompletion replay_maxwell_batch(const MaxwellBatchCapture &capture,
    VulkanDrawOutput (*execute)(const VulkanDrawInput &),
    void (*probe)(std::string_view,uint64_t,std::span<const uint8_t>),bool single_pass) {
  NativeFastCoreScope fast_core(single_pass);
  ProcessSessions private_process{};
  private_process.draw_executor=execute;
  private_process.draw_resource_probe=probe;
  const ReplayBacking backing=[&](uint64_t cpu,uint64_t size,bool write)->std::span<uint8_t> {
    const auto it=std::upper_bound(capture.ranges.begin(),capture.ranges.end(),cpu,
        [](uint64_t address,const auto &range){return address<range.cpu;});
    const auto miss=[&](const char *reason)->std::span<uint8_t> {
      std::fprintf(stderr,"MAXWELL_REPLAY_MISSING reason=%s cpu=%" PRIx64 " bytes=%" PRIu64 " write=%u\n",
        reason,cpu,size,unsigned(write));
      return {};
    };
    if(it==capture.ranges.begin())return miss("range_absent");
    const auto &range=*std::prev(it);
    const auto offset=cpu-range.cpu;
    if(offset>range.bytes.size() || !size || size>range.bytes.size()-offset)return miss("range_absent_or_crossing");
    if(write && !range.writable)return miss("read_only");
    if(!range.contains(offset,size))return miss("page_omitted");
    return range.bytes.subspan(offset,size);
  };
  GuestGpuCompletion input{};
  input.fd=capture.fd;input.fence_id=capture.fence_id;input.fence_before=input.fence_after=capture.fence;
  const auto methods=decode_gpu_methods(private_process,capture.space,capture.nvmap,capture.entries,input,nullptr,backing);
  if(input.sha256!=capture.stream_sha256)
    throw Error("NVDRV_REPLAY_STREAM","nvdrv",0,"GPFIFO difere do digest capturado");
  // Read-only candidate discovery across the entire decoded stream, even
  // beyond the first unsupported draw. Direct packet hints are NOT effective
  // Maxwell state: MME and memory effects are deliberately not executed.
  if(probe && std::getenv("NS4_PRIVATE_SHADER_INVENTORY") &&
     std::string_view(std::getenv("NS4_PRIVATE_SHADER_INVENTORY"))=="1") {
    auto hints=capture.channel;
    const ReplayBacking initial=[&](uint64_t cpu,uint64_t size,bool)->std::span<uint8_t> {
      const auto it=std::upper_bound(capture.ranges.begin(),capture.ranges.end(),cpu,
        [](uint64_t a,const auto &r){return a<r.cpu;});
      if(it==capture.ranges.begin())return {};
      const auto &r=*std::prev(it);const auto off=cpu-r.cpu;
      return r.contains(off,size)?r.bytes.subspan(off,size):std::span<uint8_t>{};
    };
    const auto reg=[&](uint32_t m)->std::optional<uint32_t>{
      const auto it=hints.registers.find({0xb197,m});
      return it==hints.registers.end()?std::nullopt:std::optional<uint32_t>{it->second};
    };
    std::set<std::array<std::string,4>> seen;
    size_t markers=0,misses=0,macros=0,limited=0;
    for(const auto &op:methods) {
      const auto m=op.method;auto v=op.value;
      if(m==0){hints.classes[op.subchannel]=v;continue;}
      if(hints.classes[op.subchannel]!=0xb197)continue;
      if(m>=0xe00 && m<0xf00 && !(m&1))++macros;
      if(m==0x585 || m==0xe32) {
        ++markers;
        if(seen.size()>=32){++limited;continue;}
        try {
          const auto hi=reg(0x582),lo=reg(0x583),vs=reg(0x811),fs=reg(0x851);
          if(!hi || *hi>0xff || !lo || !vs || !fs || reg(0x800)!=0u || reg(0x850)!=0x51u){++misses;continue;}
          const uint64_t code=(uint64_t(*hi)<<32)|*lo;
          const std::array<uint64_t,2> va{code+*vs,code+*fs};
          const std::array<MaxwellConstantBuffer,2> cb{hints.constant_buffers[0][1],hints.constant_buffers[4][1]};
          std::array<std::span<uint8_t>,2> sh{},cbuf{};
          std::array<std::string,4> hashes;
          bool ok=true;
          for(size_t j=0;j<2;++j){
            if(va[j]>=(1ull<<40) || cb[j].gpu_va<va[j]+80 || cb[j].gpu_va>va[j]+4032 || (cb[j].gpu_va-va[j])%8){ok=false;break;}
            const auto off=cb[j].gpu_va-va[j];const auto n=std::min<uint64_t>(cb[j].size,4048-off);
            if(n<16 || n%4){ok=false;break;}
            sh[j]=resolve_gpu_span(private_process,capture.space,capture.nvmap,va[j],4048,false,initial).bytes;
            cbuf[j]=resolve_gpu_span(private_process,capture.space,capture.nvmap,cb[j].gpu_va,n,false,initial).bytes;
            if(((get32(sh[j],0)>>10)&15)!=(j?5u:1u) || !std::equal(cbuf[j].begin(),cbuf[j].end(),sh[j].begin()+off)){ok=false;break;}
            hashes[j]=sha256_bytes(sh[j]);hashes[j+2]=sha256_bytes(cbuf[j]);
          }
          if(!ok){++misses;continue;}
          if(!seen.insert(hashes).second)continue;
          probe("inventory-vertexb",va[0],sh[0]);probe("inventory-fragment",va[1],sh[1]);
          probe("inventory-cb0-1",cb[0].gpu_va,cbuf[0]);probe("inventory-cb4-1",cb[1].gpu_va,cbuf[1]);
          std::fprintf(stderr,"MAXWELL_INVENTORY_PAIR id=%zu marker=%" PRIx64 " vs=%s fs=%s vva=%" PRIu64 " fva=%" PRIu64 " vcbva=%" PRIu64 " vcbsha=%s vcbbytes=%zu fcbva=%" PRIu64 " fcbsha=%s fcbbytes=%zu source=direct_initial_hint\n",
            seen.size(),op.va+op.word*4,hashes[0].c_str(),hashes[1].c_str(),va[0],va[1],cb[0].gpu_va,hashes[2].c_str(),cbuf[0].size(),cb[1].gpu_va,hashes[3].c_str(),cbuf[1].size());
        }catch(const Error &){++misses;}
        continue;
      }
      if(m>=0xe00)continue;
      const bool shadowable=m>=0x80 && m<0xd00 && !(m>=0x6c0 && m<=0x6c2) && !(m>=0x8e0 && m<=0x8e3) && gpu_state_register(0xb197,m);
      const auto mode=reg(0x49).value_or(0);
      if(shadowable && mode==3){const auto s=hints.shadow_registers.find(m);if(s==hints.shadow_registers.end()){hints.registers.erase({0xb197,m});continue;}v=s->second;}
      else if(shadowable && mode<2)hints.shadow_registers.insert_or_assign(m,v);
      if(m==0x904 || m==0x924) {
        if(((v>>4)&31)!=1)continue;
        auto &b=hints.constant_buffers[(m-0x904)/8][1];b={};
        const auto h=reg(0x8e1),l=reg(0x8e2),n=reg(0x8e0);
        if(!(v&~0x1f1u) && (v&1) && h && *h<=0xff && l && n && *n && *n<=0x1ffff)b={(uint64_t(*h)<<32)|*l,*n};
      } else if(m==0x49 || m==0x582 || m==0x583 || m==0x800 || m==0x811 || m==0x850 || m==0x851 || (m>=0x8e0 && m<=0x8e2))hints.registers[{0xb197,m}]=v;
    }
    std::fprintf(stderr,"MAXWELL_INVENTORY_SUMMARY markers=%zu pairs=%zu unresolved=%zu skipped_macros=%zu capped_markers=%zu source=direct_initial_hint guest_commit=0\n",markers,seen.size(),misses,macros,limited);
  }
  const StorageCommitGuard immutable=[](uint64_t,size_t,const auto &apply){apply();return true;};
  if(probe && std::getenv("NS4_PRIVATE_SHADER_INVENTORY") &&
     std::string_view(std::getenv("NS4_PRIVATE_SHADER_INVENTORY"))=="2") {
    auto state=capture.channel;auto audit=input;DrawReplayBatch empty;
    PrivateShaderInventory inventory;
    bool traversed=false;
    try {
      (void)plan_gpu_effects(private_process,capture.space,capture.nvmap,state,methods,audit,
        capture.explicit_increments,capture.zcull_va,immutable,&empty,nullptr,backing,nullptr,false,&inventory);
      traversed=true;
    }catch(const Error &e){std::fprintf(stderr,"MAXWELL_INVENTORY_STOP code=%s offset=%" PRIx64 "\n",e.code.c_str(),e.offset);}
    catch(const DrawGuardExpansion &){std::fprintf(stderr,"MAXWELL_INVENTORY_STOP guard_expansion\n");}
    std::fprintf(stderr,"MAXWELL_INVENTORY_SUMMARY markers=%zu pairs=%zu unresolved=%zu disabled=%zu capped_markers=%zu traversed=%u source=planner_without_draws guest_commit=0\n",
      inventory.markers,inventory.seen.size(),inventory.unresolved,inventory.disabled,inventory.limited,unsigned(traversed));
  }
  DrawReplayBatch draws;
  const bool verified_reference=
    (input.sha256=="a28edf4c94f9f1fab8f477875b751960d05614f95fe5dada5a1ae04da108fa9a" &&
     maxwell_1y_batch_shape(input.words,input.methods)) ||
    (input.sha256=="efda21e0d2a4d9a06803759f972989ce76a169430e85dca121e36a801edd4138" &&
     maxwell_1y_reference_draws(input.words,input.methods,true)==13);
  if(!single_pass && verified_reference && std::getenv("NS4_PRIVATE_1Y_REFERENCE_BUDGET") &&
     std::string_view(std::getenv("NS4_PRIVATE_1Y_REFERENCE_BUDGET"))=="1") {
    draws.enable_verified_1y_budget();
    std::fprintf(stderr,"MAXWELL_1Y_REFERENCE_BUDGET bytes=%zu guest_commit=0\n",draws.byte_limit());
  } else if(!single_pass && std::getenv("NS4_PRIVATE_1Y_REFERENCE_BUDGET")) {
    std::fprintf(stderr,"MAXWELL_1Y_REFERENCE_BUDGET_SKIPPED stream=%s words=%u methods=%u guest_commit=0\n",
                 input.sha256.c_str(),input.words,input.methods);
  }
  GpuSubmitProfile metrics;
  auto *profile=std::getenv("NS4_PROFILE_RUNTIME")?&metrics:nullptr;
  struct Report {
    const GpuSubmitProfile *profile;
    bool single_pass;
    ~Report(){
      if(!profile)return;
      const auto &m=*profile;
      std::fprintf(stderr,"MAXWELL_PRIVATE_BATCH_COST passes=%" PRIu64 " methods=%" PRIu64
        " plan_us=%" PRIu64 " execute_us=%" PRIu64 " color_hash_us=%" PRIu64
        " surface_read_us=%" PRIu64 " detile_us=%" PRIu64 " retile_us=%" PRIu64 " blit_us=%" PRIu64
        " journal_peak_bytes=%" PRIu64 " journal_logical_peak_bytes=%" PRIu64 " journal_reused_bytes=%" PRIu64 " single_pass=%u\n",
        m.passes,m.methods,single_pass && m.plan_us>=m.gpu_us?m.plan_us-m.gpu_us:m.plan_us,m.gpu_us,m.color_hash_us,m.surface_read_us,
        m.detile_us,m.retile_us,m.blit_us,
        m.journal_peak_bytes,m.journal_logical_peak_bytes,m.journal_reused_bytes,unsigned(single_pass));
    }
  } report{profile,single_pass};
  PrivateDrawStream stream{execute,profile};
  stream.exploration=single_pass && std::getenv("NS4_PRIVATE_REPLAY_EXPLORE") &&
    std::string_view(std::getenv("NS4_PRIVATE_REPLAY_EXPLORE"))=="1";
  if(stream.exploration)std::fprintf(stderr,"MAXWELL_PRIVATE_EXPLORATION per_draw=67108864 cumulative=268435456 draws=16 guest_commit=0\n");
  for(;;) {
    auto state=capture.channel;
    auto audit=input;
    draws.rewind();
    try {
      // O planner usa o mesmo overlay e gera os mesmos efeitos privados.
      // Nenhum journal é publicado em memória, IPC ou syncpoint guest.
      if(profile){++profile->passes;profile->methods+=methods.size();}
      {
        GpuSubmitProfile::Interval measure{profile?&profile->plan_us:nullptr};
        auto journal=plan_gpu_effects(private_process,capture.space,capture.nvmap,state,methods,audit,
          capture.explicit_increments,capture.zcull_va,immutable,&draws,profile,backing,single_pass?&stream:nullptr,
          std::getenv("NS4_PRIVATE_SHADER_CANDIDATE") && std::string_view(std::getenv("NS4_PRIVATE_SHADER_CANDIDATE"))=="1");
        if(std::getenv("NS4_PRIVATE_REPLAY_COMPARE")) {
          // Recibo estrutural de todo o journal, inclusive clears e writes
          // não associados a draws. Timestamps host são não determinísticos;
          // não entram no digest, não são alterados nem publicados no guest.
          std::ostringstream manifest;
          std::map<std::pair<const uint8_t*,size_t>,std::string> payload_hashes;
          for(const auto &w:journal) {
            manifest<<w.dst.cpu_va<<':'<<w.dst.map_id<<':'<<unsigned(w.dst.kind)<<':'<<w.width<<':'
              <<w.value<<':'<<w.delta_only<<':'<<w.persist_color_proof<<':'<<w.non_rgba_color<<':'
              <<w.notification_va.has_value()<<':'<<w.notification_va.value_or(0)<<':'<<w.notification_awaken<<':';
            if(!w.surface_bytes.empty()) {
              auto [h,fresh]=payload_hashes.try_emplace({w.surface_bytes.data(),w.surface_bytes.size()});
              if(fresh)h->second=sha256_bytes(w.surface_bytes.view());
              manifest<<h->second;
            }
            manifest<<'\n';
          }
          const auto text=manifest.str();
          std::fprintf(stderr,"MAXWELL_PRIVATE_JOURNAL_RECEIPT writes=%zu surface_payloads=%zu structural_sha256=%s timestamps=excluded\n",
            journal.size(),payload_hashes.size(),sha256_bytes({reinterpret_cast<const uint8_t*>(text.data()),text.size()}).c_str());
        }
      }
      if(!draws.complete() || audit.fence_after-audit.fence_before!=capture.explicit_increments)
        throw Error("NVDRV_REPLAY_ORDER","nvdrv",0,"draws ou incrementos não consumidos");
      audit.fence_after+=capture.driver_increments;
      for(const auto &copy:audit.dma_copies)
        std::fprintf(stderr,"MAXWELL_PRIVATE_DMA_RECEIPT src=%" PRIx64 " dst=%" PRIx64 " row_bytes=%u rows=%u pitch=%u block_height=%u span=%u source_sha256=%s before_sha256=%s expected_sha256=%s guest_commit=0\n",
          copy.source_gpu,copy.destination_gpu,copy.row_bytes,copy.rows,copy.source_pitch,copy.block_height,copy.destination_span,
          copy.source_hash.c_str(),copy.before_hash.c_str(),copy.expected_hash.c_str());
      return audit;
    } catch(DrawPending &pending) {
      if(single_pass)throw std::logic_error("unexpected pending draw in private single pass");
      if(!execute)throw Error("NVDRV_REPLAY_EXECUTOR","nvdrv",pending.snapshot.va,"draw requer executor");
      const auto &in=pending.snapshot.input;
      const auto bytes=draw_replay_charge(in);
      if(!draws.can_append(bytes)) {
        std::fprintf(stderr,"MAXWELL_DRAW_REPLAY_BUDGET draws=%zu staged=%zu target=%zu draw_limit=%zu byte_limit=%zu\n",
          draws.size(),draws.bytes(),bytes,DrawReplayBatch::max_draws,draws.byte_limit());
        throw Error("NVDRV_DRAW_BATCH_LIMIT","nvdrv",pending.snapshot.va,"orçamento de replay privado excedido");
      }
      auto output=[&] {
        GpuSubmitProfile::Interval measure{profile?&profile->gpu_us:nullptr};
        return execute(in);
      }();
      if(output.color.size()!=in.color.size() || output.color2.size()!=in.color2.size() ||
         output.depth.size()!=(in.zeta_write()?in.depth.size():0) ||
         output.stencil.size()!=(in.zeta_write()?in.stencil.size():0))
        throw Error("NVDRV_DRAW_READBACK","nvdrv",pending.snapshot.va,"dimensões privadas divergentes");
      draws.append({std::move(pending.snapshot),std::move(output)},bytes);
      std::fprintf(stderr,"MAXWELL_PRIVATE_BATCH_DRAW ordinal=%zu bytes=%zu\n",draws.size(),draws.bytes());
    }
  }
}
static std::optional<GpuSpan> resolve_nvn_gpu_range(const ProcessSessions &p,uint64_t va,size_t size,bool write){
  if(!size || size>2*1024*1024 || va>UINT64_MAX-size)return {};
  std::optional<GpuSpan> match;
  try {
    for(const auto &root:p.sessions){
      if(!root.open||root.remote_closed||root.kind!=SessionKind::NvDriver||root.domain_session_root_handle||root.nv_root_handle)continue;
      for(const auto &channel:root.nv_devices){
        if(channel.type!=NvDevice::GpuChannel||!channel.address_space_fd||!channel.nvmap_fd||channel.address_space_fd>root.nv_devices.size()||channel.nvmap_fd>root.nv_devices.size())continue;
        const auto &space=root.nv_devices[channel.address_space_fd-1],&map=root.nv_devices[channel.nvmap_fd-1];
        if(space.type!=NvDevice::AsGpu||map.type!=NvDevice::NvMap)continue;
        if(std::none_of(space.mappings.begin(),space.mappings.end(),[&](const auto &m){return size<=m.size&&va>=m.address&&va-m.address<=m.size-size;}))continue;
        auto span=resolve_gpu_span(p,space,map,va,size,write);
        if(match&&(match->cpu_va!=span.cpu_va||match->map_id!=span.map_id))return {};
        match=span;
      }
    }
    return match;
  }catch(const Error&){return {};}
}
bool read_nvn_gpu_code(const ProcessSessions &p,uint64_t va,std::span<uint8_t> out) {
  const auto match=resolve_nvn_gpu_range(p,va,out.size(),false);
  if(!match)return false;
  std::memcpy(out.data(),match->bytes.data(),out.size());return true;
}
std::optional<NvnReportDestination> resolve_nvn_report(const ProcessSessions &p,uint64_t va) {
  if(va%16)return {};
  const auto match=resolve_nvn_gpu_range(p,va,16,true);
  if(!match || match->cpu_va%16)return {};
  return NvnReportDestination{match->cpu_va,match->map_id};
}
CmifRequest decode_cmif(std::span<const uint8_t> b,uint32_t root_domain,bool children,
                        bool allow_mapped_buffers,bool allow_pointer_inputs,bool allow_domain_inputs) {
  if(b.size()!=256)throw Error("HIPC_BUFFER_SIZE","ipc",0,"somente command buffer TLR100");
  auto w0=get32(b,0),w1=get32(b,4);CmifRequest r;r.type=uint16_t(w0);
  const auto receive_mode=(w1>>10)&15;
  if((r.type!=4 && r.type!=6 && r.type!=7) || (w1&0x7fffc000u) ||
     (receive_mode && (!allow_mapped_buffers || receive_mode<3)))
    throw Error("HIPC_UNSUPPORTED_FORMAT","ipc",0,"tipo, receive list ou bits reservados não suportados");
  if(receive_mode)r.auto_receive_buffers=receive_mode-2;
  size_t raw=8;
  if(w1>>31) {
    const auto special=get32(b,raw);raw+=4;
    if(special&~0x1ffu)
      throw Error("HIPC_SPECIAL_HEADER","ipc",8,"bits reservados do cabeçalho especial");
    // Campos e ordem de handles do P5R/P4G ipc.cpp, com leitura limitada.
    r.send_pid=special&1;
    const auto copies=(special>>1)&15,moves=(special>>5)&15;
    if(r.send_pid){r.wire_pid=get64(b,raw);raw+=8;}
    for(unsigned i=0;i<copies;++i){r.copy_handles.push_back(get32(b,raw));raw+=4;}
    for(unsigned i=0;i<moves;++i){r.move_handles.push_back(get32(b,raw));raw+=4;}
    if(r.send_pid && copies==1 && !moves) {
      r.copied_process_handle=r.copy_handles.front();
      if(r.copied_process_handle!=0xffff8001u)
        throw Error("HIPC_COPY_HANDLE","ipc",raw-4,"referência CurrentProcess inválida");
    }
  }
  const auto statics=(w0>>16)&15,sends=(w0>>20)&15,receives=(w0>>24)&15,exchanges=w0>>28;
  r.buffer_descriptors=statics+sends+receives+exchanges;
  const size_t descriptors=statics*8+(sends+receives+exchanges)*12;
  if(raw>b.size() || descriptors>b.size()-raw)
    throw Error("HIPC_DESCRIPTOR_BOUNDS","ipc",raw,"descritores truncados");
  if(descriptors) {
    if((!allow_mapped_buffers && (!allow_pointer_inputs || sends || receives || r.auto_receive_buffers)) ||
       statics>2 || sends>2 || receives>2 || exchanges ||
       (r.auto_receive_buffers && r.auto_receive_buffers!=receives))
      throw Error("HIPC_UNSUPPORTED_FORMAT","ipc",0,"forma de buffers mapeados fora do contrato");
    for(unsigned i=0;i<statics;++i) {
      if(get64(b,raw)!=i) {
        const auto packed=get32(b,raw);
        if(!allow_pointer_inputs || (packed&63)!=i || !(packed>>16))
          throw Error("HIPC_STATIC_BUFFER","ipc",raw,"descritor X fora do contrato");
        const uint64_t address=get32(b,raw+4)|(uint64_t((packed>>12)&15)<<32)|(uint64_t((packed>>6)&63)<<36);
        r.pointer_inputs.push_back({address,packed>>16,0});
      }
      raw+=8;
    }
    auto mapped=[&]{
      const auto packed=get32(b,raw+8);
      IpcMappedBuffer result{
        get32(b,raw+4)|(uint64_t(packed>>28)<<32)|(uint64_t((packed>>2)&0x3fffff)<<36),
        get32(b,raw)|(uint64_t((packed>>24)&15)<<32),packed&3};
      raw+=12;
      return result;
    };
    for(unsigned i=0;i<sends;++i)r.send_buffers.push_back(mapped());
    for(unsigned i=0;i<receives;++i)r.receive_buffers.push_back(mapped());
  }
  auto bytes=size_t(w1&1023)*4,start=(raw+15)&~size_t(15);
  if(bytes<32 || bytes>b.size()-raw || start+16>raw+bytes)
    throw Error("HIPC_RAW_BOUNDS","ipc",raw,"raw-data length/alinhamento");
  size_t payload=bytes-32;
  if(r.auto_receive_buffers){
    const size_t table=(r.auto_receive_buffers*2+3)&~size_t(3);
    const size_t end=raw+bytes;
    if(payload<table || r.auto_receive_buffers*8>b.size()-end)
      throw Error("HIPC_STATIC_BUFFER","ipc",end,"lista C truncada");
    payload-=table;
    const auto offset=start+16+payload;
    if(offset>end || table>end-offset ||
       std::any_of(b.begin()+offset,b.begin()+offset+table,[](uint8_t n){return n!=0;}))
      throw Error("HIPC_STATIC_BUFFER","ipc",offset,"tamanhos estáticos devem estar zerados");
    for(unsigned i=0;i<r.auto_receive_buffers;++i)
      if(get32(b,end+i*8+4)>>16)throw Error("HIPC_STATIC_BUFFER","ipc",end+i*8,"placeholder C deve ter tamanho zero");
  }
  if(root_domain && r.type!=7) {
    if(children && (r.type==4 || r.type==6) && bytes==32 && get32(b,start)==2 && get32(b,start+4) &&
       !get32(b,start+8) && !get32(b,start+12) && !r.buffer_descriptors && !r.auto_receive_buffers && raw==8) {
      r.domain_id=get32(b,start+4);
      r.domain_close=true;
      return r;
    }
    if(bytes<48 || start+32>raw+bytes || b[start]!=1 || b[start+1]>(allow_domain_inputs?1:0) ||
        (!get32(b,start+4) || (!children && get32(b,start+4)!=root_domain)) || get32(b,start+8) || get32(b,start+12))
      throw Error("CMIF_DOMAIN_HEADER","ipc",start,"somente SendMessage para o objeto raiz conhecido");
    auto data_size=uint16_t(b[start+2])|(uint16_t(b[start+3])<<8);
    const auto count=b[start+1];
    if(data_size<16 || ((size_t(data_size)+size_t(count)*4+3)&~size_t(3))!=payload ||
       size_t(data_size)+size_t(count)*4>raw+bytes-start-16)
      throw Error("CMIF_DOMAIN_SIZE","ipc",start,"tamanho do domínio inconsistente");
    for(unsigned i=0;i<count;++i) {
      const auto id=get32(b,start+16+data_size+i*4);
      if(!id)throw Error("CMIF_DOMAIN_INPUT","ipc",start,"objeto de entrada zero");
      r.domain_input_objects.push_back(id);
    }
    payload=size_t(data_size)-16;
    r.domain_id=get32(b,start+4);start+=16;
  }
  if(get32(b,start)!=0x49434653 || get32(b,start+4)!=(r.type==6 || r.type==7 ? 1u:0u))
    throw Error("CMIF_HEADER","ipc",start,"SFCI/versão incorretos");
  r.command=get32(b,start+8);r.token=get32(b,start+12);
  if((statics>1 || sends>1) && !(r.type==6 && r.command==11 && statics==2 && sends==2 && receives==1) &&
     !(allow_pointer_inputs && r.type==6 && r.command==206 && statics==2 && !sends && !receives && !r.auto_receive_buffers))
    throw Error("HIPC_UNSUPPORTED_FORMAT","ipc",start,"múltiplos buffers A só no Ioctl2 observado");
  if(payload>raw+bytes-start-16)throw Error("CMIF_PAYLOAD_BOUNDS","ipc",start,"payload truncado");
  r.arguments.assign(b.begin()+start+16,b.begin()+start+16+payload);return r;
}
namespace {
const AppletDomainObject* storage_child(const GuestSession &root,uint32_t id) {
  const auto it=std::find_if(root.domain_objects.begin(),root.domain_objects.end(),[&](const auto &o){
    return o.id==id && o.open && o.parent==root.domain_root_id && o.kind==AppletObjectKind::FileStorage;
  });
  return it==root.domain_objects.end()?nullptr:&*it;
}
bool bound_fsp(const ProcessSessions &p,const GuestSession &session) {
  return session.kind==SessionKind::FileSystemProxy && !session.remote_closed &&
         session.client_pid==p.modeled_pid && p.modeled_pid;
}
std::span<uint8_t> storage_destination(const ProcessSessions &p,IpcMappedBuffer out,uint64_t count) {
  if(out.mode>1 || count>out.size || out.address>=(1ull<<39) || out.size>(1ull<<39)-out.address)
    throw Error("FSP_STORAGE_BUFFER","fsp-srv",out.address,"descritor B não comporta a leitura");
  if(!count)return {};
  if(!p.layout || !p.address_space)throw Error("FSP_STORAGE_BUFFER","fsp-srv",out.address,"processo sem memória mapeada");
  for(auto cursor=out.address,end=out.address+count;cursor<end;) {
    const auto region=query_process_memory(*p.layout,p.owner,cursor);
    if(region.modeled_tlr_page || (region.attribute&3) || region.owner!=p.owner ||
       (region.permission&3)!=3 || region.base+region.size<=cursor)
      throw Error("FSP_STORAGE_BUFFER","fsp-srv",cursor,"destino sem lease RW válida");
    cursor=region.base+region.size;
  }
  return nv_memory(p,{out.address,count,0},true);
}
}
struct LiveGpuPrepared {};
struct LiveGpuRetry { const char *reason; bool resample=false; };
struct LiveGpuExecutionFailed { std::exception_ptr cause; };
struct LiveGpuWire {
  std::array<uint8_t,24> header{};
  std::vector<uint8_t> entries;
};

// Adapta a separação por faixa entre gravação e write-back de P5R
// nvn_frames.cpp (MIT). O NCE pode ler memória diretamente, então a
// publicação aqui é síncrona e a comparação usa todos os bytes lidos.
struct LiveGpuPlan {
  struct Snapshot {
    std::vector<uint8_t> bytes;
    std::vector<HostRetryRange> used;
    bool writable;

    void use(HostRetryRange range) {
      auto start=std::lower_bound(used.begin(),used.end(),range.address,[](const auto &saved,uint64_t address){
        return saved.address+saved.size<address;
      });
      auto end=start;
      while(end!=used.end() && end->address<=range.address+range.size) {
        const auto last=std::max(range.address+range.size,end->address+end->size);
        range.address=std::min(range.address,end->address);
        range.size=last-range.address;
        ++end;
      }
      if(start==end)used.insert(start,range);
      else {
        *start=range;
        used.erase(start+1,end);
      }
    }
  };
  ProcessSessions &process;
  const StorageCommitRangesGuard &guard;
  std::optional<LiveGpuWire> &wire;
  const std::optional<GpuCommitRendezvous> rendezvous;
  const uint64_t owner,generation,resource_epoch,heap_size;
  const ModuleAddressSpace *address_space;
  const ProcessLayout *layout;
  std::array<uint8_t,256> request;
  std::multimap<uint64_t,Snapshot> snapshots;
  size_t captured_bytes=0,used_intervals=0;
  unsigned guard_yields=0,guard_rendezvous=0;
  uint64_t guard_wait_us=0;
  uint32_t root=0,fd=0,as=0,map_fd=0,fence=0;
  uint64_t object=0,batches=0;
  size_t draws=0;
  MaxwellChannel channel;
  std::optional<GuestGpuCompletion> audit;
  std::vector<GpuWrite> writes;

  LiveGpuPlan(ProcessSessions &p,const StorageCommitRangesGuard &ranges,std::span<const uint8_t,256> packet,
              std::optional<LiveGpuWire> &original_wire,std::optional<GpuCommitRendezvous> coordination)
    :process(p),guard(ranges),wire(original_wire),rendezvous(coordination),
     owner(p.owner),generation(p.generation),resource_epoch(p.nv_resource_epoch),
     heap_size(p.address_space->heap_size()),address_space(p.address_space),layout(p.layout) {
    std::copy(packet.begin(),packet.end(),request.begin());
  }

  void check_wire(std::span<const uint8_t> header,std::span<const uint8_t> entries,bool initial) const {
    if(!wire && initial) {
      wire.emplace();
      std::copy(header.begin(),header.end(),wire->header.begin());
      wire->entries.assign(entries.begin(),entries.end());
    } else if(!wire || !std::equal(header.begin(),header.end(),wire->header.begin(),wire->header.end()) ||
              !std::equal(entries.begin(),entries.end(),wire->entries.begin(),wire->entries.end()))
      throw Error("NVDRV_DRAW_STALE","nvdrv",0,"cabeçalho ou entradas do pedido mudaram na passagem única");
  }

  void check_scope(std::span<const uint8_t> packet) const {
    if(process.owner!=owner || process.generation!=generation || process.current_generation!=generation ||
       process.address_space!=address_space || process.layout!=layout ||
       !std::equal(packet.begin(),packet.end(),request.begin(),request.end()))
      throw Error("NVDRV_DRAW_STALE","nvdrv",0,"identidade do pedido mudou na passagem única");
    if(process.nv_resource_epoch!=resource_epoch || address_space->heap_size()!=heap_size)
      throw LiveGpuRetry{"memória ou recursos alterados"};
  }

  bool unaliased(HostRetryRange range) const {
    for(const auto &alias:address_space->stack_aliases())
      if(!range.disjoint({alias.source,alias.size}) || !range.disjoint({alias.destination,alias.size}))
        return false;
    return true;
  }

  bool with_guard(std::span<const HostRetryRange> ranges,std::span<const uint8_t> packet,
                  std::unique_lock<std::mutex> &lock,const std::function<void()> &apply) {
    if(guard(ranges,apply))return true;
    // Usar os checkpoints dos aliases para reter peers no próximo callback.
    // O pedido não é prova de exclusão, e termina antes de qualquer espera Vulkan.
    std::optional<HostAliasRendezvous::Request> request;
    const bool extended=std::getenv("NS4_NATIVE_COOPERATIVE_WAIT")!=nullptr;
    const auto begin=std::chrono::steady_clock::now();
    const auto prior_wait=guard_wait_us;
    const auto elapsed_wait=[&]{return uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-begin).count());};
    const auto try_guard=[&]{guard_wait_us=prior_wait+elapsed_wait();return guard(ranges,apply);};
    unsigned pulse=0;
    do {
      const auto elapsed=elapsed_wait();
      guard_wait_us=prior_wait+elapsed;
      if(extended ? (elapsed>=750000 || guard_wait_us>=3000000) : guard_yields==32)return false;
      // Soltar periodicamente peers já estacionados: um peer em guest pode
      // depender deles para alcançar o seu próximo callback. Nunca publicar sem guard.
      if(extended && request && pulse>=8) {request.reset();pulse=0;lock.unlock();std::this_thread::sleep_for(std::chrono::milliseconds(2));lock.lock();check_scope(packet);if(try_guard())return true;}
      if(rendezvous && !request && !rendezvous->gate.owner()) {
        request.emplace(rendezvous->gate,lock,rendezvous->executor);
        ++guard_rendezvous;
      }
      ++guard_yields;++pulse;
      lock.unlock();
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
      lock.lock();
      check_scope(packet);
    } while(!try_guard());
    return true;
  }

  std::span<uint8_t> snapshot(uint64_t cpu,uint64_t size,bool write,
                              std::span<const uint8_t> packet,std::unique_lock<std::mutex> &lock) {
    for(auto it=snapshots.upper_bound(cpu);it!=snapshots.begin();) {
      --it;
      auto &saved=it->second;
      if(cpu-it->first<=saved.bytes.size() && size<=saved.bytes.size()-(cpu-it->first)) {
        if(write && !saved.writable) {
          (void)nv_memory(process,{it->first,saved.bytes.size(),0},true);
          saved.writable=true;
        }
        used_intervals-=saved.used.size();
        saved.use({cpu,size});
        used_intervals+=saved.used.size();
        if(used_intervals>16384)throw LiveGpuRetry{"orçamento de intervalos de leitura"};
        return std::span(saved.bytes).subspan(cpu-it->first,size);
      }
    }
    const auto copy=[&](HostRetryRange range)->std::span<uint8_t> {
      if(!unaliased(range))return {};
      if(range.size>DrawReplayBatch::max_bytes-captured_bytes || snapshots.size()>=4096 || used_intervals==16384)
        throw LiveGpuRetry{"orçamento de snapshots"};
      std::vector<uint8_t> saved;
      if(!with_guard(std::span(&range,1),packet,lock,[&]{
        if(!unaliased(range))return;
        const auto view=nv_memory(process,{range.address,range.size,0},write);
        saved.assign(view.begin(),view.end());
      }) || saved.empty())
        return {};
      captured_bytes+=saved.size();
      auto pos=snapshots.emplace(range.address,Snapshot{std::move(saved),{{cpu,size}},write});
      ++used_intervals;
      return std::span(pos->second.bytes).subspan(cpu-range.address,size);
    };
    constexpr uint64_t page_size=4096;
    const auto page=cpu&~(page_size-1);
    if(size<=page_size-(cpu-page) && (cpu!=page || size!=page_size)) {
      try {if(auto sampled=copy({page,page_size});!sampled.empty())return sampled;}
      catch(const Error &error) {
        if(error.code=="NVDRV_DRAW_STALE")throw;
        // O backing menor ainda pode estar acessível.
      }
    }
    if(auto sampled=copy({cpu,size});!sampled.empty())return sampled;
    throw LiveGpuRetry{"guarda de leitura indisponível",true};
  }

  std::vector<HostRetryRange> ranges() const {
    std::vector<HostRetryRange> sorted;
    sorted.reserve(used_intervals);
    for(const auto &[_,snapshot]:snapshots) {
      sorted.insert(sorted.end(),snapshot.used.begin(),snapshot.used.end());
    }
    std::sort(sorted.begin(),sorted.end(),[](const auto &a,const auto &b){return a.address<b.address;});
    std::vector<HostRetryRange> out;
    for(const auto &range:sorted) {
      const auto end=range.address+range.size;
      if(!out.empty() && range.address<=out.back().address+out.back().size) {
        auto &last=out.back();
        last.size=std::max(last.address+last.size,end)-last.address;
      } else out.push_back(range);
    }
    return out;
  }

  void validate() const {
    for(const auto &[cpu,snapshot]:snapshots) {
      for(const auto &range:snapshot.used) {
        if(!unaliased(range))throw LiveGpuRetry{"alias mudou durante a execução"};
        const auto actual=nv_memory(process,{range.address,range.size,0},snapshot.writable);
        const auto expected=std::span(snapshot.bytes).subspan(range.address-cpu,range.size);
        if(std::memcmp(actual.data(),expected.data(),expected.size())!=0) {
          const auto mismatch=std::mismatch(actual.begin(),actual.end(),expected.begin());
          std::fprintf(stderr,"MAXWELL_LIVE_READSET_CHANGED cpu=%" PRIx64 " compared=%" PRIu64 " offset=%zu write=%u\n",
            range.address,range.size,size_t(mismatch.first-actual.begin()),unsigned(snapshot.writable));
          throw LiveGpuRetry{"bytes do lote alterados",true};
        }
      }
    }
  }
};

static uint32_t transact_ipc_impl(ProcessSessions &p,uint64_t owner,uint32_t handle,std::span<uint8_t> buffer,
                      std::unique_lock<std::mutex>* serial,const StorageCommitGuard &storage_guard,DrawReplayBatch *replay,
                      GpuSubmitProfile *profile,const StorageCommitRangesGuard *capture_guard=nullptr,
                      std::function<void()> *rejected_capture=nullptr,GpuDecodeMemo *decoded=nullptr,
                      LiveGpuPlan *live=nullptr) {
  if(live)live->check_scope(buffer);
  auto &initial=p.resolve(owner,handle);
  if(buffer.size()!=256)throw Error("HIPC_BUFFER_SIZE","ipc",0,"somente TLR100");
  if(initial.remote_closed)throw Error("IPC_REMOTE_CLOSED","ipc",handle,"sessão remota já fechada");
  if(get32(buffer,0)==2 && get32(buffer,4)==0) {
    initial.remote_closed=true;release_session_objects(p,initial);return 0xf601; // Servidor fecha sem reply; svc::ResultSessionClosed (123).
  }
  const auto &initial_root=session_root(p,initial);
  const bool fsp=initial.kind==SessionKind::FileSystemProxy;
  const bool time_service=initial.kind==SessionKind::TimeService;
  const bool settings=initial.kind==SessionKind::Settings;
  const bool vi_application=initial.kind==SessionKind::ViApplication;
  const bool vi_relay=initial.kind==SessionKind::ViRelay;
  const bool hid=initial.kind==SessionKind::Hid;
  const bool vibration_list=initial.kind==SessionKind::HidVibrationList;
  const bool audio_manager=initial.kind==SessionKind::AudioOutManager;
  const bool audio_stream=initial.kind==SessionKind::AudioOut;
  const bool renderer_manager=initial.kind==SessionKind::AudioRendererManager;
  const bool renderer=initial.kind==SessionKind::AudioRenderer;
  const bool audio_device=initial.kind==SessionKind::AudioDevice;
  const bool audren=renderer_manager || renderer || audio_device;
  const bool audio=audio_manager || audio_stream || audren;
  const bool account=initial.kind==SessionKind::AccountApplication;
  const bool applet=initial.kind==SessionKind::AppletOERoot;
  const bool clock_session=initial.kind==SessionKind::TimeSystemClock || initial.kind==SessionKind::TimeNetworkClock ||
                           initial.kind==SessionKind::TimeSteadyClock || initial.kind==SessionKind::TimeZone;
  auto req=decode_cmif(buffer,initial_root.domain_root_id,p.application_launch || fsp || time_service,
                       initial.kind==SessionKind::NvDriver || fsp || settings || vi_application || vi_relay || applet || audio,hid || fsp || applet,applet);
  const auto *initial_child=fsp?storage_child(initial_root,req.domain_id):nullptr;
  const auto save_it=std::find_if(initial_root.domain_objects.begin(),initial_root.domain_objects.end(),[&](const auto &o){
    return fsp && o.open && o.id==req.domain_id && o.save_directory &&
           (o.kind==AppletObjectKind::SaveFileSystem || o.kind==AppletObjectKind::SaveFile);
  });
  const bool save_fs=save_it!=initial_root.domain_objects.end() && save_it->kind==AppletObjectKind::SaveFileSystem;
  const bool save_file=save_it!=initial_root.domain_objects.end() && save_it->kind==AppletObjectKind::SaveFile && save_it->save_file;
  const bool save_path=save_fs && req.type==6 && !req.domain_close && (req.command==7 || req.command==8);
  const bool save_read=save_file && req.type==6 && !req.domain_close && req.command==0;
  const bool am_storage_read=applet && req.type==6 && req.command==11 &&
     std::any_of(initial_root.domain_objects.begin(),initial_root.domain_objects.end(),[&](const auto &obj){
       return obj.id==req.domain_id && obj.open && obj.kind==AppletObjectKind::LaunchParameterAccessor;
     });
  const auto controller_object=std::find_if(initial_root.domain_objects.begin(),initial_root.domain_objects.end(),[&](const auto &o){
    return applet && o.open && o.id==req.domain_id && (o.kind==AppletObjectKind::ControllerApplet ||
      o.kind==AppletObjectKind::ControllerStorage || o.kind==AppletObjectKind::ControllerStorageAccessor);
  });
  const bool controller_accessor=controller_object!=initial_root.domain_objects.end() && controller_object->kind==AppletObjectKind::ControllerStorageAccessor;
  const bool controller_write=controller_accessor && req.type==6 && req.command==10 && !req.domain_close;
  const bool controller_read=controller_accessor && req.type==6 && req.command==11 && !req.domain_close;
  const bool controller_push=controller_object!=initial_root.domain_objects.end() && controller_object->kind==AppletObjectKind::ControllerApplet && req.type==6 && req.command==100;
  if(!req.domain_input_objects.empty() && !controller_push)
    throw Error("CMIF_DOMAIN_INPUT","ipc",req.command,"objeto de entrada fora do contrato");
  const bool read_storage=initial_child && req.type!=7 && !req.domain_close && req.command==0;
  std::vector<uint8_t> storage_data;
  std::span<uint8_t> storage_out,audren_perf_out;
  bool binder_map_alias=false;
  uint64_t storage_offset=0;
  if(read_storage) {
    if(!bound_fsp(p,initial) || !initial_root.registered || !initial_child->storage ||
       req.send_pid || !req.copy_handles.empty() || !req.move_handles.empty() || req.arguments.size()!=16 ||
       req.auto_receive_buffers || req.buffer_descriptors!=1 || req.receive_buffers.size()!=1)
      throw Error("FSP_STORAGE_READ_ABI","fsp-srv",req.domain_id,"Read exige offset, tamanho e um descritor B");
    const auto source=initial_child->storage;
    const auto destination=req.receive_buffers.front();
    const uint64_t generation=p.generation;
    storage_offset=get64(req.arguments,0);
    const auto count=get64(req.arguments,8);
    if(storage_offset>INT64_MAX || storage_offset>source->size() || count>source->size()-storage_offset)
      throw Error("FSP_STORAGE_RANGE","fsp-srv",storage_offset,"Read fora do nível de dados RomFS");
    if(count>kRomfsReadLimit)
      throw Error("FSP_STORAGE_READ_LIMIT","fsp-srv",count,"Read excede publicação atômica de 16 MiB");
    (void)storage_destination(p,destination,count);
    std::array<uint8_t,256> request{};
    std::copy(buffer.begin(),buffer.end(),request.begin());
    storage_data.resize(count);
    if(count) {
      if(serial)serial->unlock();
      bool read=false;
      try {read=source->read(storage_offset,storage_data);}
      catch(...) {if(serial)serial->lock();throw;}
      if(serial)serial->lock();
      if(!read)throw Error("FSP_STORAGE_IO","fsp-srv",storage_offset,"fonte não entregou a leitura íntegra");
    }
    auto &current=p.resolve(owner,handle);
    const auto &current_root=session_root(p,current);
    const auto *current_child=storage_child(current_root,req.domain_id);
    if(p.generation!=generation || !bound_fsp(p,current) || !current_root.registered ||
       !current_child || current_child->storage!=source ||
       !std::equal(buffer.begin(),buffer.end(),request.begin()))
      throw Error("FSP_STORAGE_STALE","fsp-srv",req.domain_id,"objeto ou pedido alterado durante leitura");
    storage_out=storage_destination(p,destination,count);
  }
  auto &session=p.resolve(owner,handle);
  const auto &root=session_root(p,session);
  const bool am_framebuffer_init=applet && req.type==6 && req.command==100 &&
                                  !req.send_pid && req.copy_handles.size()==1;
  const bool am_copyright_image=applet && req.type==6 && req.command==101 &&
                                req.buffer_descriptors==1 && req.send_buffers.size()==1;
  const bool nv_init=session.kind==SessionKind::NvDriver && req.type==6 && req.command==3;
  const bool nv_open=session.kind==SessionKind::NvDriver && req.type==6 && req.command==0;
  const bool nv_ioctl=session.kind==SessionKind::NvDriver && req.type==6 && (req.command==1 || req.command==11 || req.command==12);
  if((req.buffer_descriptors || req.auto_receive_buffers) && !nv_open && !nv_ioctl && !read_storage && !save_path && !save_read && !am_storage_read && !controller_write && !controller_read && !am_copyright_image && !audio && !(settings && req.type!=7 && req.command==5) &&
     !(vi_application && req.type==6 && req.command==2020) && !(vi_relay && req.type==6 && (req.command==0 || req.command==3)) &&
     !(hid && req.type==6 && req.command==102 && req.buffer_descriptors==1 && req.pointer_inputs.size()==1) &&
     !(hid && req.type==6 && req.command==206 && req.buffer_descriptors==2 && req.pointer_inputs.size()==2 && !req.auto_receive_buffers))
    throw Error("HIPC_UNSUPPORTED_FORMAT","ipc",req.command,"descritores sem contrato para a operação");
  const bool renderer_open=renderer_manager && req.type==6 && req.command==0 && req.send_pid && req.copy_handles.size()==2;
  if(!req.move_handles.empty() || (!nv_init && !am_framebuffer_init && !renderer_open && req.copy_handles.size()!=size_t(bool(req.copied_process_handle))))
    throw Error("HIPC_SPECIAL_HEADER","ipc",req.command,"conjunto de handles fora do contrato");
  if(req.copied_process_handle && ((session.kind!=SessionKind::AppletOERoot && !audio_manager) || session.client_pid!=p.modeled_pid || !p.modeled_pid))
    throw Error("IPC_PROCESS_COPY_OWNER","ipc",handle,"CurrentProcess não pertence à sessão/modelo selecionado");
  // 1R: Append/GetReleased are stream-local. Reuse the same validation,
  // staging, output guard and encoder below without copying GPU journals and
  // unrelated sessions on every PCM buffer. No registry/handle changes here.
  const bool local_audio=audio_stream && !session.domain_session_root_handle && !session.nv_root_handle &&
      !root.domain_root_id && req.type==6 && !req.domain_close &&
      (req.command==3 || req.command==5 || req.command==7 || req.command==8);
  // 1R v3: stage only the selected NVMap / AS metadata record, following
  // switch2pc's record-local nvmap_ioctl; preserve our validation and encoder.
  const auto local_fd=nv_ioctl && req.command==1 && req.arguments.size()==8?get32(req.arguments,0):0;
  const auto local_cmd=local_fd?get32(req.arguments,4):0;
  const auto local_device=local_fd && local_fd<=root.nv_devices.size()?root.nv_devices[local_fd-1].type:NvDevice::None;
  const bool local_nv=!root.domain_root_id && !req.domain_close &&
    ((local_device==NvDevice::NvMap && (local_cmd==0xc0080101 || local_cmd==0xc0200104 || local_cmd==0xc00c0109 || local_cmd==0xc008010e)) ||
     (local_device==NvDevice::AsGpu && local_cmd==0xc0284106) ||
     (local_device==NvDevice::HostCtrl && local_cmd==0xc010001e));
  // Read IStorage only updates the audit receipt. Never copy unrelated GPU state.
  const bool local_storage=read_storage;
  const bool kickoff_profile=profile && initial.kind==SessionKind::NvDriver &&
      req.command==11 && req.arguments.size()==8 && get32(req.arguments,4)==0xc018481b;
  auto next=[&]{
    GpuSubmitProfile::Interval measure{kickoff_profile?&profile->copy_us:nullptr};
    return (local_audio || local_nv || local_storage)?ProcessSessions{}:p;
  }();
  GuestSession local_target;
  if(local_audio)local_target.audio_out=session.audio_out;
  if(local_nv)local_target.nv_next_map=root.nv_next_map;
  auto &target=(local_audio || local_nv || local_storage)?local_target:session_root(next,next.resolve(owner,handle));
  auto *local_nv_root=local_nv?&session_root(p,session):nullptr;
  std::optional<NvMapRecord> staged_map;
  std::optional<size_t> staged_map_index;
  std::optional<NvVaMapping> staged_mapping;
  std::optional<std::vector<NvFenceSlot>> staged_fence_slots;
  std::array<uint8_t,256> response{};uint32_t moved=0;bool pointer_query=false,domain_conversion=false;uint32_t output_object=0,copied_handle=0;bool aruid_query=false,event_query=false;AppletEventKind event_kind=AppletEventKind::SuspendedTickChanged;
  bool domain_status_reply=false;
  bool controller_create=false,controller_start=false,controller_waiting=false,controller_pop=false,controller_pushed=false;
  std::optional<ControllerAppletArgs> controller_args;
  std::vector<uint8_t> controller_new_storage;
  bool controller_new_output=false;
  uint32_t controller_event_object=0;
  std::optional<std::array<uint64_t,2>> ensure_save_uid;
  uint32_t retain_transfer=0;
  uint64_t retain_size=0;
  uint32_t service_result=0;
  std::span<uint8_t> publish_npad;
  std::span<const uint8_t> copyright_input;
  uint64_t common_payload=0,common_tail=0;
  size_t common_size=0;
  std::string audio_log,audio_tag_trace,hid_vibration_log;
  std::array<uint32_t,2> nv_output{};
  size_t nv_words=0;
  std::span<uint8_t> nv_destination,nv_extra_destination;
  std::array<uint8_t,0xb0> nv_data{};
  std::vector<GpuWrite> gpu_writes;
  bool gpu_completion_committed=false;
  if(local_storage) {
    // All original ABI, source/owner, generation, request and destination
    // checks above ran before this point. Do not dereference initial_child:
    // another IPC may have moved the session registry during unlocked I/O.
    next.last_storage_read={storage_offset,req.receive_buffers.front().address,storage_data.size(),sha256_bytes(storage_data)};
    domain_status_reply=root.domain_root_id!=0;
  } else if(req.domain_close) {
    auto child=std::find_if(target.domain_objects.begin(),target.domain_objects.end(),[&](const auto &object){
      return object.id==req.domain_id && object.open;
    });
    const bool fsp_child=bound_fsp(p,session) && child!=target.domain_objects.end() &&
                         ((child->parent==root.domain_root_id && (child->kind==AppletObjectKind::FileStorage ||
                           child->kind==AppletObjectKind::SaveFileSystem)) || child->kind==AppletObjectKind::SaveFile);
    const bool time_child=time_service && session.client_pid==p.modeled_pid && p.modeled_pid &&
                          child!=target.domain_objects.end() && child->parent==root.domain_root_id &&
                          (child->kind==AppletObjectKind::TimeSystemClock || child->kind==AppletObjectKind::TimeNetworkClock ||
                           child->kind==AppletObjectKind::TimeSteadyClock || child->kind==AppletObjectKind::TimeZone);
    const bool am_child=applet && child!=target.domain_objects.end() &&
                         (child->kind==AppletObjectKind::LaunchParameterStorage ||
                          child->kind==AppletObjectKind::LaunchParameterAccessor ||
                          child->kind==AppletObjectKind::ControllerApplet || child->kind==AppletObjectKind::ControllerStorage ||
                          child->kind==AppletObjectKind::ControllerStorageAccessor);
    const bool account_child=account && session.client_pid==p.modeled_pid && root.registered &&
                            child!=target.domain_objects.end() && child->parent==root.domain_root_id &&
                            child->kind==AppletObjectKind::AccountManagerForApplication;
    if(!fsp_child && !time_child && !am_child && !account_child)
      throw Error("IPC_DOMAIN_CLOSE","ipc",req.domain_id,"objeto inválido ou já fechado");
    if(am_child && (child->kind==AppletObjectKind::ControllerStorage || child->kind==AppletObjectKind::ControllerApplet) &&
       std::any_of(target.domain_objects.begin(),target.domain_objects.end(),[&](const auto &o){return o.open && o.parent==child->id;}))
      throw Error("APPLET_CONTROLLER_LIFETIME","appletOE",child->id,"fechar primeiro os objetos filhos");
    target.domain_objects.erase(child);
    domain_status_reply=true;
  } else if(req.type==7 && vi_relay && req.command==3 && p.application_launch && p.activation_epoch &&
            p.modeled_pid && session.client_pid==p.modeled_pid && !req.send_pid && !req.token && req.arguments.empty()) {
    pointer_query=true; // TransactParcelAuto usa MapAlias neste perfil.
  } else if(req.type==7 && account && req.command==3 &&
            p.modeled_pid && session.client_pid==p.modeled_pid && !req.send_pid && !req.token && req.arguments.empty()) {
    pointer_query=true;
  } else if(req.type==7 && audio && req.command==3 && !req.send_pid && !req.token &&
            req.arguments.empty() && !req.buffer_descriptors && !req.auto_receive_buffers && req.copy_handles.empty()) {
    pointer_query=true; // Perfil sem buffer estático: AutoSelect usa MapAlias.
  } else if(audren) {
    if(!p.audio_paced_null || !p.application_launch || !p.activation_epoch || !p.metadata ||
       p.application_title!=p.metadata->program_id || !p.modeled_pid || session.client_pid!=p.modeled_pid ||
       req.type!=6 || req.domain_id || req.token || !req.domain_input_objects.empty() || !req.pointer_inputs.empty() ||
       req.auto_receive_buffers>(renderer?2u:1u) || !p.application_aruid)
      throw Error("AUDREN_CLIENT","audren:u",handle,"perfil diagnóstico/cliente/CMIF inválido");
    const auto scalar=[&](size_t n){return req.arguments.size()==n && !req.buffer_descriptors && !req.auto_receive_buffers && !req.send_pid && req.copy_handles.empty();};
    if(renderer_manager) {
      if(req.command==1 && scalar(52)) {
        const auto config=AudioRendererConfig::decode(req.arguments);
        if(!config) {
          std::string detail="parâmetros fora do perfil diagnóstico:";
          for(size_t i=0;i<52;i+=4)detail+=" "+std::to_string(get32(req.arguments,i));
          throw Error("AUDREN_CONFIG","audren:u",req.command,detail);
        }
        // O donor não modela work buffer de DSP moderno. Não alocar uma reserva
        // aproximada para configuração que já sabemos não poder executar.
        if(!config->graph_supported()) {
          std::string detail="configuração sem perfil de grafo validado:";
          for(auto word:config->words)detail+=" "+std::to_string(word);
          throw Error("AUDREN_GRAPH_CONFIG","audren:u",req.command,detail);
        }
        common_payload=config->diagnostic_work_size();common_size=8;
        audio_log="AUDREN_WORK_SIZE profile=diagnostic-bootstrap revision="+std::to_string(config->words[12])+" size="+std::to_string(common_payload);
        for(auto word:config->words)audio_log+=" "+std::to_string(word);
      } else if(renderer_open && req.arguments.size()==72 && !req.buffer_descriptors && !req.auto_receive_buffers && req.copy_handles[1]==0xffff8001u && get64(req.arguments,64)==p.application_aruid) {
        const auto config=AudioRendererConfig::decode(std::span<const uint8_t>(req.arguments).first(52));
        const auto size=get64(req.arguments,56);const auto transfer_handle=req.copy_handles[0];
        if(!config || !config->graph_supported() || size<config->diagnostic_work_size() || size>64*1024*1024 || (size&0xfff) || !p.address_space)
          throw Error("AUDREN_OPEN_CONFIG","audren:u",req.command,"Open exige configuração e reserva suficientes neste perfil");
        const auto transfers=p.address_space->transfer_memory();
        if(std::none_of(transfers.begin(),transfers.end(),[&](const auto &t){return t.handle==transfer_handle && t.guest_open && !t.service_references && t.owner==p.owner && t.generation==p.generation && t.size==size;}))
          throw Error("AUDREN_TRANSFER","audren:u",transfer_handle,"transferência não pertence ao processo ou tamanho incorreto");
        if(std::count_if(next.sessions.begin(),next.sessions.end(),[](const auto &s){return s.open && !s.remote_closed && s.kind==SessionKind::AudioRenderer;})>=4)
          throw Error("AUDREN_LIMIT","audren:u",handle,"máximo quatro renderers diagnósticos");
        retain_transfer=transfer_handle;retain_size=size;
        moved=append_session(next,SessionKind::AudioRenderer,session.client_pid);
        next.sessions.back().audio_renderer=AudioRendererBootstrap{*config,transfer_handle,size,100};
        audio_log="AUDREN_OPEN profile=diagnostic-bootstrap stopped=1 handle="+std::to_string(moved)+" transfer="+std::to_string(transfer_handle);
      } else if((req.command==2 && scalar(8) && get64(req.arguments,0)==p.application_aruid) ||
                (req.command==4 && scalar(16) && AudioRendererConfig::revision_valid(get32(req.arguments,0)) && get64(req.arguments,8)==p.application_aruid)) {
        // GetAudioDeviceServiceWithRevisionInfo: u32 revision, 4 bytes de padding,
        // u64 ARUID. Ordem confirmada pelo pedido original NS4 (pacote 8117, REV7).
        // A revisão do dispositivo não é a revisão negociada de um grafo DSP.
        moved=append_session(next,SessionKind::AudioDevice,session.client_pid);
        audio_log="AUDREN_DEVICE_OPEN profile=diagnostic-bootstrap handle="+std::to_string(moved)+
          " command="+std::to_string(req.command)+" aruid="+std::to_string(p.application_aruid);
        if(req.command==4)audio_log+=" revision="+std::to_string(get32(req.arguments,0));
      } else throw Error("AUDREN_MANAGER_ABI","audren:u",req.command,"comando ou argumentos não suportados");
    } else if(renderer) {
      if(!target.audio_renderer)throw Error("AUDREN_STATE","audren:u",handle,"renderer sem lease");
      auto &r=*target.audio_renderer;
      if(req.command<=3 && scalar(0)){common_payload=req.command==3?uint32_t(!r.started):r.config.words[req.command];common_size=4;}
      else if(req.command==7 && scalar(0)) {
        copied_handle=append_readable_event(next,AppletEventKind::AudioRendererFrame);next.applet_events.back().root_handle=handle;
      } else if(req.command==8 && scalar(4) && get32(req.arguments,0)<=100 && get32(req.arguments,0)>0)r.time_limit=get32(req.arguments,0);
      else if(req.command==9 && scalar(0)){common_payload=r.time_limit;common_size=4;}
      else if(req.command==5 && scalar(0) && r.config.graph_supported()) {
        r.start(vi_monotonic_ns());audio_log="AUDREN_START profile=paced-null handle="+std::to_string(handle);
      } else if(req.command==6 && scalar(0)) {
        r.stop();audio_log="AUDREN_STOP handle="+std::to_string(handle);
      } else if((req.command==4 || req.command==10) && req.arguments.empty() && !req.send_pid && req.copy_handles.empty() &&
                req.send_buffers.size()==1 && req.receive_buffers.size()==2 &&
                (req.auto_receive_buffers==0 || (req.command==10 && req.auto_receive_buffers==2))) {
        const auto in=req.send_buffers.front(),out=req.receive_buffers[0],perf=req.receive_buffers[1];
        const auto bounded=[](const IpcMappedBuffer &b){return !b.mode && b.address<(1ull<<39) && b.size<=(1ull<<39)-b.address && b.size<=4*1024*1024;};
        const auto overlap=[](const IpcMappedBuffer &a,const IpcMappedBuffer &b){return a.size && b.size && a.address<b.address+b.size && b.address<a.address+a.size;};
        if(!bounded(in)||!bounded(out)||!bounded(perf)||in.size<64||out.size<64 ||
           overlap(in,out)||overlap(in,perf)||overlap(out,perf))
          throw Error("AUDREN_GRAPH_BUFFERS","audren:u",req.command,"faixas inválidas ou sobrepostas");
        const auto input=nv_memory(p,in,false);std::vector<uint8_t> snapshot(input.size());
        for(size_t i=0;i<snapshot.size();++i)snapshot[i]=__atomic_load_n(&input[i],__ATOMIC_ACQUIRE);
        storage_out=storage_destination(p,out,out.size);audren_perf_out=storage_destination(p,perf,perf.size);
        storage_data.resize(out.size);
        const auto readable=[&](uint64_t address,uint64_t size){
          try{(void)nv_memory(p,{address,size,0},false);return true;}catch(const Error&){return false;}
        };
        if(!r.update(snapshot,storage_data,vi_monotonic_ns(),readable)) {
          std::string detail="revisão/grafo fora do perfil PCM16 sem efeitos; header=";
          for(size_t i=0;i<64;i+=4)detail+=" "+std::to_string(get32(snapshot,i));
          throw Error("AUDREN_GRAPH_REQUIRED","audren:u",req.command,detail);
        }
        if(r.updates<=4 || r.updates%256==0)audio_log="AUDREN_UPDATE profile=paced-null handle="+std::to_string(handle)+" updates="+std::to_string(r.updates);
      } else throw Error("AUDREN_GRAPH_REQUIRED","audren:u",req.command,"revisão/modo/comando de grafo ainda não suportado");
    } else {
      const bool list=req.command==0 || req.command==6 || req.command==14;
      const bool name=req.command==3 || req.command==10 || req.command==13;
      if((list || name) && req.arguments.empty() && !req.send_pid && req.copy_handles.empty() && req.send_buffers.empty() && req.receive_buffers.size()==1) {
        const auto out=req.receive_buffers.front();
        if(out.mode || out.size<256 || out.size>4096 || out.size%256 || (name && out.size!=256))throw Error("AUDREN_DEVICE_BUFFER","audren:u",req.command,"nome/lista inválida");
        storage_out=storage_destination(p,out,out.size);storage_data.assign(out.size,0);
        if(req.command==13 || req.command==14)std::copy_n(kDiagnosticOutputDevice,sizeof(kDiagnosticOutputDevice),storage_data.begin());
        else std::copy_n(kDiagnosticAudioDevice,sizeof(kDiagnosticAudioDevice),storage_data.begin());
        if(list){common_payload=1;common_size=4;}
      } else if((req.command==1 || req.command==2 || req.command==7 || req.command==8) &&
                !req.send_pid && req.copy_handles.empty() && req.receive_buffers.empty() && req.send_buffers.size()==1 && !req.auto_receive_buffers) {
        const bool set=req.command==1 || req.command==7;
        const auto in=req.send_buffers.front();
        if(in.mode || in.size!=256 || req.arguments.size()!=(set?4u:0u))
          throw Error("AUDREN_DEVICE_NAME","audren:u",req.command,"descritor de nome inválido");
        const auto view=nv_memory(p,in,false);std::array<uint8_t,256> name_bytes{};
        for(size_t i=0;i<name_bytes.size();++i)name_bytes[i]=__atomic_load_n(&view[i],__ATOMIC_ACQUIRE);
        if(!audio_device_name(name_bytes))throw Error("AUDREN_DEVICE_NAME","audren:u",req.command,"dispositivo lógico desconhecido");
        if(set) {
          const auto bits=get32(req.arguments,0);const auto volume=std::bit_cast<float>(bits);
          if(!std::isfinite(volume) || volume<0 || volume>1)throw Error("AUDREN_DEVICE_VOLUME","audren:u",req.command,"volume inválido");
          next.audio_device_volume=bits;
        } else {common_payload=next.audio_device_volume;common_size=4;}
      } else if(req.command==5 && scalar(0)){common_payload=2;common_size=4;}
      else if((req.command==4 || req.command==11 || req.command==12) && scalar(0)) {
        copied_handle=append_readable_event(next,AppletEventKind::AudioDeviceChanged);next.applet_events.back().root_handle=handle;
      } else throw Error("AUDREN_DEVICE_ABI","audren:u",req.command,"comando de dispositivo não suportado");
      audio_log="AUDREN_DEVICE_COMMAND command="+std::to_string(req.command)+" handle="+std::to_string(handle);
    }
  } else if(audio) {
    if(!p.audio_paced_null || !p.application_launch || !p.activation_epoch || !p.metadata ||
       p.application_title!=p.metadata->program_id || !p.modeled_pid || session.client_pid!=p.modeled_pid ||
       req.type!=6 || req.domain_id || req.token || !req.domain_input_objects.empty() || !req.pointer_inputs.empty() ||
       req.auto_receive_buffers>1 || !p.application_aruid)
      throw Error("AUDOUT_CLIENT","audout:u",handle,"perfil diagnóstico/cliente/CMIF inválido");
    const auto input=[&](size_t size) {
      if(req.send_buffers.size()!=1 || req.send_buffers.front().size!=size || req.send_buffers.front().mode)
        throw Error("AUDOUT_BUFFER_ABI","audout:u",req.command,"descritor A inválido");
      const auto view=nv_memory(p,req.send_buffers.front(),false);
      std::vector<uint8_t> bytes(view.size());
      for(size_t i=0;i<view.size();++i)bytes[i]=__atomic_load_n(&view[i],__ATOMIC_ACQUIRE);
      return bytes;
    };
    const auto output=[&](size_t min,size_t max) {
      if(req.receive_buffers.size()!=1 || req.receive_buffers.front().size<min || req.receive_buffers.front().size>max || req.receive_buffers.front().mode)
        throw Error("AUDOUT_BUFFER_ABI","audout:u",req.command,"descritor B inválido");
      const auto out=req.receive_buffers.front();storage_out=storage_destination(p,out,out.size);
      storage_data.assign(out.size,0);
    };
    const auto no_buffers=[&]{return !req.buffer_descriptors && !req.auto_receive_buffers;};
    const auto scalar=[&](size_t size){return req.arguments.size()==size && no_buffers() && !req.send_pid && req.copy_handles.empty();};
    const auto now=vi_monotonic_ns();
    if(audio_manager) {
      if((req.command==0 || req.command==2) && req.arguments.empty() && !req.send_pid && req.copy_handles.empty() && req.send_buffers.empty()) {
        output(0x100,0x1000);
        if(storage_out.size()%0x100)throw Error("AUDOUT_BUFFER_ABI","audout:u",req.command,"lista de nomes inválida");
        constexpr std::string_view device="DeviceOut";std::copy(device.begin(),device.end(),storage_data.begin());
        storage_out=storage_out.first(0x100);storage_data.resize(0x100);
        common_payload=1;common_size=4;
      } else if((req.command==1 || req.command==3) && req.arguments.size()==16 && req.send_pid && req.copied_process_handle &&
                req.copy_handles.size()==1 && get64(req.arguments,8)==p.application_aruid) {
        const auto name=input(0x100);output(0x100,0x100);
        constexpr std::string_view device="DeviceOut";
        const auto rate=get32(req.arguments,0),channel_word=get32(req.arguments,4);
        const auto format=AudioOutFormat::negotiate(rate,channel_word);
        const bool device_ok=AudioOutFormat::device_name(name);
        // Nome é C-string de capacidade 0x100; bytes após o primeiro NUL não fazem parte do nome.
        if(!format || !device_ok) {
          std::string prefix;constexpr char hex[]="0123456789abcdef";
          for(size_t i=0;i<32 && i<name.size();++i) {
            prefix+=hex[name[i]>>4];prefix+=hex[name[i]&15];if(!name[i])break;
          }
          throw Error("AUDOUT_FORMAT","audout:u",req.command,
            "rate="+std::to_string(rate)+" channel_word="+std::to_string(channel_word)+
            " device_ok="+std::to_string(device_ok)+" name_prefix_hex="+prefix);
        }
        std::copy(device.begin(),device.end(),storage_data.begin());
        moved=append_session(next,SessionKind::AudioOut,session.client_pid);
        next.sessions.back().audio_out.emplace();
        next.sessions.back().audio_out->format=*format;
        common_payload=uint64_t(format->channels)<<32|format->rate;
        common_tail=uint64_t(1)<<32|PacedAudioOut::pcm_format;common_size=16;
        audio_log="AUDOUT_OPEN profile=paced-null rate="+std::to_string(format->rate)+
          " channels="+std::to_string(format->channels)+" requested_rate="+std::to_string(rate)+
          " channel_word="+std::to_string(channel_word)+" stream="+std::to_string(moved);
      } else throw Error("AUDOUT_UNSUPPORTED_COMMAND","audout:u",req.command,"comando de manager/ABI não suportado");
    } else {
      if(!target.audio_out)throw Error("AUDOUT_STREAM","audout:u",handle,"stream sem estado");
      auto &out=*target.audio_out;out.refresh(now);
      if(req.command==0 && scalar(0)){common_payload=out.started?0:1;common_size=4;}
      else if(req.command==1 && scalar(0)) {
        if(!out.start(now))throw Error("AUDOUT_STATE","audout:u",handle,"Start duplicado ou overflow");
        audio_log="AUDOUT_START stream="+std::to_string(handle);
      } else if(req.command==2 && scalar(0)) {
        if(!out.stop(now))throw Error("AUDOUT_STATE","audout:u",handle,"Stop sem Start");
      } else if((req.command==3 || req.command==7) && req.arguments.size()==8 && !req.send_pid && req.copy_handles.empty() && req.receive_buffers.empty()) {
        const auto descriptor=input(40);
        const auto tag=get64(req.arguments,0),base=get64(descriptor,8),capacity=get64(descriptor,16),bytes=get64(descriptor,24),offset=get64(descriptor,32);
        if(!out.format.valid() || !base || base>=(1ull<<39) || capacity>(1ull<<39)-base || offset>capacity || offset%2 || bytes>capacity-offset || !bytes || bytes>4*1024*1024 || bytes%out.format.frame_bytes())throw Error("AUDOUT_PCM_RANGE","audout:u",tag,"PCM ou fila fora do limite");
        const auto pcm=nv_memory(p,{base+offset,bytes,0},false);
        // Copiar enquanto o chamador síncrono empresta o buffer. Não reter ponteiro guest.
        // Only diagnostic hashes consume PCM bytes in the paced-null sink.
        // Keep full range validation and hash the borrowed bytes on sampled calls.
        const bool hash_pcm=out.submitted<4 || (out.submitted+1)%64==0;
        std::vector<uint8_t> snapshot(hash_pcm?pcm.size():0);
        for(size_t i=0;i<snapshot.size();++i)snapshot[i]=__atomic_load_n(&pcm[i],__ATOMIC_ACQUIRE);
        if(!out.append(vi_monotonic_ns(),tag,bytes))throw Error("AUDOUT_PCM_QUEUE","audout:u",tag,"fila cheia/tag duplicada");
        if(out.submitted<=16) {
          std::ostringstream trace;
          trace<<"AUDOUT_TAG_IN stream="<<handle<<" cmd="<<req.command<<" ordinal="<<out.submitted
               <<std::hex<<" tag=0x"<<tag<<" descriptor=0x"<<req.send_buffers.front().address
               <<" next=0x"<<get64(descriptor,0)<<" pcm_base=0x"<<base<<" capacity=0x"<<capacity
               <<" size=0x"<<bytes<<" offset=0x"<<offset;
          audio_tag_trace=trace.str();
        }
        if(hash_pcm)
          audio_log="AUDOUT_PCM profile=paced-null stream="+std::to_string(handle)+" submitted="+std::to_string(out.submitted)+" bytes="+std::to_string(bytes)+" rate="+std::to_string(out.format.rate)+" channels="+std::to_string(out.format.channels)+" sha256="+sha256_bytes(snapshot);
      } else if(req.command==4 && scalar(0)) {
        copied_handle=append_readable_event(next,AppletEventKind::AudioOutReleased);
        next.applet_events.back().root_handle=handle;
      } else if((req.command==5 || req.command==8) && req.arguments.empty() && !req.send_pid && req.copy_handles.empty() && req.send_buffers.empty()) {
        output(8,8*PacedAudioOut::capacity);
        const auto released_count=out.release_to(storage_data);
        if(!released_count)throw Error("AUDOUT_BUFFER_ABI","audout:u",req.command,"lista de tags não alinhada");
        const auto count=*released_count;
        // Publicar a capacidade B validada inteira, inclusive quando count==0.
        // A contagem CMIF continua sendo somente a de tags realmente liberadas.
        common_payload=count;common_size=4;
        if(out.diagnostic_release_queries<32) {
          ++out.diagnostic_release_queries;
          std::ostringstream trace;
          trace<<"AUDOUT_TAG_OUT stream="<<handle<<" cmd="<<req.command
               <<" query="<<out.diagnostic_release_queries<<" count="<<count
               <<" pending="<<out.pending.size()<<" released_remaining="<<out.released.size()
               <<std::hex<<" destination=0x"<<req.receive_buffers.front().address
               <<" capacity=0x"<<req.receive_buffers.front().size<<" written=0x"<<storage_data.size()
               <<" tags=";
          for(size_t i=0;i<count;++i){if(i)trace<<',';trace<<"0x"<<get64(storage_data,i*8);}
          if(!count)trace<<"none";
          audio_tag_trace=trace.str();
        }
        if(count && (out.completed<=4 || out.completed%64==0))audio_log="AUDOUT_RELEASE profile=paced-null stream="+std::to_string(handle)+" count="+std::to_string(count)+" modeled_frames="+std::to_string(out.played_frames);
      } else if(req.command==6 && scalar(8)){common_payload=out.contains(get64(req.arguments,0));common_size=4;}
      else if(req.command==9 && scalar(0)){common_payload=out.pending.size();common_size=4;}
      else if(req.command==10 && scalar(0)){common_payload=out.played_frames;common_size=8;}
      else if(req.command==11 && scalar(0)){out.flush(now);common_payload=1;common_size=4;}
      else if(req.command==12 && scalar(4)) {
        const auto bits=get32(req.arguments,0);const auto volume=std::bit_cast<float>(bits);
        if(!std::isfinite(volume) || volume<0 || volume>1)throw Error("AUDOUT_VOLUME","audout:u",handle,"volume inválido");
        out.volume=bits;
      } else if(req.command==13 && scalar(0)){common_payload=out.volume;common_size=4;}
      else throw Error("AUDOUT_UNSUPPORTED_COMMAND","audout:u",req.command,"comando de stream/ABI não suportado");
    }
  } else if(req.type==7 && vibration_list && req.command==3 && p.controller_live_input &&
            session.client_pid==p.modeled_pid && p.application_aruid && session.hid_aruid==p.application_aruid &&
            !req.send_pid && !req.token && req.arguments.empty() && req.copy_handles.empty() &&
            std::any_of(p.sessions.begin(),p.sessions.end(),[&](const auto &h){
              return h.open && !h.remote_closed && h.handle==session.hid_vibration_parent && h.kind==SessionKind::Hid &&
                     h.client_pid==p.modeled_pid && h.hid_memory && h.hid_npad_revision && h.hid_aruid==p.application_aruid;
            })) {
    pointer_query=true; // IActiveVibrationDeviceList só recebe o handle escalar.
  } else if(req.type==7 && hid && req.command==3 && root.hid_memory &&
            session.client_pid==p.modeled_pid && !req.send_pid && !req.token && req.arguments.empty()) {
    pointer_query=true;
    common_payload=40;common_size=4; // Dez IDs Npad de 32 bits.
  } else if(req.type==7 && session.kind==SessionKind::NvDriver && req.command==3 && root.nv_transfer &&
     !req.send_pid && !req.token && req.arguments.empty()) {
    pointer_query=true; // Perfil sem buffer estático do servidor, usa MapAlias.
  } else if(req.type==7 && fsp && req.command==3 && bound_fsp(p,session) &&
            !req.send_pid && !req.token && req.arguments.empty() && !req.buffer_descriptors &&
            !req.auto_receive_buffers && req.copy_handles.empty()) {
    // HIPC QueryPointerBufferSize. Os FspPath do SDK usam Pointer fixo
    // de 0x301 bytes. 0x800 é a capacidade do perfil FSP (Atmosphère fs.mitm).
    pointer_query=true;common_payload=0x800;common_size=4;
  } else if(req.type==7 && session.kind==SessionKind::NvDriver) {
      if(req.command!=4 || req.send_pid || req.token || req.arguments.size()!=4 ||
         get32(req.arguments,0)!=1 || !root.nv_transfer)
        throw Error("NVDRV_CONTROL","nvdrv",req.command,"clone com tag observada exige driver inicializado");
      moved=append_session(next,SessionKind::NvDriver,session.client_pid);
      next.sessions.back().nv_root_handle=root.handle;
  } else if(req.type==7) {
    if((session.kind!=SessionKind::AppletOERoot && session.kind!=SessionKind::ParentalControlFactory && session.kind!=SessionKind::SslService &&
        session.kind!=SessionKind::FileSystemProxy && session.kind!=SessionKind::Settings && !time_service && !clock_session && !account) || req.send_pid || !req.arguments.empty())
      throw Error("IPC_CONTROL_UNSUPPORTED","ipc",req.command,"controle fora do contrato do serviço");
    if(req.command==3 && !session.pointer_buffer_capacity)pointer_query=true;
    else if(req.command==0 && !root.domain_root_id && !clock_session && session.kind!=SessionKind::Settings){target.domain_root_id=1;domain_conversion=true;}
    else if(req.command==2 && (session.kind==SessionKind::SslService || session.kind==SessionKind::FileSystemProxy || time_service) && root.domain_root_id) {
      moved=append_session(next,session.kind,session.client_pid);
      next.sessions.back().domain_session_root_handle=root.handle;
    } else throw Error("IPC_CONTROL_UNSUPPORTED","ipc",req.command,"comando/pool/estado não suportado");
  } else if(hid || session.kind==SessionKind::HidAppletResource || vibration_list) {
    if(!p.application_launch || !p.activation_epoch || !p.metadata || p.application_title!=p.metadata->program_id ||
       !p.modeled_pid || session.client_pid!=p.modeled_pid || !p.application_aruid ||
       req.type!=6 || req.domain_id || req.token)
      throw Error("HID_CLIENT","hid",handle,"sessão fora do perfil de aplicação");
    const auto vibration_handle=[&](uint32_t raw) {
      const auto decoded=HidVibrationHandle::decode(raw);
      if(!decoded)throw Error("HID_VIBRATION_HANDLE","hid",raw,"handle fora do perfil FullKey/Handheld");
      return *decoded;
    };
    const auto scalar=[&](size_t n,bool pid=false){return req.arguments.size()==n && req.send_pid==pid &&
      !req.buffer_descriptors && !req.auto_receive_buffers && req.copy_handles.empty() && req.move_handles.empty();};
    const auto discard=[&](size_t count){
      if(count>UINT64_MAX-target.hid_vibration_discarded)throw Error("HID_VIBRATION_LIMIT","hid",req.command,"contador saturado");
      target.hid_vibration_discarded+=count;
      if(target.hid_vibration_discarded<=4 || target.hid_vibration_discarded%256==0)
        hid_vibration_log="HID_VIBRATION_DISCARDED profile=no-actuator count="+std::to_string(target.hid_vibration_discarded);
    };
    if(vibration_list) {
      const auto parent=std::find_if(p.sessions.begin(),p.sessions.end(),[&](const auto &h){
        return h.open && !h.remote_closed && h.handle==session.hid_vibration_parent && h.kind==SessionKind::Hid &&
               h.client_pid==p.modeled_pid && h.hid_aruid==p.application_aruid && h.hid_memory && h.hid_npad_revision;
      });
      if(!p.controller_live_input || parent==p.sessions.end() || session.hid_aruid!=p.application_aruid || req.command!=0 || !scalar(4))
        throw Error("HID_VIBRATION_LIST_ABI","hid",req.command,"objeto, owner ou ActivateVibrationDevice inválido");
      const auto raw=get32(req.arguments,0);const auto device=vibration_handle(raw);
      target.hid_vibration_mask|=device.bit();
      hid_vibration_log="HID_VIBRATION_ACTIVATED profile=no-actuator handle="+std::to_string(raw)+" list="+std::to_string(handle);
    } else if(hid && p.controller_live_input && session.hid_memory && session.hid_npad_revision && session.hid_aruid==p.application_aruid &&
              (hid_vibration_scalar_command(req.command) || req.command==206)) {
      // ABI libnx: 203 cria sessão independente; não confundir cadastro lógico
      // com um motor físico (o bridge de teclado não fornece atuadores).
      if(req.command==203 && scalar(0)) {
        moved=append_session(next,SessionKind::HidVibrationList,session.client_pid);
        auto &list=next.sessions.back();list.hid_aruid=p.application_aruid;list.hid_vibration_parent=handle;
        hid_vibration_log="HID_VIBRATION_LIST profile=no-actuator handle="+std::to_string(moved);
      } else if(req.command==200 && scalar(4)) {
        common_payload=vibration_handle(get32(req.arguments,0)).info();common_size=8;
      } else if(req.command==201 && scalar(32,true) && get64(req.arguments,24)==session.hid_aruid) {
        (void)vibration_handle(get32(req.arguments,0));
        if(!valid_hid_vibration_value(std::span(req.arguments).subspan(4,16)))
          throw Error("HID_VIBRATION_VALUE","hid",req.command,"valor não finito ou amplitude fora da faixa");
        discard(1);
      } else if((req.command==202 || req.command==211) && scalar(16,true) && get64(req.arguments,8)==session.hid_aruid) {
        (void)vibration_handle(get32(req.arguments,0));
        common_payload=0;common_tail=0;common_size=req.command==202?16:4;
      } else if(req.command==204 && scalar(4) && req.arguments[0]<=1) {
        target.hid_vibration_permitted=req.arguments[0]!=0;
      } else if(req.command==205 && scalar(0)) {
        common_payload=session.hid_vibration_permitted;common_size=4;
      } else if(req.command==209 && scalar(8) && get64(req.arguments,0)==session.hid_aruid) {
        target.hid_vibration_override=true;
      } else if(req.command==210 && scalar(0)) {
        target.hid_vibration_override=false;
      } else if(req.command==206 && !req.send_pid && req.arguments.size()==8 && get64(req.arguments,0)==session.hid_aruid &&
                req.pointer_inputs.size()==2 && req.buffer_descriptors==2 && !req.auto_receive_buffers) {
        // Dois endpoints do controle; os 40 bytes cabem no pointer pool HID existente.
        const auto &handles=req.pointer_inputs[0],&values=req.pointer_inputs[1];
        if(!handles.size || handles.size>8 || handles.size%4 || values.size!=handles.size*4 || handles.address%4 || values.address%4)
          throw Error("HID_VIBRATION_ABI","hid",req.command,"arrays de handles/valores incompatíveis");
        const auto a=nv_memory(p,handles,false),b=nv_memory(p,values,false);
        std::array<uint8_t,8> hs{};std::array<uint8_t,32> vs{};
        const auto read=[&]{std::copy(a.begin(),a.end(),hs.begin());std::copy(b.begin(),b.end(),vs.begin());};
        if(storage_guard) {
          const auto base=std::min(handles.address,values.address),end=std::max(handles.address+handles.size,values.address+values.size);
          if(!storage_guard(base,end-base,read))throw Error("HID_BUFFER_CONCURRENCY","hid",base,"arrays sem exclusão frente aos workers");
        } else read();
        for(size_t i=0;i<handles.size/4;++i) {
          (void)vibration_handle(get32(hs,i*4));
          if(!valid_hid_vibration_value(std::span(vs).subspan(i*16,16)))throw Error("HID_VIBRATION_VALUE","hid",req.command,"valor inválido no lote");
        }
        discard(handles.size/4);
      } else throw Error("HID_VIBRATION_ABI","hid",req.command,"framing ou ARUID de vibração inválido");
    } else if(session.kind==SessionKind::Hid && req.command==0 && req.send_pid &&
       req.arguments.size()==8 && get64(req.arguments,0)==p.application_aruid) {
      // CreateAppletResource e copy de memória seguem a ABI libnx.
      if(!target.hid_memory) {
        target.hid_memory=SharedMemoryBacking::create(owner,p.generation,kHidSharedMemorySize,"ns4-hid");
        target.hid_aruid=p.application_aruid;
      }
      const auto memory=target.hid_memory;
      moved=append_session(next,SessionKind::HidAppletResource,session.client_pid);
      auto &resource=next.sessions.back();
      resource.hid_aruid=p.application_aruid;
      resource.hid_memory=memory;
    } else if(session.kind==SessionKind::HidAppletResource && req.command==0 && !req.send_pid &&
              req.arguments.empty() && session.hid_aruid==p.application_aruid && session.hid_memory) {
      copied_handle=append_shared_handle(next,session.hid_memory);
    } else if(session.kind==SessionKind::Hid && req.command==109 && req.send_pid &&
              req.arguments.size()==16 && get64(req.arguments,0)==3 &&
              get64(req.arguments,8)==session.hid_aruid && session.hid_memory) {
      target.hid_npad_revision=3;
      publish_npad=target.hid_memory->producer();
    } else if(session.kind==SessionKind::Hid && req.command==100 && req.send_pid &&
              req.arguments.size()==16 && !(get64(req.arguments,0)&~uint64_t(0x1f)) &&
              get64(req.arguments,8)==session.hid_aruid && session.hid_npad_revision) {
      target.hid_npad_styles=get32(req.arguments,0);
    } else if(hid && (req.command==101 || req.command==121) && req.send_pid &&
              req.arguments.size()==8 && session.hid_memory && session.hid_npad_revision &&
              session.hid_aruid==p.application_aruid && get64(req.arguments,0)==session.hid_aruid) {
      // libnx hidGetSupportedNpadStyleSet / hidGetNpadJoyHoldType:
      // consultas do estado configurado, não de controles físicos conectados.
      common_payload=req.command==101?session.hid_npad_styles:session.hid_joy_hold;
      common_size=req.command==101?4:8;
    } else if(session.kind==SessionKind::Hid && req.command==120 && req.send_pid &&
              req.arguments.size()==16 && get64(req.arguments,0)<=1 &&
              get64(req.arguments,8)==session.hid_aruid && session.hid_npad_revision) {
      target.hid_joy_hold=get32(req.arguments,0);
    } else if(hid && req.command==102 && req.send_pid && req.arguments.size()==8 &&
              get64(req.arguments,0)==session.hid_aruid && session.hid_npad_revision &&
              req.pointer_inputs.size()==1) {
      const auto &descriptor=req.pointer_inputs.front();
      if(descriptor.size>40 || descriptor.size%4 || descriptor.address%4)
        throw Error("HID_NPAD_IDS","hid",descriptor.address,"lista de IDs fora do limite");
      const auto input=nv_memory(p,descriptor,false);
      std::array<uint8_t,40> ids{};
      const auto read=[&]{std::copy(input.begin(),input.end(),ids.begin());};
      if(storage_guard) {
        if(!storage_guard(descriptor.address,descriptor.size,read))
          throw Error("HID_BUFFER_CONCURRENCY","hid",descriptor.address,"lista sem exclusão frente aos workers");
      } else read();
      uint32_t selected=0;
      for(size_t i=0;i<descriptor.size;i+=4) {
        const auto id=get32(ids,i);
        const auto slot=id<8?id:id==0x20?8:id==0x10?9:UINT32_MAX;
        if(slot>9 || (selected&(1u<<slot)))
          throw Error("HID_NPAD_IDS","hid",id,"ID inválido ou duplicado");
        selected|=1u<<slot;
      }
      target.hid_npad_ids=selected;
    } else {
      throw Error("HID_UNSUPPORTED_COMMAND","hid",req.command,"pedido sem contrato HID ou ARUID inválido");
    }
  } else if(session.kind==SessionKind::ViUser || session.kind==SessionKind::ViApplication || session.kind==SessionKind::ViRelay) {
    if(!p.application_launch || !p.activation_epoch || !p.metadata || p.application_title!=p.metadata->program_id ||
       !p.modeled_pid || session.client_pid!=p.modeled_pid || req.type!=6 || req.domain_id ||
       (req.send_pid && !(vi_application && req.command==2020)))
      throw Error("VI_CLIENT","vi:u",handle,"perfil de aplicação ou framing inválido");
    if(session.kind==SessionKind::ViUser && req.command==0 && req.arguments.size()==4 && get32(req.arguments,0)==0) {
      // display_dispatch (switch2pc MIT), limitado a GetDisplayService com policy User.
      moved=append_session(next,SessionKind::ViApplication,session.client_pid);
    } else if(session.kind==SessionKind::ViApplication && req.command==100 && req.arguments.empty()) {
      moved=append_session(next,SessionKind::ViRelay,session.client_pid);
    } else if(session.kind==SessionKind::ViApplication && req.command==1010 && req.arguments.size()==64) {
      if(!vi_default_name(req.arguments))throw Error("VI_DISPLAY_NAME","vi:u",req.command,"display fora do perfil");
      target.vi_display=vi_default_display;
      common_payload=target.vi_display;common_size=8;
    } else if(session.kind==SessionKind::ViApplication && (req.command==1102 || req.command==1020) &&
              target.vi_display && req.arguments.size()==8 && get64(req.arguments,0)==target.vi_display) {
      if(req.command==1020)target.vi_display=0;
      else {common_payload=vi_width;common_tail=vi_height;common_size=16;}
    } else if(vi_application && req.command==5202 && req.arguments.size()==8 && !req.buffer_descriptors &&
              target.vi_display && get64(req.arguments,0)==target.vi_display) {
      // O refresh lógico independe da chegada de buffers ou do trabalho na GPU.
      if(!next.vi_vsync_deadline_ns)next.vi_vsync_deadline_ns=vi_monotonic_ns()+vi_refresh_ns;
      copied_handle=append_readable_event(next,AppletEventKind::ViVsync);
    } else if(vi_application && req.command==2020 && req.send_pid && req.arguments.size()==80 &&
              req.buffer_descriptors==1 && req.receive_buffers.size()==1 && !req.auto_receive_buffers &&
              req.receive_buffers[0].mode==0) {
      auto &layer=next.vi_layer;
      if(!layer || layer->opened || layer->display!=target.vi_display || !vi_default_name(std::span(req.arguments).first(64)) ||
         layer->id!=get64(req.arguments,64) || layer->aruid!=get64(req.arguments,72) || layer->aruid!=p.application_aruid)
        throw Error("VI_LAYER_OWNER","vi:u",req.command,"layer/display/ARUID não pertencem ao cliente");
      // write_native_window (switch2pc MIT). Somente parcel, sem pixels nem buffers de GPU.
      constexpr size_t parcel_size=60;
      const auto &descriptor=req.receive_buffers.front();
      storage_out=storage_destination(p,descriptor,parcel_size);
      storage_data.resize(parcel_size);
      put32(storage_data,0,40);put32(storage_data,4,16);put32(storage_data,8,4);put32(storage_data,12,56);
      put32(storage_data,16,2);put32(storage_data,20,uint32_t(p.modeled_pid));put32(storage_data,24,layer->binder_id);
      constexpr std::string_view driver="dispdrv";
      std::copy(driver.begin(),driver.end(),storage_data.begin()+40);
      layer->opened=true;
      common_payload=parcel_size;common_size=8;
    } else if(vi_relay && req.command==3 && req.arguments.size()==12 && req.buffer_descriptors==3 &&
              req.auto_receive_buffers==1 && req.send_buffers.size()==1 && req.receive_buffers.size()==1 &&
              next.vi_layer && next.vi_layer->opened && next.vi_layer->strong &&
              next.vi_layer->binder_id==get32(req.arguments,0) && !get32(req.arguments,8)) {
      auto &layer=*next.vi_layer;
      const auto &in=req.send_buffers.front();
      if(in.size>4096)
        throw Error("VI_BINDER_PARCEL","dispdrv",layer.id,"Parcel fora do limite");
      const auto view=nv_memory(p,in,false);
      std::vector<uint8_t> parcel(view.size());
      // O alias HIPC é emprestado pelo chamador síncrono. A leitura por byte
      // evita loads de host concorrentes não atômicos no heap guest. O
      // parser usa só o snapshot e o lock do processo conserva as VMAs.
      for(size_t i=0;i<view.size();++i)parcel[i]=__atomic_load_n(&view[i],__ATOMIC_ACQUIRE);
      const auto payload=producer_payload(parcel);
      const auto code=get32(req.arguments,4);
      std::array<uint32_t,96> reply{};
      size_t words=0;
      if(code==10) {
        // bq_transact/CONNECT de switch2pc. Geometria lógica, fila ainda vazia.
        if(layer.producer_api || payload.size()!=12 || get32(payload,0) || get32(payload,4)!=1 || get32(payload,8))
          throw Error("VI_BINDER_CONNECT","dispdrv",layer.id,"listener, API ou estado fora do contrato");
        layer.producer_api=1;
        reply={vi_width,vi_height,0,0,0};
        words=5;
      } else if(code==9 && layer.producer_api && payload.size()==4 && get32(payload,0)==2) {
        reply[0]=1; // NATIVE_WINDOW_FORMAT: RGBA_8888 do produtor lógico.
        words=2;
      } else if(code==3 && layer.producer_api && payload.size()==20 && get32(payload,0)<=1) {
        const auto width=get32(payload,4),height=get32(payload,8),format=get32(payload,12),usage=get32(payload,16);
        const auto slot=std::find_if(layer.slots.begin(),layer.slots.end(),[&](const auto &candidate){
          const auto &buffer=candidate.flattened;
          return candidate.nvmap_id && candidate.state==ViSlotState::Free &&
                 (!width || width==get32(buffer,4)) && (!height || height==get32(buffer,8)) &&
                 (!format || format==get32(buffer,0x10)) && !(usage&~get32(buffer,0x14));
        });
        if(slot==layer.slots.end())throw Error("VI_BUFFER_UNAVAILABLE","dispdrv",layer.id,"sem slot disponível para o pedido");
        slot->state=ViSlotState::Dequeued;
        // Dequeue de um slot nunca enfileirado. O compositor ainda não possui fence.
        reply[0]=uint32_t(slot-layer.slots.begin());
        reply[1]=1;reply[2]=36; // NvMultiFence achatado com zero fences.
        words=14;
      } else if(code==1 && layer.producer_api && payload.size()==4 && get32(payload,0)<layer.slots.size()) {
        const auto index=get32(payload,0);
        const auto &slot=layer.slots[index];
        if(!slot.nvmap_id || slot.state!=ViSlotState::Dequeued)
          throw Error("VI_BUFFER_SLOT","dispdrv",index,"RequestBuffer requer slot reservado pelo produtor");
        // bq_transact de switch2pc: devolve o GraphicBuffer achatado do slot.
        reply[0]=1;reply[1]=slot.flattened.size();
        for(size_t i=0;i<slot.flattened.size()/4;++i)reply[3+i]=get32(slot.flattened,i*4);
        words=4+slot.flattened.size()/4;
      } else if(code==7 && layer.producer_api) {
        // framing QueueBuffer (libnx BqBufferInput), limitado ao perfil
        // plano sem rotação e com uma fence de produtor já concluída.
        if(payload.size()!=96 || get32(payload,4)!=84 || get32(payload,8) ||
           get32(payload,0)>=layer.slots.size() || get32(payload,20)!=1 ||
           get64(payload,24) || get64(payload,32) || get64(payload,40) ||
           get32(payload,48)!=8 || get32(payload,52) || get32(payload,56)!=1 ||
           get32(payload,60)!=1 || get64(payload,72)!=UINT32_MAX ||
           get64(payload,80)!=UINT32_MAX || get64(payload,88)!=UINT32_MAX)
          throw Error("VI_QUEUE_ABI","dispdrv",layer.id,"QueueBuffer fora do perfil observado");
        const auto index=get32(payload,0),fence=get32(payload,64),threshold=get32(payload,68);
        auto &slot=layer.slots[index];
        if(!slot.nvmap_id || slot.state!=ViSlotState::Dequeued || !p.vi_vsync_deadline_ns)
          throw Error("VI_BUFFER_SLOT","dispdrv",index,"QueueBuffer exige slot reservado e consumidor VI");
        const auto &driver=next.resolve(owner,slot.nv_root);
        const auto channel=std::find_if(driver.nv_devices.begin(),driver.nv_devices.end(),[&](const auto &device){
          return device.type==NvDevice::GpuChannel && device.syncpoint_id==fence;
        });
        if(channel==driver.nv_devices.end() || channel->syncpoint_value<threshold)
          throw Error("VI_BUFFER_FENCE","dispdrv",fence,"fence de produtor ainda sem conclusão");
        const NvMapRecord *map=nullptr;
        for(const auto &device:driver.nv_devices)if(device.type==NvDevice::NvMap)
          for(const auto &candidate:device.maps)if(candidate.id==slot.nvmap_id)map=&candidate;
        const auto &descriptor=slot.flattened;
        const auto offset=get32(descriptor,0x78);
        const auto span=get64(descriptor,0x94);
        if(!map || !map->backing || !span || offset>=map->size || span>map->size-offset ||
           span>0x800000 || p.last_vi_queued.sequence==UINT64_MAX)
          throw Error("VI_BUFFER_NVMAP","dispdrv",slot.nvmap_id,"backing produtor inválido");
        const auto cpu=map->backing+offset;
        const auto &completion=channel->vi_color_completion;
        // Reutiliza o contrato de ownership de bq_transact (switch2pc MIT)
        // e o backing/fence originais; admite também a view final do draw Vulkan.
        const auto produced=find_vi_color_producer(completion,
          {cpu,span,slot.nvmap_id,get32(descriptor,4),get32(descriptor,8),
           get32(descriptor,0x80),get32(descriptor,0x70),offset},fence,threshold);
        if(!produced) {
          std::ostringstream detail;
          detail<<"slot sem produtor de cor canônico: nvmap="<<slot.nvmap_id
                <<" cpu=0x"<<std::hex<<cpu<<std::dec<<" span="<<span
                <<" geometry="<<get32(descriptor,4)<<'x'<<get32(descriptor,8)
                <<" pitch="<<get32(descriptor,0x70)<<" block_height_log2="<<get32(descriptor,0x80)
                <<" requested="<<fence<<':'<<threshold
                <<" completed="<<completion.fence_id<<':'<<completion.fence_after
                <<" clears="<<completion.color_clears.size()<<" draws="<<completion.draws.size()
                <<" presentation_eligible="<<completion.presentation_decompressions.size();
          throw Error("VI_BUFFER_PROVENANCE","dispdrv",index,detail.str());
        }
        if(const auto *historical=produced->historical) {
          // A prova pertence ao KickoffPb já aposentado, não à fence antiga
          // do clear produtor. Revalidar a raiz, canal, mapping e view viva.
          const auto as=channel->address_space_fd,map_fd=channel->nvmap_fd;
          if(!as || as>driver.nv_devices.size() || driver.nv_devices[as-1].type!=NvDevice::AsGpu ||
             !map_fd || map_fd>driver.nv_devices.size() || driver.nv_devices[map_fd-1].type!=NvDevice::NvMap ||
             !vi_historical_live(*historical,map->canonical_colors,map->backing,map->size))
            throw Error("VI_BUFFER_PROVENANCE","dispdrv",index,"prova histórica sem raiz/canal/backing vivo");
          const auto &maps=driver.nv_devices[map_fd-1].maps;
          if(std::none_of(maps.begin(),maps.end(),[&](const auto &candidate){return &candidate==map;}))
            throw Error("VI_BUFFER_PROVENANCE","dispdrv",index,"NVMap histórico não pertence ao canal");
          const auto surface=resolve_gpu_span(p,driver.nv_devices[as-1],driver.nv_devices[map_fd-1],
                                             historical->gpu_va,historical->span,false);
          if(surface.map_id!=map->id || surface.cpu_va!=cpu || surface.kind!=historical->kind)
            throw Error("VI_BUFFER_PROVENANCE","dispdrv",index,"mapping histórico mudou após aposentadoria");
        }
        // consume_vi_buffer continua verificando o SHA-256 real antes de
        // adquirir/apresentar e liberar o slot, inclusive alterações CPU.
        slot.pending={p.last_vi_queued.sequence+1,cpu,index,slot.nvmap_id,fence,threshold,
                      uint32_t(span),std::string(produced->sha256),produced->gpu_va,
                      produced->historical!=nullptr};
        slot.state=ViSlotState::Queued;
        next.last_vi_queued=slot.pending;
        const auto pending=std::count_if(layer.slots.begin(),layer.slots.end(),[](const auto &buffer){
          return buffer.state==ViSlotState::Queued;
        });
        reply={vi_width,vi_height,0,uint32_t(pending),0};
        words=5;
      } else if(code==11 && layer.producer_api && payload.size()==4 &&
                get32(payload,0)==layer.producer_api) {
        if(std::any_of(layer.slots.begin(),layer.slots.end(),[](const auto &slot){return slot.nvmap_id!=0;}))
          throw Error("VI_BINDER_DISCONNECT","dispdrv",layer.id,"produtor ainda mantém slots registrados");
        layer.producer_api=0;
        words=1;
      } else if(code==14 && layer.producer_api && payload.size()>=8 && get32(payload,0)<layer.slots.size()) {
        // SET_PREALLOCATED_BUFFER de switch2pc, com referência ao NVMap do processo.
        auto &slot=layer.slots[get32(payload,0)];
        const bool removing=payload.size()==8 && !get32(payload,4);
        if(removing && (slot.state==ViSlotState::Queued || slot.state==ViSlotState::Acquired))
          throw Error("VI_BUFFER_BUSY","dispdrv",get32(payload,0),"remoção aguarda a última leitura VI");
        if(slot.state!=ViSlotState::Free)
          throw Error("VI_BUFFER_SLOT","dispdrv",get32(payload,0),"slot ainda possui dono ativo");
        if(removing)slot={};
        else {
          if(payload.size()!=16+slot.flattened.size() || get32(payload,4)!=1 ||
             get32(payload,8)!=slot.flattened.size() || get32(payload,12))
            throw Error("VI_BUFFER_DESCRIPTOR","dispdrv",get32(payload,0),"objeto achatado inválido");
          const auto graphic=payload.subspan(16);
          const auto width=get32(graphic,4),height=get32(graphic,8),pitch=get32(graphic,0x70);
          const auto id=get32(graphic,0x2c),offset=get32(graphic,0x78),block_height=get32(graphic,0x80);
          const auto size=get64(graphic,0x94);
          const auto total=get32(graphic,0x50);
          if(get32(graphic,0)!=0x47424652 || get32(graphic,0x34)!=0xdaffcaff ||
             get32(graphic,0x20) || get32(graphic,0x24)!=(graphic.size()-0x28)/4 ||
             !width || !height || get32(graphic,0x10)!=1 || get32(graphic,0x44)!=1 ||
             get32(graphic,0x54)!=1 || width!=get32(graphic,0x5c) || height!=get32(graphic,0x60) ||
             get32(graphic,0x6c)!=3 || uint64_t(width)*4>pitch || pitch%64 || block_height>5 ||
             !size || size>total)
            throw Error("VI_BUFFER_DESCRIPTOR","dispdrv",id,"GraphicBuffer block-linear inválido");
          const auto rows=8ull<<block_height;
          if(((height+rows-1)/rows)*rows>size/pitch)
            throw Error("VI_BUFFER_DESCRIPTOR","dispdrv",id,"plano excede a faixa declarada");
          // O registro só publica metadados. Nenhum byte de pixel é consumido.
          const auto driver=std::find_if(p.sessions.begin(),p.sessions.end(),[&](const auto &candidate){
            return candidate.kind==SessionKind::NvDriver && !candidate.nv_root_handle &&
                candidate.nv_transfer && candidate.nv_client_aruid==layer.aruid;
          });
          const NvMapRecord *backing=nullptr;
          if(driver!=p.sessions.end())for(const auto &device:driver->nv_devices) {
            if(device.type!=NvDevice::NvMap)continue;
            for(const auto &map:device.maps)if(map.id==id)backing=&map;
          }
          if(!backing || !backing->backing || offset>backing->size || total>backing->size-offset)
            throw Error("VI_BUFFER_NVMAP","dispdrv",id,"plano sem backing NVMap válido");
          slot.nv_root=driver->handle;slot.nvmap_id=id;
          std::copy(graphic.begin(),graphic.end(),slot.flattened.begin());
        }
        words=1;
      } else throw Error("VI_BINDER_TRANSACTION","dispdrv",code,"transação do produtor sem contrato");
      constexpr size_t header=16;
      const auto reply_size=header+words*4;
      storage_out=storage_destination(p,req.receive_buffers.front(),reply_size);
      storage_data.resize(reply_size);
      binder_map_alias=true;
      put32(storage_data,0,words*4);put32(storage_data,4,header);put32(storage_data,12,reply_size);
      for(size_t i=0;i<words;++i)put32(storage_data,header+i*4,reply[i]);
    } else if(vi_relay && req.command==1 && req.arguments.size()==12 && next.vi_layer &&
              next.vi_layer->opened && next.vi_layer->binder_id==get32(req.arguments,0)) {
      const auto kind=get32(req.arguments,8);
      const auto delta=int32_t(get32(req.arguments,4));
      if(kind>1 || (delta!=1 && delta!=-1))throw Error("VI_BINDER_REF","dispdrv",req.command,"ajuste inválido");
      auto &ref=kind?next.vi_layer->strong:next.vi_layer->weak;
      if((delta<0 && ref==0) || (delta>0 && ref==UINT32_MAX))
        throw Error("VI_BINDER_REF","dispdrv",req.command,"referência fora dos limites");
      if(delta>0)++ref;else --ref;
    } else if(vi_relay && req.command==2 && req.arguments.size()==8 && !req.buffer_descriptors &&
              next.vi_layer && next.vi_layer->opened && next.vi_layer->strong &&
              next.vi_layer->binder_id==get32(req.arguments,0) && get32(req.arguments,4)==0xf) {
      copied_handle=append_readable_event(next,AppletEventKind::ViBufferAvailable);
    } else
      throw Error("VI_UNSUPPORTED_COMMAND",session.kind==SessionKind::ViRelay?"dispdrv":"vi:u",
                  req.command,"comando sem contrato");
  } else if(account) {
    if(!p.application_launch || !p.activation_epoch || !p.metadata ||
       !p.application_title || p.application_title!=p.metadata->program_id ||
       !p.modeled_pid || session.client_pid!=p.modeled_pid || !root.domain_root_id ||
       req.type!=6 || req.token)
      throw Error("ACCOUNT_CONTEXT","acc:u0",req.command,"sessão fora da aplicação autenticada");
    // O PID real vem do cliente SM vinculado pelo transporte.
    const AccountApplicationBinding binding{p.owner,p.generation,session.client_pid,p.application_title};
    if(p.account_application && *p.account_application!=binding)
      throw Error("ACCOUNT_BINDING","acc:u0",req.command,"vínculo existente pertence a outro processo");
    if(req.domain_id!=root.domain_root_id) {
      const auto manager=std::find_if(root.domain_objects.begin(),root.domain_objects.end(),[&](const auto &o){
        return o.id==req.domain_id && o.open && o.parent==root.domain_root_id &&
               o.kind==AppletObjectKind::AccountManagerForApplication;
      });
      if(manager==root.domain_objects.end())
        throw Error("ACCOUNT_CONTEXT","acc:u0",req.domain_id,"objeto ACC inexistente ou fechado");
      if(!root.registered || !p.account_application || !p.launch_parameter_user ||
         req.command!=0 || req.send_pid || !req.arguments.empty())
        throw Error("ACCOUNT_MANAGER_UNSUPPORTED","acc:u0",req.command,"método sem contrato local");
      // P5R manager_for_application: CheckAvailability. Este perfil é estritamente local.
      common_payload=0;common_size=4;
    } else if(req.command==140 && req.send_pid && !req.copied_process_handle &&
       req.arguments.size()==8 && !get64(req.arguments,0)) {
      if(root.registered)service_result=(41u<<9)|124u; // ApplicationLaunchPropertyAlreadyInit.
      else {
        next.account_application=binding;
        target.registered=true;
      }
    } else if(req.command==1 && !req.send_pid && !req.copied_process_handle &&
              !req.buffer_descriptors && !req.auto_receive_buffers && req.arguments.size()==16 &&
              root.registered && p.account_application && p.launch_parameter_user) {
      // P5R (MIT), svc_account.cpp::account / users.cpp::user_find:
      // consulta dos dois words do UID, sem criar usuário ou autenticação online.
      // O perfil NS4 já foi provisionado pelo PopLaunchParameter da 11AD.
      const std::array uid{get64(req.arguments,0),get64(req.arguments,8)};
      common_payload=((*p.launch_parameter_user==uid) && (uid[0] || uid[1])) ? 1 : 0;
      common_size=4; // bool u8 no word de resposta CMIF, padding zero.
    } else if(req.command==101 && !req.send_pid && req.arguments.size()==16 &&
              root.registered && p.account_application) {
      const std::array uid{get64(req.arguments,0),get64(req.arguments,8)};
      if(!uid[0] && !uid[1])service_result=(20u<<9)|124u;
      else if(p.launch_parameter_user!=uid)service_result=(100u<<9)|124u;
      else {
        if(target.domain_objects.size()>=32 || target.next_domain_id<2 || target.next_domain_id==UINT32_MAX)
          throw Error("ACCOUNT_DOMAIN_LIMIT","acc:u0",req.command,"registro de objetos lotado");
        output_object=target.next_domain_id++;
        target.domain_objects.push_back({output_object,req.domain_id,AppletObjectKind::AccountManagerForApplication,true});
      }
    } else if(req.command==150 && !req.send_pid && req.arguments.empty() &&
              root.registered && p.account_application) {
      // IsUserAccountSwitchLocked, perfil local sem restrição de troca.
      common_payload=0;common_size=4;
    } else throw Error("ACCOUNT_UNSUPPORTED_COMMAND","acc:u0",req.command,"método ou argumentos fora do perfil");
    domain_status_reply=true;
  } else if(session.kind==SessionKind::Settings) {
    if(!p.modeled_pid || session.client_pid!=p.modeled_pid || req.send_pid || req.domain_id)
      throw Error("SET_REQUEST_ABI","set",req.command,"cliente ou formato inválido");
    if(req.command==0 && req.arguments.empty()) {
      common_payload=launch_language;common_size=8;
    } else if(req.command==2 && req.arguments.size()==4 && get32(req.arguments,0)<languages.size()) {
      common_payload=pack_language(languages[get32(req.arguments,0)]);common_size=8;
    } else if(req.command==5 && req.arguments.empty() && req.buffer_descriptors==1 && !req.auto_receive_buffers &&
              req.receive_buffers.size()==1 && !req.receive_buffers[0].mode) {
      constexpr size_t bytes=languages.size()*sizeof(uint64_t);
      const auto &out=req.receive_buffers.front();
      if(out.size<bytes || out.size>4096)throw Error("SET_LANGUAGE_BUFFER","set",out.address,"descritor B fora do contrato");
      storage_out=storage_destination(p,out,out.size).first(bytes);
      storage_data.resize(bytes);
      for(size_t j=0;j<languages.size();++j) {
        const auto code=pack_language(languages[j]);
        put32(storage_data,8*j,uint32_t(code));
        put32(storage_data,8*j+4,uint32_t(code>>32));
      }
      common_payload=languages.size();common_size=4;
    } else
      throw Error("SET_UNSUPPORTED_COMMAND","set",req.command,"consulta fora do perfil de idiomas");
  } else if(session.kind==SessionKind::FileSystemProxy) {
    const bool bound_client=bound_fsp(p,session) && !req.copied_process_handle;
    const bool root_request=bound_client && req.domain_id==root.domain_root_id;
    const bool live_source=root.registered && p.romfs && p.metadata &&
                           p.romfs->title()==p.application_title && p.romfs->title()==p.metadata->program_id &&
                           p.romfs->size() && p.romfs->size()<=INT64_MAX;
    if(root_request && req.command==1 && req.send_pid && req.arguments.size()==8 && !get64(req.arguments,0)) {
      // libnx _fsInitialize: SetCurrentProcess associa PID ao objeto raiz.
      target.registered=true;
    } else if(root_request && root.registered && req.command==1005 && !req.send_pid && req.arguments.empty()) {
      common_payload=0; // Perfil sem gravação de log de acessos FSP.
      common_size=4;
    } else if(root_request && root.registered && root.domain_root_id && req.type==6 && req.command==51 &&
              !req.send_pid && !req.token && req.arguments.size()==72 && !req.buffer_descriptors && !req.auto_receive_buffers) {
      // libnx fsOpenSaveDataFileSystem: espaço u8 + padding + SaveDataAttribute 0x40.
      const auto &args=req.arguments;
      const std::array uid{get64(args,16),get64(args,24)};
      const auto title=get64(args,8);
      const AccountApplicationBinding expected{p.owner,p.generation,p.modeled_pid,p.application_title};
      if(get64(args,0)!=1 || (title && title!=p.application_title) || get64(args,32) ||
         get64(args,40)!=1 || get64(args,48) || get64(args,56) || get64(args,64) ||
         !p.metadata || p.metadata->program_id!=p.application_title || !p.application_launch ||
         !p.activation_epoch || p.account_application!=expected || !p.launch_parameter_user ||
         uid!=*p.launch_parameter_user || (!uid[0] && !uid[1]))
        throw Error("FSP_SAVE_ATTRIBUTE","fsp-srv",req.command,"atributo fora do save local da aplicação");
      for(const auto &s:p.sessions)for(const auto &o:s.domain_objects)
        if(o.open && o.save_directory)
          throw Error("FSP_SAVE_MOUNT_BUSY","fsp-srv",req.command,"save local já montado");
      auto mounted=open_local_save(p.local_save_root,p.application_title,uid);
      if(mounted.error==ENOENT)service_result=0x202;
      else if(mounted.error)throw Error("FSP_SAVE_HOST","fsp-srv",req.command,"openat errno="+std::to_string(mounted.error));
      else {
        if(target.domain_objects.size()>=32 || target.next_domain_id<2 || target.next_domain_id==UINT32_MAX)
          throw Error("FSP_STORAGE_OBJECT_LIMIT","fsp-srv",req.command,"registro de objetos lotado");
        output_object=target.next_domain_id++;
        target.domain_objects.push_back({output_object,req.domain_id,AppletObjectKind::SaveFileSystem,true,false,{},std::move(mounted.lease),{}});
        std::fprintf(stderr,"FSP_SAVE_MOUNTED title=%016" PRIx64 " object=%u profile=directory\n",p.application_title,output_object);
      }
    } else if(bound_client && root.registered && save_path && !req.send_pid && !req.token &&
              req.buffer_descriptors==1 && req.pointer_inputs.size()==1 && !req.auto_receive_buffers &&
              ((req.command==7 && req.arguments.empty()) ||
               (req.command==8 && req.arguments.size()==4 && get32(req.arguments,0)==1))) {
      const auto &descriptor=req.pointer_inputs.front();
      if(descriptor.size!=0x301)throw Error("FSP_SAVE_PATH_ABI","fsp-srv",req.command,"FspPath exige 0x301 bytes");
      const auto raw_path=nv_memory(p,descriptor,false);
      std::array<char,0x301> path{};
      for(size_t i=0;i<path.size();++i)path[i]=char(__atomic_load_n(&raw_path[i],__ATOMIC_ACQUIRE));
      const auto end=std::find(path.begin(),path.end(),'\0');
      if(end==path.end())throw Error("FSP_SAVE_PATH_ABI","fsp-srv",req.command,"caminho sem terminador");
      auto entry=open_save_entry(*save_it->save_directory,std::string_view(path.data(),size_t(end-path.begin())),req.command==8);
      if(entry.error==ENOENT || entry.error==ENOTDIR || entry.error==EISDIR)service_result=0x202;
      else if(entry.error)throw Error("FSP_SAVE_HOST","fsp-srv",req.command,"path errno="+std::to_string(entry.error));
      else if(req.command==7) {
        struct stat st{};
        if(::fstat(entry.lease->fd,&st))throw Error("FSP_SAVE_HOST","fsp-srv",req.command,"fstat errno="+std::to_string(errno));
        common_size=4;common_payload=S_ISDIR(st.st_mode)?0:1;
      } else {
        if(target.domain_objects.size()>=32 || target.next_domain_id<2 || target.next_domain_id==UINT32_MAX)
          throw Error("FSP_STORAGE_OBJECT_LIMIT","fsp-srv",req.command,"registro de objetos lotado");
        output_object=target.next_domain_id++;
        target.domain_objects.push_back({output_object,req.domain_id,AppletObjectKind::SaveFile,true,false,{},save_it->save_directory,std::move(entry.lease)});
      }
    } else if(bound_client && root.registered && save_file && req.type==6 && !req.send_pid && !req.token &&
              req.command==4 && req.arguments.empty() && !req.buffer_descriptors && !req.auto_receive_buffers) {
      if(const int error=local_save_size(*save_it->save_file,common_payload))
        throw Error("FSP_SAVE_HOST","fsp-srv",req.command,"fstat errno="+std::to_string(error));
      common_size=8;
    } else if(bound_client && root.registered && save_read && !req.send_pid && !req.token &&
              req.arguments.size()==24 && !get64(req.arguments,0) && !req.auto_receive_buffers &&
              req.buffer_descriptors==1 && req.receive_buffers.size()==1) {
      const auto offset=get64(req.arguments,8),count=get64(req.arguments,16);
      if(count>kRomfsReadLimit || offset>INT64_MAX || count>uint64_t(INT64_MAX)-offset)
        throw Error("FSP_SAVE_READ_RANGE","fsp-srv",offset,"leitura fora do limite");
      auto dst=storage_destination(p,req.receive_buffers.front(),count);
      storage_data.resize(count);size_t done=0;
      if(const int error=read_local_save(*save_it->save_file,offset,storage_data,done))
        throw Error("FSP_SAVE_HOST","fsp-srv",req.command,"pread errno="+std::to_string(error));
      storage_data.resize(done);storage_out=dst.first(done);common_payload=done;common_size=8;
    } else if(root_request && root.domain_root_id && req.command==200 && !req.send_pid && req.arguments.empty()) {
      if(!live_source)throw Error("FSP_ROMFS_SOURCE_UNAVAILABLE","fsp-srv",req.command,"sem fonte para o programa do cliente");
      if(target.domain_objects.size()>=32 || target.next_domain_id<2 || target.next_domain_id==UINT32_MAX)
        throw Error("FSP_STORAGE_OBJECT_LIMIT","fsp-srv",req.command,"registro de objetos lotado");
      output_object=target.next_domain_id++;
      target.domain_objects.push_back({output_object,req.domain_id,AppletObjectKind::FileStorage,true,false,p.romfs});
    } else if(bound_client && root.registered && initial_child && initial_child->storage && !req.send_pid &&
              req.command==4 && req.arguments.empty()) {
      common_payload=initial_child->storage->size();
      common_size=8;
    } else
      throw Error("FSP_UNSUPPORTED_COMMAND","fsp-srv",req.command,"operação sem backend FSP");
    domain_status_reply=root.domain_root_id!=0;
  } else if(time_service || clock_session) {
    if(!p.modeled_pid || session.client_pid!=p.modeled_pid || req.send_pid || !req.arguments.empty())
      throw Error("TIME_REQUEST_ABI","time:u",req.command,"identidade ou parâmetros inválidos");
    const auto clock=std::find_if(root.domain_objects.begin(),root.domain_objects.end(),[&](const auto &o) {
      return o.id==req.domain_id && o.open && o.kind==AppletObjectKind::TimeSystemClock;
    });
    // P5R svc_time.cpp: objetos tipados e tempo POSIX dos relógios locais.
    if(time_service && req.domain_id==root.domain_root_id && req.command==20) {
      if(!next.time_memory)next.time_memory=TimeSharedMemory::create(owner,p.generation);
      copied_handle=append_shared_handle(next,next.time_memory->backing);
      domain_status_reply=root.domain_root_id!=0;
    } else if(time_service && req.domain_id==root.domain_root_id && req.command<5) {
      constexpr std::array kinds{AppletObjectKind::TimeSystemClock,AppletObjectKind::TimeNetworkClock,
                                 AppletObjectKind::TimeSteadyClock,AppletObjectKind::TimeZone,
                                 AppletObjectKind::TimeSystemClock};
      constexpr std::array sessions{SessionKind::TimeSystemClock,SessionKind::TimeNetworkClock,
                                    SessionKind::TimeSteadyClock,SessionKind::TimeZone,SessionKind::TimeSystemClock};
      if(root.domain_root_id) {
        if(target.domain_objects.size()>=32 || target.next_domain_id<2 || target.next_domain_id==UINT32_MAX)
          throw Error("TIME_OBJECT_LIMIT","time:u",req.command,"registro de objetos lotado");
        output_object=target.next_domain_id++;
        target.domain_objects.push_back({output_object,req.domain_id,kinds[req.command],true});
      } else moved=append_session(next,sessions[req.command],session.client_pid);
    } else if(req.command==0 && (session.kind==SessionKind::TimeSystemClock || clock!=root.domain_objects.end())) {
      if(!next.time_memory)next.time_memory=TimeSharedMemory::create(owner,p.generation);
      common_payload=uint64_t(read_time_snapshot(next.time_memory->page,guest_tick()));
      common_size=8;
      domain_status_reply=root.domain_root_id!=0;
    } else
      throw Error("TIME_UNSUPPORTED_COMMAND","time:u",req.command,"relógio ou operação ainda sem backend");
  } else if(session.kind==SessionKind::LogManager) {
    if(req.command!=0 || !req.send_pid || req.copied_process_handle || req.arguments.size()!=8 || get64(req.arguments,0))
      throw Error("LM_OPEN_LOGGER","lm",req.command,"OpenLogger exige ClientProcessId e argumento zero");
    moved=append_session(next,SessionKind::Logger,p.modeled_pid);
  } else if(session.kind==SessionKind::AppletOERoot) {
    if(!p.application_launch)throw Error("IPC_UNSUPPORTED_SERVICE","appletOE",req.command,"proxy de aplicação requer contrato próprio");
    if(!p.metadata || p.application_title!=p.metadata->program_id || !p.modeled_pid ||
       target.client_pid!=p.modeled_pid || req.type!=6 || !req.domain_id || req.token)
      throw Error("APPLET_CONTEXT","appletOE",req.command,"identidade/interface/protocolo inválidos");
    AppletObjectKind kind=AppletObjectKind::ApplicationProxy;
    if(req.domain_id==target.domain_root_id) {
      if(req.command || !req.send_pid || req.copied_process_handle!=0xffff8001u ||
         req.arguments.size()!=8 || get64(req.arguments,0))
        throw Error("APPLET_OPEN_PROXY","appletOE",req.command,"OpenApplicationProxy exige PID/copy CurrentProcess/reservado zero");
      if(std::any_of(target.domain_objects.begin(),target.domain_objects.end(),[](const auto &o){return o.kind==AppletObjectKind::ApplicationProxy && o.open;}))
        throw Error("APPLET_PROXY_EXISTS","appletOE",0,"proxy já associado à aplicação nesta sessão");
    } else {
      auto object=std::find_if(target.domain_objects.begin(),target.domain_objects.end(),[&](const auto &o){return o.id==req.domain_id && o.open;});
      if(object==target.domain_objects.end())throw Error("APPLET_DOMAIN_OBJECT","appletOE",req.domain_id,"objeto inexistente/fechado neste domínio");
      if(am_framebuffer_init && object->kind!=AppletObjectKind::ApplicationFunctions)
        throw Error("APPLET_COPYRIGHT_TRANSFER","appletOE",req.domain_id,"handle reservado a IApplicationFunctions");
      if(object->kind==AppletObjectKind::CommonStateGetter && req.command==0 && !req.send_pid && req.arguments.empty()){event_query=true;event_kind=AppletEventKind::CommonStateMessage;}
      else if(object->kind==AppletObjectKind::CommonStateGetter && req.command==1 && !req.send_pid && !req.copied_process_handle && req.arguments.empty()) {
        domain_status_reply=true;
        if(next.applet_messages.empty()) service_result=0x680;
        else {
          common_payload=next.applet_messages.front();
          common_size=4;
          next.applet_messages.pop_front();
        }
      }
      else if(object->kind==AppletObjectKind::CommonStateGetter && req.command==9 && !req.send_pid && !req.copied_process_handle && req.arguments.empty()) {
        domain_status_reply=true;
        common_payload=static_cast<uint8_t>(p.application_focus);
        common_size=4; // u8 de saída, alinhado a um word HIPC.
      }
      else if(object->kind==AppletObjectKind::CommonStateGetter && (req.command==5 || req.command==6) &&
              !req.send_pid && !req.copied_process_handle && req.arguments.empty()) {
        // P5R svc_am.cpp: perfil portátil, OperationMode u8 e PerformanceMode normal u32.
        common_payload=0;common_size=4;domain_status_reply=true;
      }
      // libnx applet.c (b156b477): CommonStateGetter 10/11/12/13.
      // Perfil de uma aplicação ativa em primeiro plano, sem suspensão Horizon.
      // O APK mantém a tela ligada; este estado não altera a política Android.
      else if(object->kind==AppletObjectKind::CommonStateGetter && req.command>=10 && req.command<=13 &&
              !req.send_pid && req.copy_handles.empty() && req.arguments.empty() &&
              !req.buffer_descriptors && !req.auto_receive_buffers && req.pointer_inputs.empty() && req.move_handles.empty() && req.domain_input_objects.empty() &&
              p.library_applet_launchable()) {
        if(req.command==13) {event_query=true;event_kind=AppletEventKind::AcquiredSleepLock;}
        else {
          // Sem suspensão concorrente neste perfil, aquisição/reacquisição é imediata.
          next.sleep_lock_acquired=req.command!=11;
          domain_status_reply=true;
          std::fprintf(stderr,"AM_SLEEP_LOCK command=%u acquired=%u\n",req.command,unsigned(next.sleep_lock_acquired));
        }
      }
      // P5R/P4G svc_am.cpp::self_controller cmd 9; libnx aguarda evento manual.
      // Apenas prontidão do lançamento, não cria applet nem publica seu resultado.
      else if(object->kind==AppletObjectKind::SelfController && req.command==9 &&
              !req.send_pid && !req.copied_process_handle && req.arguments.empty()) {
        event_query=true;event_kind=AppletEventKind::LibraryAppletLaunchable;
      }
      // libnx appletSetScreenShotPermission: s32 (0 inherit, 1 enable, 2 disable), no output.
      // Retain guest capture policy; Android presentation and diagnostic capture are separate.
      else if(object->kind==AppletObjectKind::SelfController && req.command==10 &&
              !req.send_pid && req.copy_handles.empty() && req.arguments.size()==4 &&
              !req.buffer_descriptors && !req.auto_receive_buffers && req.pointer_inputs.empty() && req.move_handles.empty() && req.domain_input_objects.empty() &&
              get32(req.arguments,0)<=2) {
        next.screenshot_permission=get32(req.arguments,0);
        domain_status_reply=true;
        std::fprintf(stderr,"AM_SCREENSHOT_PERMISSION value=%u\n",next.screenshot_permission);
      }
      else if(object->kind==AppletObjectKind::SelfController && req.command==13 &&
              !req.send_pid && !req.copied_process_handle && req.arguments.size()==3 &&
              std::all_of(req.arguments.begin(),req.arguments.end(),[](auto v){return v<=1;})) {
        next.focus_handling=std::array{req.arguments[0],req.arguments[1],req.arguments[2]};
        domain_status_reply=true;
      }
      else if(object->kind==AppletObjectKind::SelfController && req.command==16 &&
              !req.send_pid && !req.copied_process_handle && req.arguments.size()==1 && req.arguments[0]<=1) {
        next.suspend_out_of_focus=req.arguments[0]!=0;
        domain_status_reply=true;
      }
      else if(object->kind==AppletObjectKind::SelfController && (req.command==11 || req.command==12) &&
              !req.send_pid && !req.copied_process_handle && req.arguments.size()==1 && req.arguments[0]<=1) {
        auto &enabled=req.command==11?next.operation_mode_notifications:next.performance_mode_notifications;
        enabled=req.arguments[0]!=0;
        domain_status_reply=true;
      }
      else if(object->kind==AppletObjectKind::SelfController && req.command==40 && !req.send_pid &&
              !req.copied_process_handle && req.arguments.empty() && p.activation_epoch &&
              p.foreground_rights_acquired && p.application_aruid) {
        const auto display=std::find_if(p.sessions.begin(),p.sessions.end(),[](const auto &candidate){
          return candidate.kind==SessionKind::ViApplication && candidate.open && !candidate.remote_closed &&
                 candidate.vi_display==vi_default_display;
        });
        if(display==p.sessions.end() || next.vi_layer || next.next_vi_layer>UINT32_MAX)
          throw Error("VI_LAYER_CREATE","appletOE",req.command,"display ausente ou layer já existente");
        const auto id=next.next_vi_layer++;
        next.vi_layer=ViManagedLayer{id,display->vi_display,p.application_aruid,uint32_t(id)};
        common_payload=id;common_size=8;domain_status_reply=true;
      }
      else if(object->kind==AppletObjectKind::SelfController && req.command==91 && p.modeled_active_launch && !req.send_pid && req.arguments.empty())event_query=true;
      else if(object->kind==AppletObjectKind::ApplicationFunctions && am_framebuffer_init &&
              req.arguments.size()==16 && p.address_space) {
        const auto width=get32(req.arguments,0),height=get32(req.arguments,4);
        const auto size=get64(req.arguments,8);
        const auto transfer_handle=req.copy_handles.front();
        if(!width || width>1280 || !height || height>720 || (size&0x3ffff) ||
           size<uint64_t(width)*height*4 || root.copyright_framebuffer)
          throw Error("APPLET_COPYRIGHT_FRAMEBUFFER","appletOE",req.command,"geometria, capacidade ou estado inválido");
        const auto transfers=p.address_space->transfer_memory();
        const auto transfer=std::find_if(transfers.begin(),transfers.end(),[&](const auto &t){
          return t.handle==transfer_handle && t.guest_open && !t.service_references &&
                 t.owner==p.owner && t.generation==p.generation && t.size==size;
        });
        if(transfer==transfers.end())
          throw Error("APPLET_COPYRIGHT_TRANSFER","appletOE",transfer_handle,"transferência incompatível com a aplicação");
        retain_transfer=transfer_handle;
        retain_size=size;
        target.copyright_framebuffer=CopyrightFramebuffer{width,height,transfer_handle,size};
        domain_status_reply=true;
      }
      else if(object->kind==AppletObjectKind::ApplicationFunctions && am_copyright_image &&
              req.arguments.size()==20 && !req.send_pid && !req.auto_receive_buffers &&
              root.copyright_framebuffer) {
        const auto &fb=*root.copyright_framebuffer;
        std::array<uint32_t,4> rect{};
        for(size_t j=0;j<rect.size();++j)rect[j]=get32(req.arguments,4*j);
        const auto [x,y,width,height]=rect;
        const auto input=req.send_buffers.front();
        if(get32(req.arguments,16)!=1 || !width || !height ||
           x>=fb.width || width>fb.width-x || y>=fb.height || height>fb.height-y ||
           input.mode>1 || input.size!=uint64_t(width)*height*4)
          throw Error("APPLET_COPYRIGHT_IMAGE","appletOE",req.command,"retângulo, origem ou descritor incompatível");
        // O retângulo observado usa origem superior esquerda em RGBA8.
        copyright_input=nv_memory(p,{input.address,input.size,0},false);
        target.copyright_framebuffer->image_rect=rect;
        domain_status_reply=true;
      }
      // libnx appletIsGamePlayRecordingSupported / appletSetGamePlayRecordingState.
      // Like the reference HLE policy, retain the requested state; this is NOT
      // a video recording implementation. Support query remains false.
      else if(object->kind==AppletObjectKind::ApplicationFunctions && (req.command==65 || req.command==67) &&
              !req.send_pid && req.copy_handles.empty() && !req.buffer_descriptors && !req.auto_receive_buffers &&
              req.pointer_inputs.empty() && req.move_handles.empty() && req.domain_input_objects.empty() &&
              ((req.command==65 && req.arguments.empty()) || (req.command==67 && req.arguments.size()==4 && get32(req.arguments,0)<=1))) {
        domain_status_reply=true;
        if(req.command==65){common_payload=0;common_size=4;}
        else {
          next.gameplay_recording_requested=get32(req.arguments,0)!=0;
          std::fprintf(stderr,"AM_GAMEPLAY_RECORDING_POLICY requested=%u supported=0\n",unsigned(next.gameplay_recording_requested));
        }
      }
      else if(object->kind==AppletObjectKind::ApplicationFunctions && req.command==102 &&
              !req.send_pid && req.arguments.size()==1 && req.arguments[0]<=1 &&
              root.copyright_framebuffer) {
        target.copyright_framebuffer->visible=req.arguments[0]!=0;
        domain_status_reply=true;
      }
      else if(object->kind==AppletObjectKind::ApplicationFunctions && req.command==1 &&
              !req.send_pid && req.arguments.size()==4) {
        domain_status_reply=true;
        const AccountApplicationBinding binding{p.owner,p.generation,session.client_pid,p.application_title};
        if(get32(req.arguments,0)!=2 || p.launch_parameter_user)
          service_result=0x2a80; // Fila de parâmetros sem entrada para este tipo.
        else {
          if(p.account_application!=binding)
            throw Error("APPLET_LAUNCH_USER_BINDING","appletOE",req.command,"aplicação sem vínculo ACC");
          // Perfil local provisionado pelo runtime, estável entre bases e boots.
          next.launch_parameter_user=std::array<uint64_t,2>{0x92ea0b3c7fc54ad6,0xb761e348f592c0a1};
          kind=AppletObjectKind::LaunchParameterStorage;
        }
      }
      else if(object->kind==AppletObjectKind::LaunchParameterStorage && req.command==0 &&
              !req.send_pid && req.arguments.empty() && p.launch_parameter_user) {
        domain_status_reply=true;
        kind=AppletObjectKind::LaunchParameterAccessor;
      }
      else if(object->kind==AppletObjectKind::LaunchParameterAccessor && !req.send_pid &&
              p.launch_parameter_user) {
        constexpr size_t size=0x88;
        domain_status_reply=true;
        if(req.command==0 && req.arguments.empty()) {
          common_payload=size;common_size=8;
        } else if(am_storage_read && req.arguments.size()==8 && req.buffer_descriptors==1 &&
                  req.auto_receive_buffers<=1 && req.receive_buffers.size()==1 && !req.receive_buffers[0].mode) {
          const auto offset=get64(req.arguments,0);
          const auto out=req.receive_buffers.front();
          if(offset>size || out.size>size-offset)service_result=0x3e880;
          else {
            // P5R svc_account.cpp, MIT: magic, flag de seleção e UID 128-bit.
            std::array<uint8_t,size> parameter{};
            put32(parameter,0,0xc79497ca);put32(parameter,4,1);
            for(size_t i=0;i<2;++i) {
              const auto uid=(*p.launch_parameter_user)[i];
              put32(parameter,8+i*8,uint32_t(uid));put32(parameter,12+i*8,uint32_t(uid>>32));
            }
            storage_out=storage_destination(p,out,out.size);
            storage_data.assign(parameter.begin()+offset,parameter.begin()+offset+out.size);
            next.last_launch_parameter_read={offset,out.address,out.size,sha256_bytes(storage_data)};
          }
        } else throw Error("APPLET_LAUNCH_STORAGE_ABI","appletOE",req.command,"comando de accessor fora do contrato");
      }
      // P5R/P4G svc_am.cpp::library_applet_creator / library_applet: objetos,
      // fila por valor e evento após saída. Sem fallback de storage zerado.
      else if(object->kind==AppletObjectKind::LibraryAppletCreator && !req.send_pid && req.copy_handles.empty() &&
              !req.buffer_descriptors && req.domain_input_objects.empty() && req.arguments.size()==8 && req.command==0) {
        if(get32(req.arguments,0)!=0xc || get32(req.arguments,4)!=0 || !p.library_applet_launchable() ||
           std::any_of(target.domain_objects.begin(),target.domain_objects.end(),[](const auto &o){return o.open && o.kind==AppletObjectKind::ControllerApplet;}))
          throw Error("APPLET_CONTROLLER_CREATE","appletOE",req.command,"somente Controller AllForeground, um por vez");
        kind=AppletObjectKind::ControllerApplet;domain_status_reply=true;controller_create=true;
      }
      else if(object->kind==AppletObjectKind::LibraryAppletCreator && req.command==10 && !req.send_pid &&
              req.copy_handles.empty() && !req.buffer_descriptors && req.arguments.size()==8) {
        const auto size=get64(req.arguments,0);
        if(!size || size>kControllerStorageLimit || !std::any_of(target.domain_objects.begin(),target.domain_objects.end(),[](const auto &o){return o.open && o.kind==AppletObjectKind::ControllerApplet;}))
          throw Error("APPLET_CONTROLLER_STORAGE_SIZE","appletOE",size,"storage de entrada fora do perfil");
        kind=AppletObjectKind::ControllerStorage;domain_status_reply=true;controller_new_storage.resize(size);
      }
      else if(object->kind==AppletObjectKind::ControllerStorage && req.command==0 && !req.send_pid &&
              req.copy_handles.empty() && !req.buffer_descriptors && req.arguments.empty()) {
        kind=AppletObjectKind::ControllerStorageAccessor;domain_status_reply=true;
      }
      else if(object->kind==AppletObjectKind::ControllerStorageAccessor && !req.send_pid && req.copy_handles.empty()) {
        auto parent=std::find_if(target.domain_objects.begin(),target.domain_objects.end(),[&](const auto &o){
          return o.open && o.id==object->parent && o.kind==AppletObjectKind::ControllerStorage;
        });
        if(parent==target.domain_objects.end())throw Error("APPLET_CONTROLLER_LIFETIME","appletOE",object->id,"storage pai fechado");
        auto &blob=parent->controller_storage;domain_status_reply=true;
        if(req.command==0 && req.arguments.empty() && !req.buffer_descriptors) {common_payload=blob.size();common_size=8;}
        else if(controller_write && req.arguments.size()==8 && !parent->controller_output && !req.auto_receive_buffers &&
                req.send_buffers.size()==1 && req.receive_buffers.empty() && req.pointer_inputs.empty() &&
                (req.buffer_descriptors==1 || req.buffer_descriptors==2)) {
          const auto off=get64(req.arguments,0);const auto in=req.send_buffers.front();
          if(in.mode || !in.size || off>blob.size() || in.size>blob.size()-off)
            throw Error("APPLET_CONTROLLER_STORAGE_RANGE","appletOE",off,"Write fora do storage");
          const auto view=nv_memory(p,in,false);
          std::copy(view.begin(),view.end(),blob.begin()+off);
        } else if(controller_read && req.arguments.size()==8 && req.receive_buffers.size()==1 &&
                  req.send_buffers.empty() && req.pointer_inputs.empty() && req.buffer_descriptors==1 && req.auto_receive_buffers<=1) {
          const auto off=get64(req.arguments,0);const auto out=req.receive_buffers.front();
          if(off>blob.size() || out.size>blob.size()-off)
            throw Error("APPLET_CONTROLLER_STORAGE_RANGE","appletOE",off,"Read fora do storage");
          storage_out=storage_destination(p,out,out.size);
          storage_data.assign(blob.begin()+off,blob.begin()+off+out.size);
        } else throw Error("APPLET_CONTROLLER_STORAGE_ABI","appletOE",req.command,"accessor fora do contrato");
      }
      else if(object->kind==AppletObjectKind::ControllerApplet && object->controller && !req.send_pid &&
              req.copy_handles.empty() && !req.buffer_descriptors && req.arguments.empty()) {
        auto &state=*object->controller;domain_status_reply=true;
        if(req.command==100 && req.domain_input_objects.size()==1) {
          const auto id=req.domain_input_objects.front();
          const auto input=std::find_if(target.domain_objects.begin(),target.domain_objects.end(),[&](const auto &o){
            return o.open && o.id==id && o.kind==AppletObjectKind::ControllerStorage && !o.controller_output && o.parent==object->parent;
          });
          if(input==target.domain_objects.end() || !state.push(input->controller_storage))
            throw Error("APPLET_CONTROLLER_INPUT","appletOE",id,"storage de entrada inválido ou fila cheia");
          controller_pushed=true;
        } else if(!req.domain_input_objects.empty())throw Error("APPLET_CONTROLLER_INPUT","appletOE",req.command,"objetos inesperados");
        else if(req.command==0 || req.command==105) {
          event_query=true;event_kind=req.command==0?AppletEventKind::ControllerAppletDone:AppletEventKind::ControllerAppletOutput;
          controller_event_object=object->id;
        } else if(req.command==1) {common_payload=state.completed;common_size=4;}
        else if(req.command==10) {
          for(size_t i=0;i<state.inputs.size();++i) {
            const auto &in=state.inputs[i];
            std::fprintf(stderr,"AM_CONTROLLER_INPUT index=%zu bytes=%zu first_word=%08x\n",i,in.size(),in.size()>=4?get32(in,0):0);
          }
          controller_args=state.arguments();
          if(!controller_args || state.started || state.completed || !p.library_applet_launchable())
            throw Error("APPLET_CONTROLLER_ARGUMENTS","appletOE",req.command,"CommonArgs/Private/ControllerSupport inválidos ou Start repetido");
          const auto &a=*controller_args;
          std::fprintf(stderr,"AM_CONTROLLER_ARGUMENTS version=%u mode=%u min=%u max=%u single=%u styles=%x hold=%u\n",a.version,a.mode,unsigned(a.min_players),unsigned(a.max_players),unsigned(a.single),a.styles,a.hold);
          const auto hid_session=std::find_if(p.sessions.begin(),p.sessions.end(),[&](const auto &h){
            return h.open && !h.remote_closed && h.kind==SessionKind::Hid && h.client_pid==p.modeled_pid && h.hid_memory && h.hid_aruid==p.application_aruid && h.hid_npad_revision;
          });
          if(hid_session==p.sessions.end() || a.styles!=hid_session->hid_npad_styles || a.hold!=hid_session->hid_joy_hold)
            throw Error("APPLET_CONTROLLER_HID","appletOE",req.command,"configuração HID mudou ou não corresponde aos argumentos");
          if(p.controller_headless_cancel && !p.controller_cancel_consumed && state.cancel_headless()) {
            next.controller_cancel_consumed=true;controller_start=true;
          } else if(p.controller_live_input) {
            const bool another=std::any_of(p.sessions.begin(),p.sessions.end(),[](const auto &s){
              return s.open && !s.remote_closed && std::any_of(s.domain_objects.begin(),s.domain_objects.end(),[](const auto &o){
                return o.open && o.controller && o.controller->started && !o.controller->completed;
              });
            });
            if(another || !(hid_session->hid_npad_ids&1) || !state.begin_live())
              throw Error("APPLET_CONTROLLER_LIVE_PROFILE","appletOE",req.command,"somente um applet ShowControllerSupport FullKey jogador 1");
            controller_waiting=true;
          } else throw Error("APPLET_CONTROLLER_INPUT_REQUIRED","appletOE",req.command,"sem backend de entrada; cancelamento headless não autorizado ou já usado");
        } else if(req.command==30 && state.completed) { /* Resultado AM normal; cancel está no storage HID. */ }
        else if(req.command==101) {
          if(!state.output_pending)service_result=0x2a80;
          else {kind=AppletObjectKind::ControllerStorage;controller_new_storage.assign(state.output.begin(),state.output.end());
                controller_new_output=true;controller_pop=true;state.output_pending=false;
                if(state.output[0]==1 && controller_word(state.output,8)==0)++next.live_controller_pop_count;}
        } else throw Error("APPLET_CONTROLLER_OPERATION","appletOE",req.command,"operação fora do contrato de Controller");
      }
      else if(object->kind==AppletObjectKind::ApplicationFunctions && req.command==20 &&
              !req.send_pid && !req.copied_process_handle && req.arguments.size()==16) {
        const AccountApplicationBinding binding{p.owner,p.generation,session.client_pid,p.application_title};
        const std::array uid{get64(req.arguments,0),get64(req.arguments,8)};
        if(p.account_application!=binding || !p.launch_parameter_user ||
           *p.launch_parameter_user!=uid || (!uid[0] && !uid[1]))
          throw Error("APPLET_SAVE_USER","appletOE",req.command,"UID sem vínculo local válido");
        if(p.local_save_root.empty())
          throw Error("APPLET_SAVE_ROOT","appletOE",req.command,"raiz privada de SaveData não configurada");
        // ABI P5R/P4G svc_am.cpp cmd20. O perfil de diretórios não reserva
        // quotas Horizon: zero bytes adicionais apenas após criação real.
        ensure_save_uid=uid;common_payload=0;common_size=8;domain_status_reply=true;
      }
      else if(object->kind==AppletObjectKind::ApplicationFunctions && req.command==21 &&
              !req.send_pid && !req.copied_process_handle && req.arguments.empty()) {
        // P5R svc_am.cpp serializa LanguageCode; o perfil NS4 usa en-US.
        common_payload=launch_language;
        common_size=8;
        domain_status_reply=true;
      }
      else if(object->kind==AppletObjectKind::ApplicationFunctions && req.command==130 && !req.send_pid && req.arguments.empty()){event_query=true;event_kind=AppletEventKind::GpuErrorDetected;}
      else if(object->kind==AppletObjectKind::WindowController && req.command==10 &&
              !req.send_pid && !req.copied_process_handle && req.arguments.empty() &&
              p.activation_epoch && p.application_focus==ApplicationFocus::InFocus) {
        next.foreground_rights_acquired=true;
        domain_status_reply=true;
      }
      else if(object->kind==AppletObjectKind::WindowController && req.command==1 && !req.send_pid && req.arguments.empty() && p.application_aruid)aruid_query=true;
      else if(object->kind!=AppletObjectKind::ApplicationProxy) {
        // O número CMIF isolado não identifica a interface. Não imprimir buffers privados.
        std::fprintf(stderr,"AM_UNSUPPORTED_DETAIL object=%u kind=%u command=%u args=%zu pid=%u copy=%zu domain_inputs=%zu buffers=%u auto_receive=%u\n",
          req.domain_id,unsigned(object->kind),req.command,req.arguments.size(),unsigned(req.send_pid),req.copy_handles.size(),
          req.domain_input_objects.size(),unsigned(req.buffer_descriptors),unsigned(req.auto_receive_buffers));
        throw Error("APPLET_UNSUPPORTED_OPERATION","appletOE",req.command,"método da interface ainda sem contrato: kind="+std::to_string(unsigned(object->kind))+" object="+std::to_string(req.domain_id)+" args="+std::to_string(req.arguments.size()));
      }
      if(!domain_status_reply && (req.send_pid || !req.arguments.empty()))throw Error("APPLET_GETTER","appletOE",req.command,"getter sem argumentos/handles");
      // Somente getters efetivamente habilitados pela execução; métodos desconhecidos falham.
      if(!aruid_query && !event_query && !domain_status_reply)switch(req.command) {
        case 1000:kind=AppletObjectKind::DebugFunctions;break;
        case 4:kind=AppletObjectKind::DisplayController;break;
        case 3:kind=AppletObjectKind::AudioController;break;
        case 2:kind=AppletObjectKind::WindowController;break;
        case 1:kind=AppletObjectKind::SelfController;break;
        case 0:kind=AppletObjectKind::CommonStateGetter;break;
        case 11:kind=AppletObjectKind::LibraryAppletCreator;break;
        case 20:kind=AppletObjectKind::ApplicationFunctions;break;
        default:throw Error("APPLET_UNSUPPORTED_GETTER","appletOE",req.command,"getter ainda não observado");
      }
    }
    if(event_query) {
      // Evento legível copiado; zero suspensões Horizon neste launch ativo.
      // Epochs são da aplicação, compartilhados entre referências, não Android RSS/tempo suspenso host.
      if(controller_event_object)std::erase_if(next.applet_events,[](const auto &e){return !e.open && (e.kind==AppletEventKind::ControllerAppletDone || e.kind==AppletEventKind::ControllerAppletOutput);});
      copied_handle=append_readable_event(next,event_kind);
      if(controller_event_object) {next.applet_events.back().root_handle=target.handle;next.applet_events.back().object_id=controller_event_object;}
    }
    if(!aruid_query && !event_query && (!domain_status_reply ||
        kind==AppletObjectKind::LaunchParameterStorage || kind==AppletObjectKind::LaunchParameterAccessor ||
        kind==AppletObjectKind::ControllerApplet || kind==AppletObjectKind::ControllerStorage || kind==AppletObjectKind::ControllerStorageAccessor)) {
    if(target.domain_objects.size()>=32 || target.next_domain_id<2 || target.next_domain_id==UINT32_MAX ||
       std::any_of(target.domain_objects.begin(),target.domain_objects.end(),[&](const auto &o){return o.id==target.next_domain_id;}))
      throw Error("APPLET_DOMAIN_LIMIT","appletOE",0,"capacidade/IDs esgotados");
    output_object=target.next_domain_id++;
    target.domain_objects.push_back({output_object,req.domain_id,kind,true});
    auto &created=target.domain_objects.back();
    if(controller_create)created.controller.emplace();
    if(kind==AppletObjectKind::ControllerStorage) {created.controller_storage=std::move(controller_new_storage);created.controller_output=controller_new_output;}
    }
  } else if(session.kind==SessionKind::ParentalControlFactory) {
    if(req.domain_id==target.domain_root_id && target.domain_root_id && req.command<=1 &&
       req.send_pid && !req.copied_process_handle && req.arguments.size()==8 && !get64(req.arguments,0) &&
       target.client_pid==p.modeled_pid && target.domain_objects.empty() && target.next_domain_id==2) {
      // libnx pctl.c: o factory vincula o PID do transporte, não o reservado do cliente.
      output_object=target.next_domain_id++;
      target.domain_objects.push_back({output_object,req.domain_id,AppletObjectKind::ParentalControl,true,req.command==0});
    } else {
      auto child=std::find_if(target.domain_objects.begin(),target.domain_objects.end(),[&](const auto &o){
        return o.id==req.domain_id && o.kind==AppletObjectKind::ParentalControl && o.open;
      });
      if(child!=target.domain_objects.end() && req.command==1 && !req.send_pid &&
         !req.copied_process_handle && req.arguments.empty() && !child->initialized) {
        child->initialized=true;
        domain_status_reply=true;
      } else throw Error("IPC_UNSUPPORTED_SERVICE","pctl",req.command,"pedido PCTL sem contrato de estado/política");
    }
  } else if(session.kind==SessionKind::AddOnContent) {
    if(req.command!=2)
      throw Error("IPC_UNSUPPORTED_SERVICE","aoc:u",req.command,"comando AOC sem provedor");
    // SDK CountAddOnContent envia o PID pelo HIPC e zero no u64 reservado.
    // A montagem autenticada atual expõe somente o título base.
    if(req.type!=6 || req.domain_id || req.token || !req.send_pid ||
       req.arguments.size()!=8 || get64(req.arguments,0) ||
       req.buffer_descriptors || req.auto_receive_buffers || !req.copy_handles.empty() ||
       !req.move_handles.empty() || !p.modeled_pid || session.client_pid!=p.modeled_pid ||
       !p.application_launch || !p.activation_epoch || !p.metadata || p.application_title!=p.metadata->program_id)
      throw Error("AOC_COUNT_ABI","aoc:u",req.command,"CountAddOnContent fora do contrato da aplicação");
    common_size=4;
  } else if(session.kind==SessionKind::ApmManager) {
    throw Error("IPC_UNSUPPORTED_SERVICE","apm",req.command,"comando observado ainda sem contrato");
  } else if(session.kind==SessionKind::SslService) {
    if(req.command!=5 || !root.domain_root_id || req.domain_id!=root.domain_root_id)
      throw Error("SSL_UNSUPPORTED_COMMAND","ssl",req.command,"operação ou objeto sem contrato");
    if(req.type!=6 || session.client_pid!=p.modeled_pid || !p.modeled_pid || req.send_pid || req.token ||
       req.arguments.size()!=4 || !get32(req.arguments,0) || get32(req.arguments,0)>3)
      throw Error("SSL_INTERFACE_VERSION","ssl",req.command,"versão ou formato de sessão incompatível");
    target.ssl_interface_version=get32(req.arguments,0);
    domain_status_reply=true;
  } else if(nv_open) {
    if(!root.nv_transfer || !root.nv_firmware_margin_requested || !p.address_space || p.address_space->generation()!=p.generation ||
       session.client_pid!=p.modeled_pid || req.send_pid || req.token || !req.arguments.empty() ||
       req.buffer_descriptors!=1 || req.send_buffers.size()!=1 || req.auto_receive_buffers ||
       req.send_buffers[0].size>64)
      throw Error("NVDRV_OPEN_ABI","nvdrv",req.command,"nome e sessão devem ser válidos");
    const auto bytes=nv_memory(p,req.send_buffers[0],false);
    const std::string_view path(reinterpret_cast<const char*>(bytes.data()),bytes.size());
    // Adaptado de switch2pc::cmd_open (MIT): caminho exato e slots da raiz da sessão.
    nv_words=2;
    nv_output[1]=0x30003; // FileOperationFailed.
    const auto device=path=="/dev/nvhost-ctrl-gpu"?NvDevice::CtrlGpu:
                      path=="/dev/nvhost-as-gpu"?NvDevice::AsGpu:
                      path=="/dev/nvhost-ctrl"?NvDevice::HostCtrl:
                      path=="/dev/nvmap"?NvDevice::NvMap:
                      path=="/dev/nvhost-gpu"?NvDevice::GpuChannel:NvDevice::None;
    if(device!=NvDevice::None) {
      auto slot=std::find_if(target.nv_devices.begin(),target.nv_devices.end(),
                             [](const auto &slot){return slot.type==NvDevice::None;});
      if(slot!=target.nv_devices.end()){
        *slot={device,0};
        nv_output={uint32_t(slot-target.nv_devices.begin()+1),0};
      }
    }
  } else if(nv_ioctl) {
    if(!root.nv_transfer || session.client_pid!=p.modeled_pid || req.send_pid || req.token || req.arguments.size()!=8)
      throw Error("NVDRV_IOCTL_ABI","nvdrv",req.command,"Ioctl requer fd e pedido u32");
    const auto fd=get32(req.arguments,0),command=get32(req.arguments,4);
    nv_words=1;
    const auto device=fd && fd<=root.nv_devices.size()?root.nv_devices[fd-1].type:NvDevice::None;
    if(device==NvDevice::None)nv_output[0]=4;
    else if(device==NvDevice::NvMap && req.command==1 && command==0xc008010e) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=8 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=8)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"GetId exige dois buffers de 8 bytes");
      const auto input=nv_memory(p,req.send_buffers[0],false);
      const auto id=get32(input,4);
      const auto &maps=root.nv_devices[fd-1].maps;
      const auto map=std::find_if(maps.begin(),maps.end(),[&](const auto &entry){return entry.id==id;});
      if(map==maps.end() || !map->backing)nv_output[0]=4;
      else {
        nv_destination=nv_memory(p,req.receive_buffers[0],true);
        // O namespace NVMap NS4 já atribui uma identidade única por objeto.
        put32(nv_data,0,map->id);put32(nv_data,4,id);
      }
    }
    else if(device==NvDevice::NvMap && req.command==1 && (command==0xc0080101 || command==0xc0180105 || command==0xc0200104 || command==0xc00c0109)) {
      const bool create=command==0xc0080101;
      const bool allocate=command==0xc0200104;
      const bool param=command==0xc00c0109;
      const size_t length=create?8:allocate?32:param?12:24;
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=length ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=length)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"layout NVMAP incompatível");
      const auto data=nv_memory(p,req.send_buffers[0],false);
      const auto arg=get32(data,0);
      auto &maps=(local_nv?local_nv_root->nv_devices[fd-1]:target.nv_devices[fd-1]).maps;
      // Adaptado de switch2pc::nvmap_ioctl. Create reserva um descritor, sem backing GPU.
      if(create){
        if(!arg || arg>p.address_space->heap_size())nv_output[0]=4;
        else if(maps.size()>=nvmap_descriptor_limit || target.nv_next_map==UINT32_MAX)nv_output[0]=6;
        else {
          nv_destination=nv_memory(p,req.receive_buffers[0],true);
          const auto id=target.nv_next_map++;
          if(local_nv)staged_map=NvMapRecord{id,arg};
          else maps.push_back({id,arg});
          put32(nv_data,0,arg);put32(nv_data,4,id);
        }
      } else {
        auto map=std::find_if(maps.begin(),maps.end(),[&](const auto &entry){return entry.id==arg;});
        if(map==maps.end())nv_output[0]=4;
        else if(param){
          const auto selector=get32(data,4);
          if(selector!=1 || !map->backing)nv_output[0]=4;
          else {
            nv_destination=nv_memory(p,req.receive_buffers[0],true);
            put32(nv_data,0,arg);put32(nv_data,4,selector);put32(nv_data,8,map->size);
          }
        } else if(allocate){
          const auto alignment=get32(data,12);
          const auto backing=get64(data,24);
          if(map->backing)nv_output[0]=13;
          else if(get32(data,4) || get32(data,8)>1 || !alignment || (alignment&(alignment-1)) ||
                  alignment<4096 || !backing || backing%4096 || get32(data,16)>255 || get32(data,20))nv_output[0]=4;
          else {
            (void)nv_memory(p,{backing,map->size,0},true);
            const auto region=query_process_memory(*p.layout,p.owner,backing);
            // Código RX e reservas não entram no NVMap. A região RW de um
            // módulo pode ser registrada sem tocar nas páginas esparsas de BSS.
            const bool module_data=region.type==4 && !region.modeled_tlr_page && !region.attribute &&
                map->size<=region.size-(backing-region.base) &&
                std::any_of(p.layout->modules.begin(),p.layout->modules.end(),[&](const auto &module){
                  return backing>=module.guest_base && backing-module.guest_base<module.image_size &&
                      map->size<=module.image_size-(backing-module.guest_base);
                });
            if(region.type!=5 && !module_data)
              throw Error("NVDRV_NVMAP_BACKING","nvdrv",backing,"backing deve pertencer ao heap ou a CodeData RW de um módulo");
            nv_destination=nv_memory(p,req.receive_buffers[0],true);
            // align descreve o objeto NVMap. A VA CPU fornecida precisa alinhar
            // à página guest; não se afirma alinhamento físico no host.
            auto updated=*map;
            updated.backing=backing;updated.alignment=alignment;updated.kind=data[16];
            updated.cpu_cacheable=get32(data,8)==1;
            put32(nv_data,0,arg);put32(nv_data,8,get32(data,8));put32(nv_data,12,alignment);put32(nv_data,16,updated.kind);
            if(local_nv){staged_map_index=size_t(map-maps.begin());staged_map=std::move(updated);}
            else *map=std::move(updated);
            put32(nv_data,24,uint32_t(backing));put32(nv_data,28,uint32_t(backing>>32));
          }
        } else if((p.vi_layer && std::any_of(p.vi_layer->slots.begin(),p.vi_layer->slots.end(),[&](const auto &slot){
          return slot.nv_root==root.handle && slot.nvmap_id==arg;
        })) || std::any_of(root.nv_devices.begin(),root.nv_devices.end(),[&](const auto &slot){
          return std::any_of(slot.mappings.begin(),slot.mappings.end(),[&](const auto &mapping){return mapping.map_id==arg;});
        }))nv_output[0]=14; // Busy: ainda associado neste modelo.
        else {
          nv_destination=nv_memory(p,req.receive_buffers[0],true);
          put32(nv_data,0,arg);put32(nv_data,16,map->size);
          put32(nv_data,8,uint32_t(map->backing));put32(nv_data,12,uint32_t(map->backing>>32));
          maps.erase(map);++next.nv_resource_epoch;
        }
      }
    }
    else if(device==NvDevice::HostCtrl && req.command==1 && command==0xc010001e) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=16 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=16)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"EventWaitAsync requer entrada e saída de 16 bytes");
      const auto input=nv_memory(p,req.send_buffers[0],false);
      const auto fence=get32(input,0),threshold=get32(input,4),timeout=get32(input,8),slot=get32(input,12);
      const auto retired=std::find_if(root.nv_devices.begin(),root.nv_devices.end(),[&](const auto &entry){
        return entry.type==NvDevice::GpuChannel && entry.syncpoint_id==fence;
      });
      if(!fence || retired==root.nv_devices.end() || slot>=64 || !(root.nv_devices[fd-1].host_events&(uint64_t(1)<<slot)))
        nv_output[0]=4;
      else if(retired->syncpoint_value<threshold && !timeout)nv_output[0]=5; // nonblocking probe does not disarm an existing wait
      else {
        const auto &old=root.nv_devices[fd-1].fence_slots;
        const auto armed=std::find_if(old.begin(),old.end(),[&](const auto &s){return s.slot==slot && s.armed;});
        if(armed!=old.end() && (armed->fence!=fence || armed->threshold!=threshold))nv_output[0]=8;
        else {
          nv_destination=nv_memory(p,req.receive_buffers[0],true);
          std::copy(input.begin(),input.end(),nv_data.begin());
          auto updated=old;
          std::erase_if(updated,[&](const auto &s){return s.slot==slot;});
          if(retired->syncpoint_value>=threshold)put32(nv_data,12,retired->syncpoint_value);
          else {
            nv_output[0]=5; // NvError Timeout: libnx waits on the queried event.
            updated.push_back({slot,fence,threshold,true,false});
          }
          if(local_nv)staged_fence_slots=std::move(updated);
          else target.nv_devices[fd-1].fence_slots=std::move(updated);
        }
      }
    } else if(device==NvDevice::HostCtrl && req.command==1 && (command==0xc004001c || command==0xc0040020)) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=4 || req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=4)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"EventSignal/Unregister ABI");
      const auto raw=get32(nv_memory(p,req.send_buffers[0],false),0);
      const auto slot=raw&0xffff;
      auto &ctrl=target.nv_devices[fd-1];
      if(slot>=64 || (raw!=slot && (command!=0xc004001c || raw!=(0x10000000u|slot))) || !(ctrl.host_events&(uint64_t(1)<<slot)))nv_output[0]=4;
      else {
        nv_destination=nv_memory(p,req.receive_buffers[0],true);put32(nv_data,0,raw);
        // EventSignal is cancellation in libnx fence timeout path, not GPU completion.
        std::erase_if(ctrl.fence_slots,[&](const auto &s){return s.slot==slot;});
        if(command==0xc0040020){
          ctrl.host_events&=~(uint64_t(1)<<slot);
          for(auto &e:next.applet_events)if(e.open && e.kind==AppletEventKind::NvHostFence && e.root_handle==root.handle && e.object_id==((fd<<16)|slot)){e.open=false;++next.nv_fence_epoch;}
        }
      }
    } else if(device==NvDevice::HostCtrl && req.command==1 && command==0xc004001f) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=4 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=4)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"EventRegister requer entrada e saída de quatro bytes");
      const auto slot=get32(nv_memory(p,req.send_buffers[0],false),0);
      if(slot>=64)nv_output[0]=4;
      else {
        nv_destination=nv_memory(p,req.receive_buffers[0],true);
        target.nv_devices[fd-1].host_events|=uint64_t(1)<<slot;
        put32(nv_data,0,slot);
      }
    } else if(device==NvDevice::HostCtrl && req.command==1 && command==0xc183001b) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=387 || req.receive_buffers.size()!=1 ||
         req.receive_buffers[0].size!=387)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"GetConfig requer 387 bytes");
      (void)nv_memory(p,req.send_buffers[0],false);(void)nv_memory(p,req.receive_buffers[0],true);
      nv_output[0]=2; // Consulta de configuração exclusiva de perfil de desenvolvimento.
    } else if(device==NvDevice::AsGpu && req.command==1 && command==0xc0184102) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=24 || req.receive_buffers.size()!=1 ||
         req.receive_buffers[0].size!=24)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"AllocSpace requer 24 bytes");
      auto input=nv_memory(p,req.send_buffers[0],false);
      const auto pages=get32(input,0),page=get32(input,4),flags=get32(input,8);
      const uint64_t size=uint64_t(pages)*page,offset_or_align=get64(input,16);
      auto &as=target.nv_devices[fd-1];
      const bool small=page==0x1000;
      const auto base=small?gpu_small_base:gpu_big_base,limit=small?gpu_big_base:gpu_end;
      const auto align=std::max<uint64_t>(page,offset_or_align);
      uint64_t address=offset_or_align;
      const auto occupied_end=[&](uint64_t start){
        uint64_t end=start;
        const auto consider=[&](uint64_t begin,uint64_t span){
          if(start<begin+span && begin<start+size)end=std::max(end,begin+span);
        };
        for(const auto &r:as.reservations)consider(r.address,r.size);
        for(const auto &r:as.mappings)consider(r.address,r.occupied_size());
        return end;
      };
      if(!as.big_page_size)nv_output[0]=8;
      else if(flags>1 || get32(input,12) || !size || size>limit-base || (!small && page!=as.big_page_size) ||
              (flags==1 && (address<base || address>=limit || size>limit-address || address%page)) ||
              (flags==0 && (align>limit || (align&(align-1)))))nv_output[0]=4;
      else if(as.reservations.size()>=32)nv_output[0]=6;
      else {
        if(flags==0) {
          address=first_gpu_va(as,size,align,base);
          if(address>limit-size)nv_output[0]=6;
        } else if(occupied_end(address)!=address)nv_output[0]=13; // AlreadyAllocated.
        if(!nv_output[0]) {
          nv_destination=nv_memory(p,req.receive_buffers[0],true);
          as.reservations.push_back({address,size});
          put32(nv_data,0,pages);put32(nv_data,4,page);put32(nv_data,8,flags);
          put32(nv_data,16,uint32_t(address));put32(nv_data,20,uint32_t(address>>32));
        }
      }
    } else if(device==NvDevice::AsGpu && req.command==1 && command==0xc0104103) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=16 || req.receive_buffers.size()!=1 ||
         req.receive_buffers[0].size!=16)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"FreeSpace requer 16 bytes");
      const auto input=nv_memory(p,req.send_buffers[0],false);
      const auto address=get64(input,0);
      const auto pages=get32(input,8),page=get32(input,12);
      const uint64_t size=uint64_t(pages)*page;
      auto &as=target.nv_devices[fd-1];
      const auto reservation=std::find_if(as.reservations.begin(),as.reservations.end(),[&](const auto &r){
        return r.address==address && r.size==size;
      });
      if(!as.big_page_size || (page!=as.big_page_size && page!=0x1000) || reservation==as.reservations.end())
        nv_output[0]=4;
      else if(std::any_of(as.mappings.begin(),as.mappings.end(),[&](const auto &r){
        return address<r.address+r.occupied_size() && r.address<address+size;
      }))nv_output[0]=14;
      else {
        nv_destination=nv_memory(p,req.receive_buffers[0],true);
        std::copy(input.begin(),input.end(),nv_data.begin());
        as.reservations.erase(reservation);++next.nv_resource_epoch;
      }
    } else if(device==NvDevice::GpuChannel && req.command==11 && command==0xc018481b) {
      if(req.send_buffers.size()!=2 || req.send_buffers[0].size!=24 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=24)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"KickoffPb requer cabeçalho de 24 bytes e entries separados");
      auto &channel=target.nv_devices[fd-1];
      const auto header=nv_memory(p,req.send_buffers[0],false);
      const auto count=get32(header,8),flags=get32(header,12);
      if(!channel.object_id || channel.gpfifo.empty() || !channel.syncpoint_id)
        throw Error("NVDRV_SUBMIT_STATE","nvdrv",fd,"canal sem contexto, fila ou syncpoint");
      if(!count || count>channel.gpfifo.size() || req.send_buffers[1].size!=uint64_t(count)*8)
        throw Error("NVDRV_SUBMIT_SIZE","nvdrv",count,"quantidade não corresponde ao buffer ou à fila");
      // HW_FORMAT + FENCE_GET pede dois incrementos do driver. Com
      // HW_FORMAT + INCREMENT_WITH_VALUE o valor só reserva a quantidade de
      // incrementos que o pushbuffer deve executar (Ryujinx #980).
      const auto explicit_increments=flags==0x104?get32(header,20):0;
      const auto driver_increments=flags==6?2u:0u;
      const bool no_increment=flags==4 && !get64(header,16);
      if((flags!=6 && !no_increment && (flags!=0x104 || get32(header,16) || !explicit_increments)) ||
         channel.syncpoint_value>UINT32_MAX-driver_increments-explicit_increments)
        throw Error("NVDRV_SUBMIT_FLAGS","nvdrv",flags,"KickoffPb fora do contrato de fence");
      const auto entries=nv_memory(p,req.send_buffers[1],false);
      const auto as=channel.address_space_fd,map_fd=channel.nvmap_fd;
      if(!as || as>root.nv_devices.size() || root.nv_devices[as-1].type!=NvDevice::AsGpu ||
         !map_fd || map_fd>root.nv_devices.size() || root.nv_devices[map_fd-1].type!=NvDevice::NvMap)
        throw Error("NVDRV_SUBMIT_STATE","nvdrv",fd,"vínculos do canal inválidos");
      nv_destination=nv_memory(p,req.receive_buffers[0],true);
      const auto &space=root.nv_devices[as-1],&map=root.nv_devices[map_fd-1];
      GuestGpuCompletion audit{};
      audit.fd=fd;audit.nv_root=root.handle;audit.fence_id=channel.syncpoint_id;audit.fence_before=channel.syncpoint_value;
      audit.fence_after=audit.fence_before;
      if(live && !live->audit) {
        live->root=root.handle;live->fd=fd;live->as=as;live->map_fd=map_fd;
        live->object=channel.object_id;live->batches=channel.maxwell.batches;live->fence=channel.syncpoint_value;
        live->check_wire(header,entries,true);
        const auto saved_space=space,saved_map=map;
        live->channel=channel.maxwell;
        const auto zcull_va=channel.zcull_va;
        ProcessSessions input;
        input.owner=p.owner;input.generation=p.generation;
        input.draw_executor=p.draw_executor;input.live_1y_candidate=p.live_1y_candidate;
        const ReplayBacking backing=[&](uint64_t cpu,uint64_t bytes,bool write){
          return live->snapshot(cpu,bytes,write,buffer,*serial);
        };
        const auto methods=[&]{
          GpuSubmitProfile::Interval measure{profile?&profile->decode_us:nullptr};
          return decode_gpu_methods(input,saved_space,saved_map,live->wire->entries,audit,nullptr,backing);
        }();
        if(profile){++profile->passes;profile->methods+=methods.size();}
        DrawReplayBatch private_budget;
        const StorageCommitGuard immutable=[](uint64_t,size_t,const std::function<void()> &apply){apply();return true;};
        PrivateDrawStream stream{[&](const VulkanDrawInput &in){
          serial->unlock();
          auto out=[&] {
            try {return input.draw_executor(in);}
            catch(...) {serial->lock();throw LiveGpuExecutionFailed{std::current_exception()};}
          }();
          serial->lock();
          live->check_scope(buffer);
          return out;
        },profile};
        stream.live=true;
        GpuSubmitProfile::Interval measure{profile?&profile->plan_us:nullptr};
        live->writes=plan_gpu_effects(input,saved_space,saved_map,live->channel,methods,audit,explicit_increments,
          zcull_va,immutable,&private_budget,profile,backing,&stream);
        live->audit.emplace(std::move(audit));
        live->draws=stream.draws;
        throw LiveGpuPrepared{};
      }
      if(live) {
        live->check_wire(header,entries,false);
        if(live->root!=root.handle || live->fd!=fd || live->as!=as || live->map_fd!=map_fd ||
           live->object!=channel.object_id || live->batches!=channel.maxwell.batches ||
           live->fence!=channel.syncpoint_value || live->audit->fence_id!=channel.syncpoint_id)
          throw LiveGpuRetry{"canal alterado"};
        live->validate();
        for(auto &write:live->writes)
          write.dst.bytes=nv_memory(p,{write.dst.cpu_va,write.width,0},true);
        gpu_writes=std::move(live->writes);
        audit=std::move(*live->audit);
        channel.maxwell=std::move(live->channel);
      } else {
      std::vector<uint8_t> local_stream;
      std::vector<GpuMethod> local_methods;
      try {
        GpuSubmitProfile::Interval measure{profile?&profile->decode_us:nullptr};
        if(decoded && decoded->matches(p,space,map,entries)) {
          audit.words=decoded->words;audit.methods=decoded->methods.size();audit.sha256=decoded->digest;
          if(profile)++profile->decode_reused;
        } else {
          std::vector<uint8_t> owned_entries;
          if(decoded)owned_entries.assign(entries.begin(),entries.end());
          const std::span<const uint8_t> input_entries=decoded?std::span<const uint8_t>(owned_entries):entries;
          local_methods=decode_gpu_methods(p,space,map,input_entries,audit,decoded || p.draw_resource_probe?&local_stream:nullptr);
          if(decoded)
            *decoded=GpuDecodeMemo{std::move(owned_entries),std::move(local_stream),
                                  std::move(local_methods),audit.sha256,audit.words};
        }
      } catch(const Error &error) {
        if(p.draw_resource_probe)try {
          p.draw_resource_probe("blocked-gpfifo-entries",error.offset,entries);
        }catch(...) {} // A captura privada não altera a recusa original.
        throw;
      }
      const auto &methods=decoded?decoded->methods:local_methods;
      const auto &rejected_stream=decoded?decoded->stream:local_stream;
      if(profile){++profile->passes;profile->methods+=methods.size();}
      if(!replay && capture_guard && !capture_gpu_batch(
           p,space,map,channel,entries,audit,explicit_increments,driver_increments,capture_guard))
        throw BatchCaptureGuardBusy{};
      try {
        GpuSubmitProfile::Interval measure{profile?&profile->plan_us:nullptr};
        gpu_writes=plan_gpu_effects(p,space,map,channel.maxwell,methods,audit,explicit_increments,channel.zcull_va,storage_guard,replay,profile);
      } catch(const Error &) {
        // Preserve committed metadata and request bytes. Run only after the
        // outer range guard unwinds (never recursively acquire peer guards).
        // Backing is recaptured under guard; stream digest must still match.
        if(rejected_capture && capture_guard && *capture_guard && p.draw_resource_probe && p.live_1y_candidate &&
           audit.words && audit.words<=max_rejected_capture_words && audit.methods && audit.methods<=audit.words &&
           std::getenv("NS4_GPU_BATCH_CAPTURE_1Y_FAMILY"))try {
          GuestGpuCompletion identity{};
          identity.fd=audit.fd;identity.fence_id=audit.fence_id;identity.fence_before=audit.fence_before;
          identity.words=audit.words;identity.methods=audit.methods;identity.sha256=audit.sha256;
          *rejected_capture=[&p,capture_guard,space,map,before=root.nv_devices[fd-1],
              data=std::vector<uint8_t>(entries.begin(),entries.end()),identity=std::move(identity),
              explicit_increments,driver_increments]() mutable {
            if(!capture_gpu_batch(p,space,map,before,data,identity,explicit_increments,driver_increments,capture_guard,true))
              std::fprintf(stderr,"MAXWELL_BATCH_CAPTURE_SKIPPED reason=rejected-guard\n");
          };
        }catch(...) { /* diagnostics must not mask the actual error */ }
        // Private evidence: preserve exact concatenated GPFIFO words, not
        // just a subset of the method inventory; never change guest state.
        if(p.draw_resource_probe && !rejected_stream.empty())try {
          const auto va=get64(entries,0)&0xfffffffffcull;
          p.draw_resource_probe("blocked-pushbuffer",va,rejected_stream);
          // Capture the committed pre-batch channel state. The rejected
          // candidate can contain partial macro effects; never use it here.
          const auto &before=root.nv_devices[fd-1].maxwell;
          std::ostringstream snapshot;
          snapshot<<"{\"schema\":1,\"batch_sha256\":\""<<audit.sha256<<"\",\"fd\":"<<fd
                  <<",\"fence\":"<<audit.fence_before<<",\"classes\":[";
          for(size_t j=0;j<before.classes.size();++j){if(j)snapshot<<',';snapshot<<before.classes[j];}
          snapshot<<"],\"registers\":[";
          bool comma=false;
          for(const auto &[key,value]:before.registers){if(comma)snapshot<<',';comma=true;snapshot<<'['<<key.first<<','<<key.second<<','<<value<<']';}
          const auto pairs=[&](const char *name,const auto &map){
            snapshot<<"],\""<<name<<"\":[";bool next_pair=false;
            for(const auto &[key,value]:map){if(next_pair)snapshot<<',';next_pair=true;snapshot<<'['<<key<<','<<value<<']';}
          };
          pairs("shadow",before.shadow_registers);pairs("mme_code",before.mme_code);pairs("mme_start",before.mme_start);
          snapshot<<"],\"mme_code_cursor\":"<<before.mme_code_cursor<<",\"mme_start_cursor\":"<<before.mme_start_cursor
                  <<",\"initial_profile\":1}";
          const auto json=snapshot.str();
          if(json.size()<=512*1024)p.draw_resource_probe("blocked-channel-state",va,
              {reinterpret_cast<const uint8_t*>(json.data()),json.size()});
        } catch(...) { /* diagnostic failure must not mask the original error */ }
        throw;
      }
      if(replay && !replay->complete())
        throw Error("NVDRV_DRAW_STALE","nvdrv",0,"sequência de draws alterada no preflight");
      }
      if(audit.fence_after-audit.fence_before!=explicit_increments)
        throw Error("NVDRV_SUBMIT_SYNCPOINT","nvdrv",channel.syncpoint_id,"pushbuffer sem todos os incrementos solicitados");
      const auto output=reinterpret_cast<uintptr_t>(nv_destination.data());
      for(const auto &write:gpu_writes) {
        if(write.dst.cpu_va<output+nv_destination.size() && output<write.dst.cpu_va+write.width)
          throw Error("NVDRV_GPU_REPORT_RANGE","nvdrv",write.dst.cpu_va,"relatório sobrepõe saída da IPC");
        if(!write.surface_bytes.empty() && (write.surface_bytes.size()!=write.width || write.dst.bytes.size()<write.width ||
           (write.delta_only && write.width%4)))
          throw Error("NVDRV_GPU_REPORT_RANGE","nvdrv",write.dst.cpu_va,"payload de superfície inválido antes da publicação");
      }
      std::copy(header.begin(),header.end(),nv_data.begin());
      // Dois INCR após WFI no caminho Switch de NvHostChannelDeviceFile.
      // O estado next só fica observável após publicar todos os efeitos CPU.
      put32(nv_data,12,0);
      put32(nv_data,16,channel.syncpoint_id);
      channel.syncpoint_value=audit.fence_after+driver_increments;
      // Candidate state only; visible with p=move(next) AFTER all GPU writes.
      for(auto &ctrl:target.nv_devices)if(ctrl.type==NvDevice::HostCtrl)
        for(auto &slot:ctrl.fence_slots)if(slot.armed && slot.fence==channel.syncpoint_id && channel.syncpoint_value>=slot.threshold){slot.armed=false;slot.signaled=true;++next.nv_fence_epoch;}
      audit.fence_after=channel.syncpoint_value;
      // Interrupt receipt belongs to this channel and only becomes visible
      // with next after all writes have been published. No fake error/fence.
      for(const auto &write:gpu_writes)if(write.notification_awaken){++channel.notify_epoch;++next.nv_notify_epoch;}
      put32(nv_data,20,audit.fence_after);
      update_canonical_colors(target.nv_devices[map_fd-1],audit,gpu_writes,
                              req.receive_buffers[0].address,nv_destination.size());
      // P5R/P4G retire_oldest/apply_write_backs: publicação só após efeitos
      // concluídos. Preservar a auditoria da operação mesmo se um método
      // posterior invalidar a prova de apresentação do mesmo backing.
      for(const auto &view:audit.historical_decompressions)
        if(vi_historical_unchanged(view,gpu_writes,req.receive_buffers[0].address,nv_destination.size()))
          audit.presentation_decompressions.push_back(view);
      // Um DMA independente não aposenta a prova do canal de apresentação.
      // Escritas sobrepostas invalidam a prova mesmo quando o SHA não muda.
      const auto invalidated=[&](const auto &view) {
        return canonical_ranges_overlap(view.cpu_va,view.span,output,nv_destination.size()) ||
               last_overlapping_gpu_write(gpu_writes,view.cpu_va,view.span);
      };
      for(auto &service:next.sessions)for(auto &other:service.nv_devices) {
        auto &color=other.vi_color_completion;
        std::erase_if(color.color_clears,invalidated);
        std::erase_if(color.draws,invalidated);
        std::erase_if(color.presentation_decompressions,invalidated);
      }
      channel.vi_color_completion={audit.fence_id,audit.fence_before,audit.fence_after,
                                   audit.color_clears,audit.draws,audit.presentation_decompressions};
      next.last_gpu_completion=std::move(audit);gpu_completion_committed=true;
    } else if(device==NvDevice::GpuChannel && req.command==1 && command==0xc020481a) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=32 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=32)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"AllocGpfifoEx2 requer dois buffers de 32 bytes");
      const auto input=nv_memory(p,req.send_buffers[0],false);
      const auto entries=get32(input,0),flags=get32(input,4);
      const auto &channel=root.nv_devices[fd-1];
      const auto as=channel.address_space_fd,map=channel.nvmap_fd;
      if(!as || as>root.nv_devices.size() || root.nv_devices[as-1].type!=NvDevice::AsGpu ||
         !map || map>root.nv_devices.size() || root.nv_devices[map-1].type!=NvDevice::NvMap)
        nv_output[0]=8;
      else if(!channel.gpfifo.empty())nv_output[0]=13;
      else if(!entries || entries>4096 || (entries&(entries-1)))nv_output[0]=10;
      else if((flags!=0 && flags!=1 && flags!=0x100) || get32(input,8) ||
              get32(input,20) || get32(input,24) || get32(input,28))nv_output[0]=2;
      else if(p.next_gpu_syncpoint>=kChannelSyncpointLimit)nv_output[0]=6;
      else {
        nv_destination=nv_memory(p,req.receive_buffers[0],true);
        auto &allocated=target.nv_devices[fd-1];
        try {allocated.gpfifo.resize(entries);}
        catch(const std::bad_alloc &) {nv_destination={};nv_output[0]=6;}
        if(!nv_output[0]) {
          // Canal/syncpoint do switch2pc::channel_for, com armazenamento e ownership locais.
          // Palavra de configuração opaca do ABI libnx. As variantes
          // observadas não pedem suporte a memória protegida na terceira palavra.
          allocated.allocation_flags=flags;
          allocated.syncpoint_id=next.next_gpu_syncpoint++;
          std::copy(input.begin(),input.end(),nv_data.begin());
          put32(nv_data,12,allocated.syncpoint_id);
          put32(nv_data,16,allocated.syncpoint_value);
        }
      }
    } else if(device==NvDevice::GpuChannel && req.command==1 && command==0xc0104809) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=16 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=16)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"AllocObjCtx requer dois buffers de 16 bytes");
      const auto input=nv_memory(p,req.send_buffers[0],false);
      const auto class_id=get32(input,0);
      auto &channel=target.nv_devices[fd-1];
      if(channel.gpfifo.empty() || channel.object_id)nv_output[0]=8;
      else if(class_id!=0xb197 || get32(input,4))nv_output[0]=2;
      else if(next.next_gpu_object==UINT64_MAX)nv_output[0]=6;
      else {
        nv_destination=nv_memory(p,req.receive_buffers[0],true);
        channel.object_class=class_id;
        channel.object_id=next.next_gpu_object++;
        std::copy(input.begin(),input.end(),nv_data.begin());
        put32(nv_data,8,uint32_t(channel.object_id));
        put32(nv_data,12,uint32_t(channel.object_id>>32));
      }
    } else if(device==NvDevice::GpuChannel && req.command==1 && command==0xc018480c) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=24 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=24)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"SetErrorNotifier requer dois buffers de 24 bytes");
      auto &channel=target.nv_devices[fd-1];
      const auto input=nv_memory(p,req.send_buffers[0],false);
      if(!channel.object_id)nv_output[0]=8;
      else {
        nv_destination=nv_memory(p,req.receive_buffers[0],true);
        // No Switch a terceira palavra habilita o notificador do canal.
        // Offset e size não dão ao driver uma lease para escrever na aplicação.
        channel.error_notifier_enabled=get32(input,16)!=0;
        std::copy(input.begin(),input.end(),nv_data.begin());
      }
    } else if(device==NvDevice::GpuChannel && req.command==1 && command==0x40044803) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=4 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size || req.receive_buffers[0].mode)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"SetTimeout requer entrada de 4 bytes");
      auto &channel=target.nv_devices[fd-1];
      if(channel.gpfifo.empty())nv_output[0]=8;
      else channel.timeout_ms=get32(nv_memory(p,req.send_buffers[0],false),0);
    } else if(device==NvDevice::GpuChannel && req.command==1 && command==0x4004480d) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=4 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size || req.receive_buffers[0].mode)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"SetPriority requer entrada de 4 bytes");
      auto &channel=target.nv_devices[fd-1];
      const auto priority=get32(nv_memory(p,req.send_buffers[0],false),0);
      if(channel.gpfifo.empty())nv_output[0]=8;
      else if(priority!=50 && priority!=100 && priority!=150)nv_output[0]=4;
      // Enum de libnx. A execução CPU síncrona não disputa uma fila.
      else channel.priority=priority;
    } else if(device==NvDevice::GpuChannel && req.command==1 && command==0xc004481d) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=4 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=4)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"SetTimeslice requer dois buffers de 4 bytes");
      auto &channel=target.nv_devices[fd-1];
      const auto duration=get32(nv_memory(p,req.send_buffers[0],false),0);
      if(channel.gpfifo.empty())nv_output[0]=8;
      else if(!duration)nv_output[0]=4;
      else {
        nv_destination=nv_memory(p,req.receive_buffers[0],true);
        // Configuração do canal. O executor CPU síncrono não cria quantum de hardware.
        channel.timeslice_us=duration;
        put32(nv_data,0,duration);
      }
    } else if(device==NvDevice::GpuChannel && req.command==1 && command==0x40084714) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=8 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size || req.receive_buffers[0].mode)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"SetUserData requer entrada de 8 bytes");
      auto &channel=target.nv_devices[fd-1];
      if(channel.gpfifo.empty())nv_output[0]=8;
      else channel.user_data=get64(nv_memory(p,req.send_buffers[0],false),0);
    } else if(device==NvDevice::GpuChannel && req.command==1 && command==0xc010480b) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=16 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=16)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"ZCullBind requer dois buffers de 16 bytes");
      const auto input=nv_memory(p,req.send_buffers[0],false);
      const auto va=get64(input,0);
      auto &channel=target.nv_devices[fd-1];
      if(!channel.object_id || !channel.address_space_fd)nv_output[0]=8;
      else if(get32(input,8)!=2 || get32(input,12))nv_output[0]=4;
      else {
        const auto &space=root.nv_devices[channel.address_space_fd-1];
        const bool mapped=std::any_of(space.mappings.begin(),space.mappings.end(),[&](const auto &m){
          return m.size>=zcull_separate_buffer_size && va>=m.address && va-m.address<=m.size-zcull_separate_buffer_size;
        });
        if(!mapped)nv_output[0]=9;
        else {
          nv_destination=nv_memory(p,req.receive_buffers[0],true);
          channel.zcull_va=va;
          channel.maxwell.conservative_zcull.clear();
          channel.maxwell.virtual_zcull_store.reset();
          ++next.nv_resource_epoch;
          std::copy(input.begin(),input.end(),nv_data.begin());
        }
      }
    } else if(device==NvDevice::GpuChannel && req.command==1 && command==0x40044801) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=4 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size || req.receive_buffers[0].mode)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"SetNvMapFd requer entrada de 4 bytes");
      const auto map_fd=get32(nv_memory(p,req.send_buffers[0],false),0);
      if(!map_fd || map_fd>root.nv_devices.size() || root.nv_devices[map_fd-1].type!=NvDevice::NvMap)
        nv_output[0]=4;
      else if(!root.nv_devices[fd-1].address_space_fd || root.nv_devices[fd-1].nvmap_fd)
        nv_output[0]=8;
      else target.nv_devices[fd-1].nvmap_fd=map_fd;
    } else if(device==NvDevice::AsGpu && req.command==1 && command==0x40044101) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=4 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size || req.receive_buffers[0].mode)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"BindChannel requer entrada de 4 bytes");
      const auto channel=get32(nv_memory(p,req.send_buffers[0],false),0);
      if(!channel || channel>root.nv_devices.size() || root.nv_devices[channel-1].type!=NvDevice::GpuChannel)
        nv_output[0]=4;
      else if(!root.nv_devices[fd-1].big_page_size || root.nv_devices[channel-1].address_space_fd)
        nv_output[0]=8;
      else target.nv_devices[channel-1].address_space_fd=fd;
    } else if(device==NvDevice::AsGpu && req.command==1 && command==0xc0084105) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=8 || req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=8)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"UnmapBuffer requer VA exata de 8 bytes");
      const auto va=get64(nv_memory(p,req.send_buffers[0],false),0);
      auto &as=target.nv_devices[fd-1];
      const auto mapped=std::find_if(as.mappings.begin(),as.mappings.end(),[&](const auto &m){return m.address==va;});
      if(mapped==as.mappings.end())nv_output[0]=4;
      else if((p.vi_layer && std::any_of(p.vi_layer->slots.begin(),p.vi_layer->slots.end(),[&](const auto &slot){return slot.nv_root==root.handle && slot.nvmap_id==mapped->map_id;})) ||
              std::any_of(target.nv_devices.begin(),target.nv_devices.end(),[&](const auto &channel){return channel.type==NvDevice::GpuChannel && channel.address_space_fd==fd && channel.zcull_va && channel.zcull_va>=va && channel.zcull_va-va<mapped->occupied_size();}))nv_output[0]=14;
      else {
        nv_destination=nv_memory(p,req.receive_buffers[0],true);
        put32(nv_data,0,uint32_t(va));put32(nv_data,4,uint32_t(va>>32));
        // switch2pc as_unmap, but reject unknown VA/active display and ZCull.
        // Only remove VA mapping, not the NVMap backing or the reservation.
        for(auto &d:target.nv_devices)if(d.type==NvDevice::NvMap)
          for(auto &map:d.maps)if(map.id==mapped->map_id)
            std::erase_if(map.canonical_colors,[&](const auto &view){return canonical_ranges_overlap(view.gpu_va,view.span,va,mapped->occupied_size());});
        as.mappings.erase(mapped);++next.nv_resource_epoch;
      }
    } else if(device==NvDevice::AsGpu && req.command==1 && command==0xc0284106) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=40 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=40)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"MapBufferEx requer 40 bytes");
      const auto input=nv_memory(p,req.send_buffers[0],false);
      const auto flags=get32(input,0),kind=get32(input,4),id=get32(input,8),page=get32(input,12);
      const auto offset=get64(input,16),requested_size=get64(input,24),requested_va=get64(input,32);
      const auto &as=root.nv_devices[fd-1];
      const NvMapRecord *map=nullptr;
      for(const auto &slot:root.nv_devices)if(slot.type==NvDevice::NvMap)
        for(const auto &candidate:slot.maps)if(candidate.id==id)map=&candidate;
      const bool fixed=(flags&1)!=0;
      if(!as.big_page_size)nv_output[0]=8;
      else if((flags&~5u) || (!fixed && requested_va) || kind>255 || !map || !map->backing ||
              (page!=0x1000 && page!=as.big_page_size) || offset%4096 ||
              offset>=map->size || (map->backing+offset)%4096)nv_output[0]=4;
      else {
        const auto backed_size=map->size-offset;
        const auto requested_span=requested_size?requested_size:backed_size;
        // Um objeto linear menor que uma página grande ocupa a página de VA
        // inteira. Somente os bytes do lease NVMap podem ser resolvidos.
        const bool padded_page=fixed && kind==0 && !offset && page==as.big_page_size &&
                               backed_size<page && requested_span==page;
        const auto size=padded_page?backed_size:requested_span;
        const auto limit=page==0x1000?gpu_big_base:gpu_end;
        const auto base=page==0x1000?gpu_small_base:gpu_big_base;
        if(size%4096 || size>map->size-offset)nv_output[0]=4;
        else {
          // O slot de VA não estende o backing NVMap. O mapeamento fixo
          // deve caber em uma reserva da AS e não pode substituir outro mapa.
          const uint64_t va_size=(requested_span+page-1)&~uint64_t(page-1);
          const auto va=fixed?requested_va:first_gpu_va(as,va_size,page,base);
          if(va<base || va>=limit || va_size>limit-va || va%page)nv_output[0]=fixed?4:6;
          else if(fixed && std::none_of(as.reservations.begin(),as.reservations.end(),[&](const auto &r){
            return va>=r.address && va_size<=r.size && va-r.address<=r.size-va_size;
          }))nv_output[0]=4;
          else if(fixed && std::any_of(as.mappings.begin(),as.mappings.end(),[&](const auto &r){
            return va<r.address+r.occupied_size() && r.address<va+va_size;
          }))nv_output[0]=13;
          else if(as.mappings.size()>=gpu_mapping_limit)nv_output[0]=6;
          else {
            (void)nv_memory(p,{map->backing+offset,size,0},false);
            nv_destination=nv_memory(p,req.receive_buffers[0],true);
            const NvVaMapping mapping{va,size,offset,id,uint8_t(kind),bool(flags&4),va_size};
            if(local_nv)staged_mapping=mapping;
            else target.nv_devices[fd-1].mappings.push_back(mapping);
            std::copy(input.begin(),input.end(),nv_data.begin());
            put32(nv_data,32,uint32_t(va));put32(nv_data,36,uint32_t(va>>32));
          }
        }
      }
    } else if(device==NvDevice::AsGpu && req.command==1 && command==0x40284109) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=40 || req.receive_buffers.size()!=1 ||
         req.receive_buffers[0].size || req.receive_buffers[0].mode)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"InitializeEx exige entrada de 40 bytes");
      const auto data=nv_memory(p,req.send_buffers[0],false);
      // Ordem da estrutura verificada em libnx; o donor mantém apenas o tamanho global.
      const auto page=get32(data,8);
      if(get64(data,0) || (page!=0x10000 && page!=0x20000) || get32(data,12) ||
         get64(data,16) || get64(data,24) || get64(data,32))nv_output[0]=4;
      else if(root.nv_devices[fd-1].big_page_size)nv_output[0]=8;
      else target.nv_devices[fd-1].big_page_size=page;
    } else if(device==NvDevice::AsGpu && (req.command==1 || req.command==12) && command==0xc0404108) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=64 || req.receive_buffers.size()!=(req.command==12?2u:1u) ||
         req.receive_buffers[0].size!=64 || (req.command==12 && req.receive_buffers[1].size!=48))
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"GetVaRegions exige entrada e saída de 64 bytes");
      (void)nv_memory(p,req.send_buffers[0],false);
      const auto page=root.nv_devices[fd-1].big_page_size;
      if(!page)nv_output[0]=8;
      else {
        nv_destination=nv_memory(p,req.receive_buffers[0],true);
        if(req.command==12){
          nv_extra_destination=nv_memory(p,req.receive_buffers[1],true);
          const auto a=req.receive_buffers[0].address,b=req.receive_buffers[1].address;
          if(a<b+48 && b<a+64)throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"saídas sobrepostas");
        }
        // Geometria virtual do donor; página grande vem deste fd, não de um global.
        auto write_region=[&](size_t start,uint64_t address,uint32_t page_size,uint64_t limit){
          const auto pages=(limit-address)/page_size;
          put32(nv_data,start,uint32_t(address));put32(nv_data,start+4,uint32_t(address>>32));
          put32(nv_data,start+8,page_size);
          put32(nv_data,start+16,uint32_t(pages));put32(nv_data,start+20,uint32_t(pages>>32));
        };
        put32(nv_data,8,48);
        write_region(16,gpu_small_base,0x1000,gpu_big_base);
        write_region(40,gpu_big_base,page,gpu_end);
      }
    } else if(device==NvDevice::CtrlGpu && req.command==12 && (command==0xc0b04705 || command==0xc0184706)) {
      const bool characteristics=command==0xc0b04705;
      const size_t main_size=characteristics?0xb0:0x18,extra_size=characteristics?0xa0:4;
      if(req.send_buffers.size()!=1 || req.receive_buffers.size()!=2 ||
         req.send_buffers[0].size!=main_size || req.receive_buffers[0].size!=main_size ||
         req.receive_buffers[1].size!=extra_size)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"descritores inline incompatíveis");
      auto input=nv_memory(p,req.send_buffers[0],false);
      if(get64(input,0)!=extra_size)
        throw Error("NVDRV_IOCTL_CAPACITY","nvdrv",command,"capacidade inline incompatível");
      nv_destination=nv_memory(p,req.receive_buffers[0],true);
      nv_extra_destination=nv_memory(p,req.receive_buffers[1],true);
      const auto a=req.receive_buffers[0].address,b=req.receive_buffers[1].address;
      if(a<b+extra_size && b<a+main_size)throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"saídas sobrepostas");
      put32(nv_data,0,extra_size);
      put32(nv_data,8,get32(input,8));put32(nv_data,12,get32(input,12));
      if(characteristics)gm20b_characteristics(std::span(nv_data).subspan(0x10));
      else put32(nv_data,0x10,3); // Dois TPCs habilitados no único GPC do perfil.
    } else if(device==NvDevice::CtrlGpu && req.command==1 && command==0xc010471c) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size!=16 ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=16)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"relógio requer dois buffers de 16 bytes");
      (void)nv_memory(p,req.send_buffers[0],false);
      nv_destination=nv_memory(p,req.receive_buffers[0],true);
      // Fonte monotônica do donor para o relógio virtual, independente de submissões.
      const auto now=std::chrono::steady_clock::now().time_since_epoch();
      const auto ticks=uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
      put32(nv_data,0,uint32_t(ticks));put32(nv_data,4,uint32_t(ticks>>32));
    } else if(device==NvDevice::CtrlGpu && req.command==1 && command==0x80084714) {
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size || req.send_buffers[0].mode ||
         req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=8)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"ZbcGetActiveSlotMask exige saída de 8 bytes");
      nv_destination=nv_memory(p,req.receive_buffers[0],true);
      // Selector GM20B do ABI libnx. Nenhum slot de compressão foi ativado no modelo CPU.
      put32(nv_data,0,7);put32(nv_data,4,0);
    } else if(device==NvDevice::CtrlGpu && req.command==1 && (command==0x80044701 || command==0x80284702)) {
      const size_t size=command==0x80044701?4:0x28;
      if(req.send_buffers.size()!=1 || req.send_buffers[0].size ||
         req.send_buffers[0].mode || req.receive_buffers.size()!=1 || req.receive_buffers[0].size!=size)
        throw Error("NVDRV_IOCTL_BUFFERS","nvdrv",command,"descriptor ZCULL de saída incompatível");
      nv_destination=nv_memory(p,req.receive_buffers[0],true);
      // Perfil ZCULL do switch2pc; layout de dez u32 confirmado em libnx.
      if(size==4)put32(nv_data,0,0x9900);
      else {
        constexpr std::array<uint32_t,10> info{0x20,0x20,0x400,0x800,0x20,0x20,0xc0,0x20,0x40,0x10};
        for(size_t j=0;j<info.size();++j)put32(nv_data,j*4,info[j]);
      }
    } else {
      throw Error("NVDRV_IOCTL_UNIMPLEMENTED","nvdrv",command,"ioctl de dispositivo pendente");
    }
  } else if(session.kind==SessionKind::NvDriver && req.type==6 && req.command==4) {
    if(!root.nv_transfer || session.client_pid!=p.modeled_pid || req.send_pid || req.token || req.arguments.size()!=8)
      throw Error("NVDRV_EVENT_ABI","nvdrv",req.command,"QueryEvent requer sessão, fd e identificador");
    const auto fd=get32(req.arguments,0),id=get32(req.arguments,4);
    nv_words=1;
    if(!fd || fd>root.nv_devices.size())nv_output[0]=4;
    else {
      const auto &device=root.nv_devices[fd-1];
      const auto slot=id&0xffff;
      if(device.type==NvDevice::CtrlGpu && id==2)
        copied_handle=append_readable_event(next,AppletEventKind::NvCtrlGpuEvent2);
      else if(device.type==NvDevice::GpuChannel && id==3 && device.object_id)
        copied_handle=append_readable_event(next,AppletEventKind::NvChannelError);
      else if(device.type==NvDevice::HostCtrl && (id>>16)==0x1000 && slot<64 &&
              (device.host_events&(uint64_t(1)<<slot))) {
        copied_handle=append_readable_event(next,AppletEventKind::NvHostFence);
        next.applet_events.back().root_handle=root.handle;
        next.applet_events.back().object_id=(fd<<16)|slot;
      }
      else nv_output[0]=4;
    }
  } else if(session.kind==SessionKind::NvDriver && req.type==6 && req.command==2) {
    if(!root.nv_transfer || !p.address_space || p.address_space->generation()!=p.generation ||
       session.client_pid!=p.modeled_pid || req.send_pid || req.token || req.arguments.size()!=4)
      throw Error("NVDRV_CLOSE_ABI","nvdrv",req.command,"Close requer fd e sessão inicializada");
    const auto fd=get32(req.arguments,0);
    nv_words=1;
    nv_output[0]=4; // BadParameter para fd inválido.
    if(fd && fd<=target.nv_devices.size() && target.nv_devices[fd-1].type!=NvDevice::None){
      const auto &closing=target.nv_devices[fd-1];
      const bool mapped=std::any_of(target.nv_devices.begin(),target.nv_devices.end(),[&](const auto &slot){
        return std::any_of(slot.mappings.begin(),slot.mappings.end(),[&](const auto &mapping){
          return std::any_of(closing.maps.begin(),closing.maps.end(),[&](const auto &map){return map.id==mapping.map_id;});
        });
      });
      const bool bound=std::any_of(target.nv_devices.begin(),target.nv_devices.end(),[&](const auto &slot){
        return slot.address_space_fd==fd || slot.nvmap_fd==fd;
      });
      const bool vi_bound=p.vi_layer && std::any_of(p.vi_layer->slots.begin(),p.vi_layer->slots.end(),[&](const auto &slot){
        return slot.nv_root==root.handle && std::any_of(closing.maps.begin(),closing.maps.end(),[&](const auto &map){
          return map.id==slot.nvmap_id;
        });
      });
      const bool pending=closing.type==NvDevice::GpuChannel && std::any_of(target.nv_devices.begin(),target.nv_devices.end(),[&](const auto &d){return std::any_of(d.fence_slots.begin(),d.fence_slots.end(),[&](const auto &s){return s.armed && s.fence==closing.syncpoint_id;});});
      if(mapped || bound || vi_bound || pending)nv_output[0]=14;
      else {
        for(auto &e:next.applet_events)if(e.open && e.kind==AppletEventKind::NvHostFence && e.root_handle==root.handle && (e.object_id>>16)==fd){e.open=false;++next.nv_fence_epoch;}
        target.nv_devices[fd-1]={};++next.nv_resource_epoch;
        nv_output[0]=0;
      }
    }
  } else if(session.kind==SessionKind::NvDriver && req.type==6 && req.command==8) {
      if(!root.nv_transfer || !p.application_aruid || !req.send_pid || req.token ||
         session.client_pid!=p.modeled_pid || req.arguments.size()!=8 ||
         get64(req.arguments,0)!=p.application_aruid)
        throw Error("NVDRV_CLIENT_PID","nvdrv",req.command,"ARUID e processo remetente devem pertencer à sessão inicializada");
      // SendPid identifica o processo do transporte; o campo wire pode conter bytes antigos.
      target.nv_client_aruid=p.application_aruid;
  } else if(session.kind==SessionKind::NvDriver && req.type==6 && req.command==13) {
    if(!root.nv_transfer || !root.nv_client_aruid || session.client_pid!=p.modeled_pid ||
       req.send_pid || req.token || req.arguments.size()!=8 || get64(req.arguments,0)!=1)
      throw Error("NVDRV_FINISH_INIT","nvdrv",req.command,"perfil de configuração ou sessão não admitido");
    // Configuração do driver solicitada pelo guest; ainda não existe alocação GPU.
    target.nv_firmware_margin_requested=true;
  } else if(session.kind==SessionKind::NvDriver) {
    if(!nv_init)throw Error("NVDRV_UNSUPPORTED_COMMAND","nvdrv",req.command,"comando original pendente");
    if(req.send_pid || req.token || req.arguments.size()!=4 || req.copy_handles.size()!=2 ||
       req.copy_handles[0]!=0xffff8001u || !p.address_space || !p.modeled_pid || session.client_pid!=p.modeled_pid)
      throw Error("NVDRV_INITIALIZE_ABI","nvdrv",req.command,"processo atual e transferência tipados exigidos");
    if(root.nv_transfer)throw Error("NVDRV_ALREADY_INITIALIZED","nvdrv",req.command,"sessão já possui transferência");
    retain_size=get32(req.arguments,0);
    retain_transfer=req.copy_handles[1];
    if(!retain_transfer || !retain_size)
      throw Error("NVDRV_INITIALIZE_ABI","nvdrv",req.command,"transferência ou tamanho zero");
    target.nv_transfer=retain_transfer;
  } else if(session.kind==SessionKind::Logger) {
    throw Error("IPC_UNSUPPORTED_SERVICE","ILogger",req.command,"operação observada ainda sem contrato");
  } else if(session.kind==SessionKind::ServiceManager && req.command==0) {
    if(!req.send_pid || req.copied_process_handle || req.arguments.size()!=8 || get64(req.arguments,0) || !p.modeled_pid)
      throw Error("SM_REGISTER_CLIENT","sm:",req.command,"SendPid/argumento/lifecycle inválido");
    // Wire PID é placeholder não confiável; transporte injeta identidade do owner.
    target.registered=true;target.client_pid=p.modeled_pid;
  } else if(session.kind==SessionKind::ServiceManager && req.command==1) {
    if(!session.registered || session.client_pid!=p.modeled_pid || req.send_pid || req.arguments.size()!=8)
      throw Error("SM_GET_SERVICE_STATE","sm:",req.command,"client/argumentos inválidos");
    std::string name;bool ended=false;
    for(auto ch:req.arguments){if(!ch){ended=true;continue;}if(ended || ch<0x21 || ch>0x7e)throw Error("SM_SERVICE_NAME","sm:",0,"nome8 inválido");name+=char(ch);}
    if(!p.metadata || !service_access_allowed(*p.metadata,name)) {
      if(!(name.starts_with("pctl:") || name=="vi:m" || name=="vi:s") || !p.activation_epoch)
        throw Error("SM_SERVICE_ACCESS","sm:",0,"ACI0/ACID não autorizam serviço");
      // Perfis privilegiados consultados pelo SDK recebem SM NotAllowed, sem handle.
      service_result=(8u<<9)|21u;
    } else {
      SessionKind kind;
      if(name=="lm")kind=SessionKind::LogManager;
      else if(name=="ssl")kind=SessionKind::SslService;
      else if(name=="fsp-srv" && p.activation_epoch)kind=SessionKind::FileSystemProxy;
      else if(name=="set" && p.activation_epoch)kind=SessionKind::Settings;
      else if(name=="vi:u" && p.activation_epoch && p.application_launch && p.application_title==p.metadata->program_id)kind=SessionKind::ViUser;
      else if(name=="audren:u" && p.audio_paced_null && p.activation_epoch && p.application_launch && p.application_title==p.metadata->program_id)kind=SessionKind::AudioRendererManager;
      else if(name=="audout:u" && p.audio_paced_null && p.activation_epoch && p.application_launch && p.application_title==p.metadata->program_id)kind=SessionKind::AudioOutManager;
      else if(name=="hid" && p.activation_epoch && p.application_launch && p.application_title==p.metadata->program_id)kind=SessionKind::Hid;
      else if(name=="acc:u0" && p.activation_epoch && p.application_launch && p.application_title==p.metadata->program_id)kind=SessionKind::AccountApplication;
      else if(name=="time:u" && p.activation_epoch)kind=SessionKind::TimeService;
      else if(name=="nvdrv" && p.activation_epoch)kind=SessionKind::NvDriver;
      else if(name=="apm")kind=SessionKind::ApmManager;
      else if(name=="appletOE")kind=SessionKind::AppletOERoot;
      else if(name=="aoc:u" && p.activation_epoch)kind=SessionKind::AddOnContent;
      else if(name=="pctl" && p.activation_epoch)kind=SessionKind::ParentalControlFactory;
      else throw Error("SM_UNAVAILABLE_SERVICE",name,req.command,"serviço ainda sem modelo justificado");
      moved=append_session(next,kind,p.modeled_pid);
      if(kind==SessionKind::AudioRendererManager)audio_log="AUDREN_SM_BOUND profile=diagnostic-bootstrap handle="+std::to_string(moved);
      if(kind==SessionKind::AudioOutManager)audio_log="AUDOUT_SM_BOUND profile=paced-null handle="+std::to_string(moved);
    }
  } else throw Error("IPC_UNSUPPORTED_COMMAND","sm:",req.command,"comando observado ainda sem contrato");
  const size_t raw_begin=copied_handle?16:8,aligned_raw=(raw_begin+15)&~size_t(15);
  const bool domain_reply=output_object || aruid_query || event_query || domain_status_reply;
  const size_t payload_size=aruid_query?8:common_size;
  const size_t domain_reply_end=aligned_raw+16+16+payload_size+(output_object?sizeof(uint32_t):0);
  if(domain_reply_end>response.size())throw Error("HIPC_RESPONSE_BOUNDS","ipc",0,"resposta domínio fora do buffer");
  put32(response,4,domain_reply?(uint32_t((domain_reply_end-raw_begin)/4)|(copied_handle?0x80000000u:0)):moved?(0x80000004u+uint32_t(common_size/4)):copied_handle?(0x80000004u+uint32_t(nv_words)):(pointer_query || domain_conversion)?7u:6u+uint32_t(nv_words+common_size/4));
  if(moved){put32(response,8,0x20);put32(response,12,moved);}
  if(copied_handle){put32(response,8,2);put32(response,12,copied_handle);}
  if(domain_reply){put32(response,16,output_object?1:0);put32(response,32,0x4f434653);put32(response,40,service_result);put32(response,44,req.token);
    if(common_size)put32(response,48,uint32_t(common_payload));
    if(common_size==8)put32(response,52,uint32_t(common_payload>>32));
    if(aruid_query){put32(response,48,uint32_t(p.application_aruid));put32(response,52,uint32_t(p.application_aruid>>32));}
    if(output_object)put32(response,48+payload_size,output_object);
  }
  else {
    put32(response,16,0x4f434653);put32(response,24,service_result);put32(response,28,req.token);
    if(common_size)put32(response,32,uint32_t(common_payload));
    if(common_size>=8)put32(response,36,uint32_t(common_payload>>32));
    if(common_size==16){put32(response,40,uint32_t(common_tail));put32(response,44,uint32_t(common_tail>>32));}
  }
  if(domain_conversion)put32(response,32,1);
  for(size_t i=0;i<nv_words;++i)put32(response,32+i*4,nv_output[i]);
  // Result serviço0 e transport0 são distintos; handles saem no special header.
  if(get32(response,domain_reply?32:16)!=0x4f434653 || (moved && get32(response,12)!=moved))
    throw Error("HIPC_RESPONSE","ipc",0,"encoder inconsistente");
  static_assert(std::is_nothrow_move_assignable_v<ProcessSessions>);
  // Reserve capacity before any guest-visible publication; commit is no-throw.
  if(local_nv){
    auto &device=local_nv_root->nv_devices[local_fd-1];
    const auto reserve_one=[](auto &records,size_t limit){
      if(records.size()==records.capacity())records.reserve(std::min(limit,std::max(size_t(1),records.size()*2)));
    };
    if(staged_map && !staged_map_index)reserve_one(device.maps,nvmap_descriptor_limit);
    if(staged_mapping)reserve_one(device.mappings,gpu_mapping_limit);
  }
  if(ensure_save_uid) {
    const auto saved=ensure_local_save(p.local_save_root,p.application_title,*ensure_save_uid);
    if(saved.error)
      throw Error("APPLET_SAVE_HOST","appletOE",req.command,"EnsureSaveData host errno="+std::to_string(saved.error));
    std::fprintf(stderr,"AM_SAVE_ENSURED title=%016" PRIx64 " created=%u additional_bytes=0 profile=directory\n",
                 p.application_title,unsigned(saved.created));
  }

  if(binder_map_alias) {
    for(size_t i=0;i<storage_data.size();++i)
      __atomic_store_n(&storage_out[i],storage_data[i],__ATOMIC_RELEASE);
  } else if(!storage_out.empty()) {
    const auto publish=[&]{
      if(!audren_perf_out.empty())for(auto &byte:audren_perf_out)__atomic_store_n(&byte,uint8_t(0),__ATOMIC_RELEASE);
      if(read_storage || save_read || controller_read || audio) {
        // MapAlias continua válido sob o lock de IPC, inclusive para FSP de
        // um worker. As SVCs do processo não podem mudar a VMA no commit.
        for(size_t i=0;i<storage_data.size();++i)
          __atomic_store_n(&storage_out[i],storage_data[i],__ATOMIC_RELEASE);
      } else std::copy(storage_data.begin(),storage_data.end(),storage_out.begin());
    };
    if(storage_guard) {
      auto lo=req.receive_buffers.front().address,hi=lo+storage_out.size();
      if(!audren_perf_out.empty()) {const auto &perf=req.receive_buffers[1];lo=std::min(lo,perf.address);hi=std::max(hi,perf.address+perf.size);}
      if(!storage_guard(lo,hi-lo,publish))
        throw Error(audren?"AUDREN_BUFFER_CONCURRENCY":audio?"AUDOUT_BUFFER_CONCURRENCY":(am_storage_read || controller_read)?"APPLET_STORAGE_CONCURRENCY":settings?"SET_BUFFER_CONCURRENCY":(vi_application||vi_relay)?"VI_BUFFER_CONCURRENCY":"FSP_STORAGE_CONCURRENCY",
                    audren?"audren:u":audio?"audout:u":(am_storage_read || controller_read)?"appletOE":settings?"set":(vi_application||vi_relay)?"vi:u":"fsp-srv",req.domain_id,"destino sem exclusão frente aos workers");
    } else publish();
  }
  // Apenas a rota live, com candidato preparado e guarda final de todas as faixas.
  // Preparar a máscara antes de qualquer store; falha de alocação volta ao publicador original.
  std::vector<uint8_t> retirement_skip;
  if(live && !std::getenv("NS4_NATIVE_REFERENCE_SCHEDULE")){
    try{retirement_skip=native_retirement_mask(gpu_writes);}catch(const std::bad_alloc&){}
  }
  if(!copyright_input.empty()) {
    auto &fb=*target.copyright_framebuffer;
    const auto [x,y,width,height]=fb.image_rect;
    const auto transfers=p.address_space->transfer_memory();
    const auto lease=std::find_if(transfers.begin(),transfers.end(),[&](const auto &t){return t.handle==fb.transfer_handle;});
    if(lease==transfers.end())
      throw Error("APPLET_COPYRIGHT_TRANSFER","appletOE",fb.transfer_handle,"backing perdido");
    const auto apply=[&]{
      const std::vector<uint8_t> snapshot(copyright_input.begin(),copyright_input.end());
      fb.image_sha256=sha256_bytes(snapshot);
      fb.changed_pixels=p.address_space->write_transfer_image(owner,p.generation,fb.transfer_handle,
                        (uint64_t(y)*fb.width+x)*4,size_t(fb.width)*4,size_t(width)*4,snapshot);
    };
    // A guarda estaciona os leitores/escritores guest. Só a VMA do
    // destino muda de proteção e precisa ser disjunta das esperas.
    if(!storage_guard || !storage_guard(lease->address,lease->size,apply))
      throw Error("APPLET_COPYRIGHT_CONCURRENCY","appletOE",fb.transfer_handle,"imagem exige exclusão dos executores");
  }
  if(retain_transfer)p.address_space->retain_transfer_memory(owner,p.generation,retain_transfer,retain_size);
  // Após o preflight e a codificação, somente stores sem falha. Publica
  // primeiro os dados de cada relatório e por último seu payload release.
  size_t retirement_elided=0,retirement_bytes=0,retirement_index=0;
  for(auto &effect:gpu_writes) {
    if(!retirement_skip.empty() && retirement_skip[retirement_index++]){++retirement_elided;retirement_bytes+=effect.surface_bytes.size();continue;}
    if(!effect.surface_bytes.empty()) {
      if(effect.delta_only) {
        GpuSubmitProfile::Interval measure{profile?&profile->publish_delta_us:nullptr};
        if(profile)profile->publish_delta_bytes+=effect.surface_bytes.size();
        size_t changed_words=0;
        if(native_kernels_enabled()) {
          changed_words=native_publish_delta(effect.dst.bytes.first(effect.surface_bytes.size()),effect.surface_bytes.view());
        } else for(size_t i=0;i<effect.surface_bytes.size();i+=4) {
          const auto pixel=get32(effect.surface_bytes,i);
          if(get32(effect.dst.bytes,i)!=pixel){put32(effect.dst.bytes,i,pixel);++changed_words;}
        }
        if(profile)profile->publish_delta_changed_words+=changed_words;
      } else std::copy(effect.surface_bytes.begin(),effect.surface_bytes.end(),effect.dst.bytes.begin());
      continue;
    }
    if(effect.notification_va) {
      put32(effect.dst.bytes,0,uint32_t(effect.timestamp));
      put32(effect.dst.bytes,4,uint32_t(effect.timestamp>>32));
      put32(effect.dst.bytes,8,0);
      // Publicação final da palavra info16/status depois do timestamp e info32.
      __atomic_store_n(reinterpret_cast<uint32_t*>(effect.dst.bytes.data()+12),0,__ATOMIC_RELEASE);
      continue;
    }
    if(effect.width==16) {
      put32(effect.dst.bytes,4,0);
      put32(effect.dst.bytes,8,uint32_t(effect.timestamp));
      put32(effect.dst.bytes,12,uint32_t(effect.timestamp>>32));
    }
    __atomic_store_n(reinterpret_cast<uint32_t*>(effect.dst.bytes.data()),effect.value,__ATOMIC_RELEASE);
  }
  if(!gpu_writes.empty())std::atomic_thread_fence(std::memory_order_seq_cst);
  if(retirement_elided)std::fprintf(stderr,"NS4_NATIVE_RETIREMENT_ELIDED effects=%zu bytes=%zu\n",retirement_elided,retirement_bytes);
  if(!nv_destination.empty())std::copy_n(nv_data.begin(),nv_destination.size(),nv_destination.begin());
  if(!nv_extra_destination.empty())std::copy_n(nv_data.begin()+0x10,nv_extra_destination.size(),nv_extra_destination.begin());
  if(!publish_npad.empty())publish_disconnected_npad(publish_npad);
  std::copy(response.begin(),response.end(),buffer.begin());
  if(local_audio) {
    static_assert(std::is_nothrow_move_assignable_v<PacedAudioOut>);
    *session.audio_out=std::move(*target.audio_out);
  } else if(local_nv){
    static_assert(std::is_nothrow_move_constructible_v<NvMapRecord> && std::is_nothrow_move_assignable_v<NvMapRecord>);
    static_assert(std::is_nothrow_move_constructible_v<NvVaMapping>);
    auto &device=local_nv_root->nv_devices[local_fd-1];
    if(staged_map){
      if(staged_map_index)device.maps[*staged_map_index]=std::move(*staged_map);
      else {device.maps.push_back(std::move(*staged_map));local_nv_root->nv_next_map=target.nv_next_map;}
    }
    if(staged_mapping)device.mappings.push_back(*staged_mapping);
    if(staged_fence_slots)device.fence_slots=std::move(*staged_fence_slots);
  } else if(local_storage) {
    static_assert(std::is_nothrow_move_assignable_v<GuestStorageRead>);
    p.last_storage_read=std::move(next.last_storage_read);
  } else p=std::move(next);
  if(gpu_completion_committed) {
    const auto &a=p.last_gpu_completion;
    for(const auto &z:a.virtual_zcull_stores)
      std::fprintf(stderr,"MAXWELL_ZCULL_VIRTUAL_COMMIT va=%" PRIx64 " span=%" PRIu64 " map=%u fence=%u:%u mode=exact-depth-no-physical-metadata\n",z.va,z.size,z.map,a.fence_id,a.fence_after);
    for(const auto &z:a.virtual_zcull_loads)
      std::fprintf(stderr,"MAXWELL_ZCULL_VIRTUAL_LOAD va=%" PRIx64 " span=%" PRIu64 " map=%u fence=%u:%u\n",z.va,z.size,z.map,a.fence_id,a.fence_after);
    if(a.virtual_zcull_invalidations || a.virtual_zcull_stats_resets)
      std::fprintf(stderr,"MAXWELL_ZCULL_STATE_COMMIT invalidations=%u stats_resets=%u fence=%u:%u\n",a.virtual_zcull_invalidations,a.virtual_zcull_stats_resets,a.fence_id,a.fence_after);
  }
  for(const auto &effect:gpu_writes)if(effect.notification_va)
    std::fprintf(stderr,"MAXWELL_NOTIFY_COMMIT va=%" PRIx64 " map=%u timestamp=%" PRIu64 " fence=%u:%u mode=%u fd=%u wake_epoch=%" PRIu64 "\n",
      *effect.notification_va,effect.dst.map_id,effect.timestamp,p.last_gpu_completion.fence_id,p.last_gpu_completion.fence_after,unsigned(effect.notification_awaken),p.last_gpu_completion.fd,p.nv_notify_epoch);
  if(!gpu_writes.empty())for(const auto &view:p.last_gpu_completion.local_decompressions)
    std::fprintf(stderr,"MAXWELL_LOCAL_DECOMPRESS_COMMIT va=%" PRIx64 " map=%u span=%u fence=%u:%u sha256=%s\n",
      view.gpu_va,view.map_id,view.span,p.last_gpu_completion.fence_id,p.last_gpu_completion.fence_after,view.sha256.c_str());
  if(!gpu_writes.empty())for(const auto &rect:p.last_gpu_completion.rectangles)
    std::fprintf(stderr,"MAXWELL_2D_RECT_COMMIT va=%" PRIx64 " map=%u size=%ux%u format=%x layout=%x pixel=%08x zeta=%u changed=%u fence=%u:%u before=%s after=%s\n",
      rect.gpu_va,rect.map_id,rect.width,rect.height,rect.format,rect.layout,rect.pixel,unsigned(rect.zeta),rect.changed_pixels,
      p.last_gpu_completion.fence_id,p.last_gpu_completion.fence_after,rect.before_hash.c_str(),rect.after_hash.c_str());
  if(gpu_completion_committed)for(const auto &copy:p.last_gpu_completion.dma_copies)
    if(copy.destination_span>0x10000 || copy.destination_span!=uint64_t(copy.row_bytes)*copy.rows)
    std::fprintf(stderr,"%s stream=%s dst=%" PRIx64 " row_bytes=%u rows=%u span=%u fence=%u:%u expected_sha256=%s guest_commit=1\n",
      copy.destination_span>0x10000?"MAXWELL_BULK_DMA_COMMIT":"MAXWELL_PARTIAL_DMA_COMMIT",
      p.last_gpu_completion.sha256.c_str(),copy.destination_gpu,copy.row_bytes,copy.rows,copy.destination_span,
      p.last_gpu_completion.fence_id,p.last_gpu_completion.fence_after,copy.expected_hash.c_str());
  if(gpu_completion_committed)for(const auto &blit:p.last_gpu_completion.blits)
    std::fprintf(stderr,"MAXWELL_2D_BLIT_COMMIT src=%" PRIx64 " dst=%" PRIx64 " size=%ux%u changed=%u fence=%u:%u before=%s after=%s\n",
      blit.source_va,blit.destination_va,blit.width,blit.height,blit.changed_pixels,
      p.last_gpu_completion.fence_id,p.last_gpu_completion.fence_after,blit.before_hash.c_str(),blit.after_hash.c_str());
  if(!gpu_writes.empty())for(const auto &z:p.last_gpu_completion.depth_writes)
    std::fprintf(stderr,"MAXWELL_DEPTH_COMMIT va=%" PRIx64 " cpu=%" PRIx64 " map=%u span=%u pixels=%u operation=%s before=%s after=%s final=%s\n",
      z.gpu_va,z.cpu_va,z.map_id,z.span,z.changed_pixels,z.clear?"clear":"draw",z.before_hash.c_str(),z.after_hash.c_str(),z.canonical_final_hash.c_str());
  if(local_nv && staged_fence_slots && nv_output[0]==5)
    std::fprintf(stderr,"NV_FENCE_ARM root=%x fd=%u slot=%u syncpoint=%u threshold=%u\n",local_nv_root->handle,local_fd,get32(nv_data,12),get32(nv_data,0),get32(nv_data,4));
  if(!audio_log.empty())std::fprintf(stderr,"%s\n",audio_log.c_str());
  if(!hid_vibration_log.empty())std::fprintf(stderr,"%s\n",hid_vibration_log.c_str());
  // Registro somente após publicação real dos dados/CMIF e commit do estado.
  if(!audio_tag_trace.empty())std::fprintf(stderr,"%s\n",audio_tag_trace.c_str());
  if(controller_create)std::fprintf(stderr,"AM_CONTROLLER_CREATED object=%u applet=c mode=0\n",output_object);
  if(controller_pushed)std::fprintf(stderr,"AM_CONTROLLER_PUSH object=%u storage=%u\n",req.domain_id,req.domain_input_objects.front());
  if(controller_waiting)std::fprintf(stderr,"AM_CONTROLLER_WAITING_INPUT object=%u\n",req.domain_id);
  if(controller_start)std::fprintf(stderr,"AM_CONTROLLER_COMPLETED object=%u outcome=headless_cancel players=0 result=2\n",req.domain_id);
  if(controller_pop)std::fprintf(stderr,"AM_CONTROLLER_POP object=%u storage=%u bytes=12\n",req.domain_id,output_object);
  return 0;
}
static uint32_t transact_ipc_path(ProcessSessions &p,uint64_t owner,uint32_t handle,std::span<uint8_t> buffer,
                      std::unique_lock<std::mutex>* serial,const StorageCommitGuard &storage_guard,
                      const StorageCommitRangesGuard &ranges_guard,bool allow_single_pass,
                      std::optional<GpuCommitRendezvous> rendezvous) {
  DrawReplayBatch batch;
  static const bool profile_enabled=std::getenv("NS4_PROFILE_RUNTIME")!=nullptr;
  GpuSubmitProfile metrics;
  auto *profile=profile_enabled?&metrics:nullptr;
  std::optional<DrawSnapshot> pending;
  std::function<void()> rejected_capture;
  GpuDecodeMemo decoded;
  auto *decode_memo=serial && ranges_guard?&decoded:nullptr;
  const auto capture_failure=[&] {
    if(rejected_capture)try {rejected_capture();}catch(...) {
      std::fprintf(stderr,"MAXWELL_BATCH_CAPTURE_SKIPPED reason=rejected-exception\n");
    }
  };
  MaxwellReplayRange range;
  std::vector<HostRetryRange> exact_ranges;
  const auto include_range=[&](uint64_t cpu,uint64_t size){
    if(!range.include(cpu,size))return false;
    if(ranges_guard)exact_ranges.push_back({cpu,size});
    return true;
  };
  const auto covers=[&](uint64_t cpu,uint64_t size){
    if(!ranges_guard)return range.covers(cpu,size);
    return std::any_of(exact_ranges.begin(),exact_ranges.end(),[&](const auto &entry){
      return MaxwellReplayRange{entry.address,entry.size}.covers(cpu,size);
    });
  };
  try {
    for(unsigned attempt=0;;++attempt) {
      try {
        return transact_ipc_impl(p,owner,handle,buffer,serial,storage_guard,nullptr,profile,&ranges_guard,&rejected_capture,decode_memo);
      } catch(const BatchCaptureGuardBusy &) {
        if(attempt==7 || !serial || !serial->owns_lock()) {
          std::fprintf(stderr,"MAXWELL_BATCH_CAPTURE_SKIPPED reason=guard\n");
          return transact_ipc_impl(p,owner,handle,buffer,serial,storage_guard,nullptr,profile);
        }
        const std::array<uint8_t,256> request=[&] {
          std::array<uint8_t,256> result{};
          std::copy(buffer.begin(),buffer.end(),result.begin());
          return result;
        }();
        const auto generation=p.generation;
        serial->unlock();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        serial->lock();
        if(p.generation!=generation || !std::equal(request.begin(),request.end(),buffer.begin()))
          throw Error("NVDRV_DRAW_STALE","nvdrv",0,"pedido mudou durante rendezvous da captura");
      }
    }
  } catch(const Error &) {
    capture_failure();throw;
  } catch(DrawPending &draw) {
    pending=std::move(draw.snapshot);
    if(!include_range(pending->guard_cpu,pending->guard_size))
      throw Error("NVDRV_DRAW_STALE","nvdrv",pending->va,"intervalo inicial inválido");
  } catch(const DrawGuardExpansion &needed) {
    if(!include_range(needed.cpu,needed.size))
      throw Error("NVDRV_DRAW_STALE","nvdrv",needed.cpu,"intervalo inicial inválido");
    for(const auto &entry:needed.additional)
      if(!covers(entry.address,entry.size) && !include_range(entry.address,entry.size))
        throw Error("NVDRV_DRAW_STALE","nvdrv",entry.address,"intervalo do upload inválido");
  }
  if(!serial || !serial->owns_lock() || !storage_guard)
    throw Error("NVDRV_DRAW_CONCURRENCY","nvdrv",range.base,"submit sem lease transacional");
  if(allow_single_pass && ranges_guard && p.address_space && p.draw_executor) {
    NativeFastCoreScope fast_core;
    pending.reset();
    const auto started=GpuSubmitProfile::Clock::now();
    const auto original_generation=p.generation;
    const auto *original_space=p.address_space;
    const std::vector<uint8_t> original_request(buffer.begin(),buffer.end());
    std::optional<LiveGpuWire> original_wire;
    for(unsigned attempt=0;;++attempt) {
      try {
        LiveGpuPlan live(p,ranges_guard,std::span<const uint8_t,256>(buffer.data(),256),original_wire,rendezvous);
        try {
          return transact_ipc_impl(p,owner,handle,buffer,serial,storage_guard,nullptr,profile,
                                   nullptr,nullptr,nullptr,&live);
        } catch(const LiveGpuPrepared &) {
          const auto required=live.ranges();
          uint32_t result=0;
          const StorageCommitGuard covered=[&](uint64_t address,size_t size,const std::function<void()> &apply){
            if(std::none_of(required.begin(),required.end(),[&](const auto &entry){
              return MaxwellReplayRange{entry.address,entry.size}.covers(address,size);
            }))throw LiveGpuRetry{"intervalo fora da guarda final"};
            apply();return true;
          };
          live.check_scope(buffer);
          if(!live.with_guard(required,buffer,*serial,[&]{
            result=transact_ipc_impl(p,owner,handle,buffer,serial,covered,nullptr,profile,
                                     nullptr,nullptr,nullptr,&live);
          }))throw LiveGpuRetry{"workers ativos na guarda final",true};
          const auto &g=p.last_gpu_completion;
          const auto elapsed=std::chrono::duration_cast<std::chrono::microseconds>(GpuSubmitProfile::Clock::now()-started).count();
          std::fprintf(stderr,"MAXWELL_LIVE_SINGLE_PASS stream=%s fd=%u fence=%u:%u->%u draws=%zu words=%u methods=%u read_ranges=%zu read_bytes=%zu guard_yields=%u guard_rendezvous=%u guard_wait_us=%" PRIu64 " elapsed_us=%" PRId64 " plan_us=%" PRIu64 " planner_exclusive_us=%" PRIu64 " execute_us=%" PRIu64 " surface_read_us=%" PRIu64 " detile_us=%" PRIu64 " retile_us=%" PRIu64 " color_hash_us=%" PRIu64 " blit_us=%" PRIu64 " publish_delta_us=%" PRIu64 " publish_delta_bytes=%" PRIu64 " publish_delta_changed_words=%" PRIu64 " detile_memo_hits=%" PRIu64 " detile_memo_bytes=%" PRIu64 " surface_digest_hits=%" PRIu64 " guest_commit=1\n",
            g.sha256.c_str(),g.fd,g.fence_id,g.fence_before,g.fence_after,live.draws,g.words,g.methods,required.size(),
            live.captured_bytes,live.guard_yields,live.guard_rendezvous,live.guard_wait_us,int64_t(elapsed),metrics.plan_us,
            metrics.plan_us>=metrics.gpu_us?metrics.plan_us-metrics.gpu_us:0,metrics.gpu_us,
            metrics.surface_read_us,metrics.detile_us,metrics.retile_us,metrics.color_hash_us,metrics.blit_us,metrics.publish_delta_us,metrics.publish_delta_bytes,metrics.publish_delta_changed_words,metrics.detile_memo_hits,metrics.detile_memo_bytes,metrics.surface_digest_hits);
          return result;
        }
      } catch(const LiveGpuExecutionFailed &error) {
        std::rethrow_exception(error.cause);
      } catch(const LiveGpuRetry &retry) {
        std::fprintf(stderr,"MAXWELL_LIVE_SINGLE_PASS_RETRY reason=%s guest_commit=0\n",retry.reason);
        if(retry.resample && attempt==0) {
          serial->unlock();
          std::this_thread::sleep_for(std::chrono::milliseconds(2));
          serial->lock();
          if(p.generation!=original_generation || p.owner!=owner || p.address_space!=original_space ||
             p.current_generation!=original_generation ||
             !std::equal(buffer.begin(),buffer.end(),original_request.begin(),original_request.end()))
            throw Error("NVDRV_DRAW_STALE","nvdrv",0,"identidade do pedido mudou antes da nova amostragem");
          continue;
        }
      } catch(const Error &error) {
        if(error.code=="NVDRV_DRAW_STALE")throw;
        std::fprintf(stderr,"MAXWELL_LIVE_SINGLE_PASS_RETRY reason=%s offset=%" PRIx64 " guest_commit=0\n",
                     error.code.c_str(),error.offset);
      }
      return transact_ipc_path(p,owner,handle,buffer,serial,storage_guard,ranges_guard,false,rendezvous);
    }
  }
  const auto execute=p.draw_executor;
  const auto initial_owner=p.owner,initial_generation=p.generation;
  const auto initial_resource_epoch=p.nv_resource_epoch;
  const std::vector<uint8_t> request(buffer.begin(),buffer.end());
  auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(500);
  unsigned expansions=0;
  std::optional<HostAliasRendezvous::Request> reference_wait;
  auto reference_pulse=std::chrono::steady_clock::now();
  const bool native_cooperative=std::getenv("NS4_NATIVE_COOPERATIVE_WAIT")!=nullptr;
  for(;;) {
    if(p.owner!=initial_owner || p.generation!=initial_generation ||
       p.current_generation!=p.generation || p.draw_executor!=execute || p.nv_resource_epoch!=initial_resource_epoch ||
       !std::equal(request.begin(),request.end(),buffer.begin()))
      throw Error("NVDRV_DRAW_STALE","nvdrv",range.base,"lease do processo ou IPC alterado");
    if(pending) {
      // A exclusão pode ser requerida novamente antes do próximo snapshot.
      // Liberar os peers enquanto a GPU trabalha apenas nas cópias privadas.
      reference_wait.reset();
      const auto &in=pending->input;
      const size_t bytes=draw_replay_charge(in);
      if(!batch.size() && pending->live_1y_budget && p.live_1y_candidate) {
        batch.enable_verified_1y_budget();
        std::fprintf(stderr,"MAXWELL_1Y_LIVE_BUDGET bytes=%zu stream=%s\n",batch.byte_limit(),pending->stream.c_str());
      }
      if(!batch.can_append(bytes))
        std::fprintf(stderr,"MAXWELL_DRAW_REPLAY_BUDGET draws=%zu staged=%zu target=%zu draw_limit=%zu byte_limit=%zu\n",
          batch.size(),batch.bytes(),bytes,DrawReplayBatch::max_draws,batch.byte_limit());
      if(!execute || pending->owner!=initial_owner || pending->generation!=initial_generation ||
         !batch.can_append(bytes))
        throw Error("NVDRV_DRAW_BATCH_LIMIT","nvdrv",pending->va,"orçamento de replay privado excedido ou executor ausente");
      // P5R nvn_draw/retire_oldest: só snapshots privados fora do lock;
      // todos os efeitos guest esperam o lote completo, na ordem original.
      DrawReplay draw{std::move(*pending),{}};pending.reset();
      serial->unlock();
      try {
        GpuSubmitProfile::Interval measure{profile?&profile->gpu_us:nullptr};
        draw.output=execute(draw.snapshot.input);
      }
      catch(...) {serial->lock();throw;}
      serial->lock();
      const auto &saved=draw.snapshot.input;
      if(draw.output.color.size()!=saved.color.size() || draw.output.color2.size()!=saved.color2.size() ||
         (saved.zeta_write()?(draw.output.depth.size()!=saved.depth.size() || draw.output.stencil.size()!=saved.stencil.size()):
          (!draw.output.depth.empty() || !draw.output.stencil.empty())))
        throw Error("NVDRV_DRAW_READBACK","nvdrv",draw.snapshot.va,"tamanhos do readback privado divergentes");
      const auto prepared_va=draw.snapshot.va,prepared_cpu=draw.snapshot.cpu;
      const auto prepared_map=draw.snapshot.map,prepared_span=draw.snapshot.span;
      batch.append(std::move(draw),bytes);
      std::fprintf(stderr,"MAXWELL_BATCH_DRAW_PREPARED ordinal=%zu private_bytes=%zu va=%" PRIx64 " cpu=%" PRIx64 " map=%u span=%u\n",
        batch.size(),batch.bytes(),prepared_va,prepared_cpu,prepared_map,prepared_span);
      deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(500);
      continue; // Revalida pedido/geração após o submit host.
    }
    batch.rewind();
    uint32_t result=0;
    try {
      const auto commit=[&]{
        const StorageCommitGuard covered=[&](uint64_t address,size_t size,const std::function<void()> &apply){
          if(!covers(address,size))throw DrawGuardExpansion{address,size};
          apply();return true;
        };
        result=transact_ipc_impl(p,owner,handle,buffer,serial,covered,&batch,profile,&ranges_guard,&rejected_capture,decode_memo);
      };
      if(ranges_guard?ranges_guard(exact_ranges,commit):storage_guard(range.base,range.size,commit)) {
        std::fprintf(stderr,"MAXWELL_BATCH_COMMIT draws=%zu private_bytes=%zu\n",batch.size(),batch.bytes());
        if(p.last_gpu_completion.live_1y_candidate_used && p.last_gpu_completion.draws.size()==batch.size()) {
          const auto &g=p.last_gpu_completion;
          std::fprintf(stderr,"MAXWELL_1Y_LIVE_COMMIT stream=%s draws=%zu words=%u methods=%u fence=%u:%u->%u draws_with_samples=%zu guest_commit=1\n",
            g.sha256.c_str(),g.draws.size(),g.words,g.methods,g.fence_id,g.fence_before,g.fence_after,
            size_t(std::count_if(g.draws.begin(),g.draws.end(),[](const auto &d){return d.samples>0;})));
          // Diagnostic only, after publication. Preserve all draws and their
          // real samples; never disable clipping, depth or stencil to get pixels.
          if(profile) {
            batch.rewind();
            for(size_t i=0;i<g.draws.size();++i) {
              const auto *retired=batch.current();if(!retired)break;
              const auto &in=retired->snapshot.input;const auto &d=g.draws[i];
              std::fprintf(stderr,"MAXWELL_1Y_SAMPLE_AUDIT ordinal=%zu samples=%" PRIu64 " precise=%u profile=%u count=%u first=%u depth_compare=%u depth_write=%u stencil=%u stencil_mask=%x color_mask=%x color2_mask=%x viewport=%g,%g,%g,%g,%g,%g scissor=%u,%u,%u,%u vs=%s fs=%s\n",
                i+1,d.samples,unsigned(retired->output.precise),unsigned(in.profile),in.count,in.first,in.depth_compare,unsigned(in.depth_write),unsigned(in.stencil_test.has_value()),unsigned(in.stencil_test?in.stencil_test->write_mask():0),in.color_write_mask,in.color2_write_mask,
                double(in.viewport[0]),double(in.viewport[1]),double(in.viewport[2]),double(in.viewport[3]),double(in.viewport[4]),double(in.viewport[5]),in.scissor[0],in.scissor[1],in.scissor[2],in.scissor[3],in.shader_windows_sha256[0].c_str(),in.shader_windows_sha256[1].c_str());
              batch.advance();
            }
          }
        }
        if(profile && (batch.size()>1 || metrics.methods>20000))
          std::fprintf(stderr,"MAXWELL_BATCH_COST fd=%u fence=%u:%u passes=%" PRIu64 " methods=%" PRIu64
              " copy_us=%" PRIu64 " decode_us=%" PRIu64 " plan_us=%" PRIu64 " execute_us=%" PRIu64
              " color_hash_bytes=%" PRIu64 " color_reused_bytes=%" PRIu64
              " journal_peak_bytes=%" PRIu64 " journal_logical_peak_bytes=%" PRIu64 " journal_reused_bytes=%" PRIu64
              " surface_digest_hits=%" PRIu64 " surface_digest_reused_bytes=%" PRIu64 " decode_reused=%" PRIu64 "\n",
              p.last_gpu_completion.fd,p.last_gpu_completion.fence_id,p.last_gpu_completion.fence_after,
              metrics.passes,metrics.methods,metrics.copy_us,metrics.decode_us,metrics.plan_us,metrics.gpu_us,
              metrics.color_hash_bytes,metrics.color_reused_bytes,metrics.journal_peak_bytes,
              metrics.journal_logical_peak_bytes,metrics.journal_reused_bytes,metrics.surface_digest_hits,
              metrics.surface_digest_reused_bytes,metrics.decode_reused);
        return result;
      }
    } catch(const Error &) {
      capture_failure();throw;
    } catch(DrawPending &draw) {
      pending=std::move(draw.snapshot);
      if(!covers(pending->guard_cpu,pending->guard_size))
        throw Error("NVDRV_DRAW_STALE","nvdrv",pending->va,"snapshot fora da exclusão");
      continue;
    } catch(const DrawGuardExpansion &needed) {
      if(++expansions>32 || covers(needed.cpu,needed.size) || !include_range(needed.cpu,needed.size))
        throw Error("NVDRV_DRAW_STALE","nvdrv",needed.cpu,"expansão da guarda inválida");
      // A later planner pass may discover a group of inline DMA ranges.
      // Keep all exact spans as on the initial discovery; no unguarded union.
      for(const auto &entry:needed.additional)
        if(!covers(entry.address,entry.size) && !include_range(entry.address,entry.size))
          throw Error("NVDRV_DRAW_STALE","nvdrv",entry.address,"expansão adicional inválida");
      continue;
    }
    if(std::chrono::steady_clock::now()>=deadline)
      throw Error("NVDRV_DRAW_COMMIT_BUSY","nvdrv",range.base,"workers não estacionados no commit");
    if(native_cooperative && reference_wait && std::chrono::steady_clock::now()-reference_pulse>=std::chrono::milliseconds(16)) {
      reference_wait.reset();serial->unlock();std::this_thread::sleep_for(std::chrono::milliseconds(2));serial->lock();
      continue; // identidade e guarda são reavaliadas na próxima tentativa
    }
    if(p.gpu_single_pass && rendezvous && !reference_wait && !rendezvous->gate.owner()) {
      reference_wait.emplace(rendezvous->gate,*serial,rendezvous->executor);reference_pulse=std::chrono::steady_clock::now();
    }
    serial->unlock();
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    serial->lock();
  }
}
uint32_t transact_ipc(ProcessSessions &p,uint64_t owner,uint32_t handle,std::span<uint8_t> buffer,
                      std::unique_lock<std::mutex>* serial,const StorageCommitGuard &storage_guard,
                      const StorageCommitRangesGuard &ranges_guard,std::optional<GpuCommitRendezvous> rendezvous) {
  return transact_ipc_path(p,owner,handle,buffer,serial,storage_guard,ranges_guard,p.gpu_single_pass,rendezvous);
}
} // namespace ns4::nce
