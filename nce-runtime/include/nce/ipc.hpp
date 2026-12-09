#pragma once
#include "time_memory.hpp"
#include "thread_memory.hpp"
#include "romfs.hpp"
#include "vulkan_draw.hpp"
#include "canonical_color.hpp"
#include "local_save.hpp"
#include "controller_applet.hpp"
#include "live_pad.hpp"
#include "hid_vibration.hpp"
#include "audio_out.hpp"
#include "audio_renderer.hpp"
#include <functional>
#include <mutex>
#include <deque>
#include <optional>
namespace ns4::nce {
enum class SessionKind { ServiceManager,LogManager,Logger,ApmManager,AppletOERoot,AddOnContent,ParentalControlFactory,SslService,NvDriver,FileSystemProxy,TimeService,TimeSystemClock,TimeNetworkClock,TimeSteadyClock,TimeZone,Settings,ViUser,ViApplication,ViRelay,Hid,HidAppletResource,AccountApplication,AudioOutManager,AudioOut,AudioRendererManager,AudioRenderer,AudioDevice,HidVibrationList };
inline bool audio_session_kind(SessionKind k) {
  return k==SessionKind::AudioOutManager || k==SessionKind::AudioOut || k==SessionKind::AudioRendererManager ||
         k==SessionKind::AudioRenderer || k==SessionKind::AudioDevice;
}
enum class AppletObjectKind { ApplicationProxy,CommonStateGetter,SelfController,WindowController,AudioController,DisplayController,ProcessWindingController,LibraryAppletCreator,ApplicationFunctions,DebugFunctions,ParentalControl,FileStorage,TimeSystemClock,TimeNetworkClock,TimeSteadyClock,TimeZone,LaunchParameterStorage,LaunchParameterAccessor,AccountManagerForApplication,SaveFileSystem,SaveFile,ControllerApplet,ControllerStorage,ControllerStorageAccessor };
struct AppletDomainObject {uint32_t id=0,parent=0;AppletObjectKind kind=AppletObjectKind::ApplicationProxy;bool open=true;bool initialized=false;std::shared_ptr<const RomfsStorage> storage{};std::shared_ptr<LocalSaveDirectory> save_directory{},save_file{};std::optional<ControllerAppletState> controller{};std::vector<uint8_t> controller_storage{};bool controller_output=false;};
enum class ApplicationFocus : uint8_t { Uninitialized=0, InFocus=1, OutOfFocus=2 };
enum class AppletEventKind { SuspendedTickChanged,GpuErrorDetected,CommonStateMessage,NvCtrlGpuEvent2,NvHostFence,ViBufferAvailable,ViVsync,NvChannelError,LibraryAppletLaunchable,ControllerAppletDone,ControllerAppletOutput,AudioOutReleased,AudioRendererFrame,AudioDeviceChanged,AcquiredSleepLock };
struct AppletReadableEvent {uint32_t handle=0;bool open=true;AppletEventKind kind=AppletEventKind::SuspendedTickChanged;uint32_t root_handle=0,object_id=0;};
inline constexpr uint32_t kFirstChannelSyncpoint=48,kChannelSyncpointLimit=192;
enum class NvDevice { None, CtrlGpu, AsGpu, HostCtrl, NvMap, GpuChannel };
struct NvVaReservation {uint64_t address,size;};
struct NvVaMapping {
  uint64_t address,size,offset;
  uint32_t map_id;
  uint8_t kind;
  bool device_cacheable;
  uint64_t va_size=0;
  uint64_t occupied_size() const {return va_size?va_size:size;}
};
struct NvMapRecord {uint32_t id,size;uint64_t backing=0;uint32_t alignment=0;uint8_t kind=0;bool cpu_cacheable=false;std::vector<CanonicalColorView> canonical_colors{};};
struct MaxwellConstantBuffer {
  uint64_t gpu_va=0;
  uint32_t size=0;
};
struct MaxwellMaskedRegister {
  uint32_t value=0,known_bits=0;
  void update(uint32_t bits,uint32_t mask) {
    value=(value&~mask)|(bits&mask);
    known_bits|=mask;
  }
};
struct MaxwellGrWrite {
  uint64_t packet_gpu_va=0;
  uint32_t address=0,mask=0,value=0,mme_slot=0,mme_pc=0;
  bool deferred=false;
};
struct MaxwellZCullRegion {
  uint64_t metadata_va,depth_va;
  uint32_t metadata_map,depth_map,location,clear_flags;
};
struct MaxwellZCullStorage {
  uint64_t va=0,size=0,cpu=0;
  uint32_t map=0;
};
struct MaxwellChannel {
  struct PipelineWrite {
    uint64_t batch, gpu_va;
    uint32_t incoming, shadow_mode;
    std::optional<uint32_t> macro, pc;
  };
  std::array<uint32_t,8> classes{};
  std::map<std::pair<uint32_t,uint32_t>,uint32_t> registers;
  std::map<uint32_t,uint32_t> shadow_registers;
  std::map<uint32_t,PipelineWrite> pipeline_writes;
  std::array<std::array<MaxwellConstantBuffer,32>,5> constant_buffers{};
  std::array<uint32_t,3> semaphore{};
  uint32_t reference=0;
  uint32_t mme_code_cursor=0,mme_start_cursor=0;
  std::map<uint32_t,uint32_t> mme_code,mme_start;
  // O objeto do canal pertence ao ProcessSessions (owner/generation).
  // Os masks pendentes mantêm a origem mesmo após escritas em outros campos.
  // Regiões com metadados conservadores virtuais e rejeição hierárquica desligada.
  std::map<uint32_t,MaxwellZCullRegion> conservative_zcull;
  std::map<uint32_t,uint32_t> zcull_subregions;
  std::optional<MaxwellZCullStorage> virtual_zcull_store;
  uint64_t zcull_stats_epoch=0;
  std::map<uint32_t,MaxwellMaskedRegister> gr_registers;
  std::map<std::pair<uint32_t,uint32_t>,MaxwellGrWrite> gr_deferred_effects;
  uint64_t texture_epoch=0,sampler_epoch=0,flush_epoch=0,batches=0;
};
struct GuestGpuEffect {
  uint64_t gpu_va,cpu_va,before,after;
  uint32_t map_id,width,value;
  uint64_t timestamp=0;
};
struct GuestGpuDmaCopy {
  uint64_t source_gpu,destination_gpu,destination_cpu;
  uint32_t source_map,destination_map,row_bytes,rows,source_pitch,block_height;
  std::string source_hash,before_hash,expected_hash;
  uint32_t destination_span; // includes untouched final GOB padding for audit
};
struct GuestGpuColorClear {
  uint64_t gpu_va,cpu_va;
  uint32_t map_id,format,kind,layout,width,height,span,rgba,channels,changed_pixels,sample_offset;
  std::array<uint32_t,4> rect;
  std::string before_hash,expected_hash;
};
struct GuestGpuDraw {
  uint64_t gpu_va,cpu_va;
  uint32_t map_id,span,width,height,layout,changed_bytes;
  uint64_t samples;
  bool precise;
  std::string before_hash,after_hash;
  // Hash da view canônica após TODOS os efeitos do lote, antes do commit.
  std::string canonical_final_hash{};
};
struct GuestGpuDepthWrite {
  uint64_t gpu_va,cpu_va;
  uint32_t map_id,span,width,height,layout,changed_pixels;
  std::string before_hash,after_hash,canonical_final_hash{};
  bool clear=false;
};
struct GuestGpuRectangle {
  uint64_t gpu_va;
  uint32_t map_id,width,height,format,layout,pixel,changed_pixels;
  bool zeta;
  std::string before_hash,after_hash;
};
struct GuestGpuCompletion {
  uint32_t fd=0,fence_id=0,fence_before=0,fence_after=0;
  uint32_t words=0,methods=0;
  uint32_t pipeline_delays=0;
  uint64_t pipeline_delay_payload=0;
  uint64_t inline_upload_bytes=0;
  std::string sha256;
  std::vector<GuestGpuEffect> effects;
  std::vector<MaxwellGrWrite> gr_writes;
  std::vector<GuestGpuDmaCopy> dma_copies;
  std::vector<GuestGpuColorClear> color_clears;
  std::vector<GuestGpuDraw> draws;
  std::vector<GuestGpuDepthWrite> depth_writes;
  std::vector<GuestGpuRectangle> rectangles;
  struct Blit {
    uint64_t source_va,destination_va;
    uint32_t width,height,changed_pixels;
    std::string before_hash,after_hash;
  };
  std::vector<Blit> blits;
  std::vector<uint64_t> uncompressed_surfaces;
  std::vector<CanonicalColorView> committed_color_views{};
  std::vector<CanonicalColorView> local_decompressions{}; // produtor anterior no mesmo journal
  std::vector<CanonicalColorView> historical_decompressions{};
  // Subconjunto ainda válido ao fim de TODOS os efeitos do lote.
  std::vector<CanonicalColorView> presentation_decompressions{};
  uint32_t nv_root=0;
  std::vector<std::pair<uint32_t,MaxwellZCullRegion>> zcull_invalidations;
  std::vector<MaxwellZCullStorage> virtual_zcull_stores;
  std::vector<MaxwellZCullStorage> virtual_zcull_loads;
  uint32_t virtual_zcull_invalidations=0,virtual_zcull_stats_resets=0;
  bool live_1y_candidate_used=false;
};
struct NvFenceSlot {uint32_t slot=0, fence=0, threshold=0;bool armed=false,signaled=false;};
struct ViColorCompletion {
  uint32_t fence_id=0,fence_before=0,fence_after=0;
  std::vector<GuestGpuColorClear> color_clears;
  std::vector<GuestGpuDraw> draws;
  std::vector<CanonicalColorView> presentation_decompressions;
};
struct NvDeviceRecord {
  NvDevice type=NvDevice::None;
  uint32_t big_page_size=0;
  std::vector<NvVaReservation> reservations{};
  std::vector<NvMapRecord> maps{};
  std::vector<NvVaMapping> mappings{};
  uint32_t address_space_fd=0,nvmap_fd=0;
  std::vector<uint64_t> gpfifo{};
  uint32_t allocation_flags=0,syncpoint_id=0,syncpoint_value=0;
  uint32_t object_class=0,timeout_ms=0,priority=0,timeslice_us=0;
  uint64_t object_id=0,user_data=0,zcull_va=0;
  MaxwellChannel maxwell{};
  uint64_t host_events=0,notify_epoch=0;
  std::vector<NvFenceSlot> fence_slots{};
  ViColorCompletion vi_color_completion{};
  bool error_notifier_enabled=false;
};
struct CopyrightFramebuffer {
  uint32_t width,height,transfer_handle;
  uint64_t transfer_size;
  bool visible=true;
  std::array<uint32_t,4> image_rect{};
  std::string image_sha256{};
  size_t changed_pixels=0;
};
struct GuestSession {
  uint32_t handle=0;
  SessionKind kind=SessionKind::ServiceManager;
  bool open=false,registered=false;
  uint64_t client_pid=0;
  bool remote_closed=false;
  uint16_t pointer_buffer_capacity=0;
  uint32_t domain_root_id=0,next_domain_id=2;
  std::vector<AppletDomainObject> domain_objects{};
  uint32_t domain_session_root_handle=0,ssl_interface_version=0;
  uint32_t nv_root_handle=0,nv_transfer=0;
  uint64_t nv_client_aruid=0;
  bool nv_firmware_margin_requested=false;
  uint64_t vi_display=0;
  std::optional<CopyrightFramebuffer> copyright_framebuffer{};
  uint64_t hid_aruid=0;
  std::shared_ptr<SharedMemoryBacking> hid_memory{};
  uint32_t hid_npad_revision=0,hid_npad_styles=0,hid_npad_ids=0;
  uint32_t hid_joy_hold=0;
  uint32_t hid_vibration_parent=0,hid_vibration_mask=0;
  bool hid_vibration_permitted=true,hid_vibration_override=false;
  uint64_t hid_vibration_discarded=0;
  std::array<NvDeviceRecord,16> nv_devices{};
  uint32_t nv_next_map=1;
  std::optional<PacedAudioOut> audio_out{};
  std::optional<AudioRendererBootstrap> audio_renderer{};
};
inline constexpr size_t kHidSharedMemorySize=0x40000;
// Sessões síncronas deste processo modelado; sem objetos kernel/threads host.
struct GuestStorageRead {
  uint64_t offset=0,address=0,size=0;
  std::string sha256;
};
struct SharedMemoryHandle {uint32_t handle;std::shared_ptr<const SharedMemoryBacking> object;};
enum class ViSlotState { Free, Dequeued, Queued, Acquired };
struct ViBufferReceipt {
  uint64_t sequence=0,cpu_va=0;
  uint32_t slot=0,nvmap=0,fence_id=0,fence_value=0,span=0;
  std::string sha256;
  uint64_t gpu_va=0;
  bool historical_decompression=false;
};
struct ViFrame {
  const ViBufferReceipt &source;
  uint32_t width,height,pitch,offset;
  std::span<const uint8_t> rgba;
};
using NativeFrameSink=void (*)(const ViFrame &);
struct OwnedViFrame {
  ViBufferReceipt source;
  uint32_t width,height,pitch,offset;
  std::vector<uint8_t> rgba;
};
using OwnedFrameSink=void (*)(OwnedViFrame &&);
struct ViBufferSlot {
  uint32_t nv_root=0,nvmap_id=0;
  ViSlotState state=ViSlotState::Free;
  ViBufferReceipt pending;
  std::array<uint8_t,0x16c> flattened{};
};
struct ViManagedLayer {
  uint64_t id=0,display=0,aruid=0;
  uint32_t binder_id=0,weak=0,strong=0;
  bool opened=false;
  uint32_t producer_api=0;
  std::array<ViBufferSlot,16> slots{};
};
struct AccountApplicationBinding {
  uint64_t owner,generation,pid,title;
  bool operator==(const AccountApplicationBinding &) const = default;
};
struct ProcessSessions;
// Read-only GMMU snapshot. Caller holds process_mutex; no writes or fence changes.
std::optional<NvnReportDestination> resolve_nvn_report(const ProcessSessions&,uint64_t);
bool read_nvn_gpu_code(const ProcessSessions&,uint64_t,std::span<uint8_t>);
struct ProcessSessions {
  uint64_t owner=0,generation=0,current_generation=0,modeled_pid=0;
  uint64_t next_gpu_object=1;
  std::optional<AccountApplicationBinding> account_application;
  std::optional<std::array<uint64_t,2>> launch_parameter_user;
  GuestStorageRead last_launch_parameter_read;
  std::string local_save_root; // Configuração privada do host; independente do RomFS.
  bool controller_headless_cancel=false,controller_cancel_consumed=false;
  bool controller_live_input=false,live_pad_connected=false;
  LivePadCursor live_pad_cursor{};
  std::optional<LivePadSample> live_pad_last_sample;
  std::shared_ptr<SharedMemoryBacking> live_pad_backing;
  uint64_t live_pad_last_buttons=0;
  uint64_t live_controller_pop_count=0;
  // Called only under process_mutex; returns true when applet readiness changed.
  bool update_live_pad(const std::optional<LivePadSample> &sample);
  bool audio_paced_null=false;
  uint32_t audio_device_volume=0x3f800000u; // dispositivo lógico do perfil diagnóstico
  GuestGpuCompletion last_gpu_completion;
  std::shared_ptr<const RomfsStorage> romfs;
  GuestStorageRead last_storage_read;
  uint64_t next_vi_layer=1;
  std::optional<ViManagedLayer> vi_layer;
  uint64_t vi_vsync_deadline_ns=0;
  ViBufferReceipt last_vi_queued,last_vi_consumed;
  NativeFrameSink frame_sink=nullptr;
  OwnedFrameSink owned_frame_sink=nullptr;
  bool live_1y_candidate=false; // Explicit diagnostic policy, not production default.
  bool gpu_single_pass=false; // Opt-in com guarda transacional dos chamadores KickoffPb.
  VulkanDrawOutput (*draw_executor)(const VulkanDrawInput &)=nullptr;
  void (*draw_resource_probe)(std::string_view,uint64_t,std::span<const uint8_t>)=nullptr;
  std::shared_ptr<const TimeSharedMemory> time_memory;
  std::vector<SharedMemoryHandle> shared_handles;
  std::shared_ptr<const SharedMemoryBacking> resolve_shared(uint64_t owner,uint32_t handle) const;
  uint32_t next_handle=0x30001,thread_handle=0,next_gpu_syncpoint=kFirstChannelSyncpoint;
  std::vector<GuestSession> sessions;
  const ProcessMetadata *metadata=nullptr;
  ModuleAddressSpace *address_space=nullptr;
  const ProcessLayout *layout=nullptr;
  GuestWriteView call_memory{};
  bool application_launch=false,modeled_active_launch=false;
  uint64_t application_title=0,application_aruid=0,next_application_resource_id=1;
  ApplicationFocus application_focus=ApplicationFocus::Uninitialized;
  uint64_t activation_epoch=0;
  bool foreground_rights_acquired=false;
  std::optional<std::array<uint8_t,3>> focus_handling;
  bool operation_mode_notifications=false,performance_mode_notifications=false;
  std::optional<bool> suspend_out_of_focus;
  uint32_t screenshot_permission=0; // Horizon: inherit/enable/disable, independent of host diagnostics.
  bool sleep_lock_acquired=false;
  bool gameplay_recording_requested=false; // Guest policy only; no video recording backend.
  std::deque<uint32_t> applet_messages;
  uint64_t nv_fence_epoch=0,nv_resource_epoch=0,nv_notify_epoch=0;
  uint64_t suspension_epoch=0,suspension_cleared_epoch=0,gpu_error_epoch=0,gpu_error_cleared_epoch=0;
  std::vector<AppletReadableEvent> applet_events{};
  GuestSession &resolve(uint64_t expected_owner,uint32_t handle);
  void close(uint64_t expected_owner,uint32_t handle);
  // Perfil de aplicação foreground, sem execução de applet de biblioteca simultânea.
  // Disponibilidade para solicitar lançamento não significa conclusão do applet.
  bool library_applet_launchable() const noexcept {
    return application_launch && modeled_active_launch && activation_epoch &&
           application_focus==ApplicationFocus::InFocus && foreground_rights_acquired && application_aruid;
  }
  bool event_signaled(uint64_t expected_owner,uint32_t handle) const;
  uint32_t reset_vi_vsync(uint64_t expected_owner,uint32_t handle);
  std::optional<AudioEventStatus> audio_event_status(uint64_t expected_owner,uint32_t handle) const;
  uint32_t reset_audio_event(uint64_t expected_owner,uint32_t handle);
  bool is_nv_fence_event(uint64_t expected_owner,uint32_t handle) const;
  uint32_t reset_nv_fence_event(uint64_t expected_owner,uint32_t handle);
};
// O chamador serializa a VA com o processo/threads.
void map_guest_shared(ProcessSessions &,uint64_t owner,uint32_t handle,uint64_t address,uint64_t size,uint32_t permission);
void unmap_guest_shared(ProcessSessions &,uint64_t owner,uint32_t handle,uint64_t address,uint64_t size);
// O chamador serializa com IPC. O modo virtual é exclusivo de ranges NVMap sem uso de dispositivo.
uint32_t set_nvmap_cache_mode(ProcessSessions &,uint64_t owner,const Context &,const Site &);
void apply_cache_mode_reply(Context &,const Site &,uint32_t result);
void bind_application_launch(ProcessSessions &,const ProcessLayout &);
// O chamador serializa a transição com IPC e o predicado da espera.
bool activate_application(ProcessSessions &,uint64_t owner,uint64_t generation,uint64_t title);
std::string checked_named_port(std::span<const uint8_t>);
uint32_t connect_sm(ProcessSessions &,const ProcessLayout &,const ModuleAddressSpace &,
                    const Context &,const Site &);
void apply_ipc_svc_reply(Context &,const Site &,uint32_t result,uint32_t handle=0);
} // namespace ns4::nce
namespace ns4::nce {
struct IpcMappedBuffer {uint64_t address=0,size=0;uint32_t mode=0;};
struct CmifRequest {
  uint16_t type=0;
  uint32_t command=0,token=0,domain_id=0;
  bool send_pid=false,domain_close=false;
  uint64_t wire_pid=0;
  uint32_t copied_process_handle=0;
  std::vector<uint32_t> copy_handles,move_handles,domain_input_objects;
  uint32_t buffer_descriptors=0;
  std::vector<IpcMappedBuffer> send_buffers,receive_buffers;
  std::vector<IpcMappedBuffer> pointer_inputs;
  uint32_t auto_receive_buffers=0;
  std::vector<uint8_t> arguments;
};
CmifRequest decode_cmif(std::span<const uint8_t>,uint32_t root_domain=0,bool children=false,
                        bool allow_mapped_buffers=false,bool allow_pointer_inputs=false,bool allow_domain_inputs=false);
// Publica somente depois de construir/validar resposta e próximo estado completos.
using StorageCommitGuard=std::function<bool(uint64_t,size_t,const std::function<void()> &)>;
struct HostRetryRange;
using StorageCommitRangesGuard=std::function<bool(std::span<const HostRetryRange>,const std::function<void()> &)>;
class HostAliasRendezvous;
struct GpuCommitRendezvous {
  HostAliasRendezvous &gate;
  uint32_t executor;
};
uint32_t transact_ipc(ProcessSessions &,uint64_t owner,uint32_t handle,std::span<uint8_t>,
                      std::unique_lock<std::mutex>* serial=nullptr,const StorageCommitGuard &storage_guard={},
                      const StorageCommitRangesGuard &ranges_guard={},std::optional<GpuCommitRendezvous> rendezvous={});
} // namespace ns4::nce
