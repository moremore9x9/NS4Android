// Contratos de domínio observados; respostas modeladas, sem AM/scheduler Nintendo.
#include "nce/ipc.hpp"
#include <functional>
#include <algorithm>
#include <iostream>
using namespace ns4::nce;
namespace {
unsigned checks=0;
void check(bool v){++checks;if(!v)throw std::runtime_error("contrato applet divergente");}
void reject(const std::string &code,const std::function<void()> &fn){try{fn();}catch(const Error &e){check(e.code==code);return;}throw std::runtime_error("recusa ausente:"+code);}
void put(std::span<uint8_t> b,size_t off,uint32_t v){for(unsigned i=0;i<4;++i)b[off+i]=uint8_t(v>>(i*8));}
uint32_t get(std::span<const uint8_t> b,size_t off){uint32_t v=0;for(unsigned i=0;i<4;++i)v|=uint32_t(b[off+i])<<(i*8);return v;}
std::array<uint8_t,256> proxy(){std::array<uint8_t,256>b{};put(b,0,6);put(b,4,0x8000000e);put(b,8,3);put(b,20,0xffff8001);put(b,32,0x180001);put(b,36,1);put(b,48,0x49434653);put(b,52,1);return b;}
}
int main(){
 ProcessMetadata meta;meta.program_id=0x01006cf00cf60000ull;
 ProcessLayout layout;layout.owner=7;layout.accounting.owner=7;layout.accounting.generation=layout.accounting.current_generation=1;layout.accounting.system_resource_kind=SystemResourceKind::SharedDefaultApplication;
 ProcessSessions p;p.owner=7;p.generation=p.current_generation=1;p.modeled_pid=4096;p.metadata=&meta;p.next_handle=0x30010;
 bind_application_launch(p,layout);check(p.application_title==meta.program_id && p.application_aruid==1 && p.application_aruid!=p.modeled_pid);
 reject("APPLET_LAUNCH",[&]{bind_application_launch(p,layout);});
 GuestSession s;s.handle=0x30005;s.kind=SessionKind::AppletOERoot;s.client_pid=4096;s.open=true;s.domain_root_id=1;p.sessions.push_back(s);
 auto req=proxy(),saved=req;auto next_handle=p.next_handle;
 check(transact_ipc(p,7,s.handle,req)==0);
 check(get(req,0)==0 && get(req,4)==11 && get(req,16)==1);
 check(get(req,20)==0 && get(req,24)==0 && get(req,28)==0);
 check(get(req,32)==0x4f434653 && get(req,36)==0 && get(req,40)==0 && get(req,44)==0);
 check(get(req,48)==2 && get(req,52)==0 && p.next_handle==next_handle);
 check(p.sessions.size()==1 && p.sessions[0].domain_objects.size()==1 && p.sessions[0].domain_objects[0].kind==AppletObjectKind::ApplicationProxy);
 // Getter observado usa o mesmo domínio, sem reservar outro handle.
 std::array<uint8_t,256> getter{};put(getter,0,6);put(getter,4,12);put(getter,16,0x100001);put(getter,20,2);put(getter,32,0x49434653);put(getter,36,1);put(getter,40,20);
 auto getter_request=getter;check(transact_ipc(p,7,s.handle,getter)==0 && get(getter,48)==3 && p.sessions[0].domain_objects[1].kind==AppletObjectKind::ApplicationFunctions);
 check(p.next_handle==next_handle && p.sessions.size()==1);
 auto language=getter_request;put(language,20,3);put(language,40,21);
 check(!transact_ipc(p,7,s.handle,language) && get(language,40)==0 &&
       get(language,48)==0x552d6e65 && get(language,52)==0x53);
 auto unknown=getter_request;put(unknown,40,999);auto unknown_before=unknown;reject("APPLET_UNSUPPORTED_GETTER",[&]{transact_ipc(p,7,s.handle,unknown);});check(unknown==unknown_before && p.sessions[0].next_domain_id==4);
 unknown=getter_request;put(unknown,20,3);put(unknown,40,999);reject("APPLET_UNSUPPORTED_OPERATION",[&]{transact_ipc(p,7,s.handle,unknown);});
 req=saved;reject("APPLET_PROXY_EXISTS",[&]{transact_ipc(p,7,s.handle,req);});
 // ARUID pertence à relação aplicação/processo; consulta não cria handle ou objeto.
 auto window=getter_request;put(window,40,2);check(transact_ipc(p,7,s.handle,window)==0 && get(window,48)==4);
 auto aruid=getter_request;put(aruid,20,4);put(aruid,40,1);auto aruid_request=aruid;
 check(transact_ipc(p,7,s.handle,aruid)==0 && get(aruid,16)==0 && get(aruid,4)==12 && get(aruid,48)==1 && get(aruid,52)==0);
 auto again=aruid_request;check(transact_ipc(p,7,s.handle,again)==0 && again==aruid && p.sessions[0].next_domain_id==5);
 // TLR100–1FF nunca pertence ao codec.
 std::array<uint8_t,512> tlr{};std::fill(tlr.begin()+256,tlr.end(),0xa5);std::copy(aruid_request.begin(),aruid_request.end(),tlr.begin());
 check(transact_ipc(p,7,s.handle,std::span<uint8_t>(tlr).first(256))==0);check(std::all_of(tlr.begin()+256,tlr.end(),[](uint8_t v){return v==0xa5;}));
 // Falha não publica bytes nem consome IDs.
 req=saved;put(req,64,1);auto before=req;reject("APPLET_OPEN_PROXY",[&]{transact_ipc(p,7,s.handle,req);});check(req==before && p.sessions[0].next_domain_id==5);
 req=saved;put(req,20,0x20001);reject("HIPC_COPY_HANDLE",[&]{transact_ipc(p,7,s.handle,req);});
 req=saved;p.current_generation=2;reject("IPC_OWNER_GENERATION",[&]{transact_ipc(p,7,s.handle,req);});p.current_generation=1;
 reject("IPC_OWNER_GENERATION",[&]{transact_ipc(p,8,s.handle,req);});
 req=saved;put(req,36,31);reject("APPLET_DOMAIN_OBJECT",[&]{transact_ipc(p,7,s.handle,req);});
 req=saved;p.sessions[0].client_pid=9;reject("IPC_PROCESS_COPY_OWNER",[&]{transact_ipc(p,7,s.handle,req);});p.sessions[0].client_pid=4096;
 auto full=p;full.sessions[0].domain_objects.clear();full.sessions[0].next_domain_id=UINT32_MAX;req=saved;reject("APPLET_DOMAIN_LIMIT",[&]{transact_ipc(full,7,s.handle,req);});check(req==saved);
 auto collision=p;collision.sessions[0].domain_objects.clear();collision.sessions[0].domain_objects.push_back({2,1,AppletObjectKind::CommonStateGetter,true});collision.sessions[0].next_domain_id=2;req=saved;reject("APPLET_DOMAIN_LIMIT",[&]{transact_ipc(collision,7,s.handle,req);});
 // IDs pertencem à sessão; não atravessam domínio com o mesmo tipo de serviço.
 auto other=s;other.handle=0x300f0;p.sessions.push_back(other);
 req=saved;put(req,8,1);put(req,4,0x8000000c);put(req,32,0x100001);put(req,36,2);
 reject("APPLET_DOMAIN_OBJECT",[&]{transact_ipc(p,7,other.handle,req);});
 // Eventos reais da sequência: copy handle, sem objeto de domínio e sem sinal inicial.
 auto self=getter_request;put(self,40,1);check(transact_ipc(p,7,s.handle,self)==0);auto self_id=get(self,48);
 auto notify=getter_request;put(notify,4,13);put(notify,16,0x110001);
 put(notify,20,self_id);put(notify,40,11);put(notify,48,1);
 auto invalid_notify=notify;put(invalid_notify,48,2);
 reject("APPLET_UNSUPPORTED_OPERATION",[&]{transact_ipc(p,7,s.handle,invalid_notify);});
 check(!p.operation_mode_notifications);
 check(!transact_ipc(p,7,s.handle,notify) && p.operation_mode_notifications && !p.performance_mode_notifications);
 auto event_request=getter_request;put(event_request,20,self_id);put(event_request,40,91);auto event=event_request;
 check(transact_ipc(p,7,s.handle,event)==0 && get(event,4)==0x80000008 && get(event,8)==2 && get(event,16)==0 && get(event,32)==0x4f434653);
 auto event_handle=get(event,12);check(!p.event_signaled(7,event_handle));reject("IPC_SESSION_HANDLE",[&]{p.resolve(7,event_handle);});
 auto second_event=event_request;check(transact_ipc(p,7,s.handle,second_event)==0);auto alias=get(second_event,12);check(alias!=event_handle);
 // Produtor sintético só neste teste: referências compartilham a mesma condição.
 p.suspension_epoch=1;check(p.event_signaled(7,event_handle) && p.event_signaled(7,alias));p.suspension_cleared_epoch=1;check(!p.event_signaled(7,alias));
 auto gpu=getter_request;put(gpu,20,3);put(gpu,40,130);check(transact_ipc(p,7,s.handle,gpu)==0 && !p.event_signaled(7,get(gpu,12)));
 // GetEventHandle do CommonStateGetter: fila vazia não produz sinal nem objeto de domínio.
 auto common=getter_request;put(common,40,0);check(!transact_ipc(p,7,s.handle,common));auto common_id=get(common,48);
 auto common_event=getter_request;put(common_event,20,common_id);put(common_event,40,0);
 check(!transact_ipc(p,7,s.handle,common_event));auto common_handle=get(common_event,12);
 check(!p.event_signaled(7,common_handle) && get(common_event,8)==2 && get(common_event,16)==0);
 auto receive=common_event;put(receive,0,6);put(receive,4,12);put(receive,16,0x100001);
 put(receive,20,common_id);put(receive,32,0x49434653);put(receive,36,1);put(receive,40,1);
 auto packet=receive;
 check(!transact_ipc(p,7,s.handle,packet) && get(packet,40)==0x680 && get(packet,4)==10);
 reject("APPLET_ACTIVATION",[&]{activate_application(p,7,2,meta.program_id);});
 check(activate_application(p,7,1,meta.program_id) && !activate_application(p,7,1,meta.program_id));
 check(p.application_focus==ApplicationFocus::InFocus && p.activation_epoch==1 && p.applet_messages.size()==1);
 check(p.event_signaled(7,common_handle) && !p.event_signaled(7,get(gpu,12)));
 auto copied=receive;put(copied,40,0);
 check(!transact_ipc(p,7,s.handle,copied));
 auto shared=get(copied,12);p.close(7,common_handle);check(p.event_signaled(7,shared));
 p.applet_messages.push_back(30); // Segunda mensagem somente no fixture.
 packet=receive;reject("HIPC_BUFFER_SIZE",[&]{transact_ipc(p,7,s.handle,std::span(packet).first(255));});
 check(packet==receive && p.applet_messages.size()==2);
 check(!transact_ipc(p,7,s.handle,packet) && get(packet,40)==0 && get(packet,48)==15 && p.event_signaled(7,shared));
 packet=receive;
 check(!transact_ipc(p,7,s.handle,packet) && get(packet,48)==30 && !p.event_signaled(7,shared));
 packet=receive;put(packet,40,9);
 check(!transact_ipc(p,7,s.handle,packet) && get(packet,48)==1);
 packet=receive;put(packet,40,5);
 check(!transact_ipc(p,7,s.handle,packet) && get(packet,40)==0 && get(packet,48)==0);
 packet=receive;put(packet,40,6);
 check(!transact_ipc(p,7,s.handle,packet) && get(packet,40)==0 && get(packet,48)==0);
 auto exhausted=p;while(exhausted.applet_events.size()<32)exhausted.applet_events.push_back({0x40000u+uint32_t(exhausted.applet_events.size()),true,AppletEventKind::GpuErrorDetected});
 auto failed_event=event_request;reject("APPLET_EVENT_LIMIT",[&]{transact_ipc(exhausted,7,s.handle,failed_event);});check(failed_event==event_request && exhausted.next_handle==p.next_handle);
 p.close(7,event_handle);reject("IPC_EVENT_HANDLE",[&]{p.event_signaled(7,event_handle);});check(p.resolve(7,s.handle).open && p.event_signaled(7,alias)==false);
 p.close(7,s.handle);check(p.sessions[0].domain_objects.empty());reject("IPC_SESSION_HANDLE",[&]{p.resolve(7,s.handle);});
 // Capability CoreMask: dado do NPDM, sem afinidade Android.
 meta.sha256="synthetic-capability";meta.kernel_capabilities={0x020073b7};bind_process_core_capability(layout,meta);check(process_core_mask(layout,7)==7);
 auto bad_layout=layout;bad_layout.accounting.current_generation=2;reject("CORE_CAPABILITY_GENERATION",[&]{process_core_mask(bad_layout,7);});
 bad_layout=layout;bad_layout.core_priority_capability=0xff0073b7;reject("CORE_CAPABILITY",[&]{process_core_mask(bad_layout,7);});
 auto duplicate_layout=layout;duplicate_layout.core_priority_capability=0;meta.kernel_capabilities.push_back(0x020073b7);reject("CORE_CAPABILITY_DUPLICATE",[&]{bind_process_core_capability(duplicate_layout,meta);});
 ProcessSessions recreated;recreated.owner=7;recreated.generation=recreated.current_generation=2;recreated.modeled_pid=4096;recreated.metadata=&meta;layout.accounting.generation=layout.accounting.current_generation=2;layout.core_priority_capability=0;layout.capability_generation=0;bind_application_launch(recreated,layout);check(recreated.sessions.empty());
 std::cout<<"{\"status\":\"PASS\",\"checks\":"<<checks<<"}\n";
}
