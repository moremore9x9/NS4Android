// Contrato controlado: não representa processo criado pelo kernel Nintendo.
#include "nce/process_layout.hpp"
#include "nce/ipc.hpp"
#include <cstring>
#include <functional>
#include <iostream>
using namespace ns4::nce;
namespace {
unsigned checks=0;
void check(bool value){++checks;if(!value)throw std::runtime_error("contrato resource divergente");}
void reject(const std::string &code,const std::function<void()> &fn){try{fn();}catch(const Error &e){check(e.code==code);return;}throw std::runtime_error("recusa ausente: "+code);}
}
int main(){
  Module module;module.name="sdk";module.image_end=0x4000;
  for(size_t i=0;i<3;++i){module.segments[i].offset=i*4096;module.segments[i].bytes.resize(4096);}
  LayoutOptions options;auto plan=plan_layout({module},options,4096);
  ProcessMetadata meta;meta.flags=1;meta.address_bits=39;meta.address_space_type=3;
  meta.program_id=0x01006cf00cf60000ull;meta.sha256="synthetic-verified-metadata";
  meta.system_resource_size=0x2000000;meta.stack_size=0xa00000;meta.priority=44;
  auto layout=fixture_process_layout(7,options.guest_base,meta,plan);
  layout.accounting={7,1,1,0,0x59a1000,0,0x80000000-0x59a1000,0x200000000,0,0,true};
  auto historical=layout.accounting;
  ProcessEntropy entropy;entropy.owner=7;entropy.initialized=true;
  Context c{};c.pc=0x1000;c.x[1]=0x15;c.x[2]=0xffff8001;c.x[18]=0;c.set_nzcv(0xa0000000);
  Site site{SiteKind::Svc,c.pc,0x29,0,0xd4000521,{}};
  check(process_getinfo(entropy,layout,7,c,site).value==0x80000000);
  c.x[1]=0x16;check(process_getinfo(entropy,layout,7,c,site).value==0x59a1000);
  c.x[1]=0x10;reject("PROCESS_SELECTOR",[&]{process_getinfo(entropy,layout,7,c,site);});
  bind_shared_application_resource(layout.accounting,7,meta);
  check(layout.accounting.npdm_system_resource_size==0x2000000 && layout.accounting.creation_system_resource_pages==0);
  check(system_resource_capacity(layout.accounting,7)==0);
  auto before=non_system_memory(historical,7),after=non_system_memory(layout.accounting,7);
  check(before.used==after.used && before.total==after.total);
  check(historical.system_resource_kind==SystemResourceKind::Unspecified && !historical.modeled_shared_creation);
  auto untouched=c;auto reply=process_getinfo(entropy,layout,7,c,site);
  check(!memcmp(&untouched,&c,sizeof(c)) && reply.result==0 && reply.value==0);
  apply_entropy_reply(c,site,reply);verify_entropy_resume(untouched,c,site,reply);
  check(c.pc==0x1004 && c.x[0]==0 && c.x[1]==0 && c.x[18]==0 && c.nzcv()==untouched.nzcv());
  c=untouched;c.x[2]=0xffff8000;reject("PROCESS_HANDLE",[&]{process_getinfo(entropy,layout,7,c,site);});
  c=untouched;c.x[3]=1;reject("PROCESS_SUBTYPE",[&]{process_getinfo(entropy,layout,7,c,site);});
  c=untouched;reject("PROCESS_OWNER",[&]{process_getinfo(entropy,layout,8,c,site);});
  auto bad=layout.accounting;bad.current_generation++;reject("ACCOUNTING_OWNER_GENERATION",[&]{system_resource_capacity(bad,7);});
  reject("ACCOUNTING_OWNER_GENERATION",[&]{system_resource_capacity(layout.accounting,8);});
  bad=layout.accounting;bad.creation_system_resource_pages=1;reject("SYSTEM_RESOURCE_KIND",[&]{system_resource_capacity(bad,7);});
  bad=layout.accounting;bad.system_resource_kind=SystemResourceKind::DedicatedSecure;reject("SYSTEM_RESOURCE_KIND",[&]{system_resource_capacity(bad,7);});
  bad=layout.accounting;bad.secure=1;reject("SYSTEM_RESOURCE_RESERVATION",[&]{system_resource_capacity(bad,7);});
  bad=layout.accounting;bad.normal=UINT64_MAX;reject("ACCOUNTING_OVERFLOW",[&]{system_resource_capacity(bad,7);});
  reject("SYSTEM_RESOURCE_REBIND",[&]{bind_shared_application_resource(layout.accounting,7,meta);});
  auto wrong=meta;wrong.address_bits=36;bad=historical;reject("SYSTEM_RESOURCE_METADATA",[&]{bind_shared_application_resource(bad,7,wrong);});
  // Somente aquisições e controle realmente observados após GetInfo10.
  auto put=[](auto &b,size_t off,uint32_t v){for(unsigned i=0;i<4;++i)b[off+i]=uint8_t(v>>(i*8));};
  auto get=[](const auto &b,size_t off){uint32_t v=0;for(unsigned i=0;i<4;++i)v|=uint32_t(b[off+i])<<(i*8);return v;};
  auto request=[&](const std::string &name){std::array<uint8_t,256> b{};put(b,0,6);put(b,4,10);put(b,16,0x49434653);put(b,20,1);put(b,24,1);std::copy(name.begin(),name.end(),b.begin()+32);return b;};
  meta.service_access={{"apm",false},{"appletOE",false}};meta.service_restrictions=meta.service_access;
  ProcessSessions sessions;sessions.owner=7;sessions.generation=sessions.current_generation=1;sessions.modeled_pid=4096;sessions.metadata=&meta;sessions.next_handle=0x30002;
  sessions.sessions.push_back({0x30001,SessionKind::ServiceManager,true,true,4096});
  auto apm=request("apm");check(transact_ipc(sessions,7,0x30001,apm)==0 && sessions.resolve(7,0x30002).kind==SessionKind::ApmManager);
  auto applet=request("appletOE");check(transact_ipc(sessions,7,0x30001,applet)==0 && sessions.resolve(7,0x30003).kind==SessionKind::AppletOERoot);
  auto control=[&](){std::array<uint8_t,256> b{};put(b,0,7);put(b,4,8);put(b,16,0x49434653);put(b,20,1);put(b,24,3);return b;};
  auto query=control();check(transact_ipc(sessions,7,0x30003,query)==0 && get(query,4)==7 && get(query,16)==0x4f434653 && get(query,32)==0);
  query=control();auto saved=query;sessions.resolve(7,0x30003).pointer_buffer_capacity=512;
  reject("IPC_CONTROL_UNSUPPORTED",[&]{transact_ipc(sessions,7,0x30003,query);});check(query==saved);
  sessions.resolve(7,0x30003).pointer_buffer_capacity=0;
  reject("IPC_CONTROL_UNSUPPORTED",[&]{transact_ipc(sessions,7,0x30001,query);});
  query=control();put(query,24,0);check(transact_ipc(sessions,7,0x30003,query)==0 && get(query,32)==1 && sessions.resolve(7,0x30003).domain_root_id==1);
  query=control();put(query,24,0);reject("IPC_CONTROL_UNSUPPORTED",[&]{transact_ipc(sessions,7,0x30003,query);});
  std::array<uint8_t,256> domain{};put(domain,0,6);put(domain,4,14);put(domain,16,(24u<<16)|1);put(domain,20,1);put(domain,32,0x49434653);put(domain,36,1);
  check(decode_cmif(domain,1).domain_id==1 && decode_cmif(domain,1).arguments.size()==8);
  reject("IPC_UNSUPPORTED_SERVICE",[&]{transact_ipc(sessions,7,0x30003,domain);});
  auto wrong_domain=domain;put(wrong_domain,20,2);reject("CMIF_DOMAIN_HEADER",[&]{decode_cmif(wrong_domain,1);});
  wrong_domain=domain;put(wrong_domain,16,(16u<<16)|1);reject("CMIF_DOMAIN_SIZE",[&]{decode_cmif(wrong_domain,1);});
  auto copied=request("appletOE");put(copied,4,0x8000000a);put(copied,8,3);
  reject("HIPC_COPY_HANDLE",[&]{transact_ipc(sessions,7,0x30003,copied);});
  std::array<uint8_t,256> proxy{};put(proxy,0,6);put(proxy,4,0x8000000e);put(proxy,8,3);put(proxy,20,0xffff8001);put(proxy,32,(24u<<16)|1);put(proxy,36,1);put(proxy,48,0x49434653);put(proxy,52,1);
  check(decode_cmif(proxy,1).copied_process_handle==0xffff8001 && decode_cmif(proxy,1).command==0);
  auto original_proxy=proxy;reject("IPC_UNSUPPORTED_SERVICE",[&]{transact_ipc(sessions,7,0x30003,proxy);});check(proxy==original_proxy);
  put(proxy,20,0x20001);reject("HIPC_COPY_HANDLE",[&]{decode_cmif(proxy,1);});
  std::cout<<"{\"status\":\"PASS\",\"checks\":"<<checks<<"}\n";
}
