#include "nce/maxwell_depth.hpp"
// Exercício isolado do backend; nenhuma página proprietária é usada.
#include "nce/ipc.hpp"
#include "nce/host_retry_boundary.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <iostream>
#include <source_location>
#include <sstream>
#include <tuple>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
using namespace ns4::nce;
namespace {
unsigned checks=0;
void check(bool yes,std::source_location location=std::source_location::current()){ ++checks;if(!yes)throw std::runtime_error("contrato alias divergente check="+std::to_string(checks)+" linha="+std::to_string(location.line()));}
void reject(const std::string &code,const std::function<void()> &fn){try{fn();}catch(const Error&e){if(e.code!=code)throw std::runtime_error("esperado="+code+" recebido="+e.code);check(true);return;}throw std::runtime_error("recusa ausente:"+code);}
struct FixtureRomfs : RomfsStorage {
  mutable std::function<void()> during_read;
  bool readable=true;
  uint64_t title()const override{return 0x01006cf00cf60000;}
  uint64_t size()const override{return 0x100000010;}
  bool read(uint64_t offset,std::span<uint8_t> bytes)const override {
    if(during_read)during_read();
    for(size_t i=0;i<bytes.size();++i)bytes[i]=uint8_t(offset+i);
    return readable;
  }
};
void word_at(std::span<uint8_t> packet,size_t offset,uint32_t value) {
  std::memcpy(packet.data()+offset,&value,4);
}
uint32_t read_word(std::span<const uint8_t> packet,size_t offset) {
  uint32_t value;
  std::memcpy(&value,packet.data()+offset,4);
  return value;
}
std::array<uint8_t,256> storage_request(unsigned command,unsigned object,
                                        uint64_t address=0,uint32_t length=0) {
  std::array<uint8_t,256> packet{};
  const bool read=command==0;
  const size_t start=read?32:16;
  word_at(packet,0,read?0x01000006:6);
  word_at(packet,4,read?16:12);
  if(read) {
    word_at(packet,8,length);
    word_at(packet,12,uint32_t(address));
    word_at(packet,16,(uint32_t(address>>32)&15)<<28 | uint32_t(address>>36)<<2 | 1);
    word_at(packet,start+32,0xfe);
    word_at(packet,start+40,length);
  }
  word_at(packet,start,read?0x00200001:0x00100001);
  word_at(packet,start+4,object);
  word_at(packet,start+16,0x49434653);
  word_at(packet,start+20,1);
  word_at(packet,start+24,command);
  return packet;
}
void fault(uint64_t address,bool write) {
 auto child=fork();check(child>=0);
 if(!child){rlimit limit{0,0};setrlimit(RLIMIT_CORE,&limit);signal(SIGSEGV,SIG_DFL);signal(SIGBUS,SIG_DFL);if(write)*reinterpret_cast<volatile uint8_t*>(address)=9;else(void)*reinterpret_cast<volatile uint8_t*>(address);_exit(0);}
 int status=0;check(waitpid(child,&status,0)==child);check(WIFSIGNALED(status) && (WTERMSIG(status)==SIGSEGV || WTERMSIG(status)==SIGBUS));
}
}
int main() {
 Module m;m.name="sdk";m.image_end=m.header_zero_fill_end=0x6000;m.header_zero_fill_begin=0x3000;
 for(unsigned i=0;i<3;++i){m.segments[i].offset=i*4096;m.segments[i].permissions=i==0?5:i==1?1:3;m.segments[i].bytes.resize(4096);for(size_t j=0;j<4096;++j)m.segments[i].bytes[j]=uint8_t(j*13+i+1);}
 LayoutOptions options;options.guest_base=0x5000000000;ModuleAddressSpace space({m},options);
 if(!space.map_all()) {
   bool collision=false;for(const auto&r:space.results()){std::cerr<<r.error_code<<' '<<r.diagnostic<<'\n';collision=collision || r.diagnostic.find("errno=17")!=std::string::npos;}
   if(collision){std::cout<<"{\"status\":\"FIXTURE_COLLISION\",\"guest_execution\":false}\n";return 77;}
   return 1;
 }
 ProcessMetadata meta;meta.address_bits=39;meta.address_space_type=3;
 auto call_address=options.guest_base+0x2f0000000;
 struct CallMemory {void *base=nullptr;~CallMemory(){if(base)munmap(base,3*4096);}} call;
 call.base=mmap(reinterpret_cast<void*>(call_address),3*4096,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
 check(call.base==reinterpret_cast<void*>(call_address));check(!mprotect(static_cast<uint8_t*>(call.base)+4096,4096,PROT_READ|PROT_WRITE));
 auto l=fixture_process_layout(7,options.guest_base,meta,space.plan(),{{"call",call_address,call_address+3*4096}});
 l.memory_regions.push_back({7,call_address+4096,4096,4,0,3,0,0,true});bind_module_query_view(l,space);
 {
   ProcessSessions time;
   time.owner=l.owner;time.generation=time.current_generation=space.generation();
   time.layout=&l;time.address_space=&space;
   auto object=TimeSharedMemory::create(l.owner,space.generation());
   time.shared_handles={{0x31000,object->backing},{0x31001,object->backing}};
   const uint64_t shared=0x2000000000;
   const auto before=query_process_memory(l,l.owner,shared);
   check(!before.type);
   reject("SHARED_RANGE",[&]{map_guest_shared(time,l.owner,0x31000,shared+1,4096,1);});
   reject("SHARED_RANGE",[&]{map_guest_shared(time,l.owner,0x31000,shared,8192,1);});
   reject("SHARED_RANGE",[&]{map_guest_shared(time,l.owner,0x31000,shared,4096,3);});
   reject("SHARED_RESERVED",[&]{map_guest_shared(time,l.owner,0x31000,call_address,4096,1);});
   auto *sentinel=mmap(reinterpret_cast<void*>(shared),4096,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
   check(sentinel==reinterpret_cast<void*>(shared));
   reject("SHARED_HOST_VMA",[&]{map_guest_shared(time,l.owner,0x31000,shared,4096,1);});
   check(space.shared_mappings().empty() && alias_host_permissions(shared)=="---p");
   check(!munmap(sentinel,4096));
   map_guest_shared(time,l.owner,0x31000,shared,4096,1);
   map_guest_shared(time,l.owner,0x31001,shared+8192,4096,1);
   const auto region=query_process_memory(l,l.owner,shared);
   check(region.type==6 && region.permission==1 && region.attribute==0 && region.size==4096 &&
         alias_host_permissions(shared)=="r--s");
   check(!query_process_memory(l,l.owner,shared+4096).type);
   check(!memcmp(space.resolve(shared,4096),space.resolve(shared+8192,4096),4096));
   fault(shared,true);
   reject("SHARED_NOT_FREE",[&]{map_guest_shared(time,l.owner,0x31000,shared,4096,1);});
   time.close(l.owner,0x31000);
   check(!memcmp(space.resolve(shared,4096),&object->page,4096));
   unmap_guest_shared(time,l.owner,0x31001,shared,4096);
   reject("SHARED_UNMAP",[&]{unmap_guest_shared(time,l.owner,0x31001,shared,4096);});
   check(query_process_memory(l,l.owner,shared).type==before.type);
   unmap_guest_shared(time,l.owner,0x31001,shared+8192,4096);
   auto hid=SharedMemoryBacking::create(l.owner,space.generation(),kHidSharedMemorySize,"ns4-hid-fixture");
   time.shared_handles={{0x31002,hid},{0x31003,hid}};
   reject("SHARED_RANGE",[&]{map_guest_shared(time,l.owner,0x31002,shared,4096,1);});
   map_guest_shared(time,l.owner,0x31002,shared,kHidSharedMemorySize,1);
   const auto hid_region=query_process_memory(l,l.owner,shared+0x9a00);
   check(hid_region.type==6 && hid_region.permission==1 && hid_region.size==kHidSharedMemorySize);
   auto *tail=static_cast<const uint8_t *>(space.resolve(shared+kHidSharedMemorySize-1,1));
   check(!*tail && alias_host_permissions(shared)=="r--s");
   hid->producer().back()=0x6b;
   time.close(l.owner,0x31002);
   check(*tail==0x6b);
   fault(shared+kHidSharedMemorySize-1,true);
   unmap_guest_shared(time,l.owner,0x31003,shared,kHidSharedMemorySize);
   check(!query_process_memory(l,l.owner,shared).type);
 }
 auto src=space.plan()[0].guest_base+0x2000,dst=l.stack_start+0x100000;
 auto before=query_process_memory(l,7,src),free=query_process_memory(l,7,dst);auto neighbor=static_cast<const uint8_t*>(space.resolve(src+4096,4096));
 std::array<uint8_t,4096> initial{},neighbor_before{};std::memcpy(initial.data(),space.resolve(src,4096),4096);std::memcpy(neighbor_before.data(),neighbor,4096);
 check(space.set_cpu_cache_mode(space.generation(),src-4096,4096,true)==0xd401);
 check(!space.set_cpu_cache_mode(space.generation(),src,4096,true));
 const auto uncached_module=query_process_memory(l,7,src);
 check(uncached_module.type==4 && uncached_module.permission==3 &&
       uncached_module.attribute==kModeledUncachedCpuOnly && query_process_memory(l,7,src+4096).attribute==0);
 reject("ALIAS_SOURCE_STATE",[&]{map_process_stack(l,space,7,dst,src,4096,true);});
 check(!space.set_cpu_cache_mode(space.generation(),src,4096,false) &&
       query_process_memory(l,7,src).attribute==0 && !memcmp(space.resolve(src,4096),initial.data(),4096));
 reject("ALIAS_ALIGNMENT_SIZE",[&]{map_process_stack(l,space,7,dst+1,src,4096,true);});
 reject("ALIAS_ALIGNMENT_SIZE",[&]{map_process_stack(l,space,7,dst,src,8193,true);});
 reject("ALIAS_RANGE",[&]{map_process_stack(l,space,7,dst,1ull<<39,4096,true);});
 reject("ALIAS_OVERLAP",[&]{map_process_stack(l,space,7,src,src,4096,true);});
 reject("PROCESS_OWNER",[&]{map_process_stack(l,space,8,dst,src,4096,true);});
 reject("ALIAS_STACK_REGION",[&]{map_process_stack(l,space,7,l.stack_start-4096,src,4096,true);});
 reject("ALIAS_SOURCE_STATE",[&]{map_process_stack(l,space,7,dst,src-4096,4096,true);});
 auto incapable=l;for(auto &r:incapable.query_intervals)if(src>=r.base && src-r.base<r.size)r.can_alias=false;
 reject("ALIAS_SOURCE_STATE",[&]{map_process_stack(incapable,space,7,dst,src,4096,true);});
 reject("ALIAS_CONCURRENCY",[&]{map_process_stack(l,space,7,dst,src,4096,false);});
 auto stale=l;++stale.query_current_generation;reject("QUERY_STALE_GENERATION",[&]{map_process_stack(stale,space,7,dst,src,4096,true);});
 reject("ALIAS_IMAGE_COLLISION",[&]{space.map_stack_exclusive(7,space.generation(),space.plan()[0].pool_begin,src,4096,true);});
 void *foreign=mmap(reinterpret_cast<void*>(dst),4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);check(foreign==reinterpret_cast<void*>(dst));*static_cast<uint8_t*>(foreign)=0xca;
 reject("ALIAS_HOST_ADMISSION",[&]{map_process_stack(l,space,7,dst,src,4096,true);});check(*static_cast<uint8_t*>(foreign)==0xca && space.stack_aliases().empty());check(!munmap(foreign,4096));
 reject("ALIAS_INJECTED_FAILURE",[&]{map_process_stack(l,space,7,dst,src,4096,true,AliasFault::AfterSourceLock);});
 check(space.stack_aliases().empty() && !memcmp(space.resolve(src,4096),initial.data(),4096));check(query_process_memory(l,7,dst).type==0);
 check(!mprotect(reinterpret_cast<void*>(src),4096,PROT_READ));reject("ALIAS_HOST_SOURCE_STATE",[&]{map_process_stack(l,space,7,dst,src,4096,true);});check(!mprotect(reinterpret_cast<void*>(src),4096,PROT_READ|PROT_WRITE));
 map_process_stack(l,space,7,dst,src,4096,true);
 auto source=query_process_memory(l,7,src),destination=query_process_memory(l,7,dst);
 check(source.type==4 && !source.permission && source.attribute==1 && source.base==src && source.size==4096);
 check(destination.type==11 && destination.permission==3 && !destination.attribute && destination.base==dst && destination.size==4096);
 check(query_process_memory(l,7,src-1).permission==1 && query_process_memory(l,7,src+4096).permission==3);
 check(query_process_memory(l,7,dst-1).base+query_process_memory(l,7,dst-1).size==dst && query_process_memory(l,7,dst+4096).base==dst+4096);
 check(!memcmp(space.resolve(dst,4096),initial.data(),4096));
 reject("ALIAS_SOURCE_LOCKED",[&]{space.resolve(src,1);});fault(src,false);fault(src,true);
 reject("ALIAS_SOURCE_STATE",[&]{map_process_stack(l,space,7,dst+4096,src,4096,true);});
 reject("ALIAS_DEST_STATE",[&]{map_process_stack(l,space,7,dst,src+4096,4096,true);});
 reject("ALIAS_UNMAP_STATE",[&]{unmap_process_stack(l,space,7,dst+4096,src,4096,true);});
 check(alias_host_permissions(src)=="---p" && alias_host_permissions(dst)=="rw-p");
 // Mesmo serializer/SVC provider, inclusive Padding/PageInfo, com estados dinâmicos.
 auto info_address=call_address+4096;auto info_bytes=static_cast<uint8_t*>(call.base)+4096;
 GuestWriteView view{7,info_address,std::span<uint8_t>(info_bytes,4096)};Context query{};query.pc=0x2000;query.x[0]=info_address;query.x[2]=dst;
 Site query_site{SiteKind::Svc,query.pc,6,0,0xd40000c1,{}};auto reply=prepare_query_memory(l,7,view,query,query_site);commit_query_memory(l,7,reply,view);
 check(info_bytes[16]==11 && info_bytes[20]==0 && info_bytes[24]==3 && info_bytes[36]==0);query.x[2]=src;reply=prepare_query_memory(l,7,view,query,query_site);check(reply.memory_info[16]==4 && reply.memory_info[20]==1 && reply.memory_info[24]==0 && reply.page_info==0);
 auto target=const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(dst,4096)));target[0]=0x77;target[4095]=0x88;
 // O worker recebe MemoryInfo na pilha mapeada dinamicamente.
 std::array<uint8_t,40> saved_query_bytes{};
 memcpy(saved_query_bytes.data(),target+128,saved_query_bytes.size());
 auto stack_query=query;
 GuestWriteView stack_view{7,dst,{target,4096}};stack_query.x[0]=dst+128;
 auto stack_reply=prepare_query_memory(l,7,stack_view,stack_query,query_site);
 commit_query_memory(l,7,stack_reply,stack_view);
 check(!memcmp(target+128,stack_reply.memory_info.data(),saved_query_bytes.size()));
 memcpy(target+128,saved_query_bytes.data(),saved_query_bytes.size());
 GuestWriteView locked_view{7,src,{target,4096}};stack_query.x[0]=src+128;
 reject("QUERY_DESTINATION",[&]{prepare_query_memory(l,7,locked_view,stack_query,query_site);});
 check(!memcmp(space.resolve(src+4096,4096),neighbor_before.data(),4096));
 // Dois registros independentes, e coalescing público de destinos adjacentes.
 map_process_stack(l,space,7,dst+4096,src+4096,4096,true);check(query_process_memory(l,7,dst).size==8192);
 reject("ALIAS_PAIR",[&]{unmap_process_stack(l,space,7,dst,src+4096,4096,true);});
 unmap_process_stack(l,space,7,dst+4096,src+4096,4096,true);check(query_process_memory(l,7,dst).size==4096);
 reject("ALIAS_INJECTED_FAILURE",[&]{space.unmap_stack_exclusive(7,space.generation(),dst,src,4096,true,AliasFault::BeforeUnmapRelease);});
 check(alias_host_permissions(src)=="---p" && query_process_memory(l,7,dst).type==11 && target[0]==0x77);
 unmap_process_stack(l,space,7,dst,src,4096,true);initial[0]=0x77;initial[4095]=0x88;
 check(!memcmp(space.resolve(src,4096),initial.data(),4096));check(space.stack_aliases().empty());
 check(query_process_memory(l,7,src).base==before.base && query_process_memory(l,7,src).size==before.size);
 check(query_process_memory(l,7,dst).base==free.base && query_process_memory(l,7,dst).size==free.size);
 check(!memcmp(space.resolve(src+4096,4096),neighbor_before.data(),4096));
 reject("ALIAS_UNMAP_STATE",[&]{unmap_process_stack(l,space,7,dst,src,4096,true);});
 constexpr uint64_t range=0x4000;
 auto multipage=const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(src,4096)));
 for(auto offset:{0u,4096u,8192u,12288u}) multipage[offset]=uint8_t(0x80+offset/4096);
 reject("ALIAS_CONCURRENCY",[&]{map_process_stack(l,space,7,dst,src,range,false);});
 reject("ALIAS_INJECTED_FAILURE",[&]{map_process_stack(l,space,7,dst,src,range,true,AliasFault::AfterSourceLock);});
 check(space.stack_aliases().empty() && multipage[12288]==0x83);
 map_process_stack(l,space,7,dst,src,range,true);
 auto *borrowed=const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(dst,range)));
 for(auto offset:{0u,4096u,8192u,12288u}) {
   check(borrowed[offset]==0x80+offset/4096);
   check(query_process_memory(l,7,src+offset).permission==0 && alias_host_permissions(src+offset)=="---p");
   fault(src+offset,true);fault(src+offset,false);
   borrowed[offset]=uint8_t(0x90+offset/4096);
 }
 reject("ALIAS_PAIR",[&]{unmap_process_stack(l,space,7,dst,src,4096,true);});
 unmap_process_stack(l,space,7,dst,src,range,true);
 for(auto offset:{0u,4096u,8192u,12288u})check(multipage[offset]==0x90+offset/4096);
 map_process_stack(l,space,7,dst,src,4096,true);space.clear();check(space.stack_aliases().empty());
 reject("QUERY_STALE_GENERATION",[&]{query_process_memory(l,7,dst);});
 unsigned char residency=0;check(mincore(reinterpret_cast<void*>(dst),4096,&residency)!=0);
 check(space.map_all());auto recreated=fixture_process_layout(7,options.guest_base,meta,space.plan(),l.auxiliary);recreated.memory_regions=l.memory_regions;bind_module_query_view(recreated,space);
 check(query_process_memory(recreated,7,dst).type==0 && space.stack_aliases().empty() && *static_cast<const uint8_t*>(space.resolve(src,1))==m.segments[2].bytes[0]);
 constexpr uint64_t heap=0x4000000000ull, size=0xa00000ull;
 auto &a=recreated.accounting;
 a.owner=7;a.generation=a.current_generation=space.generation();a.modeled_budget=true;
 a.maximum=0x80000000;a.code=0x059a1000;a.resource_free=a.maximum-a.code;
 bind_heap_region(recreated,space,heap);
 check(set_process_heap(recreated,space,7,1).result==0xca01);
 check(set_process_heap(recreated,space,7,0x200000000ull).result==0xd001);
 reject("PROCESS_OWNER",[&]{set_process_heap(recreated,space,8,size);});
 auto stale_heap=recreated;--stale_heap.accounting.generation;
 reject("HEAP_GENERATION",[&]{set_process_heap(stale_heap,space,7,size);});
 auto *other=mmap(reinterpret_cast<void*>(heap),4096,PROT_READ|PROT_WRITE,
                  MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
 if(other==MAP_FAILED && errno==EEXIST){std::cout<<"FIXTURE_COLLISION errno17 heap\n";return 77;}
 check(other==reinterpret_cast<void*>(heap));
 *static_cast<uint8_t*>(other)=0x55;
 check(set_process_heap(recreated,space,7,size).result==0xce01 && *static_cast<uint8_t*>(other)==0x55);
 check(!munmap(other,4096));
 check(set_process_heap(recreated,space,7,size,true).result==0xce01);
 check(!space.heap_size() && non_system_memory(a,7).used==a.code &&
       mincore(reinterpret_cast<void*>(heap),4096,&residency)!=0);
 check(set_process_heap(recreated,space,7,size).value==heap);
 check(set_process_heap(recreated,space,7,size).value==heap && non_system_memory(a,7).used==a.code+size);
 check(set_process_heap(recreated,space,7,0).result==0xfa01);
 check(query_process_memory(recreated,7,heap).type==5 && query_process_memory(recreated,7,heap+size).type==0);
 const auto heap_alias_source=heap+0x20000;
 auto *heap_byte=const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(heap_alias_source,1)));
 *heap_byte=0x31;
 reject("ALIAS_INJECTED_FAILURE",[&]{map_process_stack(recreated,space,7,dst,heap_alias_source,0x10000,true,AliasFault::AfterSourceLock);});
 check(*heap_byte==0x31 && query_process_memory(recreated,7,dst).type==0);
 map_process_stack(recreated,space,7,dst,heap_alias_source,0x10000,true);
 check(query_process_memory(recreated,7,heap_alias_source).permission==0 &&
       query_process_memory(recreated,7,heap_alias_source).can_alias && alias_host_permissions(heap_alias_source)=="---s");
 reject("ALIAS_SOURCE_LOCKED",[&]{space.resolve(heap_alias_source-4,8);});
 reject("TRANSFER_OVERLAP",[&]{space.create_transfer_memory(7,space.generation(),heap_alias_source,4096,0);});
 check(space.set_cpu_cache_mode(space.generation(),heap_alias_source,4096,true)==0xd401);
 auto *alias_byte=const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(dst,1)));
 check(*alias_byte==0x31 && alias_host_permissions(dst)=="rw-s");*alias_byte=0x44;
 // O nome, offset e inode do memfd são verificáveis em /proc/self/maps.
 const auto backing_key=[](uint64_t addr){
   std::istringstream in(alias_host_vma(addr));std::string range,permissions,offset,device;uint64_t inode=0;
   in>>range>>permissions>>offset>>device>>inode;
   return std::tuple{device,inode,std::stoull(offset,nullptr,16)+addr-std::stoull(range.substr(0,range.find('-')),nullptr,16)};
 };
 check(alias_host_vma(heap_alias_source).find("memfd:ns4-heap")!=std::string::npos && alias_host_vma(dst).find("memfd:ns4-heap")!=std::string::npos);
 check(backing_key(heap_alias_source)==backing_key(dst) && std::get<1>(backing_key(dst))!=0);
 fault(heap_alias_source,false);fault(heap_alias_source,true);
 check(space.shared_heap_range(heap_alias_source,0x10000) && !space.shared_heap_range(dst,0x10000));
 reject("ALIAS_INJECTED_FAILURE",[&]{space.unmap_stack_exclusive(7,space.generation(),dst,heap_alias_source,0x10000,true,AliasFault::BeforeUnmapRelease);});
 check(*alias_byte==0x44 && alias_host_permissions(heap_alias_source)=="---s");
 unmap_process_stack(recreated,space,7,dst,heap_alias_source,0x10000,true);
 check(*heap_byte==0x44 && query_process_memory(recreated,7,heap_alias_source).permission==3);
 check(alias_host_permissions(heap)=="rw-s" && alias_host_permissions(heap+size)=="---s");
 for(auto offset:{uint64_t(0),size/2,size-4096}) {
   auto *sample=const_cast<volatile uint8_t*>(static_cast<const volatile uint8_t*>(space.resolve(heap+offset,1)));
   check(*sample==0);*sample=0x5a;check(*sample==0x5a);
 }
 query.x[2]=heap+size-1;
 reply=prepare_query_memory(recreated,7,view,query,query_site);
 check(reply.memory_info[16]==5 && reply.memory_info[24]==3 && !reply.page_info);
 const auto transfer=space.create_transfer_memory(7,space.generation(),heap,4096,0);
 check(query_process_memory(recreated,7,heap).attribute==1 && query_process_memory(recreated,7,heap).permission==0);
 check(query_process_memory(recreated,7,heap+4096).permission==3);
 reject("TRANSFER_LOCKED",[&]{space.resolve(heap,1);});
 reject("TRANSFER_OVERLAP",[&]{space.create_transfer_memory(7,space.generation(),heap,8192,0);});
 reject("TRANSFER_RANGE",[&]{space.create_transfer_memory(7,space.generation()+1,heap+4096,4096,0);});
 fault(heap,false);fault(heap,true);
 check(space.close_transfer_memory(7,space.generation(),transfer));
 check(*static_cast<const uint8_t*>(space.resolve(heap,1))==0x5a && query_process_memory(recreated,7,heap).attribute==0);
 reject("TRANSFER_HANDLE",[&]{space.close_transfer_memory(7,space.generation(),transfer);});
 {
   ProcessSessions am;
   meta.program_id=0x01006cf00cf60000;
   am.owner=7;am.generation=am.current_generation=space.generation();
   am.modeled_pid=4096;am.metadata=&meta;am.application_title=meta.program_id;
   am.application_launch=true;am.address_space=&space;am.layout=&recreated;
   am.sessions.push_back({0x31000,SessionKind::AppletOERoot,true,true,am.modeled_pid});
   am.sessions.front().domain_root_id=1;
   am.sessions.front().domain_objects.push_back({3,2,AppletObjectKind::ApplicationFunctions,true});
   const auto framebuffer=space.create_transfer_memory(7,space.generation(),heap,0x40000,0);
   std::array<uint8_t,256> set{};
   word_at(set,0,6);word_at(set,4,0x80000010);word_at(set,8,2);word_at(set,12,framebuffer);
   word_at(set,16,0x00200001);word_at(set,20,3);word_at(set,32,0x49434653);
   word_at(set,36,1);word_at(set,40,100);word_at(set,48,64);word_at(set,52,64);word_at(set,56,0x40000);
   auto invalid=set;word_at(invalid,56,0x80000);
   reject("APPLET_COPYRIGHT_TRANSFER",[&]{transact_ipc(am,7,0x31000,invalid);});
   invalid=set;word_at(invalid,48,1281);
   reject("APPLET_COPYRIGHT_FRAMEBUFFER",[&]{transact_ipc(am,7,0x31000,invalid);});
   check(!am.sessions.front().copyright_framebuffer && !space.transfer_memory().front().service_references);
   check(!transact_ipc(am,7,0x31000,set) && read_word(set,40)==0 &&
         am.sessions.front().copyright_framebuffer->transfer_handle==framebuffer);
   const auto image_address=heap+0x50000;
   auto *image_data=static_cast<uint8_t*>(const_cast<void*>(space.resolve(image_address,16)));
   const std::array<uint8_t,16> pixels{1,2,3,255,4,5,6,255,7,8,9,255,10,11,12,255};
   memcpy(image_data,pixels.data(),pixels.size());
   std::array<uint8_t,256> image{};
   word_at(image,0,0x100006);word_at(image,4,17);word_at(image,8,16);
   word_at(image,12,uint32_t(image_address));
   word_at(image,16,uint32_t((image_address>>32)&15)<<28 | (uint32_t(image_address>>36)<<2) | 1);
   word_at(image,32,0x00240001);word_at(image,36,3);word_at(image,48,0x49434653);
   word_at(image,52,1);word_at(image,56,101);word_at(image,64,1);word_at(image,68,1);
   word_at(image,72,2);word_at(image,76,2);word_at(image,80,1);
   reject("APPLET_COPYRIGHT_CONCURRENCY",[&]{transact_ipc(am,7,0x31000,image);});
   check(am.sessions.front().copyright_framebuffer->image_sha256.empty() && alias_host_permissions(heap)=="---s");
   const auto exclusive=[&](uint64_t begin,size_t extent,const std::function<void()> &commit) {
     check(begin==heap && extent==0x40000);
     commit();
     return true;
   };
   check(!transact_ipc(am,7,0x31000,image,nullptr,exclusive) && read_word(image,40)==0);
   check(am.sessions.front().copyright_framebuffer->changed_pixels==4 &&
         am.sessions.front().copyright_framebuffer->image_sha256==sha256_bytes({pixels.begin(),pixels.end()}));
   std::array<uint8_t,256> visibility{};
   word_at(visibility,0,6);word_at(visibility,4,13);word_at(visibility,16,0x00110001);
   word_at(visibility,20,3);word_at(visibility,32,0x49434653);word_at(visibility,36,1);
   word_at(visibility,40,102);
   check(!transact_ipc(am,7,0x31000,visibility) && !am.sessions.front().copyright_framebuffer->visible);
   check(space.close_transfer_memory(7,space.generation(),framebuffer) && alias_host_permissions(heap)=="---s");
   am.close(7,0x31000);
   check(!space.transfer_memory().front().handle && alias_host_permissions(heap)=="rw-s");
   const auto *fb=static_cast<const uint8_t*>(space.resolve(heap,0x1000));
   check(!memcmp(fb+64*4+4,pixels.data(),8) && !memcmp(fb+2*64*4+4,pixels.data()+8,8));
 }
 // IStorage usa backing autorizado, sem depender de NSO ou de um dump.
 {
   ProcessSessions fs;
   auto source=std::make_shared<FixtureRomfs>();
   meta.program_id=source->title();
   fs.owner=7;fs.generation=fs.current_generation=space.generation();
   fs.modeled_pid=4096;fs.metadata=&meta;fs.application_title=meta.program_id;
   fs.address_space=&space;fs.layout=&recreated;
   fs.sessions.push_back({0x31000,SessionKind::FileSystemProxy,true,true,fs.modeled_pid});
   fs.sessions.front().domain_root_id=1;
   auto open=storage_request(200,1),pending=open;
   reject("FSP_ROMFS_SOURCE_UNAVAILABLE",[&]{transact_ipc(fs,7,0x31000,pending);});
   check(open==pending && fs.sessions.front().domain_objects.empty());
   fs.romfs=source;
   ++fs.application_title;
   reject("FSP_ROMFS_SOURCE_UNAVAILABLE",[&]{transact_ipc(fs,7,0x31000,pending);});
   --fs.application_title;
   check(!transact_ipc(fs,7,0x31000,open) && read_word(open,16)==1);
   const auto object=read_word(open,48);
   auto size=storage_request(4,object);
   check(object==2 && !transact_ipc(fs,7,0x31000,size) && read_word(size,48)==16 && read_word(size,52)==1);
   auto read=storage_request(0,object,heap+16,4);
   auto *heap_bytes=static_cast<uint8_t*>(const_cast<void*>(space.resolve(heap,4096)));
   const auto sentinel=heap_bytes[15];
   pending=read;word_at(pending,8,3);
   reject("FSP_STORAGE_BUFFER",[&]{transact_ipc(fs,7,0x31000,pending);});
   pending=read;word_at(pending,68,UINT32_MAX);
   reject("FSP_STORAGE_RANGE",[&]{transact_ipc(fs,7,0x31000,pending);});
   pending=read;word_at(pending,64,16);word_at(pending,68,1);
   reject("FSP_STORAGE_RANGE",[&]{transact_ipc(fs,7,0x31000,pending);});
   pending=read;word_at(pending,16,read_word(pending,16)|2);
   reject("FSP_STORAGE_BUFFER",[&]{transact_ipc(fs,7,0x31000,pending);});
   auto empty=storage_request(0,object);
   word_at(empty,64,16);word_at(empty,68,1);
   check(!transact_ipc(fs,7,0x31000,empty) && fs.last_storage_read.size==0);
   fs.last_storage_read={};
   source->readable=false;pending=read;
   reject("FSP_STORAGE_IO",[&]{transact_ipc(fs,7,0x31000,pending);});
   check(pending==read && fs.last_storage_read.sha256.empty());
   source->readable=true;
   std::mutex mutex;
   std::unique_lock lock(mutex);
   source->during_read=[&]{check(!lock.owns_lock());};
   reject("FSP_STORAGE_CONCURRENCY",[&]{transact_ipc(fs,7,0x31000,pending,&lock,
         [](uint64_t,size_t,const std::function<void()> &){return false;});});
   check(lock.owns_lock() && pending==read && fs.last_storage_read.sha256.empty());
   // A leitura não deve substituir o registro nem perder estado não relacionado.
   fs.sessions.push_back({0x31001,SessionKind::NvDriver,true,true,fs.modeled_pid});
   auto *neighbor=&fs.sessions.back();
   neighbor->nv_devices.back().type=NvDevice::GpuChannel;
   neighbor->nv_devices.back().maxwell.registers[{0xb197,0x41}]=5;
   check(!transact_ipc(fs,7,0x31000,pending,&lock) && lock.owns_lock() &&
         heap_bytes[15]==sentinel && heap_bytes[16]==0xfe && heap_bytes[17]==0xff &&
         heap_bytes[18]==0 && heap_bytes[19]==1);
   check(&fs.sessions.back()==neighbor && neighbor->nv_devices.back().maxwell.registers.at({0xb197,0x41})==5 &&
         fs.last_storage_read.size==4 && !fs.last_storage_read.sha256.empty());
   auto partial=storage_request(0,object,heap+0x40,7);
   word_at(partial,72,3); // O comprimento exato dá três bytes dentro do descritor B.
   std::fill_n(heap_bytes+0x3f,9,uint8_t{0x77});
   const auto partial_request=partial;
   const auto partial_guard=[&](uint64_t address,size_t size,const std::function<void()> &publish) {
     check(lock.owns_lock() && address==heap+0x40 && size==3);
     publish();
     return true;
   };
   check(!transact_ipc(fs,7,0x31000,partial,&lock,partial_guard) && partial!=partial_request &&
         heap_bytes[0x3f]==0x77 && heap_bytes[0x40]==0xfe && heap_bytes[0x41]==0xff &&
         heap_bytes[0x42]==0 && heap_bytes[0x43]==0x77 && heap_bytes[0x47]==0x77 &&
         fs.last_storage_read.size==3);
   const auto locked=space.create_transfer_memory(7,space.generation(),heap,4096,0);
   reject("FSP_STORAGE_BUFFER",[&]{transact_ipc(fs,7,0x31000,read);});
   check(space.close_transfer_memory(7,space.generation(),locked));
   std::array<uint8_t,256> close{};
   word_at(close,0,6);word_at(close,4,8);word_at(close,16,2);word_at(close,20,object);
   source->during_read=[&]{check(!transact_ipc(fs,7,0x31000,close));};
   reject("FSP_STORAGE_STALE",[&]{transact_ipc(fs,7,0x31000,read,&lock);});
   check(lock.owns_lock() && fs.sessions.front().domain_objects.empty());
 }
 // Parcel Auto com backing NVMap e commit transacional do slot.
 {
   ProcessSessions vi;
   vi.owner=7;vi.generation=vi.current_generation=space.generation();
   vi.modeled_pid=4096;vi.metadata=&meta;vi.application_title=meta.program_id;
   vi.application_launch=true;vi.activation_epoch=1;vi.application_aruid=1;
   vi.address_space=&space;vi.layout=&recreated;
   vi.sessions.push_back({0x31000,SessionKind::ViRelay,true,true,vi.modeled_pid});
   vi.sessions.push_back({0x31001,SessionKind::NvDriver,true,true,vi.modeled_pid});
   vi.sessions.back().nv_transfer=1;
   vi.sessions.back().nv_client_aruid=1;
   auto &nvmap=vi.sessions.back().nv_devices.front();
   nvmap.type=NvDevice::NvMap;
   nvmap.maps.push_back({3,4096,heap+0x901000});
   vi.vi_layer=ViManagedLayer{1,1,1,1,1,1,true,1};
   constexpr auto input=heap+0x900000,output=input+0x200;
   auto ptr=[&](uint64_t va){return static_cast<uint8_t*>(const_cast<void*>(space.resolve(va,512)));};
   auto parcel=std::span<uint8_t>(ptr(input),476);
   auto reply=std::span<uint8_t>(ptr(output),512);
   const auto write=[&](size_t offset,uint32_t value){std::memcpy(parcel.data()+offset,&value,4);};
   write(0,460);write(4,16);write(12,476);write(16,256);write(20,34);
   constexpr std::u16string_view token=u"android.gui.IGraphicBufferProducer";
   std::memcpy(parcel.data()+24,token.data(),token.size()*sizeof(char16_t));
   write(100,1);write(104,0x16c);
   const auto graphic=[&](size_t offset,uint32_t value){write(112+offset,value);};
   graphic(0,0x47424652);graphic(4,16);graphic(8,8);graphic(0x10,1);
   graphic(0x24,0x51);graphic(0x2c,3);graphic(0x34,0xdaffcaff);
   graphic(0x44,1);graphic(0x50,4096);graphic(0x54,1);
   graphic(0x5c,16);graphic(0x60,8);graphic(0x6c,3);graphic(0x70,64);graphic(0x94,512);
   std::array<uint8_t,256> request{};
   word_at(request,0,0x01110006);word_at(request,4,0xc0c);
   word_at(request,16,476);word_at(request,20,uint32_t(input));word_at(request,24,uint32_t(input>>36)<<2);
   word_at(request,28,10);word_at(request,32,uint32_t(output));word_at(request,36,uint32_t(output>>36)<<2);
   word_at(request,48,0x49434653);word_at(request,52,1);word_at(request,56,3);
   word_at(request,64,1);word_at(request,68,14);
   reply[0]=0x5a;
   reject("FSP_STORAGE_BUFFER",[&]{transact_ipc(vi,7,0x31000,request);});
   check(!vi.vi_layer->slots[0].nvmap_id && reply[0]==0x5a);
   word_at(request,28,512);
   graphic(0x2c,4);
   reject("VI_BUFFER_NVMAP",[&]{transact_ipc(vi,7,0x31000,request);});
   check(!vi.vi_layer->slots[0].nvmap_id && reply[0]==0x5a);
   graphic(0x2c,3);
   auto dequeue=request;
   check(!transact_ipc(vi,7,0x31000,request) && vi.vi_layer->slots[0].nvmap_id==3);
   check(reply[0]==4 && reply[4]==16 && reply[12]==20 && reply[16]==0);
   word_at(dequeue,16,116);word_at(dequeue,68,3);
   write(0,100);write(12,116);write(96,1);write(100,16);write(104,8);write(108,0);write(112,0);
   auto duplicate=dequeue;
   auto request_buffer=dequeue;
   check(!transact_ipc(vi,7,0x31000,dequeue) && vi.vi_layer->slots[0].state==ViSlotState::Dequeued &&
         reply[0]==56 && reply[12]==72 && reply[16]==0 && reply[20]==1 &&
         reply[24]==36 && reply[32]==0);
   reject("VI_BUFFER_UNAVAILABLE",[&]{transact_ipc(vi,7,0x31000,duplicate);});
   word_at(request_buffer,16,100);word_at(request_buffer,68,1);
   write(0,84);write(12,100);write(96,0);
   check(!transact_ipc(vi,7,0x31000,request_buffer) && reply[12]==uint8_t(396) &&
         reply[13]==1 && reply[16]==1 && reply[20]==0x6c && reply[21]==1 &&
         !memcmp(reply.data()+28,vi.vi_layer->slots[0].flattened.data(),0x16c));
   // QueueBuffer preserva a lease até a leitura pelo consumidor VI.
   const auto cpu=heap+0x901000;
   const auto *pixels=ptr(cpu);
   const auto digest=sha256_bytes({pixels,pixels+512});
   auto &producer=vi.resolve(7,0x31001).nv_devices[1];
   producer.type=NvDevice::GpuChannel;producer.syncpoint_id=49;producer.syncpoint_value=5;
   GuestGpuColorClear completed{};
   completed.map_id=3;completed.cpu_va=cpu;completed.span=512;completed.format=0xd5;
   completed.width=16;completed.height=8;completed.expected_hash=digest;
   producer.vi_color_completion.fence_id=49;producer.vi_color_completion.fence_after=5;
   producer.vi_color_completion.color_clears.push_back(completed);
   // O DMA pode concluir entre a produção do slot e QueueBuffer.
   vi.last_gpu_completion.fence_id=50;vi.last_gpu_completion.fence_after=22;
   vi.vi_vsync_deadline_ns=1;
   vi.applet_events.push_back({0x31901,true,AppletEventKind::ViVsync});
   vi.applet_events.push_back({0x31902,true,AppletEventKind::ViBufferAvailable});
   auto queue=duplicate;
   word_at(queue,16,192);word_at(queue,68,7);
   write(0,176);write(12,192);
   std::fill(parcel.begin()+96,parcel.begin()+192,0);
   write(100,84);write(116,1);write(144,8);write(152,1);write(156,1);
   write(160,49);write(164,6);write(168,UINT32_MAX);write(176,UINT32_MAX);write(184,UINT32_MAX);
   reject("VI_BUFFER_FENCE",[&]{transact_ipc(vi,7,0x31000,queue);});
   check(!vi.last_vi_queued.sequence && vi.vi_layer->slots[0].state==ViSlotState::Dequeued);
   write(164,5);
   auto double_queue=queue;
   check(!transact_ipc(vi,7,0x31000,queue) && vi.last_vi_queued.fence_value==5 &&
         vi.vi_layer->slots[0].state==ViSlotState::Queued && !vi.event_signaled(7,0x31902));
   reject("VI_BUFFER_SLOT",[&]{transact_ipc(vi,7,0x31000,double_queue);});
   auto unregister=duplicate;
   word_at(unregister,16,104);word_at(unregister,68,14);
   write(0,88);write(12,104);write(96,0);write(100,0);
   reject("VI_BUFFER_BUSY",[&]{transact_ipc(vi,7,0x31000,unregister);});
   check(vi.vi_layer->slots[0].state==ViSlotState::Queued && !vi.last_vi_consumed.sequence);
   check(!vi.reset_vi_vsync(7,0x31901) && vi.vi_layer->slots[0].state==ViSlotState::Free &&
         vi.last_vi_consumed.sha256==digest && vi.event_signaled(7,0x31902));
   check(!transact_ipc(vi,7,0x31000,unregister) && !vi.vi_layer->slots[0].nvmap_id &&
         vi.last_vi_consumed.sha256==digest && !vi.event_signaled(7,0x31902));
   auto disconnect=duplicate;
   word_at(disconnect,16,100);word_at(disconnect,68,11);
   write(0,84);write(12,100);write(96,1);
   check(!transact_ipc(vi,7,0x31000,disconnect) && !vi.vi_layer->producer_api &&
         vi.last_vi_consumed.sha256==digest);

 }
 // Primeiro CreateTransferMemory do boot vivo, em uma instância separada da fixture.
 const auto nv_transfer=space.create_transfer_memory(7,space.generation(),heap,0x800000,0);
 ProcessSessions nv;
 nv.owner=7;nv.generation=nv.current_generation=space.generation();
 nv.modeled_pid=4096;nv.address_space=&space;nv.layout=&recreated;
 nv.sessions.push_back({0x3000d,SessionKind::NvDriver,true,false,nv.modeled_pid});
 const std::array<uint32_t,13> wire{6,0x80000009,4,0xffff8001,0x50001,0,0,0,0x49434653,1,3,0,0x800000};
 std::array<uint8_t,256> init{};
 memcpy(init.data(),wire.data(),sizeof(wire));
 const auto decoded=decode_cmif(init);
 check(decoded.type==6 && decoded.command==3 && !decoded.send_pid && decoded.copy_handles==std::vector<uint32_t>{0xffff8001,0x50001});
 reject("HIPC_BUFFER_SIZE",[&]{decode_cmif(std::span(init).first(16));});
 auto bad=init;bad[8]=2;
 reject("CMIF_HEADER",[&]{transact_ipc(nv,7,0x3000d,bad);});
 auto request=init;memcpy(request.data()+16,&nv_transfer,4);
 bad=request;bad[18]=3;auto original_bad=bad;
 reject("TRANSFER_COPY_HANDLE",[&]{transact_ipc(nv,7,0x3000d,bad);});
 check(bad==original_bad && !nv.sessions.front().nv_transfer && !space.transfer_memory()[0].service_references);
 ++nv.current_generation;
 reject("IPC_OWNER_GENERATION",[&]{transact_ipc(nv,7,0x3000d,request);});
 --nv.current_generation;
 auto reply_init=request;
 check(!transact_ipc(nv,7,0x3000d,reply_init) && reply_init[4]==6 &&
       reply_init[16]==0x53 && reply_init[17]==0x46 && reply_init[18]==0x43 && reply_init[19]==0x4f && !reply_init[24]);
 check(nv.sessions.front().nv_transfer==nv_transfer && space.transfer_memory()[0].service_references==1);
 reject("NVDRV_ALREADY_INITIALIZED",[&]{transact_ipc(nv,7,0x3000d,request);});
 check(space.close_transfer_memory(7,space.generation(),nv_transfer));
 check(!space.transfer_memory()[0].guest_open && space.transfer_memory()[0].service_references==1 &&
       query_process_memory(recreated,7,heap).permission==0);
 fault(heap,false);
 std::array<uint32_t,256/4> clone_wire{};
 clone_wire[0]=7;clone_wire[1]=9;clone_wire[4]=0x49434653;clone_wire[5]=1;clone_wire[6]=4;clone_wire[8]=1;
 auto clone=std::span(reinterpret_cast<uint8_t*>(clone_wire.data()),256);
 check(!transact_ipc(nv,7,0x3000d,clone) && clone_wire[2]==32);
 const auto clone_handle=clone_wire[3];
 check(nv.resolve(7,clone_handle).nv_root_handle==0x3000d && space.transfer_memory()[0].service_references==1);
 nv.application_aruid=1;
 std::array<uint32_t,256/4> bind_wire{};
 bind_wire[0]=6;bind_wire[1]=0x8000000a;bind_wire[2]=1;
 bind_wire[8]=0x49434653;bind_wire[9]=1;bind_wire[10]=8;bind_wire[12]=1;
 auto bind=std::span(reinterpret_cast<uint8_t*>(bind_wire.data()),256);
 check(!transact_ipc(nv,7,clone_handle,bind) && nv.resolve(7,0x3000d).nv_client_aruid==1);
 std::array<uint32_t,256/4> finish_wire{};
 finish_wire[0]=6;finish_wire[1]=10;finish_wire[4]=0x49434653;finish_wire[5]=1;
 finish_wire[6]=13;finish_wire[8]=1;
 auto finish=std::span(reinterpret_cast<uint8_t*>(finish_wire.data()),256);
 check(!transact_ipc(nv,7,clone_handle,finish) && nv.resolve(7,0x3000d).nv_firmware_margin_requested);

 // O descritor termina exatamente no fim do heap; não há NUL acessível.
 const auto path_address=heap+size-20;
 auto *path=const_cast<char*>(static_cast<const char*>(space.resolve(path_address,20)));
 memcpy(path,"/dev/nvhost-ctrl-gpu",20);
 std::array<uint32_t,256/4> open_wire{};
 open_wire[0]=0x100006;open_wire[1]=8;open_wire[2]=20;
 open_wire[3]=uint32_t(path_address);open_wire[4]=(uint32_t(path_address>>32)&15)<<28 | uint32_t(path_address>>36)<<2;
 open_wire[8]=0x49434653;open_wire[9]=1;
 auto open_reply=open_wire;
 auto open_bytes=std::span(reinterpret_cast<uint8_t*>(open_reply.data()),256);
 check(!transact_ipc(nv,7,clone_handle,open_bytes) && open_reply[1]==8 && open_reply[6]==0 &&
       open_reply[8]==1 && open_reply[9]==0 && nv.resolve(7,0x3000d).nv_devices[0].type==NvDevice::CtrlGpu);
 path[19]='x';open_reply=open_wire;
 check(!transact_ipc(nv,7,clone_handle,open_bytes) && !open_reply[8] && open_reply[9]==0x30003);
 path[19]='u';open_reply=open_wire;open_reply[2]=21;
 reject("NVDRV_BUFFER",[&]{transact_ipc(nv,7,0x3000d,open_bytes);});
 check(nv.resolve(7,0x3000d).nv_devices[1].type==NvDevice::None);
 std::array<uint32_t,256/4> close_wire{};
 close_wire[0]=6;close_wire[1]=9;close_wire[4]=0x49434653;close_wire[5]=1;close_wire[6]=2;close_wire[8]=1;
 auto close_reply=close_wire;
 auto close_bytes=std::span(reinterpret_cast<uint8_t*>(close_reply.data()),256);
 check(!transact_ipc(nv,7,clone_handle,close_bytes) && close_reply[1]==7 && close_reply[8]==0);
 close_reply=close_wire;
 check(!transact_ipc(nv,7,clone_handle,close_bytes) && close_reply[8]==4);
 open_reply=open_wire;
 check(!transact_ipc(nv,7,clone_handle,open_bytes) && open_reply[8]==1);
 const auto ioctl_address=heap+size-4096;
 auto *io=const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(ioctl_address,4096)));
 std::array<uint32_t,256/4> ioctl_wire{};
 ioctl_wire[0]=0x2110006;ioctl_wire[1]=0x100b;
 auto descriptor=[&](size_t word,uint64_t address,uint32_t length){
   ioctl_wire[word]=length;ioctl_wire[word+1]=uint32_t(address);
   ioctl_wire[word+2]=(uint32_t(address>>32)&15)<<28 | uint32_t(address>>36)<<2;
 };
 descriptor(4,ioctl_address,0xb0);descriptor(7,ioctl_address,0xb0);descriptor(10,ioctl_address+0x200,0xa0);
 ioctl_wire[16]=0x49434653;ioctl_wire[17]=1;ioctl_wire[18]=12;ioctl_wire[20]=1;ioctl_wire[21]=0xc0b04705;
 memset(io,0,4096);io[0]=0xa0;
 auto ioctl_reply=ioctl_wire;
 auto ioctl_bytes=std::span(reinterpret_cast<uint8_t*>(ioctl_reply.data()),256);
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && ioctl_reply[1]==7 && !ioctl_reply[6] && !ioctl_reply[8]);
 check(io[0x10]==0x20 && io[0x11]==1 && io[0x14]==0xb &&
       memcmp(io+0x10,io+0x200,0xa0)==0 && !io[0xb0] && !io[0x2a0]);
 auto wrong_ioctl=ioctl_wire;wrong_ioctl[21]^=0x10000;
 auto wrong_bytes=std::span(reinterpret_cast<uint8_t*>(wrong_ioctl.data()),256);
 reject("NVDRV_IOCTL_UNIMPLEMENTED",[&]{transact_ipc(nv,7,clone_handle,wrong_bytes);});
 check(io[0x10]==0x20 && wrong_ioctl[21]==(0xc0b04705^0x10000));
 descriptor(10,ioctl_address,0xa0);ioctl_reply=ioctl_wire;
 reject("NVDRV_IOCTL_BUFFERS",[&]{transact_ipc(nv,7,clone_handle,ioctl_bytes);});
 nv.applet_events.push_back({0x30007,true,AppletEventKind::GpuErrorDetected});
 check(io[0x10]==0x20 && ioctl_reply==ioctl_wire && !nv.event_signaled(7,0x30007));
 std::array<uint32_t,256/4> query_gpu_event{};
 query_gpu_event[0]=6;query_gpu_event[1]=10;query_gpu_event[4]=0x49434653;
 query_gpu_event[5]=1;query_gpu_event[6]=4;query_gpu_event[8]=1;query_gpu_event[9]=2;
 auto gpu_event_bytes=std::span(reinterpret_cast<uint8_t*>(query_gpu_event.data()),256);
 check(!transact_ipc(nv,7,clone_handle,gpu_event_bytes) && query_gpu_event[1]==0x80000005 &&
       query_gpu_event[2]==2 && !query_gpu_event[6] && !query_gpu_event[8]);
 check(query_gpu_event[3]!=0x30007 && !nv.event_signaled(7,query_gpu_event[3]) && !nv.event_signaled(7,0x30007));
 nv.close(7,query_gpu_event[3]);
 reject("IPC_EVENT_HANDLE",[&]{nv.event_signaled(7,query_gpu_event[3]);});
 // O mesmo heap canônico continua RW e os leases são mutuamente exclusivos.
 const auto cache_address=heap+0x800000;
 auto &map_device=nv.resolve(7,0x3000d).nv_devices[2];
 map_device.type=NvDevice::NvMap;
 map_device.maps.push_back({1,0x10000,cache_address,4096});
 auto *cache_byte=const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(cache_address,1)));
 *cache_byte=0x5a;
 Context attr{};attr.pc=0x2000;attr.x[0]=cache_address;attr.x[1]=0x10000;attr.x[2]=8;attr.x[3]=8;
 const Site attr_site{SiteKind::Svc,attr.pc,3,0,0xd4000061,{}};
 const auto before_bytes=non_system_memory(a,7).used;
 check(query_process_memory(recreated,7,cache_address).attribute==0);
 check(!set_nvmap_cache_mode(nv,7,attr,attr_site) && !set_nvmap_cache_mode(nv,7,attr,attr_site));
 auto state=query_process_memory(recreated,7,cache_address+0xffff);
 check(state.attribute==8 && state.type==5 && state.permission==3 && state.size==0x10000 && state.base==cache_address);
 check(query_process_memory(recreated,7,cache_address-1).attribute==1 &&
       query_process_memory(recreated,7,cache_address+0x10000).attribute==0);
 query.x[2]=cache_address;reply=prepare_query_memory(recreated,7,view,query,query_site);
 check(reply.memory_info[16]==5 && reply.memory_info[20]==8 && reply.memory_info[24]==3 && !reply.page_info);
 check(*cache_byte==0x5a && alias_host_permissions(cache_address)=="rw-s");
 *cache_byte=0x7c;
 auto invalid=attr;invalid.x[2]=24;
 check(set_nvmap_cache_mode(nv,7,invalid,attr_site)==0xe801);
 invalid=attr;invalid.x[0]++;
 check(set_nvmap_cache_mode(nv,7,invalid,attr_site)==0xcc01);
 invalid=attr;invalid.x[0]=UINT64_MAX-4095;
 check(set_nvmap_cache_mode(nv,7,invalid,attr_site)==0xd401);
 invalid=attr;invalid.x[1]=1;
 check(set_nvmap_cache_mode(nv,7,invalid,attr_site)==0xca01);
 invalid=attr;invalid.x[0]-=4096;
 check(set_nvmap_cache_mode(nv,7,invalid,attr_site)==0xd401);
 check(set_nvmap_cache_mode(nv,8,attr,attr_site)==0xd401);
 ++nv.current_generation;
 check(set_nvmap_cache_mode(nv,7,attr,attr_site)==0xd401);
 --nv.current_generation;
 check(query_process_memory(recreated,7,cache_address).size==0x10000 && *cache_byte==0x7c);
 reject("TRANSFER_OVERLAP",[&]{space.create_transfer_memory(7,space.generation(),cache_address,4096,0);});
 auto clear=attr;clear.x[0]+=4096;clear.x[1]=4096;clear.x[3]=0;
 check(!set_nvmap_cache_mode(nv,7,clear,attr_site));
 check(query_process_memory(recreated,7,cache_address).size==4096 &&
       query_process_memory(recreated,7,cache_address+4096).size==4096 &&
       query_process_memory(recreated,7,cache_address+8192).size==0xe000);
 clear.x[3]=8;
 check(!set_nvmap_cache_mode(nv,7,clear,attr_site) &&
       query_process_memory(recreated,7,cache_address).size==0x10000);
 clear=attr;clear.x[3]=0;
 check(!set_nvmap_cache_mode(nv,7,clear,attr_site) && !set_nvmap_cache_mode(nv,7,clear,attr_site));
 const auto lock=space.create_transfer_memory(7,space.generation(),cache_address+4096,4096,0);
 check(set_nvmap_cache_mode(nv,7,attr,attr_site)==0xd401 &&
       query_process_memory(recreated,7,cache_address).attribute==0);
 space.close_transfer_memory(7,space.generation(),lock);
 check(*cache_byte==0x7c && non_system_memory(a,7).used==before_bytes);
 auto cpu=attr;apply_cache_mode_reply(cpu,attr_site,0);
 check(!cpu.x[0] && cpu.x[1]==attr.x[1] && cpu.x[2]==attr.x[2] && cpu.x[3]==attr.x[3] && cpu.pc==attr.pc+4);
 // Dois contextos distintos compartilham o atributo do mesmo processo.
 // A ABI de resposta não deve alterar TLS, SP, X18, LR ou registradores do caller.
 auto worker_attr=attr;
 worker_attr.x[18]=0x12345678;worker_attr.x[30]=0x87654320;worker_attr.x[31]=0x76543210;
 worker_attr.tpidr=0x12340000;worker_attr.tpidrro=0x08020400;
 auto worker_before=worker_attr;
 check(!set_nvmap_cache_mode(nv,7,worker_attr,attr_site));
 apply_cache_mode_reply(worker_attr,attr_site,0);
 check(worker_attr.pc==worker_before.pc+4 && !worker_attr.x[0] &&
       worker_attr.tpidr==worker_before.tpidr && worker_attr.tpidrro==worker_before.tpidrro);
 for(unsigned i=1;i<32;++i)check(worker_attr.x[i]==worker_before.x[i]);
 check(query_process_memory(recreated,7,cache_address).attribute==8 && *cache_byte==0x7c);
 check(!set_nvmap_cache_mode(nv,7,clear,attr_site));
 check(query_process_memory(recreated,7,cache_address).attribute==0 && *cache_byte==0x7c &&
       non_system_memory(a,7).used==before_bytes);
 // SVC03 não depende de registro NVMap. Mesmo perfil de 64 KiB do worker
 // observado, mas fixture própria; não pressupõe o estado da VA real no jogo.
 const auto ordinary_address=cache_address+0x20000;
 auto ordinary=attr;ordinary.x[0]=ordinary_address;
 auto *ordinary_bytes=const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(ordinary_address,0x10000)));
 std::vector<uint8_t> ordinary_before(ordinary_bytes,ordinary_bytes+0x10000);
 const auto left=query_process_memory(recreated,7,ordinary_address-1);
 const auto right=query_process_memory(recreated,7,ordinary_address+0x10000);
 check(!set_nvmap_cache_mode(nv,7,ordinary,attr_site));
 for(uint64_t offset=0;offset<0x10000;offset+=4096) {
   const auto page_state=query_process_memory(recreated,7,ordinary_address+offset);
   check(page_state.type==5 && page_state.permission==3 && page_state.attribute==8);
 }
 check(query_process_memory(recreated,7,ordinary_address-1).attribute==left.attribute &&
       query_process_memory(recreated,7,ordinary_address+0x10000).attribute==right.attribute);
 check(!memcmp(ordinary_bytes,ordinary_before.data(),ordinary_before.size()) &&
       non_system_memory(a,7).used==before_bytes);
 ordinary.x[3]=0;
 check(!set_nvmap_cache_mode(nv,7,ordinary,attr_site));
 check(query_process_memory(recreated,7,ordinary_address).attribute==0);
 // Uma faixa parcialmente protegida não pode publicar o prefixo elegível.
 ordinary.x[3]=8;
 const auto ordinary_transfer=space.create_transfer_memory(7,space.generation(),ordinary_address+4096,4096,0);
 check(set_nvmap_cache_mode(nv,7,ordinary,attr_site)==0xd401 &&
       query_process_memory(recreated,7,ordinary_address).attribute==0 &&
       query_process_memory(recreated,7,ordinary_address+8192).attribute==0);
 check(space.close_transfer_memory(7,space.generation(),ordinary_transfer));
 map_process_stack(recreated,space,7,dst,ordinary_address+4096,4096,true);
 check(set_nvmap_cache_mode(nv,7,ordinary,attr_site)==0xd401 &&
       query_process_memory(recreated,7,ordinary_address).attribute==0);
 auto stack_attr=ordinary;stack_attr.x[0]=dst;stack_attr.x[1]=4096;
 check(set_nvmap_cache_mode(nv,7,stack_attr,attr_site)==0xd401);
 unmap_process_stack(recreated,space,7,dst,ordinary_address+4096,4096,true);
 auto crossing=ordinary;crossing.x[0]=heap+size-4096;crossing.x[1]=8192;
 check(set_nvmap_cache_mode(nv,7,crossing,attr_site)==0xd401 &&
       query_process_memory(recreated,7,heap+size-4096).attribute==0);
 auto module_attr=ordinary;module_attr.x[0]=src;module_attr.x[1]=4096;
 check(!set_nvmap_cache_mode(nv,7,module_attr,attr_site) &&
       query_process_memory(recreated,7,src).attribute==8);
 module_attr.x[3]=0;
 check(!set_nvmap_cache_mode(nv,7,module_attr,attr_site) &&
       query_process_memory(recreated,7,src).attribute==0);
 check(!memcmp(ordinary_bytes,ordinary_before.data(),ordinary_before.size()) &&
       non_system_memory(a,7).used==before_bytes);
 // 1R v3: metadata transaction through a clone preserves other sessions,
 // GPU completion journal and rejects invalid output before record publication.
 {
   auto isolated=nv;
   isolated.resolve(7,0x3000d).nv_next_map=2;
   const auto *registry=isolated.sessions.data();
   const auto *other=isolated.resolve(7,0x3000d).nv_devices[0].maps.data();
   auto packet=[&](uint32_t cmd,uint32_t length,uint64_t out){
     ioctl_wire={};ioctl_wire[0]=0x01110006;ioctl_wire[1]=0xc0b;
     descriptor(4,ioctl_address,length);descriptor(7,out,length);
     ioctl_wire[12]=0x49434653;ioctl_wire[13]=1;ioctl_wire[14]=1;
     ioctl_wire[16]=3;ioctl_wire[17]=cmd;ioctl_reply=ioctl_wire;
   };
   uint32_t create[2]={4096,0};memcpy(io,create,sizeof(create));
   packet(0xc0080101,8,heap+size);
   reject("NVDRV_BUFFER",[&]{transact_ipc(isolated,7,clone_handle,ioctl_bytes);});
   check(ioctl_reply==ioctl_wire && !memcmp(io,create,sizeof(create)) &&
     isolated.resolve(7,0x3000d).nv_next_map==2 && isolated.resolve(7,0x3000d).nv_devices[2].maps.size()==1);
   packet(0xc0080101,8,ioctl_address);
   check(!transact_ipc(isolated,7,clone_handle,ioctl_bytes) && !ioctl_reply[8] && read_word({io,8},4)==2 &&
     isolated.resolve(7,0x3000d).nv_next_map==3 && isolated.sessions.data()==registry);
   const auto backing=heap+0x900000;
   uint32_t alloc[8]={2,0,1,4096,0,0,uint32_t(backing),uint32_t(backing>>32)};
   memcpy(io,alloc,sizeof(alloc));packet(0xc0200104,32,heap+size);
   reject("NVDRV_BUFFER",[&]{transact_ipc(isolated,7,clone_handle,ioctl_bytes);});
   check(!isolated.resolve(7,0x3000d).nv_devices[2].maps.back().backing && ioctl_reply==ioctl_wire);
   packet(0xc0200104,32,ioctl_address);
   check(!transact_ipc(isolated,7,clone_handle,ioctl_bytes) && !ioctl_reply[8] &&
     isolated.resolve(7,0x3000d).nv_devices[2].maps.back().backing==backing);
   uint32_t param[3]={2,1,0};memcpy(io,param,sizeof(param));packet(0xc00c0109,12,ioctl_address);
   check(!transact_ipc(isolated,7,clone_handle,ioctl_bytes) && !ioctl_reply[8] && read_word({io,12},8)==4096 &&
     isolated.sessions.data()==registry && isolated.resolve(7,0x3000d).nv_devices[0].maps.data()==other);
   check(nv.resolve(7,0x3000d).nv_devices[2].maps.size()==1);
 }
 // MapBufferEx mantém identidade/offset; este caminho nunca expõe bytes a um executor GPU.
 auto &as=nv.resolve(7,0x3000d).nv_devices[3];
 as.type=NvDevice::AsGpu;as.big_page_size=0x10000;
 ioctl_wire={};ioctl_wire[0]=0x01110006;ioctl_wire[1]=0xc0b;
 descriptor(4,ioctl_address,40);descriptor(7,ioctl_address,40);
 ioctl_wire[12]=0x49434653;ioctl_wire[13]=1;ioctl_wire[14]=1;
 ioctl_wire[16]=4;ioctl_wire[17]=0xc0284106;
 std::array<uint32_t,10> map_input{0,0,1,0x10000};
 memcpy(io,map_input.data(),sizeof(map_input));
 ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8]);
 const auto mapping=nv.resolve(7,0x3000d).nv_devices[3].mappings.front();
 check(mapping.address==0x400000000 && mapping.size==0x10000 && mapping.map_id==1 &&
       mapping.offset==0 && !mapping.device_cacheable && *cache_byte==0x7c);
 auto reserve=ioctl_wire;
 reserve[4]=reserve[7]=24;reserve[17]=0xc0184102;
 const std::array<uint32_t,6> reserve_input{0x10000,0x10000,0,0,0x10000,0};
 memcpy(io,reserve_input.data(),sizeof(reserve_input));
 ioctl_reply=reserve;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8]);
 const auto reservation=nv.resolve(7,0x3000d).nv_devices[3].reservations.front();
 check(reservation.address==mapping.address+mapping.size && reservation.size==0x100000000 &&
       non_system_memory(a,7).used==before_bytes);
 std::array<uint32_t,6> bad_alignment=reserve_input;
 bad_alignment[4]=0x30000;
 memcpy(io,bad_alignment.data(),sizeof(bad_alignment));
 ioctl_reply=reserve;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && ioctl_reply[8]==4 &&
       nv.resolve(7,0x3000d).nv_devices[3].reservations.size()==1);
 auto free_space=reserve;
 free_space[4]=free_space[7]=16;free_space[17]=0xc0104103;
 const std::array<uint32_t,4> free_input{uint32_t(reservation.address),
     uint32_t(reservation.address>>32),0x10000,0x10000};
 memcpy(io,free_input.data(),sizeof(free_input));
 ioctl_reply=free_space;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8] &&
       nv.resolve(7,0x3000d).nv_devices[3].reservations.empty());
 ioctl_reply=free_space;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && ioctl_reply[8]==4);
 nv.resolve(7,0x3000d).nv_devices[2].maps.push_back({99,4096,cache_address+4096,0x20000});
 auto subpage_input=map_input;
 subpage_input[2]=99;
 memcpy(io,subpage_input.data(),sizeof(subpage_input));
 ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8]);
 const auto subpage=nv.resolve(7,0x3000d).nv_devices[3].mappings.back();
 check(subpage.address==reservation.address && subpage.size==4096 &&
       subpage.occupied_size()==0x10000 && subpage.map_id==99);
 auto fixed_input=subpage_input;
 fixed_input[0]=5;fixed_input[8]=uint32_t(subpage.address+0x10000);fixed_input[9]=uint32_t(subpage.address>>32);
 const auto fixed_map=[&]{
   memcpy(io,fixed_input.data(),sizeof(fixed_input));
   ioctl_reply=ioctl_wire;
   check(!transact_ipc(nv,7,clone_handle,ioctl_bytes));
   return ioctl_reply[8];
 };
 check(fixed_map()==4);
 memcpy(io,reserve_input.data(),sizeof(reserve_input));
 ioctl_reply=reserve;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8]);
 fixed_input[6]=0x20000;
 check(fixed_map()==4);
 fixed_input[6]=0x10000;
 check(fixed_map()==0 && fixed_map()==13);
 const auto padded=nv.resolve(7,0x3000d).nv_devices[3].mappings.back();
 check(padded.address==subpage.address+0x10000 && padded.map_id==99 &&
       padded.size==4096 && padded.occupied_size()==0x10000);
 close_reply=close_wire;close_reply[8]=3;
 check(!transact_ipc(nv,7,clone_handle,close_bytes) && close_reply[8]==14);
 auto &channel=nv.resolve(7,0x3000d).nv_devices[4];
 channel.type=NvDevice::GpuChannel;channel.address_space_fd=4;
 channel.nvmap_fd=3;
 auto fifo_wire=ioctl_wire;fifo_wire[4]=fifo_wire[7]=32;fifo_wire[16]=5;fifo_wire[17]=0xc020481a;
 std::array<uint32_t,8> fifo_input{4096,0x100,0,0,0,0,0,0};
 memcpy(io,fifo_input.data(),sizeof(fifo_input));
 auto ioctl_fifo=[&] {
   ioctl_reply=fifo_wire;
   check(!transact_ipc(nv,7,clone_handle,ioctl_bytes));
   return ioctl_reply[8];
 };
 auto invalid_fifo=fifo_wire;invalid_fifo[8]=0;
 reject("NVDRV_BUFFER",[&]{transact_ipc(nv,7,clone_handle,std::span(reinterpret_cast<uint8_t*>(invalid_fifo.data()),256));});
 check(!memcmp(io,fifo_input.data(),32) && nv.next_gpu_syncpoint==kFirstChannelSyncpoint);
 fifo_input[0]=UINT32_MAX;memcpy(io,fifo_input.data(),32);
 check(ioctl_fifo()==10 && nv.next_gpu_syncpoint==kFirstChannelSyncpoint);
 fifo_input[0]=4096;fifo_input[1]=2;memcpy(io,fifo_input.data(),32);
 check(ioctl_fifo()==2 && nv.next_gpu_syncpoint==kFirstChannelSyncpoint);
 fifo_input[1]=0x100;memcpy(io,fifo_input.data(),32);
 check(ioctl_fifo()==0);
 auto allocated=nv.resolve(7,0x3000d).nv_devices[4];
 check(allocated.gpfifo.size()==4096 && allocated.syncpoint_id==kFirstChannelSyncpoint && !allocated.syncpoint_value);
 auto fifo_output=fifo_input;fifo_output[3]=kFirstChannelSyncpoint;
 check(!memcmp(io,fifo_output.data(),32) && ioctl_fifo()==13 && !memcmp(io,fifo_output.data(),32));

 auto submit=ioctl_wire;submit[16]=5;submit[17]=0xc0284808;
 const auto before_submit=submit;
 reject("NVDRV_IOCTL_UNIMPLEMENTED",[&]{transact_ipc(nv,7,clone_handle,
             std::span(reinterpret_cast<uint8_t*>(submit.data()),256));});
 check(submit==before_submit && *cache_byte==0x7c && !nv.event_signaled(7,0x30007));
 // Ioctl2: release CPU ordenado, fence real e rollback do lote inválido.
 nv.resolve(7,0x3000d).nv_devices[4].object_id=1;
 ioctl_wire={};ioctl_wire[0]=0x01220006;ioctl_wire[1]=0xc0b;ioctl_wire[4]=1;
 descriptor(6,ioctl_address,24);descriptor(9,ioctl_address+128,8);descriptor(12,ioctl_address,24);
 ioctl_wire[16]=0x49434653;ioctl_wire[17]=1;ioctl_wire[18]=11;
 ioctl_wire[20]=5;ioctl_wire[21]=0xc018481b;
 const std::array<uint32_t,6> kickoff{0,0,1,6,0,0};
 std::array<uint32_t,17> push{0x20010000,0xb197,0x8000054d,
      0x800003dd,0x20010458,0x38800000,0x20010700,0x1010,
      0x200200d8,0x087f6080,0x20,
      0x20040004,4,0x500,0x12345678,2,0x80001fff};
 const uint64_t entry=(uint64_t(push.size())<<42)|(mapping.address+0x100);
 memcpy(io,kickoff.data(),sizeof(kickoff));
 memcpy(io+128,&entry,8);
 memcpy(cache_byte+0x100,push.data(),sizeof(push));
 ioctl_reply=ioctl_wire;
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{transact_ipc(nv,7,clone_handle,ioctl_bytes);});
 check(ioctl_reply==ioctl_wire && !memcmp(io,kickoff.data(),sizeof(kickoff)) &&
       !nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value && !cache_byte[0x500]);
 ioctl_reply=ioctl_wire;ioctl_reply[9]=16;
 reject("NVDRV_SUBMIT_SIZE",[&]{transact_ipc(nv,7,clone_handle,ioctl_bytes);});
 push.back()=0;memcpy(cache_byte+0x100,push.data(),sizeof(push));
 ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8]);
 const auto &done=nv.last_gpu_completion;
 const auto &retired=nv.resolve(7,0x3000d).nv_devices[4];
 const std::array<uint32_t,6> kicked{0,0,1,0,kFirstChannelSyncpoint,2};
 check(!memcmp(io,kicked.data(),sizeof(kicked)) && done.fence_after==2 && done.fence_before==0 &&
       retired.syncpoint_value==2 && retired.maxwell.registers.at({0xb197,0x54d})==0 &&
       retired.maxwell.texture_epoch==1 && retired.maxwell.flush_epoch==1 &&
       retired.maxwell.registers.at({0xb197,0x458})==0x38800000 &&
       retired.maxwell.registers.at({0xb197,0x700})==0x1010 &&
       retired.maxwell.registers.at({0xb197,0xd8})==0x087f6080 &&
       retired.maxwell.registers.at({0xb197,0xd9})==0x20);
 check(done.effects.size()==1 && done.effects[0].cpu_va==cache_address+0x500 &&
       done.effects[0].width==16 && done.effects[0].before==0 && done.effects[0].after==0x12345678 &&
       cache_byte[0x500]==0x78 && cache_byte[0x503]==0x12 && !nv.event_signaled(7,0x30007));
 // Upload de uma macro própria. O primeiro pacote atravessa duas entries.
 const std::array<uint32_t,9> macro_push{
    0x20020047,0,0,0xa0040045,0,(0x54du<<14)|0x21,0x8c0,0x10,0x80010e00};
 const std::array<uint64_t,2> macro_entries{
    (uint64_t(1)<<42)|(mapping.address+0x100),(uint64_t(8)<<42)|(mapping.address+0x104)};
 auto macro_header=kickoff;macro_header[2]=2;
 memcpy(io,macro_header.data(),sizeof(macro_header));
 memcpy(io+128,macro_entries.data(),sizeof(macro_entries));
 memcpy(cache_byte+0x100,macro_push.data(),sizeof(macro_push));
 ioctl_reply=ioctl_wire;ioctl_reply[9]=16;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8] &&
       nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x54d})==1 &&
       nv.last_gpu_completion.fence_after==4);
 check(nv.last_gpu_completion.words==macro_push.size() &&
       nv.last_gpu_completion.sha256==sha256_bytes(std::vector<uint8_t>(
          cache_byte+0x100,cache_byte+0x100+sizeof(macro_push))));
 auto &control=nv.resolve(7,0x3000d).nv_devices[5];
 control.type=NvDevice::HostCtrl;control.host_events=1;
 std::array<uint32_t,4> wait{48,6,UINT32_MAX,0};
 memcpy(io,wait.data(),sizeof(wait));
 ioctl_wire={};ioctl_wire[0]=0x01110006;ioctl_wire[1]=0xc0b;
 descriptor(4,ioctl_address,16);descriptor(7,ioctl_address,16);
 ioctl_wire[12]=0x49434653;ioctl_wire[13]=1;ioctl_wire[14]=1;
 ioctl_wire[16]=6;ioctl_wire[17]=0xc010001e;
 ioctl_reply=ioctl_wire;
 // Pending must arm, not retire. Invalid output fails before publication (covered by existing descriptor tests).
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && ioctl_reply[8]==5);
 check(nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==4 && !memcmp(io,wait.data(),sizeof(wait)));
 const auto query_fence=[&](uint32_t slot,uint32_t session){
   query_gpu_event={};query_gpu_event[0]=6;query_gpu_event[1]=10;query_gpu_event[4]=0x49434653;
   query_gpu_event[5]=1;query_gpu_event[6]=4;query_gpu_event[8]=6;query_gpu_event[9]=0x10000000|slot;
   check(!transact_ipc(nv,7,session,gpu_event_bytes) && query_gpu_event[1]==0x80000005 && !query_gpu_event[8]);
   return query_gpu_event[3];
 };
 const auto event_handle=query_fence(0,0x3000d);
 const auto event_copy=query_fence(0,clone_handle);
 check(event_handle!=event_copy && !nv.event_signaled(7,event_copy));
 check(!nv.event_signaled(7,event_handle) && nv.resolve(7,0x3000d).nv_devices[5].fence_slots.front().armed);
 check(nv.reset_nv_fence_event(7,event_handle)==((125u<<9)|1));
 // Same slot cannot be repurposed while armed; zero-time query does not cancel it.
 wait[1]=8;memcpy(io,wait.data(),sizeof(wait));ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && ioctl_reply[8]==8);
 wait[2]=0;memcpy(io,wait.data(),sizeof(wait));ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && ioctl_reply[8]==5 && nv.resolve(7,0x3000d).nv_devices[5].fence_slots.front().threshold==6);
 wait[2]=UINT32_MAX;
 // Second slot independently tests already-retired fast path.
 nv.resolve(7,0x3000d).nv_devices[5].host_events|=2;
 wait[3]=1;wait[1]=4;memcpy(io,wait.data(),sizeof(wait));ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8] && io[12]==4);
 // Um binding captura endereço e tamanho por estágio, mesmo após mudar o cursor.
 ioctl_wire={};ioctl_wire[0]=0x01220006;ioctl_wire[1]=0xc0b;ioctl_wire[4]=1;
 descriptor(6,ioctl_address,24);descriptor(9,ioctl_address+128,8);descriptor(12,ioctl_address,24);
 ioctl_wire[16]=0x49434653;ioctl_wire[17]=1;ioctl_wire[18]=11;
 ioctl_wire[20]=5;ioctl_wire[21]=0xc018481b;
 std::array<uint32_t,12> bind_push{
   0x200308e0,0x10000,4,0x500,0x80110904,0x80000924,
   0x803f0564,0x8011065b,0x800008e0,
   0x80000d00,0x80010d01,0x80000d02};
 const auto bind_entry=(uint64_t(bind_push.size())<<42)|(mapping.address+0x100);
 auto submit_words=[&](std::span<const uint32_t> words,uint64_t encoded_entry,uint32_t flags=6) {
   auto header=kickoff;header[3]=flags;
   memcpy(io,header.data(),sizeof(header));
   memcpy(io+128,&encoded_entry,sizeof(encoded_entry));
   memcpy(cache_byte+0x100,words.data(),words.size_bytes());
   ioctl_reply=ioctl_wire;
   return transact_ipc(nv,7,clone_handle,ioctl_bytes);
 };
 const std::array<uint32_t,4> pending_fail{0x80100904,0x80000d02,0x200108c4,0x418800};
 const auto pending_fail_entry=(uint64_t(pending_fail.size())<<42)|(mapping.address+0x100);
 reject("NVDRV_FALCON_BACKEND",[&]{submit_words(pending_fail,pending_fail_entry);});
 check(nv.nv_fence_epoch==0 && !nv.event_signaled(7,event_handle) && !nv.event_signaled(7,event_copy) && nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==4);
 check(!submit_words(bind_push,bind_entry) && !ioctl_reply[8]);
 check(nv.event_signaled(7,event_handle) && nv.event_signaled(7,event_copy) && nv.nv_fence_epoch==1);
 check(nv.reset_nv_fence_event(7,event_handle)==0 && !nv.event_signaled(7,event_handle) && !nv.event_signaled(7,event_copy));
 check(nv.reset_nv_fence_event(7,event_handle)==((125u<<9)|1));
 const auto &bound=nv.resolve(7,0x3000d).nv_devices[4].maxwell;
 check(bound.constant_buffers[0][1].gpu_va==mapping.address+0x500 &&
       bound.constant_buffers[0][1].size==0x10000 && !bound.constant_buffers[4][0].size &&
       bound.registers.at({0xb197,0x564})==0x3f && bound.registers.at({0xb197,0x65b})==0x11);
 const std::array<uint32_t,4> fail_push{0x80100904,0x80000d02,0x200108c4,0x418800};
 const auto fail_entry=(uint64_t(fail_push.size())<<42)|(mapping.address+0x100);
 reject("NVDRV_FALCON_BACKEND",[&]{submit_words(fail_push,fail_entry);});
 const auto &blocked=nv.resolve(7,0x3000d).nv_devices[4];
 check(blocked.syncpoint_value==6 && blocked.maxwell.constant_buffers[0][1].size==0x10000 &&
       blocked.maxwell.registers.at({0xb197,0xd00})==0 && !memcmp(io,kickoff.data(),sizeof(kickoff)) &&
       ioctl_reply==ioctl_wire && !nv.event_signaled(7,0x30007));
 // Um draw pendente não publica nem a escrita anterior no mesmo lote.
 const auto previous_report=cache_byte[0x500];
 const std::array<uint32_t,8> draw_push{
   0x20040004,4,0x500,0x87654321,2,0x80040586,0x8003035e,0x80000585};
 for(const auto draw_words:{size_t(6),draw_push.size()}) {
   const auto entry=(uint64_t(draw_words)<<42)|(mapping.address+0x100);
   reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(std::span(draw_push).first(draw_words),entry);});
   check(cache_byte[0x500]==previous_report && !memcmp(io,kickoff.data(),sizeof(kickoff)) &&
         ioctl_reply==ioctl_wire && nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==6);
 }
 // Stream sem backing não fornece atributo nem deixa escapar o release anterior.
 const std::array<uint32_t,15> unmapped_draw{
   0x20040004,4,0x500,0x87654321,2,
   0x20010458,0x38800000,0x20030700,0x1010,0xff,0,
   0x80040586,0x8000035d,0x8003035e,0x80000585};
 const auto unmapped_entry=(uint64_t(unmapped_draw.size())<<42)|(mapping.address+0x100);
 bool missing_attribute=false;
 try { submit_words(unmapped_draw,unmapped_entry); }
 catch(const Error &e) {
   missing_attribute=e.code=="NVDRV_PUSHBUFFER_BACKEND" &&
       std::string_view(e.what()).find("attr_fetch0.0=ff00000000:8:NVDRV_SUBMIT_GPU_VA")!=std::string_view::npos;
 }
 check(missing_attribute && cache_byte[0x500]==previous_report &&
       !memcmp(io,kickoff.data(),sizeof(kickoff)) && ioctl_reply==ioctl_wire &&
       nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==6);
 // Macro autoral: WFI, argumentos, chamada e leitura real do scratch.
 std::array<uint32_t,19> falcon_words{
   0x80000d1a,0x20020047,0,0,0xa00c0045,0,
   (0x44u<<14)|0x71,(0x1d00u<<14)|0x21,0x41,0x41,(8u<<14)|0x41,
   (0x8c4u<<14)|0x21,0x841,(0xd00u<<14)|0x115,(0xd18u<<14)|0x21,0x8c1,
   0x11,0x20010e00,0x419f78};
 const auto falcon_entry=(uint64_t(falcon_words.size())<<42)|(mapping.address+0x100);
 check(!submit_words(falcon_words,falcon_entry) && !ioctl_reply[8]);
 const auto &sm=nv.resolve(7,0x3000d).nv_devices[4].maxwell;
 check(sm.gr_registers.at(0x419f78).known_bits==8 && !sm.gr_registers.at(0x419f78).value &&
       sm.gr_deferred_effects.empty() &&
       sm.registers.at({0xb197,0xd18})==1 && nv.last_gpu_completion.fence_after==8);
 falcon_words[9]=(8u<<14)|0x41;
 check(!submit_words(falcon_words,falcon_entry) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.gr_registers.at(0x419f78).value==8);
 falcon_words[10]=(0x10u<<14)|0x41;
 reject("NVDRV_FALCON_BACKEND",[&]{submit_words(falcon_words,falcon_entry);});
 falcon_words[10]=(8u<<14)|0x41;
 falcon_words.back()=0x418800;
 reject("NVDRV_FALCON_BACKEND",[&]{submit_words(falcon_words,falcon_entry);});
 const auto &after_falcon=nv.resolve(7,0x3000d).nv_devices[4];
 check(after_falcon.syncpoint_value==10 &&
       after_falcon.maxwell.gr_registers.at(0x419f78).known_bits==8 &&
       after_falcon.maxwell.gr_registers.at(0x419f78).value==8 &&
       after_falcon.maxwell.registers.at({0xb197,0xd00})==1 &&
       ioctl_reply==ioctl_wire && !memcmp(io,kickoff.data(),sizeof(kickoff)));
 falcon_words[9]=(7u<<14)|0x41;
 falcon_words[10]=(0xfu<<14)|0x41;
 falcon_words.back()=0x418e40;
 check(!submit_words(falcon_words,falcon_entry) && !ioctl_reply[8]);
 falcon_words[9]=(0x70u<<14)|0x41;
 falcon_words[10]=(0xf0u<<14)|0x41;
 check(!submit_words(falcon_words,falcon_entry) && !ioctl_reply[8]);
 const auto &deferred=nv.resolve(7,0x3000d).nv_devices[4].maxwell;
 check(deferred.gr_registers.at(0x418e40).value==0x77 &&
       deferred.gr_registers.at(0x418e40).known_bits==0xff &&
       deferred.gr_deferred_effects.size()==2 &&
       deferred.gr_deferred_effects.at({0x418e40,0xf}).value==7 &&
       nv.last_gpu_completion.gr_writes.size()==1 && nv.last_gpu_completion.gr_writes[0].deferred);
 // A escrita de estado anterior ao lançamento não pode vazar na falha.
 std::vector<uint32_t> draw_words(falcon_words.begin(),falcon_words.end());
 draw_words[9]=(0x700u<<14)|0x41;
 draw_words[10]=(0xf00u<<14)|0x41;
 draw_words.push_back(0x80000585); // B197 END sem consumidor implementado
 const auto draw_entry=(uint64_t(draw_words.size())<<42)|(mapping.address+0x100);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(draw_words,draw_entry);});
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.gr_registers.at(0x418e40).known_bits==0xff &&
       nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==14 &&
       ioctl_reply==ioctl_wire && !memcmp(io,kickoff.data(),sizeof(kickoff)));
 // Com 0x104, a quantidade pedida precisa de incrementos do próprio lote.
 auto explicit_header=kickoff;explicit_header[3]=0x104;explicit_header[5]=1;
 memcpy(io,explicit_header.data(),sizeof(explicit_header));
 const uint64_t explicit_entry=(uint64_t(2)<<42)|(mapping.address+0x100);
 memcpy(io+128,&explicit_entry,8);
 const std::array<uint32_t,2> no_increment{0,0};
 memcpy(cache_byte+0x100,no_increment.data(),sizeof(no_increment));
 ioctl_reply=ioctl_wire;
 reject("NVDRV_SUBMIT_SYNCPOINT",[&]{transact_ipc(nv,7,clone_handle,ioctl_bytes);});
 check(nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==14 && ioctl_reply==ioctl_wire);
 const std::array<uint32_t,2> increment{0x200100b2,kFirstChannelSyncpoint|(1u<<20)};
 memcpy(cache_byte+0x100,increment.data(),sizeof(increment));
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8] &&
       nv.last_gpu_completion.fence_before==14 && nv.last_gpu_completion.fence_after==15);
 nv.resolve(7,0x3000d).nv_devices[3].mappings.back().kind=0xfe;
 const auto src_va=mapping.address+0x800,dst_va=padded.address;
 auto *const linear=cache_byte+0x800;
 auto *const tiled=cache_byte+0x1000;
 for(unsigned y=0;y<16;++y)for(unsigned x=0;x<128;++x)linear[y*128+x]=uint8_t(y*17+x);
 std::fill_n(tiled,3072,0xa5);
 std::vector<uint32_t> dma_push{
    0x20018000,0xb0b5,0x20088100,uint32_t(src_va>>32),uint32_t(src_va),uint32_t(dst_va>>32),uint32_t(dst_va),
    128,0,128,16,0x200681c3,0x1010,128,16,1,0,0,0x200180c0,0x286};
 // Same observed B0B5 0x286 geometry: 64 bytes x 4 rows, one GOB.
 // Append to the existing full-tile transfer. Both must retire atomically.
 const auto partial_va=dst_va+2048;
 const std::vector<uint32_t> partial_dma{
    0x20088100,uint32_t(src_va>>32),uint32_t(src_va),uint32_t(partial_va>>32),uint32_t(partial_va),
    64,0,64,4,0x200681c3,0x1000,64,4,1,0,0,0x200180c0,0x286};
 dma_push.insert(dma_push.end(),partial_dma.begin(),partial_dma.end());
 const auto dma_entry=[&]{return (uint64_t(dma_push.size())<<42)|(mapping.address+0x100);};
 auto &sibling=nv.resolve(7,0x3000d).nv_devices.back();
 check(sibling.type==NvDevice::None);
 sibling.type=NvDevice::GpuChannel;
 sibling.vi_color_completion.fence_id=49;
 sibling.vi_color_completion.fence_after=20;
 GuestGpuColorClear overlapping{},independent{};
 overlapping.cpu_va=reinterpret_cast<uintptr_t>(tiled);overlapping.span=512;
 independent.cpu_va=reinterpret_cast<uintptr_t>(tiled+2560);independent.span=512;
 sibling.vi_color_completion.color_clears={overlapping,independent};
 dma_push.push_back(0x800085ff);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(dma_push,dma_entry());});
 check(nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==15 &&
       std::all_of(tiled,tiled+3072,[](auto byte){return byte==0xa5;}));
 check(nv.resolve(7,0x3000d).nv_devices.back().vi_color_completion.color_clears.size()==2);
 dma_push.pop_back();
 check(!submit_words(dma_push,dma_entry()) && !ioctl_reply[8] && nv.last_gpu_completion.fence_after==17);
 auto &devices_after_dma=nv.resolve(7,0x3000d).nv_devices;
 const auto &remaining_proofs=devices_after_dma.back().vi_color_completion.color_clears;
 check(remaining_proofs.size()==1 && remaining_proofs.front().cpu_va==independent.cpu_va);
 devices_after_dma.back()={};
 const auto &copies=nv.last_gpu_completion.dma_copies;
 check(copies.size()==2 && copies.front().destination_span==2048 && copies.front().expected_hash==sha256_bytes({tiled,tiled+2048}) &&
       copies.front().before_hash!=copies.front().expected_hash);
 check(tiled[0]==linear[0] && tiled[16]==linear[128] && tiled[32]==linear[16] &&
       tiled[64]==linear[256] && tiled[256]==linear[32] &&
       tiled[512]==linear[8*128] && tiled[1024]==linear[64]);
 // Independent byte oracle: within each 32-byte half GOB, pairs of
 // rows are interleaved in 16-byte sectors. Rows 4..7 remain sentinel.
 std::array<uint8_t,512> partial_expected;partial_expected.fill(0xa5);
 for(unsigned half=0;half<2;++half)for(unsigned pair=0;pair<2;++pair)
   for(unsigned sector=0;sector<2;++sector)for(unsigned row=0;row<2;++row)
     for(unsigned byte=0;byte<16;++byte)
       partial_expected[half*256+pair*64+sector*32+row*16+byte]=
         linear[(pair*2+row)*64+half*32+sector*16+byte];
 check(std::equal(partial_expected.begin(),partial_expected.end(),tiled+2048));
 check(std::all_of(tiled+2560,tiled+3072,[](auto byte){return byte==0xa5;}));
 check(copies.back().row_bytes==64 && copies.back().rows==4 && copies.back().destination_span==512 &&
       copies.back().expected_hash==sha256_bytes(partial_expected) &&
       copies.back().source_hash==sha256_bytes({linear,256}));
 // Dois mips estreitos do mesmo perfil B0B5, com pitch físico de 64 B.
 const auto narrow_va=dst_va+2560;
 dma_push={0x20018000,0xb0b5,0x20088100,uint32_t(src_va>>32),uint32_t(src_va),
    uint32_t(narrow_va>>32),uint32_t(narrow_va),32,0,32,2,
    0x200681c3,0x1000,64,2,1,0,0,0x200180c0,0x286,
    0x20048104,16,0,16,1,0x200181c5,1,0x200180c0,0x286,0x800085ff};
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(dma_push,dma_entry(),4);});
 check(nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==17 &&
       std::all_of(tiled+2560,tiled+3072,[](auto byte){return byte==0xa5;}));
 dma_push.pop_back();
 check(!submit_words(dma_push,dma_entry(),4) && nv.last_gpu_completion.fence_after==17);
 std::array<uint8_t,512> narrow_expected;
 narrow_expected.fill(0xa5);
 for(unsigned y=0;y<2;++y) for(unsigned x=0;x<32;++x)
   narrow_expected[(x/16)*32+y*16+x%16]=linear[y*32+x];
 check(std::equal(narrow_expected.begin(),narrow_expected.end(),tiled+2560) &&
       nv.last_gpu_completion.dma_copies.size()==2 &&
       nv.last_gpu_completion.dma_copies.back().expected_hash==sha256_bytes(narrow_expected));
 const auto report_va=mapping.address+0x700;
 auto *report=cache_byte+0x700;
 std::fill_n(report,16,0xa5);
 std::vector<uint32_t> report_push{0x20010000,0xb197,0x200406c0,
     uint32_t(report_va>>32),uint32_t(report_va),0,0xf002,0x80000585};
 const auto report_entry=[&]{return (uint64_t(report_push.size())<<42)|(mapping.address+0x100);};
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(report_push,report_entry());});
 check(nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==17 &&
       std::all_of(report,report+16,[](auto byte){return byte==0xa5;}));
 report_push.pop_back();
 check(!submit_words(report_push,report_entry()) && !ioctl_reply[8] && nv.last_gpu_completion.fence_after==19);
 uint64_t counter,ticks;
 memcpy(&counter,report,8);memcpy(&ticks,report+8,8);
 check(!counter && ticks>0 && nv.last_gpu_completion.effects.size()==1 &&
       nv.last_gpu_completion.effects.front().width==16);
 const auto metadata_va=mapping.address+0x20000;
 const auto depth_va=mapping.address+0x1000;
 auto &zcull_devices=nv.resolve(7,0x3000d).nv_devices;
 zcull_devices[4].zcull_va=metadata_va;
 zcull_devices[2].maps.push_back({100,0x10000,cache_address+0x10000,4096});
 zcull_devices[3].mappings.push_back({metadata_va,0x10000,0,100,0,false});
 const auto *metadata_bytes=static_cast<const uint8_t*>(space.resolve(cache_address+0x10000,0x9900));
 const auto metadata_hash=sha256_bytes({metadata_bytes,metadata_bytes+0x9900});
 const auto depth_hash=sha256_bytes({tiled,tiled+4096});
 // MME slot 3 emite CLEAR_ZCULL_REGION a partir do argumento do guest.
 std::vector<uint32_t> zcull{
    0x20010000,0xb197,0x80000564,0x200101f8,0x10000,
    0x200503f8,uint32_t(depth_va>>32),uint32_t(depth_va),0x14,0x40,1024,
    0x20020047,3,32,0xa0040045,32,(0x4b2u<<14)|0x21,0x8c0,0x10,
    0x80190e06,0x200100b2,kFirstChannelSyncpoint|(1u<<20)|(1u<<16),0x80000519};
 const auto zcull_entry=[&]{return (uint64_t(zcull.size())<<42)|(mapping.address+0x100);};
 auto submit_zcull=[&] {
   auto header=kickoff;header[3]=0x104;header[5]=1;
   memcpy(io,header.data(),sizeof(header));
   const auto entry=zcull_entry();
   memcpy(io+128,&entry,8);
   memcpy(cache_byte+0x100,zcull.data(),zcull.size()*4);
   ioctl_reply=ioctl_wire;
   return transact_ipc(nv,7,clone_handle,ioctl_bytes);
 };
 reject("NVDRV_PUSHBUFFER_BACKEND",submit_zcull);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.conservative_zcull.empty() &&
       nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==19 && ioctl_reply==ioctl_wire);
 zcull.pop_back();
 check(!submit_zcull() && !ioctl_reply[8] && nv.last_gpu_completion.fence_after==20);
 const auto &region=nv.resolve(7,0x3000d).nv_devices[4].maxwell.conservative_zcull.at(0);
 check(region.metadata_map==100 && region.depth_map==1 && region.clear_flags==0x19 &&
       nv.last_gpu_completion.zcull_invalidations.size()==1 &&
       metadata_hash==sha256_bytes({metadata_bytes,metadata_bytes+0x9900}) && depth_hash==sha256_bytes({tiled,tiled+4096}));
 const std::array<uint32_t,8> shadow_push{
    0x80010049,0x80010487,0x80020049,0x80020487,0x800103c7,0x80030049,0x80000487,0x800003c7};
 const auto shadow_entry=(uint64_t(shadow_push.size())<<42)|(mapping.address+0x100);
 check(!submit_words(shadow_push,shadow_entry) && !ioctl_reply[8]);
 const auto &shadow=nv.resolve(7,0x3000d).nv_devices[4].maxwell;
 check(shadow.registers.at({0xb197,0x487})==1 && shadow.shadow_registers.at(0x487)==1 &&
       !shadow.registers.contains({0xb197,0x3c7}));
 const auto rt_va=mapping.address+0x3000;
 auto *rt=cache_byte+0x3000;
 nv.resolve(7,0x3000d).nv_devices[3].mappings.front().kind=0xfe;
 std::fill_n(rt,512,0xa5);
 std::vector<uint32_t> clear_push{
    0x80000049,0x80010487,0x80000574,
    0x20080200,uint32_t(rt_va>>32),uint32_t(rt_va),16,8,0xd5,0,1,128,
    0x20040360,0x3f800000,0,0,0x3f800000,
    0x200203fd,16u<<16,8u<<16,
    0x20030380,1,(5u<<16)|2,(3u<<16)|1,0x8100043e,0x803c0674,0x80000585};
 const auto clear_entry=[&]{return (uint64_t(clear_push.size())<<42)|(mapping.address+0x100);};
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(clear_push,clear_entry());});
 check(nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==22 &&
       std::all_of(rt,rt+512,[](auto byte){return byte==0xa5;}));
 clear_push.pop_back();
 check(!submit_words(clear_push,clear_entry()) && !ioctl_reply[8] && nv.last_gpu_completion.fence_after==24);
 const auto &color=nv.last_gpu_completion.color_clears.at(0);
 check(color.changed_pixels==6 && color.expected_hash==sha256_bytes({rt,rt+512}) &&
       color.expected_hash!=color.before_hash && rt[0]==0xa5 && rt[24]==0xff &&
       rt[25]==0 && rt[26]==0 && rt[27]==0xff && rt[72]==0xff && rt[76]==0xff && rt[96]==0xff);
 const auto clipped_hash=sha256_bytes({rt,rt+512});
 const auto valid_clear=clear_push;
 clear_push.pop_back();
 clear_push.push_back(0x80020049);
 clear_push.push_back(0x800000b8);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(clear_push,clear_entry());});
 check(nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==24 &&
       clipped_hash==sha256_bytes({rt,rt+512}));
 clear_push=valid_clear;
 clear_push.push_back(0x80020049);
 clear_push.push_back(0x800000b8);
 check(!submit_words(clear_push,clear_entry()) && !ioctl_reply[8] && nv.last_gpu_completion.fence_after==26);
 check(nv.last_gpu_completion.uncompressed_surfaces==std::vector<uint64_t>{rt_va} &&
       clipped_hash==sha256_bytes({rt,rt+512}));
 // B197 NOTIFY: timestamp-first (not semaphore layout), status release last.
 const uint64_t notify_va=mapping.address+0x580;
 auto *notice=cache_byte+0x580;
 std::fill_n(notice,16,0xa5);
 std::vector<uint32_t> notification{0x20030041,uint32_t(notify_va>>32),uint32_t(notify_va),0,0x80000040};
 auto notification_entry=[&]{return (uint64_t(notification.size())<<42)|(mapping.address+0x100);};
 auto notify_fence=nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value;
 // Invalid mode, address, and later unsupported method must not publish anything.
 notification[3]=2;
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(notification,notification_entry());});
 notification[3]=0;notification[2]=uint32_t(notify_va+1);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(notification,notification_entry());});
 notification[2]=uint32_t(notify_va);notification[1]=0x100;
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(notification,notification_entry());});
 notification[1]=0xff;
 reject("NVDRV_SUBMIT_GPU_VA",[&]{submit_words(notification,notification_entry());});
 notification[1]=uint32_t(notify_va>>32);notification.push_back(0x80000043);notification[3]=0;
 // second NOTIFY replaced by invalid method, preserving candidate state rollback.
 notification.back()=0x800000ff;
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(notification,notification_entry());});
 check(std::all_of(notice,notice+16,[](auto b){return b==0xa5;}) &&
       nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==notify_fence &&
       !nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.contains({0xb197,0x41}));
 notification.pop_back();
 const auto wake_epoch=nv.nv_notify_epoch;
 check(!submit_words(notification,notification_entry()) && !ioctl_reply[8]);
 const auto &notify_effect=nv.last_gpu_completion.effects.at(0);
 uint64_t notice_timestamp=0;uint64_t notice_status=~0ull;
 memcpy(&notice_timestamp,notice,8);memcpy(&notice_status,notice+8,8);
 check(notify_effect.gpu_va==notify_va && notify_effect.width==16 && notice_timestamp==notify_effect.timestamp && notice_timestamp && notice_status==0);
 check(nv.last_gpu_completion.fence_after==notify_fence+2 && nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x42})==uint32_t(notify_va));
 check(nv.nv_notify_epoch==wake_epoch && nv.resolve(7,0x3000d).nv_devices[4].notify_epoch==0);
 // Observed mode 1, neutral window offsets and cache maintenance from 1S.
 std::fill_n(notice,16,0xa5);
 notification[3]=1;
 notification.insert(notification.end(),{0x2002037e,0,0,0x80000653,0x8000065f,0x800004ce,0x20010087,4});
 notification.push_back(0x800000ff);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(notification,notification_entry());});
 check(nv.nv_notify_epoch==wake_epoch && nv.resolve(7,0x3000d).nv_devices[4].notify_epoch==0 &&
       std::all_of(notice,notice+16,[](auto b){return b==0xa5;}) && nv.last_gpu_completion.fence_after==notify_fence+2);
 notification.pop_back();
 check(!submit_words(notification,notification_entry()) && !ioctl_reply[8]);
 check(nv.nv_notify_epoch==wake_epoch+1 && nv.resolve(7,0x3000d).nv_devices[4].notify_epoch==1 &&
       nv.last_gpu_completion.fence_after==notify_fence+4 && !notice[14] && !notice[15]);
 check(!nv.resolve(7,0x3000d).nv_devices[3].notify_epoch);
 // A notifier interrupt alone does not retire a syncpoint, nor report error.
 const auto fence_epoch_before_notify=nv.nv_fence_epoch;
 std::fill_n(notice,16,0xa5);
 check(!submit_words(notification,notification_entry(),4) && !ioctl_reply[8]);
 check(nv.last_gpu_completion.fence_after==notify_fence+4 && nv.nv_notify_epoch==wake_epoch+2 &&
       nv.nv_fence_epoch==fence_epoch_before_notify && !nv.event_signaled(7,0x30007) && !notice[14] && !notice[15]);
 // Test exact capture of blocked stream, without changing candidate effects.
 static std::vector<uint8_t> captured;
 nv.draw_resource_probe=[](std::string_view label,uint64_t,std::span<const uint8_t> bytes){
   if(label=="blocked-pushbuffer")captured.assign(bytes.begin(),bytes.end());
 };
 notification.push_back(0x800000ff);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_words(notification,notification_entry());});
 check(captured.size()==notification.size()*4 && !memcmp(captured.data(),notification.data(),captured.size()) && nv.nv_notify_epoch==wake_epoch+2);
 nv.draw_resource_probe=nullptr;
 // 1S v3: MRT state and original 902D solid rectangle, using the
 // existing guarded surface journal, not a fake clear of the VI buffer.
 std::vector<uint32_t> rectangle;
 const auto pkt=[&](uint32_t sub,uint32_t method,std::initializer_list<uint32_t> values){
   rectangle.push_back(0x20000000u|(uint32_t(values.size())<<16)|(sub<<13)|method);
   rectangle.insert(rectangle.end(),values);
 };
 pkt(0,0x3eb,{1});pkt(0,0x482,{0});pkt(3,0,{0x902d});
 pkt(3,0x80,{0xcf,0,0,1,0,0,16,8,uint32_t(rt_va>>32),uint32_t(rt_va)});
 pkt(3,0xa4,{0});pkt(3,0xab,{3});pkt(3,0xae,{1});pkt(3,0xba,{2});
 pkt(3,0x150,{0xffffffffu});pkt(3,0x160,{4,0xcf});
 pkt(3,0x180,{2,1,5,3});pkt(3,0xae,{0});
 const auto original_rectangle=rectangle;
 const auto rectangle_entry=[&]{return (uint64_t(rectangle.size())<<42)|(mapping.address+0x100);};
 std::mutex rectangle_mutex;
 unsigned guard_calls=0;
 const StorageCommitGuard rectangle_guard=[&](uint64_t address,size_t size,const std::function<void()> &apply){
   ++guard_calls;check(address==reinterpret_cast<uintptr_t>(rt) && size==512);apply();return true;
 };
 const auto submit_rect=[&](bool guarded,const StorageCommitRangesGuard &ranges_guard={},
                            std::optional<GpuCommitRendezvous> rendezvous={}){
   auto header=kickoff;header[3]=4; // no requested fence increment
   const auto encoded_entry=rectangle_entry();
   memcpy(io,header.data(),sizeof(header));memcpy(io+128,&encoded_entry,sizeof(encoded_entry));
   memcpy(cache_byte+0x100,rectangle.data(),rectangle.size()*4);ioctl_reply=ioctl_wire;
   if(!guarded)return transact_ipc(nv,7,clone_handle,ioctl_bytes);
   std::unique_lock lock(rectangle_mutex);
   return transact_ipc(nv,7,clone_handle,ioctl_bytes,&lock,rectangle_guard,ranges_guard,rendezvous);
 };
 std::fill_n(rt,512,0xa5);
 const auto fence_before_rect=nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value;
 reject("NVDRV_DRAW_CONCURRENCY",[&]{submit_rect(false);});
 check(std::all_of(rt,rt+512,[](auto b){return b==0xa5;}));
 rectangle.push_back(0x800000ff);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true);});
 check(std::all_of(rt,rt+512,[](auto b){return b==0xa5;}) &&
       nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==fence_before_rect &&
       !nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.contains({0xb197,0x3eb}));
 rectangle=original_rectangle;
 check(!submit_rect(true) && !ioctl_reply[8]);
 const auto &rect=nv.last_gpu_completion.rectangles.at(0);
 check(rect.zeta && rect.changed_pixels==6 && rect.pixel==0xffffffffu && rect.format==0xcf &&
       rect.after_hash==sha256_bytes({rt,rt+512}) && rect.before_hash!=rect.after_hash && guard_calls>0);
 check(nv.last_gpu_completion.depth_writes.size()==1 && nv.last_gpu_completion.committed_color_views.empty() &&
       nv.last_gpu_completion.fence_after==fence_before_rect &&
       nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x3eb})==1);
 for(unsigned y=0;y<8;++y)for(unsigned x=0;x<16;++x){
   const auto at=maxwell_gob_offset(x*4,y,64,1);
   const uint8_t expected=(x>=2 && x<5 && y>=1 && y<3)?0xff:0xa5;
   check(std::all_of(rt+at,rt+at+4,[&](auto b){return b==expected;}));
 }
 const auto blit_va=rt_va+1024;
 auto *blit_dst=rt+1024;
 const StorageCommitRangesGuard blit_guard=[&](std::span<const HostRetryRange> ranges,const std::function<void()> &apply){
   check(!ranges.empty() && ranges.size()<=2);
   for(const auto &range:ranges)
     check(range.size==512 && (range.address==reinterpret_cast<uintptr_t>(rt) ||
                range.address==reinterpret_cast<uintptr_t>(blit_dst)));
   apply();
   return true;
 };
 const auto setup_blit=[&](uint64_t destination,bool direct=false){
   rectangle.clear();
   pkt(3,0x80,{0xd5,0,0,1,0,0,4,3,uint32_t(destination>>32),uint32_t(destination)});
   pkt(3,0x8c,{0xd5,0,0,1});pkt(3,0x92,{4,3,uint32_t(rt_va>>32),uint32_t(rt_va)});
   pkt(3,0x223,{1});
   if(direct)pkt(3,0x22c,{0,0,4,3,0,1,0,1,0,0,0,0});
   else pkt(3,0x22c,{0,0,4,3,0,1,0,0xffffffffu,0x80000000,0xffffffffu,0x80000000,2});
 };
 for(uint32_t y=0;y<3;++y)for(uint32_t x=0;x<4;++x)
   rt[maxwell_gob_offset(x*4,y,64,1)]=uint8_t(1+x+4*y);
 std::fill_n(blit_dst,512,0xa5);
 const auto blit_before=sha256_bytes({blit_dst,blit_dst+512});
 setup_blit(blit_va);
 rectangle.push_back(0x800000ff);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true,blit_guard);});
 check(sha256_bytes({blit_dst,blit_dst+512})==blit_before &&
       nv.last_gpu_completion.blits.empty() && ioctl_reply==ioctl_wire);
 rectangle.pop_back();
 check(!submit_rect(true,blit_guard) && !ioctl_reply[8]);
 for(uint32_t y=0;y<3;++y)for(uint32_t x=0;x<4;++x)
   check(blit_dst[maxwell_gob_offset(x*4,y,64,1)]==(x?uint8_t(x+4*(2-y)):0));
 check(blit_dst[maxwell_gob_offset(16,0,64,1)]==0xa5 &&
       nv.last_gpu_completion.blits.at(0).changed_pixels==12 &&
       nv.last_gpu_completion.fence_after==fence_before_rect);
 setup_blit(blit_va,true);
 check(!submit_rect(true,blit_guard));
 for(uint32_t y=0;y<3;++y)for(uint32_t x=0;x<4;++x) {
   const auto offset=maxwell_gob_offset(x*4,y,64,1);
   check(std::memcmp(blit_dst+offset,rt+offset,4)==0);
 }
 check(blit_dst[maxwell_gob_offset(16,0,64,1)]==0xa5);
 check(!submit_rect(true,blit_guard) && nv.last_gpu_completion.blits.at(0).changed_pixels==0 &&
       nv.last_gpu_completion.blits.front().before_hash==nv.last_gpu_completion.blits.front().after_hash);
 // A validação final da passagem única cobre o pushbuffer e o backing.
 // Uma escrita guest entre a leitura e o commit deve invalidar o plano.
 nv.gpu_single_pass=true;
 nv.draw_executor=[](const VulkanDrawInput &)->VulkanDrawOutput {
   throw std::logic_error("blit não emite draw Vulkan");
 };
 setup_blit(blit_va);
 const auto batches_before=nv.resolve(7,0x3000d).nv_devices[4].maxwell.batches;
 const auto contains_range=[](std::span<const HostRetryRange> ranges,const uint8_t *data){
   const auto address=reinterpret_cast<uintptr_t>(data);
   return std::any_of(ranges.begin(),ranges.end(),[&](const auto &r){
     return address>=r.address && address-r.address<r.size;
   });
 };
 unsigned planned_commits=0;
 unsigned blocked_samples=3,blocked_commits=2;
 HostAliasRendezvous draw_rendezvous;
 const GpuCommitRendezvous draw_coordination{draw_rendezvous,0x40004};
 bool change_source=false,change_request=false,change_unused=true;
 const auto unused=cache_byte[0xfc];
 const auto source_pixel=maxwell_gob_offset(0,2,64,1);
 const auto dest_pixel=maxwell_gob_offset(4,0,64,1);
 const StorageCommitRangesGuard single_pass_guard=[&](std::span<const HostRetryRange> ranges,const std::function<void()> &apply){
   if(contains_range(ranges,cache_byte+0x100) && contains_range(ranges,rt) && contains_range(ranges,blit_dst)) {
     if(blocked_commits) {
       check(draw_rendezvous.owner()==(blocked_commits==2?0u:draw_coordination.executor));
       --blocked_commits;
       check(ioctl_reply==ioctl_wire && blit_dst[dest_pixel]==0xa5 &&
             nv.resolve(7,0x3000d).nv_devices[4].maxwell.batches==batches_before);
       return false;
     }
     ++planned_commits;
     check(ioctl_reply==ioctl_wire && nv.last_gpu_completion.fence_after==fence_before_rect);
     if(change_source)rt[source_pixel]=0x71;
     if(change_request) {ioctl_reply[0]=2;ioctl_reply[1]=0;}
     if(change_unused)++cache_byte[0xfc];
   } else if(contains_range(ranges,cache_byte+0x100) && blocked_samples) {
     check(draw_rendezvous.owner()==(blocked_samples==3?0u:draw_coordination.executor));
     --blocked_samples;
     return false;
   }
   apply();return true;
 };
 std::fill_n(blit_dst,512,0xa5);
 check(!submit_rect(true,single_pass_guard,draw_coordination) && !blocked_samples && !blocked_commits &&
       planned_commits==1 && blit_dst[dest_pixel]==9 && !draw_rendezvous.owner());
 check(cache_byte[0xfc]==uint8_t(unused+1));
 cache_byte[0xfc]=unused;
 change_unused=false;
 change_source=true;
 check(!submit_rect(true,single_pass_guard) && planned_commits==3 && blit_dst[dest_pixel]==0x71 &&
       nv.resolve(7,0x3000d).nv_devices[4].maxwell.batches==batches_before+2);
 change_source=false;
 change_request=true;
 reject("NVDRV_DRAW_STALE",[&]{submit_rect(true,single_pass_guard);});
 check(planned_commits==4 && !nv.resolve(7,clone_handle).remote_closed &&
       nv.resolve(7,0x3000d).nv_devices[4].maxwell.batches==batches_before+2);
 nv.gpu_single_pass=false;
 nv.draw_executor=nullptr;
 setup_blit(rt_va);reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true,blit_guard);});
 // RG16F original usa R e G em binary16. O exemplo mascara G e preserva padding.
 std::fill_n(rt,512,0xa5);
 rectangle=valid_clear;
 rectangle[8]=0xde;
 rectangle.back()=0x80140674;
 rectangle.push_back(0x80000585);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true);});
 check(std::all_of(rt,rt+512,[](uint8_t v){return v==0xa5;}) && ioctl_reply==ioctl_wire);
 rectangle.pop_back();
 check(!submit_rect(true) && !ioctl_reply[8] && nv.last_gpu_completion.fence_after==fence_before_rect);
 const auto &rg_clear=nv.last_gpu_completion.color_clears.at(0);
 check(rg_clear.format==0xde && rg_clear.rgba==0x3c00 && rg_clear.channels==1 && rg_clear.changed_pixels==6 &&
       rt[24]==0 && rt[25]==0x3c && rt[26]==0xa5 && rt[27]==0xa5 && rt[0]==0xa5 &&
       rg_clear.expected_hash==sha256_bytes({rt,rt+512}));
 const auto upload_va=rt_va+0x2000;
 auto *upload_dst=rt+0x2000;
 const StorageCommitRangesGuard upload_guard=[&](std::span<const HostRetryRange> ranges,const std::function<void()> &apply){
   check(ranges.size()==1 && ranges.front().address==reinterpret_cast<uintptr_t>(upload_dst) &&
         ranges.front().size==4096);
   apply();return true;
 };
 std::fill_n(upload_dst,4096,0xa5);
 rectangle.clear();pkt(2,0,{0xa140});
 pkt(2,0x60,{4096,1,uint32_t(upload_va>>32),uint32_t(upload_va)});
 pkt(2,0x6c,{0x1011});
 rectangle.push_back(0x60000000u|(1024u<<16)|(2u<<13)|0x6d);
 for(uint32_t i=0;i<1024;++i)rectangle.push_back(0x80203040u+i);
 rectangle.push_back(0x800000ff);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true,upload_guard);});
 check(std::all_of(upload_dst,upload_dst+4096,[](uint8_t v){return v==0xa5;}) && ioctl_reply==ioctl_wire);
 rectangle.pop_back();
 reject("NVDRV_DRAW_CONCURRENCY",[&]{submit_rect(false);});
 check(!submit_rect(true,upload_guard) && !ioctl_reply[8] &&
       nv.last_gpu_completion.inline_upload_bytes==4096 &&
       nv.last_gpu_completion.fence_after==fence_before_rect);
 for(uint32_t i:{0u,511u,1023u}) {
   uint32_t result=0;std::memcpy(&result,upload_dst+i*4,sizeof(result));
   check(result==0x80203040u+i);
 }
 const StorageCommitRangesGuard tiled_upload_guard=[&](std::span<const HostRetryRange> ranges,
                                                        const std::function<void()> &apply){
   check(ranges.size()==1 && ranges.front().address==reinterpret_cast<uintptr_t>(upload_dst) &&
         ranges.front().size==1024);
   apply();
   return true;
 };
 std::fill_n(upload_dst,1024,0xa5);
 rectangle.clear();
 pkt(2,0x60,{64,2,uint32_t(upload_va>>32),uint32_t(upload_va)});
 pkt(2,0x65,{0,64,16,1,0,0,7});pkt(2,0x6c,{0x1000});
 rectangle.push_back(0x60000000u|(32u<<16)|(2u<<13)|0x6d);
 for(uint32_t i=0;i<32;++i)rectangle.push_back(0x80203040u+i);
 rectangle.push_back(0x800000ff);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true,tiled_upload_guard);});
 check(std::all_of(upload_dst,upload_dst+1024,[](uint8_t v){return v==0xa5;}) &&
       ioctl_reply==ioctl_wire);
 rectangle.pop_back();
 check(!submit_rect(true,tiled_upload_guard) && !ioctl_reply[8] &&
       nv.last_gpu_completion.inline_upload_bytes==128 &&
       nv.last_gpu_completion.fence_after==fence_before_rect);
 std::array<uint8_t,1024> expected_tiled;
 expected_tiled.fill(0xa5);
 for(uint32_t i=0;i<32;++i) {
   const uint32_t word=0x80203040u+i;
   const auto offset=maxwell_gob_offset((i%16)*4,7+i/16,64,1);
   std::memcpy(expected_tiled.data()+offset,&word,4);
 }
 check(std::equal(expected_tiled.begin(),expected_tiled.end(),upload_dst));
 // Uma leitura contígua do journal vê o upload anterior e o semáforo
 // sobreposto, preservando as words fora das duas linhas do upload tiled.
 rectangle.clear();
 pkt(2,0x60,{4096,1,uint32_t(upload_va>>32),uint32_t(upload_va)});
 pkt(2,0x6c,{0x1011});
 rectangle.push_back(0x60000000u|(1024u<<16)|(2u<<13)|0x6d);
 for(uint32_t i=0;i<1024;++i)rectangle.push_back(0x80203040u+i);
 pkt(6,4,{uint32_t(upload_va>>32),uint32_t(upload_va+4),0x11223344,0x01000002});
 pkt(2,0x60,{64,2,uint32_t(upload_va>>32),uint32_t(upload_va)});
 pkt(2,0x65,{0,64,16,1,0,0,7});pkt(2,0x6c,{0x1000});
 rectangle.push_back(0x60000000u|(32u<<16)|(2u<<13)|0x6d);
 for(uint32_t i=0;i<32;++i)rectangle.push_back(0x90a0b0c0u+i);
 std::array<uint32_t,1024> expected_mixed{};
 for(uint32_t i=0;i<expected_mixed.size();++i)expected_mixed[i]=0x80203040u+i;
 expected_mixed[1]=0x11223344;
 for(uint32_t i=0;i<32;++i) {
   const auto offset=maxwell_gob_offset((i%16)*4,7+i/16,64,1);
   expected_mixed[offset/4]=0x90a0b0c0u+i;
 }
 const auto upload_dst_address=reinterpret_cast<uintptr_t>(upload_dst);
 const StorageCommitRangesGuard mixed_upload_guard=[&](std::span<const HostRetryRange> ranges,
                                                        const std::function<void()> &apply){
   check(!ranges.empty() && std::all_of(ranges.begin(),ranges.end(),[&](const HostRetryRange &range){
     return range.address>=upload_dst_address && range.address-upload_dst_address<=4096 &&
            range.size<=4096-(range.address-upload_dst_address);
   }));
   apply();
   return true;
 };
 check(!submit_rect(true,mixed_upload_guard) &&
       std::memcmp(expected_mixed.data(),upload_dst,4096)==0 &&
       nv.last_gpu_completion.fence_after==fence_before_rect);
 const StorageCommitRangesGuard acquire_guard=[&](std::span<const HostRetryRange> ranges,
                                                   const std::function<void()> &apply){
   check(ranges.size()==1 && ranges.front().address==reinterpret_cast<uintptr_t>(upload_dst) &&
         ranges.front().size==4);
   apply();
   return true;
 };
 std::fill_n(upload_dst,4,0);
 rectangle.clear();
 pkt(6,4,{uint32_t(upload_va>>32),uint32_t(upload_va),0x22,0x1004});
 reject("NVDRV_SEMAPHORE_PENDING",[&]{submit_rect(true,acquire_guard);});
 check(!upload_dst[0] && ioctl_reply==ioctl_wire);
 rectangle.clear();
 pkt(6,4,{uint32_t(upload_va>>32),uint32_t(upload_va),0x23,0x01000002});
 pkt(6,6,{0x22,0x1004});
 check(!submit_rect(true,acquire_guard) && upload_dst[0]==0x23 && !ioctl_reply[8] &&
       nv.last_gpu_completion.fence_after==fence_before_rect);
 // A guarda chega após o decode inicial. Mudança real dos bytes do stream
 // invalida o memo, inclusive mantendo o mesmo endereço e tamanho da entry.
 const StorageCommitRangesGuard changed_stream=[&](std::span<const HostRetryRange> ranges,
                                                   const std::function<void()> &apply){
   const uint32_t release=0x27;
   memcpy(cache_byte+0x100+3*sizeof(uint32_t),&release,sizeof(release));
   return acquire_guard(ranges,apply);
 };
 check(!submit_rect(true,changed_stream) && upload_dst[0]==0x27 &&
       nv.last_gpu_completion.fence_after==fence_before_rect);
 // Full physical geometry: 1120x630, 16 GOBs, padding remains untouched.
 const auto large_geometry=DepthGeometry::make(1120,630,4);
 check(large_geometry && large_geometry->span==2867200);
 std::vector<uint8_t> large_initial(large_geometry->span,0xa5);
 const auto large_clear=stage_depth_clear(*large_geometry,large_initial,{0,0,1120,630},0xffffff,0xff,0xff);
 check(large_clear && large_clear->changed_pixels==705600 && large_clear->bytes.size()==2867200);
 check(std::count(large_clear->bytes.begin(),large_clear->bytes.end(),0xff)==705600*4 &&
       std::count(large_clear->bytes.begin(),large_clear->bytes.end(),0xa5)==1120*10*4 &&
       std::all_of(large_initial.begin(),large_initial.end(),[](auto b){return b==0xa5;}));
 // Reject the non-neutral sparse Zeta setting and unsupported MRT bits.
 rectangle={0x200103eb,2};reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true);});
 rectangle={0x20010482,1};reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true);});
 // Reject a partial rectangle, even if earlier coordinates are present in state.
 rectangle.clear();pkt(3,0x183,{3});reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true);});
 // ZT_SIZE_C array-size-one control, preserving stencil/padding.
 rectangle.clear();pkt(0,0x49,{0});pkt(0,0x3f8,{uint32_t(rt_va>>32),uint32_t(rt_va),0x14,0});
 pkt(0,0x48a,{16,8,0x10001});pkt(0,0x54e,{1});pkt(0,0x5e7,{0});
 pkt(0,0x574,{0});pkt(0,0x43e,{0});pkt(0,0x364,{0x3f800000});
 pkt(0,0x3fd,{16u<<16,8u<<16});pkt(0,0x674,{1});
 const auto zonly_words=rectangle;
 std::fill_n(rt,512,0xa5);
 check(!submit_rect(true) && !ioctl_reply[8]);
 check(nv.last_gpu_completion.depth_writes.size()==1 && nv.last_gpu_completion.depth_writes.front().changed_pixels==128);
 for(unsigned i=0;i<512;i+=4)check(rt[i]==0xa5 && rt[i+1]==0xff && rt[i+2]==0xff && rt[i+3]==0xff);
 std::fill_n(rt,512,0xa5);
 rectangle.clear();pkt(0,0x651,{0});pkt(0,0x556,{0});pkt(0,0x674,{1});
 check(!submit_rect(true) && !ioctl_reply[8] && nv.last_gpu_completion.depth_writes.empty() &&
       std::all_of(rt,rt+512,[](uint8_t value){return value==0xa5;}));
 rectangle.clear();pkt(0,0x556,{2});pkt(0,0x674,{1});
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true);});
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x556})==0);
 rectangle.clear();pkt(0,0x556,{2});pkt(0,0x674,{0});
 check(!submit_rect(true) && !ioctl_reply[8] && nv.last_gpu_completion.depth_writes.empty() &&
       std::all_of(rt,rt+512,[](uint8_t value){return value==0xa5;}));
 rectangle.clear();pkt(0,0x651,{1});pkt(0,0x674,{1});
 check(!submit_rect(true) && !ioctl_reply[8] && nv.last_gpu_completion.depth_writes.front().changed_pixels==128);
 rectangle.clear();pkt(0,0x651,{0});pkt(0,0x556,{1});pkt(0,0x674,{1});
 check(!submit_rect(true) && !ioctl_reply[8] && nv.last_gpu_completion.depth_writes.size()==1);
 rectangle=zonly_words;rectangle[0]=0x20010049; // explicit track mode remains.
 pkt(0,0x48c,{0x10002});pkt(0,0x674,{1});
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true);});
 // 1S v4: ZCull storage is a validated virtual receipt, not physical metadata.
 rectangle.clear();pkt(0,0x49,{0});
 pkt(0,0x1fa,{uint32_t(metadata_va>>32),uint32_t(metadata_va),uint32_t((metadata_va+0x10000)>>32),uint32_t(metadata_va+0x10000)});
 pkt(0,0xbe,{0x0800b000});pkt(0,0xbe,{0x0500580f});pkt(0,0xbf,{1});
 pkt(0,0x519,{0});pkt(0,0x656,{0});pkt(0,0x54c,{2});
 pkt(0,0x3ee,{5});pkt(0,0x4b5,{0x1d01});
 const auto store_words=rectangle;
 const auto full_metadata_hash=sha256_bytes({metadata_bytes,metadata_bytes+0x10000});
 rectangle.push_back(0x800000ff);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(false);});
 check(!nv.resolve(7,0x3000d).nv_devices[4].maxwell.virtual_zcull_store &&
       nv.resolve(7,0x3000d).nv_devices[4].maxwell.zcull_stats_epoch==0 &&
       nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==fence_before_rect &&
       sha256_bytes({metadata_bytes,metadata_bytes+0x10000})==full_metadata_hash);
 rectangle=store_words;
 check(!submit_rect(false) && !ioctl_reply[8]);
 const auto &zstate=nv.resolve(7,0x3000d).nv_devices[4].maxwell;
 check(zstate.virtual_zcull_store && zstate.virtual_zcull_store->map==100 && zstate.virtual_zcull_store->size==0x10000 &&
       zstate.zcull_stats_epoch==1 && zstate.zcull_subregions.size()==2 && zstate.conservative_zcull.empty());
 check(nv.last_gpu_completion.virtual_zcull_stores.size()==1 && nv.last_gpu_completion.virtual_zcull_invalidations==1 &&
       nv.last_gpu_completion.virtual_zcull_stats_resets==1 && nv.last_gpu_completion.fence_after==fence_before_rect &&
       sha256_bytes({metadata_bytes,metadata_bytes+0x10000})==full_metadata_hash);
 rectangle.clear();pkt(0,0x1fa,{0x100});reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(false);});
 rectangle.clear();pkt(0,0x1fd,{uint32_t(metadata_va)});pkt(0,0x519,{0});reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(false);});
 rectangle.clear();pkt(0,0x1fd,{uint32_t(metadata_va+0xff00)});pkt(0,0x540,{0});
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(false);});
 rectangle.clear();pkt(0,0x1fd,{uint32_t(metadata_va+0x10000)});pkt(0,0x540,{0});
 rectangle.push_back(0x800000ff);
 reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(false);});
 check(nv.last_gpu_completion.virtual_zcull_loads.empty() && ioctl_reply==ioctl_wire);
 rectangle.pop_back();
 check(!submit_rect(false) && !ioctl_reply[8] &&
       nv.last_gpu_completion.virtual_zcull_loads.size()==1 &&
       nv.last_gpu_completion.virtual_zcull_loads.front().va==metadata_va);
 rectangle.clear();pkt(0,0x56e,{1});reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(false);});
 rectangle.clear();pkt(0,0x49,{0});pkt(0,0x4c7,{0,0,0x3f000000,0});
 pkt(0,0x4d0,{0x8006,0x4302,0x4303,0x8006,0x4302});
 pkt(0,0x4d6,{0x4303,0,0});
 check(!submit_rect(false) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.shadow_registers.at(0x4c9)==0x3f000000 &&
       nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x4d6})==0x4303 &&
       nv.last_gpu_completion.draws.empty());
 rectangle.clear();pkt(0,0x591,{0,0xffff});pkt(0,0x448,{0xffffff00,~0u,~0u,~0u});
 pkt(0,0x5f2,{0,0x8000,0,0x8fff,1});pkt(0,0x87,{0x1011});
 const auto index_setup=rectangle;
 pkt(0,0x5f6,{3});reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(false);});
 check(ioctl_reply==ioctl_wire);
 rectangle=index_setup;
 check(!submit_rect(false) && !ioctl_reply[8] && nv.last_gpu_completion.draws.empty() &&
       nv.resolve(7,0x3000d).nv_devices[4].maxwell.shadow_registers.at(0x5f6)==1);
 rectangle.clear();pkt(0,0x448,{0});check(!submit_rect(false) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.virtual_zcull_store->va==metadata_va &&
       sha256_bytes({metadata_bytes,metadata_bytes+0x10000})==full_metadata_hash);
 // 1S v5: guest MME READ consumes initial polygon state and later
 // explicit writes, including shadow restoration, not arbitrary zeroes.
 const auto macro_read=[&](uint32_t source,uint32_t destination){
   rectangle.insert(rectangle.end(),{0x20020047,6,256,0xa0040045,256,
     (destination<<14)|0x21,(source<<14)|0xc5,0x10,0x80000e0c});
 };
 rectangle.clear();pkt(0,0x49,{0});macro_read(0x36c,0x36b);
 check(!submit_rect(false) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x36b})==0x1b02 &&
       !nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.contains({0xb197,0x36c}));
 rectangle.clear();pkt(0,0x49,{2});pkt(0,0x36c,{0x1b01});macro_read(0x36c,0x36b);
 check(!submit_rect(false) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x36b})==0x1b01);
 rectangle.clear();pkt(0,0x49,{3});pkt(0,0x36c,{0x1b00});pkt(0,0x49,{2});macro_read(0x36c,0x36b);
 check(!submit_rect(false) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x36b})==0x1b02);
 rectangle.clear();pkt(0,0x49,{0});pkt(0,0x36c,{0x1b00});macro_read(0x36c,0x36b);
 check(!submit_rect(false) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x36b})==0x1b00);
 rectangle.clear();pkt(0,0x49,{2});pkt(0,0x36c,{0x1b01});pkt(0,0x49,{3});pkt(0,0x36c,{0x1b02});
 pkt(0,0x49,{2});macro_read(0x36c,0x36b);
 check(!submit_rect(false) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x36b})==0x1b00);
 rectangle.clear();pkt(0,0x36c,{0x1234});reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(false);});
 rectangle.clear();pkt(0,0x49,{0});macro_read(0xd04,0xd08);
 check(!submit_rect(false) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0xd08})==0 &&
       !nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.contains({0xb197,0xd04}));
 rectangle.clear();pkt(0,0xd04,{0x12345678});macro_read(0xd04,0xd08);
 check(!submit_rect(false) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0xd08})==0x12345678);
 // 1T v2: optional shader stages modeled as disabled, retaining stage ID.
 for(uint32_t stage:{0x820u,0x830u,0x840u}) {
   rectangle.clear();pkt(0,0x49,{0});macro_read(stage,0xd08);
   check(!submit_rect(false) && !ioctl_reply[8]);
   check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0xd08})==stage-0x800);
 }
 rectangle.clear();pkt(0,0x840,{0x41});macro_read(0x840,0xd08);
 check(!submit_rect(false) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0xd08})==0x41);
 rectangle.clear();pkt(0,0x840,{0x40});check(!submit_rect(false) && !ioctl_reply[8]);
 // DELAY é um comando no fluxo. O ajuste VPC seguinte é estado que o MME pode ler.
 rectangle.clear();pkt(0,0x49,{0});pkt(0,0x689,{19});pkt(0,0x3c5,{0x12345678});
 pkt(0,0x689,{23});macro_read(0x3c5,0xd08);
 check(!submit_rect(false) && !ioctl_reply[8]);
 const auto &vpc_state=nv.resolve(7,0x3000d).nv_devices[4].maxwell;
 check(vpc_state.registers.at({0xb197,0xd08})==0x12345678 &&
       vpc_state.shadow_registers.at(0x3c5)==0x12345678 &&
       !vpc_state.shadow_registers.contains(0x689) &&
       nv.last_gpu_completion.pipeline_delays==2 && nv.last_gpu_completion.pipeline_delay_payload==42 &&
       nv.last_gpu_completion.fence_after==fence_before_rect);
 rectangle.clear();pkt(0,0x689,{7});pkt(0,0x3c5,{0});macro_read(0xff,0xd08);
 reject("NVDRV_MME_READ",[&]{submit_rect(false);});
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x3c5})==0x12345678 &&
       nv.last_gpu_completion.pipeline_delays==2 && ioctl_reply==ioctl_wire);
 rectangle.clear();pkt(0,0x370,{0,1});macro_read(0x371,0xd08);
 check(!submit_rect(false) && !ioctl_reply[8]);
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0xd08})==1 &&
       nv.last_gpu_completion.pipeline_delays==0);
 rectangle.clear();pkt(0,0x371,{2});reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(false);});
 rectangle.clear();macro_read(0xd7f,0xd08);reject("NVDRV_MME_READ",[&]{submit_rect(false);});
 {
   constexpr uint64_t source_va=0x610000000ull,destination_va=0x610080000ull;
   constexpr uint64_t source_cpu=heap+0x910000,destination_cpu=heap+0x960000;
   constexpr uint32_t bytes=0x40000,width=512,rows=512;
   auto &devices=nv.resolve(7,0x3000d).nv_devices;
   devices[2].maps.push_back({200,bytes,source_cpu,4096});
   devices[2].maps.push_back({201,bytes,destination_cpu,4096});
   devices[3].mappings.push_back({source_va,bytes,0,200,0,false});
   devices[3].mappings.push_back({destination_va,bytes,0,201,0xfe,false});
   auto *source=const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(source_cpu,bytes)));
   auto *destination=const_cast<uint8_t*>(static_cast<const uint8_t*>(space.resolve(destination_cpu-1,bytes+2)))+1;
   std::fill_n(destination-1,bytes+2,0xa5);
   for(uint32_t i=0;i<bytes;++i)source[i]=uint8_t((i^(i>>7))+(i>>11));
   const auto source_before=sha256_bytes({source,bytes});
   const StorageCommitRangesGuard dma_guard=[&](std::span<const HostRetryRange> ranges,const std::function<void()> &apply){
     check(ranges.size()==2 && ranges[0].address==source_cpu && ranges[0].size==bytes &&
           ranges[1].address==destination_cpu && ranges[1].size==bytes);
     apply();
     return true;
   };
   rectangle.clear();
   // A cópia deve enxergar o report anterior no overlay, antes da publicação.
   pkt(0,0,{0xb197});
   pkt(0,0x6c0,{uint32_t(source_va>>32),uint32_t(source_va),0x78563412,0x1000f010});
   pkt(4,0,{0xb0b5});
   pkt(4,0x100,{uint32_t(source_va>>32),uint32_t(source_va),uint32_t(destination_va>>32),uint32_t(destination_va),
                width,0,width,rows});
   pkt(4,0x1c3,{0x1040,width,rows,1,0,0});
   pkt(4,0xc0,{0x286});
   reject("NVDRV_DRAW_CONCURRENCY",[&]{submit_rect(false);});
   pkt(4,0xff,{0});
   reject("NVDRV_PUSHBUFFER_BACKEND",[&]{submit_rect(true,dma_guard);});
   check(std::all_of(destination-1,destination+bytes+1,[](auto b){return b==0xa5;}) &&
         sha256_bytes({source,bytes})==source_before && ioctl_reply==ioctl_wire);
   rectangle.resize(rectangle.size()-2);
   check(!submit_rect(true,dma_guard) && !ioctl_reply[8] && nv.last_gpu_completion.fence_after==fence_before_rect);
   constexpr unsigned sectors[8][4]={{0,32,256,288},{16,48,272,304},{64,96,320,352},{80,112,336,368},
                                      {128,160,384,416},{144,176,400,432},{192,224,448,480},{208,240,464,496}};
   std::vector<uint8_t> expected(bytes);
   for(uint32_t y=0;y<rows;++y)for(uint32_t x=0;x<width;++x) {
     const auto gob=((y/128)*(width/64)+x/64)*16+(y%128)/8;
     expected[gob*512+sectors[y%8][(x%64)/16]+x%16]=source[y*width+x];
   }
   check(std::equal(expected.begin(),expected.end(),destination) && destination[-1]==0xa5 &&
         destination[bytes]==0xa5 && nv.last_gpu_completion.dma_copies.size()==1 &&
         source[0]==0x12 && source[1]==0x34 && source[2]==0x56 && source[3]==0x78 &&
         nv.last_gpu_completion.dma_copies.front().expected_hash==sha256_bytes(expected));
   auto &after=nv.resolve(7,0x3000d).nv_devices;
   after[2].maps.resize(after[2].maps.size()-2);
   after[3].mappings.resize(after[3].mappings.size()-2);
 }
 static std::string channel_capture;
 nv.draw_resource_probe=[](std::string_view label,uint64_t,std::span<const uint8_t> bytes){
   if(label=="blocked-channel-state")channel_capture.assign(reinterpret_cast<const char*>(bytes.data()),bytes.size());
 };
 const auto before_mme=nv.resolve(7,0x3000d).nv_devices[4].maxwell.mme_code;
 rectangle.clear();pkt(0,0x36c,{0x1b02});macro_read(0xff,0x36b);
 try {submit_rect(false);check(false);} catch(const Error &e) {
   check(e.code=="NVDRV_MME_READ" && std::string(e.what()).find("mme_slot=6")!=std::string::npos &&
         std::string(e.what()).find("mme_trace=?:101:ff:0")!=std::string::npos);
 }
 check(nv.resolve(7,0x3000d).nv_devices[4].maxwell.registers.at({0xb197,0x36c})==0x1b00 &&
       nv.resolve(7,0x3000d).nv_devices[4].maxwell.mme_code==before_mme &&
       nv.resolve(7,0x3000d).nv_devices[4].syncpoint_value==fence_before_rect && ioctl_reply==ioctl_wire);
 check(channel_capture.find("\"schema\":1")!=std::string::npos &&
       channel_capture.find("[45463,876,6912]")!=std::string::npos &&
       channel_capture.find("\"mme_code\":[")!=std::string::npos);
 nv.draw_resource_probe=nullptr;
 close_reply=close_wire;close_reply[8]=5;
 check(!transact_ipc(nv,7,clone_handle,close_bytes) && !close_reply[8]);
 auto &reused=nv.resolve(7,0x3000d).nv_devices[4];
 check(reused.type==NvDevice::None && reused.gpfifo.empty() &&
       reused.maxwell.gr_registers.empty() && reused.maxwell.gr_deferred_effects.empty() &&
       reused.maxwell.conservative_zcull.empty() && reused.maxwell.shadow_registers.empty() && !reused.priority);
 reused.type=NvDevice::GpuChannel;reused.address_space_fd=4;reused.nvmap_fd=3;
 fifo_input[1]=1;fifo_input[2]=1;memcpy(io,fifo_input.data(),32);
 check(ioctl_fifo()==2);
 fifo_input[2]=0;memcpy(io,fifo_input.data(),32);
 check(ioctl_fifo()==0 && nv.resolve(7,0x3000d).nv_devices[4].syncpoint_id==kFirstChannelSyncpoint+1);
 ioctl_wire={};ioctl_wire[0]=0x01110006;ioctl_wire[1]=0xc0b;
 descriptor(4,ioctl_address,4);
 ioctl_wire[12]=0x49434653;ioctl_wire[13]=1;ioctl_wire[14]=1;
 ioctl_wire[16]=5;ioctl_wire[17]=0x4004480d;
 uint32_t priority=100;
 memcpy(io,&priority,sizeof(priority));ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8] &&
       nv.resolve(7,0x3000d).nv_devices[4].priority==100);
 priority=101;
 memcpy(io,&priority,sizeof(priority));ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && ioctl_reply[8]==4 &&
       nv.resolve(7,0x3000d).nv_devices[4].priority==100);
 // Test cancellation/unregister and unmap against isolated VA (existing map remains).
 ioctl_wire={};ioctl_wire[0]=0x01110006;ioctl_wire[1]=0xc0b;
 descriptor(4,ioctl_address,16);descriptor(7,ioctl_address,16);
 ioctl_wire[12]=0x49434653;ioctl_wire[13]=1;ioctl_wire[14]=1;ioctl_wire[16]=6;ioctl_wire[17]=0xc010001e;
 wait={kFirstChannelSyncpoint+1,1,UINT32_MAX,0};memcpy(io,wait.data(),16);ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && ioctl_reply[8]==5);
 ioctl_wire[16]=6;ioctl_wire[17]=0xc004001c;descriptor(4,ioctl_address,4);descriptor(7,ioctl_address,4);
 uint32_t event_id=0x10000000;memcpy(io,&event_id,4);ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8] && nv.resolve(7,0x3000d).nv_devices[5].fence_slots.empty());
 event_id=0;memcpy(io,&event_id,4);ioctl_wire[17]=0xc0040020;ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8] && !nv.is_nv_fence_event(7,event_handle) && !nv.is_nv_fence_event(7,event_copy));
 auto &as_test=nv.resolve(7,0x3000d).nv_devices[3];
 auto extra=mapping;extra.address=0x590000000ull;as_test.mappings.push_back(extra);
 const auto maps_before=as_test.mappings.size();
 ioctl_wire[16]=4;ioctl_wire[17]=0xc0084105;descriptor(4,ioctl_address,8);descriptor(7,ioctl_address,8);
 uint64_t bad_va=extra.address+4;memcpy(io,&bad_va,8);ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && ioctl_reply[8]==4 && nv.resolve(7,0x3000d).nv_devices[3].mappings.size()==maps_before);
 memcpy(io,&extra.address,8);ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && !ioctl_reply[8] && nv.resolve(7,0x3000d).nv_devices[3].mappings.size()==maps_before-1);
 ioctl_reply=ioctl_wire;
 check(!transact_ipc(nv,7,clone_handle,ioctl_bytes) && ioctl_reply[8]==4);
 nv.close(7,0x3000d);
 check(space.transfer_memory()[0].service_references==1 && query_process_memory(recreated,7,heap).permission==0);
 nv.close(7,clone_handle);
 check(query_process_memory(recreated,7,heap).permission==3 && !space.transfer_memory()[0].handle);
 space.clear();check(mincore(reinterpret_cast<void*>(heap),4096,&residency)!=0);
 Context c{};c.pc=0x1000;c.x[18]=0x77;c.x[30]=0x3000;c.x[31]=0x4000;Site site{SiteKind::Svc,c.pc,4,0,0xd4000081,{}};apply_memory_reply(c,site,0);check(c.pc==0x1004 && !c.x[0] && c.x[18]==0x77 && c.x[30]==0x3000 && c.x[31]==0x4000);
 std::cout<<"{\"status\":\"PASS\",\"checks\":"<<checks<<",\"strategy\":\"MODELED_EXCLUSIVE_ACCESS_EQUIVALENT\",\"source_read_write_faults\":true,\"rollback\":true,\"unmap_reversal\":true,\"shared_heap_backing\":true}\n";
}
