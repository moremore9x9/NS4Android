#include "nce/nvn_objects.hpp"
#include <array>
namespace ns4::nce {
namespace {
// Design adapted from the P5R NVN object/driver-getter separation at
// c1ac91102749e2335971aaad658b70f20270feab, runtime/src/nvn/nvn_objects.cpp.
// This implementation mirrors successful native objects instead of replacing
// their GPU addresses or layout. No donor object may reach the native queue.
constexpr NvnObjectField pool[]={{"nvnMemoryPoolBuilderGetMemory",""},{"nvnMemoryPoolBuilderGetSize","nvnMemoryPoolGetSize"},{"nvnMemoryPoolBuilderGetFlags","nvnMemoryPoolGetFlags",true}};
constexpr NvnObjectField buffer[]={{"nvnBufferBuilderGetMemoryPool","nvnBufferGetMemoryPool"},{"nvnBufferBuilderGetMemoryOffset","nvnBufferGetMemoryOffset"},{"nvnBufferBuilderGetSize","nvnBufferGetSize"}};
constexpr NvnObjectField texture[]={{"nvnTextureBuilderGetMemoryPool","nvnTextureGetMemoryPool"},{"nvnTextureBuilderGetMemoryOffset","nvnTextureGetMemoryOffset"},{"nvnTextureBuilderGetWidth","nvnTextureGetWidth",true},{"nvnTextureBuilderGetHeight","nvnTextureGetHeight",true},{"nvnTextureBuilderGetDepth","nvnTextureGetDepth",true},{"nvnTextureBuilderGetLevels","nvnTextureGetLevels",true},{"nvnTextureBuilderGetFormat","nvnTextureGetFormat",true},{"nvnTextureBuilderGetTarget","nvnTextureGetTarget",true},{"nvnTextureBuilderGetFlags","nvnTextureGetFlags",true},{"nvnTextureBuilderGetSamples","nvnTextureGetSamples",true}};
constexpr NvnObjectSchema schemas[]={{NvnObjectKind::Pool,"nvnMemoryPoolInitialize","nvnMemoryPoolFinalize",pool},{NvnObjectKind::Buffer,"nvnBufferInitialize","nvnBufferFinalize",buffer},{NvnObjectKind::Texture,"nvnTextureInitialize","nvnTextureFinalize",texture}};
uint64_t normalized(const NvnObjectField &f,uint64_t v){return f.narrow?uint32_t(v):v;}
}
std::span<const NvnObjectSchema> nvn_object_schemas(){return schemas;}
const NvnObjectSchema *nvn_object_init(std::string_view name){for(auto &s:schemas)if(name==s.init)return &s;return nullptr;}
const NvnObjectSchema *nvn_object_finalize(std::string_view name){for(auto &s:schemas)if(name==s.finalize)return &s;return nullptr;}
std::optional<NvnObjectQuery> nvn_object_query(std::string_view name){if(!name.empty())for(auto &s:schemas)for(size_t i=0;i<s.fields.size();++i)if(s.fields[i].query==name)return NvnObjectQuery{&s,i};return {};}
uint64_t NvnObjects::begin(uint64_t object,const NvnObjectSchema &s){
  erase(object);if(!object||entries_.size()>=65536||next_==UINT64_MAX)return 0;
  auto gen=++next_;entries_.emplace(object,Entry{s.kind,gen,{},{},0,{}});return gen;
}
bool NvnObjects::complete(uint64_t object,uint64_t generation,const NvnObjectSchema &s,std::vector<uint64_t> values,bool success){
  auto it=entries_.find(object);if(it==entries_.end()||it->second.generation!=generation||it->second.kind!=s.kind)return false;
  if(!success||values.size()!=s.fields.size()){entries_.erase(it);return false;}
  for(size_t i=0;i<values.size();++i)values[i]=normalized(s.fields[i],values[i]);
  if(s.kind!=NvnObjectKind::Pool){
    auto pool=entries_.find(values[0]);
    if(pool!=entries_.end()&&pool->second.kind==NvnObjectKind::Pool&&pool->second.values.size()==3)it->second.pool_generation=pool->second.generation;
  }
  it->second.values=std::move(values);it->second.checks.assign(s.fields.size(),0);return true;
}
void NvnObjects::erase(uint64_t object){
  auto found=entries_.find(object);
  if(found!=entries_.end()){descriptors_-=found->second.descriptors.size();entries_.erase(found);}
}
bool NvnObjects::native_descriptor_pool(uint64_t object,NvnObjectKind kind,uint64_t memory,uint64_t offset,uint32_t count) {
  erase(object);
  if(kind!=NvnObjectKind::TexturePool && kind!=NvnObjectKind::SamplerPool)return false;
  const auto pool=snapshot(memory);
  constexpr uint64_t descriptor_size=32;
  if(!object || !count || count>65536 || entries_.size()>=65536 || next_==UINT64_MAX ||
     !pool || pool->kind!=NvnObjectKind::Pool || pool->values.size()!=3 || offset>pool->values[1] ||
     uint64_t(count)*descriptor_size>pool->values[1]-offset)return false;
  entries_.emplace(object,Entry{kind,++next_,{memory,offset,count},{},pool->generation,{}});
  return true;
}

bool NvnObjects::native_sampler(uint64_t object) {
  erase(object);
  if(!object || entries_.size()>=65536 || next_==UINT64_MAX)return false;
  entries_.emplace(object,Entry{NvnObjectKind::Sampler,++next_,{1},{},0,{}});
  return true;
}

bool NvnObjects::register_descriptor(uint64_t pool,uint32_t index,uint64_t object,uint64_t view) {
  auto found=entries_.find(pool);
  if(found==entries_.end())return false;
  auto &entry=found->second;
  if(entry.kind!=NvnObjectKind::TexturePool && entry.kind!=NvnObjectKind::SamplerPool)return false;
  descriptors_-=entry.descriptors.erase(index);
  if(index>=entry.values[2] || descriptors_>=16384)return false;
  const auto resource=snapshot(object);
  if(!resource || resource->kind!=(entry.kind==NvnObjectKind::TexturePool?NvnObjectKind::Texture:NvnObjectKind::Sampler))return false;
  entry.descriptors.emplace(index,NvnDescriptorRef{object,resource->generation,view});
  ++descriptors_;
  return true;
}

std::optional<NvnBackingSpan> NvnObjects::texture_pool_backing(uint64_t object,uint64_t generation) const {
  auto found=entries_.find(object);
  if(found==entries_.end() || found->second.kind!=NvnObjectKind::Texture ||
     found->second.generation!=generation || found->second.values.size()!=10)return {};
  const auto &texture=found->second;
  const auto pool=snapshot(texture.values[0]);
  if(!pool || pool->kind!=NvnObjectKind::Pool || pool->generation!=texture.pool_generation ||
     pool->values.size()!=3 || !pool->values[0] || !pool->values[1] ||
     pool->values[0]>UINT64_MAX-pool->values[1])return {};
  return NvnBackingSpan{pool->values[0],pool->values[1],texture.values[0],pool->generation};
}

bool NvnObjects::texture_storage(uint64_t object,uint64_t generation,uint64_t minimum_size) const {
  const auto pool=texture_pool_backing(object,generation);
  if(!pool)return false;
  const auto offset=entries_.at(object).values[1];
  return minimum_size && offset<=pool->size && minimum_size<=pool->size-offset;
}

std::optional<NvnDescriptorRef> NvnObjects::descriptor(uint64_t pool,uint64_t generation,uint32_t index) const {
  auto found=entries_.find(pool);
  if(found==entries_.end() || found->second.generation!=generation)return {};
  const auto &entry=found->second;
  auto slot=entry.descriptors.find(index);
  if(slot==entry.descriptors.end())return {};
  const auto storage=snapshot(entry.values[0]);
  const auto resource=snapshot(slot->second.object);
  if(!storage || storage->kind!=NvnObjectKind::Pool || storage->generation!=entry.pool_generation ||
     !resource || resource->generation!=slot->second.generation)return {};
  return slot->second;
}
std::optional<NvnObjectSnapshot> NvnObjects::snapshot(uint64_t object) const{
  auto it=entries_.find(object);if(it==entries_.end()||it->second.values.empty())return {};
  return NvnObjectSnapshot{it->second.kind,it->second.generation,it->second.values};
}
std::optional<NvnBackingSpan> NvnObjects::buffer_backing(uint64_t object) const{
  auto b=entries_.find(object);if(b==entries_.end()||b->second.kind!=NvnObjectKind::Buffer||b->second.values.size()!=3||!b->second.pool_generation)return {};
  auto &v=b->second.values;auto p=entries_.find(v[0]);
  if(p==entries_.end()||p->second.kind!=NvnObjectKind::Pool||p->second.generation!=b->second.pool_generation||p->second.values.size()!=3)return {};
  auto &pool=p->second.values;
  if(!pool[0]||!v[2]||v[1]>pool[1]||v[2]>pool[1]-v[1]||pool[0]>UINT64_MAX-v[1]||pool[0]+v[1]>UINT64_MAX-v[2])return {};
  return NvnBackingSpan{pool[0]+v[1],v[2],v[0],p->second.generation};
}
std::optional<NvnQueryValue> NvnObjects::query(uint64_t object,NvnObjectQuery q) const{
  auto it=entries_.find(object);if(!q.schema||it==entries_.end()||it->second.kind!=q.schema->kind||q.index>=it->second.values.size()||q.index>=it->second.checks.size()||it->second.checks[q.index]==2)return {};
  return NvnQueryValue{it->second.generation,it->second.values[q.index],it->second.checks[q.index]==1};
}
bool NvnObjects::verify(uint64_t object,uint64_t gen,NvnObjectQuery q,uint64_t original){
  auto v=query(object,q);if(!v||v->generation!=gen)return false;
  bool same=normalized(q.schema->fields[q.index],original)==v->value;entries_.at(object).checks[q.index]=same?1:2;return same;
}
}
