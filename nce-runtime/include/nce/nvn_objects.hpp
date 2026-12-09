#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string_view>
#include <vector>
namespace ns4::nce {
// CPU-side host object model. Builder metadata is read by the original NVN
// driver; no assumption about the layout of Nintendo's opaque structs.
enum class NvnObjectKind { Pool, Buffer, Texture, TexturePool, SamplerPool, Sampler };
struct NvnObjectField { std::string_view builder,query; bool narrow=false; };
struct NvnObjectSchema { NvnObjectKind kind; std::string_view init,finalize; std::span<const NvnObjectField> fields; };
std::span<const NvnObjectSchema> nvn_object_schemas();
const NvnObjectSchema *nvn_object_init(std::string_view);
const NvnObjectSchema *nvn_object_finalize(std::string_view);
struct NvnObjectQuery {const NvnObjectSchema *schema; size_t index;};
std::optional<NvnObjectQuery> nvn_object_query(std::string_view);
struct NvnObjectSnapshot {NvnObjectKind kind;uint64_t generation;std::vector<uint64_t> values;};
// Logical CPU backing candidate only. Caller must validate the mapped range
// and obtain the existing process memory admission before dereferencing.
struct NvnBackingSpan {uint64_t address,size,pool,pool_generation;};
struct NvnDescriptorRef {uint64_t object=0,generation=0,view=0;};
struct NvnQueryValue {uint64_t generation,value;bool verified;};
class NvnObjects {
  struct Entry { NvnObjectKind kind;uint64_t generation;std::vector<uint64_t> values;std::vector<uint8_t> checks;uint64_t pool_generation=0; std::map<uint32_t,NvnDescriptorRef> descriptors; };
  std::map<uint64_t,Entry> entries_;
  uint64_t next_=0;
  size_t descriptors_=0;
public:
  // Caller serializes registry operations, not execution of SDK functions.
  uint64_t begin(uint64_t object,const NvnObjectSchema &);
  bool complete(uint64_t object,uint64_t generation,const NvnObjectSchema &,std::vector<uint64_t> values,bool success);
  void erase(uint64_t object);
  bool native_descriptor_pool(uint64_t object,NvnObjectKind,uint64_t memory,uint64_t offset,uint32_t count);
  bool native_sampler(uint64_t object);
  bool register_descriptor(uint64_t pool,uint32_t index,uint64_t object,uint64_t view=0);
  std::optional<NvnBackingSpan> texture_pool_backing(uint64_t object,uint64_t generation) const;
  bool texture_storage(uint64_t object,uint64_t generation,uint64_t minimum_size) const;
  std::optional<NvnDescriptorRef> descriptor(uint64_t pool,uint64_t generation,uint32_t index) const;
  std::optional<NvnQueryValue> query(uint64_t object,NvnObjectQuery) const;
  bool verify(uint64_t object,uint64_t generation,NvnObjectQuery,uint64_t original);
  std::optional<NvnObjectSnapshot> snapshot(uint64_t object) const;
  std::optional<NvnBackingSpan> buffer_backing(uint64_t object) const;
  size_t size() const{return entries_.size();}
};
}
