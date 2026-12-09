#include "nce/maxwell_batch_capture.hpp"
#include "nce/vi_color_provenance.hpp"

#include <stdexcept>
#include <type_traits>
#include <cstring>
#include <sys/mman.h>

namespace ns4::nce {
namespace {
constexpr std::array<uint8_t,8> magic{'N','S','4','G','P','U','B','2'};
constexpr size_t max_records=32768;
constexpr size_t packed_range_threshold=32u*1024u*1024u;
using Bytes=std::span<uint8_t>;
struct PageSelection {
  bool packed=false;
  // 0=zero verificado, 1=payload, 2=omitida; 3=candidata (somente no planejamento).
  std::vector<uint8_t> tags;
};
using PageSelections=std::map<uint64_t,PageSelection>;

// Mapa explícito de campos do arquivo. O layout C++ e ponteiros do runtime
// nunca são serializados. Novos campos usados pelo planner requerem versão nova.
template<class A> void record(A &ar,NvVaMapping &v) {
  ar(v.address,v.size,v.offset,v.map_id,v.kind,v.device_cacheable,v.va_size);
}
template<class A> void record(A &ar,CanonicalColorView &v){
  ar(v.gpu_va,v.cpu_va,v.offset,v.span,v.width,v.height,v.layout,v.kind,
     v.producer_fence,v.producer_value,v.map_id,v.sha256);
}
template<class A> void record(A &ar,NvMapRecord &v){
  ar(v.id,v.size,v.backing,v.alignment,v.kind,v.cpu_cacheable,v.canonical_colors);
}
template<class A> void record(A &ar,MaxwellConstantBuffer &v){ar(v.gpu_va,v.size);}
template<class A> void record(A &ar,MaxwellChannel::PipelineWrite &v){
  ar(v.batch,v.gpu_va,v.incoming,v.shadow_mode,v.macro,v.pc);
}
template<class A> void record(A &ar,MaxwellMaskedRegister &v){ar(v.value,v.known_bits);}
template<class A> void record(A &ar,MaxwellGrWrite &v){
  ar(v.packet_gpu_va,v.address,v.mask,v.value,v.mme_slot,v.mme_pc,v.deferred);
}
template<class A> void record(A &ar,MaxwellZCullRegion &v){
  ar(v.metadata_va,v.depth_va,v.metadata_map,v.depth_map,v.location,v.clear_flags);
}
template<class A> void record(A &ar,MaxwellZCullStorage &v){ar(v.va,v.size,v.cpu,v.map);}
template<class A> void record(A &ar,MaxwellChannel &v){
  ar(v.classes,v.registers,v.shadow_registers,v.pipeline_writes,v.constant_buffers,
     v.semaphore,v.reference,v.mme_code_cursor,v.mme_start_cursor,v.mme_code,v.mme_start,
     v.conservative_zcull,v.zcull_subregions,v.virtual_zcull_store,v.zcull_stats_epoch,
     v.gr_registers,v.gr_deferred_effects,v.texture_epoch,v.sampler_epoch,v.flush_epoch,v.batches);
}
template<class A> void record(A &ar,MaxwellBatchCapture &v){
  ar(v.fd,v.fence_id,v.fence,v.explicit_increments,v.driver_increments,v.zcull_va,
     v.stream_sha256,v.space.mappings,v.nvmap.maps,v.channel,v.entries,v.ranges);
}

template<bool reading> struct Archive {
  Bytes remaining;
  std::vector<uint8_t> output;
  bool sparse=false;
  size_t backing_bytes=0;
  const PageSelections *selection=nullptr;
  void block(Bytes &bytes) {
    if constexpr(reading) {
      if(bytes.size()>remaining.size())throw std::runtime_error("captura truncada");
      bytes=remaining.first(bytes.size());remaining=remaining.subspan(bytes.size());
    } else {
      if(bytes.size()>maxwell_batch_capture_limit-output.size())throw std::runtime_error("captura excede limite");
      output.insert(output.end(),bytes.begin(),bytes.end());
    }
  }
  template<class T> void field(T &v) {
    if constexpr(std::is_same_v<T,bool>) {
      uint8_t b=v;
      field(b);
      if(b>1)throw std::runtime_error("flag inválida na captura");
      v=bool(b);
    } else if constexpr(std::is_unsigned_v<T>) {
      std::array<uint8_t,sizeof(T)> value{};
      if constexpr(!reading)
        for(size_t i=0;i<sizeof(T);++i)value[i]=uint8_t(v>>(8*i));
      auto bytes=Bytes(value);
      block(bytes);
      if constexpr(reading) {
        v=0;
        for(size_t i=0;i<sizeof(T);++i)v|=T(T(bytes[i])<<(8*i));
      }
    } else record(*this,v);
  }
  uint32_t count(size_t expected,size_t limit) {
    if(expected>limit)throw std::runtime_error("contagem de captura excede limite");
    auto size=uint32_t(expected);
    field(size);
    if(size>limit || (reading && size>remaining.size()))throw std::runtime_error("contagem inválida na captura");
    return size;
  }
  void field(Bytes &bytes) {
    const auto size=count(bytes.size(),maxwell_batch_capture_limit);
    if constexpr(reading)bytes=remaining.first(size);
    block(bytes);
  }
  void field(std::string &text) {
    const auto size=count(text.size(),64);
    if constexpr(reading)text.assign(reinterpret_cast<const char *>(remaining.data()),size);
    auto bytes=Bytes(reinterpret_cast<uint8_t *>(text.data()),size);
    block(bytes);
  }
  template<class T,size_t N> void field(std::array<T,N> &values) {
    for(auto &v:values)field(v);
  }
  template<class X,class Y> void field(std::pair<X,Y> &v) {field(v.first);field(v.second);}
  template<class T> void field(std::optional<T> &v) {
    bool present=v.has_value();
    field(present);
    if constexpr(reading) {if(present)v.emplace();}
    if(present)field(*v);
  }
  template<class T> void field(std::vector<T> &values) {
    const auto size=count(values.size(),max_records);
    if constexpr(reading)values.resize(size);
    for(auto &v:values)field(v);
  }
  void field(MaxwellCapturedRange &range) {
    field(range.cpu);field(range.writable);
    if(!sparse) {field(range.bytes);return;}
    auto size=uint32_t(range.bytes.size());
    field(size);
    if(!size || size>maxwell_batch_backing_limit-backing_bytes)
      throw std::runtime_error("backing virtual de captura excede limite");
    backing_bytes+=size;
    bool packed=false;
    if constexpr(!reading)packed=selection->at(range.cpu).packed;
    field(packed);
    if(!packed) {
      if constexpr(reading) {
        if(size>remaining.size())throw std::runtime_error("faixa crua truncada");
        range.bytes=remaining.first(size);
      } else if(!range.known_pages.empty())
        throw std::runtime_error("não é possível serializar faixa crua incompleta");
      block(range.bytes);
      return;
    }
    constexpr size_t page=maxwell_batch_page_bytes;
    const size_t pages=(size+page-1)/page;
    if constexpr(reading) {
      if(pages>remaining.size())throw std::runtime_error("páginas de captura truncadas");
      void *private_memory=mmap(nullptr,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
      if(private_memory==MAP_FAILED)throw std::runtime_error("reserva de snapshot privado falhou");
      range.private_backing={private_memory,[size](void *ptr){(void)munmap(ptr,size);}};
      range.bytes={static_cast<uint8_t *>(private_memory),size};
      range.known_pages.assign(pages,1);
    }
    for(size_t i=0;i<pages;++i) {
      auto data=range.bytes.subspan(i*page,std::min(page,size-i*page));
      uint8_t tag=0;
      if constexpr(!reading)tag=selection->at(range.cpu).tags.at(i);
      field(tag);
      if(tag==1) {
        if constexpr(reading) {
          auto captured=data;
          block(captured);
          std::copy(captured.begin(),captured.end(),data.begin());
        } else block(data);
      } else if(tag==2) {
        if constexpr(reading)range.known_pages[i]=0;
      } else if(tag!=0)throw std::runtime_error("estado de página inválido");
    }
  }
  template<class K,class V> void field(std::map<K,V> &values) {
    const auto size=count(values.size(),max_records);
    if constexpr(reading) {
      for(uint32_t i=0;i<size;++i) {
        K key{};
        V value{};
        field(key);field(value);
        if(!values.emplace(key,std::move(value)).second)throw std::runtime_error("chave duplicada na captura");
      }
    } else {
      for(auto &[key,value]:values) {
        auto k=key;
        field(k);field(value);
      }
    }
  }
  template<class... T> void operator()(T &...v) { (field(v),...); }
};

void validate(const MaxwellBatchCapture &capture) {
  if(!vi_color_digest_valid(capture.stream_sha256) || !capture.fd || !capture.fence_id ||
     capture.entries.empty() || capture.entries.size()%8 || capture.entries.size()>0x10000 ||
     capture.driver_increments>2 || uint64_t(capture.fence)+capture.explicit_increments+capture.driver_increments>UINT32_MAX)
    throw std::runtime_error("metadados KickoffPb inválidos");
  constexpr uint64_t limit=1ull<<39,gpu_limit=1ull<<40;
  uint64_t end=0;
  size_t backing=0;
  for(const auto &range:capture.ranges) {
    if(range.cpu<end || range.cpu>=limit || range.bytes.empty() || range.bytes.size()>limit-range.cpu)
      throw std::runtime_error("backing canônico sobreposto ou inválido na captura");
    if(range.bytes.size()>maxwell_batch_backing_limit-backing)
      throw std::runtime_error("backing virtual de captura excede limite");
    backing+=range.bytes.size();
    const auto pages=(range.bytes.size()+maxwell_batch_page_bytes-1)/maxwell_batch_page_bytes;
    for(const auto *bits:{&range.known_pages,&range.required_pages})
      if(!bits->empty() && (bits->size()!=pages || std::any_of(bits->begin(),bits->end(),[](uint8_t v){return v>1;})))
        throw std::runtime_error("bitmap de captura inválido");
    end=range.cpu+range.bytes.size();
  }
  for(const auto &map:capture.nvmap.maps)
    if(map.backing>=limit || map.size>limit-map.backing)throw std::runtime_error("NVMap inválido na captura");
  for(const auto &binding:capture.space.mappings)
    if(!binding.size || binding.address>=gpu_limit || binding.size>gpu_limit-binding.address ||
       binding.offset>=limit || binding.size>limit-binding.offset)
      throw std::runtime_error("view GMMU inválida na captura");
}
} // namespace

MaxwellBatchCapture decode_maxwell_batch_capture(Bytes blob) {
  if(blob.size()<magic.size() || blob.size()>maxwell_batch_capture_limit ||
     !std::equal(magic.begin(),magic.end()-1,blob.begin()) || (blob[7]!='1' && blob[7]!='2'))
    throw std::runtime_error("cabeçalho de captura KickoffPb inválido");
  Archive<true> reader{blob.subspan(magic.size()),{},blob[7]=='2'};
  MaxwellBatchCapture capture{};
  record(reader,capture);
  if(!reader.remaining.empty())throw std::runtime_error("sobra no final de captura KickoffPb");
  std::sort(capture.ranges.begin(),capture.ranges.end(),[](const auto &a,const auto &b){return a.cpu<b.cpu;});
  validate(capture);
  return capture;
}
std::vector<uint8_t> encode_maxwell_batch_capture(const MaxwellBatchCapture &capture,size_t data_budget) {
  validate(capture);
  if(data_budget>maxwell_batch_capture_limit-8u*1024u*1024u)
    throw std::runtime_error("orçamento de dados inválido");
  // Uma única seleção global: reservar bytes exigidos ANTES de dados opcionais.
  // Pools pequenos podem usar o formato paginado se não couberem como raw.
  // Mantém a ABI V2, inclusive a distinção entre páginas zero e omitidas.
  PageSelections selection;
  constexpr size_t page=maxwell_batch_page_bytes;
  constexpr std::array<uint8_t,page> zero{};
  size_t remaining=data_budget;
  for(const auto &range:capture.ranges) {
    auto &plan=selection[range.cpu];
    plan.packed=true;
    plan.tags.resize((range.bytes.size()+page-1)/page);
    for(size_t i=0;i<plan.tags.size();++i) {
      const auto data=range.bytes.subspan(i*page,std::min(page,range.bytes.size()-i*page));
      const bool required=!range.required_pages.empty() && range.required_pages[i];
      if(!range.contains(i*page,data.size())) {
        if(required)throw std::runtime_error("página necessária já está ausente na origem");
        plan.tags[i]=2;
      } else if(std::memcmp(data.data(),zero.data(),data.size())==0)plan.tags[i]=0;
      else if(required) {
        if(data.size()>remaining)throw std::runtime_error("páginas necessárias excedem orçamento de captura");
        remaining-=data.size();plan.tags[i]=1;
      } else plan.tags[i]=3;
    }
  }
  // Prioridade para objetos pequenos (descritores/comandos) sem consumir a
  // reserva das páginas necessárias de um pool grande. Raw preserva o leitor V2.
  std::vector<const MaxwellCapturedRange *> order;
  for(const auto &range:capture.ranges)order.push_back(&range);
  std::stable_sort(order.begin(),order.end(),[](auto a,auto b){return a->bytes.size()<b->bytes.size();});
  size_t raw_bytes=0;
  constexpr size_t raw_limit=96u*1024u*1024u;
  for(const auto *range:order) {
    auto &plan=selection.at(range->cpu);
    if(range->bytes.size()>packed_range_threshold || !range->known_pages.empty() ||
       range->bytes.size()>raw_limit-raw_bytes)continue;
    size_t reserved=0;
    for(size_t i=0;i<plan.tags.size();++i)if(plan.tags[i]==1)
      reserved+=std::min(page,range->bytes.size()-i*page);
    const auto extra=range->bytes.size()-reserved;
    if(extra>remaining)continue;
    remaining-=extra;raw_bytes+=range->bytes.size();plan.packed=false;plan.tags.clear();
  }
  // Distribuição justa inicial; uma segunda passagem usa qualquer sobra de
  // pools esparsos. Nunca desperdiçar quota se outro pool contém dados reais.
  size_t packed_ranges=0;
  for(const auto &[cpu,plan]:selection)if(plan.packed)++packed_ranges;
  for(const auto *range:order) {
    auto &plan=selection.at(range->cpu);
    if(!plan.packed)continue;
    size_t quota=remaining/packed_ranges--;
    for(size_t i=0;i<plan.tags.size();++i)if(plan.tags[i]==3) {
      const auto n=std::min(page,range->bytes.size()-i*page);
      if(n<=quota){plan.tags[i]=1;quota-=n;remaining-=n;}
    }
  }
  for(const auto *range:order) {
    auto &plan=selection.at(range->cpu);
    for(size_t i=0;i<plan.tags.size();++i)if(plan.tags[i]==3) {
      const auto n=std::min(page,range->bytes.size()-i*page);
      if(n<=remaining){plan.tags[i]=1;remaining-=n;}else plan.tags[i]=2;
    }
  }
  Archive<false> writer{{},{magic.begin(),magic.end()},true,0,&selection};
  writer.output.reserve(std::min(data_budget-remaining+1024*1024,maxwell_batch_capture_limit));
  auto copy=capture;
  record(writer,copy);
  return std::move(writer.output);
}
} // namespace ns4::nce
