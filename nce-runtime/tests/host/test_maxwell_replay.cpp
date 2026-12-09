#include "nce/maxwell_1y_shader_proof.hpp"
#include "nce/maxwell_replay.hpp"
#include "nce/maxwell_depth.hpp"
#include "nce/maxwell_bc3.hpp"
#include "nce/maxwell_ui_shader.hpp"
#include "nce/maxwell_ui_atlas2.hpp"
#include "nce/vulkan_draw_capture.hpp"
#include "nce/maxwell_batch_capture.hpp"
#include "nce/maxwell_texture_view.hpp"
#include "nce/maxwell_textured_shader.hpp"
#include "nce/nso.hpp"
#include <cassert>
#include <bit>
#include <cstdio>
#include <vector>
using namespace ns4::nce;
static void batch_capture_contract() {
  std::vector<uint8_t> stream;
  auto put=[&](uint32_t value) {
    for(unsigned i=0;i<4;++i)stream.push_back(uint8_t(value>>(8*i)));
  };
  // RELEASE em 0x2000 e ACQ_GEQ na view alias de 0x3000.
  for(auto word:{0x20040004u,0u,0x2000u,7u,0x01000002u,
                 0x20040004u,0u,0x3000u,7u,0x1004u,0x200100b2u,0x00100031u})put(word);
  std::array<uint8_t,16> entries{};
  const auto entry=[&](unsigned index,uint64_t word){
    for(unsigned i=0;i<8;++i)entries[index*8+i]=uint8_t(word>>(8*i));
  };
  entry(0,(2ull<<42)|0x1000);
  entry(1,((stream.size()/4-2)<<42)|0x1008);
  std::array<uint8_t,16> backing{};
  MaxwellBatchCapture input;
  input.fd=7;input.fence_id=49;input.fence=6;input.explicit_increments=1;
  input.channel.classes[0]=0xb197;
  input.channel.constant_buffers[4][2]={0x3210,32};
  input.channel.mme_start.emplace(5,6);
  input.entries=entries;
  input.stream_sha256=sha256_bytes(stream);
  input.space.mappings={{0x1000,stream.size(),0,1,0,false},{0x2000,16,0,2,0,false},{0x3000,16,0,2,0,false}};
  input.nvmap.maps={{1,uint32_t(stream.size()),0xa000},{2,16,0xb000}};
  input.ranges={{0xa000,false,stream},{0xb000,true,backing}};
  auto bytes=encode_maxwell_batch_capture(input);
  auto capture=decode_maxwell_batch_capture(bytes);
  assert(capture.channel.constant_buffers[4][2].gpu_va==0x3210);
  assert(capture.channel.mme_start.at(5)==6);
  const auto receipt=replay_maxwell_batch(capture,nullptr);
  assert(receipt.words==12 && receipt.methods==9 && receipt.fence_after==7);
  assert(receipt.effects.size()==1 && receipt.effects.front().value==7);
  const auto direct=replay_maxwell_batch(capture,nullptr,nullptr,true);
  assert(direct.sha256==receipt.sha256 && direct.fence_after==receipt.fence_after &&
         direct.effects.size()==receipt.effects.size() && direct.effects.front().value==7);
  assert(capture.ranges.back().bytes.front()==0 && encode_maxwell_batch_capture(capture)==bytes);
  const auto reject=[&](const char *code) {
    try {(void)replay_maxwell_batch(capture,nullptr);}
    catch(const Error &e) {return e.code==code;}
    return false;
  };
  capture.ranges.back().writable=false;
  assert(reject("NVDRV_REPLAY_BACKING"));
  capture.ranges.pop_back();
  assert(reject("NVDRV_REPLAY_BACKING"));
  capture.ranges.front().bytes[12]^=1;
  assert(reject("NVDRV_REPLAY_STREAM"));
  try {(void)decode_maxwell_batch_capture(std::span(bytes).first(bytes.size()-1));assert(false);}
  catch(const std::runtime_error &) {}

  // Backing grande com uma página omitida e outra cuja cópia comprova zero.
  std::vector<uint8_t> pool(33u*1024u*1024u);
  pool.back()=0xa5;
  MaxwellCapturedRange own{0xc000,true,pool};
  own.known_pages.assign(pool.size()/maxwell_batch_page_bytes,1);
  own.known_pages[1]=0;
  input.ranges.push_back(std::move(own));
  auto packed=encode_maxwell_batch_capture(input);
  assert(packed.size()<0x10000);
  const auto unpacked=decode_maxwell_batch_capture(packed);
  const auto &large=unpacked.ranges.back();
  assert(large.bytes.size()==pool.size() && large.bytes.back()==0xa5 && large.bytes.front()==0);
  assert(large.contains(0,4096) && !large.contains(4095,2) && large.contains(pool.size()-2,2));

  // ABI V1: nos dois registros raw V2, retirar apenas a flag packed.
  // V1 guarda o mesmo campo tamanho, seguido imediatamente pelo payload.
  auto v1=encode_maxwell_batch_capture(MaxwellBatchCapture{
    .fd=input.fd,.fence_id=input.fence_id,.fence=input.fence,
    .explicit_increments=input.explicit_increments,.stream_sha256=input.stream_sha256,
    .space=input.space,.nvmap=input.nvmap,.channel=input.channel,.entries=input.entries,
    .ranges={input.ranges[0],input.ranges[1]}});
  const auto last_flag=v1.size()-backing.size()-1;
  const auto first_flag=last_flag-13-stream.size()-1;
  assert(v1[first_flag]==0 && v1[last_flag]==0);
  v1.erase(v1.begin()+last_flag);v1.erase(v1.begin()+first_flag);v1[7]='1';
  auto legacy=decode_maxwell_batch_capture(v1);
  assert(replay_maxwell_batch(legacy,nullptr).fence_after==7);

  // O relatório real fica na última página de um pool, não no seu prefixo.
  // Um segundo pool compete pelo orçamento e não tem consumo neste lote.
  constexpr size_t page=maxwell_batch_page_bytes;
  std::vector<uint8_t> late(4*page,0x19),unrelated(4*page,0x28);
  std::fill(late.begin()+page,late.begin()+2*page,0); // zero verificado, não omitido.
  std::fill(late.end()-page,late.end(),0x33);
  MaxwellBatchCapture focused;
  focused.fd=input.fd;focused.fence_id=input.fence_id;focused.fence=input.fence;
  focused.explicit_increments=1;focused.channel=input.channel;
  focused.entries=entries;focused.stream_sha256=sha256_bytes(stream);
  focused.space.mappings={{0x1000,stream.size(),0,1,0,false},
    {0x2000,16,3*page,2,0,false},{0x3000,16,3*page,2,0,false},
    {0x8000001000ull,unrelated.size(),0,3,0,false}}; // VA GPU válida de 40 bits.
  focused.nvmap.maps={{1,uint32_t(stream.size()),0xa000},
    {2,uint32_t(late.size()),0xb000},{3,uint32_t(unrelated.size()),0x10000}};
  focused.ranges={{0xa000,false,stream},{0xb000,true,late},{0x10000,true,unrelated}};
  const auto old_late=late;
  const auto priority=prioritize_maxwell_batch_capture(focused,nullptr);
  assert(priority.frontier=="complete_without_draw" && priority.pages==2);
  assert(focused.ranges[0].required_pages[0] && focused.ranges[1].required_pages[3]);
  assert(late==old_late); // Descoberta não publica nem altera a origem.
  auto compact=encode_maxwell_batch_capture(focused,stream.size()+page);
  auto recovered=decode_maxwell_batch_capture(compact);
  assert(recovered.ranges[1].contains(3*page,16));
  assert(recovered.ranges[1].contains(page,page));
  assert(!recovered.ranges[1].contains(0,page));
  assert(!recovered.ranges[1].contains(page-1,2));
  assert(!recovered.ranges[2].contains(0,page));
  assert(replay_maxwell_batch(recovered,nullptr).fence_after==7);
  assert(recovered.ranges[1].bytes[3*page]==0x33);
  assert(!recovered.ranges[1].require(0,4)); // Omitida nunca vira zero por solicitação.
  assert(recovered.ranges[1].require(3*page,16));
  auto recoded=encode_maxwell_batch_capture(recovered,stream.size()+page);
  assert(replay_maxwell_batch(decode_maxwell_batch_capture(recoded),nullptr).fence_after==7);
  const auto fails=[&](const auto &candidate,size_t budget){
    try {(void)encode_maxwell_batch_capture(candidate,budget);return false;}
    catch(const std::runtime_error &) {return true;}
  };
  assert(fails(focused,stream.size()+page-1)); // Não sacrifica página necessária.
  auto malformed=focused;
  malformed.ranges[1].known_pages={1};
  assert(fails(malformed,maxwell_batch_capture_limit-8u*1024u*1024u));
  // Uma página desconhecida em backing pequeno também deve permanecer omitida.
  auto absent=focused;
  absent.ranges[1].known_pages={1,1,1,0};
  assert(fails(absent,stream.size()+page));
  absent.ranges[1].required_pages.clear();
  auto missing_blob=encode_maxwell_batch_capture(absent);
  try {(void)replay_maxwell_batch(decode_maxwell_batch_capture(missing_blob),nullptr);assert(false);}
  catch(const Error &error) {assert(error.code=="NVDRV_REPLAY_BACKING");}
  std::puts("maxwell_capture_priority PASS: V1/V2, alias, exact budget, missing/zero, immutable prefix");
}
// Mesmo payload em efeitos distintos não pode perder ordem, metadados
// ou ocupar novamente o orçamento. Um único byte diferente (padding)
// continua exigindo armazenamento e não pode escapar do teto.
static void surface_journal_contract() {
  constexpr size_t span=4096;
  // Cache equality is exact, not VA or prefix identity; stale content must hash again.
  MaxwellExactDigestCache digests(32);
  std::vector<uint8_t> a_bytes(16,7),other_bytes=a_bytes;
  unsigned hashes=0;bool reused=false;
  auto fake_hash=[&](std::span<const uint8_t> bytes){++hashes;return std::to_string(bytes.back());};
  assert(digests.digest(a_bytes,fake_hash,reused)=="7" && !reused && hashes==1);
  assert(digests.digest(a_bytes,fake_hash,reused)=="7" && reused && hashes==1);
  other_bytes.back()=8;
  assert(digests.digest(other_bytes,fake_hash,reused)=="8" && !reused && hashes==2);
  assert(digests.digest(a_bytes,fake_hash,reused)=="7" && reused && hashes==2);
  a_bytes.back()=9;
  assert(digests.digest(a_bytes,fake_hash,reused)=="9" && !reused && hashes==3 && digests.used()==32);
  std::vector<uint8_t> oversized(33,4);
  assert(digests.digest(oversized,fake_hash,reused)=="4" && !reused && hashes==4 && digests.used()==32);
  MaxwellSurfaceJournal journal(2*span);
  const auto a=journal.retain(std::vector<uint8_t>(span,0x33));
  auto b_bytes=std::vector<uint8_t>(span,0x33);b_bytes.back()=0x34;
  const auto b=journal.retain(std::move(b_bytes));
  assert(a.data()!=b.data() && journal.used()==2*span);
  for(unsigned i=0;i<50;++i) {
    const auto same=journal.retain(std::vector<uint8_t>(span,0x33));
    assert(same.data()==a.data());
  }
  assert(journal.logical()==52*span && journal.reused()==50*span);
  assert(journal.may_fit(span) && !journal.may_fit(span/2));
  try { (void)journal.retain(std::vector<uint8_t>(span,0x55));assert(false); }
  catch(const std::length_error &) {}
  assert(journal.used()==2*span && journal.logical()==52*span);
  assert(a.view().back()==0x33 && b.view().back()==0x34);
  MaxwellSurfacePayload retained;
  { MaxwellSurfaceJournal local(span);retained=local.retain(std::vector<uint8_t>(span,0xaa)); }
  assert(retained.size()==span && retained.view().back()==0xaa);
  std::puts("maxwell_surface_journal PASS: exact payload sharing, distinct padding, bounded storage, lifetime");
}
// Exercita o planner real: 50 clears de 1 MiB gerariam 50 MiB no journal
// anterior. Um report escalar sobreposto força a leitura/overlay em ordem.
// Não há GPU, snapshot proprietário ou publicação guest nesta fixture.
static void surface_planner_contract() {
  constexpr uint32_t span=1024*1024;
  constexpr uint64_t va=0x100000;
  std::vector<uint32_t> words{
    0x80000049,0x80010487,0x80000574,
    0x20080200,0,uint32_t(va),1024,256,0xd5,0,1,span/4,
    0x20040360,0x3f800000,0,0,0x3f800000,
    0x200203fd,1024u<<16,256u<<16,
    0x20030380,1,(5u<<16)|2,(3u<<16)|1,0x8100043e};
  const auto prefix=words;
  // A primeira escrita cria a superfície. As 49 seguintes conservam
  // o conteúdo integral, exceto o report fora do scissor entre 25 e 26.
  for(unsigned n=0;n<50;++n) {
    if(n==25)words.insert(words.end(),{0x2004c004,0,uint32_t(va),0x11223344,0x01000002});
    words.push_back(0x803c0674);
  }
  std::vector<uint8_t> stream(words.size()*4);
  for(size_t n=0;n<words.size();++n)for(unsigned i=0;i<4;++i)stream[n*4+i]=uint8_t(words[n]>>(i*8));
  std::array<uint8_t,8> entries{};
  const uint64_t entry=(uint64_t(words.size())<<42)|0x1000;
  for(unsigned i=0;i<8;++i)entries[i]=uint8_t(entry>>(i*8));
  std::vector<uint8_t> backing(span,0xa5);
  MaxwellBatchCapture capture;
  capture.fd=7;capture.fence_id=49;capture.fence=6;
  capture.channel.classes[0]=0xb197;capture.channel.classes[6]=0xb06f;
  capture.entries=entries;capture.stream_sha256=sha256_bytes(stream);
  capture.space.mappings={{0x1000,stream.size(),0,1,0,false},{va,span,0,2,0xfe,false}};
  capture.nvmap.maps={{1,uint32_t(stream.size()),0xa000},{2,span,0x200000}};
  capture.ranges={{0xa000,false,stream},{0x200000,true,backing}};
  const auto receipt=replay_maxwell_batch(capture,nullptr);
  assert(receipt.color_clears.size()==50 && receipt.effects.size()==1 && receipt.fence_after==6);
  assert(receipt.color_clears[0].changed_pixels==6);
  assert(receipt.color_clears[1].changed_pixels==0 && receipt.color_clears[25].changed_pixels==0);
  assert(receipt.color_clears[24].expected_hash!=receipt.color_clears[25].expected_hash);
  assert(receipt.color_clears[25].before_hash==receipt.color_clears[25].expected_hash);
  assert(receipt.color_clears.back().expected_hash==receipt.color_clears[25].expected_hash);
  assert(std::all_of(backing.begin(),backing.end(),[](uint8_t v){return v==0xa5;}));
  // Agora 49 conteúdos distintos, cada qual altera somente seis pixels.
  // Não é permitido ultrapassar 48 MiB só porque os tamanhos coincidem.
  words=prefix;
  for(unsigned n=0;n<49;++n) {
    words.push_back(0x20010360);
    words.push_back(std::bit_cast<uint32_t>(float(n)/255.0f));
    words.push_back(0x803c0674);
  }
  stream.resize(words.size()*4);
  for(size_t n=0;n<words.size();++n)for(unsigned i=0;i<4;++i)stream[n*4+i]=uint8_t(words[n]>>(i*8));
  const uint64_t unique_entry=(uint64_t(words.size())<<42)|0x1000;
  for(unsigned i=0;i<8;++i)entries[i]=uint8_t(unique_entry>>(i*8));
  capture.ranges[0].bytes=stream;
  capture.nvmap.maps[0].size=uint32_t(stream.size());
  capture.space.mappings[0].size=stream.size();
  capture.stream_sha256=sha256_bytes(stream);
  try {(void)replay_maxwell_batch(capture,nullptr);assert(false);}
  catch(const Error &error) {assert(error.code=="NVDRV_PUSHBUFFER_BACKEND" && std::string(error.what()).find("orçamento do journal")!=std::string::npos);}
  assert(std::all_of(backing.begin(),backing.end(),[](uint8_t v){return v==0xa5;}));
  std::puts("maxwell_surface_planner PASS: 50 MiB logical, ordered scalar overlay, unique budget refusal, original backing unchanged");
}
// Actual END planner: an explicitly unbound Zeta must not resolve the
// stale depth VA, even with DEPTH_TEST/WRITE still enabled. A synthetic
// unknown shader deliberately stops at profile authentication, not GPU.
static VulkanDrawOutput unexpected_draw(const VulkanDrawInput &) {
  assert(false && "unknown shader must not execute");return {};
}
static std::vector<std::string> unknown_pair_probes,inventory_probes;
static void unknown_pair_probe(std::string_view label,uint64_t,std::span<const uint8_t> bytes) {
  if(label.starts_with("inventory-")){inventory_probes.emplace_back(label);return;}
  if(!label.starts_with("cb-prefix-"))return;
  assert((bytes.size()==64 || (label.ends_with("-1") && bytes.size()==16)) && std::all_of(bytes.begin(),bytes.end(),[](uint8_t x){return x==0x22;}));
  unknown_pair_probes.emplace_back(label);
}
static void no_zeta_planner_contract() {
  MaxwellBatchCapture capture;
  capture.fd=7;capture.fence_id=49;capture.fence=6;
  capture.channel.classes[0]=0xb197;
  std::vector<uint8_t> stream;
  for(uint32_t word:{0x80040586u,0x8000035du,0x8006035eu,0x80000585u})
    for(unsigned i=0;i<4;++i)stream.push_back(uint8_t(word>>(8*i)));
  const uint64_t entry=(uint64_t(stream.size()/4)<<42)|0x1000;
  std::array<uint8_t,8> entries{};capture.entries=entries;
  for(unsigned i=0;i<8;++i)capture.entries[i]=uint8_t(entry>>(8*i));
  capture.stream_sha256=sha256_bytes(stream);
  const auto set=[&](uint32_t m,uint32_t v){capture.channel.registers[{0xb197,m}]=v;};
  for(const auto &[m,v]:std::initializer_list<std::pair<uint32_t,uint32_t>>{
      {0x64b,1},{0x36b,0x1b02},{0x36c,0x1b02},{0x4ba,1},{0x4e0,0},
      {0x574,0},{0x646,0},{0x4bb,0},{0x671,0},{0x66f,0},
      {0x35f,0},{0x64f,0x181d},{0x4b3,1},{0x4c3,4},
      {0x487,1},{0x680,0x1111},{0x4d8,0},
      {0x200,0},{0x201,0x2000},{0x202,16},{0x203,8},{0x204,0xd5},{0x205,0},{0x206,1},
      {0x54e,0},{0x48a,16},{0x48b,8},{0x48c,1},{0x3f8,0},{0x3f9,0x9000},{0x3fa,0x14},{0x3fb,0},
      {0x380,1},{0x381,16u<<16},{0x382,8u<<16},{0x3fd,16u<<16},{0x3fe,8u<<16},
      {0x280,0x41000000},{0x281,0xc0800000},{0x282,0x3f000000},
      {0x283,0x41000000},{0x284,0x40800000},{0x285,0x3f000000},
      {0x582,0},{0x583,0x3000},{0x800,0},{0x811,0},{0x850,0x51},{0x851,4096}})set(m,v);
  std::vector<uint8_t> color(512,0xa5),shaders(8192,0x22);
  capture.space.mappings={{0x1000,stream.size(),0,1,0,false},{0x2000,color.size(),0,2,0xfe,false},
                          {0x3000,shaders.size(),0,3,0,false}};
  capture.nvmap.maps={{1,uint32_t(stream.size()),0xa000},{2,uint32_t(color.size()),0xb000},
                      {3,uint32_t(shaders.size()),0xc000}};
  capture.ranges={{0xa000,false,stream},{0xb000,true,color},{0xc000,false,shaders}};
  capture.channel.constant_buffers[0][2]={0x3100,64};
  capture.channel.constant_buffers[4][3]={0x3200,64};
  const auto expect=[&](const char *message) {
    try { (void)replay_maxwell_batch(capture,unexpected_draw,unknown_pair_probe);assert(false); }
    catch(const Error &e) {if(std::string(e.what()).find(message)==std::string::npos) {
      std::fprintf(stderr,"unexpected planner error: %s\n",e.what());assert(false);
    }}
    assert(std::all_of(color.begin(),color.end(),[](uint8_t x){return x==0xa5;}));
    assert(capture.channel.registers.at({0xb197,0x4ba})==1);
    assert(capture.channel.registers.at({0xb197,0x4c3})==4);
  };
  expect("par Maxwell sem perfil de recursos implementado");
  assert((unknown_pair_probes==std::vector<std::string>{"cb-prefix-0-2","cb-prefix-4-3"}));
  unknown_pair_probes.clear();
  try {(void)replay_maxwell_batch(capture,unexpected_draw,unknown_pair_probe,true);assert(false);}
  catch(const Error &e) {assert(std::string(e.what()).find("par Maxwell sem perfil")!=std::string::npos);}
  assert((unknown_pair_probes==std::vector<std::string>{"cb-prefix-0-2","cb-prefix-4-3"}));
  // Initial backing hint only; subsequent actual planner still refuses.
  shaders[0]=0;shaders[1]=4;shaders[4096]=0;shaders[4097]=20;
  capture.channel.constant_buffers[0][1]={0x31d0,16};
  capture.channel.constant_buffers[4][1]={0x41d0,16};
  const auto before=shaders;
  const auto old_env=std::getenv("NS4_PRIVATE_SHADER_INVENTORY");
  const std::optional<std::string> saved=old_env?std::optional<std::string>{old_env}:std::nullopt;
  setenv("NS4_PRIVATE_SHADER_INVENTORY","1",1);
  unknown_pair_probes.clear();expect("par Maxwell sem perfil de recursos implementado");
  assert((inventory_probes==std::vector<std::string>{"inventory-vertexb","inventory-fragment","inventory-cb0-1","inventory-cb4-1"}));
  assert(shaders==before && capture.channel.constant_buffers[0][1].gpu_va==0x31d0);
  // A second draw whose VertexB/CBUF binding changes only through MME.
  // The old direct scan cannot see it. The new isolated planner must see
  // both pairs, while the actual replay still fails at the first unknown draw.
  shaders.resize(12288,0x33);shaders[8192]=0;shaders[8193]=4;
  capture.space.mappings[2].size=shaders.size();capture.nvmap.maps[2].size=uint32_t(shaders.size());
  capture.ranges[2].bytes=shaders;
  auto emit_word=[&](uint32_t w){for(unsigned i=0;i<4;++i)stream.push_back(uint8_t(w>>(8*i)));};
  emit_word(0x80000e32u);
  capture.space.mappings[0].size=stream.size();capture.nvmap.maps[0].size=uint32_t(stream.size());capture.ranges[0].bytes=stream;
  const uint64_t new_entry=(uint64_t(stream.size()/4)<<42)|0x1000;
  for(unsigned i=0;i<8;++i)entries[i]=uint8_t(new_entry>>(8*i));
  capture.stream_sha256=sha256_bytes(stream);
  capture.channel.mme_start[25]=0;
  uint32_t pc=0;
  auto macro_write=[&](uint32_t m,uint32_t v,bool end=false){
    capture.channel.mme_code[pc++]=(m<<14)|0x21u;
    capture.channel.mme_code[pc++]=(v<<14)|0x41u|(end?0x80u:0u);
  };
  macro_write(0x811,8192);macro_write(0x8e0,16);macro_write(0x8e1,0);macro_write(0x8e2,0x51d0);macro_write(0x904,0x11);
  macro_write(0x586,4);macro_write(0x35d,0);macro_write(0x35e,6);macro_write(0x585,0,true);
  capture.channel.mme_code[pc]=0x11;
  const auto expanded_backing=shaders;
  inventory_probes.clear();setenv("NS4_PRIVATE_SHADER_INVENTORY","2",1);
  expect("par Maxwell sem perfil de recursos implementado");
  assert(inventory_probes.size()==8 && inventory_probes[4]=="inventory-vertexb");
  assert(shaders==expanded_backing && capture.channel.registers.at({0xb197,0x811})==0 && capture.channel.constant_buffers[0][1].gpu_va==0x31d0);
  if(saved)setenv("NS4_PRIVATE_SHADER_INVENTORY",saved->c_str(),1);else unsetenv("NS4_PRIVATE_SHADER_INVENTORY");
  std::puts("maxwell_initial_inventory PASS: direct and MME-aware candidates only, backing unchanged, actual planner still rejects");
  set(0x54e,1); // Re-enable: stale/unmapped Zeta now MUST fail before shader.
  expect("faixa fora de associação GPU");
  set(0x54e,2);expect("seleção Zeta");
  std::puts("maxwell_no_zeta_planner PASS: no stale Zeta resolve, re-enable rejects, raw state immutable");
}
static void mrt_observed_descriptor_contract() {
  const std::array<uint32_t,8> clamp{0x26092,0x351,0xf00000,0,0,0,0,0};
  auto repeat=clamp;repeat[0]=0x26012;
  const std::array<uint32_t,4> addresses{0x91130000,0x913f0000,0x90e70000,0x8d960000};
  for(size_t i=0;i<addresses.size();++i) {
    const bool small=i==3;
    const std::array<uint32_t,8> tic{0x58d24908,addresses[i],0x00600005,small?0x00070000u:0x00070020u,
      small?0xe8800003u:0xe880045fu,small?0x80000003u:0x80000275u,0x03000001,0};
    auto d=maxwell_mrt_sample_descriptor(tic,i==2?repeat:clamp);
    assert(d && d->texture.view.format==VulkanTextureFormat::Rgba8 && d->texture.view.nearest_min && d->texture.view.nearest_mag);
    assert(d->address==(0x500000000ull|addresses[i]) && d->width==(small?4:1120) && d->height==(small?4:630));
    assert(d->pitch==(small?64:4480) && d->shift==(small?0:4) && d->span==(small?512:2867200));
    auto e=maxwell_mrt_sample_descriptor(tic,i==2?clamp:repeat);
    assert(e && d->texture.view==e->texture.view && d->span==e->span);
    auto bad=tic;bad[3]|=1u<<28;assert(!maxwell_mrt_sample_descriptor(bad,clamp));
    bad=tic;bad[4]^=1u<<23;assert(!maxwell_mrt_sample_descriptor(bad,clamp));
    bad=tic;bad[5]&=~(1u<<31);assert(!maxwell_mrt_sample_descriptor(bad,clamp));
    bad=tic;bad[7]=0x10;assert(!maxwell_mrt_sample_descriptor(bad,clamp));
    bad=tic;bad[3]|=7u<<3;assert(!maxwell_mrt_sample_descriptor(bad,clamp));
    bad=tic;bad[0]=0x58d4920f;assert(!maxwell_mrt_sample_descriptor(bad,clamp));
    auto sw=clamp;sw[0]^=2;assert(!maxwell_mrt_sample_descriptor(tic,sw));
    sw=clamp;sw[0]^=2<<3;assert(!maxwell_mrt_sample_descriptor(tic,sw));
    sw=clamp;sw[0]|=1<<9;assert(!maxwell_mrt_sample_descriptor(tic,sw));
    sw=clamp;sw[0]|=1<<20;assert(!maxwell_mrt_sample_descriptor(tic,sw));
    sw=clamp;sw[0]^=1<<6;assert(!maxwell_mrt_sample_descriptor(tic,sw));
    sw=clamp;sw[1]=0x300;assert(!maxwell_mrt_sample_descriptor(tic,sw));
  }
  static_assert(maxwell_2d_clamp_sampler(0x26012,false));
  static_assert(!maxwell_2d_clamp_sampler(0x26092,false));
  static_assert(maxwell_2d_clamp_sampler(0x26092,true));
  std::puts("maxwell_mrt_observed_descriptor PASS: four real TIC/TSC, W independent, 1120x630 / 4x4, reject incompatible state");
}
int main() {
  {
    // O draw começa no segundo vértice. O seletor vem do byte USCALED
    // de location 1, mesmo quando a posição R16.x é negativa.
    std::array<uint8_t,16> vertices{};
    vertices[4]=255;
    vertices[8]=vertices[9]=255;
    vertices[12]=3;
    assert(ui_array_cb2_range(ui_row_transform_shader,vertices,1,1,288));
    assert(!ui_array_cb2_range(ui_row_transform_shader,vertices,1,1,284));
    assert(!ui_array_cb2_range(ui_row_transform_shader,vertices,0,2,288));
    assert(!ui_array_cb2_range(ui_row_transform_shader,vertices,1,2,288));
    assert(!ui_array_cb2_range(ui_texture_shader,vertices,1,1,288));
    assert(ui_array_cb2_range(ui_dual_row_transform_shader,vertices,1,1,544));
    assert(!ui_array_cb2_range(ui_dual_row_transform_shader,vertices,1,1,540));
  }
  assert(find_ui_shader(indexed_atlas2_shader.maxwell_sha256[0],indexed_atlas2_shader.maxwell_sha256[1])==&indexed_atlas2_shader);
  std::vector<uint8_t> cb(28);
  assert(atlas_dynamic_range(cb,64,7));
  assert(!atlas_dynamic_range(cb,60,7));
  cb[26]=0x80;cb[27]=0x7f;
  assert(!atlas_dynamic_range(cb,0x4100,7));
  assert(!atlas_dynamic_range(cb,0x4100,5));
  cb.assign(20,0);assert(atlas_dynamic_range(cb,64,5));
  std::array<uint8_t,28> atlas_constants{};
  const std::array<float,7> atlas_values{1530.0f,0.1f,1.1f,4.1f,5.1f,2.1f,3.1f};
  for(size_t i=0;i<atlas_values.size();++i) {
    const auto value=std::bit_cast<uint32_t>(atlas_values[i]);
    for(unsigned b=0;b<4;++b)atlas_constants[i*4+b]=uint8_t(value>>(8*b));
  }
  std::array<uint8_t,24> vertices{};
  vertices[6]=255; // vértice ausente do índice
  vertices[14]=171;
  vertices[22]=169;
  const std::array<uint8_t,6> draw_indices{1,0,2,0,1,0};
  assert(!atlas_dynamic_range(atlas_constants,0x4100,7));
  assert(atlas2_indexed_range(atlas_constants,0x4100,vertices,draw_indices));
  assert(!atlas2_indexed_range(atlas_constants,0x4000,vertices,draw_indices));
  vertices[22]=172;
  assert(!atlas2_indexed_range(atlas_constants,0x4100,vertices,draw_indices));
  const std::array<uint8_t,2> invalid_vertex{3,0};
  assert(!atlas2_indexed_range(atlas_constants,0x4100,vertices,invalid_vertex));

  {
    Maxwell1yStageProof p{464,"prefix",2,{{{0,7},{12,9}}}};
    const auto read=[](uint32_t off){return off==0?7u:9u;};
    assert(maxwell_1y_stage_proof_matches(p,464,16,"prefix",read));
    assert(!maxwell_1y_stage_proof_matches(p,472,16,"prefix",read));
    assert(!maxwell_1y_stage_proof_matches(p,464,16,"changed",read));
    assert(!maxwell_1y_stage_proof_matches(p,464,12,"prefix",read));
    assert(!maxwell_1y_stage_proof_matches(p,464,16,"prefix",[](uint32_t){return 0u;}));
    p.reads[1].offset=0;assert(!maxwell_1y_stage_proof_matches(p,464,16,"prefix",read));
    p.read_count=65;assert(!maxwell_1y_stage_proof_matches(p,464,16,"prefix",read));
  }
  mrt_observed_descriptor_contract();
  constexpr uint64_t base=0x7000000000, span=2867200;
  assert(private_feedback_snapshot(true,base,base,span,span,1120,630,1120,630,4,4,true));
  assert(!private_feedback_snapshot(false,base,base,span,span,1120,630,1120,630,4,4,true));
  assert(!private_feedback_snapshot(true,base+512,base,span,span,1120,630,1120,630,4,4,true));
  assert(!private_feedback_snapshot(true,base,base,span-512,span,1120,630,1120,630,4,4,true));
  assert(!private_feedback_snapshot(true,base,base,span,span,1119,630,1120,630,4,4,true));
  assert(!private_feedback_snapshot(true,base,base,span,span,1120,630,1120,630,3,4,true));
  assert(!private_feedback_snapshot(true,base,base,span,span,1120,630,1120,630,4,4,false));
  std::puts("private_feedback_exact_geometry PASS");
  static_assert(find_textured_shader(textured_8074.maxwell[0],textured_8074.maxwell[1])==&textured_8074);
  static_assert(find_textured_shader(textured_1y_unpack.maxwell[0],textured_1y_unpack.maxwell[1])==&textured_1y_unpack);
  static_assert(!find_textured_shader(textured_1y_unpack.maxwell[0],textured_8074.maxwell[1]));
  static_assert(textured_1y_unpack.vertex_bytes==72 && !textured_1y_unpack.fragment_bytes && textured_1y_unpack.private_candidate);
  constexpr size_t MiB=1024*1024;
  static_assert(!maxwell_private_stream_fits(7,60*MiB,8*MiB,false));
  static_assert(maxwell_private_stream_fits(7,60*MiB,8*MiB,true));
  static_assert(!maxwell_private_stream_fits(16,60*MiB,8*MiB,true));
  static_assert(!maxwell_private_stream_fits(2,0,65*MiB,true));
  static_assert(!maxwell_private_stream_fits(3,255*MiB,2*MiB,true));
  static_assert(!maxwell_private_stream_fits(3,SIZE_MAX,1,true));
  static_assert(maxwell_sampled_texture_view(0x58d7ff8fu)->view.format==VulkanTextureFormat::R32Float);
  static_assert(maxwell_sampled_texture_view(0x58d4920fu)->view.format==VulkanTextureFormat::R32Uint);
  static_assert(!maxwell_sampled_texture_view(0x8004920fu));
  constexpr auto zview=maxwell_sampled_texture_view(0x76da4a29u);
  static_assert(zview && zview->aspect==MaxwellSampleAspect::Z24Depth && zview->view.format==VulkanTextureFormat::R32Float);
  constexpr uint32_t stencil_tic=(0x24a29u|(2u<<19)|(2u<<22)|(2u<<25)|(7u<<28));
  constexpr auto sview=maxwell_sampled_texture_view(stencil_tic);
  static_assert(sview && sview->aspect==MaxwellSampleAspect::S8Stencil && sview->view.format==VulkanTextureFormat::R32Uint);
  static_assert(!maxwell_sampled_texture_view(0x76da4a29u^(1u<<22)));
  static_assert(maxwell_z24_sample_word(0x000000ffu,MaxwellSampleAspect::Z24Depth)==0);
  static_assert(maxwell_z24_sample_word(0xffffff00u,MaxwellSampleAspect::Z24Depth)==0x3f800000);
  static_assert(maxwell_z24_sample_word(0x800000a5u,MaxwellSampleAspect::Z24Depth)==0x3f000001);
  static_assert(maxwell_z24_sample_word(0x800000a5u,MaxwellSampleAspect::S8Stencil)==0xa5);
  std::vector<uint8_t> packed_depth{0xa5,0,0,0x80,0x17,0,0,0x80,0x81,0xff,0xff,0xff};
  auto stencil_sample=packed_depth;
  assert(maxwell_materialize_sample_aspect(packed_depth,MaxwellSampleAspect::Z24Depth));
  assert((packed_depth==std::vector<uint8_t>{1,0,0,0x3f,1,0,0,0x3f,0,0,0x80,0x3f}));
  assert(maxwell_materialize_sample_aspect(stencil_sample,MaxwellSampleAspect::S8Stencil));
  assert((stencil_sample==std::vector<uint8_t>{0xa5,0,0,0,0x17,0,0,0,0x81,0,0,0}));
  assert(!maxwell_materialize_sample_aspect(std::span(stencil_sample).first(3),MaxwellSampleAspect::S8Stencil));
  // Exercita layout block-linear com padding e cruzamento de GOB.
  constexpr uint32_t zw=19,zh=9,zpitch=128,zshift=1;
  std::vector<uint8_t> tiled_z(zpitch*16,0xee),linear_z(zw*zh*4);
  for(uint32_t y=0;y<zh;++y)for(uint32_t x=0;x<zw;++x){
    const auto at=maxwell_gob_offset(x*4,y,zpitch,1u<<zshift);
    const uint32_t z=((x*0x10001u+y*0x12345u)&0xffffffu)<<8 | ((x+y)&255u);
    for(unsigned j=0;j<4;++j)tiled_z.at(at+j)=uint8_t(z>>(8*j));
  }
  const auto tiled_before=tiled_z;
  assert(maxwell_detile_texels(tiled_z,linear_z,zw,zh,zpitch,zshift,4));
  assert(maxwell_materialize_sample_aspect(linear_z,MaxwellSampleAspect::Z24Depth));
  for(uint32_t y=0;y<zh;++y)for(uint32_t x=0;x<zw;++x){
    const uint32_t z=((x*0x10001u+y*0x12345u)&0xffffffu)<<8;
    const auto value=maxwell_z24_sample_word(z,MaxwellSampleAspect::Z24Depth);
    for(unsigned j=0;j<4;++j)assert(linear_z[(y*zw+x)*4+j]==uint8_t(value>>(8*j)));
  }
  assert(tiled_z==tiled_before);
  std::puts("maxwell_z24_sample PASS: observed TIC, depth/stencil separation, GOB padding immutable");
  std::vector<uint32_t> invalid_spv(851);
  try{(void)normalize_1y_unpack_spirv(invalid_spv,false);assert(false);}catch(const std::runtime_error&){}
  batch_capture_contract();
  no_zeta_planner_contract();
  surface_journal_contract();
  surface_planner_contract();
  MaxwellReplayRange range;
  assert(!range.covers(0x1000,0x1000));
  assert(!range.include(0,0) && !range.include(UINT64_MAX,2));
  assert(range.include(0x703bff8000ull,0x2bc000));
  assert(range.covers(0x703bff8000ull,0x2bc000));
  assert(!range.covers(0x703bff7fffull,1));
  assert(range.include(0x703c800000ull,0x2bc000));
  assert(range.covers(0x703bff8000ull,0x2bc000) && range.covers(0x703c800000ull,0x2bc000));
  assert(!range.covers(range.base+range.size,1));
  assert(!range.include(MaxwellReplayRange::limit-1,2));
  MaxwellReplayBatch<std::vector<int>> enlarged;
  assert(enlarged.byte_limit()==64u*1024*1024);
  enlarged.enable_verified_1y_budget();
  assert(enlarged.byte_limit()==160u*1024*1024);
  assert(!enlarged.can_append(64u*1024*1024+1));
  enlarged.append({1},64u*1024*1024);enlarged.append({2},64u*1024*1024);
  assert(!enlarged.can_append(32u*1024*1024+1));enlarged.append({3},32u*1024*1024);
  assert(!enlarged.can_append(1));
  try {enlarged.enable_verified_1y_budget();assert(false);}catch(const std::logic_error &){}
  constexpr std::array<MaxwellPairAlias,1> aliases{{{{"new-vs","new-fs"},textured_1y_unpack.maxwell}}};
  static_assert(canonical_maxwell_pair("new-vs","new-fs",aliases)==textured_1y_unpack.maxwell);
  static_assert(canonical_maxwell_pair("new-vs","wrong-fs",aliases)[0]=="new-vs");
  static_assert(canonical_maxwell_pair("wrong-vs","new-fs",aliases)[1]=="new-fs");
  static_assert(maxwell_1y_batch_shape(5855,4886) && !maxwell_1y_batch_shape(5855,4885));
  static_assert(maxwell_1y_live_envelope(5855,4886) && maxwell_1y_live_envelope(5865,4894));
  static_assert(!maxwell_1y_live_envelope(5699,4886) && !maxwell_1y_live_envelope(6101,4894));
  static_assert(!maxwell_1y_live_envelope(5855,4699) && !maxwell_1y_live_envelope(5865,5101));
  static_assert(maxwell_1y_reference_draws(5855,4886,false)==12 && maxwell_1y_reference_draws(6277,5251,true)==13);
  static_assert(maxwell_1y_reference_draws(6277,5251,false)==0 && maxwell_1y_reference_draws(6277,5252,true)==0);
  static_assert(maxwell_1y_textured_ordinal(7,textured_1y_dual.maxwell[0],textured_1y_dual.maxwell[1]));
  static_assert(!maxwell_1y_textured_ordinal(8,textured_1y_dual.maxwell[0],textured_1y_dual.maxwell[1]));
  MaxwellReplayBatch<std::vector<int>> batch;
  assert(batch.complete() && !batch.current());
  batch.append({1,2},64);assert(!batch.complete() && (*batch.current())[0]==1);
  batch.advance();assert(batch.complete());
  batch.append({3,4},128);assert(!batch.complete() && (*batch.current())[0]==3);
  batch.advance();assert(batch.complete());
  batch.rewind();assert((*batch.current())[0]==1);batch.advance();assert((*batch.current())[0]==3);batch.advance();
  assert(batch.size()==2 && batch.bytes()==192 && batch.complete());
  assert(!batch.can_append(0) && !batch.can_append(SIZE_MAX));
  for(unsigned i=2;i<batch.max_draws;++i)batch.append({int(i)},1);
  assert(!batch.can_append(1));
  MaxwellReplayBatch<int> bounded;
  bounded.append(1,bounded.max_bytes);assert(!bounded.can_append(1));
  VulkanDrawInput input;input.profile=VulkanDrawProfile::SolidCbuf8;input.width=1120;input.height=630;
  input.shader_windows_sha256={std::string(64,'a'),std::string(64,'b')};
  input.vertex_stride=12;input.vertex_attributes={{0,0x38400000,0}};input.count=6;
  input.viewport={0,0,1120,630,0,1};input.scissor={0,0,1120,630};input.depth_write=true;
  input.vertices={1,2,3};input.color={4,5,6};input.depth={7};input.stencil={8};
  const auto encoded=encode_draw_capture(input);assert(decode_draw_capture(encoded)==input);
  const auto reject=[](const auto &bytes){try{(void)decode_draw_capture(bytes);return false;}catch(const std::runtime_error &){return true;}};
  for(size_t n=0;n<encoded.size();++n)assert(reject(std::span(encoded).first(n)));
  auto invalid=encoded;invalid.push_back(0);assert(reject(invalid));
  invalid=encoded;invalid[8]=255;assert(reject(invalid));
  auto stencil_draw=input;
  stencil_draw.depth_write=false;
  const VulkanStencilFace front{0,6,0,7,255,255,0},back{0,0,0,7,255,255,0};
  stencil_draw.stencil_test=VulkanStencilState{{front,back},true};
  assert(stencil_draw.zeta_write() && stencil_draw.stencil_test->write_mask()==255);
  const auto two_sided=encode_draw_capture(stencil_draw);
  assert(two_sided[7]=='6' && decode_draw_capture(two_sided)==stencil_draw);
  assert(reject(std::span(two_sided).first(two_sided.size()-1)));
  invalid=two_sided;invalid.back()=1;assert(reject(invalid));
  stencil_draw.profile=VulkanDrawProfile::TexturedCbuf3;
  using C=VulkanTextureComponent;
  constexpr auto packed_view=maxwell_sampled_texture_view(0x74e24915u);
  static_assert(packed_view && !packed_view->block_bytes && packed_view->view.texel_bytes()==2);
  static_assert(packed_view->view.components==std::array{C::Blue,C::Identity,C::Red,C::One});
  constexpr auto glyph_view=maxwell_sampled_texture_view(0x2002491du);
  static_assert(glyph_view && !glyph_view->block_bytes && glyph_view->view.format==VulkanTextureFormat::R8);
  static_assert(glyph_view->view.texel_bytes()==1);
  static_assert(glyph_view->view.components==std::array{C::Zero,C::Zero,C::Zero,C::Red});
  static_assert(maxwell_sampled_texture_view(0x58d24908u)->view==VulkanTextureView{});
  static_assert(maxwell_sampled_texture_view(0x58d24926u)->block_bytes==16);
  static_assert(maxwell_sampled_texture_view(0x58d24924u)->block_bytes==8);
  auto strip_capture=stencil_draw;
  strip_capture.triangle_strip=true;
  assert(decode_draw_capture(encode_draw_capture(strip_capture))==strip_capture);
  static_assert(!maxwell_sampled_texture_view(0x000a4908u)); // Selector reservado.
  static_assert(!maxwell_sampled_texture_view(0x80024915u)); // Perfil sRGB/format diverge.
  stencil_draw.texture_views[0]=packed_view->view;
  assert(maxwell_single_mip_filters(0x351,stencil_draw.texture_views[0]));
  assert(stencil_draw.texture_views[0].nearest_min && stencil_draw.texture_views[0].nearest_mag);
  assert(!maxwell_single_mip_filters(0x300,stencil_draw.texture_views[0]));
  VulkanTextureView linear;
  assert(maxwell_single_mip_filters(0x3e2,linear) && !linear.nearest_min && !linear.nearest_mag);
  VulkanTextureView mixed;
  assert(maxwell_single_mip_filters(0x361,mixed) && !mixed.nearest_min && mixed.nearest_mag);
  assert(maxwell_single_mip_filters(0x352,mixed) && mixed.nearest_min && !mixed.nearest_mag);
  assert(!maxwell_single_mip_filters(0x312,mixed)); // Mip reservado.

  const auto packed565=encode_draw_capture(stencil_draw);
  assert(packed565[7]=='9' && decode_draw_capture(packed565)==stencil_draw);
  stencil_draw.texture_views[0]=maxwell_sampled_texture_view(0x58d4920fu)->view;
  assert(maxwell_single_mip_filters(0x351,stencil_draw.texture_views[0]));
  assert(decode_draw_capture(encode_draw_capture(stencil_draw))==stencil_draw);
  stencil_draw.texture_views[0]=maxwell_sampled_texture_view(0x58d7ff8fu)->view;
  assert(decode_draw_capture(encode_draw_capture(stencil_draw))==stencil_draw);
  stencil_draw.stencil_test.reset();
  assert(decode_draw_capture(encode_draw_capture(stencil_draw))==stencil_draw);
  assert(maxwell_color_write_mask(0x111)==7 && maxwell_color_write_mask(0x1000)==8);
  assert(maxwell_color_write_mask(0)==0 && !maxwell_color_write_mask(2));
  input.color_write_mask=7;input.depth_write=false;input.depth.clear();input.stencil.clear();
  auto masked=encode_draw_capture(input);assert(masked[7]=='2' && decode_draw_capture(masked)==input);
  masked[masked.size()-4]=16;assert(reject(masked));
  static_assert(find_ui_shader(indexed_loading_shader.maxwell_sha256[0],
                                     indexed_loading_shader.maxwell_sha256[1])==&indexed_loading_shader);
  static_assert(find_ui_shader(indexed_float_shader.maxwell_sha256[0],
                                     indexed_float_shader.maxwell_sha256[1])==&indexed_float_shader);
  static_assert(!find_ui_shader(indexed_float_shader.maxwell_sha256[0],
                                      indexed_loading_shader.maxwell_sha256[1]));
  VulkanDrawInput indexed=input;
  indexed.profile=VulkanDrawProfile::IndexedTextured;
  indexed.vertex_stride=8;indexed.vertex_attributes={{0,0x31e00000,0},{1,0x11400001,4}};
  indexed.indices={0,0,1,0,2,0,1,0,3,0,2,0};
  indexed.vertex_constants.resize(20);indexed.vertex_constants2.resize(0x4100);
  auto serialized=encode_draw_capture(indexed);
  assert(serialized[7]=='3' && decode_draw_capture(serialized)==indexed);
  assert(reject(std::span(serialized).first(serialized.size()-1)));
  serialized[8]=1;assert(reject(serialized));
  for(size_t i=0;i<2;++i)indexed.shader_windows_sha256[i]=indexed_float_shader.maxwell_sha256[i];
  indexed.vertex_stride=16;indexed.vertex_attributes={{0,0x38800000,0},{1,0x38800001,8}};
  indexed.vertex_constants.clear();indexed.vertex_constants2.resize(0x60);
  assert(decode_draw_capture(encode_draw_capture(indexed))==indexed);
  indexed.additive_destination=true;
  const auto additive=encode_draw_capture(indexed);
  assert(additive[7]=='4' && decode_draw_capture(additive)==indexed);
  assert(reject(std::span(additive).first(additive.size()-1)));
  auto glyph_draw=indexed;
  glyph_draw.texture_views[0]=glyph_view->view;
  glyph_draw.texture.resize(glyph_draw.texture_width*glyph_draw.texture_height);
  const auto glyph=encode_draw_capture(glyph_draw);
  assert(glyph[7]=='9' && decode_draw_capture(glyph)==glyph_draw);
  glyph_draw.profile=VulkanDrawProfile::TexturedCbuf3;
  glyph_draw.additive_destination=false;
  assert(reject(encode_draw_capture(glyph_draw)));
  auto composition=indexed;
  composition.profile=VulkanDrawProfile::CompositedUi;
  composition.indices.clear();
  composition.additive_destination=false;
  composition.alpha_source_one=true;
  composition.texture2_width=composition.texture2_height=2;
  composition.texture2.resize(16,0xaa);
  const auto two_textures=encode_draw_capture(composition);
  assert(two_textures[7]=='5' && decode_draw_capture(two_textures)==composition);
  assert(reject(std::span(two_textures).first(two_textures.size()-1)));

  // V10 retains the additional attachments without changing older captures.
  auto mrt=input;
  mrt.profile=VulkanDrawProfile::MultiTextureMrt;
  mrt.color2=mrt.color;mrt.color2_rg16f=true;mrt.color2_write_mask=3;
  for(auto &t:mrt.extra_textures){t.width=t.height=1;t.bytes={1,2,3,4};}
  mrt.extra_textures[1].view.format=VulkanTextureFormat::Rg16Float;
  const auto mrt_bytes=encode_draw_capture(mrt);
  assert(mrt_bytes[7]=='A' && decode_draw_capture(mrt_bytes)==mrt);
  auto dual=input;dual.profile=VulkanDrawProfile::TexturedCbuf3;
  dual.shader_windows_sha256={std::string(textured_1y_dual.maxwell[0]),std::string(textured_1y_dual.maxwell[1])};
  dual.texture2_width=dual.texture2_height=1;dual.texture2.assign(4,0x34);
  assert(find_textured_shader(dual.shader_windows_sha256[0],dual.shader_windows_sha256[1])==&textured_1y_dual);
  const auto dual_bytes=encode_draw_capture(dual);
  assert(dual_bytes[7]=='9' && decode_draw_capture(dual_bytes)==dual);
  dual.texture_views[1].format=VulkanTextureFormat::Rg16Float;
  assert(decode_draw_capture(encode_draw_capture(dual))==dual);
  assert(find_textured_shader(textured_1y_dual.maxwell[0],dual_fixture_fragment)==nullptr);
  assert(is_dual_fixture(textured_1y_dual.maxwell[0],dual_fixture_fragment));
  auto post=input;post.profile=VulkanDrawProfile::TexturedCbuf3;
  post.shader_windows_sha256={std::string(textured_1y_post.maxwell[0]),std::string(textured_1y_post.maxwell[1])};
  post.vertex_constants.assign(post_vertex_bytes,1);post.fragment_constants.assign(post_fragment1_bytes,2);post.vertex_constants2.assign(post_fragment3_bytes,3);
  assert(find_textured_shader(post.shader_windows_sha256[0],post.shader_windows_sha256[1])==&textured_1y_post);
  const auto post_bytes=encode_draw_capture(post);assert(post_bytes[7]=='9' && decode_draw_capture(post_bytes)==post);
  assert(find_textured_shader(post_fixture_vs,post_fixture_fs)==nullptr);
  assert(reject(std::span(post_bytes).first(post_bytes.size()-1)));
  assert(reject(std::span(mrt_bytes).first(mrt_bytes.size()-1)));
  auto malformed=mrt_bytes;malformed[8]=0;assert(reject(malformed));
  // Last extra texture: width,height,format,4 selectors,filters,size,4 bytes.
  malformed=mrt_bytes;malformed[malformed.size()-40+8+1]=1;
  assert(reject(malformed));

  // BC3 mantém as quatro cores de RGB565 mesmo quando c0 < c1.
  const auto bc3=decode_bc3_block(std::array<uint8_t,16>{
    0,255,0x38,0,0,0,0,0,0x1f,0,0,0xf8,0xe4,0,0,0});
  const std::array<uint8_t,16> expected{0,0,255,0,255,0,0,255,85,0,170,0,170,0,85,0};
  assert(std::equal(expected.begin(),expected.end(),bc3.begin()));
  auto descending=decode_bc3_block(std::array<uint8_t,16>{
    255,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0});
  assert(descending[3]==218 && descending[7]==255);
  const auto bc1=decode_bc_color_block(std::array<uint8_t,8>{0x1f,0,0,0xf8,0xe4,0,0,0},false);
  const std::array<uint8_t,16> expected_bc1{0,0,255,255,255,0,0,255,127,0,127,255,0,0,0,0};
  assert(std::equal(expected_bc1.begin(),expected_bc1.end(),bc1.begin()));
  std::puts("maxwell_replay_contract PASS: ordered replays, union bounds, draw and byte caps");
}
