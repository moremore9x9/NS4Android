#include "nce/vi_color_provenance.hpp"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
using namespace ns4::nce;
namespace {
struct Producer {
  uint64_t gpu_va,cpu_va;
  uint32_t map_id,span,width,height,layout;
  std::string expected_hash,canonical_final_hash;
  uint32_t changed_bytes=0;
  uint32_t format=0xd5;
};
struct JournalWrite {
  struct {uint64_t cpu_va;uint32_t map_id=0,kind=0;} dst;
  uint32_t width;
  std::vector<uint8_t> surface_bytes;
  std::optional<CanonicalColorView> color_proof{};
  bool persist_color_proof=false;
};
struct Completion {
  uint32_t fence_id=49,fence_before=29,fence_after=33;
  std::vector<Producer> draws,color_clears;
  std::vector<CanonicalColorView> historical_decompressions,presentation_decompressions;
};
void check(bool pass,const char *label) {
  if(!pass){std::cerr<<"FAIL "<<label<<'\n';std::exit(1);}
}
}
int main() {
  const std::string black="9e2aa6f56ee3a0259079f3ce1511fe888a0b7cb9118ca0a3af2b916dabf9102d";
  const std::string intermediate="9c92e967229fdf9eb5deece326c3e121a66b590a062ca917d10fad0363ca06e4";
  const Producer draw{0x58a760000,0x7040000000,26,2867200,1120,630,0x40,intermediate,black,0};
  const ViColorTarget target{draw.cpu_va,draw.span,draw.map_id,draw.width,draw.height,4,4480};
  Completion c;
  auto select=[&]{return find_vi_color_producer(c,target,49,33);};
  check(!select(),"empty completion");
  c.draws.push_back(draw);
  check(select() && select()->sha256==black && select()->gpu_va==draw.gpu_va,"zero-delta completed draw");
  auto clear=draw;clear.expected_hash=intermediate;
  c.color_clears.push_back(clear);
  check(select() && select()->sha256==black,"journal final supersedes intermediate clear");
  c.draws[0].canonical_final_hash.clear();
  check(!select(),"missing final proof cannot fall back to clear");
  c.draws[0].canonical_final_hash=std::string(64,'z');
  check(!select(),"invalid hash");
  c.draws[0]=draw;
  check(!find_vi_color_producer(c,target,48,33),"foreign fence");
  check(find_vi_color_producer(c,target,49,32).has_value(),"8087 threshold already reached in 8086");
  check(find_vi_color_producer(c,target,49,30).has_value(),"first increment of committed batch");
  check(!find_vi_color_producer(c,target,49,29),"previous batch boundary");
  check(!find_vi_color_producer(c,target,49,28),"stale threshold");
  c.fence_before=34;
  check(!select(),"invalid wrapped interval unsupported by NVDRV");
  c.fence_before=33;
  check(select().has_value(),"legacy no-increment exact fence");
  check(!find_vi_color_producer(c,target,49,32),"no-increment cannot admit older threshold");
  c.fence_before=29;
  check(!find_vi_color_producer(c,target,49,34),"future threshold");
  for(unsigned i=0;i<7;++i) {
    auto wrong=target;
    switch(i) {
      case 0:++wrong.map_id;break;
      case 1:wrong.cpu_va+=4;break;
      case 2:wrong.span-=4;break;
      case 3:++wrong.width;break;
      case 4:++wrong.height;break;
      case 5:--wrong.block_height_log2;break;
      case 6:wrong.pitch+=64;break;
    }
    check(!find_vi_color_producer(c,wrong,49,33),"mismatched descriptor");
  }
  c.draws.clear();c.color_clears[0].expected_hash=black;
  check(select() && select()->sha256==black,"legacy clear-only");
  c.color_clears[0].format=0xde;
  check(!select(),"RG16F clear cannot produce an RGBA8 VI buffer");
  c.color_clears[0].format=0xd5;
  check(find_vi_color_producer(c,target,49,32).has_value(),"clear-only completed interior threshold");
  c.color_clears[0].expected_hash.clear();
  check(!select(),"clear without digest");
  std::vector<JournalWrite> journal{{{100},8,{1,2,3,4,5,6,7,8}},{{108},4,{}}};
  auto view=vi_last_complete_surface(journal,100,8);
  check(view.size()==8 && view[0]==1 && view[7]==8,"reuse complete draw with disjoint report");
  journal.push_back({{100},8,{9,9,9,9,9,9,9,9}});
  view=vi_last_complete_surface(journal,100,8);
  check(view.size()==8 && view[0]==9,"later clear supersedes draw");
  journal.push_back({{104},4,{}});
  check(vi_last_complete_surface(journal,100,8).empty(),"later overlapping report requires overlay");
  journal.push_back({{96},16,std::vector<uint8_t>(16,7)});
  view=vi_last_complete_surface(journal,100,8);
  check(view.size()==8 && view[0]==7,"covering surface can supply subrange");
  journal.push_back({{99},4,{}});
  check(vi_last_complete_surface(journal,100,8).empty(),"partial overlap from before target");
  check(vi_last_complete_surface(journal,200,8).empty(),"no producer");
  // Pacote 8089: descompressão do slot 1 sem draw ou clear no lote.
  const CanonicalColorView old{0x58aa20000,0x703bff8000,0x2c0000,2867200,1120,630,0x40,0xdb,49,29,26,black};
  const ViColorTarget second{old.cpu_va,old.span,old.map_id,old.width,old.height,4,4480,old.offset};
  Completion h;
  h.fence_before=33;h.fence_after=36;
  h.historical_decompressions.push_back(old);
  auto historical=[&]{return find_vi_color_producer(h,second,49,36);};
  check(!historical(),"historical execution alone is not final proof");
  std::vector<JournalWrite> unrelated{{{old.cpu_va-0x1000},16,{}}};
  check(vi_historical_unchanged(old,unrelated),"disjoint writes retain proof");
  check(!vi_historical_unchanged(old,unrelated,old.cpu_va+4,24),"ioctl output overlap rejects proof");
  unrelated.push_back({{old.cpu_va+old.span-4},16,{}});
  check(!vi_historical_unchanged(old,unrelated),"later partial write invalidates proof");
  unrelated.pop_back();
  unrelated.push_back({{old.cpu_va-4},8,{}});
  check(!vi_historical_unchanged(old,unrelated),"overlap from preceding range invalidates proof");
  unrelated.pop_back();
  unrelated.push_back({{old.cpu_va+old.span},4,{}});
  check(vi_historical_unchanged(old,unrelated),"adjacent write preserves proof");
  h.presentation_decompressions.push_back(old);
  check(historical() && historical()->historical && historical()->sha256==black &&
        historical()->gpu_va==old.gpu_va,"8090 selects retired historical decompression");
  check(!find_vi_color_producer(h,second,49,29),"old producer fence is not current fence");
  check(!find_vi_color_producer(h,second,48,36),"foreign fence");
  check(!find_vi_color_producer(h,second,49,37),"future fence");
  check(!find_vi_color_producer(h,target,49,36),"other slot same map cannot use proof");
  auto wrong_offset=second;wrong_offset.offset=0;
  check(!find_vi_color_producer(h,wrong_offset,49,36),"descriptor offset mismatch");
  h.presentation_decompressions[0].kind=0;
  check(!historical(),"unsupported kind");
  h.presentation_decompressions[0]=old;
  h.presentation_decompressions[0].sha256.clear();
  check(!historical(),"invalid proof digest");
  h.presentation_decompressions[0]=old;
  const auto backing=old.cpu_va-old.offset;
  const auto size=old.offset+old.span;
  std::vector<CanonicalColorView> live{old};
  check(vi_historical_live(old,live,backing,size),"live NvMap proof");
  check(!vi_historical_live(old,live,backing+4096,size),"changed backing");
  check(!vi_historical_live(old,live,backing,size-4),"shortened map");
  live[0].sha256=intermediate;
  check(!vi_historical_live(old,live,backing,size),"replaced proof");
  live.clear();
  check(!vi_historical_live(old,live,backing,size),"freed proof");
  auto current=draw;current.cpu_va=old.cpu_va;current.gpu_va=old.gpu_va;
  h.draws.push_back(current);
  check(historical() && !historical()->historical,"current draw takes precedence");
  h.draws[0].canonical_final_hash.clear();
  check(!historical(),"invalid current draw cannot fall back to historical proof");
  // 8131: dois draws privados e DECOMPRESS_SURFACE depois do produtor.
  // A geometria do trace é real; os bytes e hashes são sintéticos.
  auto a=old; a.sha256=intermediate; a.producer_value=0;
  auto b=a; b.sha256=black;
  std::vector<JournalWrite> local;
  local.push_back({{a.cpu_va,a.map_id,a.kind},a.span,std::vector<uint8_t>(a.span,1),a,true});
  local.push_back({{b.cpu_va,b.map_id,b.kind},b.span,std::vector<uint8_t>(b.span,2),b,true});
  const auto exact=[&](const JournalWrite &w){return journal_color_matches(w,b.gpu_va,b.cpu_va,backing,b.map_id,b.span,b.width,b.height,b.layout,b.kind);};
  check(last_overlapping_gpu_write(local,b.cpu_va,b.span)==&local[1] && exact(local[1]),"8131 latest exact local producer");
  check(vi_exact_journal_digest(local,b.cpu_va,b.span)==black,"digest follows latest complete color write");
  check(vi_exact_journal_digest(local,b.cpu_va+4,b.span-4).empty(),"whole-image digest cannot cover a subrange");
  check(!final_journal_color(local,local[0],backing,size,49,40,0,0),"superseded first draw cannot publish proof");
  auto promoted=final_journal_color(local,local[1],backing,size,49,40,0,0);
  check(promoted && promoted->sha256==black && promoted->producer_value==40,"publish final producer only after commit");
  check(!final_journal_color(local,local[1],backing,size,49,40,b.cpu_va+4,24),"ioctl output invalidates final proof");
  check(!final_journal_color(local,local[1],backing,size-4,49,40,0,0),"truncated backing");
  check(!journal_color_matches(local[1],b.gpu_va+512,b.cpu_va,backing,b.map_id,b.span,b.width,b.height,b.layout,b.kind),"wrong GPU view");
  check(!journal_color_matches(local[1],b.gpu_va,b.cpu_va,backing,b.map_id+1,b.span,b.width,b.height,b.layout,b.kind),"wrong NvMap");
  check(!journal_color_matches(local[1],b.gpu_va,b.cpu_va,backing,b.map_id,b.span,b.width,b.height,b.layout,0xfe),"wrong kind");
  local.push_back({{b.cpu_va+b.span},4,{}});
  check(last_overlapping_gpu_write(local,b.cpu_va,b.span)==&local[1],"disjoint report retains local producer");
  check(vi_exact_journal_digest(local,b.cpu_va,b.span)==black,"disjoint report leaves the digest valid");
  local.push_back({{b.cpu_va+4},4,{}});
  check(!exact(*last_overlapping_gpu_write(local,b.cpu_va,b.span)),"raw overlapping report blocks local producer");
  check(vi_exact_journal_digest(local,b.cpu_va,b.span).empty(),"overlapping report requires a new digest");
  check(!final_journal_color(local,local[1],backing,size,49,40,0,0),"later report invalidates persistent proof");
  local.pop_back();
  local.push_back({{b.cpu_va},b.span,std::vector<uint8_t>(b.span,2)});
  check(!exact(*last_overlapping_gpu_write(local,b.cpu_va,b.span)),"equal-sized untyped depth/DMA is not color");
  local.pop_back();
  auto partial=b;partial.sha256=intermediate;
  local.push_back({{b.cpu_va,b.map_id,b.kind},b.span,std::vector<uint8_t>(b.span,3),partial,false});
  check(exact(local.back()) && !final_journal_color(local,local.back(),backing,size,49,40,0,0),"partial clear local only unless inherited");
  local.back().persist_color_proof=true;
  check(final_journal_color(local,local.back(),backing,size,49,40,0,0).has_value(),"partial clear extending exact proof");
  local.back().dst.kind=0xfe;
  check(!exact(local.back()),"tag cannot override resolved backing kind");
  local.back().dst.kind=b.kind;
  local.back().surface_bytes.pop_back();
  check(!exact(local.back()),"truncated staged surface rejected");
  std::cout<<"PASS vi_color_provenance_contract\n";
}
