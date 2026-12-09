#include "nce/canonical_color.hpp"
#include <cstdlib>
#include <iostream>
using namespace ns4::nce;
void check(bool b,const char *s){if(!b){std::cerr<<s<<'\n';std::exit(1);}}
int main(){
  const uint64_t base=0x703bd38000, va=0x58a760000;
  const uint32_t span=0x2bc000, off=0x2c0000;
  check(canonical_color_span(1120,630,0x40)==span,"geometry");
  check(!canonical_color_span(0,630,0x40) && !canonical_color_span(1120,630,0x41) && !canonical_color_span(4096,4096,0x40),"invalid geometry");
  CanonicalColorView a{va,base,0,span,1120,630,0x40,0xdb,49,33,26,std::string(64,'a')};
  CanonicalColorView b{va+off,base+off,off,span,1120,630,0x40,0xdb,49,17,26,std::string(64,'b')};
  std::vector<CanonicalColorView> committed;
  remember_canonical_color(committed,a);remember_canonical_color(committed,b);
  check(committed.size()==2,"separate views in same NvMap");
  check(canonical_color_matches(committed[1],va+off,base+off,base,span,1120,630,0x40,0xdb),"historical slot1 exact view");
  check(!canonical_color_matches(b,va,base,base,span,1120,630,0x40,0xdb),"slot0 not slot1");
  check(!canonical_color_matches(b,va+off,base+off,base,span,1120,630,0x40,0xfe),"different kind");
  check(!canonical_color_matches(b,va+off,base+off,base+4096,span,1120,630,0x40,0xdb),"different backing offset");
  auto candidate=committed;
  invalidate_canonical_color(candidate,base,span);
  check(candidate.size()==1 && candidate[0].offset==off,"invalidate only overlapping slot");
  check(committed.size()==2,"candidate rollback");
  invalidate_canonical_color(candidate,base+off-4,8);
  check(candidate.empty(),"partial overlap invalidates");
  check(!canonical_ranges_overlap(base,span,base+span,4),"adjacent ranges");
  auto smaller=a;smaller.span=4096;
  remember_canonical_color(committed,smaller);
  check(committed.size()==2 && committed.back().span==4096,"replace overlapping view");
  std::cout<<"PASS canonical_color_contract\n";
}
