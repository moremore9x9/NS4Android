#include "nce/thread_memory.hpp"
#include <cstring>
#include <algorithm>
#include <iostream>
using namespace ns4::nce;
int main() {
  unsigned n = 0;
  auto check = [&](bool ok) {
    ++n;
    if (!ok)
      throw std::runtime_error("contrato memória/thread divergente");
  };
  const uint64_t gb = 0x7000000000, base = gb + 0x2f0000000;
  ModulePlacement m;
  m.name = "main";
  m.guest_base = gb;
  m.image_size = 0x10000;
  m.page_size = 4096;
  m.reservation_begin = gb - 0x42000;
  m.reservation_end = gb + 0x11000;
  m.pool_begin = gb - 0x41000;
  m.pool_size = 0x40000;
  ProcessMetadata meta;
  meta.address_bits = 39;
  meta.address_space_type = 3;
  auto l = fixture_process_layout(
      1, gb, meta, {m}, {{"call-memory", base - 4096, base + 65536 + 4096}});
  l.memory_regions.push_back({1, base, 65536, 4, 0, 3, 0, 0, true});
  validate_process_layout(l, 1);
  std::array<uint8_t, 65536> bytes;
  bytes.fill(0xcc);
  GuestWriteView v{1, base, bytes};
  Context c{};
  c.pc = 0x1000;
  c.x[0] = base + 256;
  c.x[1] = base + 512;
  c.x[2] = base + 32768;
  c.x[18] = 12;
  c.x[31] = base + 30000;
  c.set_nzcv(0xa0000000);
  c.tpidr = 0x1234;
  c.tpidrro = 0x5678;
  Site s{SiteKind::Svc, c.pc, 6, 0, 0xd40000c1, {}};
  auto q = prepare_query_memory(l, 1, v, c, s);
  check(bytes[256] == 0xcc && bytes[512] == 0xcc);
  std::array<uint8_t, 40> expected{};
  for (unsigned i = 0; i < 8; ++i) {
    expected[i] = uint8_t(base >> (8 * i));
    expected[8 + i] = uint8_t(uint64_t(65536) >> (8 * i));
  }
  expected[16] = 4;
  expected[24] = 3;
  check(q.memory_info == expected);
  commit_query_memory(l, 1, q, v);
  check(!memcmp(bytes.data() + 256, expected.data(), 40));
  check(bytes[255] == 0xcc && bytes[296] == 0xcc && bytes[512] == 0xcc);
  auto after = c;
  apply_query_reply(after, s, q);
  verify_query_resume(c, after, s, q);
  check(after.x[0] == 0 && after.x[1] == 0 && after.pc == 0x1004 &&
        after.x[31] == c.x[31]);
  auto reject = [&](auto fn) {
    bool caught = false;
    try {
      fn();
    } catch (const Error &) {
      caught = true;
    }
    check(caught);
  };
  auto original = c;
  c.x[2] = base - 1;
  reject([&] { prepare_query_memory(l, 1, v, c, s); });
  c = original;
  c.x[0] = base + 65536 - 39;
  reject([&] { prepare_query_memory(l, 1, v, c, s); });
  c = original;
  auto foreign = v;
  foreign.owner = 2;
  reject([&] { prepare_query_memory(l, 1, foreign, c, s); });
  reject([&] { prepare_query_memory(l, 2, v, c, s); });
  auto bad = l;
  bad.memory_regions[0].type = 0x40000004;
  reject([&] { prepare_query_memory(bad, 1, v, c, s); });
  bad = l;
  bad.memory_regions[0].permission = 1;
  reject([&] { prepare_query_memory(bad, 1, v, c, s); });
  bad = l;
  bad.memory_regions.clear();
  reject([&] { prepare_query_memory(bad, 1, v, c, s); });
  bad = l;
  bad.memory_regions.push_back(bad.memory_regions[0]);
  reject([&] { prepare_query_memory(bad, 1, v, c, s); });
  auto malformed = q;
  malformed.memory_info[36] = 1;
  auto unchanged = bytes;
  reject([&] { commit_query_memory(l, 1, malformed, v); });
  check(bytes == unchanged);
  malformed = q;
  malformed.owner = 2;
  reject([&] { commit_query_memory(l, 1, malformed, v); });
  auto wrong = s;
  wrong.original ^= 4;
  reject([&] { prepare_query_memory(l, 1, v, c, wrong); });
  wrong = s;
  wrong.id = 0x29;
  reject([&] { prepare_query_memory(l, 1, v, c, wrong); });
  after = c;
  apply_query_reply(after, s, q);
  after.x[30] ^= 4;
  reject([&] { verify_query_resume(c, after, s, q); });
  // Visão fechada sintética: contratos de fronteira separados do inventário privado.
  auto closed_bytes=bytes;auto closed_view=v;closed_view.bytes=closed_bytes;
  auto closed=l;closed.query_generation=closed.query_current_generation=1;
  closed.query_intervals={{1,0,gb,0,0,0,0,0},{1,gb,4096,3,0,5,0,0},
    {1,gb+4096,4096,3,0,1,0,0},{1,gb+8192,0xe000,4,0,3,0,0},
    {1,gb+0x10000,base-gb-0x10000,0,0,0,0,0},{1,base,65536,4,0,3,0,0},
    {1,base+65536,(1ull<<39)-base-65536,0,0,0,0,0}};
  check(query_process_memory(closed,1,0).size==gb);
  check(query_process_memory(closed,1,gb).type==3 && query_process_memory(closed,1,gb).permission==5);
  check(query_process_memory(closed,1,gb+4095).base==gb);
  check(query_process_memory(closed,1,gb+4096).permission==1);
  check(query_process_memory(closed,1,base-1).type==0);
  auto terminal=query_process_memory(closed,1,1ull<<39);
  check(terminal.base==(1ull<<39) && terminal.size==uint64_t(0)-(1ull<<39) && terminal.type==16);
  check(query_process_memory(closed,1,UINT64_MAX).size==terminal.size);
  c=original;c.x[2]=0;auto gap=prepare_query_memory(closed,1,closed_view,c,s);
  commit_query_memory(closed,1,gap,closed_view);check(closed_bytes[256+16]==0 && closed_bytes[256+24]==0 && closed_bytes[512]==0xcc);
  c.x[2]=gb;auto code=prepare_query_memory(closed,1,closed_view,c,s);check(code.memory_info[16]==3 && code.memory_info[24]==5);
  auto reject_query=[&](const char *code,auto fn) {
    try {fn();}catch(const Error &e){check(e.code==code);return;}check(false);
  };
  auto broken=closed;broken.query_intervals[0].size-=4096;reject_query("QUERY_INTERVAL_COVERAGE",[&]{query_process_memory(broken,1,0);});
  broken=closed;broken.query_intervals[1].type=2;reject_query("QUERY_INTERVAL_STATE",[&]{query_process_memory(broken,1,gb);});
  broken=closed;broken.query_intervals[1].permission=7;reject_query("QUERY_INTERVAL_STATE",[&]{query_process_memory(broken,1,gb);});
  broken=closed;broken.query_intervals[1].owner=2;reject_query("QUERY_INTERVAL_COVERAGE",[&]{query_process_memory(broken,1,gb);});
  broken=closed;broken.query_intervals[0].size=0;reject_query("QUERY_INTERVAL_COVERAGE",[&]{query_process_memory(broken,1,0);});
  broken=closed;broken.query_current_generation++;reject_query("QUERY_STALE_GENERATION",[&]{query_process_memory(broken,1,0);});
  auto stale_query=code;stale_query.generation=0;reject_query("QUERY_COMMIT",[&]{commit_query_memory(closed,1,stale_query,closed_view);});
  check(bytes[512]==0xcc);c=original;
  MainThreadBinding t;
  t.owner = 1;
  t.identity = t.current_identity = 10;
  t.handle = 0x20001;
  t.generation = t.current_generation = 1;
  t.type = 1;
  t.valid = t.fixture_initial_main_thread = true;
  t.initial_priority = 44;
  t.effective_priority = 43;
  Site priority{SiteKind::Svc, c.pc, 0xc, 0, 0xd4000181, {}};
  c.x[1] = t.handle;
  auto r = get_thread_priority(t, 1, c, priority);
  check(r.result == 0 && r.value == 43);
  after = c;
  apply_priority_reply(after, priority, r);
  verify_priority_resume(c, after, priority, r);
  check(after.x[1] == 43 && bytes == unchanged);
  c.x[1] = 0xffff8000;
  check(get_thread_priority(t, 1, c, priority).value == 43);
  c.x[1] = 0xffff8001;
  reject([&] { get_thread_priority(t, 1, c, priority); });
  c.x[1] = 0x20002;
  reject([&] { get_thread_priority(t, 1, c, priority); });
  c.x[1] = 0x20001;
  auto stale = t;
  stale.generation = 2;
  reject([&] { get_thread_priority(stale, 1, c, priority); });
  stale = t;
  stale.type = 2;
  reject([&] { get_thread_priority(stale, 1, c, priority); });
  reject([&] { get_thread_priority(t, 2, c, priority); });
  auto invalid = r;
  invalid.value = 64;
  reject([&] { apply_priority_reply(c, priority, invalid); });
  Site id{SiteKind::Svc,c.pc,0x25,0,0xd40004a1,{}};
  c.x[1]=t.handle;
  reject([&]{get_thread_id(t,1,c,id);});
  t.fixture_thread_id=true;t.modeled_id=0x1122334455667788ull;
  auto id_reply=get_thread_id(t,1,c,id);
  check(id_reply.value==0x1122334455667788ull && id_reply.value!=t.handle);
  check(get_thread_id(t,1,c,id).value==id_reply.value);
  after=c;apply_thread_id_reply(after,id,id_reply);verify_thread_id_resume(c,after,id,id_reply);
  check(after.x[1]==id_reply.value && bytes==unchanged);
  stale=t;stale.current_generation++;
  reject([&]{get_thread_id(stale,1,c,id);});
  stale=t;stale.type=2;reject([&]{get_thread_id(stale,1,c,id);});
  reject([&]{get_thread_id(t,2,c,id);});
  c.x[1]=t.handle+1;reject([&]{get_thread_id(t,1,c,id);});
  c.x[1]=t.handle;after=c;apply_thread_id_reply(after,id,id_reply);after.x[1]&=0xffffffff;
  reject([&]{verify_thread_id_resume(c,after,id,id_reply);});
  auto tls_layout=l;
  const uint64_t tls_page=0x08020000;
  tls_layout.kernel_map_start=0x08000000;tls_layout.kernel_map_size=0x1000000000;
  tls_layout.auxiliary.push_back({"tlr",tls_page-4096,tls_page+8192});
  tls_layout.memory_regions.push_back({1,tls_page,4096,12,0,3,0,0,false,true});
  std::array<uint8_t,4096> tlr_bytes{};
  GuestWriteView tlr_view{1,tls_page,tlr_bytes};
  t.guest_tlr=tls_page+0x200;t.thread_pointer=t.guest_tlr+0x2000;t.modeled_bootstrap_tlr=true;
  initialize_guest_tlr(tls_layout,t,tlr_view);
  uint64_t ptr=0;memcpy(&ptr,tlr_bytes.data()+0x3f0,8);
  check(ptr==t.thread_pointer);
  uint64_t object=0;memcpy(&object,tlr_bytes.data()+0x3f8,8);check(object==0);
  check(std::all_of(tlr_bytes.begin(),tlr_bytes.begin()+0x3f0,[](auto n){return n==0;}));
  auto no_backing=tlr_view;no_backing.bytes={};reject([&]{validate_guest_tlr(tls_layout,t,no_backing);});
  no_backing=tlr_view;no_backing.owner=2;reject([&]{validate_guest_tlr(tls_layout,t,no_backing);});
  stale=t;stale.current_generation++;reject([&]{validate_guest_tlr(tls_layout,stale,tlr_view);});
  stale=t;stale.guest_tlr+=8;reject([&]{validate_guest_tlr(tls_layout,stale,tlr_view);});
  stale=t;stale.thread_pointer=1ull<<39;reject([&]{validate_guest_tlr(tls_layout,stale,tlr_view);});
  stale=t;stale.thread_pointer=stale.guest_tlr;reject([&]{validate_guest_tlr(tls_layout,stale,tlr_view);});
  tlr_bytes[0x3f8]=1;reject([&]{initialize_guest_tlr(tls_layout,t,tlr_view);});
  auto tls_bad=tls_layout;tls_bad.memory_regions.back().type=4;reject([&]{validate_guest_tlr(tls_bad,t,tlr_view);});
  tls_bad=tls_layout;tls_bad.kernel_map_size=0;tls_bad.kernel_map_start=0;
  reject([&]{validate_guest_tlr(tls_bad,t,tlr_view);});
  std::cout << "THREAD_MEMORY_CONTRACT_PASS checks=" << n << '\n';
}
