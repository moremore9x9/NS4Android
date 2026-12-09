#include "nce/nvn_abi.hpp"
#include "nce/nvn_objects.hpp"
#include "nce/nvn_commands.hpp"
#include <cstring>
#include <iostream>
#include <stdexcept>
using namespace ns4::nce;
void check(bool v){if(!v)throw std::runtime_error("NVN ABI fixture");}
int main(){
  Module m;m.segments[0].bytes.resize(128);m.segments[1].offset=4096;
  constexpr char raw[]="nvnBootstrapLoader\0nvnDeviceGetProcAddress\0foo_nvnQueueSubmitCommands\0nvnQueueSubmitCommands\0nvnBad-Name\0";
  m.segments[1].bytes.assign(raw,raw+sizeof raw);
  const auto names=nvn_literal_names(m);check(names.size()==3&&names.contains("nvnQueueSubmitCommands"));
  check(!nvn_proc_name("nvnBad-Name")&&!nvn_proc_name("nnvDeviceInitialize"));
  check(nvn_trace_worthy("nvnQueueSubmitCommands")&&!nvn_trace_worthy("nvnDeviceBuilderSetDefaults"));
  check(nvn_text_address(m,124)&&!nvn_text_address(m,125)&&!nvn_text_address(m,128));
  Symbol s;s.name="nvnBootstrapLoader";s.section=1;s.type=2;s.value=8;m.symbols.push_back(s);
  check(nvn_export(m,s.name)==8);s.value=12;m.symbols.push_back(s);check(!nvn_export(m,s.name));
  auto b=nvn_probe_instruction(0x14000004,0x1000,0x8000);check(b&&b->direct_branch&&b->target==0x1010);
  b=nvn_probe_instruction(0x17ffffff,0x1000,0x8000);check(b&&b->target==0xffc);
  auto p=nvn_probe_instruction(0xa9bf7bfd,0x1000,0x8000);check(p&&!p->direct_branch&&p->word==0xa9bf7bfd&&p->target==0x1004);
  p=nvn_probe_instruction(0x90000000,0x1000,0x2000);check(p&&p->word==0xf0ffffe0u);
  p=nvn_probe_instruction(0x10000000,0x1000,0x1004);check(p&&p->word==0x10ffffe0u);
  check(!nvn_probe_instruction(0x94000000,0x1000,0x8000)&&!nvn_probe_instruction(0xd65f03c0,0x1000,0x8000));
  check(!nvn_probe_instruction(0xd503233f,0x1000,0x8000)&&!nvn_probe_instruction(0x10000000,0x1000,0x200000));
  NvnObjects objects;
  auto pool=nvn_object_init("nvnMemoryPoolInitialize");auto size=nvn_object_query("nvnMemoryPoolGetSize");auto flags=nvn_object_query("nvnMemoryPoolGetFlags");
  check(pool&&size&&flags&&nvn_object_finalize("nvnMemoryPoolFinalize")==pool);
  check(nvn_trace_worthy("nvnBufferFinalize")&&nvn_trace_worthy("nvnTextureGetWidth")&&!nvn_object_query("nvnBufferGetAddress"));
  auto gen=objects.begin(0x1000,*pool);check(gen&&!objects.query(0x1000,*size));
  check(objects.complete(0x1000,gen,*pool,{0x2000,0x10000,0xdeadbeef00000001ull},true));
  check(objects.query(0x1000,*size)->value==0x10000&&!objects.query(0x1000,*size)->verified);
  check(objects.verify(0x1000,gen,*size,0x10000)&&objects.query(0x1000,*size)->verified);
  check(objects.query(0x1000,*flags)->value==1&&objects.verify(0x1000,gen,*flags,0xffff00000001ull));
  auto newer=objects.begin(0x1000,*pool);check(newer>gen&&!objects.query(0x1000,*size));
  check(!objects.complete(0x1000,gen,*pool,{1,2,3},true)&&!objects.verify(0x1000,gen,*size,0x10000));
  check(objects.complete(0x1000,newer,*pool,{0x3000,0x20000,2},true));
  check(!objects.verify(0x1000,newer,*size,0x10000)&&!objects.query(0x1000,*size));
  objects.erase(0x1000);check(!objects.query(0x1000,*flags));
  gen=objects.begin(0x1000,*pool);check(!objects.complete(0x1000,gen,*pool,{1,2,3},false)&&objects.size()==0);
  auto buf=nvn_object_init("nvnBufferInitialize");auto bsize=nvn_object_query("nvnBufferGetSize");check(buf&&bsize);
  gen=objects.begin(0x1000,*pool);check(objects.complete(0x1000,gen,*pool,{0x100000,0x1000,3},true));
  gen=objects.begin(0x2000,*buf);check(objects.complete(0x2000,gen,*buf,{0x1000,0x100,0x400},true));
  auto span=objects.buffer_backing(0x2000);check(span&&span->address==0x100100&&span->size==0x400&&span->pool==0x1000);
  check(objects.snapshot(0x2000)->generation==gen);
  auto invalid=objects.begin(0x2001,*buf);check(objects.complete(0x2001,invalid,*buf,{0x1000,0xf00,0x400},true)&&!objects.buffer_backing(0x2001));
  auto recycled=objects.begin(0x1000,*pool);check(objects.complete(0x1000,recycled,*pool,{0x200000,0x1000,3},true)&&!objects.buffer_backing(0x2000));
  check(!objects.query(0x2000,*size)&&objects.query(0x2000,*bsize)->value==0x400);
  auto tex=nvn_object_init("nvnTextureInitialize");auto width=nvn_object_query("nvnTextureGetWidth");check(tex&&width&&tex->fields.size()==10);
  gen=objects.begin(0x3000,*tex);check(objects.complete(0x3000,gen,*tex,{0x1000,0,1120,630,1,1,7,1,2,0},true));
  check(objects.query(0x3000,*width)->value==1120);
  NvnCommands cmds;Context c{};std::array<uint8_t,4096> mem{};
  auto read=[&](uint64_t a,std::span<uint8_t> dst){if(a<0x1000||a-0x1000>mem.size()||dst.size()>mem.size()-(a-0x1000))return false;std::memcpy(dst.data(),mem.data()+a-0x1000,dst.size());return true;};
  cmds.initialize(0x100,true);cmds.begin(0x100);c.x[0]=0x100;c.x[2]=0x1000;c.x[3]=15;mem[0]=42;
  auto clear=nvn_capture_command("nvnCommandBufferClearColor",c,read);check(clear.decoded&&clear.blobs[0].bytes.size()==16);cmds.append(0x100,std::move(clear));mem[0]=0;
  c.x[1]=4;c.x[2]=0;c.x[3]=6;cmds.append(0x100,nvn_capture_command("nvnCommandBufferDrawArrays",c,read));
  check(cmds.end(0x100,0x234)&&cmds.list(0x234)->commands[0].blobs[0].bytes[0]==42);
  uint64_t h=0x234;std::memcpy(mem.data(),&h,8);c.x[0]=0x200;c.x[1]=1;c.x[2]=0x1000;
  auto submit=nvn_capture_command("nvnQueueSubmitCommands",c,read);auto r=cmds.submit(submit);check(r.complete&&r.known==1&&r.commands==2&&r.draws==1);
  cmds.begin(0x100);c.x[0]=0x100;c.x[2]=0x999;auto bad=nvn_capture_command("nvnCommandBufferClearColor",c,read);check(bad.read_failed&&!bad.decoded);cmds.append(0x100,std::move(bad));check(cmds.end(0x100,0x234));r=cmds.submit(submit);check(!r.complete&&r.known==1&&r.read_failures==1);
  cmds.erase_handle(0x234);check(!cmds.submit(submit).complete);cmds.begin(0x100);cmds.append(0x100,nvn_capture_command("nvnCommandBufferBindBlendState",c,read));check(cmds.end(0x100,0x345)&&!cmds.list(0x345)->complete);cmds.finalize(0x100);check(!cmds.list(0x345));
  c.x[0]=0x300;c.x[1]=1;c.x[2]=0x1000;uint64_t shader[]={0x500000000,0x1100};std::memcpy(mem.data(),shader,sizeof shader);mem[0x100]=0x12;mem[0x7f8]=0x34;auto prog=nvn_capture_command("nvnProgramSetShaders",c,read);check(prog.decoded&&prog.blobs.size()==3&&prog.blobs[2].bytes[0]==0x34);cmds.program(std::move(prog),true);mem[0x7f8]=0;check(cmds.program(0x300)->blobs[2].bytes[0]==0x34);cmds.erase_program(0x300);check(!cmds.program(0x300));
  c.x[1]=9;c.x[2]=0x1000;auto targets=nvn_capture_command("nvnCommandBufferSetRenderTargets",c,read);check(!targets.decoded&&targets.read_failed);
  // Full clear must be linked to the exact recorded object generation.
  gen=objects.begin(0x3000,*tex);check(objects.complete(0x3000,gen,*tex,{0x1000,0,4,3,1,1,0x25,1,8,0},true));
  Context cl{};cl.x[1]=0x3000;cl.x[3]=0x1000;cl.x[4]=0x1040;cl.x[5]=15;
  uint32_t rect[]={0,0,0,4,3,1};float rgba[]={1,0.5f,0,1};std::memcpy(mem.data(),rect,24);std::memcpy(mem.data()+0x40,rgba,16);
  auto op=nvn_capture_command("nvnCommandBufferClearTexture",cl,read);op.object_generation=gen;
  auto work=nvn_full_texture_clear(op,objects);check(work&&work->width==4&&work->height==3);
  std::vector<uint8_t> pixels(48);for(size_t i=0;i<pixels.size();i+=4){pixels[i]=255;pixels[i+1]=128;pixels[i+3]=255;}
  check(nvn_verify_clear(*work,pixels));pixels[0]=254;check(!nvn_verify_clear(*work,pixels));op.object_generation++;check(!nvn_full_texture_clear(op,objects));
  NvnCommand mask;mask.name="nvnCommandBufferBindChannelMaskState";mask.x[1]=0x1000;auto getters=nvn_state_getters(mask);check(getters.size()==8&&getters[0].output_arg==2);std::vector<uint64_t> vals(32,1);check(nvn_finish_state(mask,vals)&&mask.decoded&&mask.blobs[0].bytes.size()==256);
  NvnCommand st;st.name="nvnProgramSetShaders";st.decoded=true;st.x[1]=1;st.blobs={{2,0,std::vector<uint8_t>(16)},{8,0,std::vector<uint8_t>(4)},{9,0,std::vector<uint8_t>(0x60)}};
  uint64_t gpu=0x500000000;uint32_t magic=0x98761234,fields[]={64,8,100,128,48};std::memcpy(st.blobs[0].bytes.data(),&gpu,8);std::memcpy(st.blobs[1].bytes.data(),&magic,4);std::memcpy(st.blobs[2].bytes.data(),fields,20);
  auto stages=nvn_shader_stages(st);check(stages&&stages->size()==1&&(*stages)[0].size==128&&(*stages)[0].control.size()==0x880);st.blobs[1].bytes[0]=0;check(!nvn_shader_stages(st));
  NvnCommands nested;nested.initialize(1,true);nested.begin(1);nested.append(1,mask);check(nested.end(1,11));
  Context call{};call.x[1]=1;call.x[2]=0x1000;uint64_t child=11;std::memcpy(mem.data(),&child,8);auto sub=nvn_capture_command("nvnQueueSubmitCommands",call,read);
  nested.initialize(2,true);nested.begin(2);nested.append(2,nvn_capture_command("nvnCommandBufferCopyCommands",call,read));check(nested.end(2,22));nested.erase_handle(11);child=22;std::memcpy(mem.data(),&child,8);sub=nvn_capture_command("nvnQueueSubmitCommands",call,read);check(nested.flatten(sub)&&nested.flatten(sub)->size()==1);
  nested.begin(2);nested.append(2,nvn_capture_command("nvnCommandBufferCallCommands",call,read));check(nested.end(2,22));check(!nested.flatten(sub));
  // Lista executável privada: resolução de alvo, estado, cor e geração.
  uint64_t attachment=0x3000;
  std::memcpy(mem.data(),&attachment,8);
  Context rt{};rt.x[1]=1;rt.x[2]=0x1000;
  auto bind=nvn_capture_command("nvnCommandBufferSetRenderTargets",rt,read);
  nvn_capture_render_targets(bind,objects);
  Context ss{};ss.x[3]=4;ss.x[4]=3;
  auto scissor=nvn_capture_command("nvnCommandBufferSetScissor",ss,read);
  Context fc{};fc.x[2]=0x1040;fc.x[3]=15;
  auto color=nvn_capture_command("nvnCommandBufferClearColor",fc,read);
  const std::array list{bind,scissor,mask,color};
  auto plan=nvn_plan_private_replay(list,objects,4);
  check(plan.blocker.empty() && plan.operations.size()==1);
  const auto &image=std::get<NvnClearWork>(plan.operations[0]);
  check(image.texture==attachment && image.generation==gen && image.color[1]==0.5f);
  Context report{};report.x[1]=0xfedcba98;report.x[2]=0x500420100;
  auto report_op=nvn_capture_command("nvnCommandBufferReportValue",report,read);
  const std::array mixed{report_op,bind,scissor,mask,color,report_op};
  auto mixed_plan=nvn_plan_private_replay(mixed,objects,4);
  check(mixed_plan.blocker.empty() && mixed_plan.operations.size()==3);
  std::array<uint8_t,48> private_backing;
  private_backing.fill(0xff);
  const auto &first=std::get<NvnReportWork>(mixed_plan.operations.front());
  const auto &last=std::get<NvnReportWork>(mixed_plan.operations.back());
  check(first.gpu_va==last.gpu_va && first.value==0xfedcba98);
  check(nvn_write_private_report(private_backing,16,first.value,0x12345678abcdef01ull));
  check(!nvn_write_private_report(private_backing,17,0,0) &&
        !nvn_write_private_report(private_backing,48,0,0));
  check(private_backing[15]==255 && private_backing[32]==255 &&
        private_backing[16]==0x98 && private_backing[19]==0xfe && private_backing[24]==1 &&
        private_backing[27]==0xab && private_backing[31]==0x12);
  check(nvn_write_private_report(private_backing,16,last.value,0x12) && private_backing[24]==0x12);
  report_op.x[2]+=4;
  check(nvn_plan_private_replay(std::span(&report_op,1),objects,1).blocker=="REPORT_DESTINATION");
  check(nvn_report_ticks(625)==384);
  Context zeta_bind=rt;zeta_bind.x[4]=0x7000;
  const auto zg=objects.begin(0x7000,*tex);
  check(objects.complete(0x7000,zg,*tex,{0x1000,128,4,3,1,1,0x35,1,8,0},true));
  auto zeta=nvn_capture_command("nvnCommandBufferSetRenderTargets",zeta_bind,read);
  nvn_capture_render_targets(zeta,objects);
  Context sync{};sync.x[1]=2;
  const auto barrier=nvn_capture_command("nvnCommandBufferBarrier",sync,read);
  auto aligned=report_op;aligned.x[2]-=4;
  const std::array report_pass{aligned,zeta,barrier,mask,aligned};
  check(nvn_plan_private_replay(report_pass,objects,2).operations.size()==2);
  objects.erase(0x7000);
  check(nvn_plan_private_replay(report_pass,objects,2).blocker=="STALE_REPORT_PASS_ATTACHMENT");

  auto unsupported=list;
  unsupported[3].name="nvnCommandBufferDrawArrays";
  check(nvn_plan_private_replay(unsupported,objects,4).blocker=="UNSUPPORTED:nvnCommandBufferDrawArrays");
  check(objects.native_descriptor_pool(0x6000,NvnObjectKind::TexturePool,0x1000,0x100,32));
  const auto pool_generation=objects.snapshot(0x6000)->generation;
  check(objects.register_descriptor(0x6000,2,attachment));
  check(objects.descriptor(0x6000,pool_generation,2)->generation==gen);
  check(!objects.register_descriptor(0x6000,32,attachment));
  check(objects.native_sampler(0x8000) &&
        !objects.register_descriptor(0x6000,2,0x8000) &&
        !objects.descriptor(0x6000,pool_generation,2));
  check(objects.register_descriptor(0x6000,2,attachment));
  objects.erase(attachment);
  check(nvn_plan_private_replay(list,objects,4).blocker=="STALE_COLOR_ATTACHMENT");
  check(!objects.descriptor(0x6000,pool_generation,2));
  // Um comando copiado ou chamado não pode pertencer a outro device.
  nested.initialize(3,true,0x44);
  nested.begin(3);nested.append(3,mask);check(nested.end(3,33));
  nested.initialize(4,true,0x55);
  child=33;std::memcpy(mem.data(),&child,8);
  nested.begin(4);nested.append(4,nvn_capture_command("nvnCommandBufferCopyCommands",call,read));
  check(nested.end(4,44) && !nested.list(44)->complete);
  std::cout<<"NVN_ABI_CONTRACT_PASS\n";
}
