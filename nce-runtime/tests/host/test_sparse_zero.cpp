#include "nce/sparse_zero.hpp"
#include <iostream>
using namespace ns4::nce;
int main(){
  unsigned n=0;auto check=[&](bool v){++n;if(!v)throw std::runtime_error("contrato zero divergente");};
  auto reject=[&](const char *code,auto fn){try{fn();}catch(const Error&e){check(e.code==code);return;}check(false);};
  auto fixture=[](){Module m;m.name="synthetic";for(unsigned i=0;i<3;++i){m.segments[i].offset=i*4096;m.segments[i].permissions=i==0?5:i==1?1:3;m.segments[i].bytes.assign(i==2?0x1e24:4096,0x5a);}m.header_zero_fill_begin=0x3e24;m.header_zero_fill_end=m.image_end=0x7000;m.mod0_bss_begin=0x4000;m.mod0_bss_end=0x69a0;return m;};
  auto m=fixture();MappedImage image(m);
  *static_cast<uint8_t*>(image.writable_data(0x3fff,1))=0x71;
  *static_cast<uint8_t*>(image.writable_data(0x69a0,1))=0x72;
  image.guard_pristine_mod0_bss();
  reject("BSS_ZERO_GUARD",[&]{image.writable_data(0x4000,1);});
  image.seal();auto count=image.mod0_bss_resident_pages();
  reject("BSS_ZERO_CONTRACT",[&]{image.consume_pristine_mod0_bss(0x4001,0x29a0);});
  reject("BSS_ZERO_CONTRACT",[&]{image.consume_pristine_mod0_bss(0x4000,0x29a1);});
  image.consume_pristine_mod0_bss(0x4000,0x29a0);check(image.mod0_bss_resident_pages()==count);
  check(*static_cast<const uint8_t*>(image.at(0x4000,1))==0 && *static_cast<const uint8_t*>(image.at(0x699f,1))==0);
  check(*static_cast<const uint8_t*>(image.at(0x3fff,1))==0x71 && *static_cast<const uint8_t*>(image.at(0x69a0,1))==0x72);
  *static_cast<uint8_t*>(image.writable_data(0x5000,1))=7;check(*static_cast<const uint8_t*>(image.at(0x5000,1))==7);
  reject("BSS_ZERO_CONTRACT",[&]{image.consume_pristine_mod0_bss(0x4000,0x29a0);});
  MappedImage dirty(m);*static_cast<uint8_t*>(dirty.writable_data(0x4000,1))=1;
  reject("BSS_NOT_PRISTINE",[&]{dirty.guard_pristine_mod0_bss();});
  auto bad=fixture();bad.mod0_bss_begin=0x3000;MappedImage initialized(bad);
  reject("BSS_NOT_PRISTINE",[&]{initialized.guard_pristine_mod0_bss();});
  Context c{};c.x[0]=0x100000;c.x[2]=0xa20;c.x[30]=0x2000;c.x[31]=0x3000;c.v[0]={1,2};
  rtld_zero_return_state(c);check(c.x[0]==0x100000 && c.x[9]==0x100a18 && c.x[12]==0x100a58 && c.x[30]==0x2000 && c.x[31]==0x3000 && c.nzcv()==0x60000000 && !c.v[0].lo);
  c.x[1]=1;reject("ZERO_STATE_PROFILE",[&]{rtld_zero_return_state(c);});
  std::cout<<"SPARSE_ZERO_CONTRACT_PASS checks="<<n<<'\n';
}
