// Adaptador host do importador MIT P5R (c1ac91102749e2335971aaad658b70f20270feab).
// Usa a mesma unidade de tradução para aproveitar o leitor interno sem alterar o donor.
#include "nximport.cpp"
#include "nce/romfs.hpp"
#include <arpa/inet.h>
#include <bit>
#include <iostream>
#include <mutex>
#include <sys/socket.h>
#include <netinet/tcp.h>

namespace nxi {
namespace {
static_assert(std::endian::native==std::endian::little);
struct File {
    int fd;
    explicit File(const char* path) : fd(open(path,O_RDONLY|O_CLOEXEC)) {
        if(fd<0) fail("cannot open read-only input");
    }
    ~File(){close(fd);}
    File(const File&)=delete;
};
#ifndef NS4_LOCAL_ROMFS_ONLY
bool transfer(int fd,void* data,size_t size,bool output,int extra=0) {
    auto* p=static_cast<uint8_t*>(data);
    while(size) {
        auto n=output?send(fd,p,size,MSG_NOSIGNAL|extra):recv(fd,p,size,0);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)return false;
        p+=n;size-=n;
    }
    return true;
}
void serve(int fd,std::string_view token,uint64_t title,VerifiedLevel& rom) {
    std::array<char,32> credential{};
    if(!transfer(fd,credential.data(),credential.size(),false) ||
       std::string_view(credential.data(),credential.size())!=token)return;
    std::array<uint64_t,2> identity{title,rom.size};
    if(!transfer(fd,identity.data(),sizeof(identity),true))return;
    std::array<uint64_t,2> request{};
    std::vector<uint8_t> bytes;
    while(transfer(fd,request.data(),sizeof(request),false)) {
        const auto [offset,size]=request;
        uint64_t result=UINT64_MAX;
        if(size<=ns4::nce::kRomfsReadLimit && offset<=rom.size && size<=rom.size-offset)
            try {
                bytes.resize(size);
                rom.read(offset,bytes.data(),bytes.size());
                result=size;
            } catch(const Fail&) {
                // VerifiedLevel::load marca o cache antes de verificar. Nunca reutilizar um bloco rejeitado.
                rom.c_start=~uint64_t(0);
            }
        // Agrupa cabeçalho e payload no TCP, sem alterar o framing.
        if(!transfer(fd,&result,sizeof(result),true,result!=UINT64_MAX && result?MSG_MORE:0) ||
           (result!=UINT64_MAX && !transfer(fd,bytes.data(),bytes.size(),true)))return;
    }
}
#endif
class LocalRomfs final : public ns4::nce::RomfsStorage {
    File nca_file;
    FdStorage input;
    std::unique_ptr<Nca> program;
    mutable std::mutex mutex;
public:
    std::unique_ptr<VerifiedLevel> rom;
    uint8_t header[0x50]{};
    LocalRomfs(const char* nca_path,const char* prod_path,const char* title_path,const char* cnmt_path,
               const char* ticket_path,std::string_view expected_hash)
        : nca_file(nca_path),input(nca_file.fd,"Program NCA") {
    if(!crypto_self_test())fail("invalid source launch");
    File prod_file(prod_path),title_file(title_path),cnmt_file(cnmt_path);
    FdStorage prod(prod_file.fd,"prod.keys"),titles(title_file.fd,"title.keys"),meta(cnmt_file.fd,"Application CNMT");
    const auto cnmt=read_small(meta,4096);
    const auto* bytes=reinterpret_cast<const uint8_t*>(cnmt.data());
    if(cnmt.size()<0x68 || rd64(bytes)!=title() || rd32(bytes+8) || bytes[12]!=0x80 ||
       cnmt[102]!=1 || hex(bytes+0x30,32)!=expected_hash ||
       (rd64(bytes+0x60)&0xffffffffffffull)!=input.size)
        fail("unexpected CNMT or Program NCA metadata");
    Keys keys;
    keys.load_prod(read_small(prod,1<<20));
    keys.load_title(read_small(titles,4<<20));
    uint8_t key[32];
    if(!keys.header_key(key))fail("missing NCA header key");
    File ticket_file(ticket_path);
    FdStorage ticket_input(ticket_file.fd,"title ticket");
    uint8_t ticket[0x2c0];
    if(ticket_input.size<sizeof(ticket))fail("truncated title ticket");
    ticket_input.read(0,ticket,sizeof(ticket));
    if(rd32(ticket)!=0x10004 || ticket[0x281]!=0)fail("unsupported title ticket");
    Ticket entry{};
    std::memcpy(entry.enc_key,ticket+0x180,16);
    const std::map<std::string,Ticket> tickets{{hex(ticket+0x2a0,16),entry}};
    secure_zero(ticket,sizeof(ticket));
    secure_zero(&entry,sizeof(entry));
    program=open_nca(&input,0,input.size,"Program NCA",keys,key,tickets);
    secure_zero(key,sizeof(key));
    if(!program || program->title_id!=title() || program->content_type!=0 || !program->key_ok)
        fail("Program NCA identity or key unavailable");
    int index=-1;
    for(int i=0;i<4;++i) {
        const auto& section=program->sec[i];
        if(!section.present || section.partition()!=0)continue;
        if(index!=-1 || section.is_sparse() || section.is_patch() ||
           (section.crypt()!=1 && section.crypt()!=3) || section.off>input.size || section.size>input.size-section.off)
            fail("unsupported base Program RomFS section");
        index=i;
    }
    if(index<0)fail("Program RomFS missing");
    auto* section=plain_section(*program,index);
    const auto* fs=program->sec[index].fs;
    const auto* ivfc=fs+8;
    const auto levels=rd32(ivfc+12);
    if(levels<2 || levels>7)fail("invalid IVFC depth");
    for(unsigned i=0;i<levels-1;++i) {
        const auto* level=ivfc+16+24*i;
        const auto offset=rd64(level),size=rd64(level+8);
        const auto order=rd32(level+16);
        if(order<5 || order>20 || offset>section->size || !size || size>section->size-offset)
            fail("invalid IVFC bounds");
    }
    rom=open_ivfc(section,fs,"Program RomFS");
    rom->read(0,header,sizeof(header));
    auto previous=rd64(header+0x48);
    if(rd64(header)!=sizeof(header) || previous<sizeof(header) || previous>rom->size)
        fail("invalid raw RomFS header");
    for(unsigned i=8;i<0x48;i+=16) {
        const auto offset=rd64(header+i),size=rd64(header+i+8);
        if(offset<previous || offset>rom->size || size>rom->size-offset)
            fail("invalid RomFS table range");
        previous=offset+size;
    }
    }
    uint64_t title() const override {return 0x01006cf00cf60000ull;}
    uint64_t size() const override {return rom->size;}
    bool read(uint64_t offset,std::span<uint8_t> out) const override {
        if(out.size()>ns4::nce::kRomfsReadLimit || offset>size() || out.size()>size()-offset)return false;
        std::lock_guard lock(mutex);
        try {rom->read(offset,out.data(),out.size());return true;}
        catch(const Fail&) {rom->c_start=~uint64_t(0);return false;}
    }
};

#ifndef NS4_LOCAL_ROMFS_ONLY
int run(const char* nca_path,const char* prod_path,const char* title_path,const char* cnmt_path,const char* ticket_path,
        std::string_view expected_hash,std::string_view token) {
    if(token.size()!=32)fail("invalid source launch");
    LocalRomfs source(nca_path,prod_path,title_path,cnmt_path,ticket_path,expected_hash);
    auto &rom=source.rom;
    const auto &header=source.header;
    const auto title=source.title();
    const int listener=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    sockaddr_in address{};
    address.sin_family=AF_INET;
    address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    socklen_t length=sizeof(address);
    if(listener<0 || bind(listener,reinterpret_cast<sockaddr*>(&address),length) ||
       getsockname(listener,reinterpret_cast<sockaddr*>(&address),&length) || listen(listener,2))
        fail("cannot start loopback listener");
    uint8_t header_digest[32];
    sha256(header,sizeof(header),header_digest);
    std::cout<<ntohs(address.sin_port)<<' '<<rom->size<<' '<<hex(header_digest,32)<<std::endl;
    for(;;) {
        const int peer=accept(listener,nullptr,nullptr);
        if(peer<0 && errno==EINTR)continue;
        if(peer<0)fail("cannot accept loopback connection");
        const timeval timeout{30,0};
        const int no_delay=1;
        setsockopt(peer,IPPROTO_TCP,TCP_NODELAY,&no_delay,sizeof(no_delay));
        setsockopt(peer,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
        setsockopt(peer,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
        serve(peer,token,title,*rom);
        close(peer);
    }
}
#endif
}
}
#ifdef NS4_LOCAL_ROMFS_ONLY
namespace ns4::nce {
std::shared_ptr<const RomfsStorage> open_local_romfs(const std::string &root,const std::string &credentials) {
    constexpr auto expected="0b489fe1dbb8ccddca84832f6296e8385bea05c77c53791c30afabfe585dd8d1";
    return std::make_shared<nxi::LocalRomfs>((root+"/program.nca").c_str(),(credentials+"/prod.keys").c_str(),
        (credentials+"/title.keys").c_str(),(credentials+"/base.cnmt").c_str(),(credentials+"/base.tik").c_str(),expected);
}
}
#else
int main(int argc,char** argv) {
    if(argc!=7)return 2;
    std::string token;
    if(!std::getline(std::cin,token))return 2;
    try {return nxi::run(argv[1],argv[2],argv[3],argv[4],argv[5],argv[6],token);}
    catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
#endif
