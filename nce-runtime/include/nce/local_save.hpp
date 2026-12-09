#pragma once
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <memory>
#include <span>
#include <limits>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace ns4::nce {
// Adaptação do modelo de diretórios de hle_fs.cpp::EnsureSaveData e
// save_dir_of (P5R/P4G, MIT). A raiz é configuração do host, nunca do guest.
// Não reserva a capacidade/journal do Horizon.
struct LocalSaveResult { int error=0; bool created=false; };
namespace local_save_detail {
struct Directory {
  int fd;
  explicit Directory(int value):fd(value){}
  ~Directory(){if(fd>=0)::close(fd);}
  Directory(const Directory&)=delete;
  Directory& operator=(const Directory&)=delete;
};
inline int validate_directory(int fd) {
  struct stat info{};
  if(::fstat(fd,&info))return errno;
  if(!S_ISDIR(info.st_mode) || info.st_uid!=::geteuid() || (info.st_mode&0077))return EACCES;
  return 0;
}
inline int create_child(int parent,const char* name,bool &created) {
  if(::mkdirat(parent,name,0700)==0){created=true;return 0;}
  return errno==EEXIST?0:errno;
}
inline constexpr int directory_flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
}
inline LocalSaveResult ensure_local_save(const std::string &root,uint64_t title,
                                        const std::array<uint64_t,2> &uid) {
  using namespace local_save_detail;
  if(root.empty() || root.front()!='/' || root.find('\0')!=std::string::npos ||
     !title || (!uid[0] && !uid[1]))return {EINVAL,false};
  // Raiz privada deve ser criada pelo host. O_NOFOLLOW impede links no
  // último componente da raiz e em todos os componentes escolhidos pelo guest.
  Directory base(::open(root.c_str(),directory_flags));
  if(base.fd<0)return {errno,false};
  if(const int error=validate_directory(base.fd))return {error,false};
  char title_name[17]{},user_name[33]{};
  std::snprintf(title_name,sizeof(title_name),"%016llx",static_cast<unsigned long long>(title));
  std::snprintf(user_name,sizeof(user_name),"%016llx%016llx",static_cast<unsigned long long>(uid[0]),static_cast<unsigned long long>(uid[1]));
  bool title_created=false,user_created=false;
  if(const int error=create_child(base.fd,title_name,title_created))return {error,false};
  Directory title_dir(::openat(base.fd,title_name,directory_flags));
  if(title_dir.fd<0)return {errno,false};
  if(const int error=validate_directory(title_dir.fd))return {error,false};
  if(const int error=create_child(title_dir.fd,user_name,user_created))return {error,false};
  Directory user_dir(::openat(title_dir.fd,user_name,directory_flags));
  if(user_dir.fd<0)return {errno,false};
  if(const int error=validate_directory(user_dir.fd))return {error,false};
  // Só confirmar a existência persistente depois de sincronizar a hierarquia.
  if(::fsync(user_dir.fd) || ::fsync(title_dir.fd) || ::fsync(base.fd))return {errno,false};
  return {0,user_created};
}
// Abertura sem criação: só o AM EnsureSaveData pode criar a hierarquia.
using LocalSaveDirectory = local_save_detail::Directory;
struct LocalSaveOpen {std::shared_ptr<LocalSaveDirectory> lease;int error=0;};
inline LocalSaveOpen open_local_save(const std::string &root,uint64_t title,
                                     const std::array<uint64_t,2> &uid) {
  using namespace local_save_detail;
  if(root.empty() || root.front()!='/' || root.find('\0')!=std::string::npos ||
     !title || (!uid[0] && !uid[1]))return {{},EINVAL};
  Directory base(::open(root.c_str(),directory_flags));
  if(base.fd<0)return {{},errno};
  if(const int error=validate_directory(base.fd))return {{},error};
  char name[33]{};
  std::snprintf(name,sizeof(name),"%016llx",static_cast<unsigned long long>(title));
  Directory parent(::openat(base.fd,name,directory_flags));
  if(parent.fd<0)return {{},errno};
  if(const int error=validate_directory(parent.fd))return {{},error};
  std::snprintf(name,sizeof(name),"%016llx%016llx",static_cast<unsigned long long>(uid[0]),static_cast<unsigned long long>(uid[1]));
  auto result=std::make_shared<Directory>(-1);
  result->fd=::openat(parent.fd,name,directory_flags);
  if(result->fd<0)return {{},errno};
  if(const int error=validate_directory(result->fd))return {{},error};
  return {std::move(result),0};
}
// MountSaveData/GetEntryType/OpenFile dos Persona inspiram o backend, mas
// a resolução usa openat em cada componente, sem seguir links ou '..'.
inline LocalSaveOpen open_save_entry(const LocalSaveDirectory &root,std::string_view path,
                                    bool regular_only=false) {
  using namespace local_save_detail;
  if(path.empty() || path.front()!='/' || path.size()>0x300 ||
     path.find('\0')!=std::string_view::npos || path.find('\\')!=std::string_view::npos)
    return {{},EINVAL};
  auto current=std::make_shared<Directory>(-1);
  current->fd=::openat(root.fd,".",directory_flags);
  if(current->fd<0)return {{},errno};
  if(const int error=validate_directory(current->fd))return {{},error};
  if(path=="/")return regular_only?LocalSaveOpen{{},EISDIR}:LocalSaveOpen{current,0};
  path.remove_prefix(1);
  while(!path.empty()) {
    const auto slash=path.find('/');const bool last=slash==std::string_view::npos;
    const auto part=path.substr(0,slash);
    if(part.empty() || part=="." || part==".." || part.size()>255)return {{},EINVAL};
    const std::string name(part);
    struct stat before{};
    if(::fstatat(current->fd,name.c_str(),&before,AT_SYMLINK_NOFOLLOW))return {{},errno};
    if(!S_ISDIR(before.st_mode) && !S_ISREG(before.st_mode))return {{},EACCES};
    auto child=std::make_shared<Directory>(-1);
    // O_NONBLOCK evita bloquear em FIFOs; fstat rejeita objetos especiais.
    child->fd=::openat(current->fd,name.c_str(),last?(O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC):directory_flags);
    if(child->fd<0)return {{},errno};
    struct stat st{};
    if(::fstat(child->fd,&st))return {{},errno};
    if(st.st_uid!=::geteuid() || st.st_dev!=before.st_dev || st.st_ino!=before.st_ino)return {{},EACCES};
    if(S_ISDIR(st.st_mode)) {
      if(const int error=validate_directory(child->fd))return {{},error};
      if(last && regular_only)return {{},EISDIR};
    } else if(!last || !S_ISREG(st.st_mode) || st.st_nlink!=1)return {{},EACCES};
    if(last)return {std::move(child),0};
    path.remove_prefix(slash+1);
    if(path.empty())return {{},EINVAL};
    current=std::move(child);
  }
  return {{},EINVAL};
}
inline int local_save_size(const LocalSaveDirectory &file,uint64_t &size) {
  struct stat st{};if(::fstat(file.fd,&st))return errno;
  if(!S_ISREG(st.st_mode) || st.st_size<0)return EINVAL;
  size=uint64_t(st.st_size);return 0;
}
inline int read_local_save(const LocalSaveDirectory &file,uint64_t offset,
                           std::span<uint8_t> bytes,size_t &done) {
  done=0;
  if(offset>uint64_t(std::numeric_limits<off_t>::max()) ||
     bytes.size()>uint64_t(std::numeric_limits<off_t>::max())-offset)return EINVAL;
  while(done<bytes.size()) {
    const auto n=::pread(file.fd,bytes.data()+done,bytes.size()-done,off_t(offset+done));
    if(n<0){if(errno==EINTR)continue;return errno;}
    if(!n)break;
    done+=size_t(n);
  }
  return 0;
}

}
