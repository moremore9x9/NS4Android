#pragma once
#include "live_pad.hpp"
#include <array>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
namespace ns4::nce {
// Read only the host-authorized private state file. Never follow symlinks,
// wait on a pipe, accept stale input or execute instructions from the file.
inline std::optional<LivePadSample> read_live_pad_file(const char *path) noexcept {
  const int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
  if(fd<0)return {};
  struct stat st{};timespec now{};
  if(fstat(fd,&st)!=0 || !S_ISREG(st.st_mode) || st.st_uid!=getuid() ||
     (st.st_mode&0777)!=0600 || st.st_size<=0 || st.st_size>160 ||
     clock_gettime(CLOCK_REALTIME,&now)!=0) {close(fd);return {};}
  // Compare seconds first; the interval is tiny, so arithmetic stays bounded.
  if(st.st_mtim.tv_sec>now.tv_sec || st.st_mtim.tv_sec<now.tv_sec-2) {close(fd);return {};}
  const auto age=(int64_t(now.tv_sec)-int64_t(st.st_mtim.tv_sec))*1000000000ll+
                 now.tv_nsec-st.st_mtim.tv_nsec;
  if(age<0 || age>1500000000ll) {close(fd);return {};}
  std::array<char,161> bytes{};
  const auto n=read(fd,bytes.data(),bytes.size());close(fd);
  if(n!=st.st_size)return {};
  return parse_live_pad({bytes.data(),size_t(n)});
}
}
