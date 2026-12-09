/* SHA-256 reaproveitado do transporte próprio NS4; não contém conteúdo privado.
 */
static uint32_t aror(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32 - n));
}
static constexpr uint32_t sha256_constants[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
      0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
      0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
      0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
      0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
      0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
      0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
      0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
      0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
static void sha256_scalar_blocks(uint32_t h[8],const uint8_t *data,size_t blocks) {
  for(size_t block=0;block<blocks;++block,data+=64) {
    const auto *chunk=data;
    uint32_t w[64];
    for (unsigned j = 0; j < 16; ++j)
      w[j] = ((uint32_t)chunk[j * 4] << 24) |
             ((uint32_t)chunk[j * 4 + 1] << 16) |
             ((uint32_t)chunk[j * 4 + 2] << 8) | chunk[j * 4 + 3];
    for (unsigned j = 16; j < 64; ++j) {
      uint32_t x = w[j - 15], y = w[j - 2];
      w[j] = w[j - 16] + (aror(x, 7) ^ aror(x, 18) ^ (x >> 3)) + w[j - 7] +
             (aror(y, 17) ^ aror(y, 19) ^ (y >> 10));
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5],
             g = h[6], v = h[7];
    for (unsigned j = 0; j < 64; ++j) {
      uint32_t t = v + (aror(e, 6) ^ aror(e, 11) ^ aror(e, 25)) +
                   ((e & f) ^ (~e & g)) + sha256_constants[j] + w[j];
      uint32_t u = (aror(a, 2) ^ aror(a, 13) ^ aror(a, 22)) +
                   ((a & b) ^ (a & c) ^ (b & c));
      v = g;
      g = f;
      f = e;
      e = d + t;
      d = c;
      c = b;
      b = a;
      a = t + u;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += v;
  }
}

#if defined(__ANDROID__) && defined(__aarch64__)
__attribute__((target("+sha2")))
static void sha256_arm_blocks(uint32_t h[8],const uint8_t *data,size_t blocks) {
  auto abcd=vld1q_u32(h),efgh=vld1q_u32(h+4);
  for(size_t block=0;block<blocks;++block,data+=64) {
    const auto start_abcd=abcd,start_efgh=efgh;
    uint32x4_t words[4];
    for(unsigned i=0;i<4;++i)
      words[i]=vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(data+16*i)));
    // ACLE SHA256H/H2 e SU0/SU1 processam quatro rounds por grupo.
    for(unsigned group=0;group<16;++group) {
      const unsigned i=group&3;
      if(group>=4)
        words[i]=vsha256su1q_u32(vsha256su0q_u32(words[i],words[(i+1)&3]),
                                words[(i+2)&3],words[(i+3)&3]);
      const auto round=vaddq_u32(words[i],vld1q_u32(sha256_constants+4*group));
      const auto next_efgh=vsha256h2q_u32(efgh,abcd,round);
      abcd=vsha256hq_u32(abcd,efgh,round);
      efgh=next_efgh;
    }
    abcd=vaddq_u32(abcd,start_abcd);
    efgh=vaddq_u32(efgh,start_efgh);
  }
  vst1q_u32(h,abcd);vst1q_u32(h+4,efgh);
}
#endif

static void android_sha256(const void *input,size_t size,unsigned char output[32]) {
  uint32_t h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                 0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
  const auto *data=static_cast<const uint8_t *>(input);
  const size_t blocks=size/64,remainder=size%64;
  auto compress=sha256_scalar_blocks;
#if defined(__ANDROID__) && defined(__aarch64__)
  static const bool has_sha2=(getauxval(AT_HWCAP)&HWCAP_SHA2)!=0;
  if(has_sha2)compress=sha256_arm_blocks;
#endif
  if(blocks)compress(h,data,blocks);
  // O padding e o comprimento big-endian são comuns às duas rotas.
  uint8_t tail[128]{};
  if(remainder)std::memcpy(tail,data+blocks*64,remainder);
  tail[remainder]=0x80;
  const size_t tail_size=remainder<56?64:128;
  const uint64_t bits=uint64_t(size)*8;
  for(unsigned i=0;i<8;++i)tail[tail_size-1-i]=uint8_t(bits>>(8*i));
  compress(h,tail,tail_size/64);
  for(unsigned i=0;i<32;++i)output[i]=uint8_t(h[i/4]>>(24-8*(i%4)));
}
