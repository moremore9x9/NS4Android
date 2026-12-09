#pragma once
#include <cstdint>
// WORDS históricos 4.7, entradas determinísticas; não são entropia de produção.
inline constexpr uint64_t entropy_profiles[2][4] = {
    {0x0123456789abcdefull, 0xfedcba9876543210ull, 0x80000001deadbeefull,
     0x7ff01234a5c3d297ull},
    {0xffff000000000001ull, 0x00000001ffffffffull, 0x12340000fedcba98ull,
     0xfffffff100000007ull}};
