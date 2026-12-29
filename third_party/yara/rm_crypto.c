/* rm_crypto.c -- ReverseMe's hash backend for the vendored libyara (crypto.h, HAVE_RM_CRYPTO): MD5 and SHA-1 here,
 * SHA-256 from src/sha256.c. Used by pe.imphash(), elf.telfhash/import_md5 and the hash module. Not for security. */
#include <string.h>
#include "libyara/crypto.h"
#include "../../src/sha256.h"

static uint32_t rol(uint32_t x, int c) { return x << c | x >> (32 - c); }

static void md5_block(yr_rm_md5* c, const uint8_t* p) {
    static const uint32_t K[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391 };
    static const int R[64] = { 7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22, 5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
                               4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23, 6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21 };
    uint32_t m[16], a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    for (int i = 0; i < 16; ++i) m[i] = p[4*i] | p[4*i+1] << 8 | p[4*i+2] << 16 | (uint32_t)p[4*i+3] << 24;
    for (int i = 0; i < 64; ++i) {
        uint32_t f; int g;
        if (i < 16) { f = (b & cc) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & cc); g = (5 * i + 1) & 15; }
        else if (i < 48) { f = b ^ cc ^ d; g = (3 * i + 5) & 15; }
        else { f = cc ^ (b | ~d); g = (7 * i) & 15; }
        uint32_t t = d; d = cc; cc = b; b = b + rol(a + f + K[i] + m[g], R[i]); a = t;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
}
void yr_rm_md5_init(yr_rm_md5* c) { c->h[0] = 0x67452301; c->h[1] = 0xefcdab89; c->h[2] = 0x98badcfe; c->h[3] = 0x10325476; c->bl = 0; c->len = 0; }
void yr_rm_md5_update(yr_rm_md5* c, const void* data, size_t n) {
    const uint8_t* p = (const uint8_t*)data; c->len += n;
    while (n) { size_t k = 64 - c->bl < n ? 64 - c->bl : n; memcpy(c->buf + c->bl, p, k); c->bl += k; p += k; n -= k; if (c->bl == 64) { md5_block(c, c->buf); c->bl = 0; } }
}
void yr_rm_md5_final(unsigned char* out, yr_rm_md5* c) {
    uint64_t bits = c->len * 8; uint8_t pad = 0x80, z = 0, L[8];
    yr_rm_md5_update(c, &pad, 1); while (c->bl != 56) yr_rm_md5_update(c, &z, 1);
    for (int i = 0; i < 8; ++i) L[i] = (uint8_t)(bits >> (8 * i));
    yr_rm_md5_update(c, L, 8);
    for (int i = 0; i < 4; ++i) for (int j = 0; j < 4; ++j) out[4*i+j] = (uint8_t)(c->h[i] >> (8 * j));
}

static void sha1_block(yr_rm_sha1* c, const uint8_t* p) {
    uint32_t w[80], a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3], e = c->h[4];
    for (int i = 0; i < 16; ++i) w[i] = (uint32_t)p[4*i] << 24 | p[4*i+1] << 16 | p[4*i+2] << 8 | p[4*i+3];
    for (int i = 16; i < 80; ++i) w[i] = rol(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20) { f = (b & cc) | (~b & d); k = 0x5A827999; }
        else if (i < 40) { f = b ^ cc ^ d; k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8F1BBCDC; }
        else { f = b ^ cc ^ d; k = 0xCA62C1D6; }
        uint32_t t = rol(a, 5) + f + e + k + w[i]; e = d; d = cc; cc = rol(b, 30); b = a; a = t;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}
void yr_rm_sha1_init(yr_rm_sha1* c) { c->h[0] = 0x67452301; c->h[1] = 0xEFCDAB89; c->h[2] = 0x98BADCFE; c->h[3] = 0x10325476; c->h[4] = 0xC3D2E1F0; c->bl = 0; c->len = 0; }
void yr_rm_sha1_update(yr_rm_sha1* c, const void* data, size_t n) {
    const uint8_t* p = (const uint8_t*)data; c->len += n;
    while (n) { size_t k = 64 - c->bl < n ? 64 - c->bl : n; memcpy(c->buf + c->bl, p, k); c->bl += k; p += k; n -= k; if (c->bl == 64) { sha1_block(c, c->buf); c->bl = 0; } }
}
void yr_rm_sha1_final(unsigned char* out, yr_rm_sha1* c) {
    uint64_t bits = c->len * 8; uint8_t pad = 0x80, z = 0, L[8];
    yr_rm_sha1_update(c, &pad, 1); while (c->bl != 56) yr_rm_sha1_update(c, &z, 1);
    for (int i = 0; i < 8; ++i) L[i] = (uint8_t)(bits >> (56 - 8 * i));
    yr_rm_sha1_update(c, L, 8);
    for (int i = 0; i < 5; ++i) for (int j = 0; j < 4; ++j) out[4*i+j] = (uint8_t)(c->h[i] >> (24 - 8 * j));
}

/* yr_rm_sha256 has rm_sha256_ctx's layout (state[8], bitlen, buf[64], buflen) */
void yr_rm_sha256_init(yr_rm_sha256* c) { rm_sha256_init((rm_sha256_ctx*)c); }
void yr_rm_sha256_update(yr_rm_sha256* c, const void* d, size_t n) { rm_sha256_update((rm_sha256_ctx*)c, d, n); }
void yr_rm_sha256_final(unsigned char* out, yr_rm_sha256* c) { rm_sha256_final((rm_sha256_ctx*)c, out); }
