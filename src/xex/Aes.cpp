#include "xex/Aes.h"
#include <cstring>

namespace rmxex {
namespace {
uint8_t gSbox[256], gInv[256];
bool gInit = false;

uint8_t Xt(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }
uint8_t Mul(uint8_t a, uint8_t b) {
  uint8_t r = 0;
  while (b) { if (b & 1) r ^= a; a = Xt(a); b >>= 1; }
  return r;
}
void Init() {
  if (gInit) return;
  // S-box from the multiplicative inverse + affine transform (generated, no literal table).
  uint8_t p = 1, q = 1;
  do {
    p = (uint8_t)(p ^ (p << 1) ^ ((p & 0x80) ? 0x1b : 0));
    q ^= (uint8_t)(q << 1); q ^= (uint8_t)(q << 2); q ^= (uint8_t)(q << 4);
    if (q & 0x80) q ^= 0x09;
    uint8_t x = (uint8_t)(q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^
                          ((q << 4) | (q >> 4)));
    gSbox[p] = (uint8_t)(x ^ 0x63);
  } while (p != 1);
  gSbox[0] = 0x63;
  for (int i = 0; i < 256; i++) gInv[gSbox[i]] = (uint8_t)i;
  gInit = true;
}
void AddKey(uint8_t* s, const uint8_t* k) { for (int i = 0; i < 16; i++) s[i] ^= k[i]; }
}  // namespace

void Aes128::SetKey(const uint8_t key[16]) {
  Init();
  memcpy(rk, key, 16);
  uint8_t rc = 1;
  for (int i = 16; i < 176; i += 4) {
    uint8_t t[4]; memcpy(t, rk + i - 4, 4);
    if (i % 16 == 0) {
      uint8_t a = t[0];
      t[0] = (uint8_t)(gSbox[t[1]] ^ rc); t[1] = gSbox[t[2]]; t[2] = gSbox[t[3]]; t[3] = gSbox[a];
      rc = Xt(rc);
    }
    for (int j = 0; j < 4; j++) rk[i + j] = (uint8_t)(rk[i - 16 + j] ^ t[j]);
  }
}
}  // namespace rmxex

namespace rmxex {
void Aes128::EncryptBlock(const uint8_t in[16], uint8_t out[16]) const {
  uint8_t s[16]; memcpy(s, in, 16);
  AddKey(s, rk);
  for (int r = 1; r <= 10; r++) {
    uint8_t t[16];
    for (int i = 0; i < 16; i++) t[i] = gSbox[s[i]];
    // ShiftRows (column-major state)
    for (int c = 0; c < 4; c++)
      for (int row = 0; row < 4; row++) s[c * 4 + row] = t[((c + row) & 3) * 4 + row];
    if (r != 10) {
      for (int c = 0; c < 4; c++) {
        uint8_t* a = s + c * 4; uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
        a[0] = (uint8_t)(Xt(a0) ^ (Xt(a1) ^ a1) ^ a2 ^ a3);
        a[1] = (uint8_t)(a0 ^ Xt(a1) ^ (Xt(a2) ^ a2) ^ a3);
        a[2] = (uint8_t)(a0 ^ a1 ^ Xt(a2) ^ (Xt(a3) ^ a3));
        a[3] = (uint8_t)((Xt(a0) ^ a0) ^ a1 ^ a2 ^ Xt(a3));
      }
    }
    AddKey(s, rk + r * 16);
  }
  memcpy(out, s, 16);
}

void Aes128::DecryptBlock(const uint8_t in[16], uint8_t out[16]) const {
  uint8_t s[16]; memcpy(s, in, 16);
  AddKey(s, rk + 160);
  for (int r = 9; r >= 0; r--) {
    uint8_t t[16];
    // InvShiftRows then InvSubBytes
    for (int c = 0; c < 4; c++)
      for (int row = 0; row < 4; row++) t[((c + row) & 3) * 4 + row] = s[c * 4 + row];
    for (int i = 0; i < 16; i++) s[i] = gInv[t[i]];
    AddKey(s, rk + r * 16);
    if (r != 0) {
      for (int c = 0; c < 4; c++) {
        uint8_t* a = s + c * 4; uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
        a[0] = (uint8_t)(Mul(a0, 14) ^ Mul(a1, 11) ^ Mul(a2, 13) ^ Mul(a3, 9));
        a[1] = (uint8_t)(Mul(a0, 9) ^ Mul(a1, 14) ^ Mul(a2, 11) ^ Mul(a3, 13));
        a[2] = (uint8_t)(Mul(a0, 13) ^ Mul(a1, 9) ^ Mul(a2, 14) ^ Mul(a3, 11));
        a[3] = (uint8_t)(Mul(a0, 11) ^ Mul(a1, 13) ^ Mul(a2, 9) ^ Mul(a3, 14));
      }
    }
  }
  memcpy(out, s, 16);
}

void Aes128::CbcDecrypt(const uint8_t* in, uint8_t* out, size_t n, uint8_t iv[16]) const {
  for (size_t o = 0; o + 16 <= n; o += 16) {
    uint8_t c[16], p[16]; memcpy(c, in + o, 16);
    DecryptBlock(c, p);
    for (int i = 0; i < 16; i++) out[o + i] = (uint8_t)(p[i] ^ iv[i]);
    memcpy(iv, c, 16);
  }
}
void Aes128::CbcEncrypt(const uint8_t* in, uint8_t* out, size_t n, uint8_t iv[16]) const {
  for (size_t o = 0; o + 16 <= n; o += 16) {
    uint8_t p[16];
    for (int i = 0; i < 16; i++) p[i] = (uint8_t)(in[o + i] ^ iv[i]);
    EncryptBlock(p, out + o);
    memcpy(iv, out + o, 16);
  }
}
}  // namespace rmxex
