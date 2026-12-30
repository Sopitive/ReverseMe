// Aes.h -- small self-contained AES-128 (FIPS-197), used only to read the XEX2 container.
#pragma once
#include <cstdint>
#include <cstddef>

namespace rmxex {

struct Aes128 {
  uint8_t rk[176];
  void SetKey(const uint8_t key[16]);
  void EncryptBlock(const uint8_t in[16], uint8_t out[16]) const;
  void DecryptBlock(const uint8_t in[16], uint8_t out[16]) const;
  // CBC over n bytes (n % 16 == 0). iv is updated so a stream can be processed in pieces.
  void CbcDecrypt(const uint8_t* in, uint8_t* out, size_t n, uint8_t iv[16]) const;
  void CbcEncrypt(const uint8_t* in, uint8_t* out, size_t n, uint8_t iv[16]) const;
};

}  // namespace rmxex
