// Lzx.h -- LZX (Microsoft cabinet/XEX flavour) frame decoder, written from the public LZX description.
// The XEX "normal" compression is a sequence of LZX frames (<= 32 KiB of output each) sharing one window.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace rmxex {

struct LzxTree {
  std::vector<uint16_t> table;   // indexed by the next maxBits bits; entry = sym | len << 10; 0xffff = invalid
  uint8_t maxBits = 0;
  bool Build(const uint8_t* lens, int n);
};

class Lzx {
 public:
  bool Init(uint32_t windowSize);
  // Decode ONE frame whose compressed bytes are in[0..n); produce exactly `want` output bytes.
  bool DecodeFrame(const uint8_t* in, size_t n, uint8_t* out, size_t want, std::string& err);
 private:
  bool ReadHeader(struct LzxBits& b, std::string& err);
  bool ReadTrees(struct LzxBits& b, std::string& err);
  bool ReadLens(struct LzxBits& b, uint8_t* lens, int first, int last, std::string& err);
  std::vector<uint8_t> win_;
  uint32_t mask_ = 0, posSlots_ = 0, mainElems_ = 0;
  uint64_t p_ = 0, e_ = 0;                 // absolute decode position / emitted position
  uint32_t R0_ = 1, R1_ = 1, R2_ = 1;
  int blockType_ = 0; int64_t blockRemain_ = 0; bool headerRead_ = false;
  uint8_t mainLen_[256 + 8 * 290] = {};
  uint8_t lenLen_[249] = {};
  LzxTree main_, len_, aligned_;
  std::vector<uint32_t> posBase_;
  std::vector<uint8_t> footer_;
};

}  // namespace rmxex
