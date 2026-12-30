#include "xex/Lzx.h"
#include <cstring>

namespace rmxex {

struct LzxBits {
  const uint8_t* in; size_t n; uint64_t pos = 0;   // pos in bits
  uint32_t Word(size_t i) const { return (i * 2 + 1 < n) ? (uint32_t)(in[i * 2] | in[i * 2 + 1] << 8) : 0; }
  uint32_t Peek(int k) const {   // k in 1..16
    size_t i = (size_t)(pos >> 4); uint32_t sh = (uint32_t)(pos & 15);
    uint32_t v = (Word(i) << 16) | Word(i + 1);
    return (v >> (32 - sh - k)) & ((1u << k) - 1);
  }
  uint32_t Get(int k) { if (!k) return 0; uint32_t v = Peek(k); pos += k; return v; }
  void Align() { pos = (pos + 15) & ~(uint64_t)15; }
  bool Over() const { return pos > (uint64_t)n * 8 + 16; }
};

bool LzxTree::Build(const uint8_t* lens, int n) {
  maxBits = 0;
  for (int i = 0; i < n; i++) if (lens[i] > maxBits) maxBits = lens[i];
  if (!maxBits) { table.assign(1, 0xffff); maxBits = 1; return true; }   // empty tree: any use is an error
  if (maxBits > 16) return false;
  table.assign((size_t)1 << maxBits, 0xffff);
  uint32_t code = 0;
  for (int len = 1; len <= maxBits; len++) {
    for (int s = 0; s < n; s++) {
      if (lens[s] != len) continue;
      if (code >= (1u << len)) return false;   // oversubscribed
      uint32_t first = code << (maxBits - len), cnt = 1u << (maxBits - len);
      for (uint32_t k = 0; k < cnt; k++) table[first + k] = (uint16_t)(s | (len << 10));   // sym < 1024, len <= 16
      code++;
    }
    code <<= 1;
  }
  return true;
}
}  // namespace rmxex

namespace rmxex {
namespace {
int Sym(LzxBits& b, const LzxTree& t) {
  uint32_t e = t.table[b.Peek(t.maxBits)];
  if (e == 0xffff) return -1;
  b.pos += e >> 10;
  return (int)(e & 0x3ff);
}
}  // namespace

bool Lzx::Init(uint32_t windowSize) {
  uint32_t bits = 0;
  while (bits < 31 && (1u << bits) < windowSize) bits++;
  if ((1u << bits) != windowSize || bits < 15 || bits > 21) return false;
  win_.assign(windowSize, 0); mask_ = windowSize - 1;
  posSlots_ = bits == 20 ? 42 : bits == 21 ? 50 : (bits - 15) * 2 + 30;
  mainElems_ = 256 + posSlots_ * 8;
  footer_.assign(posSlots_ + 1, 0); posBase_.assign(posSlots_ + 1, 0);
  for (uint32_t i = 0, base = 0; i <= posSlots_; i++) {
    footer_[i] = i < 4 ? 0 : i < 36 ? (uint8_t)((i - 2) >> 1) : 17;
    posBase_[i] = base; base += 1u << footer_[i];
  }
  p_ = e_ = 0; R0_ = R1_ = R2_ = 1; blockType_ = 0; blockRemain_ = 0; headerRead_ = false;
  memset(mainLen_, 0, sizeof mainLen_); memset(lenLen_, 0, sizeof lenLen_);
  return true;
}

bool Lzx::ReadLens(LzxBits& b, uint8_t* lens, int first, int last, std::string& err) {
  uint8_t pl[20]; LzxTree pre;
  for (int i = 0; i < 20; i++) pl[i] = (uint8_t)b.Get(4);
  if (!pre.Build(pl, 20)) { err = "LZX: bad pretree"; return false; }
  for (int i = first; i < last;) {
    int z = Sym(b, pre);
    if (z < 0) { err = "LZX: bad pretree code"; return false; }
    if (z == 17 || z == 18) {
      int run = z == 17 ? 4 + (int)b.Get(4) : 20 + (int)b.Get(5);
      while (run-- > 0 && i < last) lens[i++] = 0;
    } else if (z == 19) {
      int run = 4 + (int)b.Get(1);
      int v = Sym(b, pre); if (v < 0) { err = "LZX: bad pretree code"; return false; }
      uint8_t nv = (uint8_t)((lens[i] + 17 - v) % 17);   // delta against the previous block's length
      while (run-- > 0 && i < last) lens[i++] = nv;
    } else { lens[i] = (uint8_t)((lens[i] + 17 - z) % 17); i++; }
  }
  return true;
}
}  // namespace rmxex

namespace rmxex {
bool Lzx::ReadHeader(LzxBits& b, std::string& err) {
  blockType_ = (int)b.Get(3);
  uint32_t hi = b.Get(16), lo = b.Get(8);
  blockRemain_ = (int64_t)((hi << 8) | lo);
  if (blockType_ < 1 || blockType_ > 3) { err = "LZX: bad block type"; return false; }
  if (blockType_ == 3) {
    if ((b.pos & 15) == 0) b.pos += 16; else b.Align();   // 1..16 bits of padding
    size_t o = (size_t)(b.pos >> 3);
    if (o + 12 > b.n) { err = "LZX: truncated uncompressed block header"; return false; }
    auto le = [&](size_t q) { return (uint32_t)b.in[q] | b.in[q + 1] << 8 | b.in[q + 2] << 16 | (uint32_t)b.in[q + 3] << 24; };
    R0_ = le(o); R1_ = le(o + 4); R2_ = le(o + 8);
    b.pos += 96;
    return true;
  }
  if (blockType_ == 2) {
    uint8_t al[8]; for (auto& v : al) v = (uint8_t)b.Get(3);
    if (!aligned_.Build(al, 8)) { err = "LZX: bad aligned tree"; return false; }
  }
  return ReadTrees(b, err);
}

bool Lzx::ReadTrees(LzxBits& b, std::string& err) {
  if (!ReadLens(b, mainLen_, 0, 256, err) || !ReadLens(b, mainLen_, 256, (int)mainElems_, err)) return false;
  if (!ReadLens(b, lenLen_, 0, 249, err)) return false;
  if (!main_.Build(mainLen_, (int)mainElems_) || !len_.Build(lenLen_, 249)) { err = "LZX: bad huffman tree"; return false; }
  return true;
}

bool Lzx::DecodeFrame(const uint8_t* in, size_t n, uint8_t* out, size_t want, std::string& err) {
  LzxBits b; b.in = in; b.n = n;
  if (!headerRead_) { if (b.Get(1)) b.Get(16), b.Get(16); headerRead_ = true; }
  while (p_ - e_ < want) {
    if (blockRemain_ <= 0) {
      if (!ReadHeader(b, err)) return false;
      if (blockRemain_ == 0) continue;
    }
    if (blockType_ == 3) {
      size_t o = (size_t)(b.pos >> 3);
      size_t take = (size_t)std::min<int64_t>(blockRemain_, (int64_t)(want - (p_ - e_)));
      if (o + take > n) { err = "LZX: truncated uncompressed data"; return false; }
      for (size_t i = 0; i < take; i++) win_[(p_++) & mask_] = in[o + i];
      b.pos += (uint64_t)take * 8; blockRemain_ -= (int64_t)take;
      continue;
    }
    while (blockRemain_ > 0 && p_ - e_ < want) {
      if (b.Over()) { err = "LZX: input exhausted"; return false; }
      int s = Sym(b, main_);
      if (s < 0) { err = "LZX: bad main symbol"; return false; }
      if (s < 256) { win_[(p_++) & mask_] = (uint8_t)s; blockRemain_--; continue; }
      s -= 256;
      uint32_t ml = (uint32_t)(s & 7) + 2, slot = (uint32_t)s >> 3, off;
      if ((s & 7) == 7) { int l = Sym(b, len_); if (l < 0) { err = "LZX: bad length symbol"; return false; } ml += (uint32_t)l; }
      if (slot == 0) off = R0_;
      else if (slot == 1) { off = R1_; R1_ = R0_; R0_ = off; }
      else if (slot == 2) { off = R2_; R2_ = R0_; R0_ = off; }
      else {
        uint32_t fb = footer_[slot], extra = 0;
        if (blockType_ == 2 && fb >= 3) {
          uint32_t v = fb - 3 > 16 ? 0 : b.Get((int)fb - 3);
          int al = Sym(b, aligned_); if (al < 0) { err = "LZX: bad aligned symbol"; return false; }
          extra = (v << 3) | (uint32_t)al;
        } else if (fb > 16) extra = (b.Get((int)fb - 16) << 16) | b.Get(16);
        else if (fb) extra = b.Get((int)fb);
        off = posBase_[slot] - 2 + extra;
        R2_ = R1_; R1_ = R0_; R0_ = off;
      }
      if (off == 0 || off > p_ || off > win_.size()) { err = "LZX: bad match offset"; return false; }
      for (uint32_t i = 0; i < ml; i++, p_++) win_[p_ & mask_] = win_[(p_ - off) & mask_];
      blockRemain_ -= ml;
      if (blockRemain_ < 0) { err = "LZX: match overruns block"; return false; }
    }
    if (blockRemain_ == 0 && blockType_ == 3 && (b.pos & 8)) {}   // odd-length pad byte lies after the data; frame ends anyway
  }
  for (size_t i = 0; i < want; i++) out[i] = win_[(e_ + i) & mask_];
  e_ += want;
  return true;
}
}  // namespace rmxex
