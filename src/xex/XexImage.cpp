#include "xex/XexFile.h"
#include "xex/Aes.h"
#include "xex/Lzx.h"
#include <cstring>

namespace rmxex {
namespace {
// The two publicly documented XEX2 container ("file key") AES keys, as embedded by the open-source
// loaders (Xenia, XexTool, IDA/Ghidra XEX loaders): the retail key and the all-zero devkit key.
const uint8_t kRetailKey[16] = {0x20, 0xB1, 0x85, 0xA5, 0x9D, 0x28, 0xFD, 0xC3,
                                0x40, 0x58, 0x3F, 0xBB, 0x08, 0x96, 0xBF, 0x91};
const uint8_t kDevKey[16] = {0};

std::string PeProblem(const uint8_t* p, size_t n) {
  if (n < 0x40 || p[0] != 'M' || p[1] != 'Z') return "no MZ header";
  uint32_t lf = (uint32_t)p[0x3c] | p[0x3d] << 8 | p[0x3e] << 16 | (uint32_t)p[0x3f] << 24;
  if (lf + 6 > n || memcmp(p + lf, "PE\0\0", 4) != 0) return "no PE signature";
  return "";
}

struct Stream {   // continuous CBC decryption over the payload that follows the headers
  Aes128 aes; uint8_t iv[16] = {}; bool enc = false;
  void Init(const uint8_t key[16], bool e) { aes.SetKey(key); memset(iv, 0, 16); enc = e; }
  void Get(const uint8_t* in, uint8_t* out, size_t n) {   // n multiple of 16 unless the final tail
    size_t a = n & ~(size_t)15;
    if (enc) aes.CbcDecrypt(in, out, a, iv); else memcpy(out, in, a);
    if (n > a) memcpy(out + a, in + a, n - a);
  }
};

bool Basic(const std::vector<uint8_t>& f, const Xex& x, Stream& st, std::vector<uint8_t>& pe, std::string& err) {
  size_t total = 0;
  for (auto& b : x.basic) total += (size_t)b.dataSize + b.zeroSize;
  pe.assign(std::max<size_t>(total, x.imageSize), 0);
  size_t src = x.peOffset, dst = 0, payload = 0;
  for (auto& b : x.basic) payload += b.dataSize;
  for (auto& b : x.basic) {
    size_t take = b.dataSize;
    if (src + take > f.size()) {   // truncated file: tolerate a short tail (kept, zero-filled), refuse a file cut anywhere else
      size_t missing = src + take - std::max(src, f.size());
      if (missing > 0x10000 || missing * 32 > payload) { err = "payload truncated: " + std::to_string((uint64_t)missing) + " bytes missing at the end of the file"; return false; }
      take = src >= f.size() ? 0 : (f.size() - src) & ~(size_t)15;
      x.warning = "payload truncated by " + std::to_string((uint64_t)missing) + " bytes at end of file (tail zero-filled)";
    }
    st.Get(&f[src], &pe[dst], take);
    src += b.dataSize; dst += (size_t)b.dataSize + b.zeroSize;
  }
  return true;
}

bool Normal(const std::vector<uint8_t>& f, const Xex& x, Stream& st, std::vector<uint8_t>& pe, std::string& err) {
  size_t n = f.size() - x.peOffset;
  std::vector<uint8_t> dec(n);
  st.Get(&f[x.peOffset], dec.data(), n);
  pe.assign(x.imageSize, 0);
  Lzx lz;
  if (!lz.Init(x.windowSize)) { err = "bad LZX window size"; return false; }
  size_t p = 0, d = 0, blk = x.firstBlockSize;
  while (blk) {
    if (p + blk > n || blk < 24) { err = "bad compressed block size"; return false; }
    size_t next = p + blk; uint32_t nsz = Be32(&dec[p]); p += 24;
    for (;;) {
      if (p + 2 > next) break;
      size_t cs = Be16(&dec[p]); p += 2;
      if (!cs) break;
      if (p + cs > next) { err = "LZX chunk past block end"; return false; }
      size_t want = std::min<size_t>(32768, pe.size() - d);
      if (!want) break;
      if (!lz.DecodeFrame(&dec[p], cs, &pe[d], want, err)) return false;
      d += want; p += cs;
    }
    p = next; blk = nsz;
  }
  return true;
}
}  // namespace

std::string CheckPe(const std::vector<uint8_t>& pe, uint16_t* machine) {
  std::string e = PeProblem(pe.data(), pe.size());
  if (!e.empty()) return e;
  uint32_t lf = (uint32_t)pe[0x3c] | pe[0x3d] << 8 | pe[0x3e] << 16 | (uint32_t)pe[0x3f] << 24;
  uint16_t m = (uint16_t)(pe[lf + 4] | pe[lf + 5] << 8);
  if (machine) *machine = m;
  return "";
}

bool ExtractImage(const std::vector<uint8_t>& f, const Xex& x, std::vector<uint8_t>& pe,
                  std::string& keyUsed, std::string& err) {
  if (x.compType == 3) { err = "delta-patch XEX files carry no standalone image"; return false; }
  if (x.compType > 2) { err = "unknown compression type"; return false; }
  if (x.encType > 1) { err = "unknown encryption type"; return false; }
  if (x.peOffset >= f.size()) { err = "PE data offset outside the file"; return false; }
  std::string last = "no valid PE produced";
  int tries = x.encType ? 2 : 1;
  for (int t = 0; t < tries; t++) {
    Stream st;
    if (x.encType) {
      Aes128 kek; kek.SetKey(t == 0 ? kRetailKey : kDevKey);
      uint8_t fk[16]; kek.DecryptBlock(x.encFileKey, fk);
      st.Init(fk, true);
    }
    std::string e;
    bool ok = x.compType == 1 ? Basic(f, x, st, pe, e)
              : x.compType == 2 ? Normal(f, x, st, pe, e)
              : [&] { size_t n = f.size() - x.peOffset; pe.assign(n, 0); st.Get(&f[x.peOffset], pe.data(), n); return true; }();
    if (!ok && e.compare(0, 17, "payload truncated") == 0) { err = e; pe.clear(); return false; }   // not a key problem
    if (ok) {
      std::string pr = PeProblem(pe.data(), pe.size());
      if (pr.empty()) { keyUsed = x.encType ? (t == 0 ? "retail" : "devkit") : "none"; return true; }
      last = pr;
    } else last = e;
  }
  err = x.encType ? "image did not decrypt to a valid PE with the documented container keys (" + last + ")" : last;
  pe.clear();
  return false;
}
}  // namespace rmxex

namespace rmxex {
void FlattenPe(std::vector<uint8_t>& pe) {
  if (!CheckPe(pe).empty()) return;
  auto u16 = [&](size_t o) { return (uint32_t)(pe[o] | pe[o + 1] << 8); };
  auto u32 = [&](size_t o) { return u16(o) | u16(o + 2) << 16; };
  auto put = [&](size_t o, uint32_t v) { for (int i = 0; i < 4; i++) pe[o + i] = (uint8_t)(v >> (8 * i)); };
  uint32_t lf = u32(0x3c), ns = u16(lf + 6), so = u16(lf + 20);
  size_t sh = lf + 24 + so;
  for (uint32_t i = 0; i < ns && sh + (i + 1) * 40 <= pe.size(); i++) {
    size_t o = sh + i * 40;
    uint32_t vs = u32(o + 8), va = u32(o + 12);
    uint32_t rs = (vs + 0x1ff) & ~0x1ffu;
    if (va >= pe.size()) rs = 0; else if ((uint64_t)va + rs > pe.size()) rs = (uint32_t)(pe.size() - va);
    put(o + 16, rs); put(o + 20, rs ? va : 0);
  }
}
}  // namespace rmxex
