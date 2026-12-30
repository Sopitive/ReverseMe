#include "xex/XexFile.h"

namespace rmxex {
static bool Rva(const Xex& x, uint32_t addr, size_t n, size_t sz, size_t& off) {
  uint32_t base = x.hasBase ? x.imageBase : x.loadAddress;
  if (addr < base) return false;
  off = addr - base;
  return off + n <= sz;
}

void DecodeImportOrdinals(Xex& x, const std::vector<uint8_t>& pe) {
  for (auto& l : x.imports)
    for (auto& r : l.records) {
      size_t o;
      if (!Rva(x, r.addr, 4, pe.size(), o)) continue;
      r.word = Be32(&pe[o]); r.type = (uint8_t)(r.word >> 24); r.lib = (uint8_t)(r.word >> 16);
      r.ordinal = (uint16_t)r.word; r.decoded = true;
    }
}

ExportInfo ReadExports(const Xex& x, const std::vector<uint8_t>& pe) {
  ExportInfo e; size_t o;
  if (!x.exportTable || !Rva(x, x.exportTable, 0x2c, pe.size(), o)) return e;
  e.present = true;
  e.imageBaseHi = Be32(&pe[o + 0x20]); e.count = Be32(&pe[o + 0x24]); e.base = Be32(&pe[o + 0x28]);
  if (e.count > 0x10000 || o + 0x2c + (size_t)e.count * 4 > pe.size()) { e.count = 0; return e; }
  for (uint32_t i = 0; i < e.count; i++) {
    uint32_t off = Be32(&pe[o + 0x2c + i * 4]);
    if (off) e.list.push_back({e.base + i, (e.imageBaseHi << 16) + off});
  }
  return e;
}
}  // namespace rmxex
