#include "xex/XexFile.h"
#include <cstring>

namespace rmxex {

const OptHeader* Xex::Find(uint32_t key) const {
  for (auto& o : opts) if (o.key == key) return &o;
  return nullptr;
}
uint32_t Xex::optFlag(uint32_t key) const { auto* o = Find(key); return o ? o->value : 0; }

static std::string Name8(const uint8_t* p) {
  std::string s; for (int i = 0; i < 8 && p[i]; i++) s += (char)p[i]; return s;
}

static void ParseImports(const std::vector<uint8_t>& f, const OptHeader& h, Xex& x) {
  if (h.off + 12 > f.size()) return;
  const uint8_t* b = f.data() + h.off;
  size_t end = std::min(f.size(), h.off + h.size);
  uint32_t strSize = Be32(b + 4), strCount = Be32(b + 8);
  std::vector<std::string> names;
  size_t p = h.off + 12, sEnd = std::min(end, p + strSize);
  for (uint32_t i = 0; i < strCount && p < sEnd; i++) {
    std::string s; while (p < sEnd && f[p]) s += (char)f[p++];
    while (p < sEnd && !f[p]) p++;  // terminator + padding
    names.push_back(s);
  }
  p = h.off + 12 + strSize;
  while (p + 0x28 <= end) {
    uint32_t sz = Be32(&f[p]);
    if (sz < 0x28 || p + sz > end) break;
    ImportLib l;
    l.id = Be32(&f[p + 0x18]); l.version = Be32(&f[p + 0x1c]); l.versionMin = Be32(&f[p + 0x20]);
    l.nameIndex = Be16(&f[p + 0x24]); l.count = Be16(&f[p + 0x26]);
    size_t ni = l.nameIndex & 0xff;
    if (ni < names.size()) l.name = names[ni];
    for (uint32_t i = 0; i < l.count && 0x28 + i * 4 + 4 <= sz; i++) {
      ImportRecord r; r.addr = Be32(&f[p + 0x28 + i * 4]);
      l.records.push_back(r);
    }
    x.imports.push_back(std::move(l));
    p += sz;
  }
}

static void ParseOptional(const std::vector<uint8_t>& f, Xex& x);

bool ParseXex(const std::vector<uint8_t>& f, Xex& x, std::string& err) {
  x = Xex();
  x.fileSize = (uint32_t)f.size();
  if (f.size() < 0x18 || memcmp(f.data(), "XEX2", 4) != 0) { err = "not an XEX2 file (bad magic)"; return false; }
  x.moduleFlags = Be32(&f[4]); x.peOffset = Be32(&f[8]); x.securityOffset = Be32(&f[16]);
  uint32_t n = Be32(&f[20]);
  if (n > 256 || 0x18 + (size_t)n * 8 > f.size()) { err = "bad optional header count"; return false; }
  for (uint32_t i = 0; i < n; i++) {
    OptHeader o; o.key = Be32(&f[0x18 + i * 8]); o.value = Be32(&f[0x1c + i * 8]);
    uint8_t lo = o.key & 0xff;
    if (lo > 1) {
      o.off = o.value;
      if (o.off + 4 > f.size()) { err = "optional header points outside the file"; return false; }
      o.size = lo == 0xff ? Be32(&f[o.off]) : (size_t)lo * 4;
      if (o.off + o.size > f.size()) o.size = f.size() - o.off;
    }
    x.opts.push_back(o);
  }
  size_t s = x.securityOffset;
  if (s + 0x184 > f.size()) { err = "security info outside the file"; return false; }
  x.headerSize = Be32(&f[s]); x.imageSize = Be32(&f[s + 4]); x.imageFlags = Be32(&f[s + 0x10c]);
  x.loadAddress = Be32(&f[s + 0x110]); x.importTableCount = Be32(&f[s + 0x128]);
  memcpy(x.encFileKey, &f[s + 0x150], 16);
  x.exportTable = Be32(&f[s + 0x160]); x.region = Be32(&f[s + 0x178]); x.allowedMedia = Be32(&f[s + 0x17c]);
  uint32_t pc = Be32(&f[s + 0x180]);
  for (uint32_t i = 0; i < pc && s + 0x184 + (size_t)(i + 1) * 24 <= f.size(); i++) {
    uint32_t w = Be32(&f[s + 0x184 + i * 24]);
    x.pages.push_back({(uint8_t)(w & 0xf), w >> 4});
  }
  ParseOptional(f, x);
  return true;
}
}  // namespace rmxex

namespace rmxex {
static void ParseOptional(const std::vector<uint8_t>& f, Xex& x) {
  for (auto& o : x.opts) {
    const uint8_t* b = o.off ? f.data() + o.off : nullptr;
    switch (o.key) {
      case 0x10100: x.entry = o.value; x.hasEntry = true; break;
      case 0x10201: x.imageBase = o.value; x.hasBase = true; break;
      case 0x10001: x.originalBase = o.value; break;
      case 0x20200: x.defaultStack = o.value; break;
      case 0x30000: x.systemFlags = o.value; break;
      case 0x18002: if (b && o.size >= 8) { x.checksum = Be32(b); x.timestamp = Be32(b + 4); } break;
      case 0x183ff:
        if (b && o.size > 4) { for (size_t i = 4; i < o.size && b[i]; i++) x.peName += (char)b[i]; }
        break;
      case 0x40006:
        if (b && o.size >= 0x18) {
          x.hasExec = true; x.mediaId = Be32(b); x.execVersion = Be32(b + 4); x.baseVersion = Be32(b + 8);
          x.titleId = Be32(b + 12); x.platform = b[16]; x.execTable = b[17]; x.disc = b[18]; x.discCount = b[19];
          x.savegameId = Be32(b + 20);
        }
        break;
      case 0x20104:
        if (b && o.size >= 16) { x.hasTls = true; for (int i = 0; i < 4; i++) x.tls[i] = Be32(b + i * 4); }
        break;
      case 0x200ff:
        if (b && o.size >= 4) {
          for (size_t p = 4; p + 16 <= o.size; p += 16) {
            StaticLib l; l.name = Name8(b + p); l.major = Be16(b + p + 8); l.minor = Be16(b + p + 10);
            l.build = Be16(b + p + 12); l.approval = b[p + 14]; l.qfe = b[p + 15];
            x.statics.push_back(l);
          }
        }
        break;
      case 0x2ff:
        if (b && o.size >= 4) {
          for (size_t p = 4; p + 16 <= o.size; p += 16)
            x.resources.push_back({Name8(b + p), Be32(b + p + 8), Be32(b + p + 12)});
        }
        break;
      case 0x103ff: ParseImports(f, o, x); break;
      case 0x3ff:
        if (b && o.size >= 8) {
          x.fmtInfoSize = Be32(b); x.encType = Be16(b + 4); x.compType = Be16(b + 6);
          if (x.compType == 1) {
            for (size_t p = 8; p + 8 <= x.fmtInfoSize && p + 8 <= o.size; p += 8) x.basic.push_back({Be32(b + p), Be32(b + p + 4)});
          } else if (x.compType == 2 && o.size >= 16) {
            x.windowSize = Be32(b + 8); x.firstBlockSize = Be32(b + 12);
          }
        }
        break;
      default: break;
    }
  }
}
}  // namespace rmxex
