#include "xex/XexVerb.h"
#include "xex/XexFile.h"
#include "xex/XexCache.h"
#include "xex/Aes.h"
#include "xex/Lzx.h"
#include "xex/MapFile.h"
#include <map>
#include "sha256.h"
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>

using namespace rmxex;
namespace xexverb {
namespace {

struct Opts { std::string file, out, map; bool json = false, raw = false, noImage = false; };

std::string Je(const std::string& s) {
  std::string o;
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
    else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
    else o += (char)c;
  }
  return o;
}
std::string Hex(uint64_t v, int w = 8) { char b[24]; snprintf(b, sizeof b, "0x%0*llX", w, (unsigned long long)v); return b; }
std::string Ver(uint32_t v) {   // major(4) minor(4) build(16) qfe(8)
  char b[40]; snprintf(b, sizeof b, "%u.%u.%u.%u", v >> 28, (v >> 24) & 15, (v >> 8) & 0xffff, v & 0xff); return b;
}

struct Loaded {
  std::vector<uint8_t> file, pe; Xex x; std::string key, err, imgErr; bool image = false;
};
bool Load(const Opts& o, Loaded& L, bool wantImage) {
  std::ifstream in(std::filesystem::path(o.file), std::ios::binary);
  if (!in) { std::cerr << "[ERROR] cannot open " << o.file << "\n"; return false; }
  L.file.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  if (!ParseXex(L.file, L.x, L.err)) { std::cerr << "[ERROR] " << o.file << ": " << L.err << "\n"; return false; }
  if (wantImage) {
    L.image = ExtractImage(L.file, L.x, L.pe, L.key, L.imgErr);
    if (L.image) DecodeImportOrdinals(L.x, L.pe);
  }
  return true;
}

const char* EncName(uint16_t t) { return t == 0 ? "none" : t == 1 ? "normal (AES-128-CBC)" : "unknown"; }
const char* CompName(uint16_t t) { return t == 0 ? "none" : t == 1 ? "basic" : t == 2 ? "normal (LZX)" : t == 3 ? "delta" : "unknown"; }
std::string Flags(uint32_t f) {
  static const char* n[] = {"title", "exports-to-title", "system-debugger", "dll", "module-patch", "patch-full", "patch-delta", "user-mode"};
  std::string s;
  for (int i = 0; i < 8; i++) if (f & (1u << i)) { if (!s.empty()) s += ","; s += n[i]; }
  return s.empty() ? "-" : s;
}

bool Parse(int argc, char** argv, int from, Opts& o) {
  for (int i = from; i < argc; i++) {
    std::string a = argv[i];
    if (a == "--json") o.json = true;
    else if (a == "--raw") o.raw = true;
    else if (a == "--no-image") o.noImage = true;
    else if (a == "--out" && i + 1 < argc) o.out = argv[++i];
    else if (a == "--map" && i + 1 < argc) o.map = argv[++i];
    else if (!a.empty() && a[0] == '-') { std::cerr << "[ERROR] unknown option " << a << "\n"; return false; }
    else if (o.file.empty()) o.file = a;
    else { std::cerr << "[ERROR] unexpected argument " << a << "\n"; return false; }
  }
  if (o.file.empty()) { std::cerr << "[ERROR] missing <file.xex>\n"; return false; }
  return true;
}
}  // namespace

namespace {
std::string Ts(uint32_t t) {
  if (!t) return "-";
  time_t tt = (time_t)t; struct tm g{};
#ifdef _WIN32
  gmtime_s(&g, &tt);
#else
  gmtime_r(&tt, &g);
#endif
  char b[40]; strftime(b, sizeof b, "%Y-%m-%d %H:%M:%S UTC", &g); return b;
}

int InfoText(const Opts& o, Loaded& L) {
  const Xex& x = L.x;
  printf("file            %s  (%u bytes)\n", o.file.c_str(), x.fileSize);
  printf("module flags    %s  [%s]\n", Hex(x.moduleFlags).c_str(), Flags(x.moduleFlags).c_str());
  if (!x.peName.empty()) printf("original name   %s\n", x.peName.c_str());
  printf("image base      %s   (load address %s)\n", Hex(x.imageBase).c_str(), Hex(x.loadAddress).c_str());
  if (x.hasEntry) printf("entry point     %s  (rva %s)\n", Hex(x.entry).c_str(), Hex(x.entry - x.imageBase).c_str());
  printf("image size      %s (%u)   pe data offset %s   header size %s\n", Hex(x.imageSize).c_str(), x.imageSize, Hex(x.peOffset).c_str(), Hex(x.headerSize).c_str());
  printf("image flags     %s   region %s   media types %s\n", Hex(x.imageFlags).c_str(), Hex(x.region).c_str(), Hex(x.allowedMedia).c_str());
  printf("checksum/stamp  %s / %s (%s)\n", Hex(x.checksum).c_str(), Hex(x.timestamp).c_str(), Ts(x.timestamp).c_str());
  printf("stack size      %s   system flags %s\n", Hex(x.defaultStack).c_str(), Hex(x.systemFlags).c_str());
  printf("file format     encryption %u=%s  compression %u=%s", x.encType, EncName(x.encType), x.compType, CompName(x.compType));
  if (x.compType == 1) printf("  (%zu blocks)", x.basic.size());
  if (x.compType == 2) printf("  (window %u, first block %u)", x.windowSize, x.firstBlockSize);
  printf("\n");
  if (x.hasExec)
    printf("execution info  title id %08X  media id %08X  version %s  base version %s  platform %u  exe table %u  disc %u/%u  savegame %08X\n",
           x.titleId, x.mediaId, Ver(x.execVersion).c_str(), Ver(x.baseVersion).c_str(), x.platform, x.execTable, x.disc, x.discCount, x.savegameId);
  if (x.hasTls || x.Find(0x20104))
    printf("tls info        slots %u  raw data %s  data size %s  raw size %s\n", x.tls[0], Hex(x.tls[1]).c_str(), Hex(x.tls[2]).c_str(), Hex(x.tls[3]).c_str());
  printf("optional hdrs   %zu:", x.opts.size());
  for (auto& h : x.opts) printf(" %s", Hex(h.key, 5).c_str());
  printf("\n");
  if (!x.resources.empty()) { printf("resources       %zu\n", x.resources.size());
    for (auto& r : x.resources) printf("  %-8s %s size %s\n", r.name.c_str(), Hex(r.addr).c_str(), Hex(r.size).c_str()); }
  printf("page descriptors %zu", x.pages.size());
  if (!x.pages.empty()) {
    size_t c[4] = {}; for (auto& p : x.pages) if (p.type < 4) c[p.type] += p.pages;
    printf("   (pages: code %zu, data %zu, rodata %zu)", c[1], c[2], c[3]);
  }
  printf("\n");
  printf("static libs     %zu\n", x.statics.size());
  for (auto& s : x.statics) printf("  %-8s %u.%u.%u.%u  approval %u\n", s.name.c_str(), s.major, s.minor, s.build, s.qfe, s.approval);
  printf("import libs     %zu\n", x.imports.size());
  for (auto& l : x.imports)
    printf("  %-14s v%s (min %s)  %u import slots\n", l.name.c_str(), Ver(l.version).c_str(), Ver(l.versionMin).c_str(), (unsigned)l.records.size());
  if (L.image) {
    ExportInfo e = ReadExports(x, L.pe);
    printf("exports         %s", e.present ? "table present" : "none");
    if (e.present) printf(" (%u ordinals from %u, %zu bound)", e.count, e.base, e.list.size());
    printf("\n");
    uint16_t m = 0; std::string pe = CheckPe(L.pe, &m);
    printf("image check     %s (machine %s, %zu bytes, key: %s)\n", pe.empty() ? "valid PE" : pe.c_str(), Hex(m, 4).c_str(), L.pe.size(), L.key.c_str());
    if (!x.warning.empty()) printf("warning         %s\n", x.warning.c_str());
  } else printf("image           %s\n", o.noImage ? "not extracted (--no-image)" : ("not extractable: " + L.imgErr).c_str());
  return 0;
}
}  // namespace

namespace {
std::string Q(const std::string& s) { return "\"" + Je(s) + "\""; }
std::string U(uint64_t v) { return std::to_string((unsigned long long)v); }

int InfoJson(const Opts& o, Loaded& L) {
  const Xex& x = L.x;
  std::string j = "{";
  j += "\"file\":" + Q(o.file) + ",\"size\":" + U(x.fileSize);
  j += ",\"module_flags\":" + U(x.moduleFlags) + ",\"module_flag_names\":" + Q(Flags(x.moduleFlags));
  j += ",\"original_name\":" + Q(x.peName) + ",\"image_base\":" + U(x.imageBase) + ",\"load_address\":" + U(x.loadAddress);
  j += ",\"entry\":" + U(x.entry) + ",\"entry_rva\":" + U(x.hasEntry ? x.entry - x.imageBase : 0);
  j += ",\"image_size\":" + U(x.imageSize) + ",\"pe_offset\":" + U(x.peOffset) + ",\"header_size\":" + U(x.headerSize);
  j += ",\"image_flags\":" + U(x.imageFlags) + ",\"region\":" + U(x.region) + ",\"allowed_media\":" + U(x.allowedMedia);
  j += ",\"checksum\":" + U(x.checksum) + ",\"timestamp\":" + U(x.timestamp) + ",\"default_stack\":" + U(x.defaultStack);
  j += ",\"system_flags\":" + U(x.systemFlags);
  j += ",\"encryption\":" + U(x.encType) + ",\"compression\":" + U(x.compType) + ",\"compression_name\":" + Q(CompName(x.compType));
  j += ",\"basic_blocks\":" + U(x.basic.size()) + ",\"lzx_window\":" + U(x.windowSize);
  if (x.hasExec) {
    j += ",\"execution\":{\"title_id\":" + U(x.titleId) + ",\"media_id\":" + U(x.mediaId) + ",\"version\":" + Q(Ver(x.execVersion));
    j += ",\"base_version\":" + Q(Ver(x.baseVersion)) + ",\"platform\":" + U(x.platform) + ",\"exe_table\":" + U(x.execTable);
    j += ",\"disc\":" + U(x.disc) + ",\"disc_count\":" + U(x.discCount) + ",\"savegame_id\":" + U(x.savegameId) + "}";
  }
  j += ",\"tls\":{\"slots\":" + U(x.tls[0]) + ",\"raw_data_addr\":" + U(x.tls[1]) + ",\"data_size\":" + U(x.tls[2]) + ",\"raw_data_size\":" + U(x.tls[3]) + "}";
  j += ",\"optional_headers\":[";
  for (size_t i = 0; i < x.opts.size(); i++) j += (i ? "," : "") + U(x.opts[i].key);
  j += "],\"resources\":[";
  for (size_t i = 0; i < x.resources.size(); i++)
    j += std::string(i ? "," : "") + "{\"name\":" + Q(x.resources[i].name) + ",\"addr\":" + U(x.resources[i].addr) + ",\"size\":" + U(x.resources[i].size) + "}";
  j += "],\"pages\":{\"count\":" + U(x.pages.size()) + "},\"static_libraries\":[";
  for (size_t i = 0; i < x.statics.size(); i++) { auto& s = x.statics[i];
    j += std::string(i ? "," : "") + "{\"name\":" + Q(s.name) + ",\"version\":" + Q(std::to_string(s.major) + "." + std::to_string(s.minor) + "." + std::to_string(s.build) + "." + std::to_string(s.qfe)) + ",\"approval\":" + U(s.approval) + "}"; }
  j += "],\"import_libraries\":[";
  for (size_t i = 0; i < x.imports.size(); i++) { auto& l = x.imports[i];
    j += std::string(i ? "," : "") + "{\"name\":" + Q(l.name) + ",\"version\":" + Q(Ver(l.version)) + ",\"min_version\":" + Q(Ver(l.versionMin)) + ",\"slots\":" + U(l.records.size()) + "}"; }
  j += "]";
  if (L.image) {
    ExportInfo e = ReadExports(x, L.pe);
    j += ",\"exports\":{\"present\":" + std::string(e.present ? "true" : "false") + ",\"base\":" + U(e.base) + ",\"count\":" + U(e.count) + ",\"bound\":" + U(e.list.size()) + "}";
    j += ",\"image\":{\"valid\":" + std::string(CheckPe(L.pe).empty() ? "true" : "false") + ",\"size\":" + U(L.pe.size()) + ",\"key\":" + Q(L.key) + ",\"warning\":" + Q(x.warning) + "}";
  } else j += ",\"image\":{\"valid\":false,\"error\":" + Q(L.imgErr) + "}";
  j += "}";
  puts(j.c_str());
  return 0;
}

int Imports(const Opts& o, Loaded& L) {
  if (!L.image) { std::cerr << "[ERROR] image not extractable (needed to read import ordinals): " << L.imgErr << "\n"; return 2; }
  std::map<uint32_t, std::string> nm;   // slot rva -> name, from a link map (the __imp_* publics and the thunks)
  if (!o.map.empty()) {
    rmmap::MapFile mf; std::string e;
    if (!rmmap::ReadMapFile(o.map, mf, e)) { std::cerr << "[ERROR] " << o.map << ": " << e << "\n"; return 2; }
    for (auto& s : mf.syms) if (s.rva >= 0 && (uint64_t)mf.preferred == L.x.imageBase) {
      std::string n = s.name; if (n.compare(0, 6, "__imp_") == 0) n = n.substr(6); nm.emplace((uint32_t)s.rva, n); }
  }
  size_t named = 0, total = 0;
  bool first = true;
  if (o.json) printf("[");
  for (auto& l : L.x.imports) {
    if (!o.json) printf("%s  v%s  (%zu slots)\n", l.name.c_str(), Ver(l.version).c_str(), l.records.size());
    for (auto& r : l.records) {
      uint32_t rva = r.addr - L.x.imageBase; auto it = nm.find(rva); ++total; if (it != nm.end()) ++named;
      if (o.json) { printf("%s{\"lib\":%s,\"addr\":%s,\"rva\":%s,\"type\":%u,\"ordinal\":%u", first ? "" : ",", Q(l.name).c_str(), U(r.addr).c_str(), U(rva).c_str(), r.type, r.ordinal);
                    if (it != nm.end()) printf(",\"name\":%s", Q(it->second).c_str()); printf("}"); first = false; }
      else printf("  %s  rva %s  %-8s ordinal %u%s%s\n", Hex(r.addr).c_str(), Hex(rva).c_str(), r.type == 0 ? "variable" : r.type == 1 ? "function" : "?", r.ordinal,
                  it != nm.end() ? "  " : "", it != nm.end() ? it->second.c_str() : "");
    }
  }
  if (o.json) printf("]\n"); else if (!o.map.empty()) printf("// %zu of %zu import slots named by %s\n", named, total, o.map.c_str());
  return 0;
}

int Exports(const Opts& o, Loaded& L) {
  if (!L.image) { std::cerr << "[ERROR] image not extractable: " << L.imgErr << "\n"; return 2; }
  ExportInfo e = ReadExports(L.x, L.pe);
  if (o.json) {
    printf("{\"present\":%s,\"base\":%u,\"count\":%u,\"exports\":[", e.present ? "true" : "false", e.base, e.count);
    for (size_t i = 0; i < e.list.size(); i++) printf("%s{\"ordinal\":%u,\"addr\":%u}", i ? "," : "", e.list[i].ordinal, e.list[i].addr);
    printf("]}\n"); return 0;
  }
  if (!e.present) { printf("no export table\n"); return 0; }
  printf("%u ordinals from %u, %zu bound\n", e.count, e.base, e.list.size());
  for (auto& r : e.list) printf("  ordinal %-5u %s\n", r.ordinal, Hex(r.addr).c_str());
  return 0;
}

int Extract(const Opts& o, Loaded& L) {
  if (o.out.empty()) { std::cerr << "[ERROR] xex extract needs --out FILE.pe\n"; return 2; }
  if (!L.image) { std::cerr << "[ERROR] " << L.imgErr << "\n"; return 2; }
  if (!o.raw) FlattenPe(L.pe);
  std::string tmp = o.out + ".tmp";
  { std::ofstream f(std::filesystem::path(tmp), std::ios::binary | std::ios::trunc);
    f.write((const char*)L.pe.data(), (std::streamsize)L.pe.size());
    if (!f) { std::cerr << "[ERROR] cannot write " << o.out << "\n"; return 2; } }
  std::error_code ec; (std::filesystem::rename)(std::filesystem::path(tmp), std::filesystem::path(o.out), ec);
  if (ec) { std::cerr << "[ERROR] " << ec.message() << "\n"; return 2; }
  uint16_t m = 0; std::string pe = CheckPe(L.pe, &m);
  std::string sha = rm_sha256_hex(L.pe.data(), L.pe.size());
  if (o.json) printf("{\"out\":%s,\"size\":%zu,\"sha256\":\"%s\",\"key\":%s,\"machine\":%u,\"flat\":%s,\"warning\":%s}\n", Q(o.out).c_str(), L.pe.size(), sha.c_str(), Q(L.key).c_str(), m, o.raw ? "false" : "true", Q(L.x.warning).c_str());
  else {
    printf("wrote %s  %zu bytes  sha256 %s\n", o.out.c_str(), L.pe.size(), sha.c_str());
    printf("key: %s   machine: %s (%s)   layout: %s\n", L.key.c_str(), Hex(m, 4).c_str(), m == 0x1F2 ? "PowerPC big-endian code" : "?", o.raw ? "raw memory image" : "flat (file offset == RVA)");
    if (!L.x.warning.empty()) printf("warning: %s\n", L.x.warning.c_str());
  }
  return 0;
}
}  // namespace

// `xex selftest`: AES-128 against the FIPS-197 / SP 800-38A known-answer vectors (the container reader's only crypto).
static std::string HexS(const uint8_t* p, size_t n) { std::string s; char b[3]; for (size_t i = 0; i < n; i++) { snprintf(b, sizeof b, "%02x", p[i]); s += b; } return s; }
static std::vector<uint8_t> FromHex(const char* h) { std::vector<uint8_t> v; for (; h[0] && h[1]; h += 2) { unsigned x; sscanf(h, "%2x", &x); v.push_back((uint8_t)x); } return v; }
static int SelfTest() {
  int bad = 0;
  auto check = [&](const char* what, const std::string& got, const char* want) {
    bool ok = got == want; printf("%-34s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) { printf("  got  %s\n  want %s\n", got.c_str(), want); bad++; } };
  struct V { const char* key; const char* pt; const char* ct; } kat[] = {
    {"000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a"},     // FIPS-197 C.1
    {"2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734", "3925841d02dc09fbdc118597196a0b32"}};   // FIPS-197 B
  for (auto& k : kat) {
    auto key = FromHex(k.key), pt = FromHex(k.pt); rmxex::Aes128 a; a.SetKey(key.data()); uint8_t c[16], d[16];
    a.EncryptBlock(pt.data(), c); check("AES-128 encrypt (FIPS-197)", HexS(c, 16), k.ct);
    a.DecryptBlock(c, d); check("AES-128 decrypt (FIPS-197)", HexS(d, 16), k.pt);
  }
  {  // SP 800-38A F.2.1
    auto key = FromHex("2b7e151628aed2a6abf7158809cf4f3c"), iv = FromHex("000102030405060708090a0b0c0d0e0f");
    auto pt = FromHex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"); std::vector<uint8_t> ct(32), back(32);
    rmxex::Aes128 a; a.SetKey(key.data()); uint8_t i1[16], i2[16]; memcpy(i1, iv.data(), 16); memcpy(i2, iv.data(), 16);
    a.CbcEncrypt(pt.data(), ct.data(), 32, i1);
    check("AES-128-CBC encrypt (SP 800-38A)", HexS(ct.data(), 32), "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2");
    a.CbcDecrypt(ct.data(), back.data(), 32, i2);
    check("AES-128-CBC decrypt (SP 800-38A)", HexS(back.data(), 32), "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
  }
  { rmxex::Lzx l; bool ok = l.Init(32768) && l.Init(131072) && !l.Init(30000) && !l.Init(1024); check("LZX window sizes", ok ? "ok" : "bad", "ok"); }
  printf("%s\n", bad ? "selftest FAILED" : "selftest passed");
  return bad ? 1 : 0;
}

int Run(int argc, char** argv) {
  std::string sub = argc >= 3 ? argv[2] : "";
  if (sub == "selftest") return SelfTest();
  if (sub != "info" && sub != "extract" && sub != "imports" && sub != "exports") {
    std::cerr << "usage: reverseme xex info|extract|imports|exports <file.xex> [--out FILE.pe] [--raw] [--json]  (see docs/XEX.md)\n";
    return 2;
  }
  Opts o; if (!Parse(argc, argv, 3, o)) return 2;
  Loaded L;
  if (!Load(o, L, !(sub == "info" && o.noImage))) return 2;
  if (sub == "info") return o.json ? InfoJson(o, L) : InfoText(o, L);
  if (sub == "imports") return Imports(o, L);
  if (sub == "exports") return Exports(o, L);
  return Extract(o, L);
}
}  // namespace xexverb
