#include "xex/XexCache.h"
#include "xex/XexFile.h"
#include "elf/ElfPe.h"
#include "StoreAnchor.h"
#include "sha256.h"
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <unistd.h>
#include <sstream>
#include <iostream>
#include <sys/stat.h>

namespace fs = std::filesystem;
namespace xexcache {
namespace {
const char* kElfRev = "|elfpe-r1";
const char* kRev = "|xexpe-r1";   // bump when the extracted/flattened output format changes

std::string CacheDir() {
  const char* e = std::getenv("REVERSEME_CACHE_DIR");
  std::string d = (e && *e) ? std::string(e) : rmstore::SubDir("cache");
  std::error_code ec; fs::create_directories(fs::path(d), ec);
  return d;
}
bool ReadFile(const std::string& p, std::vector<uint8_t>& out) {
  std::ifstream f(fs::path(p), std::ios::binary);
  if (!f) return false;
  out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
  return true;
}
std::string Abs(const std::string& p) {
  std::error_code ec; auto a = fs::absolute(fs::path(p), ec);
  return ec ? p : a.lexically_normal().string();
}
}  // namespace

bool IsXexFile(const std::string& path) {
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
  std::ifstream f(fs::path(path), std::ios::binary);
  char m[4] = {}; f.read(m, 4);
  return f.gcount() == 4 && memcmp(m, "XEX2", 4) == 0;
}
bool IsElfFile(const std::string& path) {
  struct stat st{};
  if (path.empty() || ::stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
  std::ifstream f(fs::path(path), std::ios::binary);
  uint8_t h[64] = {}; f.read((char*)h, sizeof h);
  return f.gcount() == sizeof h && rmelf::IsX64Elf(h, sizeof h);
}
}  // namespace xexcache

namespace xexcache {
bool Materialize(const std::string& xexPath, std::string& pePath, std::string& err) {
  struct stat st{};
  if (::stat(xexPath.c_str(), &st) != 0) { err = "cannot stat " + xexPath; return false; }
  const bool elf = IsElfFile(xexPath); const char* ext = elf ? ".elfpe" : ".xexpe";
  std::string dir = CacheDir(), idx = dir + "/xexmap.tsv", ab = Abs(xexPath);
  std::string key = std::to_string((long long)st.st_mtime) + "\t" + std::to_string((long long)st.st_size);
  std::string sha16;
  {  // index lookup: abs \t mtime \t size \t sha16
    std::ifstream in(idx);
    for (std::string ln; std::getline(in, ln);) {
      std::istringstream ss(ln); std::string a, m, s, h;
      std::getline(ss, a, '\t'); std::getline(ss, m, '\t'); std::getline(ss, s, '\t'); std::getline(ss, h, '\t');
      if (a == ab && m + "\t" + s == key) { sha16 = h; break; }
    }
  }
  if (!sha16.empty()) {
    std::string cand = dir + "/" + sha16 + ext;
    if (fs::exists(fs::path(cand))) { pePath = cand; return true; }
  }
  std::vector<uint8_t> f;
  if (!ReadFile(xexPath, f)) { err = "cannot read " + xexPath; return false; }
  std::string full = rm_sha256_hex(f.data(), f.size()) + (elf ? kElfRev : kRev);
  sha16 = rm_sha256_hex(full.data(), full.size()).substr(0, 16);
  pePath = dir + "/" + sha16 + ext;
  if (!fs::exists(fs::path(pePath))) {
    rmxex::Xex x; std::string used;
    std::vector<uint8_t> pe;
    if (elf) { if (!rmelf::ToPe(f, pe, err)) return false; }
    else {
      if (!rmxex::ParseXex(f, x, err) || !rmxex::ExtractImage(f, x, pe, used, err)) return false;
      rmxex::FlattenPe(pe);
    }
    std::string tmp = pePath + ".tmp" + std::to_string((long long)getpid());
    { std::ofstream o(fs::path(tmp), std::ios::binary | std::ios::trunc);
      o.write((const char*)pe.data(), (std::streamsize)pe.size()); if (!o) { err = "cannot write cache file"; return false; } }
    std::error_code ec; (std::filesystem::rename)(fs::path(tmp), fs::path(pePath), ec);
    if (ec) { err = "cannot publish cache file: " + ec.message(); return false; }
  }
  { std::ofstream o(idx, std::ios::app); o << ab << "\t" << key << "\t" << sha16 << "\n"; }
  return true;
}
}  // namespace xexcache

namespace xexcache {
namespace {
std::map<std::string, std::string>& Remembered() { static std::map<std::string, std::string> m; return m; }
std::string Lower(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }
std::string Base(const std::string& p) { size_t s = p.find_last_of("/\\"); return s == std::string::npos ? p : p.substr(s + 1); }
bool EndsWith(const std::string& s, const char* suf) {
  size_t n = strlen(suf); return s.size() >= n && Lower(s.substr(s.size() - n)) == suf;
}
// find <name> in dir (depth levels below)
bool Search(const std::string& dir, const std::string& name, int depth, std::string& found, bool (*is)(const std::string&) = IsXexFile) {
  std::error_code ec;
  fs::path c = fs::path(dir) / name;
  if (is(c.string())) { found = c.string(); return true; }
  if (depth <= 0) return false;
  for (auto& e : fs::directory_iterator(fs::path(dir), fs::directory_options::skip_permission_denied, ec)) {
    std::error_code e2;
    if (e.is_directory(e2) && Search(e.path().string(), name, depth - 1, found, is)) return true;
  }
  return false;
}
bool Locate(const std::string& token, std::string& xexPath) {
  auto it = Remembered().find(Lower(Base(token)));
  if (it != Remembered().end()) { xexPath = it->second; return true; }
  if (IsXexFile(token)) { xexPath = token; return true; }
  std::string name = Base(token);
  if (Search(".", name, 0, xexPath)) return true;
  const char* roots = std::getenv("REVERSEME_DLL_ROOTS");
  if (!roots) return false;
  std::string spec = roots, r;
  for (size_t st = 0; st <= spec.size();) {
    size_t c = spec.find(':', st);
    r = spec.substr(st, c == std::string::npos ? std::string::npos : c - st);
    st = c == std::string::npos ? spec.size() + 1 : c + 1;
    if (!r.empty() && Search(r, name, 2, xexPath)) return true;
  }
  return false;
}
}  // namespace

bool ResolveModule(const std::string& token, std::string& pePath, std::string& xexPath) {
  std::string t = token, err;
  if (!EndsWith(t, ".xex")) {   // module.dll / module.exe / module -> module.xex
    size_t dot = Base(t).rfind('.');
    std::string b = Base(t); if (dot != std::string::npos) b = b.substr(0, dot);
    t = b + ".xex";
  }
  if (!Locate(t, xexPath)) return false;
  return Materialize(xexPath, pePath, err);
}

namespace { std::map<std::string, std::string>& Elfs() { static std::map<std::string, std::string> m; return m; } }
bool ElfName(const std::string& token, std::string& name) {
  const std::string b = Base(token);
  if (b == token && Elfs().count(b)) { name = b; return true; }   // the name of a file already given by its path: not one of that name in the current folder
  if (IsElfFile(token)) { Elfs()[b] = Abs(token); name = b; return true; }
  if (Elfs().count(b)) { name = b; return true; }
  if (const size_t p = b.find(".so"); p != std::string::npos && p && (p + 3 == b.size() || b[p + 3] == '.')) { name = b; return true; }
  return false;
}
bool ResolveElf(const std::string& name, std::string& pePath, std::string& elfPath, std::string& err) {
  if (auto i = Elfs().find(Base(name)); i != Elfs().end()) elfPath = i->second;
  else {
    const char* roots = std::getenv("REVERSEME_DLL_ROOTS"); std::istringstream ss(roots ? roots : ""); bool found = false;
    for (std::string r; !found && std::getline(ss, r, ':');) found = !r.empty() && Search(r, Base(name), 2, elfPath, IsElfFile);
    if (!found) return false;
    Elfs()[Base(name)] = elfPath;
  }
  return Materialize(elfPath, pePath, err);
}

bool RewriteArgs(int argc, char** argv, std::vector<std::string>& out) {
  out.assign(argv, argv + argc);
  if (argc < 3 || std::string(argv[1]) == "xex") return false;
  bool changed = false;
  for (int i = 2; i < argc; i++) {
    std::string a = out[i], err, pe;
    if (a == "--dll" && i + 1 < argc) {
      std::string n; const bool elf = ElfName(out[i + 1], n) && IsElfFile(out[i + 1]);
      if ((elf || IsXexFile(out[i + 1])) && Materialize(out[i + 1], pe, err)) { out[i + 1] = pe; changed = true; }
      else if (elf) std::cerr << "[ERROR] " << out[i + 1] << ": " << err << "\n";
      ++i; continue;
    }
    if (a.empty() || a[0] == '-' || a.size() < 5 || !EndsWith(a, ".xex")) continue;
    if (IsXexFile(a)) {
      Remembered()[Lower(Base(a))] = Abs(a);
      if (Base(a) != a) { out[i] = Base(a); changed = true; }
    }
  }
  return changed;
}
}  // namespace xexcache
