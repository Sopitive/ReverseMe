#include "xex/MapFile.h"
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>

namespace rmmap {
namespace {
bool IsHex(char c) { return isxdigit((unsigned char)c) != 0; }
bool HexRun(const std::string& s, size_t at, size_t n) {
  if (at + n > s.size()) return false;
  for (size_t i = 0; i < n; i++) if (!IsHex(s[at + i])) return false;
  return true;
}
uint64_t Hex(const std::string& s, size_t at, size_t n) { return strtoull(s.substr(at, n).c_str(), nullptr, 16); }

// "SSSS:OOOOOOOO" at the start of the (left-trimmed) line -> seg/off and the position after it.
bool SegOff(const std::string& l, size_t& p, int& seg, uint32_t& off) {
  p = 0; while (p < l.size() && (l[p] == ' ' || l[p] == '\t')) p++;
  if (!HexRun(l, p, 4) || p + 5 > l.size() || l[p + 4] != ':') return false;
  size_t q = p + 5, e = q; while (e < l.size() && IsHex(l[e])) e++;
  if (e - q < 8 || e - q > 16) return false;
  seg = (int)Hex(l, p, 4); off = (uint32_t)Hex(l, q, e - q); p = e; return true;
}
void Split(const std::string& rest, std::string& lib, std::string& obj) {
  size_t c = rest.find(':');
  if (c == std::string::npos || (c == 1 && c + 1 < rest.size() && (rest[2] == '\\' || rest[2] == '/'))) { lib.clear(); obj = rest; return; }
  lib = rest.substr(0, c); obj = rest.substr(c + 1);
}
// One symbol line: <seg:off> <name> <va hex> [f] [i] <lib:obj>
bool SymLine(std::string l, MapSym& s) {
  size_t p; if (!SegOff(l, p, s.seg, s.off)) return false;
  while (p < l.size() && l[p] == ' ') p++;
  size_t ne = p; while (ne < l.size() && l[ne] != ' ') ne++;
  if (ne == p) return false;
  s.name = l.substr(p, ne - p);
  p = ne; while (p < l.size() && l[p] == ' ') p++;
  size_t ve = p; while (ve < l.size() && IsHex(l[ve])) ve++;
  if (ve - p < 8 || ve - p > 16 || (ve < l.size() && l[ve] != ' ')) return false;
  s.va = Hex(l, p, ve - p); p = ve;
  for (;;) {   // flags: single letters f / i separated by spaces
    size_t q = p; while (q < l.size() && l[q] == ' ') q++;
    if (q + 1 <= l.size() && (l[q] == 'f' || l[q] == 'i') && (q + 1 == l.size() || l[q + 1] == ' ')) {
      (l[q] == 'f' ? s.isFunc : s.isInline) = true; p = q + 1; continue; }
    p = q; break;
  }
  while (!l.empty() && (l.back() == '\r' || l.back() == ' ')) l.pop_back();
  Split(l.substr(std::min(p, l.size())), s.lib, s.obj);
  return true;
}
}  // namespace
}  // namespace rmmap

namespace rmmap {
namespace {
bool Has(const std::string& l, const char* s) { return l.find(s) != std::string::npos; }
}  // namespace

bool ParseMap(const std::string& text, MapFile& m, std::string& err) {
  m = MapFile();
  // Linkers on some toolchains append binary data after the text map: stop at the first NUL byte.
  size_t end = text.find('\0');
  m.junkBytes = end == std::string::npos ? 0 : text.size() - end;
  if (end == std::string::npos) end = text.size();
  enum { Head, Sections, Syms, Tail } mode = Head;
  bool inStatics = false;
  size_t pos = 0;
  while (pos < end) {
    size_t nl = text.find('\n', pos); if (nl == std::string::npos || nl > end) nl = end;
    std::string l = text.substr(pos, nl - pos); pos = nl + 1;
    size_t hi = 0; for (unsigned char c : l) if (c >= 0x80) hi++;
    if (hi >= 4) { m.junkBytes += text.size() - (pos - l.size() - 1); break; }   // garbage in the middle of a line
    m.bytesParsed = pos;
    if (m.module.empty() && !l.empty() && l.find_first_not_of(" \t\r") != std::string::npos && mode == Head) {
      size_t a = l.find_first_not_of(" \t"); m.module = l.substr(a); while (!m.module.empty() && (m.module.back() == '\r')) m.module.pop_back();
      continue;
    }
    if (Has(l, "Timestamp is ")) { size_t a = l.find("is ") + 3; m.timestamp = (uint32_t)strtoul(l.c_str() + a, nullptr, 16); continue; }
    if (Has(l, "Preferred load address is ")) { m.preferred = strtoull(l.c_str() + l.find("is ") + 3, nullptr, 16); continue; }
    if (Has(l, "Publics by Value") || (Has(l, "Publics by Name") && Has(l, "Address"))) { mode = Syms; inStatics = false; continue; }
    if (Has(l, "Start") && Has(l, "Length") && Has(l, "Class")) { mode = Sections; continue; }
    if (Has(l, "entry point at")) {
      size_t p = l.find("at") + 2; int sg; uint32_t of; size_t q;
      if (SegOff(l.substr(p), q, sg, of)) { m.haveEntry = true; m.entrySeg = sg; m.entryOff = of; }
      continue;
    }
    if (Has(l, "Static symbols")) { mode = Syms; inStatics = true; continue; }
    if (mode == Sections) {
      size_t p; int sg; uint32_t of;
      if (SegOff(l, p, sg, of)) {
        while (p < l.size() && l[p] == ' ') p++;
        size_t e = p; while (e < l.size() && IsHex(l[e])) e++;
        MapSection s; s.index = sg; s.start = of; s.length = (uint32_t)Hex(l, p, e - p);
        if (e < l.size() && (l[e] == 'H' || l[e] == 'h')) e++;
        while (e < l.size() && l[e] == ' ') e++;
        size_t n = e; while (n < l.size() && l[n] != ' ') n++;
        s.name = l.substr(e, n - e); while (n < l.size() && l[n] == ' ') n++;
        s.cls = l.substr(n); while (!s.cls.empty() && (s.cls.back() == '\r' || s.cls.back() == ' ')) s.cls.pop_back();
        m.sections.push_back(s);
      }
      continue;
    }
    if (mode == Syms) {
      if (l.find_first_not_of(" \t\r") == std::string::npos) continue;
      MapSym s;
      if (!SymLine(l, s)) { size_t q; int sg; uint32_t of; if (SegOff(l, q, sg, of)) m.badLines++; continue; }
      s.isStatic = inStatics;
      s.rva = s.va >= m.preferred ? (int64_t)(s.va - m.preferred) : -1;
      if (inStatics) m.statics++; else m.publics++;
      m.syms.push_back(std::move(s));
    }
  }
  if (m.preferred == 0 && m.syms.empty()) { err = "not an MSVC link map (no 'Preferred load address' and no symbols)"; return false; }
  if (m.preferred == 0) { err = "map has no 'Preferred load address' line"; return false; }
  if (m.syms.empty()) { err = "map has no 'Publics by Value' symbols"; return false; }
  m.xbox360 = m.preferred < 0x100000000ull;
  return true;
}

bool ReadMapFile(const std::string& path, MapFile& m, std::string& err) {
  std::ifstream f(path, std::ios::binary);
  if (!f) { err = "cannot open " + path; return false; }
  std::string t((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  return ParseMap(t, m, err);
}
}  // namespace rmmap
