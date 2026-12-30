#include "xex/MapImport.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>

namespace rmmap {
namespace {
bool StartsWith(const std::string& s, const char* p) { return s.compare(0, strlen(p), p) == 0; }
// Compiler-generated EH/unwind bookkeeping labels: one per function, useless as names.
bool IsEhLabel(const std::string& n) {
  static const char* k[] = {"__unwind$", "__catch$", "__tryblocktable$", "__ehfuncinfo$", "__ip2state$", "__stateunwindmap$",
                            "__unwindmap$", "__handlerMap$", "__ehvec", "$LN", "__xc_", "__xi_"};
  for (auto p : k) if (StartsWith(n, p)) return true;
  return false;
}
const PeSec* SecOf(const std::vector<PeSec>& s, uint32_t rva) {
  for (auto& x : s) if (rva >= x.va && rva < x.va + x.size) return &x;
  return nullptr;
}
}  // namespace

void BuildItems(const MapFile& m, const std::vector<PeSec>& secs, const std::map<uint32_t, uint32_t>& pdata,
                std::vector<MapItem>& out, MapStats& st) {
  out.clear(); st = MapStats();
  std::set<uint32_t> seen;
  std::map<std::pair<int, uint32_t>, uint32_t> segOffs;   // (seg, off) of every usable symbol -> rva, for sizing
  std::map<int, std::vector<std::pair<uint32_t, size_t>>> bySeg;   // seg -> (off, item idx) sorted later
  for (auto& s : m.syms) {
    st.total++;
    if (s.rva < 0 || s.obj == "<absolute>" || s.obj == "<linker-defined>") { st.skippedAbs++; continue; }
    if (IsEhLabel(s.name)) { st.skippedEh++; continue; }
    if (StartsWith(s.name, "??_C@")) { st.skippedLiteral++; continue; }   // string-literal pool symbols
    uint32_t rva = (uint32_t)s.rva;
    const PeSec* ps = SecOf(secs, rva);
    if (!ps) { st.outsideImage++; continue; }
    if (!seen.insert(rva).second) { st.duplicateRva++; continue; }
    MapItem it; it.rva = rva; it.name = s.name; it.lib = s.lib; it.obj = s.obj;
    it.flags = std::string(s.isFunc ? "f" : "") + (s.isInline ? "i" : "");
    it.isImport = StartsWith(s.name, "__imp_");
    it.func = s.isFunc && ps->code;
    it.section = ps->name;
    st.usable++; st.perSection[ps->name]++;
    if (it.isImport) st.imports++; else if (it.func) st.funcs++; else st.dataSyms++;
    bySeg[s.seg].push_back({s.off, out.size()});
    out.push_back(std::move(it));
  }
  // Sizes: distance to the next symbol in the same map segment (bounded by the PE section end).
  for (auto& kv : bySeg) {
    auto& v = kv.second; std::sort(v.begin(), v.end());
    for (size_t i = 0; i < v.size(); i++) {
      MapItem& it = out[v[i].second]; if (!it.func) continue;
      const PeSec* ps = SecOf(secs, it.rva); uint32_t end = ps ? ps->va + (ps->vsize ? ps->vsize : ps->size) : 0;
      uint32_t nextRva = end;
      for (size_t j = i + 1; j < v.size(); j++) { if (v[j].first > v[i].first) { nextRva = std::min(end, out[v[j].second].rva); break; } }
      if (nextRva > it.rva) it.size = nextRva - it.rva;
    }
  }
  for (auto& it : out) {
    if (!it.func) continue;
    st.funcsInCode++; st.perObjLib[it.lib]++;
    auto p = pdata.find(it.rva);
    if (p == pdata.end()) { st.funcsNoPdata++; if (it.size) st.sizeFromMap++; continue; }
    st.funcsOnPdata++;
    if (p->second && it.size) { if (p->second == it.size) st.sizeAgree++; else st.sizeDiffer++; }
    if (p->second) it.size = p->second;   // the unwind table is authoritative when present
  }
  { std::set<uint32_t> fs; for (auto& it : out) if (it.func) fs.insert(it.rva);
    st.pdataTotal = pdata.size(); for (auto& kv : pdata) if (fs.count(kv.first)) st.pdataNamed++; }
  std::sort(out.begin(), out.end(), [](const MapItem& a, const MapItem& b) { return a.rva < b.rva; });
}
}  // namespace rmmap

namespace rmmap {
static std::string Esc(const std::string& s) {   // TSV: tabs/newlines never occur in link-map names, but be safe
  std::string o; for (char c : s) o += (c == '\t' || c == '\n' || c == '\r') ? ' ' : c; return o;
}
bool SaveSidecar(const std::string& path, const std::vector<MapItem>& items, std::string& err) {
  std::string tmp = path + ".tmp";
  { std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f) { err = "cannot write " + path; return false; }
    for (auto& it : items)
      f << it.rva << '\t' << Esc(it.name) << '\t' << it.flags << '\t' << Esc(it.obj) << '\t' << Esc(it.lib) << '\t' << it.size
        << '\t' << (it.isImport ? 1 : 0) << '\t' << Esc(it.section) << '\n';
    if (!f) { err = "write failed: " + path; return false; } }
  if (std::rename(tmp.c_str(), path.c_str()) != 0) { err = "cannot publish " + path; return false; }
  return true;
}
bool LoadSidecar(const std::string& path, std::vector<MapItem>& items) {
  std::ifstream f(path, std::ios::binary); if (!f) return false;
  items.clear();
  for (std::string ln; std::getline(f, ln);) {
    std::vector<std::string> c; std::stringstream ss(ln); std::string t;
    while (std::getline(ss, t, '\t')) c.push_back(t);
    if (ln.size() && ln.back() == '\t') c.push_back("");
    if (c.size() < 8) continue;
    MapItem it; it.rva = (uint32_t)strtoul(c[0].c_str(), nullptr, 10); it.name = c[1]; it.flags = c[2]; it.obj = c[3]; it.lib = c[4];
    it.size = (uint32_t)strtoul(c[5].c_str(), nullptr, 10); it.isImport = c[6] == "1"; it.section = c[7];
    it.func = it.flags.find('f') != std::string::npos;
    items.push_back(std::move(it));
  }
  return true;
}
}  // namespace rmmap
