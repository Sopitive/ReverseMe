// winapp/WaRoot.cpp -- WinRoot: finding System32 / config and mapping Windows paths onto the host.
#include "winapp/WaPath.h"
#include <filesystem>

namespace wa {

static std::string Parent(const std::string& d) {          // textual parent directory ("/" for a top-level entry)
    std::string s = d; while (s.size() > 1 && s.back() == '/') s.pop_back();
    size_t k = s.find_last_of('/'); if (k == std::string::npos) return "."; return k == 0 ? "/" : s.substr(0, k);
}

WinRoot FindWinRoot(const std::string& dir0) {
    WinRoot w; std::string dir = ResolveCI(dir0); if (dir.empty()) return w;
    while (dir.size() > 1 && dir.back() == '/') dir.pop_back();
    std::string cand[3] = { dir, ResolveCI(dir + "/Windows"), Parent(dir) };
    for (int i = 0; i < 3; ++i) {
        if (cand[i].empty()) continue;
        std::string s32 = ResolveCI(cand[i] + "/System32");
        if (!s32.empty()) { w.windows = cand[i]; w.system32 = s32; w.config = ResolveCI(s32 + "/config"); w.root = i == 1 ? dir : Parent(cand[i]); break; }
    }
    if (w.system32.empty()) {                         // `dir` is System32 itself?
        std::string cfg = ResolveCI(dir + "/config"), drv = ResolveCI(dir + "/drivers");
        if (!cfg.empty() && !drv.empty()) { w.system32 = dir; w.config = cfg; w.windows = Parent(dir); w.root = Parent(w.windows); }
    }
    return w;
}

std::string WinRoot::Hive(const std::string& name) const { return config.empty() ? "" : ResolveCI(config + "/" + name); }

std::string WinRoot::MapPath(const std::string& wp0) const {
    std::string p = Trim(wp0);
    if (p.size() > 1 && p[0] == '"') { size_t q = p.find('"', 1); p = p.substr(1, q == std::string::npos ? std::string::npos : q - 1); }
    for (auto& c : p) if (c == '\\') c = '/';
    auto strip = [&](const char* pre) { if (IStarts(p, pre)) { p = p.substr(strlen(pre)); return true; } return false; };
    std::string base;
    if (strip("//?/")) {} else if (strip("/\?\?/")) {}
    if (p.size() >= 2 && p[1] == ':') { p = p.substr(2); base = root; }
    else if (IStarts(p, "%systemroot%") || IStarts(p, "%windir%")) { p = p.substr(p.find('%', 1) + 1); base = windows; }
    else if (IStarts(p, "systemroot/")) { p = p.substr(10); base = windows; }
    else if (IStarts(p, "/systemroot")) { p = p.substr(11); base = windows; }
    else if (IStarts(p, "%programfiles%")) { p = p.substr(14); base = root + "/Program Files"; }
    else if (IStarts(p, "%programdata%")) { p = p.substr(13); base = root + "/ProgramData"; }
    else if (IStarts(p, "system32/") || IStarts(p, "syswow64/")) { base = windows; p = "/" + p; }
    else if (!p.empty() && p[0] == '/') base = root;
    else { base = system32; p = "/" + p; }
    if (base.empty()) return "";
    return ResolveCI(base + (p.empty() || p[0] == '/' ? p : "/" + p));
}

} // namespace wa
