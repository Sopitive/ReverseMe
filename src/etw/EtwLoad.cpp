// etw/Load.cpp -- from a PE file to decoded manifests (WEVT_TEMPLATE + MESSAGETABLE/.mui) and TraceLogging metadata.
#include "etw/Load.h"
#include "etw/Wevt.h"
#include "PeRes.h"
#include "pex/CodeIdx.h"
#include <algorithm>
#include <dirent.h>
#include <sys/stat.h>

namespace etw {

static bool IsDir(const std::string& p) { struct stat st{}; return ::stat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode); }
static bool IsFile(const std::string& p) { struct stat st{}; return ::stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode); }
static std::string Lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }

// directory entry whose name equals `want` ignoring case ("" if none)
static std::string Ci(const std::string& dir, const std::string& want) {
    DIR* d = opendir(dir.c_str()); if (!d) return "";
    std::string hit, w = Lower(want);
    while (dirent* e = readdir(d)) if (Lower(e->d_name) == w) { hit = e->d_name; break; }
    closedir(d); return hit;
}

std::string FindMui(const std::string& path) {
    size_t sl = path.find_last_of("/\\"); std::string dir = sl == std::string::npos ? "." : path.substr(0, sl), name = path.substr(sl == std::string::npos ? 0 : sl + 1);
    for (const char* cult : { "en-US", "en-GB", "en" }) {
        std::string c = Ci(dir, cult); if (c.empty()) continue;
        std::string f = Ci(dir + "/" + c, name + ".mui"); if (!f.empty()) return dir + "/" + c + "/" + f;
    }
    DIR* d = opendir(dir.c_str()); std::string any;                  // any other culture folder
    if (d) { while (dirent* e = readdir(d)) { std::string sub = dir + "/" + e->d_name; if (e->d_name[0] == '.' || !IsDir(sub)) continue;
                 std::string f = Ci(sub, name + ".mui"); if (!f.empty()) { any = sub + "/" + f; break; } } closedir(d); }
    return any;
}

static bool IsMsgTable(const peres::Res& r) { return r.type.isStr ? Lower(r.type.str) == "messagetable" : r.type.id == 11; }

size_t LoadMessageTables(const std::string& path, MessageMap& m) {
    pefile::Pe pe; std::string err; if (!pefile::Load(path, pe, err)) return 0;
    std::vector<peres::Res> res; std::string note; peres::Walk(pe, res, note);
    size_t before = m.size();
    for (auto& r : res) if (IsMsgTable(r) && r.inFile) ParseMessageTable(pe.d.data() + r.off, r.size, m);
    return m.size() - before;
}

bool LoadManifests(const std::string& path, const std::string& msgFile, ModuleEtw& out, std::string& err) {
    pefile::Pe pe; if (!pefile::Load(path, pe, err)) return false;
    out.path = path; size_t sl = path.find_last_of("/\\"); out.module = path.substr(sl == std::string::npos ? 0 : sl + 1);
    std::vector<peres::Res> res; std::string note; peres::Walk(pe, res, note);
    for (auto& r : res) {
        if (!r.type.isStr || Lower(r.type.str) != "wevt_template") continue;
        if (!r.inFile) { out.notes.push_back("WEVT_TEMPLATE resource lies outside the file"); continue; }
        std::string e; if (!ParseWevt(pe.d.data() + r.off, r.size, out.module, out.providers, e)) out.notes.push_back(e);
    }
    if (out.providers.empty()) return true;
    for (auto& r : res) if (IsMsgTable(r) && r.inFile && ParseMessageTable(pe.d.data() + r.off, r.size, out.msgs)) out.msgSource = out.module;
    std::string mui = msgFile.empty() ? FindMui(path) : msgFile;
    if (!mui.empty() && LoadMessageTables(mui, out.msgs)) out.msgSource = (out.msgSource.empty() ? "" : out.msgSource + " + ") + mui.substr(mui.find_last_of("/\\") + 1);
    for (auto& p : out.providers) ResolveMessages(p, out.msgs);
    return true;
}

bool LoadTraceLogging(const std::string& path, bool sites, ModuleEtw& out, std::string& err) {
    libsig::Image im; if (!im.Load(path, err)) return false;
    if (out.path.empty()) { out.path = path; size_t sl = path.find_last_of("/\\"); out.module = path.substr(sl == std::string::npos ? 0 : sl + 1); }
    if (!ScanTraceLoggingMeta(im, out.tl)) return true;
    if (sites) { LinkTraceLoggingSites(im, out.tl); pex::CodeIdx ci; if (ci.Build(im)) { auto h = ci.HeadSizes(); out.fnSize.insert(h.begin(), h.end()); } }
    if (!out.tl.note.empty()) out.notes.push_back("TraceLogging: " + out.tl.note);
    return true;
}

} // namespace etw
