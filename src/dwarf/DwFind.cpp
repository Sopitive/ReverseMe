// dwarf/DwFind.cpp -- which file holds the debug data of a program (see DwFile.h). Local folders only; nothing here uses the network.
#include "dwarf/DwFile.h"
#include "SymStore.h"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/stat.h>

namespace fs = std::filesystem;
namespace rmdwarf {
namespace {
bool IsFile(const std::string& p) { std::error_code ec; return fs::is_regular_file(p, ec); }
std::string Dir(const std::string& p) { std::error_code ec; const fs::path a = fs::absolute(p, ec); return (ec ? fs::path(p) : a).lexically_normal().parent_path().string(); }
std::string IdPath(const std::string& id) { return id.size() > 4 ? "/usr/lib/debug/.build-id/" + id.substr(0, 2) + "/" + id.substr(2) + ".debug" : ""; }
std::string Stored(const std::string& id) { for (auto& r : symstore::Roots()) { const std::string p = r + "/" + StoreKeyElf(id); if (IsFile(p)) return p; } return ""; }
std::shared_ptr<DwFile> Try(const std::string& p, std::string& why) {
    auto f = std::make_shared<DwFile>(); if (!f->open(p, why)) return nullptr;
    if (!f->hasDwarf()) { why = "no DWARF in it"; return nullptr; }
    return f;
}
}  // namespace

std::string StoreKeyElf(const std::string& id) { return "_.debug/elf-buildid-sym-" + id + "/_.debug"; }

std::string DsymInside(const std::string& path) {
    std::error_code ec; const fs::path d = fs::path(path) / "Contents" / "Resources" / "DWARF";
    if (!fs::is_directory(d, ec)) return "";
    std::string want = fs::path(path).filename().string(); if (want.empty()) want = fs::path(path).parent_path().filename().string();
    if (want.size() > 5 && want.compare(want.size() - 5, 5, ".dSYM") == 0) want.resize(want.size() - 5);
    if (IsFile((d / want).string())) return (d / want).string();
    std::string one; for (auto& e : fs::directory_iterator(d, ec)) if (e.is_regular_file(ec)) { if (!one.empty()) return ""; one = e.path().string(); }
    return one;
}

int SameBuild(DwFile& p, DwFile& d, std::string& why) {
    if (p.kind != d.kind || p.machine != d.machine) { why = "it is for another kind of program (" + d.what() + ", the program is " + p.what() + ")"; return -1; }
    if (!p.id.empty() && !d.id.empty()) { const bool same = p.id == d.id; why = same ? (p.kind == DwFile::MachO ? "the UUID matches" : "the build-id matches") : "its id is " + d.id + ", the program's is " + p.id; return same ? 1 : -1; }
    if (!p.link.empty() && p.linkCrc == d.crc32()) { why = "the checksum in .gnu_debuglink matches"; return 1; }
    if (p.kind == DwFile::Pe && p.timeStamp && d.timeStamp && p.timeStamp != d.timeStamp) { why = "the link time differs"; return -1; }
    auto key = [](const DwFile& f) { std::vector<std::pair<uint64_t, uint64_t>> v; for (auto& c : f.code) v.push_back({ c.va, c.size }); std::sort(v.begin(), v.end()); return v; };
    if (!p.code.empty() && !d.code.empty() && key(p) != key(d)) { why = "its code sections have other addresses or sizes"; return -1; }
    why = "neither file carries an identifier both have; only the code sections were compared"; return 0;
}

Found FindDebug(const std::shared_ptr<DwFile>& prog) {
    Found r; if (prog->hasDwarf()) { r.file = prog; r.how = "in the program itself"; return r; }
    auto consider = [&](const std::string& p, const char* how) {
        if (r.file || p.empty()) return;
        if (!IsFile(p)) { r.tried.push_back(p + ": not there"); return; }
        std::string why; auto f = Try(p, why); if (!f) { r.tried.push_back(p + ": " + why); return; }
        const int s = SameBuild(*prog, *f, why); if (s <= 0) { r.tried.push_back(p + ": " + (s ? "another build: " : "") + why); return; }
        r.file = f; r.how = std::string(how) + "; " + why;
    };
    const std::string dir = Dir(prog->path);
    if (prog->kind == DwFile::MachO) { const std::string d = prog->path + ".dSYM"; const std::string in = DsymInside(d); if (in.empty()) r.tried.push_back(d + ": not there"); else consider(in, "the dSYM bundle beside the program"); return r; }
    if (!prog->id.empty() && prog->kind == DwFile::Elf) { consider(IdPath(prog->id), "the build-id folder"); if (const std::string s = Stored(prog->id); !s.empty()) consider(s, "the symbol store"); else r.tried.push_back("the symbol store: no file for build-id " + prog->id); }
    if (!prog->link.empty()) {
        const std::string n = fs::path(prog->link).filename().string();          // (a name only; never a path out of the folder)
        if (dir + "/" + n != prog->path) consider(dir + "/" + n, ".gnu_debuglink");
        consider(dir + "/.debug/" + n, ".gnu_debuglink"); consider("/usr/lib/debug" + dir + "/" + n, ".gnu_debuglink");
    }
    return r;
}

std::shared_ptr<DwFile> FindAlt(const DwFile& f, std::string& why) {
    std::vector<std::string> c; const std::string dir = Dir(f.path);
    if (!f.altLink.empty() && !safepath::IsRemote(f.altLink)) c.push_back(f.altLink[0] == '/' ? f.altLink : dir + "/" + f.altLink);
    c.push_back("/usr/lib/debug/.dwz/" + fs::path(f.altLink).filename().string()); if (!f.altId.empty()) { c.push_back(IdPath(f.altId)); c.push_back(Stored(f.altId)); }
    for (auto& p : c) {
        if (p.empty() || !IsFile(p)) continue;
        auto a = std::make_shared<DwFile>(); std::string e; if (!a->open(p, e)) { why = e; continue; }
        if (a->id != f.altId) { why = p + " has another build-id"; continue; }
        return a;
    }
    if (why.empty()) why = f.altLink + ", build-id " + f.altId;
    return nullptr;
}

// The engine keeps converted ELF files as <cache>/<sha16>.elfpe and lists their origin in xexmap.tsv (xex/XexCache.cpp).
std::string OriginalOfConverted(const std::string& p) {
    const fs::path f(p); if (f.extension() != ".elfpe") return "";
    std::ifstream in(f.parent_path() / "xexmap.tsv"); std::string best;
    for (std::string ln; std::getline(in, ln);) {
        std::istringstream ss(ln); std::string a, m, s, h; std::getline(ss, a, '\t'); std::getline(ss, m, '\t'); std::getline(ss, s, '\t'); std::getline(ss, h, '\t');
        if (h != f.stem().string()) continue;
        struct stat st{}; if (::stat(a.c_str(), &st) != 0 || std::to_string((long long)st.st_size) != s || std::to_string((long long)st.st_mtime) != m) continue;
        best = a;
    }
    return best;
}

}  // namespace rmdwarf
