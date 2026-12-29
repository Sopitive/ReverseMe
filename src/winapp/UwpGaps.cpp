// winapp/UwpGaps.cpp -- `uwp gaps <package>`: the WinRT runtime classes a game's binaries activate, checked against what a
// Wine prefix registers and what Wine's DLLs implement. The output is the to-do list for running it under Wine, ranked.
//
// Evidence, per class name:
//  * referenced: the name occurs in an EXE / DLL of the package as a string (UTF-16 HSTRING literal or ASCII) -- what
//    RoGetActivationFactory / RoActivateInstance are called with (C++/WinRT and WRL put the name there);
//  * the binary that holds it imports RoGetActivationFactory / RoActivateInstance (or names them for GetProcAddress);
//  * Windows' own metadata (System32\WinMetadata on a mounted Windows volume, or --winmd) says it is a runtime class and
//    whether it is activatable or has statics -- enums, structs, interfaces and namespaces that share the prefix drop out.
// Wine side:
//  * registered: HKLM\Software\Microsoft\WindowsRuntime\ActivatableClassId\<name> in the prefix's system.reg (its DllPath);
//  * implemented: that DLL contains the class name. Wine's activation factories compare the requested name against
//    each RuntimeClass_ string they implement (wcscmp), so a DLL without the string cannot hand out the class. A prefix
//    DLL that is a Wine placeholder is looked up in the Wine installation's x86_64-windows directory instead.
#include "winapp/Run.h"
#include "winapp/AppxModel.h"
#include "winapp/AppxRoots.h"
#include "winapp/PeLite.h"
#include "winapp/WaJson.h"
#include "winapp/WaPath.h"
#include "winapp/Winmd.h"
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
namespace fs = std::filesystem;

namespace wa {
namespace {

bool NameChar(uint32_t c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.'; }

// Windows.X.Y / Microsoft.X.Y: at least three dotted components, each an identifier starting upper-case.
bool Plausible(const std::string& n) {
    if (n.size() < 12 || n.size() > 200) return false;
    auto parts = Split(n, '.');
    if (parts.size() < 3) return false;
    for (auto& p : parts) {
        if (p.empty() || !(p[0] >= 'A' && p[0] <= 'Z')) return false;
        for (char c : p) if (!NameChar((unsigned char)c) || c == '.') return false;
    }
    return true;
}

struct FileHits { std::set<std::string> names; bool activates = false; };

// Every Windows.* / Microsoft.* identifier run in the file, ASCII and UTF-16LE; whether it names the activation calls.
FileHits ScanFile(const std::string& path) {
    FileHits h;
    std::ifstream f(path, std::ios::binary);
    if (!f) return h;
    static const char* pre[] = { "Windows.", "Microsoft." };
    const size_t kChunk = 16u << 20, kOver = 1024;
    std::vector<uint8_t> b;
    uint64_t base = 0;
    std::vector<uint8_t> carry;
    for (;;) {
        b = carry; size_t old = b.size();
        b.resize(old + kChunk);
        f.read((char*)b.data() + old, (std::streamsize)kChunk);
        size_t got = (size_t)f.gcount(); b.resize(old + got);
        if (b.empty()) break;
        const uint8_t* p = b.data(); size_t n = b.size();
        for (const char* pf : pre) {
            size_t pl = strlen(pf);
            for (size_t i = 0; i + pl <= n; ++i) {   // ASCII
                const void* q = memchr(p + i, pf[0], n - i);
                if (!q) break;
                i = (const uint8_t*)q - p;
                if (i + pl > n || memcmp(p + i, pf, pl) != 0) continue;
                if (i > 0 && NameChar(p[i - 1])) continue;
                size_t j = i; while (j < n && NameChar(p[j])) ++j;
                std::string s((const char*)p + i, j - i); while (!s.empty() && s.back() == '.') s.pop_back();
                if (Plausible(s)) h.names.insert(s);
                i = j;
            }
            for (size_t i = 0; i + 2 * pl <= n; ++i) {   // UTF-16LE
                const void* q = memchr(p + i, pf[0], n - i);
                if (!q) break;
                i = (const uint8_t*)q - p;
                if (i + 2 * pl > n) break;
                bool m = true; for (size_t k = 0; k < pl && m; ++k) m = p[i + 2 * k] == (uint8_t)pf[k] && p[i + 2 * k + 1] == 0;
                if (!m) continue;
                if (i >= 2 && p[i - 1] == 0 && NameChar(p[i - 2])) continue;
                size_t j = i; std::string s;
                while (j + 1 < n && p[j + 1] == 0 && NameChar(p[j])) { s += (char)p[j]; j += 2; }
                while (!s.empty() && s.back() == '.') s.pop_back();
                if (Plausible(s)) h.names.insert(s);
                i = j;
            }
        }
        for (const char* a : { "RoGetActivationFactory", "RoActivateInstance" })
            if (std::search(b.begin(), b.end(), a, a + strlen(a)) != b.end()) h.activates = true;
        if (got < kChunk) break;
        carry.assign(b.end() - (ptrdiff_t)std::min(kOver, b.size()), b.end());
        base += got;
    }
    return h;
}

struct MetaInfo { std::string kind; bool activatable = false, statics = false; };

struct Meta {
    std::string dir; size_t types = 0;
    std::map<std::string, MetaInfo> byName;   // lower-case full name
    std::set<std::string> namespaces;          // lower-case, every prefix
    bool load(const std::string& d, std::string& err) {
        dir = d; std::error_code ec;
        for (fs::directory_iterator it(d, ec), e; !ec && it != e; it.increment(ec)) {
            if (!IEnds(it->path().string(), ".winmd")) continue;
            WmModule m; std::string e2;
            if (!LoadWinmd(it->path().string(), m, e2)) continue;
            for (auto& t : m.types) {
                MetaInfo mi; mi.kind = t.kind; mi.activatable = t.defaultActivatable || !t.factories.empty(); mi.statics = !t.statics.empty();
                std::string full = t.full(); size_t bt = full.find('`'); if (bt != std::string::npos) full.resize(bt);
                byName[Lower(full)] = mi; ++types;
                std::string ns = Lower(t.ns);
                for (size_t p = 0; p != std::string::npos; p = ns.find('.', p + 1)) namespaces.insert(ns.substr(0, p == 0 ? std::string::npos : p));
                namespaces.insert(ns);
            }
        }
        if (!types) { err = d + ": no readable .winmd files"; return false; }
        return true;
    }
};

struct Wine {
    std::string prefix, builtinDir;
    std::map<std::string, std::string> dllOf;   // lower-case class -> DllPath (Windows path, unescaped)
    std::map<std::string, std::string> bytes;   // host dll path -> contents (cached)
    std::string hostPath(const std::string& win) const {
        if (win.size() < 3 || win[1] != ':') return "";
        std::string rest = win.substr(2); for (auto& c : rest) if (c == '\\') c = '/';
        std::string drive = std::string(1, (char)tolower((unsigned char)win[0])) + ":";
        return ResolveCI(prefix + "/dosdevices/" + drive + rest);
    }
    bool loadReg(std::string& err) {
        std::ifstream f(prefix + "/system.reg");
        if (!f) { err = prefix + "/system.reg: cannot read"; return false; }
        static const std::string key = "[Software\\\\Microsoft\\\\WindowsRuntime\\\\ActivatableClassId\\\\";
        std::string cur;
        for (std::string l; std::getline(f, l);) {
            if (!l.empty() && l[0] == '[') {
                cur.clear();
                if (l.compare(0, key.size(), key) == 0) { size_t e = l.find(']', key.size()); if (e != std::string::npos) cur = l.substr(key.size(), e - key.size()); }
                continue;
            }
            if (cur.empty() || l.compare(0, 10, "\"DllPath\"=") != 0) continue;
            size_t a = l.find('"', 10); size_t b = l.rfind('"');
            if (a == std::string::npos || b <= a) continue;
            std::string v = l.substr(a + 1, b - a - 1), u;
            for (size_t i = 0; i < v.size(); ++i) { if (v[i] == '\\' && i + 1 < v.size()) ++i; u += v[i]; }
            dllOf[Lower(cur)] = u;
        }
        return true;
    }
    // the DLL's bytes: the prefix copy, or -- a placeholder -- the Wine installation's builtin
    const std::string* dll(const std::string& winPath, std::string& where) {
        std::string h = hostPath(winPath);
        std::string name = fs::path(Lower(winPath.substr(winPath.find_last_of("\\/") + 1))).string();
        auto readAll = [&](const std::string& p) -> const std::string* {
            auto it = bytes.find(p); if (it != bytes.end()) return &it->second;
            std::ifstream f(p, std::ios::binary); if (!f) return nullptr;
            std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
            return &bytes.emplace(p, std::move(s)).first->second;
        };
        const std::string* b = h.empty() ? nullptr : readAll(h);
        if (b && b->find("Wine placeholder DLL") != std::string::npos && b->find("Wine placeholder DLL") < 0x200) b = nullptr;
        if (b) { where = h; return b; }
        if (!builtinDir.empty()) { std::string p = ResolveCI(builtinDir + "/" + name); if (!p.empty()) if ((b = readAll(p))) { where = p; return b; } }
        where = h.empty() ? winPath : h; return nullptr;
    }
};

std::string FindBuiltinDir(const std::string& prefix) {
    std::vector<std::string> c;
    {   // a Proton prefix (<compatdata>/pfx): config_info names the Proton build's files
        std::ifstream f(prefix + "/../config_info");
        for (std::string l; std::getline(f, l);) {
            size_t p = l.find("/files/");
            if (p != std::string::npos) { std::string b = l.substr(0, p + 7); c.push_back(b + "lib/wine/x86_64-windows"); c.push_back(b + "lib64/wine/x86_64-windows"); }
        }
    }
    for (const char* d : { "/usr/lib/wine/x86_64-windows", "/usr/lib64/wine/x86_64-windows", "/usr/local/lib/wine/x86_64-windows", "/opt/wine-staging/lib/wine/x86_64-windows", "/opt/wine-stable/lib/wine/x86_64-windows" })
        c.push_back(d);
    std::error_code ec;
    for (auto& d : c) if (fs::is_directory(d, ec)) return d;
    return "";
}

struct Row {
    std::string name, status, meta, dll, firstFile;
    int refs = 0; bool activates = false, metaKnown = false, activatable = false, unverified = false;
    int rank() const { return status == "missing" ? 0 : status.rfind("registered", 0) == 0 ? 1 : status == "unchecked" ? 1 : status == "package" ? 3 : 2; }
};

int Usage() {
    std::cerr << "usage: reverseme uwp gaps <package-folder|WindowsApps-or-XboxGames-dir|drive-root|file.exe>\n"
                 "                      [--prefix WINEPREFIX] [--wine <wine x86_64-windows dir>] [--winmd <WinMetadata dir>]\n"
                 "                      [--volume DIR]... [--all] [--json]\n";
    return 2;
}

} // namespace

int RunUwp(int argc, char** argv) {
    if (argc < 3 || std::string(argv[2]) != "gaps") return Usage();
    std::string target, prefix, wineDir, winmdDir; bool all = false, json = false; std::vector<std::string> extraVol;
    for (int i = 3; i < argc; ++i) { std::string a = argv[i];
        if (a == "--prefix" && i + 1 < argc) prefix = argv[++i];
        else if (a == "--wine" && i + 1 < argc) wineDir = argv[++i];
        else if (a == "--winmd" && i + 1 < argc) winmdDir = argv[++i];
        else if (a == "--volume" && i + 1 < argc) extraVol.push_back(argv[++i]);
        else if (a == "--all") all = true; else if (a == "--json") json = true;
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] uwp: unknown option " << a << "\n"; return Usage(); }
        else if (target.empty()) target = a; else { std::cerr << "[ERROR] uwp: unexpected argument " << a << "\n"; return Usage(); } }
    if (target.empty()) return Usage();
    std::vector<std::string> vols = WindowsVolumes(extraVol);

    // ---- the binaries
    std::vector<std::string> files, notes, skipped; std::error_code ec; std::set<std::string> ownClasses;
    std::string rt = ResolveCI(target);
    if (rt.empty()) { std::cerr << "[ERROR] uwp: no such file or directory: " << target << "\n"; return 3; }
    if (fs::is_regular_file(rt, ec)) files.push_back(rt);
    else {
        for (auto& d : PackageDirs(rt, vols, notes, skipped)) {
            AppxPackage p; std::string e2;   // the package's own activatable classes: its DLLs serve them, not Wine
            if (LoadAppxPackage(d, p, e2)) for (auto& a : p.activations) ownClasses.insert(Lower(a.classId));
            for (fs::recursive_directory_iterator it(d, fs::directory_options::skip_permission_denied, ec), e; !ec && it != e && files.size() < 5000; it.increment(ec)) {
                std::error_code e2; if (!it->is_regular_file(e2)) continue;
                std::string x = Lower(it->path().extension().string());
                if (x == ".exe" || x == ".dll") files.push_back(it->path().string());
            }
        }
        if (files.empty()) { std::cerr << "[ERROR] uwp: " << target << ": no package (manifest here, in Content/ or subfolders) with EXE / DLL files\n"; for (auto& s : skipped) std::cerr << "//   skipped " << s << "\n"; return 3; }
    }
    std::sort(files.begin(), files.end());
    std::map<std::string, Row> rows;   // by lower-case name
    size_t activators = 0;
    for (auto& f : files) {
        FileHits h = ScanFile(f);
        PeInfo pe; if (ReadPe(f, pe) && pe.ok) for (const char* a : { "RoGetActivationFactory", "RoActivateInstance" }) if (pe.importFns.count(a)) h.activates = true;
        if (h.activates) ++activators;
        std::string rel = fs::path(f).filename().string();
        for (auto& n : h.names) {
            Row& r = rows[Lower(n)];
            if (r.name.empty()) { r.name = n; r.firstFile = rel; }
            ++r.refs; r.activates |= h.activates;
        }
    }

    // ---- Windows metadata: runtime classes only
    Meta meta; std::string metaErr;
    if (winmdDir.empty()) for (auto& v : vols) { std::string d = ResolveCI(v + "/Windows/System32/WinMetadata"); if (!d.empty()) { winmdDir = d; break; } }
    bool haveMeta = !winmdDir.empty() && meta.load(winmdDir, metaErr);
    for (auto it = rows.begin(); it != rows.end();) {
        Row& r = it->second;
        if (haveMeta) {
            auto m = meta.byName.find(it->first);
            if (m != meta.byName.end()) {
                if (m->second.kind != "class") { it = rows.erase(it); continue; }   // enum / struct / interface / delegate / contract
                r.metaKnown = true; r.activatable = m->second.activatable || m->second.statics;
                r.meta = m->second.activatable ? (m->second.statics ? "activatable+statics" : "activatable") : m->second.statics ? "statics" : "class (not activatable)";
            } else if (meta.namespaces.count(it->first)) { it = rows.erase(it); continue; }   // a namespace
            else { r.meta = "not in metadata"; r.unverified = true; }   // a Windows.* string that is no type (a telemetry or ETW name), or an SDK / app class
        } else {
            std::string last = r.name.substr(r.name.rfind('.') + 1);
            if (last.size() > 1 && last[0] == 'I' && last[1] >= 'A' && last[1] <= 'Z') { it = rows.erase(it); continue; }   // an interface name
            r.meta = "unchecked (no WinMetadata)";
            r.activatable = true;
        }
        ++it;
    }

    // ---- Wine
    Wine wine; std::string wineErr;
    if (prefix.empty()) { const char* e = getenv("WINEPREFIX"); if (e && *e) prefix = e; else if (const char* h = getenv("HOME")) prefix = std::string(h) + "/.wine"; }
    wine.prefix = prefix;
    bool haveWine = !prefix.empty() && wine.loadReg(wineErr);
    wine.builtinDir = !wineDir.empty() ? wineDir : haveWine ? FindBuiltinDir(prefix) : "";
    for (auto& [k, r] : rows) {
        if (ownClasses.count(k)) { r.status = "package"; r.meta += r.meta.empty() ? "in the manifest" : ", in the manifest"; continue; }
        if (!haveWine) { r.status = "unchecked"; continue; }
        auto d = wine.dllOf.find(k);
        if (d == wine.dllOf.end()) { r.status = "missing"; continue; }
        std::string where; const std::string* b = wine.dll(d->second, where);
        r.dll = fs::path(where).filename().string();
        if (!b) { r.status = "registered, DLL missing"; continue; }
        std::u16string w16(r.name.begin(), r.name.end());
        std::string w((const char*)w16.data(), w16.size() * 2);
        r.status = (b->find(w) != std::string::npos || b->find(r.name) != std::string::npos) ? "implemented" : "registered, no factory";
    }

    std::vector<const Row*> list; for (auto& [k, r] : rows) list.push_back(&r);
    std::sort(list.begin(), list.end(), [](const Row* a, const Row* b) {
        if (a->rank() != b->rank()) return a->rank() < b->rank();
        if (a->unverified != b->unverified) return b->unverified;
        int aa = a->activatable ? 0 : a->metaKnown ? 2 : 1, bb = b->activatable ? 0 : b->metaKnown ? 2 : 1;
        if (aa != bb) return aa < bb;
        if (a->activates != b->activates) return a->activates;
        if (a->refs != b->refs) return a->refs > b->refs;
        return a->name < b->name;
    });
    std::map<std::string, int> count; for (auto* r : list) ++count[r->status];
    // the to-do list: verified runtime classes Wine lacks that can be activated (have a factory or statics)
    auto shown = [&](const Row* r) { return all || (r->status != "implemented" && r->status != "package" && !r->unverified && (r->activatable || !r->metaKnown)); };
    size_t hidden = 0; for (auto* r : list) if (!shown(r)) ++hidden;

    if (json) {
        W w; w.obj().kv("target", target).kv("binaries", files.size()).kv("binaries_activating", activators)
             .kvOpt("wine_prefix", haveWine ? prefix : "").kvOpt("wine_builtin_dir", wine.builtinDir).kvOpt("winmetadata", haveMeta ? winmdDir : "");
        w.key("counts").obj(); for (auto& [k, c] : count) w.kv(k, c); w.end();
        w.key("classes").arr(); int rank = 0;
        for (auto* r : list) { if (!shown(r)) continue;
            w.obj().kv("rank", ++rank).kv("class", r->name).kv("status", r->status).kv("metadata", r->meta).kv("refs", r->refs)
             .kv("in_activating_binary", r->activates).kv("in_windows_metadata", !r->unverified).kv("first_file", r->firstFile).kvOpt("wine_dll", r->dll).end(); }
        w.end().end(); printf("%s\n", w.s.c_str());
        return 0;
    }
    printf("// uwp gaps: %s\n", target.c_str());
    for (auto& n : notes) if (n.find("broken") != std::string::npos || n.find(".GamingRoot") != std::string::npos) printf("//   %s\n", n.c_str());
    printf("//   %zu binaries scanned, %zu import or name RoGetActivationFactory / RoActivateInstance; %zu runtime class name(s) referenced\n", files.size(), activators, list.size());
    printf("//   wine prefix: %s\n", haveWine ? (prefix + " (" + std::to_string(wine.dllOf.size()) + " classes registered)").c_str() : ("none -- " + (wineErr.empty() ? std::string("give --prefix") : wineErr) + "; Wine status unchecked").c_str());
    if (haveWine) printf("//   wine builtin DLLs: %s\n", wine.builtinDir.empty() ? "not found (placeholder DLLs in the prefix count as missing; give --wine)" : wine.builtinDir.c_str());
    printf("//   metadata: %s\n", haveMeta ? (winmdDir + " (" + std::to_string(meta.types) + " types)").c_str() : ("none -- " + (metaErr.empty() ? std::string("no Windows volume with System32/WinMetadata; give --winmd") : metaErr) + "; names not checked against it").c_str());
    printf("%-4s %-23s %-58s %-22s %4s  %-26s %s\n", "#", "wine", "class", "metadata", "refs", "wine dll", "first referenced in");
    int rank = 0;
    for (auto* r : list) {
        if (!shown(r)) continue;
        printf("%-4d %-23s %-58s %-22s %4d%s %-26s %s\n", ++rank, r->status.c_str(), r->name.c_str(), r->meta.c_str(), r->refs, r->activates ? "*" : " ",
               r->dll.empty() ? "-" : r->dll.c_str(), r->firstFile.c_str());
    }
    std::string sum; for (auto& [k, c] : count) sum += (sum.empty() ? "" : ", ") + std::to_string(c) + " " + k;
    printf("// %s\n", sum.empty() ? "no runtime classes referenced" : sum.c_str());
    if (hidden) printf("// %zu hidden: implemented, served by the package itself, not activatable, or not a type in Windows metadata (--all lists them)\n", hidden);
    printf("// * = referenced from a binary that calls the activation functions\n");
    return 0;
}

} // namespace wa
