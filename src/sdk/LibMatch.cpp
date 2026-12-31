// sdk/LibMatch.cpp -- `sdk match <image> ...`: compile the public source of the libraries inside a module and find their
// functions in it, byte for byte.
//
// A statically linked library is somebody's published source built with a known compiler. For every library a recipe
// (tools/sdk/recipes/*.json) recognises: fetch the release its version string names, or try the releases one after the
// other where the program holds no such string, try the compilers the image's Rich header names and the usual flags on a
// few files, build everything with the winner, and match each function against the image (CoffMatch.h).
// Writes <tree>/library/matches.jsonl: {va, lib, version, file, symbol, size, toolset, flags, exact, ...}.
#include "sdk/RefBuildCmd.h"
#include "sdk/RefBuildInt.h"
#include "sdk/ByteRegex.h"
#include "sdk/CoffMatch.h"
#include "sha256.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <set>
#include <sstream>
#include <thread>
#include <tuple>

namespace fs = std::filesystem;
using namespace refbuild;
using namespace libmatch;

namespace {

const std::vector<std::string> kUserFlags = { "/O2", "/O2 /GS-", "/O2 /fp:fast /GS-", "/O2 /Gs0", "/O1", "/O1 /GS-" };

void Say(const std::string& s) { std::cout << "[libmatch] " << s << std::endl; }
std::string N(size_t n) { return std::to_string(n); }
std::string Lower(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }
std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
std::string JoinList(const std::vector<std::string>& v, const char* sep, size_t most = (size_t)-1) { std::string s; for (size_t i = 0; i < v.size() && i < most; ++i) s += (i ? sep : "") + v[i]; return s; }
std::string Latin1ToUtf8(const std::string& s) { std::string o; for (unsigned char c : s) if (c < 0x80) o += (char)c; else { o += (char)(0xC0 | c >> 6); o += (char)(0x80 | (c & 0x3F)); } return o; }
uint32_t Crc32(const std::string& s) { uint32_t c = ~0u; for (unsigned char b : s) { c ^= b; for (int k = 0; k < 8; ++k) c = c >> 1 ^ (c & 1 ? 0xEDB88320u : 0); } return ~c; }

std::vector<int> Numbers(const std::string& v) {
    std::vector<int> o; for (size_t i = 0; i < v.size();) if (isdigit((unsigned char)v[i])) { int n = 0; while (i < v.size() && isdigit((unsigned char)v[i])) n = n * 10 + (v[i++] - '0'); o.push_back(n); } else ++i;
    return o;
}
bool VersionLess(const std::string& a, const std::string& b) { auto x = Numbers(a), y = Numbers(b); return x != y ? x < y : a < b; }

std::vector<std::string> SplitFlags(const std::string& s) {       // as a shell would: quotes group, and are taken off
    std::vector<std::string> o; std::string w; bool in = false; char q = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (q) { if (c == q) q = 0; else if (c == '\\' && q == '"' && i + 1 < s.size() && (s[i + 1] == '"' || s[i + 1] == '\\')) w += s[++i]; else w += c; }
        else if (c == '"' || c == '\'') { q = c; in = true; }
        else if (isspace((unsigned char)c)) { if (in) o.push_back(w); w.clear(); in = false; }
        else { w += c; in = true; }
    }
    if (in) o.push_back(w);
    return o;
}

// --- which libraries --------------------------------------------------------------------------------

struct Lib {
    Recipe rec; std::string version, shown;                       // version "": the library is there, but nothing says which release
    std::vector<std::string> tryList; std::map<std::string, std::string> urlParts;
    std::string title() const { return rec.v["title"].str(rec.name()); }
    std::string group() const { for (const char* k : { "detected_as", "profile" }) if (!rec.v[k].str().empty()) return rec.v[k].str(); return rec.name(); }
};

std::vector<Lib> Recipes(const std::string& tools) {
    std::vector<Lib> out; std::vector<std::string> files; std::error_code ec;
    for (fs::directory_iterator it(tools + "/sdk/recipes", ec), end; !ec && it != end; it.increment(ec)) if (it->path().extension() == ".json") files.push_back(it->path().generic_string());
    std::sort(files.begin(), files.end());
    for (auto& f : files) { Lib l; l.rec = LoadRecipe(tools, "", f); if (!l.rec.v["detect"].str().empty() || !l.rec.v["present"].str().empty()) { l.tryList = StrList(l.rec.v["try"]); out.push_back(std::move(l)); } }
    return out;
}

// The name the rest of ReverseMe shows for a library: what `sdk` calls it, unless several recipes share that.
void NameThem(std::vector<Lib>& libs, const std::vector<Lib>& every) {
    std::map<std::string, int> size; std::map<std::string, std::string> main;
    for (auto& r : every) ++size[r.group()];
    for (auto& r : every) if (!r.rec.v["detected_as"].str().empty() || r.rec.name() == r.group() || size[r.group()] == 1) main[r.group()] = r.title();
    for (auto& r : libs) { auto it = main.find(r.group()); r.shown = it != main.end() && it->second == r.title() ? r.group() : r.rec.name(); }
}

// "loose" recipes know their release only from a bare "1.2.8", which may be another library's: it has to be a release that
// exists and that no other library's own text claims, and when several are left, compiling them tells which it is.
std::vector<Lib> Detect(const std::string& d, const std::vector<Lib>& every) {
    const uint8_t* p = (const uint8_t*)d.data();
    auto has = [&](const std::string& rx, byterx::Match& m) { byterx::Regex r(rx); return r.search(p, d.size(), 0, m); };
    auto is = [&](const std::string& rx) { byterx::Match m; return has(rx, m); };
    struct Seen { Lib l; std::vector<std::string> found; bool there = false, loose = false, no = false; }; std::vector<Seen> seen(every.size());
    auto look = [&](size_t n) {
        Seen& S = seen[n]; S.l = every[n]; Lib& r = S.l; const rmjson::Value& v = r.rec.v; std::string absent = v["absent"].str(), needs = v["needs"].str(), present = v["present"].str();
        if ((!absent.empty() && is(absent)) || (!needs.empty() && !is(needs))) { S.no = true; return; }
        std::vector<std::string> rx; if (!v["detect"].str().empty()) rx.push_back(v["detect"].str());
        for (auto& x : v["detect_if"].a) if (is(x[(size_t)0].str())) rx.push_back(x[(size_t)1].str());
        std::set<std::string> f;
        for (auto x : rx) {
            // (the NUL that ends one string is the one before the next)
            if (x.size() >= 4 && x.compare(x.size() - 4, 4, "\\x00") == 0) x = x.substr(0, x.size() - 4) + "(?=\\x00)";
            byterx::Regex r2(x); byterx::Match m;
            for (size_t at = 0; r2.search(p, d.size(), at, m); at = m.end) if (!m.group.empty() && m.group[0].first != std::string::npos) f.insert(d.substr(m.group[0].first, m.group[0].second - m.group[0].first));
        }
        std::vector<std::string> found(f.begin(), f.end());
        if (v.has("version_names")) { std::set<std::string> n; for (auto& x : found) if (v["version_names"].has(x)) n.insert(v["version_names"][x].str()); found.assign(n.begin(), n.end()); }
        std::sort(found.begin(), found.end(), VersionLess);
        for (auto& kv : v["detect_more"].o) { byterx::Match m; if (has(kv.second.str(), m) && !m.group.empty()) r.urlParts[kv.first] = d.substr(m.group[0].first, m.group[0].second - m.group[0].first); }   // other parts of the download address (a release year)
        S.loose = v["loose"].boolean(); S.there = !r.tryList.empty() && ((!present.empty() && is(present)) || (S.loose && !needs.empty())); S.found = std::move(found);
    };
    {   // each recipe reads the whole image, so several at a time
        std::atomic<size_t> next{ 0 }; std::string bad; std::mutex m; std::vector<std::thread> th;
        for (unsigned t = 0; t < std::clamp(std::thread::hardware_concurrency(), 1u, 8u); ++t) th.emplace_back([&] {
            for (size_t n; (n = next++) < every.size();) try { look(n); } catch (const std::exception& e) { std::lock_guard<std::mutex> g(m); bad = every[n].rec.path + ": " + e.what(); } });
        for (auto& t : th) t.join();
        if (!bad.empty()) Die(bad);
    }
    std::vector<Lib> out; std::set<std::string> claimed;
    for (auto& S : seen) {
        if (S.no || S.loose) continue;
        claimed.insert(S.found.begin(), S.found.end());
        for (auto& x : S.found) { S.l.version = x; out.push_back(S.l); }
        if (S.found.empty() && S.there) out.push_back(S.l);
    }
    for (auto& l : seen) {
        if (l.no || !l.loose) continue;
        std::vector<std::string> f;
        for (auto& x : l.found) if (!claimed.count(x) && (l.l.tryList.empty() || std::count(l.l.tryList.begin(), l.l.tryList.end(), x) || Numbers(x) > Numbers(l.l.tryList.back()))) f.push_back(x);
        if (f.size() == 1) { l.l.version = f[0]; out.push_back(l.l); }
        else if (!f.empty() || l.there) { if (!f.empty()) l.l.tryList = f; out.push_back(l.l); }
    }
    std::stable_sort(out.begin(), out.end(), [](const Lib& a, const Lib& b) { return a.rec.name() < b.rec.name(); });
    return out;
}

// The addresses a release may be at: projects change how they name their tags.
std::vector<std::string> UrlsOf(const Lib& l, const std::string& version) {
    std::vector<int> n = Numbers(version); bool four = n.size() > 3; n.resize(std::max<size_t>(n.size(), 4)); char code[48]; snprintf(code, sizeof code, "%d%02d%02d%02d", n[0], n[1], n[2], four ? n[3] : 0);
    std::string branch = version.substr(0, version.find_first_not_of("0123456789.")); size_t dot = version.find('.'); if (dot != std::string::npos) dot = version.find('.', dot + 1);
    std::map<std::string, std::string> kv = { { "version", version }, { "version_", Replace(version, ".", "_") }, { "version-", Replace(version, ".", "-") }, { "branch", branch }, { "branch2", version.substr(0, dot) }, { "code", code } };
    for (auto& p : l.urlParts) kv[p.first] = p.second;
    const rmjson::Value& t = l.rec.v["url_template"]; std::vector<std::string> out;
    for (auto& u : t.isStr() ? std::vector<std::string>{ t.str() } : StrList(t)) {
        std::string o;
        for (size_t i = 0; i < u.size(); ++i) {
            size_t e = u[i] == '{' ? u.find('}', i) : std::string::npos; if (e == std::string::npos) { o += u[i]; continue; }
            std::string k = u.substr(i + 1, e - i - 1); auto it = kv.find(k);
            if (it == kv.end()) Die(l.title() + " " + version + ": its download address needs '" + k + "', which this program does not say");
            o += it->second; i = e;
        }
        out.push_back(o);
    }
    return out;
}

// --- which compilers -------------------------------------------------------------------------------

struct Toolset { std::string name; int build; int objects; };
const std::pair<int, const char*> kVs2022[] = { { 30401, "14.30" }, { 31100, "14.31" }, { 31300, "14.32" }, { 31600, "14.33" }, { 31900, "14.34" }, { 32200, "14.35" }, { 32500, "14.36" }, { 32800, "14.37" },
    { 33100, "14.38" }, { 33500, "14.39" }, { 33800, "14.40" }, { 34100, "14.41" }, { 34400, "14.42" }, { 34600, "14.43" }, { 35200, "14.44" } };

std::string ToolsetName(int b) {                                  // the toolset a compiler build belongs to
    if (b >= 30401) { std::string n; for (auto& x : kVs2022) if (b >= x.first) n = x.second; return n; }
    return b >= 23026 && b < 25000 ? "14.0" : b >= 25000 && b < 27500 ? "14.16" : b >= 27500 ? "14.29" : "";
}
std::string OldVs(int tool) {                                     // Rich header ids of the C and C++ compilers of each Visual Studio before 2015
    switch (tool) { case 131: case 132: case 137: case 138: return "9.0"; case 170: case 171: case 175: case 176: return "10.0";
                    case 206: case 207: case 210: case 211: return "11.0"; case 224: case 225: case 228: case 229: return "12.0"; }
    return "";
}

// The compilers of the objects in the image: from the Rich header, C and C++ only. A program without one (another linker,
// or taken out) has the linker's version, which is the toolset's; lld says 14.0 there, so then Clang comes first.
std::vector<Toolset> Compilers(const std::string& d) {
    auto u32 = [&](size_t o) { uint32_t v = 0; if (o + 4 <= d.size()) memcpy(&v, d.data() + o, 4); return v; };
    std::vector<Toolset> out; size_t i = d.substr(0, 4096).find("Rich");
    if (i != std::string::npos && i > 0) {
        uint32_t key = u32(i + 4);
        for (size_t j = i - 8; (long long)j > 0; j -= 8) {
            uint32_t a = u32(j) ^ key, n = u32(j + 4) ^ key; if (a == 0x536E6144 || (a == 0 && n == 0)) break;
            int tool = (int)(a >> 16), b = (int)(a & 0xFFFF); std::string t = tool == 260 || tool == 261 || tool == 264 || tool == 265 ? ToolsetName(b) : OldVs(tool);
            if (t.empty()) continue;
            auto it = std::find_if(out.begin(), out.end(), [&](const Toolset& x) { return x.name == t && x.build == b; });
            if (it == out.end()) out.push_back({ t, b, (int)n }); else it->objects += (int)n;
        }
    }
    if (!out.empty()) return out;
    size_t e = u32(60) + 26; int major = (uint8_t)d[e], minor = (uint8_t)d[e + 1];
    if (major == 14 && minor) {
        for (auto& x : kVs2022) if ("14." + std::to_string(minor) == x.second) return { { x.second, 0, 1 } };
        return { { ToolsetName(minor >= 20 ? 27500 : minor >= 10 ? 25000 : 24215), 0, 1 } };
    }
    if (major == 14 || major == 2) return { { "clang", 0, 3 }, { "14.29", 0, 2 }, { "14.16", 0, 1 } };   // lld, or a GNU linker
    if (major >= 9 && major <= 12) return { { std::to_string(major) + ".0", 0, 1 } };
    return {};
}

bool OnPath(const char* exe) {
    const char* p = getenv("PATH"); if (!p) return false;
#ifdef _WIN32
    const char sep = ';'; std::string n = std::string(exe) + ".exe";
#else
    const char sep = ':'; std::string n = exe;
#endif
    std::istringstream in(p); std::string dir; while (std::getline(in, dir, sep)) if (!dir.empty() && IsFile(Join(dir, n))) return true;
    return false;
}

// Installed toolsets for the image's compilers, the one that made the most objects first: the very build where it is
// installed (tools/msvc/get_exact_cl.sh), else its toolset, else for VS 2022 the nearest older one.
std::vector<std::string> Toolsets(const std::vector<Toolset>& builds) {
    struct V { std::string name; int total = 0; std::vector<Toolset> b; }; std::vector<V> votes;
    for (auto& t : builds) { auto it = std::find_if(votes.begin(), votes.end(), [&](const V& v) { return v.name == t.name; }); if (it == votes.end()) { votes.push_back({ t.name, 0, {} }); it = votes.end() - 1; } it->total += t.objects; it->b.push_back(t); }
    std::stable_sort(votes.begin(), votes.end(), [](const V& a, const V& b) { return a.total > b.total; });
    auto there = [](const std::string& t) { return t == "clang" ? OnPath("clang-cl") : IsFile(MsvcRoot() + "/" + t + "/bin/x64/cl.exe"); };
    std::vector<std::string> have, missing;
    for (auto& v : votes) {
        std::stable_sort(v.b.begin(), v.b.end(), [](const Toolset& a, const Toolset& b) { return a.objects > b.objects; });
        std::string t; for (auto& b : v.b) if (t.empty() && there(v.name + "." + std::to_string(b.build))) t = v.name + "." + std::to_string(b.build);
        if (t.empty() && there(v.name)) t = v.name;
        if (t.empty()) {
            const char* n = v.name == "9.0" ? "Visual C++ 2008" : v.name == "10.0" ? "Visual C++ 2010" : v.name == "11.0" ? "Visual C++ 2012" : v.name == "12.0" ? "Visual C++ 2013" : v.name == "clang" ? "Clang" : v.name.c_str();
            missing.push_back(n + (v.b[0].build ? " (build " + std::to_string(v.b[0].build) + ", " + std::to_string(v.total) + " objects)" : std::string()));
            std::string h = v.name.substr(0, 4); if ((h == "14.3" || h == "14.4" || h == "14.5") && there("14.29")) t = "14.29";
        }
        if (!t.empty() && !std::count(have.begin(), have.end(), t)) have.push_back(t);
    }
#ifdef _WIN32
    if (have.empty() && OnPath("cl")) return { "PATH" };          // a developer prompt's
#endif
    if (!missing.empty()) Say("compiler not installed, so less of what it built will match: " + JoinList(missing, ", ") + " (tools/msvc/get_exact_cl.sh)");
    return have;
}

// --- building --------------------------------------------------------------------------------------

struct Source { std::string root; std::vector<std::string> files; Deps deps; Recipe rec; };

// The library's C files from OpenSSL's MINFO (mkfiles.pl).
std::string MinfoSources(const std::string& path) {
    std::istringstream in(ReadText(path)); std::string l, d = ".", out; std::set<std::string> seen;
    while (std::getline(in, l)) {
        while (!l.empty() && isspace((unsigned char)l.back())) l.pop_back();
        size_t eq = l.find('='); if (eq == std::string::npos) continue;
        std::string k = l.substr(0, eq), v = l.substr(eq + 1), top = d.substr(0, d.find('/'));
        if (k == "RELATIVE_DIRECTORY") d = v;
        else if (k == "LIBOBJ" && (top == "crypto" || top == "ssl")) { std::istringstream w(v); std::string o; while (w >> o) { o = Basename(o); o = d + "/" + o.substr(0, o.find_last_of('.')) + ".c"; if (seen.insert(o).second) out += (out.empty() ? "" : "\n") + o; } }
    }
    return out;
}

Source Prepare(const Lib& l, const std::string& version, const std::string& tools) {
    Source s; s.rec = l.rec; rmjson::Value& v = s.rec.v;
    if (!v["versions"].has(version) && v.has("url_template")) {
        auto us = UrlsOf(l, version); std::string f = Basename(us[0]); rmjson::Object o; rmjson::Array more; for (size_t i = 1; i < us.size(); ++i) more.push_back(rmjson::Value(us[i]));
        o["url"] = rmjson::Value(us[0]); o["or"] = rmjson::Value(more); o["file"] = rmjson::Value(Lower(f).find(s.rec.name()) != std::string::npos ? f : s.rec.name() + "-" + f); if (v.has("strip")) o["strip"] = v["strip"];
        if (!v["versions"].isObj()) v.o["versions"] = rmjson::Value(rmjson::Object{});
        v.o["versions"].o[version] = rmjson::Value(o); Say(l.title() + " " + version + ": no checksum on record for this release");
    }
    s.root = FetchSource(s.rec, version, ""); RunPrep(s.rec, version, s.root, false);
    if (v.has("sources_minfo") && !v.has("sources_file")) { WriteText(s.root + "/rm_sources.list", MinfoSources(Join(s.root, v["sources_minfo"].str()))); v.o["sources_file"] = rmjson::Value("rm_sources.list"); }
    if (v.has("defines")) for (auto& d : v.o["defines"].a) d.s = Replace(d.s, "{version}", version);
    for (auto& d : v["deps"].a) {                                 // only its headers are needed
        Recipe dr = LoadRecipe(tools, d["lib"].str(), ""); std::string dv = d["version"].str(), droot = FetchSource(dr, dv, ""); RunPrep(dr, dv, droot, false);
        s.deps.push_back({ droot, StrList(dr.v, "includes", { "." }) });
    }
    s.files = ResolveSources(s.rec, s.root); return s;
}

// Compile files, and read the functions of the objects. An inline or template function is in every object that uses it: once is enough.
std::vector<FnP> Unique(const std::vector<FnP>& fns) {
    std::set<std::pair<int, std::string>> seen; std::vector<FnP> out; for (auto& f : fns) if (seen.insert({ f->key, f->code }).second) out.push_back(f); return out;
}
std::vector<FnP> Build(const Source& s, const std::vector<std::string>& files, const std::string& out, const std::string& toolset, const std::string& flags, int jobs, const std::string& tools, size_t& failed) {
    auto fl = SplitFlags(flags); if (fl.empty()) fl = { "/O2" };
    std::string first = fl[0]; while (!first.empty() && first[0] == '/') first.erase(0, 1);
    std::error_code ec; fs::remove_all(Join(out, "obj"), ec);     // (ours, in the cache: an object left by other flags is no result)
    Compiled c = CompileAll(s.rec, s.root, files, out, toolset, first, { fl.begin() + 1, fl.end() }, jobs, s.deps, tools, true); failed = c.failed.size();
    std::vector<FnP> fns; for (auto& o : c.objs) { auto g = ReadCoff(ReadText(o.second), o.first); fns.insert(fns.end(), g.begin(), g.end()); }
    return Unique(fns);
}
size_t Bytes(const std::vector<FnP>& v, size_t least = 0) { size_t n = 0; for (auto& f : v) if (f->code.size() >= least) n += f->code.size(); return n; }
std::string NotCompiled(size_t failed) { return failed ? ", " + N(failed) + " files did not compile" : ""; }

struct Row { uint64_t va; bool exact; std::string lib, json; };
Row MakeRow(uint64_t va, const std::string& lib, const std::string& ver, const Fn& f, const std::string& toolset, const std::string& flags, bool exact, bool own) {
    std::string j = "{\"va\": \"" + Hex(va) + "\", \"lib\": " + JStr(lib) + ", \"version\": " + JStr(ver) + ", \"file\": " + JStr(f.obj) + ", \"symbol\": " + JStr(Latin1ToUtf8(f.name)) + ", \"size\": " + N(f.code.size()) +
                    ", \"toolset\": " + JStr(toolset) + ", \"flags\": " + JStr(flags) + ", \"exact\": " + (exact ? "true" : "false") + (own ? ", \"own\": true" : "");
    if (exact || own) { j += ", \"also\": ["; for (size_t i = 0; exact && i < f.also.size() && i < 8; ++i) j += (i ? ", " : "") + JStr(Latin1ToUtf8(f.also[i])); j += "]"; }
    return { va, exact, lib, j + "}" };
}

// --- a library from its published source -------------------------------------------------------------

using Score = std::tuple<size_t, std::string, std::string>;       // identical bytes, toolset, flags

// The item with the best score, without scoring all of them: releases next to each other are alike, so look at a spread
// and then around the best. score(item) is called once per item.
std::pair<std::string, Score> Climb(const std::vector<std::string>& items, const std::function<Score(const std::string&)>& score) {
    std::map<int, Score> got; int n = (int)items.size(), step = std::max(1, n / 4);
    auto at = [&](int i) { if (!got.count(i)) got[i] = score(items[(size_t)i]); };
    auto best = [&] { int b = got.begin()->first; for (auto& g : got) if (g.second >= got[b]) b = g.first; return b; };
    for (int i = 0; i < n; i += step) at(i);
    at(n - 1);
    for (;;) {
        int b = best(); for (int i : { b - step, b + step }) if (i >= 0 && i < n) at(i);
        if (best() != b) continue;
        if (step == 1) return { items[(size_t)b], got[b] };
        step = std::max(1, step / 2);
    }
}

std::vector<Row> PublicLibrary(const Lib& l, const Image& img, const std::vector<std::string>& ts, int jobs, const std::string& tools) {
    std::vector<std::string> flags = StrList(l.rec.v["match_flags"]); if (flags.empty()) flags = { "/O2", "/O2 /MD", "/O2 /GS-", "/O1" };
    using Pairs = std::vector<std::pair<std::string, std::string>>; std::string lost; bool had = false; std::string ver = l.version;
    auto cache = [&](const std::string& v) { return Join(CacheRoot(), "match/" + l.rec.name() + "-" + v); };
    auto trial = [&](const std::string& v, const Pairs& pairs, size_t most) {   // the best pair on a sample of the files
        Source s; try { s = Prepare(l, v, tools); } catch (const Fail& e) {
            if (!l.version.empty()) throw;
            Say(l.title() + " " + v + ": " + e.msg); if (lost.empty()) lost = e.msg; return Score(0, "", "");   // (a withdrawn release)
        }
        had = true; std::vector<std::string> sample = s.files;    // the same files of every release, so their counts can be compared
        std::stable_sort(sample.begin(), sample.end(), [](const std::string& a, const std::string& b) { return Crc32(Basename(a)) < Crc32(Basename(b)); });
        if (sample.size() > most) sample.resize(most);
        std::sort(sample.begin(), sample.end()); Score best(0, "", "");
        for (auto& p : pairs) {
            size_t failed; auto fns = Build(s, sample, Join(cache(v), "try"), p.first, p.second, jobs, tools, failed); Result r = MatchAll(img, fns); size_t n = Bytes(r.ok, 64) + r.ok.size();
            Say(l.title() + " " + v + ": cl " + p.first + " " + p.second + ": " + N(r.ok.size()) + " of " + N(fns.size()) + " sample functions identical" + NotCompiled(failed));
            if (n > std::get<0>(best)) best = Score(n, p.first, p.second);
        }
        return best;
    };
    Pairs every; for (auto& t : ts) for (auto& f : flags) every.push_back({ t, f });
    Score b;
    if (!ver.empty()) { Say(l.title() + " " + ver + ": getting the source"); b = trial(ver, every, 60); }
    else {
        Say(l.title() + ": the program does not say which release; trying them");
        b = trial(l.tryList[l.tryList.size() / 2], every, 24);    // how it was built, on any release
        Pairs one = std::get<0>(b) ? Pairs{ { std::get<1>(b), std::get<2>(b) } } : every;
        auto w = Climb(l.tryList, [&](const std::string& v) { return trial(v, one, 60); }); ver = w.first; b = w.second;
        if (std::get<0>(b)) { Say(l.title() + ": " + ver + " fits best"); Pairs fl; for (auto& f : flags) fl.push_back({ std::get<1>(b), f }); b = trial(ver, fl, 60); }
    }
    std::string title = l.title() + " " + ver, t = std::get<1>(b), fl = std::get<2>(b);
    if (!lost.empty() && !had) Die(lost);
    if (!std::get<0>(b)) { Say(title + ": no compiler or flags reproduce it"); return {}; }
    Source s = Prepare(l, ver, tools); Say(title + ": building all " + N(s.files.size()) + " files with cl " + t + " " + fl);
    size_t failed; Result r = MatchAll(img, Build(s, s.files, Join(cache(ver), "full-" + t), t, fl, jobs, tools, failed));
    Say(title + ": " + N(r.ok.size()) + " functions identical (" + N(Bytes(r.ok)) + " bytes), " + N(r.st.crossChecked) + " cross-checked by their references, " + N(r.near.size()) + " more located with different bytes" + NotCompiled(failed));
    std::vector<Row> rows; for (auto& f : r.ok) rows.push_back(MakeRow(img.base + (uint64_t)f->at, l.title(), ver, *f, t, fl, true, false));
    for (auto& x : r.near) rows.push_back(MakeRow(img.base + x.first, l.title(), ver, *x.second, t, fl, false, false));
    std::stable_sort(rows.begin(), rows.end(), [](const Row& a, const Row& c) { return a.exact != c.exact ? a.exact : a.va < c.va; });
    return rows;
}

// --- a library from the user's own folder -------------------------------------------------------------

struct Own { std::string lib, path, flags; };

void Folder(const fs::path& root, const fs::path& dir, std::vector<std::string>& src, std::vector<std::string>& hdr, std::vector<std::string>& built) {
    std::vector<fs::path> files, dirs; std::error_code ec;
    for (fs::directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), end; !ec && it != end; it.increment(ec)) {
        std::error_code e2; if (it->is_directory(e2)) { if (!it->is_symlink(e2) && it->path().filename().string()[0] != '.') dirs.push_back(it->path()); } else files.push_back(it->path());
    }
    std::sort(files.begin(), files.end()); std::sort(dirs.begin(), dirs.end());
    static const std::set<std::string> kSrc = { ".c", ".cpp", ".cc", ".cxx" }, kHdr = { ".h", ".hpp", ".hh", ".hxx", ".inl", ".inc", ".ipp" };
    for (auto& f : files) { std::string e = Lower(f.extension().string()), p = f.lexically_relative(root).generic_string(); if (kSrc.count(e)) src.push_back(p); else if (e == ".lib" || e == ".obj") built.push_back(p); else if (kHdr.count(e)) hdr.push_back(p); }
    for (auto& d : dirs) Folder(root, d, src, hdr, built);
}

// The folders that make this source's own #include lines resolve, the most used first.
std::vector<std::string> IncludeDirs(const std::string& path, const std::vector<std::string>& src, const std::vector<std::string>& hdr, size_t most = 40) {
    std::map<std::string, std::vector<std::string>> tails; for (auto* v : { &hdr, &src }) for (auto& h : *v) tails[Lower(Basename(h))].push_back(h);
    std::map<std::string, double> votes;
    for (auto* v : { &src, &hdr }) for (auto& p : *v) {
        std::string text = ReadText(Join(path, p)), here = p.find('/') == std::string::npos ? "" : p.substr(0, p.find_last_of('/')); std::set<std::string> names; std::istringstream in(text); std::string l;
        while (std::getline(in, l)) {
            size_t i = l.find_first_not_of(" \t"); if (i == std::string::npos || l[i] != '#') continue;
            i = l.find_first_not_of(" \t", i + 1); if (i == std::string::npos || l.compare(i, 7, "include") != 0) continue;
            i = l.find_first_not_of(" \t", i + 7); if (i == std::string::npos || (l[i] != '<' && l[i] != '"')) continue;
            size_t e = l.find_first_of(">\"", i + 1); if (e != std::string::npos && e > i + 1) names.insert(l.substr(i + 1, e - i - 1));
        }
        for (auto n : names) {
            std::replace(n.begin(), n.end(), '\\', '/'); std::string want = Lower(fs::path(n).lexically_normal().generic_string()); want.erase(0, std::min(want.find_first_not_of("./"), want.size()));
            auto it = tails.find(Basename(want)); if (want.empty() || it == tails.end()) continue;
            std::vector<std::string> roots;
            for (auto& h : it->second) { std::string lh = "/" + Lower(h), lw = "/" + want; if (lh.size() >= lw.size() && lh.compare(lh.size() - lw.size(), lw.size(), lw) == 0) { std::string r = h.substr(0, h.size() - want.size()); while (!r.empty() && r.back() == '/') r.pop_back(); roots.push_back(r); } }
            if (std::count(roots.begin(), roots.end(), here)) continue;
            for (auto& r : roots) votes[r] += 1.0 / (double)roots.size();
        }
    }
    std::vector<std::pair<std::string, double>> o(votes.begin(), votes.end()); std::stable_sort(o.begin(), o.end(), [](auto& a, auto& b) { return a.second > b.second; });
    std::vector<std::string> out; for (auto& x : o) if (out.size() < most) out.push_back(x.first.empty() ? "." : x.first);
    return out.empty() ? std::vector<std::string>{ "." } : out;
}

// Built objects as they are, then the source. False: the folder is not there.
bool UserLibrary(const Own& lib, const Image& img, const std::vector<std::string>& ts, int jobs, const std::string& tools, std::vector<Row>& rows) {
    std::string path = lib.path; if (!path.empty() && path[0] == '~' && (path.size() == 1 || path[1] == '/')) path = Home() + path.substr(1);
    path = Abs(path); const std::string& title = lib.lib; std::vector<std::string> src, hdr, built; std::error_code ec;
    if (IsFile(path)) { built = { Basename(path) }; path = fs::path(path).parent_path().generic_string(); } else if (fs::is_directory(path, ec)) Folder(path, path, src, hdr, built); else { Say(title + ": " + path + " is not there"); return false; }
    Say(title + ": " + N(src.size()) + " source files, " + N(built.size()) + " built libraries / objects in " + path);
    if (src.empty() && built.empty()) { Say(title + ": nothing to match: the folder has no .c / .cpp, .lib or .obj files"); return true; }
    struct Hit { FnP f; std::string t, fl; bool exact; uint32_t at; }; std::vector<Hit> out; std::vector<FnP> fns; std::map<std::string, int> skipped;
    for (auto& b : built) {
        std::string d = ReadText(Join(path, b)); std::vector<FnP> g;
        if (Lower(b).size() > 4 && Lower(b).compare(b.size() - 4, 4, ".lib") == 0) g = ReadArchive(d, b, skipped); else if (const char* why = Unusable(d)) ++skipped[why]; else g = ReadCoff(d, b);
        fns.insert(fns.end(), g.begin(), g.end());
    }
    skipped.erase("import stub"); for (auto& s : skipped) Say(title + ": " + std::to_string(s.second) + " object(s) not usable: " + s.first);
    std::set<uint32_t> have, located;
    if (!fns.empty()) {
        fns = Unique(fns); Result r = MatchAll(img, fns); Say(title + ": " + N(r.ok.size()) + " of " + N(fns.size()) + " functions in the built files are identical");
        for (auto& f : r.ok) { out.push_back({ f, "", "as built", true, (uint32_t)f->at }); have.insert((uint32_t)f->at); }
        for (auto& x : r.near) if (!have.count(x.first)) { out.push_back({ x.second, "", "as built", false, x.first }); located.insert(x.first); }
    }
    auto finish = [&] { for (auto& h : out) rows.push_back(MakeRow(img.base + h.at, lib.lib, "", *h.f, h.t, h.fl, h.exact, true)); return true; };
    if (src.empty()) return finish();
    if (ts.empty()) { Say(title + ": no compiler of this module is installed, so its source was not tried"); return finish(); }
    Source s; s.root = path; auto arr = [](const std::vector<std::string>& v) { rmjson::Array a; for (auto& x : v) a.push_back(rmjson::Value(x)); return rmjson::Value(a); };
    auto inc = IncludeDirs(path, src, hdr); s.rec.v = rmjson::Value(rmjson::Object{ { "name", rmjson::Value("user") }, { "includes", arr(inc) }, { "defines", arr({ "NDEBUG", "WIN32", "_WIN32", "_WIN64", "_CRT_SECURE_NO_WARNINGS" }) }, { "cflags", arr({ "/GF", "/Gy", "/EHsc", "/W0" }) } });
    std::string cache = Join(CacheRoot(), "match/user-" + rm_sha256_hex(path.data(), path.size()).substr(0, 12));
    Say(title + ": include folders: " + JoinList(inc, ", ", 6) + (inc.size() > 6 ? " and " + N(inc.size() - 6) + " more" : ""));
    std::vector<std::string> sample; for (size_t i = 0, step = std::max<size_t>(1, src.size() / 60); i < src.size(); i += step) sample.push_back(src[i]);
    bool own = !SplitFlags(lib.flags).empty(), any = false; Score best(0, "", ""); size_t compiled = 0;
    for (auto& t : ts) { auto fl = own ? std::vector<std::string>{ lib.flags } : kUserFlags;
        for (size_t k = 0; k < fl.size(); ++k) {
            size_t failed; auto g = Build(s, sample, Join(cache, "try-" + t + "-" + N(k)), t, fl[k], jobs, tools, failed); compiled = std::max(compiled, sample.size() - failed); Result r = MatchAll(img, g); size_t n = Bytes(r.ok, 64);
            Say(title + ": cl " + t + " " + fl[k] + ": " + N(r.ok.size()) + " of " + N(g.size()) + " sample functions identical, " + N(sample.size() - failed) + " of " + N(sample.size()) + " files compile");
            if (!any || n > std::get<0>(best)) best = Score(n, t, fl[k]);
            any = true; if (g.empty()) break;                     // nothing compiles with this toolset: other optimisation flags will not change that
        } }
    if (!compiled) {
        Compiled c = CompileAll(s.rec, path, { sample.begin(), sample.begin() + (long)std::min<size_t>(3, sample.size()) }, Join(cache, "why"), ts[0], "O2", {}, 1, {}, tools, true);
        Say(title + ": none of the sample files compile. The first errors:"); for (size_t i = 0; i < c.errors.size() && i < 3; ++i) Say("  " + c.errors[i].substr(0, 300));
        Say(title + ": give the missing /I and /D flags for this library"); return finish();
    }
    if (!std::get<0>(best)) { Say(title + ": nothing identical: another version of the library, or other flags"); return finish(); }
    std::string t = std::get<1>(best), fl = std::get<2>(best); Say(title + ": building all " + N(src.size()) + " files with cl " + t + " " + fl);
    size_t failed; auto g = Build(s, src, Join(cache, "full-" + t), t, fl, jobs, tools, failed); Result r = MatchAll(img, g);
    Say(title + ": " + N(r.ok.size()) + " of " + N(g.size()) + " functions identical (" + N(Bytes(r.ok)) + " bytes)" + NotCompiled(failed));
    for (auto& f : r.ok) if (have.insert((uint32_t)f->at).second) out.push_back({ f, t, fl, true, (uint32_t)f->at });
    out.erase(std::remove_if(out.begin(), out.end(), [&](const Hit& h) { return !h.exact && have.count(h.at); }), out.end());
    for (auto& x : r.near) if (!have.count(x.first) && !located.count(x.first)) out.push_back({ x.second, t, fl, false, x.first });
    return finish();
}

const char* kUsage =
    "usage: reverseme sdk match <image> --list [--json]\n"
    "       reverseme sdk match <image> --tree <emit folder> [-j 8] [--only RECIPE] [--skip LIBRARY] [--no-public]\n"
    "                           [--own NAME=PATH [--flags NAME=\"/O2 /GS- /DX\"]]\n";

} // namespace

namespace sdkverb {

int CmdLibMatch(int argc, char** argv) {
    std::string image, tree, only; bool list = false, json = false, noPublic = false; int jobs = 8; std::vector<Own> own; std::map<std::string, std::string> flags; std::set<std::string> skip;
    auto usage = [](const std::string& m) { std::cerr << "[ERROR] sdk match: " << m << "\n" << kUsage; return 1; };
    for (int i = 3; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--list") { list = true; continue; } if (a == "--json") { json = true; continue; } if (a == "--no-public") { noPublic = true; continue; }
        if (a.empty() || a[0] != '-') { if (!image.empty()) return usage("one image at a time"); image = a; continue; }
        if (a != "--tree" && a != "-j" && a != "--jobs" && a != "--only" && a != "--own" && a != "--flags" && a != "--skip") return usage("unknown option " + a);
        if (i + 1 >= argc) return usage(a + " needs a value");
        std::string v = argv[++i];
        if (a == "--tree") tree = v; else if (a == "--only") only = v; else if (a == "--skip") skip.insert(Lower(v));
        else if (a == "-j" || a == "--jobs") { jobs = atoi(v.c_str()); if (jobs < 1) return usage("-j wants a number, got " + v); }
        else { size_t eq = v.find('='); if (eq == std::string::npos) return usage(a + " wants NAME=..., got " + v); if (a == "--own") own.push_back({ v.substr(0, eq), v.substr(eq + 1), "" }); else flags[v.substr(0, eq)] = v.substr(eq + 1); }
    }
    if (image.empty()) return usage("which image?");
    if (!list && !json && tree.empty()) return usage("--tree is needed (the folder `emit` wrote)");
    for (auto& o : own) { o.flags = flags[o.lib]; skip.insert(Lower(o.lib)); }   // (the user's copy instead)
    auto t0 = std::chrono::steady_clock::now();
    try {
        Image img; std::string err; bool usable = img.Load(image, err);   // (libraries are recognised in any file; matching needs x64 code)
        if (img.d.empty() || (!usable && !list && !json)) { std::cerr << "[ERROR] sdk match: " << (err.empty() ? image + " is empty" : err) << "\n"; return 2; }
        std::string tools = ToolsDir(argc > 0 ? argv[0] : nullptr); if (tools.empty()) { std::cerr << "[ERROR] sdk match: tools/sdk/recipes not found next to the executable\n"; return 2; }
        std::vector<Lib> every = Recipes(tools), libs = Detect(img.d, every); NameThem(libs, every);
        if (!only.empty()) libs.erase(std::remove_if(libs.begin(), libs.end(), [&](const Lib& l) { return l.rec.name() != only; }), libs.end());
        if (json) {
            std::string j = "["; for (auto& l : libs) j += (j.size() > 1 ? ", " : "") + std::string("{\"lib\": ") + JStr(l.shown) + ", \"title\": " + JStr(l.title()) + ", \"version\": " + JStr(l.version) + ", \"covers\": " + JStr(l.rec.v["covers"].str()) + "}";
            std::cout << j << "]\n"; return 0;
        }
        std::vector<std::string> names; for (auto& l : libs) names.push_back(l.title() + " " + (l.version.empty() ? "(release to be found)" : l.version));
        Say("libraries with public source: " + (names.empty() ? "none recognised" : JoinList(names, ", ")));
        if (list) return 0;
        if (noPublic) libs.clear();
        libs.erase(std::remove_if(libs.begin(), libs.end(), [&](const Lib& l) { return skip.count(Lower(l.title())) || skip.count(Lower(l.shown)); }), libs.end());
        if (libs.empty() && own.empty()) return 0;

        std::set<uint32_t> starts; { std::ifstream f(Join(tree, "manifest.jsonl")); if (!f) { std::cerr << "[ERROR] sdk match: no manifest.jsonl in " << tree << " (is it a folder `emit` wrote?)\n"; return 2; }
            std::string l; while (std::getline(f, l)) { rmjson::Value v; std::string e; if (rmjson::Parse(l, v, e)) starts.insert((uint32_t)strtoul(v["rva"].str().c_str(), nullptr, 16)); } }
        img.SetStarts(starts);
        for (const char* p : { "build/rows.json", "rows.json" }) if (IsFile(Join(tree, p))) {
            rmjson::Value v; std::string e; if (!rmjson::Parse(ReadText(Join(tree, p)), v, e)) Die(Join(tree, p) + " is not valid JSON (" + e + ")");
            for (auto& r : v.a) { uint64_t va = r["va"].isStr() ? strtoull(r["va"].str().c_str(), nullptr, 10) : (uint64_t)r["va"].num(); img.sizes[(uint32_t)(va - img.base)] = (uint32_t)r["orig"].num(); }
            break; }
        std::vector<std::string> ts = Toolsets(Compilers(img.d));
        if (ts.empty() && !libs.empty() && own.empty()) { std::cerr << "[ERROR] sdk match: none of the compilers this module was built with is installed\n"; return 1; }
        std::vector<Row> found; std::set<std::string> looked;
        for (auto& o : own) if (UserLibrary(o, img, ts, jobs, tools, found)) looked.insert(Lower(o.lib));
        if (!ts.empty()) for (auto& l : libs) {
            try { auto r = PublicLibrary(l, img, ts, jobs, tools); found.insert(found.end(), r.begin(), r.end()); looked.insert(Lower(l.title())); }
            catch (const Fail& e) { Say(l.title() + ": " + e.msg); }   // (one that cannot be had does not stop the others)
        }
        // one entry per function, an exact one first; libraries this run did not look at keep what an earlier run found
        std::string dir = Join(tree, "library"), p = Join(dir, "matches.jsonl"); std::error_code ec; fs::create_directories(dir, ec);
        { std::ifstream f(p); std::string l; while (std::getline(f, l)) { rmjson::Value v; std::string e; if (rmjson::Parse(l, v, e) && !looked.count(Lower(v["lib"].str()))) found.push_back({ strtoull(v["va"].str().c_str(), nullptr, 16), v["exact"].boolean(), v["lib"].str(), l }); } }
        std::stable_sort(found.begin(), found.end(), [](const Row& a, const Row& b) { return a.va != b.va ? a.va < b.va : a.exact > b.exact; });
        std::string text; uint64_t last = 0; size_t exact = 0; for (auto& r : found) if (r.va != last) { last = r.va; exact += r.exact; text += r.json + "\n"; }
        WriteText(p + ".tmp", text); (fs::rename)(p + ".tmp", p, ec);   /* parens: the Windows shim defines a rename(a, b) macro */ if (ec) Die("cannot write " + p + ": " + ec.message());
        Say("done: " + N(exact) + " functions in " + p + " (" + N((size_t)std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count()) + "s)"); return 0;
    } catch (const Fail& f) { std::cerr << "[ERROR] sdk match: " << f.msg << "\n"; return 1; }
    catch (const std::exception& e) { std::cerr << "[ERROR] sdk match: " << e.what() << "\n"; return 1; }
}

} // namespace sdkverb
