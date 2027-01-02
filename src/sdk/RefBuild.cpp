// sdk/RefBuild.cpp -- `sdk refbuild <lib> ...`: build a REFERENCE image of a public-source library with function
// names and boundaries. Fetch the source
// archive (cached, sha256-checked), extract it, run the recipe's prep steps, compile with clang-cl or MSVC
// (tools/msvc/cl_wine.sh) in parallel batches, link with lld-link, and turn the lld map into ref.json /
// ref.names.tsv / ref.meta (read back by sdk/RefLoad.h). Recipes: tools/sdk/recipes/*.json (docs/release/SDK.md).
#include "sdk/RefBuildCmd.h"
#include "sdk/RefBuildInt.h"
#include "sha256.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <thread>
#ifdef _WIN32
  #include "compat/win/rm_win_extra.h"
#else
  #include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace refbuild {

[[noreturn]] void Die(const std::string& m) { throw Fail{ m }; }
void Log(const std::string& m) { std::cerr << "[refbuild] " << m << "\n"; }

std::string Home() {
    if (const char* h = getenv("HOME")) return h;
#ifdef _WIN32
    if (const char* h = getenv("USERPROFILE")) return h;
#endif
    return ".";
}
std::string CacheRoot() { const char* e = getenv("RM_SDKNAMES_CACHE"); return e && *e ? e : Home() + "/.cache/reverseme-sdknames"; }
std::string MsvcRoot() { const char* e = getenv("RM_MSVC_DIR"); return e && *e ? e : Home() + "/tools/msvc"; }
std::string Abs(const std::string& p) { std::error_code ec; return fs::absolute(p, ec).lexically_normal().generic_string(); }
std::string StripSlash(std::string s) { while (s.size() > 1 && s.back() == '/') s.pop_back(); return s; }
std::string Join(const std::string& a, const std::string& b) { return (fs::path(a) / b).generic_string(); }
// os.path.relpath(p, start) (both made absolute, lexically)
std::string RelPath(const std::string& p, const std::string& start) {
    std::string r = fs::path(StripSlash(Abs(p))).lexically_relative(StripSlash(Abs(start))).generic_string();
    return r.empty() ? "." : StripSlash(r);
}
bool IsFile(const std::string& p) { std::error_code ec; return fs::is_regular_file(p, ec); }
std::string ReadText(const std::string& p) { std::ifstream f(p, std::ios::binary); std::stringstream s; s << f.rdbuf(); return s.str(); }
void WriteText(const std::string& p, const std::string& t) {
    std::ofstream o(p, std::ios::binary | std::ios::trunc); o << t; if (!o) Die("refbuild: cannot write " + p);
}
std::string Basename(const std::string& p) { size_t s = p.find_last_of('/'); return s == std::string::npos ? p : p.substr(s + 1); }

// tools/ next to the binary (the dir holding sdk/recipes). Recipes start compilers and scripts, so the folder is the one
// REVERSEME_TOOLS names or one above this program -- never the current folder, REVERSEME_ROOT or argv[0] (a bare name there
// would be taken as a file of the current folder).
std::string ToolsDir(const char*) {
    std::vector<fs::path> roots; std::error_code ec;
    if (const char* e = getenv("REVERSEME_TOOLS"); e && *e) roots.push_back(e);
    std::vector<fs::path> exes;
#ifdef _WIN32
    exes.push_back(fs::path(rmwin::ExePath()).parent_path());
#else
    { fs::path self = fs::read_symlink("/proc/self/exe", ec); if (!ec) exes.push_back(self.parent_path()); }
#endif
    for (auto exe : exes) for (int up = 0; up < 4; ++up) { roots.push_back(exe / "tools"); exe = exe.parent_path(); }
    for (auto& r : roots) if (fs::is_directory(r / "sdk" / "recipes", ec)) return r.generic_string();
    return "";
}

// --- the recipe ------------------------------------------------------------------------------------

// The first key of the top-level "versions" object, in file order (rmjson objects are sorted maps; the
// Python original's default version is the recipe's first one).
std::string FirstVersionKey(const std::string& t) {
    int depth = 0; size_t i = 0; bool wantColon = false, wantObj = false, wantKey = false;
    auto str = [&](size_t& k) { std::string s; ++k; while (k < t.size() && t[k] != '"') { if (t[k] == '\\') ++k; if (k < t.size()) s += t[k]; ++k; } ++k; return s; };
    while (i < t.size()) {
        char c = t[i];
        if (c == '"') {
            std::string s = str(i);
            if (wantKey && depth == 2) return s;
            if (depth == 1 && s == "versions") wantColon = true;
            continue;
        }
        if (c == ':' && wantColon) { wantColon = false; wantObj = true; ++i; continue; }
        if (c == '{' || c == '[') { ++depth; if (wantObj && c == '{' && depth == 2) wantKey = true; wantObj = false; ++i; continue; }
        if (c == '}' || c == ']') { --depth; ++i; continue; }
        if (!isspace((unsigned char)c)) { wantColon = wantObj = false; if (c != ',') {} }
        ++i;
    }
    return "";
}

Recipe LoadRecipe(const std::string& tools, const std::string& lib, const std::string& path) {
    std::vector<std::string> cand;
    if (!path.empty()) cand.push_back(path);
    else { if (!tools.empty()) cand.push_back(tools + "/sdk/recipes/" + lib + ".json"); if (lib.find_first_of("/\\") != std::string::npos || lib.ends_with(".json")) cand.push_back(lib); }   // (a bare library name is never a file of the current folder)
    for (auto& c : cand) {
        if (c.empty() || !IsFile(c)) continue;
        Recipe r; std::string err, text = ReadText(c);
        if (!rmjson::Parse(text, r.v, err) || !r.v.isObj()) Die("refbuild: recipe " + c + " is not valid JSON (" + err + ")");
        r.path = c; r.firstVersion = FirstVersionKey(text);
        return r;
    }
    Die("refbuild: no recipe '" + lib + "' (tools/sdk/recipes/*.json, or --recipe FILE)");
}
std::vector<std::string> StrList(const rmjson::Value& v) { std::vector<std::string> o; for (auto& x : v.a) o.push_back(x.str()); return o; }
std::vector<std::string> StrList(const rmjson::Value& obj, const char* key, std::vector<std::string> d) { return obj.has(key) ? StrList(obj[key]) : d; }
std::string SortedKeys(const rmjson::Value& o) { std::string s; for (auto& kv : o.o) s += (s.empty() ? "" : ", ") + kv.first; return s; }

std::string FetchSource(const Recipe& rec, const std::string& ver, const std::string& srcOverride) {
    if (!srcOverride.empty()) return Abs(srcOverride);
    const rmjson::Value& v = rec.v["versions"][ver];
    if (!v.isObj()) Die("refbuild: " + rec.name() + " has no version '" + ver + "' in its recipe (have: " + SortedKeys(rec.v["versions"]) + "); use --src DIR for your own source");
    std::string root = Join(CacheRoot(), "src/" + rec.name() + "-" + ver);
    if (IsFile(root + "/.extracted")) return root;
    std::string url = v["url"].str(), file = v["file"].str();
    if (file.empty()) { file = url.substr(0, url.find('?')); file = Basename(file); }
    std::string arc = Join(CacheRoot(), "dl/" + file);
    if (!IsFile(arc)) {
        std::cerr << "[refbuild] fetching " << url << "\n";
        std::string err; bool got = refbuild::Download(url, arc, err);
        for (auto& u : StrList(v["or"])) { if (got) break; std::string e; got = refbuild::Download(u, arc, e); }   // (projects change how they name their tags)
        if (!got) Die("refbuild: cannot fetch " + url + " (" + err + "); download it yourself and pass --src DIR");
    }
    std::string want = v["sha256"].str();
    if (!want.empty()) { std::string got = rm_sha256_hex_file(arc.c_str()); if (got != want) Die("refbuild: sha256 mismatch for " + arc + " (got " + got + ")"); }
    std::error_code ec; fs::create_directories(root, ec);
    int strip = v.has("strip") ? (v["strip"].isNum() ? (int)v["strip"].num() : atoi(v["strip"].str().c_str())) : 1;
    std::string err; bool ok;
    if (arc.size() >= 4 && arc.compare(arc.size() - 4, 4, ".zip") == 0) ok = refbuild::ExtractZip(arc, root, err);
    else ok = refbuild::ExtractTar(arc, root, strip, err);
    if (!ok) Die("refbuild: cannot extract " + arc + ": " + err);
    WriteText(root + "/.extracted", ver);
    return root;
}

std::string Replace(std::string s, const std::string& a, const std::string& b) {
    for (size_t p = 0; (p = s.find(a, p)) != std::string::npos; p += b.size()) s.replace(p, a.size(), b);
    return s;
}

std::string PyListRepr(const std::vector<std::string>& v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); ++i) { if (i) s += ", "; s += "'"; for (char c : v[i]) { if (c == '\\' || c == '\'') s += '\\'; s += c; } s += "'"; }
    return s + "]";
}

void RunPrep(const Recipe& rec, const std::string& ver, const std::string& root, bool marker) {
    std::string mark = root + "/.prepped";
    if (marker && IsFile(mark)) return;
    for (auto& st : rec.v["prep"].a) {
        if (st.has("versions")) { auto vs = StrList(st["versions"]); if (!vs.empty() && std::find(vs.begin(), vs.end(), ver) == vs.end()) continue; }
        if (st.has("if_file") && !IsFile(Join(root, st["if_file"].str()))) continue;            // (a file that moved between releases)
        if (st.has("unless_file") && IsFile(Join(root, st["unless_file"].str()))) continue;     // (a second way, for releases the first does not suit)
        std::string op = st["op"].str();
        if (op == "write") {
            std::string p = Join(root, st["path"].str()); std::error_code ec; fs::create_directories(fs::path(p).parent_path(), ec);
            WriteText(p, Replace(st["content"].str(), "{version}", ver));
        } else if (op == "copy") {
            if (st["ignore_fail"].boolean() && !IsFile(Join(root, st["from"].str()))) continue;  // (older releases lack it)
            std::error_code ec; fs::copy_file(Join(root, st["from"].str()), Join(root, st["to"].str()), fs::copy_options::overwrite_existing, ec);
            if (ec) Die("refbuild: prep copy " + st["from"].str() + " -> " + st["to"].str() + " failed: " + ec.message());
        } else if (op == "run") {
            std::vector<std::pair<std::string, std::string>> env; for (auto& kv : st["env"].o) env.push_back({ kv.first, kv.second.str() });
            auto argv = StrList(st["argv"]); std::string out, err;
            int rc = refbuild::RunCapture(argv, root, env, out, err);
            if (rc == -1) Die("its source needs `" + (argv.empty() ? "" : argv[0]) + "` to be prepared, which could not be started (" + err + ")");
            if (st.has("stdout_to")) WriteText(Join(root, st["stdout_to"].str()), out);
            if (rc && !st["ignore_fail"].boolean()) Die("refbuild: prep step failed: " + PyListRepr(argv) + "\n" + (err.size() > 800 ? err.substr(err.size() - 800) : err));
        } else Die("refbuild: unknown prep op " + op);
    }
    if (marker) WriteText(mark, "ok");
}

// --- compile / link --------------------------------------------------------------------------------

std::vector<std::string> ResolveSources(const Recipe& rec, const std::string& root) {
    std::vector<std::string> names;
    if (rec.v.has("sources_file")) {
        std::string p = Join(root, rec.v["sources_file"].str());
        if (IsFile(p)) { std::istringstream in(ReadText(p)); std::string l;
            while (std::getline(in, l)) { size_t a = l.find_first_not_of(" \t\r\n\v\f"), b = l.find_last_not_of(" \t\r\n\v\f"); if (a != std::string::npos) names.push_back(l.substr(a, b - a + 1)); } }
    }
    for (auto& pat : StrList(rec.v["sources"])) for (auto& h : refbuild::Glob(root, pat)) names.push_back(h);
    std::vector<std::string> out; std::set<std::string> seen;
    auto ends = [](const std::string& s, const char* x) { size_t n = strlen(x); return s.size() >= n && s.compare(s.size() - n, n, x) == 0; };
    for (auto n : names) {
        std::replace(n.begin(), n.end(), '\\', '/');
        if (seen.count(n) || !(ends(n, ".c") || ends(n, ".cc") || ends(n, ".cpp"))) continue;
        if (!IsFile(Join(root, n))) continue;
        seen.insert(n); out.push_back(n);
    }
    for (auto& ex : StrList(rec.v["exclude"])) out.erase(std::remove_if(out.begin(), out.end(), [&](const std::string& n) { return refbuild::FnMatch(ex, n); }), out.end());
    return out;
}

std::vector<std::string> ClCommand(const std::string& toolset, const std::string& tools) {
    if (toolset == "clang") {
        std::string T = MsvcRoot();
        std::vector<std::string> c = { "clang-cl", "--target=x86_64-pc-windows-msvc", "-fms-compatibility-version=19.29", "-Wno-everything", "-fuse-ld=lld" };
        for (auto& i : { T + "/14.29/include", T + "/sdk/Include/ucrt", T + "/sdk/Include/um", T + "/sdk/Include/shared" }) c.push_back("/imsvc" + i);
        return c;
    }
#ifdef _WIN32
    (void)tools;                                                  // the toolset's own cl, else the one of the developer prompt this runs in
    std::string own = MsvcRoot() + "/" + toolset + "/bin/x64/cl.exe";
    return { IsFile(own) ? own : "cl.exe" };
#else
    std::string sh = tools.empty() ? "" : tools + "/msvc/cl_wine.sh";
    if (sh.empty() || !IsFile(sh)) Die("refbuild: tools/msvc/cl_wine.sh not found (needed for --toolset " + toolset + "; or use --toolset clang)");
    return { "bash", sh };
#endif
}

Compiled CompileAll(const Recipe& rec, const std::string& root, const std::vector<std::string>& srcs, const std::string& outdir,
                    const std::string& toolset, const std::string& opt, const std::vector<std::string>& extra, int jobs,
                    const Deps& deps, const std::string& tools, bool quiet) {
    std::string objdir = Join(outdir, "obj"); std::error_code ec; fs::create_directories(objdir, ec);
    std::vector<std::string> flags = { "/nologo", "/c", "/" + opt };
    for (auto& f : StrList(rec.v["cflags"])) flags.push_back(f);
    for (auto& f : extra) flags.push_back(f);
    for (auto& i : StrList(rec.v, "includes", { "." })) flags.push_back("/I" + RelPath(Join(root, i), root));
    for (auto& d : deps) for (auto& i : d.second) flags.push_back("/I" + RelPath(Join(d.first, i), root));
    for (auto& d : StrList(rec.v["defines"])) flags.push_back("/D" + d);
    std::vector<std::pair<std::string, std::vector<std::string>>> bydir;           // insertion order, like the dict
    for (auto& s : srcs) {
        size_t sl = s.find_last_of('/'); std::string d = sl == std::string::npos ? "" : s.substr(0, sl);
        auto it = std::find_if(bydir.begin(), bydir.end(), [&](auto& x) { return x.first == d; });
        if (it == bydir.end()) bydir.push_back({ d, { s } }); else it->second.push_back(s);
    }
    struct Job { std::string od; std::vector<std::string> fs; int rc = 0; std::string out; };
    std::vector<Job> jl;
    for (auto& b : bydir) {
        std::string dn = b.first; std::replace(dn.begin(), dn.end(), '/', '_');
        std::string od = Join(objdir, dn.empty() ? "_" : dn); fs::create_directories(od, ec);
        for (size_t i = 0; i < b.second.size(); i += 16) jl.push_back({ od, std::vector<std::string>(b.second.begin() + (long)i, b.second.begin() + (long)std::min(i + 16, b.second.size())) });
    }
    std::vector<std::string> cl = ClCommand(toolset, tools);
    std::vector<std::pair<std::string, std::string>> env;
    if (toolset != "clang") env = { { "RM_MSVC_VER", toolset }, { "RM_MSVC_DIR", MsvcRoot() } };
#ifdef _WIN32
    const bool backslash = true;
    if (toolset != "clang" && IsFile(MsvcRoot() + "/" + toolset + "/bin/x64/cl.exe")) {
        std::string T = MsvcRoot();
        env.push_back({ "INCLUDE", T + "/" + toolset + "/include;" + T + "/sdk/Include/ucrt;" + T + "/sdk/Include/um;" + T + "/sdk/Include/shared" });
    }
#else
    const bool backslash = toolset != "clang";
#endif
    std::atomic<size_t> next{ 0 };
    auto worker = [&] {
        for (size_t k; (k = next++) < jl.size();) {
            Job& j = jl[k];
            std::vector<std::string> cmd = cl; cmd.insert(cmd.end(), flags.begin(), flags.end());
            cmd.push_back("/Fo" + RelPath(j.od, root) + "/");
            // cl under wine wants '\\'; clang-cl on a POSIX host does not resolve 'dir\\file.c' (the Python original passed
            // backslashes there too, so every source in a subdirectory -- sqlite, curl, lua -- failed to compile)
            for (auto f : j.fs) { if (backslash) std::replace(f.begin(), f.end(), '/', '\\'); cmd.push_back(f); }
            std::string o, e; j.rc = refbuild::RunCapture(cmd, root, env, o, e); j.out = o + e;
        }
    };
    std::vector<std::thread> th; for (int i = 0; i < std::max(1, jobs); ++i) th.emplace_back(worker);
    for (auto& t : th) t.join();
    Compiled c;
    for (auto& j : jl) {
        for (auto& f : j.fs) {
            std::string b = Basename(f); size_t dot = b.find_last_of('.'); if (dot != std::string::npos && dot) b.resize(dot);
            std::string o = Join(j.od, b + ".obj");
            if (IsFile(o)) c.objs[f] = o; else c.failed.push_back(f);
        }
        if (j.rc) {
            std::vector<std::string> tail; std::istringstream in(j.out); std::string l;
            while (std::getline(in, l) && tail.size() < 4) { if (!l.empty() && l.back() == '\r') l.pop_back(); std::string lo = l; for (auto& ch : lo) ch = (char)tolower((unsigned char)ch); if (lo.find("error") != std::string::npos) tail.push_back(l); }
            std::string fl; for (size_t i = 0; i < j.fs.size() && i < 3; ++i) fl += (i ? "," : "") + j.fs[i];
            std::string t; for (size_t i = 0; i < tail.size(); ++i) t += (i ? " | " : "") + tail[i];
            c.errors.push_back("compile errors in " + fl + ": " + t);
            if (!quiet) Log(c.errors.back());
        }
    }
    return c;
}

// lld-link is case sensitive and the MSVC / SDK trees are not: a cache of lowercase symlinks.
std::vector<std::string> LibPaths(const std::string& toolset) {
    std::string ver = toolset == "clang" ? "14.29" : toolset, T = MsvcRoot();
    std::vector<std::string> src = { T + "/" + ver + "/lib/x64", T + "/sdk/Lib/ucrt/x64", T + "/sdk/Lib/um/x64" };
#ifdef _WIN32
    return src;                                                   // case-insensitive file system
#else
    std::string dst = Join(CacheRoot(), "lib/" + ver); std::error_code ec;
    if (fs::is_directory(dst, ec) && !fs::is_empty(dst, ec)) return { dst };
    fs::create_directories(dst, ec);
    for (auto& d : src) {
        std::vector<std::string> fsn; for (fs::directory_iterator it(d, ec), end; !ec && it != end; it.increment(ec)) { std::string n = it->path().filename().string(); if (n[0] != '.') fsn.push_back(n); }
        std::sort(fsn.begin(), fsn.end());
        for (auto& n : fsn) {
            std::string b = n; for (auto& ch : b) ch = (char)tolower((unsigned char)ch);
            fs::path l = fs::path(dst) / b;
            if (!fs::exists(fs::symlink_status(l, ec))) fs::create_symlink(Join(d, n), l, ec);
        }
    }
    return { dst };
#endif
}

void Link(const std::vector<std::string>& objs, const std::string& outdir, const std::string& toolset, const std::vector<std::string>& libs,
          const std::vector<std::string>& extra, std::string& img, std::string& mp) {
    img = Join(outdir, "ref.dll"); mp = Join(outdir, "ref.lldmap");
    std::vector<std::string> cmd = { "lld-link", "/dll", "/noentry", "/nologo", "/opt:noref", "/opt:noicf", "/nodefaultlib", "/force:unresolved", "/brepro",
                                     "/base:0x180000000", "/out:" + img, "/lldmap:" + mp };
    for (auto& l : LibPaths(toolset)) cmd.push_back("/libpath:" + l);
    cmd.insert(cmd.end(), extra.begin(), extra.end()); cmd.insert(cmd.end(), objs.begin(), objs.end()); cmd.insert(cmd.end(), libs.begin(), libs.end());
    std::string o, e; refbuild::RunCapture(cmd, "", {}, o, e);
    if (!IsFile(img)) Die("refbuild: link failed:\n" + (e.size() > 1500 ? e.substr(e.size() - 1500) : e));
    std::set<std::string> undef; const std::string key = "undefined symbol: ";
    for (size_t p = 0; (p = e.find(key, p)) != std::string::npos;) {
        p += key.size(); size_t q = p; while (q < e.size() && !isspace((unsigned char)e[q])) ++q;
        if (q > p) undef.insert(e.substr(p, q - p)); p = q;
    }
    Log("linked " + img + " (" + std::to_string(undef.size()) + " unresolved symbols tolerated)");
}

// --- the lld map -> the name table ----------------------------------------------------------------

// errors="replace": invalid UTF-8 -> U+FFFD (so ref.json / ref.names.tsv always hold valid UTF-8)
std::string FixUtf8(const std::string& s) {
    std::string o; size_t i = 0; const unsigned char* u = (const unsigned char*)s.data();
    while (i < s.size()) {
        unsigned c = u[i]; int n = c < 0x80 ? 1 : (c >= 0xC2 && c < 0xE0) ? 2 : (c >= 0xE0 && c < 0xF0) ? 3 : (c >= 0xF0 && c < 0xF5) ? 4 : 0;
        bool ok = n > 0 && i + n <= s.size();
        for (int k = 1; ok && k < n; ++k) ok = (u[i + k] & 0xC0) == 0x80;
        if (ok && n == 3) { unsigned c1 = u[i + 1]; ok = !(c == 0xE0 && c1 < 0xA0) && !(c == 0xED && c1 >= 0xA0); }
        if (ok && n == 4) { unsigned c1 = u[i + 1]; ok = !(c == 0xF0 && c1 < 0x90) && !(c == 0xF4 && c1 >= 0x90); }
        if (ok) { o.append(s, i, (size_t)n); i += (size_t)n; } else { o += "\xEF\xBF\xBD"; ++i; }
    }
    return o;
}
bool IsHex8(const std::string& s, size_t at) { if (s.size() < at + 8) return false; for (size_t i = at; i < at + 8; ++i) if (!(isdigit((unsigned char)s[i]) || (s[i] >= 'a' && s[i] <= 'f'))) return false; return true; }
bool PyWs(unsigned char c) { return c == ' ' || (c >= 0x09 && c <= 0x0d) || (c >= 0x1c && c <= 0x1f); }
// ^([0-9a-f]{8}) ([0-9a-f]{8}) +(\d+) +(\S.*)$
bool MapLine(const std::string& l) {
    if (!IsHex8(l, 0) || l[8] != ' ' || !IsHex8(l, 9)) return false;
    size_t p = 17, q = p; while (q < l.size() && l[q] == ' ') ++q; if (q == p) return false;
    p = q; while (q < l.size() && isdigit((unsigned char)l[q])) ++q; if (q == p) return false;
    p = q; while (q < l.size() && l[q] == ' ') ++q; if (q == p) return false;
    return q < l.size() && !PyWs((unsigned char)l[q]) && l.find('\n', q) == std::string::npos;
}

struct Sym { uint32_t rva; std::string name, obj; uint64_t end; };
std::vector<Sym> ParseMap(const std::string& path) {
    std::vector<Sym> out; std::string sec, obj; uint64_t secEnd = 0;
    std::istringstream in(ReadText(path)); std::string ln;
    while (std::getline(in, ln)) {
        if (!ln.empty() && ln.back() == '\r') ln.pop_back();
        ln = FixUtf8(ln);
        if (ln.size() + 1 < 26 || !MapLine(ln)) continue;
        std::string t = ln.substr(24); size_t lead = 0; while (lead < t.size() && PyWs((unsigned char)t[lead])) ++lead;
        size_t col = 24 + lead; size_t e = t.size(); while (e > lead && PyWs((unsigned char)t[e - 1])) --e;
        std::string txt = t.substr(lead, e - lead);
        if (col == 24) sec = txt;
        else if (col == 32) {
            obj = txt;                                                      // ^(.+?):\(\S+\)$
            if (txt.size() >= 4 && txt.back() == ')')
                for (size_t i = 1; i + 3 < txt.size(); ++i) {
                    if (txt[i] != ':' || txt[i + 1] != '(') continue;
                    bool ok = true; for (size_t k = i + 2; k + 1 < txt.size(); ++k) if (PyWs((unsigned char)txt[k])) { ok = false; break; }
                    if (ok) { obj = txt.substr(0, i); break; }
                }
            secEnd = strtoull(ln.substr(0, 8).c_str(), nullptr, 16) + strtoull(ln.substr(9, 8).c_str(), nullptr, 16);
        } else if (sec == ".text") out.push_back({ (uint32_t)strtoul(ln.substr(0, 8).c_str(), nullptr, 16), txt, obj, secEnd });
    }
    return out;
}

struct Fn { uint32_t rva; uint64_t size; std::string name, obj, origin; size_t order; };
std::vector<Fn> BuildTable(const std::string& mp) {
    std::map<uint32_t, Sym> syms;
    for (auto& s : ParseMap(mp)) { if (s.name.find('$') != std::string::npos || s.name[0] == '.') continue; syms.emplace(s.rva, s); }
    std::vector<Fn> res; size_t i = 0;
    for (auto it = syms.begin(); it != syms.end(); ++it, ++i) {
        auto nx = std::next(it); uint64_t e = it->second.end, nxt = nx == syms.end() ? e : nx->first;
        uint64_t lim = std::min(nxt, e); std::string o = it->second.obj; std::replace(o.begin(), o.end(), '\\', '/');
        res.push_back({ it->first, lim > it->first ? lim - it->first : 0, it->second.name, Basename(o), "", i });
    }
    return res;
}

// json.dump(..., indent=0) of the Python original, byte for byte (ensure_ascii)
std::string JStr(const std::string& s) {
    std::string o = "\""; const unsigned char* u = (const unsigned char*)s.data(); size_t i = 0;
    char b[16];
    while (i < s.size()) {
        unsigned c = u[i];
        if (c < 0x80) {
            if (c == '"') o += "\\\""; else if (c == '\\') o += "\\\\"; else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r";
            else if (c == '\t') o += "\\t"; else if (c == '\b') o += "\\b"; else if (c == '\f') o += "\\f";
            else if (c < 0x20) { snprintf(b, sizeof b, "\\u%04x", c); o += b; } else o += (char)c;
            ++i; continue;
        }
        int n = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : 2; uint32_t cp = c & (n == 4 ? 0x07 : n == 3 ? 0x0F : 0x1F);
        for (int k = 1; k < n && i + k < s.size(); ++k) cp = (cp << 6) | (u[i + k] & 0x3F);
        i += (size_t)n;
        if (cp >= 0x10000) { cp -= 0x10000; snprintf(b, sizeof b, "\\u%04x\\u%04x", 0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF)); }
        else snprintf(b, sizeof b, "\\u%04x", cp);
        o += b;
    }
    return o + "\"";
}
std::string JList(const std::vector<std::string>& v) {
    if (v.empty()) return "[]";
    std::string o = "[\n"; for (size_t i = 0; i < v.size(); ++i) o += (i ? ",\n" : "") + JStr(v[i]); return o + "\n]";
}

// random.Random(seed) of CPython: MT19937 seeded by init_by_array(abs(seed) in 32-bit words), random(), shuffle()
struct PyRandom {
    uint32_t mt[624]; int mti = 625;
    explicit PyRandom(long long seed) {
        unsigned long long a = seed < 0 ? 0ull - (unsigned long long)seed : (unsigned long long)seed;
        std::vector<uint32_t> key; if (!a) key.push_back(0); while (a) { key.push_back((uint32_t)a); a >>= 32; }
        Init(19650218u);
        size_t i = 1, j = 0, k = std::max<size_t>(624, key.size());
        for (; k; --k) {
            mt[i] = (mt[i] ^ ((mt[i - 1] ^ (mt[i - 1] >> 30)) * 1664525u)) + key[j] + (uint32_t)j;
            ++i; ++j; if (i >= 624) { mt[0] = mt[623]; i = 1; } if (j >= key.size()) j = 0;
        }
        for (k = 623; k; --k) {
            mt[i] = (mt[i] ^ ((mt[i - 1] ^ (mt[i - 1] >> 30)) * 1566083941u)) - (uint32_t)i;
            ++i; if (i >= 624) { mt[0] = mt[623]; i = 1; }
        }
        mt[0] = 0x80000000u;
    }
    void Init(uint32_t s) { mt[0] = s; for (mti = 1; mti < 624; ++mti) mt[mti] = 1812433253u * (mt[mti - 1] ^ (mt[mti - 1] >> 30)) + (uint32_t)mti; }
    uint32_t Next() {
        static const uint32_t mag[2] = { 0, 0x9908b0dfu };
        if (mti >= 624) {
            int kk = 0; uint32_t y;
            for (; kk < 624 - 397; ++kk) { y = (mt[kk] & 0x80000000u) | (mt[kk + 1] & 0x7fffffffu); mt[kk] = mt[kk + 397] ^ (y >> 1) ^ mag[y & 1]; }
            for (; kk < 623; ++kk) { y = (mt[kk] & 0x80000000u) | (mt[kk + 1] & 0x7fffffffu); mt[kk] = mt[kk + (397 - 624)] ^ (y >> 1) ^ mag[y & 1]; }
            y = (mt[623] & 0x80000000u) | (mt[0] & 0x7fffffffu); mt[623] = mt[396] ^ (y >> 1) ^ mag[y & 1];
            mti = 0;
        }
        uint32_t y = mt[mti++];
        y ^= y >> 11; y ^= (y << 7) & 0x9d2c5680u; y ^= (y << 15) & 0xefc60000u; y ^= y >> 18;
        return y;
    }
    double Random() { uint32_t a = Next() >> 5, b = Next() >> 6; return (a * 67108864.0 + b) * (1.0 / 9007199254740992.0); }
    uint32_t Below(uint32_t n) { int k = 0; while (k < 32 && (n >> k)) ++k; uint32_t r; do r = Next() >> (32 - k); while (r >= n); return r; }
    template <class T> void Shuffle(std::vector<T>& x) { for (size_t i = x.size(); i-- > 1;) std::swap(x[i], x[Below((uint32_t)i + 1)]); }
};

const char* kUsage =
    "usage: sdk refbuild [-h] [--version VERSION] [--toolset {14.16,14.29,clang}] [--opt OPT] [--ltcg] [--out OUT] [--src SRC]\n"
    "                    [--recipe RECIPE] [--flags FLAGS] [--order ORDER] [--subset SUBSET] [--jobs JOBS] [--list]\n"
    "                    lib\n";
const char* kHelp =
    "\nsdk refbuild: build a REFERENCE image of a public-source library, with function names and boundaries.\n\n"
    "positional arguments:\n"
    "  lib                   a recipe name (tools/sdk/recipes/<lib>.json) or a recipe file\n\n"
    "options:\n"
    "  -h, --help            show this help message and exit\n"
    "  --version, -v V       the recipe version to build (default: the recipe's first)\n"
    "  --toolset T           14.16 | 14.29 (MSVC under wine, tools/msvc/cl_wine.sh) | clang (clang-cl); default 14.29\n"
    "  --opt O               optimization flag without the slash (default O2)\n"
    "  --ltcg                compile /GL and link /ltcg\n"
    "  --out, -o DIR         output directory (default <cache>/refs/<lib>-<ver>-<toolset>-<opt>[-ltcg])\n"
    "  --src DIR             build this source tree instead of fetching the recipe's archive\n"
    "  --recipe FILE         a recipe JSON file (instead of tools/sdk/recipes/<lib>.json)\n"
    "  --flags FLAGS         extra compiler flags (quoted)\n"
    "  --order ORDER         object link order: recipe (default) | sorted | reverse | shuffle:SEED  (experiments: a target whose\n"
    "                        objects are linked in another order)\n"
    "  --subset P[:SEED]     keep only a fraction P of the translation units (experiments: a target that links a library partially)\n"
    "  --jobs, -j N          parallel compiler processes (default 3)\n"
    "  --list                list the recipe's versions and exit\n\n"
    "Result in DIR: ref.dll (linked reference image), ref.json (meta + every function: rva,size,name,obj,order,origin),\n"
    "ref.names.tsv (the same as a table), ref.meta. `reverseme sdk names M SDK --ref DIR` consumes it. docs/release/SDK.md\n"
    "(SDKNAMES) has the format. Cache: $RM_SDKNAMES_CACHE (default ~/.cache/reverseme-sdknames); MSVC tree: $RM_MSVC_DIR.\n";

static int Usage(const std::string& msg) { std::cerr << kUsage << "sdk refbuild: error: " << msg << "\n"; return 2; }

} // namespace

namespace sdkverb {

using namespace refbuild;

int CmdRefBuild(int argc, char** argv) {
    struct A { std::string lib, version, toolset = "14.29", opt = "O2", out, src, recipe, flags, order = "recipe", subset; bool ltcg = false, list = false; int jobs = 3; } a;
    if (argc < 4) { std::cout << kUsage << kHelp; return 0; }
    std::vector<std::string> pos;
    for (int i = 3; i < argc; ++i) {
        std::string s = argv[i], val; bool hasEq = false;
        if (s.size() > 2 && s[0] == '-' && s[1] == '-') { size_t eq = s.find('='); if (eq != std::string::npos) { val = s.substr(eq + 1); s = s.substr(0, eq); hasEq = true; } }
        else if (s.size() > 2 && s[0] == '-' && s[1] != '-' && strchr("voj", s[1])) { val = s.substr(2); s = s.substr(0, 2); hasEq = true; }
        auto take = [&](std::string& dst) -> bool { if (hasEq) { dst = val; return true; } if (i + 1 >= argc) return false; dst = argv[++i]; return true; };
        std::string* dst = nullptr;
        if (s == "-h" || s == "--help") { std::cout << kUsage << kHelp; return 0; }
        else if (s == "--ltcg") { a.ltcg = true; continue; }
        else if (s == "--list") { a.list = true; continue; }
        else if (s == "--version" || s == "-v") dst = &a.version;
        else if (s == "--toolset") dst = &a.toolset;
        else if (s == "--opt") dst = &a.opt;
        else if (s == "--out" || s == "-o") dst = &a.out;
        else if (s == "--src") dst = &a.src;
        else if (s == "--recipe") dst = &a.recipe;
        else if (s == "--flags") dst = &a.flags;
        else if (s == "--order") dst = &a.order;
        else if (s == "--subset") dst = &a.subset;
        else if (s == "--jobs" || s == "-j") { std::string j; if (!take(j)) return Usage("argument --jobs/-j: expected one argument");
            char* e = nullptr; long v = strtol(j.c_str(), &e, 10); if (j.empty() || *e) return Usage("argument --jobs/-j: invalid int value: '" + j + "'"); a.jobs = (int)v; continue; }
        else if (s.size() > 1 && s[0] == '-' && !hasEq) return Usage("unrecognized arguments: " + s);
        else if (s.size() > 1 && s[0] == '-') return Usage("unrecognized arguments: " + std::string(argv[i]));
        else { pos.push_back(s); continue; }
        if (!take(*dst)) return Usage("argument " + s + ": expected one argument");
    }
    if (pos.empty()) return Usage("the following arguments are required: lib");
    if (pos.size() > 1) return Usage("unrecognized arguments: " + pos[1]);
    a.lib = pos[0];
    if (a.toolset != "14.16" && a.toolset != "14.29" && a.toolset != "clang")
        return Usage("argument --toolset: invalid choice: '" + a.toolset + "' (choose from 14.16, 14.29, clang)");

    try {
        std::string tools = ToolsDir(argc > 0 ? argv[0] : nullptr);
        Recipe rec = LoadRecipe(tools, a.lib, a.recipe);
        if (a.list) { for (auto& kv : rec.v["versions"].o) std::cout << kv.first << "\n"; return 0; }
        std::string ver = !a.version.empty() ? a.version : rec.firstVersion;
        if (ver.empty() && !rec.v["versions"].o.empty()) ver = rec.v["versions"].o.begin()->first;
        std::string root = FetchSource(rec, ver, a.src);
        std::string out = Abs(!a.out.empty() ? a.out : Join(CacheRoot(), "refs/" + rec.name() + "-" + ver + "-" + a.toolset + "-" + a.opt + (a.ltcg ? "-ltcg" : "")));
        std::error_code ec; fs::create_directories(out, ec);
        Deps deps;
        for (auto& d : rec.v["deps"].a) {            // other libraries whose headers are needed: fetched (cached) but not linked
            Recipe drec = LoadRecipe(tools, d["lib"].str(), ""); std::string dv = d["version"].str();
            std::string droot = FetchSource(drec, dv, ""); RunPrep(drec, dv, droot, true);
            deps.push_back({ droot, StrList(drec.v, "includes", { "." }) });
        }
        RunPrep(rec, ver, root, a.src.empty());
        std::vector<std::string> srcs = ResolveSources(rec, root);
        if (!a.subset.empty()) {
            size_t c = a.subset.find(':'); std::string frac = a.subset.substr(0, c), seed = c == std::string::npos ? "" : a.subset.substr(c + 1);
            PyRandom rnd(seed.empty() ? 0 : atoll(seed.c_str())); double f = atof(frac.c_str());
            std::vector<std::string> keep; for (auto& x : srcs) if (rnd.Random() < f) keep.push_back(x); srcs.swap(keep);
        }
        if (srcs.empty()) Die("refbuild: the recipe selects no source files under " + root);
        Log(rec.name() + " " + ver + ": " + std::to_string(srcs.size()) + " translation units, toolset " + a.toolset + " /" + a.opt + (a.ltcg ? " /GL" : ""));
        std::vector<std::string> extra; { std::istringstream fl(a.flags); std::string w; while (fl >> w) extra.push_back(w); } if (a.ltcg) extra.push_back("/GL");
        auto t0 = std::chrono::steady_clock::now();
        Compiled cc = CompileAll(rec, root, srcs, out, a.toolset, a.opt, extra, a.jobs, deps, tools, false);
        char tbuf[64]; snprintf(tbuf, sizeof tbuf, "%.0fs", std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
        Log("compiled " + std::to_string(cc.objs.size()) + ", failed " + std::to_string(cc.failed.size()) + " (" + tbuf + ")");
        std::vector<std::string> seq; for (auto& s : srcs) if (cc.objs.count(s)) seq.push_back(s);
        if (a.order == "sorted") std::sort(seq.begin(), seq.end());
        else if (a.order == "reverse") std::reverse(seq.begin(), seq.end());
        else if (a.order.compare(0, 8, "shuffle:") == 0) { std::string sd = a.order.substr(8); PyRandom r(sd.empty() ? 0 : atoll(sd.c_str())); r.Shuffle(seq); }
        std::vector<std::string> ordered; for (auto& s : seq) ordered.push_back(Abs(cc.objs[s]));
        std::string img, mp;
        Link(ordered, out, a.toolset, StrList(rec.v["link_libs"]), a.ltcg ? std::vector<std::string>{ "/ltcg" } : std::vector<std::string>{}, img, mp);
        std::vector<Fn> tab = BuildTable(mp);
        std::set<std::string> mine; for (auto& o : ordered) mine.insert(Basename(o));
        size_t nsrc = 0; for (auto& r : tab) { r.origin = mine.count(r.obj) ? "src" : "lib"; nsrc += r.origin == "src"; }

        std::string profile = rec.v.has("profile") ? rec.v["profile"].str() : rec.name();
        std::string j = "{\n\"lib\": " + JStr(rec.name()) + ",\n\"profile\": " + JStr(profile) + ",\n\"version\": " + JStr(ver) +
                        ",\n\"toolset\": " + JStr(a.toolset) + ",\n\"opt\": " + JStr(a.opt) + ",\n\"ltcg\": " + (a.ltcg ? "true" : "false") +
                        ",\n\"flags\": " + JList(extra) + ",\n\"order\": " + JStr(a.order) + ",\n\"image\": \"ref.dll\",\n\"sources\": " + std::to_string(srcs.size()) +
                        ",\n\"failed\": " + JList(cc.failed) + ",\n\"functions\": ";
        if (tab.empty()) j += "[]";
        else {
            j += "[\n";
            for (size_t i = 0; i < tab.size(); ++i) {
                auto& r = tab[i];
                j += (i ? ",\n" : "") + std::string("{\n\"rva\": ") + std::to_string(r.rva) + ",\n\"size\": " + std::to_string(r.size) + ",\n\"name\": " + JStr(r.name) +
                     ",\n\"obj\": " + JStr(r.obj) + ",\n\"order\": " + std::to_string(r.order) + ",\n\"origin\": " + JStr(r.origin) + "\n}";
            }
            j += "\n]";
        }
        j += "\n}";
        WriteText(out + "/ref.json", j);
        std::string tsv = "rva\tsize\tname\tobj\torder\torigin\n"; char h[32];
        for (auto& r : tab) { snprintf(h, sizeof h, "0x%X", r.rva); tsv += std::string(h) + "\t" + std::to_string(r.size) + "\t" + r.name + "\t" + r.obj + "\t" + std::to_string(r.order) + "\t" + r.origin + "\n"; }
        WriteText(out + "/ref.names.tsv", tsv);
        WriteText(out + "/ref.meta", "lib=" + rec.name() + "\nprofile=" + profile + "\nversion=" + ver + "\ntoolset=" + a.toolset + "\nopt=" + a.opt +
                                     "\nltcg=" + (a.ltcg ? "True" : "False") + "\norder=" + a.order + "\n");
        Log(std::to_string(tab.size()) + " functions (" + std::to_string(nsrc) + " from the library's own sources) -> " + out);
        std::cout << out << "\n";
        return 0;
    } catch (const Fail& f) {
        std::cerr << f.msg << "\n"; return 1;
    }
}

} // namespace sdkverb
