// EmitRecompile.cpp -- the recompile round trip without Python (docs/BYTECMP.md, docs/EMIT.md):
//   msvcbuild  compile an `emit --target msvc` tree with MSVC (cl.exe, or a wine wrapper such as cl.sh), dropping each function
//              MSVC rejects (`#if 0` around it, its VA in <work>/excluded.txt) and compiling the failed files again, up to 12
//              rounds; <work>/obj holds one .obj per source file, <work>/errors.jsonl the dropped functions with their error.
//              (--link runs the linker)
//   bytecmp    compare every compiled function with the original: byte-identical, identical outside relocation fields,
//              the same instructions with only the registers chosen differently (regs_only), mnemonic similarity; writes
//              rows.json next to the object folder (capstone built in).
// Both print `[build] ...` / `[bytecmp] ...` progress lines on stderr for front ends (the GUI's Recompile > Run check).
#include <regex>
#include "EmitLayout.h"
#include "dc/Bridge.h"
#include "sha256.h"
#include "mem/Mem.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#ifdef _WIN32
#include "compat/win/rm_win_extra.h"
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace emitall {

// file and text helpers (also EmitBehave.cpp)
std::string ReadAll(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), {});
}

bool WriteAll(const fs::path& p, const std::string& s) {
    std::ofstream f(p, std::ios::binary);
    f << s;
    return (bool)f;
}

std::vector<std::string> Lines(const std::string& s) {
    std::vector<std::string> v;
    size_t a = 0;
    while (a <= s.size()) {
        size_t e = s.find('\n', a);
        if (e == std::string::npos) { v.push_back(s.substr(a)); break; }
        size_t n = e - a; if (n && s[e - 1] == '\r') --n;   // cl under wine writes CRLF
        v.push_back(s.substr(a, n));
        a = e + 1;
    }
    return v;
}

// `/* 0x1801234AB ...`: the VA comment emit writes above every function
bool FnComment(const std::string& l, uint64_t& va) {
    if (l.compare(0, 5, "/* 0x") != 0) return false;
    char* end = nullptr;
    va = strtoull(l.c_str() + 3, &end, 16);
    return end && end != l.c_str() + 3 && (*end == ' ' || *end == '\t');
}

std::string JsonEsc(const std::string& s) {
    std::string o;
    for (char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if ((unsigned char)c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += c;
    }
    return o;
}

std::vector<std::string> Words(const std::string& s) {
    std::vector<std::string> v; std::istringstream in(s); std::string w;
    while (in >> w) v.push_back(w);
    return v;
}

namespace {

// ---------------------------------------------------------------------------------------------------------------- msvcbuild

struct BuildOpts {
    fs::path emit, work;
    int jobs = 8;
    std::vector<std::string> flags, cl;
    std::string lang;   // "", "c", "cpp"
    bool fileFlags = true, noDrop = false, link = false, fresh = false;
    std::vector<std::string> files;
};


// One compile per file, at most `jobs` at a time, each run in `cwd` with its output in outFiles[i]; `done(i, rc)` as each ends.
void RunPool(const std::vector<std::vector<std::string>>& cmds, const std::vector<std::string>& outFiles, const fs::path& cwd, int jobs,
             const std::function<void(size_t, int)>& done) {
#ifdef _WIN32
    // CreateProcess pool without a working directory: the commands carry absolute paths on Windows. Chunks of `jobs` so a
    // front end still sees the count grow.
    for (size_t a = 0; a < cmds.size(); a += (size_t)jobs) {
        size_t b = std::min(cmds.size(), a + (size_t)jobs);
        std::vector<std::vector<std::string>> c(cmds.begin() + a, cmds.begin() + b);
        std::vector<std::string> o(outFiles.begin() + a, outFiles.begin() + b);
        auto rc = rmwin::RunAllRedirected(c, o, jobs);
        for (size_t i = 0; i < rc.size(); ++i) done(a + i, rc[i]);
    }
    (void)cwd;
#else
    std::map<pid_t, size_t> live;
    size_t next = 0;
    while (next < cmds.size() || !live.empty()) {
        while (next < cmds.size() && (int)live.size() < jobs && (live.empty() || mem::Fits(0))) {
            pid_t p = fork();
            if (p == 0) {
                if (chdir(cwd.c_str()) != 0) _exit(126);
                int fd = open(outFiles[next].c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) { dup2(fd, 2); dup2(fd, 1); close(fd); }
                std::vector<char*> av;
                for (auto& a : cmds[next]) av.push_back(const_cast<char*>(a.c_str()));
                av.push_back(nullptr);
                execvp(av[0], av.data());
                _exit(127);
            }
            if (p > 0) live[p] = next;
            ++next;
        }
        int st = 0;
        pid_t p = wait(&st);
        if (p < 0) break;
        auto it = live.find(p);
        if (it != live.end()) { size_t i = it->second; live.erase(it); done(i, WIFEXITED(st) ? WEXITSTATUS(st) : 128); }
    }
#endif
}

// the cl to run: --cl, RM_MSVC_CL, the usual wine wrapper, else cl on PATH
std::vector<std::string> FindCl(const std::string& opt) {
    if (!opt.empty()) return Words(opt);
    if (const char* e = getenv("RM_MSVC_CL")) if (*e) return Words(e);
#ifndef _WIN32
    if (const char* h = getenv("HOME")) { fs::path w = fs::path(h) / "tools" / "msvc" / "cl.sh"; if (fs::exists(w)) return { w.string() }; }
#endif
    return { "cl" };
}

// The cl for one file: $MSVC_CL_<tag> for a region with a compiler tag (the Makefile's rule), else the build's cl -- except
// that a C file needs C11 (cl 19.28+, toolset 14.28+): with the wine wrapper on an older toolset (RM_MSVC_VER) such a file
// runs the newest installed 14.28+ toolset instead (told once).
static std::vector<std::string> ClFor(const std::vector<std::string>& cl, const std::string& tag, bool isC) {
    if (!tag.empty()) {
        std::string t;
        for (char ch : tag) t += isalnum((unsigned char)ch) || ch == '.' || ch == '+' || ch == '-' ? ch : '_';
        if (const char* e = getenv(("MSVC_CL_" + t).c_str())) if (*e) return Words(e);
    }
#ifndef _WIN32
    if (isC && cl.size() == 1 && fs::path(cl[0]).filename() == "cl.sh") {
        const char* v = getenv("RM_MSVC_VER");
        auto minor = [](const std::string& s) { return s.compare(0, 3, "14.") == 0 ? atoi(s.c_str() + 3) : -1; };
        if (v && *v && minor(v) < 28) {
            static std::string best = [&] {
                std::string b; std::error_code ec;
                for (auto& d : fs::directory_iterator(fs::path(cl[0]).parent_path(), ec)) {
                    std::string n = d.path().filename().string();
                    if (d.is_directory() && minor(n) >= 28 && (b.empty() || minor(n) > minor(b))) b = n;
                }
                if (b.empty()) fprintf(stderr, "[build] note: C files need cl 19.28+ (toolset 14.28+) for /std:c11; none installed beside %s\n", cl[0].c_str());
                else fprintf(stderr, "[build] C files (C11) compile with toolset %s: %s has no /std:c11\n", b.c_str(), v);
                return b;
            }();
            if (!best.empty()) return { "env", "RM_MSVC_VER=" + best, cl[0] };
        }
    }
#endif
    return cl;
}

// A tool from the MSVC toolchain: the environment's wrapper, else the wine wrapper with RM_MSVC_TOOL=<exe>, else <exe> on PATH.
static std::vector<std::string> MsvcTool(const BuildOpts& o, const char* env, const char* exe) {
    if (const char* e = getenv(env)) if (*e) return Words(e);
#ifndef _WIN32
    if (o.cl.size() == 1 && fs::path(o.cl[0]).filename() == "cl.sh") return { "env", std::string("RM_MSVC_TOOL=") + exe, o.cl[0] };
#endif
    (void)o;
    return { exe };
}

// One command in `cwd`, its output in `log`; false (with the tail of the log on stderr) when it fails.
static bool RunStep(const std::vector<std::string>& cmd, const fs::path& cwd, const fs::path& log, const char* what) {
    int rc = -1;
    RunPool({ cmd }, { log.string() }, cwd, 1, [&](size_t, int r) { rc = r; });
    if (rc == 0) return true;
    std::string out = ReadAll(log);
    fprintf(stderr, "[ERROR] msvcbuild --link: %s failed (exit %d):\n%s\n", what, rc, out.substr(out.size() > 2500 ? out.size() - 2500 : 0).c_str());
    return false;
}

// link.exe over the objects msvcbuild built: the tree's link.rsp (it lists
// obj/src/<group>.obj and obj/...; the objects are flat in <work>/obj here), exports.def, imports/*.def through lib.exe,
// globals.S / rm_support.S / bytes.S assembled by clang (RM_CLANG), rm_support.c by cl. Writes <work>/rebuilt/<module>.
int MsvcLink(const BuildOpts& o, const fs::path& tree, const fs::path& obj) {
    std::error_code ec;
    for (const char* f : { "link.rsp", "exports.def", "globals.S", "rm_support.S", "rm_support.c", "prelude.h" })
        if (!fs::exists(o.emit / f)) { fprintf(stderr, "[ERROR] msvcbuild --link: %s is missing in %s (emit --target msvc of this version)\n", f, o.emit.string().c_str()); return 6; }
    for (const char* f : { "link.rsp", "exports.def", "globals.S", "rm_support.S", "rm_support.c", "bytes.S", "resources.res", "externs.h", "types.h" })
        if (fs::exists(o.emit / f)) fs::copy_file(o.emit / f, tree / f, fs::copy_options::overwrite_existing, ec);
    fs::create_directories(tree / "imports", ec);
    fs::create_directories(obj / "imports", ec);
    std::vector<std::string> defs;
    for (auto& e : fs::directory_iterator(o.emit / "imports", ec)) if (e.path().extension() == ".def") { fs::copy_file(e.path(), tree / "imports" / e.path().filename(), fs::copy_options::overwrite_existing, ec); defs.push_back(e.path().filename().string()); }
    std::sort(defs.begin(), defs.end());
    fs::path logs = o.work / "logs";
    fs::create_directories(logs, ec);
    auto rel = [&](const fs::path& p) { return fs::relative(p, tree, ec).generic_string(); };
    std::string clang = getenv("RM_CLANG") && *getenv("RM_CLANG") ? getenv("RM_CLANG") : "clang";
    size_t steps = 4 + defs.size(), step = 0;
    auto tick = [&](const std::string& what) { fprintf(stderr, "[link] %zu/%zu %s\n", ++step, steps, what.c_str()); fflush(stderr); };
    for (auto [src, out] : { std::pair<const char*, const char*>{ "globals.S", "globals_s.obj" }, { "rm_support.S", "rm_support.obj" }, { "bytes.S", "bytes.obj" } }) {
        if (!fs::exists(tree / src)) { if (std::string(src) != "bytes.S") {} continue; }
        tick(std::string("assembling ") + src);
        if (!RunStep({ clang, "-target", "x86_64-pc-windows-msvc", "-c", src, "-o", rel(obj / out) }, tree, logs / (std::string("link_") + src + ".txt"), src)) return 7;
    }
    tick("compiling rm_support.c");
    {
        std::vector<std::string> c = o.cl;
        for (const char* w : { "/nologo", "/c", "/TP", "/W0", "/O1" }) c.push_back(w);
        c.push_back("/Fo" + rel(obj / "rm_support_c.obj")); c.push_back("rm_support.c");
        if (!RunStep(c, tree, logs / "link_rm_support_c.txt", "cl rm_support.c")) return 7;
    }
    for (auto& f : defs) {
        tick("import library " + f.substr(0, f.size() - 4));
        std::vector<std::string> c = MsvcTool(o, "RM_MSVC_LIB", "lib.exe");
        for (std::string w : { std::string("/nologo"), std::string("/machine:x64"), "/def:imports/" + f, "/out:" + rel(obj / "imports" / (f.substr(0, f.size() - 4) + ".lib")) }) c.push_back(w);
        if (!RunStep(c, tree, logs / ("link_lib_" + f + ".txt"), "lib.exe")) return 7;
    }
    // __vectorcall functions are `name@@<bytes>` in the objects; the data image (globals.S) and other references use the plain
    // name: an alias for each, read from the objects' own symbol tables
    std::set<std::string> vcall, vcallRefs;
    std::map<std::string, std::string> crtAlias;
    for (auto& e : fs::directory_iterator(obj, ec)) {
        if (e.path().extension() != ".obj") continue;
        std::string d = ReadAll(e.path());
        if (d.size() < 20) continue;
        uint32_t symoff, nsym; memcpy(&symoff, d.data() + 8, 4); memcpy(&nsym, d.data() + 12, 4);
        size_t strtab = (size_t)symoff + (size_t)nsym * 18;
        if (strtab > d.size()) continue;
        for (uint32_t i = 0; i < nsym; ++i) {
            size_t so = symoff + (size_t)i * 18;
            int16_t sec; memcpy(&sec, d.data() + so + 12, 2);
            uint8_t cls = (uint8_t)d[so + 16], naux = (uint8_t)d[so + 17];
            std::string nm;
            uint32_t z; memcpy(&z, d.data() + so, 4);
            if (z == 0) { uint32_t off; memcpy(&off, d.data() + so + 4, 4); if (strtab + off < d.size()) nm = d.c_str() + strtab + off; }
            else nm.assign(d.data() + so, strnlen(d.data() + so, 8));
            if (sec > 0 && cls == 2 && nm.size() > 3 && nm.find("@@") != std::string::npos && nm[0] != '?') vcall.insert(nm);
            // ...and the other way: C calls `name@@N` (declared __vectorcall) where bytes.S defines the original code as `name`
            if (sec == 0 && cls == 2 && nm.size() > 3 && nm.find("@@") != std::string::npos && nm[0] != '?') vcallRefs.insert(nm);
            // a compiler helper the tree defines under a renamed name (`__report_rangecheckfailure_180788B4C`: the CRT
            // declares the plain one): the code MSVC generates calls the plain name
            if (sec > 0 && cls == 2 && nm.size() > 12 && nm.compare(0, 2, "__") == 0) {
                size_t u = nm.rfind('_');
                if (u != std::string::npos && nm.size() - u - 1 >= 9 && nm.find_first_not_of("0123456789ABCDEF", u + 1) == std::string::npos) crtAlias[nm.substr(0, u)] = nm;
            }
            i += naux;
        }
    }
    // link.rsp with the object paths of this build
    std::string pre = rel(obj) + "/", rsp;
    for (auto& v : vcall) rsp += "/alternatename:" + v.substr(0, v.find("@@")) + "=" + v + "\n";
    for (auto& v : vcallRefs) if (!vcall.count(v)) rsp += "/alternatename:" + v + "=" + v.substr(0, v.find("@@")) + "\n";
    for (auto& [plain, named] : crtAlias) rsp += "/alternatename:" + plain + "=" + named + "\n";
    for (auto& l : Lines(ReadAll(o.emit / "link.rsp"))) {
        std::string x = l;
        if (x.compare(0, 8, "obj/src/") == 0) x = pre + x.substr(8);
        else if (x.compare(0, 4, "obj/") == 0) x = pre + x.substr(4);
        rsp += x + "\n";
    }
    WriteAll(tree / "link.rsp", rsp);
    std::string mod = ReadAll(o.emit / "module.txt");
    while (!mod.empty() && (mod.back() == '\n' || mod.back() == '\r' || mod.back() == ' ')) mod.pop_back();
    if (mod.empty()) mod = "rebuilt.dll";
    fs::path out = o.work / "rebuilt" / mod;
    fs::create_directories(out.parent_path(), ec);
    tick("linking " + mod);
    // lld-link when it is installed (link.exe rejects the .pdata of bytes.S, the functions kept as original machine code:
    // LNK1223), with the toolset's libraries (delayimp.lib) on its path; else link.exe
    std::vector<std::string> c;
#ifndef _WIN32
    if (!(getenv("RM_MSVC_LINK") && *getenv("RM_MSVC_LINK")) && fs::exists("/usr/bin/lld-link") && o.cl.size() == 1 && fs::path(o.cl[0]).filename() == "cl.sh") {
        const char* v = getenv("RM_MSVC_VER");
        fs::path lib = fs::path(o.cl[0]).parent_path() / (v && *v ? v : "14.16") / "lib" / "x64";
        c = { "lld-link", "/libpath:" + lib.string() };
    }
#endif
    if (c.empty()) c = MsvcTool(o, "RM_MSVC_LINK", "link.exe");
    c.push_back("@link.rsp"); c.push_back("/OUT:" + rel(out));
    if (!RunStep(c, tree, logs / "link.txt", "link.exe")) return 8;
    fprintf(stderr, "[link] linked %s\n", out.string().c_str());
    printf("linked: %s\n", out.string().c_str());
    return 0;
}

static std::vector<std::string> Split(const std::string& t, char by) {   // (empty fields kept)
    std::vector<std::string> v(1); for (char c : t) if (c == by) v.emplace_back(); else v.back() += c; return v;
}

int MsvcBuild(const BuildOpts& o) {
    fs::path tree = o.work / "tree", obj = o.work / "obj", excl = o.work / "excluded.txt";
    std::error_code ec;
    fs::create_directories(tree / "src", ec);
    fs::create_directories(obj, ec);
    // a whole build starts with nothing dropped: a function MSVC rejected last time may compile now (its C changed); only a
    // build of some files (--files) keeps the list, so the rest of the tree is built as it was
    if (!fs::exists(excl) || o.files.empty()) WriteAll(excl, "");
    std::string prelude = ReadAll(o.emit / "prelude.h");
    if (prelude.substr(0, 400).find("emit --target msvc") == std::string::npos) {
        fprintf(stderr, "[ERROR] msvcbuild: %s is not an MSVC tree: run `reverseme emit <module> --out <dir> --target msvc`\n", o.emit.string().c_str());
        return 2;
    }
    const std::vector<std::string> cFlags{ "/TC", "/std:c11" }, cppFlags{ "/TP" };
    std::vector<std::string> langFlags = o.lang == "c" ? cFlags : cppFlags;
    std::map<std::string, std::vector<std::string>> fileLang, fileFlags;
    std::map<std::string, std::string> fileTag;
    for (auto& l : Lines(ReadAll(o.emit / "Makefile"))) {   // obj/src/x.obj: FILE_LANG = $(MSVC_LANG_C) | /TP ;  FILE_FLAGS = ...
        size_t a = l.find(".obj: FILE_");
        if (l.compare(0, 8, "obj/src/") != 0 || a == std::string::npos) continue;
        std::string f = l.substr(8, a - 8) + ".c";
        // `FILE_FLAGS += x` adds to the file's flags (tools/emit/filebest.py: the per-file best flags after the tree's own)
        size_t pe = l.find(" += ", a);
        if (pe != std::string::npos && l.compare(a, 16, ".obj: FILE_FLAGS") == 0) {
            if (o.fileFlags) { auto w = Words(l.substr(pe + 4)); auto& v = fileFlags[f]; v.insert(v.end(), w.begin(), w.end()); }
            continue;
        }
        size_t eq = l.find(" = ", a);
        if (eq == std::string::npos) continue;
        std::string val = l.substr(eq + 3);
        if (l.compare(a, 15, ".obj: FILE_LANG") == 0 && o.lang.empty()) fileLang[f] = val.find("MSVC_LANG_C") != std::string::npos ? cFlags : Words(val);
        if (l.compare(a, 16, ".obj: FILE_FLAGS") == 0 && o.fileFlags) { auto w = Words(val); auto& v = fileFlags[f]; v.insert(v.begin(), w.begin(), w.end()); }   // (before any += of later lines)
        if (l.compare(a, 14, ".obj: FILE_TAG") == 0) fileTag[f] = val;
    }
    std::vector<std::string> files = o.files;
    if (files.empty()) {
        if (!fs::is_directory(o.emit / "src")) { fprintf(stderr, "[ERROR] msvcbuild: %s has no src/ (run emit --target msvc first)\n", o.emit.string().c_str()); return 2; }
        for (auto& e : fs::directory_iterator(o.emit / "src")) if (e.path().extension() == ".c") files.push_back(e.path().filename().string());
        std::sort(files.begin(), files.end());
    }
    // the base flags: --flags, else the Makefile's CFLAGS (what emit calibrated for MSVC), else a plain /O1 build
    if (o.files.empty()) {   // objects of sources the tree no longer has (an older emit grouped differently) would be compared as current
        std::set<std::string> want;
        for (auto& f : files) want.insert(f.substr(0, f.size() - 2) + ".obj");
        size_t stale = 0;
        for (auto& e : fs::directory_iterator(obj, ec))
            if (e.path().extension() == ".obj" && !want.count(e.path().filename().string()) && fs::remove(e.path(), ec)) ++stale;
        if (stale) fprintf(stderr, "[build] removed %zu objects of sources this tree no longer has\n", stale);
    }
    // the toolset emit read from the original (Makefile MSVC_VER), when neither --msvc-ver nor RM_MSVC_VER chose one
    if (!getenv("RM_MSVC_VER") || !*getenv("RM_MSVC_VER"))
        for (auto& l : Lines(ReadAll(o.emit / "Makefile")))
            if (l.compare(0, 11, "MSVC_VER ?=") == 0) {
                std::string v = l.substr(11); while (!v.empty() && v[0] == ' ') v.erase(0, 1);
                // the EXACT build when it is installed beside the toolset (~/tools/msvc/14.16.27050: the servicing release's cl /
                // link, fetched by tools/msvc/get_exact_cl.sh), else the toolset's own
                for (auto& l2 : Lines(ReadAll(o.emit / "Makefile")))
                    if (l2.compare(0, 16, "MSVC_CL_BUILD ?=") == 0 && !v.empty()) {
                        std::string b = l2.substr(16); while (!b.empty() && b[0] == ' ') b.erase(0, 1);
                        const char* h = getenv("HOME");
                        if (!b.empty() && b != "0" && h && fs::exists(fs::path(h) / "tools" / "msvc" / (v + "." + b) / "bin" / "x64" / "cl.exe")) v += "." + b;
                        break;
                    }
                if (!v.empty()) {
#ifdef _WIN32
                    _putenv_s("RM_MSVC_VER", v.c_str());
#else
                    setenv("RM_MSVC_VER", v.c_str(), 1);
#endif
                    fprintf(stderr, "[build] toolset %s (the original's, from the tree's Makefile; --msvc-ver overrides)\n", v.c_str());
                }
                break;
            }
    std::vector<std::string> flags = o.flags;
    if (flags.empty())
        for (auto& l : Lines(ReadAll(o.emit / "Makefile"))) if (l.compare(0, 10, "CFLAGS ?= ") == 0) { flags = Words(l.substr(10)); break; }
    if (flags.empty()) flags = Words("/O1 /Gy /Oi /fp:precise /GF /GS /Ob1");
    { std::string f; for (auto& w : flags) f += " " + w; fprintf(stderr, "[build] flags:%s%s\n", f.c_str(), o.fileFlags ? " (+ per-file flags from the Makefile)" : ""); }
    // the exact cl build against the original's (Makefile MSVC_CL_BUILD, from its Rich header): a servicing update of the same
    // toolset can still change code generation, so a mismatch is said, not hidden
    {
        uint32_t want = 0;
        for (auto& l : Lines(ReadAll(o.emit / "Makefile"))) if (l.compare(0, 16, "MSVC_CL_BUILD ?=") == 0) { want = (uint32_t)strtoul(l.c_str() + 16, nullptr, 10); break; }
        fs::path bl = o.work / "cl_banner.txt";
        std::error_code e3; fs::create_directories(o.work, e3);
        RunPool({ ClFor(o.cl, std::string(), false) }, { bl.string() }, o.work, 1, [](size_t, int) {});
        std::string ban = ReadAll(bl);
        size_t v = ban.find("Version 19.");
        uint32_t have = 0;
        if (v != std::string::npos) { size_t d = ban.find('.', v + 11); if (d != std::string::npos) have = (uint32_t)strtoul(ban.c_str() + d + 1, nullptr, 10); }
        if (want && have && want != have)
            fprintf(stderr, "[build] WARNING: cl build %u, the original's main code is cl build %u (Makefile MSVC_CL_BUILD): code generation can differ between them\n", have, want);
        else if (want && have) fprintf(stderr, "[build] cl build %u = the original's\n", have);
    }
    std::ofstream errlog(o.work / "errors.jsonl", std::ios::app);
    size_t totalFiles = files.size();
    std::vector<std::string> bad;
    std::set<std::string> typeRenames;   // imported type names MSVC already defines (probe below)
    // What each object was built from (build_state.tsv: file, key of its inputs, the object's size and time, the functions dropped from
    // it): a file whose source, headers, flags and compiler are all as they were keeps its object. After one edit, one file compiles.
    struct Built { std::string key, stamp, drops; };
    const fs::path statePath = o.work / "build_state.tsv";
    std::map<std::string, Built> state; std::map<std::string, std::string> keyOf;
    for (auto& l : Lines(ReadAll(statePath))) { auto w = Split(l, '\t'); if (w.size() == 4) state[w[0]] = { w[1], w[2], w[3] }; }
    auto objPath = [&](const std::string& f) { return obj / (f.substr(0, f.size() - 2) + ".obj"); };
    auto stampOf = [&](const std::string& f) -> std::string {
        std::error_code e2; auto n = fs::file_size(objPath(f), e2); if (e2 || !n) return {};
        auto t = fs::last_write_time(objPath(f), e2); return e2 ? std::string() : std::to_string(n) + ":" + std::to_string((long long)t.time_since_epoch().count());
    };
    auto commandFor = [&](const std::string& f) {
            std::vector<std::string> c = ClFor(o.cl, fileTag.count(f) ? fileTag[f] : std::string(), fileLang.count(f) && fileLang[f] == cFlags);
            c.push_back("/nologo"); c.push_back("/c");
            auto fl = fileLang.count(f) ? fileLang[f] : langFlags;
            c.insert(c.end(), fl.begin(), fl.end());
            c.push_back("/W0"); c.push_back("/wd4716");
            c.insert(c.end(), flags.begin(), flags.end());
            if (fileFlags.count(f)) c.insert(c.end(), fileFlags[f].begin(), fileFlags[f].end());
            fs::path objf = objPath(f);
#ifdef _WIN32
            c.push_back("/Fo" + objf.string());
            c.push_back((tree / "src" / f).string());
#else
            c.push_back("/Fo" + fs::relative(objf, tree).string());   // a wine cl takes paths relative to the working directory
            c.push_back("src/" + f);
#endif
            return c;
    };
    auto saveState = [&] {
        std::string t; for (auto& [f, b] : state) t += f + "\t" + b.key + "\t" + b.stamp + "\t" + b.drops + "\n";
        fs::path tmp = statePath; tmp += ".tmp"; std::error_code e2;
        if (WriteAll(tmp, t)) (fs::rename)(tmp, statePath, e2);   // parens: dodge the win_posix rename() macro
    };
    for (int rnd = 0; rnd < (o.noDrop ? 1 : 12); ++rnd) {
        // prep: the tree as compiled -- shared headers copied, every dropped function inside #if 0
        std::set<uint64_t> dropped;
        for (auto& l : Lines(ReadAll(excl))) if (!l.empty()) dropped.insert(strtoull(l.c_str(), nullptr, 16));
        for (const char* f : { "prelude.h", "externs.h", "globals.c", "types.h" })
            if (fs::exists(o.emit / f)) fs::copy_file(o.emit / f, tree / f, fs::copy_options::overwrite_existing, ec);
        // types.h from an imported type database: the names in it that MSVC's headers or C++ already define (`__time64_t`,
        // `_CatchableType`, a struct called `std`) are renamed under C++ in the build's copy -- found by compiling a probe of the
        // headers and reading the redefinition errors that point into types.h (halo3.dll: every file failed on them)
        if (fs::exists(tree / "types.h")) {
            if (rnd == 0) {
                fs::create_directories(tree / "src", ec);
                for (int pass = 0; pass < 8; ++pass) {
                    std::string th = ReadAll(tree / "types.h");
                    std::string pre;
                    for (auto& n : typeRenames) pre += "#define " + n + " rm_" + n + "\n";
                    WriteAll(tree / "types.h", "#ifdef __cplusplus\n" + pre + "#endif\n" + ReadAll(o.emit / "types.h"));
                    WriteAll(tree / "src" / "__rm_probe.c", "#include \"../externs.h\"\n");
                    std::vector<std::string> c = ClFor(o.cl, std::string(), false);
                    c.push_back("/nologo"); c.push_back("/Zs");
                    c.insert(c.end(), langFlags.begin(), langFlags.end());
                    c.push_back("/W0"); c.insert(c.end(), flags.begin(), flags.end());
                    c.push_back("src/__rm_probe.c");
                    fs::path pl = o.work / "types_probe.txt";
                    RunPool({ c }, { pl.string() }, tree, 1, [](size_t, int) {});
                    static const std::regex re(R"(types\.h\(\d+\)\s*:\s*error C(2371|2365|2011|2084|2378|2370|2373|2059|2143)[^']*'([A-Za-z_][A-Za-z0-9_]*)')");
                    size_t before = typeRenames.size();
                    std::string log = ReadAll(pl);
                    for (std::sregex_iterator it(log.begin(), log.end(), re), e; it != e; ++it) {
                        std::string n = (*it)[2];
                        static const std::set<std::string> kw = { "short", "int", "long", "char", "unsigned", "signed", "void", "struct", "union", "enum", "typedef", "const" };
                        if (!kw.count(n)) typeRenames.insert(n);
                    }
                    if (typeRenames.size() == before) break;
                }
                fs::remove(tree / "src" / "__rm_probe.c", ec);
                if (!typeRenames.empty()) fprintf(stderr, "[build] types.h: %zu imported type name(s) renamed under C++ (MSVC defines them itself)\n", typeRenames.size());
            }
            std::string pre;
            for (auto& n : typeRenames) pre += "#define " + n + " rm_" + n + "\n";
            if (!pre.empty()) WriteAll(tree / "types.h", "#ifdef __cplusplus\n" + pre + "#endif\n" + ReadAll(o.emit / "types.h"));
        }
        if (rnd == 0) {
            std::string shared;   // the compiler: its version line alone (wine writes start-up noise beside it)
            for (auto& l : Lines(ReadAll(o.work / "cl_banner.txt"))) if (l.find("Version ") != std::string::npos) shared += l + "\n";
            for (const char* v : { "RM_MSVC_VER", "RM_MSVC_CL", "RM_MSVC_TOOL", "CL", "_CL_", "INCLUDE" }) if (const char* x = getenv(v)) shared += std::string("|") + v + "=" + x;
            std::vector<fs::path> heads;
            for (auto& e : fs::directory_iterator(tree, ec)) if (e.path().extension() == ".h") heads.push_back(e.path());
            std::sort(heads.begin(), heads.end());
            for (auto& h : heads) shared += "|" + h.filename().string() + ":" + ReadAll(h);
            shared = rm_sha256_hex(shared.data(), shared.size());
            std::vector<std::string> todo; std::string drops;
            for (auto& f : files) {
                std::string t = shared; for (auto& w : commandFor(f)) t += "\x1f" + w;
                t += "\x1e" + ReadAll(o.emit / "src" / f);
                keyOf[f] = rm_sha256_hex(t.data(), t.size());
                auto it = state.find(f);
                if (o.fresh || it == state.end() || (o.noDrop && !it->second.drops.empty()) || it->second.key != keyOf[f] || it->second.stamp.empty() || it->second.stamp != stampOf(f)) { state.erase(f); todo.push_back(f); continue; }
                for (auto& v : Split(it->second.drops, ',')) if (!v.empty() && dropped.insert(strtoull(v.c_str(), nullptr, 16)).second) drops += v + "\n";
            }
            if (!drops.empty()) { std::ofstream e(excl, std::ios::app); e << drops; }
            if (todo.size() < files.size()) fprintf(stderr, "[build] %zu of %zu source files unchanged since the last build: their objects are kept (--fresh compiles all)\n", files.size() - todo.size(), files.size());
            saveState();   // (what is about to be compiled no longer counts as built)
            files = todo;
        }
        for (auto& e : fs::directory_iterator(o.emit / "src")) {
            if (e.path().extension() != ".c") continue;
            std::string out; bool skipping = false;
            const auto srcLines = Lines(ReadAll(e.path()));
            std::set<std::string> aside;   // functions whose definition an edit keeps apart as <name>__rm (its own prototype): no `static` of that name exists
            for (auto& l : srcLines)
                if (l.compare(0, 8, "#define ") == 0) { size_t q = l.find(' ', 8); if (q != std::string::npos && l.substr(q + 1) == l.substr(8, q - 8) + "__rm") aside.insert(l.substr(8, q - 8)); }
            for (auto line : srcLines) {
                // a dropped function emitted `static`: its declaration goes back to a plain one (else C2129 in every caller)
                const std::string st = "static __declspec(noinline) ";
                if (line.compare(0, st.size(), st) == 0) {
                    size_t c = line.find("/* 0x");
                    size_t q = line.find('(', st.size()), b = q == std::string::npos ? 0 : line.find_last_of(" *", q) + 1;
                    if ((c != std::string::npos && dropped.count(strtoull(line.c_str() + c + 3, nullptr, 16))) || (q != std::string::npos && aside.count(line.substr(b, q - b)))) line = line.substr(st.size());
                }
                uint64_t va;
                if (FnComment(line, va)) {
                    if (skipping) out += "#endif\n";
                    skipping = dropped.count(va) != 0;
                    if (skipping) out += "#if 0\n";
                }
                out += line; out += '\n';
            }
            if (skipping) out += "#endif\n";
            WriteAll(tree / "src" / e.path().filename(), out);
        }
        // compile, the biggest sources first: one slow file (minutes in cl /O1) then overlaps the rest instead of starting last
        {
            std::map<std::string, uintmax_t> sz;
            for (auto& f : files) { std::error_code e2; sz[f] = fs::file_size(tree / "src" / f, e2); }
            std::stable_sort(files.begin(), files.end(), [&](const std::string& a, const std::string& b) { return sz[a] > sz[b]; });
        }
        std::vector<std::vector<std::string>> cmds;
        std::vector<std::string> outs;
        fs::path logs = o.work / "logs";
        fs::create_directories(logs, ec);
        for (auto& f : files) {
            std::vector<std::string> c = commandFor(f);
            cmds.push_back(c);
            outs.push_back((logs / (f + ".txt")).string());
        }
        std::atomic<size_t> n{ 0 };
        std::vector<int> rcs(files.size(), 0);
        RunPool(cmds, outs, tree, std::max(1, o.jobs), [&](size_t i, int rc) {
            rcs[i] = rc;
            size_t k = ++n;
            fprintf(stderr, "[build] round %d: %zu/%zu files compiled\n", rnd, k, files.size()); fflush(stderr);
        });
        // which functions failed: map each `src/<file>(<line>): error Cnnnn` to the function around that line
        bad.clear();
        std::set<std::string> fresh;
        for (size_t i = 0; i < files.size(); ++i) {
            if (rcs[i] == 0) continue;
            const std::string& f = files[i];
            bad.push_back(f);
            std::string out = ReadAll(outs[i]);
            auto src = Lines(ReadAll(tree / "src" / f));
            bool mapped = false;
            for (auto& l : Lines(out)) {
                size_t at = l.find("src\\" + f + "("); if (at == std::string::npos) at = l.find("src/" + f + "(");
                if (at == std::string::npos) continue;
                size_t p = at + 4 + f.size() + 1;
                int line = atoi(l.c_str() + p);
                size_t e = l.find(": error C", p); if (e == std::string::npos) e = l.find(": fatal error C", p);
                if (e == std::string::npos) continue;
                mapped = true;
                std::string va;
                for (int k = 0; k < (int)src.size() && k < line; ++k) { uint64_t v; if (FnComment(src[k], v)) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); va = b; } }
                if (!va.empty() && fresh.insert(va).second)
                    errlog << "{\"va\": \"" << va << "\", \"file\": \"" << JsonEsc(f) << "\", \"error\": \"" << JsonEsc(l.substr(e + 2, 200)) << "\"}\n";
            }
            if (!mapped) fprintf(stderr, "UNMAPPED %s %s\n", f.c_str(), out.substr(out.size() > 600 ? out.size() - 600 : 0).c_str());
        }
        errlog.flush();
        for (size_t i = 0; i < files.size(); ++i) {
            if (rcs[i] != 0) continue;
            std::string drops;   // the functions of this file inside #if 0
            for (auto& l : Lines(ReadAll(tree / "src" / files[i]))) { uint64_t v; if (FnComment(l, v) && dropped.count(v)) { char b[24]; snprintf(b, sizeof b, "%s0x%llX", drops.empty() ? "" : ",", (unsigned long long)v); drops += b; } }
            state[files[i]] = { keyOf[files[i]], stampOf(files[i]), drops };
        }
        saveState();
        fprintf(stderr, "round %d: %zu files failed, %zu functions dropped\n", rnd, bad.size(), fresh.size()); fflush(stderr);
        if (bad.empty() || fresh.empty() || o.noDrop) break;
        std::ofstream e(excl, std::ios::app);
        for (auto& v : fresh) e << v << "\n";
        files = bad;
    }
    fprintf(stderr, "[build] %zu source files, %zu still failing; objects in %s\n", totalFiles, bad.size(), obj.string().c_str());
    if (!o.link) return 0;
    if (!bad.empty()) { fprintf(stderr, "[ERROR] msvcbuild --link: %zu source files still fail to compile (errors.jsonl)\n", bad.size()); return 5; }
    return MsvcLink(o, tree, obj);
}

// ---------------------------------------------------------------------------------------------------------------- bytecmp

struct CoffFn { std::string body; std::vector<uint32_t> relocs; };

// every function at the start of its own code section (cl /Gy, clang -ffunction-sections) of a COFF object
std::map<std::string, CoffFn> CoffFunctions(const std::string& d) {
    std::map<std::string, CoffFn> out;
    if (d.size() < 20) return out;
    auto u16 = [&](size_t o) { uint16_t v; memcpy(&v, d.data() + o, 2); return v; };
    auto u32 = [&](size_t o) { uint32_t v; memcpy(&v, d.data() + o, 4); return v; };
    uint16_t nsec = u16(2), opt = u16(16);
    uint32_t symoff = u32(8), nsym = u32(12);
    size_t strtab = (size_t)symoff + (size_t)nsym * 18;
    struct Sec { uint32_t size, raw, ch; std::vector<uint32_t> rel; std::vector<std::pair<uint32_t, uint16_t>> rsym; };
    std::vector<Sec> secs;
    for (uint16_t i = 0; i < nsec; ++i) {
        size_t o = 20 + opt + (size_t)i * 40;
        if (o + 40 > d.size()) break;
        Sec s{ u32(o + 16), u32(o + 20), u32(o + 36), {} };
        uint32_t rel = u32(o + 24); uint16_t nrel = u16(o + 32);
        for (uint16_t k = 0; k < nrel && rel + (size_t)k * 10 + 10 <= d.size(); ++k) { s.rel.push_back(u32(rel + (size_t)k * 10)); s.rsym.push_back({ u32(rel + (size_t)k * 10 + 4), u16(rel + (size_t)k * 10 + 8) }); }
        secs.push_back(std::move(s));
    }
    for (uint32_t i = 0; i < nsym; ++i) {
        size_t o = (size_t)symoff + (size_t)i * 18;
        if (o + 18 > d.size()) break;
        std::string nm;
        if (u32(o) == 0) { size_t so = strtab + u32(o + 4); if (so < d.size()) nm = std::string(d.c_str() + so); }
        else { nm.assign(d.data() + o, 8); nm = nm.substr(0, nm.find('\0')); }
        uint32_t val = u32(o + 8); int16_t sec; memcpy(&sec, d.data() + o + 12, 2); uint16_t typ = u16(o + 14);
        uint8_t cls = (uint8_t)d[o + 16], naux = (uint8_t)d[o + 17];
        if (sec > 0 && (typ >> 4) == 2 && (cls == 2 || cls == 3) && val == 0 && (size_t)sec <= secs.size()) {   // a function at its section's start
            const Sec& s = secs[sec - 1];
            if ((s.ch & 0x20) && (size_t)s.raw + s.size <= d.size()) {
                CoffFn f{ d.substr(s.raw, s.size), s.rel };
                out[CoffSourceName(nm)] = std::move(f);
            }
        }
        i += naux;
    }
    return out;
}

// The CodeView line tables of a /Z7 object: function name -> (code offset, source line, source file) sorted by offset.
// Each .debug$S section holds subsections; the file-checksum (0xF4) and string (0xF3) tables name the files, and each
// function's lines subsection (0xF2) starts with a SECREL relocation to that function's symbol.
struct CoffLine { uint32_t off, line; std::string file; };
std::map<std::string, std::vector<CoffLine>> CoffLines(const std::string& d) {
    std::map<std::string, std::vector<CoffLine>> out;
    if (d.size() < 20) return out;
    auto u16 = [&](size_t o) { uint16_t v = 0; if (o + 2 <= d.size()) memcpy(&v, d.data() + o, 2); return v; };
    auto u32 = [&](size_t o) { uint32_t v = 0; if (o + 4 <= d.size()) memcpy(&v, d.data() + o, 4); return v; };
    uint16_t nsec = u16(2), opt = u16(16);
    uint32_t symoff = u32(8), nsym = u32(12);
    size_t strtab = (size_t)symoff + (size_t)nsym * 18;
    auto symName = [&](uint32_t i) {
        size_t o = (size_t)symoff + (size_t)i * 18; std::string nm;
        if (o + 18 > d.size()) return nm;
        if (u32(o) == 0) { size_t so = strtab + u32(o + 4); if (so < d.size()) nm = std::string(d.c_str() + so); }
        else { nm.assign(d.data() + o, 8); nm = nm.substr(0, nm.find('\0')); }
        return nm;
    };
    struct Sec { uint32_t raw, size; std::map<uint32_t, uint32_t> secrel; };   // secrel: field offset -> symbol index
    std::vector<Sec> dbg;
    for (uint16_t i = 0; i < nsec; ++i) {
        size_t o = 20 + opt + (size_t)i * 40;
        if (o + 40 > d.size()) break;
        if (d.compare(o, 8, std::string(".debug$S", 8)) != 0) continue;
        Sec s{ u32(o + 20), u32(o + 16), {} };
        if ((size_t)s.raw + s.size > d.size() || s.size < 4 || u32(s.raw) != 4) continue;
        uint32_t rel = u32(o + 24); uint16_t nrel = u16(o + 32);
        for (uint16_t k = 0; k < nrel; ++k) { size_t r = rel + (size_t)k * 10; if (u16(r + 8) == 0x000B) s.secrel[u32(r)] = u32(r + 4); }
        dbg.push_back(std::move(s));
    }
    // pass 1: the file tables
    std::string strs; size_t chkRaw = 0, chkSize = 0;
    for (auto& s : dbg) for (size_t p = 4; p + 8 <= s.size;) {
        uint32_t ty = u32(s.raw + p), len = u32(s.raw + p + 4);
        if (p + 8 + len > s.size) break;
        if (ty == 0xF3) strs = d.substr(s.raw + p + 8, len);
        if (ty == 0xF4) { chkRaw = s.raw + p + 8; chkSize = len; }
        p += 8 + ((len + 3) & ~3u);
    }
    auto fileName = [&](uint32_t id) {
        if (!chkSize || id + 6 > chkSize) return std::string();
        uint32_t no = u32(chkRaw + id);
        return no < strs.size() ? std::string(strs.c_str() + no) : std::string();
    };
    // pass 2: each function's lines
    for (auto& s : dbg) for (size_t p = 4; p + 8 <= s.size;) {
        uint32_t ty = u32(s.raw + p), len = u32(s.raw + p + 4);
        if (p + 8 + len > s.size) break;
        size_t q = s.raw + p + 8, end = q + len;
        if (ty == 0xF2 && len >= 12) {
            auto it = s.secrel.find((uint32_t)(p + 8));
            if (it != s.secrel.end()) {
                auto& v = out[CoffSourceName(symName(it->second))];
                bool cols = u16(q + 6) & 1;
                for (size_t b = q + 12; b + 12 <= end;) {
                    std::string f = fileName(u32(b)); uint32_t nl = u32(b + 4), cb = u32(b + 8);
                    for (uint32_t k = 0; k < nl && b + 12 + (size_t)k * 8 + 8 <= end; ++k)
                        v.push_back({ u32(b + 12 + (size_t)k * 8), u32(b + 12 + (size_t)k * 8 + 4) & 0xFFFFFF, f });
                    if (cb < 12) break;
                    b += cb; (void)cols;   // cbBlock covers the column records too
                }
            }
        }
        p += 8 + ((len + 3) & ~3u);
    }
    for (auto& [n, v] : out) std::stable_sort(v.begin(), v.end(), [](const CoffLine& a, const CoffLine& b) { return a.off < b.off; });
    return out;
}

// The stack locals of each function in a /Z7 object (S_REGREL32 records relative to rsp, CV_AMD64_RSP = 335):
// function name -> (rsp offset, local name) sorted by offset. The records follow the function's S_GPROC32_ID.
std::map<std::string, std::vector<std::pair<uint32_t, std::string>>> CoffLocals(const std::string& d) {
    std::map<std::string, std::vector<std::pair<uint32_t, std::string>>> out;
    if (d.size() < 20) return out;
    auto u16 = [&](size_t o) { uint16_t v = 0; if (o + 2 <= d.size()) memcpy(&v, d.data() + o, 2); return v; };
    auto u32 = [&](size_t o) { uint32_t v = 0; if (o + 4 <= d.size()) memcpy(&v, d.data() + o, 4); return v; };
    uint16_t nsec = u16(2), opt = u16(16);
    for (uint16_t i = 0; i < nsec; ++i) {
        size_t o = 20 + opt + (size_t)i * 40;
        if (o + 40 > d.size() || d.compare(o, 8, std::string(".debug$S", 8)) != 0) continue;
        uint32_t raw = u32(o + 20), size = u32(o + 16);
        if ((size_t)raw + size > d.size() || size < 4 || u32(raw) != 4) continue;
        for (size_t p = 4; p + 8 <= size;) {
            uint32_t ty = u32(raw + p), len = u32(raw + p + 4);
            if (p + 8 + len > size) break;
            if (ty == 0xF1) {
                std::string fn;
                for (size_t q = raw + p + 8, e = q + len; q + 4 <= e;) {
                    uint16_t rl = u16(q), rt = u16(q + 2);
                    if (rl < 2) break;
                    size_t b = q + 4;
                    if ((rt == 0x1147 || rt == 0x1146 || rt == 0x1110 || rt == 0x110F) && b + 35 <= q + 2 + rl) fn = std::string(d.c_str() + b + 35);
                    else if (rt == 0x1111 && u16(b + 8) == 335 && !fn.empty()) out[CoffSourceName(fn)].push_back({ u32(b), std::string(d.c_str() + b + 10) });
                    q += 2 + rl;
                }
            }
            p += 8 + ((len + 3) & ~3u);
        }
    }
    for (auto& [n, v] : out) std::sort(v.begin(), v.end());
    return out;
}

struct Insn { std::string mnem, norm; };

class Disasm {
public:
    Disasm() {
        ok_ = cs_open(CS_ARCH_X86, CS_MODE_64, &cs_) == CS_ERR_OK;
        for (int r = 1; ok_ && r < X86_REG_ENDING; ++r) if (const char* n = cs_reg_name(cs_, r)) regs_.insert(n);
    }
    ~Disasm() { if (ok_) cs_close(&cs_); }
    std::vector<Insn> run(const std::string& b) {
        std::vector<Insn> v;
        if (!ok_) return v;
        cs_insn* ins = nullptr;
        size_t n = cs_disasm(cs_, (const uint8_t*)b.data(), b.size(), 0, 0, &ins);
        for (size_t i = 0; i < n; ++i) v.push_back({ ins[i].mnemonic, norm(ins[i].mnemonic, ins[i].op_str) });
        if (n) cs_free(ins, n);
        return v;
    }
private:
    // registers -> size class; a branch / call target -> T; a RIP-relative displacement -> rip+D (relocated)
    std::string norm(const std::string& m, const std::string& ops) {
        bool branch = m == "call" || m[0] == 'j' || m.compare(0, 4, "loop") == 0;
        if (branch && ops.compare(0, 2, "0x") == 0 && ops.find_first_not_of("0123456789abcdefx") == std::string::npos) return m + " T";
        std::string o; o.reserve(ops.size());
        for (size_t i = 0; i < ops.size();) {
            if (isalnum((unsigned char)ops[i])) {
                size_t j = i; while (j < ops.size() && isalnum((unsigned char)ops[j])) ++j;
                std::string w = ops.substr(i, j - i);
                if (w == "rip" && j + 3 < ops.size() && (ops.compare(j, 3, " + ") == 0 || ops.compare(j, 3, " - ") == 0)) {
                    size_t k = j + 3; while (k < ops.size() && isalnum((unsigned char)ops[k])) ++k;
                    o += "rip+D"; i = k; continue;
                }
                o += regs_.count(w) ? cls(w) : w;
                i = j;
            } else o += ops[i++];
        }
        return m + " " + o;
    }
    static std::string cls(const std::string& r) {
        if (r[0] == 'x' || r[0] == 'y' || r[0] == 'z') return r.compare(1, 2, "mm") == 0 ? std::string(1, r[0]) + "mm" : "R";
        static const std::set<std::string> r64{ "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip" };
        if (r64.count(r) || (r[0] == 'r' && isdigit((unsigned char)r.back()))) return "R64";
        if (r[0] == 'e' || r.back() == 'd') return "R32";
        if (r.back() == 'l' || r.back() == 'h' || r.back() == 'b') return "R8";
        return "R16";
    }
    csh cs_ = 0;
    bool ok_ = false;
    std::unordered_set<std::string> regs_;
};

// 2*M / (n+m) with M the longest common subsequence of the two mnemonic lists (difflib's ratio, as bytecmp.py used it).
double Similarity(const std::vector<Insn>& a, const std::vector<Insn>& b) {
    if (a.empty() || b.empty()) return 0.0;
    size_t n = a.size(), m = b.size();
    size_t match = 0;
    if (n * m <= 25'000'000) {
        std::vector<uint32_t> prev(m + 1, 0), cur(m + 1, 0);
        for (size_t i = 1; i <= n; ++i) {
            for (size_t j = 1; j <= m; ++j) cur[j] = a[i - 1].mnem == b[j - 1].mnem ? prev[j - 1] + 1 : std::max(prev[j], cur[j - 1]);
            std::swap(prev, cur);
        }
        match = prev[m];
    } else {   // very large functions: the shared mnemonics, order ignored
        std::unordered_map<std::string, long> c;
        for (auto& x : a) ++c[x.mnem];
        for (auto& x : b) if (c[x.mnem]-- > 0) ++match;
    }
    return 2.0 * (double)match / (double)(n + m);
}

struct Pe {
    std::string b;
    uint64_t base = 0;
    struct S { uint32_t vs, va, rs, ra; };
    std::vector<S> secs;
    bool load(const std::string& path) {
        b = ReadAll(path);
        if (b.size() < 0x40) return false;
        uint32_t e; memcpy(&e, b.data() + 0x3C, 4);
        if ((size_t)e + 0x108 > b.size()) return false;
        uint16_t nsec, osz; memcpy(&nsec, b.data() + e + 6, 2); memcpy(&osz, b.data() + e + 20, 2);
        memcpy(&base, b.data() + e + 24 + 24, 8);
        for (int i = 0; i < nsec; ++i) { S s; memcpy(&s, b.data() + e + 24 + osz + 40 * i + 8, 16); secs.push_back(s); }
        return true;
    }
    std::string at(uint32_t rva, uint32_t n) const {
        for (auto& s : secs) {
            if (rva >= s.va && rva < s.va + std::max(s.vs, s.rs)) {
                uint32_t o = rva - s.va;
                std::string r = o < s.rs ? b.substr((size_t)s.ra + o, std::min<uint32_t>(n, s.rs - o)) : std::string();
                r.resize(n, '\0');
                return r;
            }
        }
        return std::string();
    }
};

} // namespace

int RunMsvcBuildVerb(int argc, char** argv) {
    if (argc < 4) { fprintf(stderr, "usage: reverseme msvcbuild <emit dir> <work dir> [--jobs N] [--flags \"<cl flags>\"] [--cl <cl or wrapper>] [--msvc-ver V] [--lang c|cpp] [--no-file-flags] [--no-drop] [--link] [--files a.c,b.c]\n"); return 1; }
    BuildOpts o;
    o.emit = argv[2]; o.work = argv[3];
    std::string cl;
    for (int i = 4; i < argc; ++i) {
        std::string a = argv[i];
        auto val = [&]() -> std::string { return i + 1 < argc ? argv[++i] : std::string(); };
        if (a == "--jobs" || a == "-j") o.jobs = atoi(val().c_str());
        else if (a == "--flags") o.flags = Words(val());
        else if (a == "--cl") cl = val();
        else if (a == "--msvc-ver") { std::string v = val();
#ifdef _WIN32
            _putenv_s("RM_MSVC_VER", v.c_str());
#else
            setenv("RM_MSVC_VER", v.c_str(), 1);   // read by the wine wrapper (tools/msvc/cl.sh, cl_wine.sh)
#endif
        }
        else if (a == "--lang") o.lang = val();
        else if (a == "--file-flags") o.fileFlags = true;
        else if (a == "--no-file-flags") o.fileFlags = false;
        else if (a == "--no-drop") o.noDrop = true;
        else if (a == "--link") o.link = true;
        else if (a == "--fresh") o.fresh = true;
        else if (a == "--files") { std::string f = val(); std::stringstream ss(f); std::string x; while (std::getline(ss, x, ',')) if (!x.empty()) o.files.push_back(x); }
    }
    o.cl = FindCl(cl);
    std::error_code ec;
    o.emit = fs::absolute(o.emit, ec); o.work = fs::absolute(o.work, ec);   // each compile runs in the work tree: logs need full paths
    return MsvcBuild(o);
}

int RunByteCmpVerb(const std::string& pePath, const std::string& module, const std::vector<std::pair<uint32_t, uint32_t>>& fns, int argc, char** argv) {
    if (argc < 5) { fprintf(stderr, "usage: reverseme bytecmp <module> <emit dir> <obj dir> [--rows rows.json]\n"); return 1; }
    fs::path emit = argv[3], objDir = argv[4];
    fs::path outPath = objDir.parent_path() / "rows.json";
    for (int i = 5; i + 1 < argc; ++i) if (std::string(argv[i]) == "--rows") outPath = argv[i + 1];   // (--out is the CLI-wide "save what it prints")
    Pe pe;
    if (!pe.load(pePath)) { fprintf(stderr, "[ERROR] bytecmp: cannot read %s\n", pePath.c_str()); return 2; }
    std::unordered_map<uint64_t, uint32_t> size;   // VA -> function size
    for (auto& [b, e] : fns) if (e > b) size[pe.base + b] = e - b;
    // name -> VA from the `/* 0x18... */` comment before each definition
    std::unordered_map<std::string, uint64_t> nameVa;
    if (!fs::is_directory(emit / "src")) { fprintf(stderr, "[ERROR] bytecmp: %s has no src/ (run emit first)\n", emit.string().c_str()); return 2; }
    if (!fs::is_directory(objDir)) { fprintf(stderr, "[ERROR] bytecmp: no object directory %s (run msvcbuild first)\n", objDir.string().c_str()); return 2; }
    for (auto& e : fs::directory_iterator(emit / "src")) {
        if (e.path().extension() != ".c") continue;
        uint64_t va = 0; bool want = false;
        for (auto& l : Lines(ReadAll(e.path()))) {
            uint64_t v;
            if (FnComment(l, v)) { va = v; want = true; continue; }
            if (!want || l.empty() || l[0] == ' ' || l[0] == '\t' || l[0] == '/' || l[0] == '#' || l.compare(0, 6, "RM_GS(") == 0 || l.compare(0, 9, "RM_PROBE(") == 0) continue;
            for (size_t i = 0; i < l.size(); ++i) {
                if (!(isalpha((unsigned char)l[i]) || l[i] == '_')) continue;
                size_t j = i; while (j < l.size() && (isalnum((unsigned char)l[j]) || l[j] == '_')) ++j;
                size_t k = j; while (k < l.size() && l[k] == ' ') ++k;
                if (k < l.size() && l[k] == '(') {
                    std::string ident = l.substr(i, j - i);
                    if (ident == "__declspec" || ident == "__attribute__") {
                        int depth = 1;
                        while (++k < l.size() && depth) {
                            if (l[k] == '(') ++depth;
                            else if (l[k] == ')') --depth;
                        }
                        i = k - 1;
                        continue;
                    }
                    nameVa[ident] = va;
                    want = false;
                    break;
                }
                i = j;
            }
        }
    }
    std::vector<fs::path> objs;
    for (auto& e : fs::directory_iterator(objDir)) if (e.path().extension() == ".obj" || e.path().extension() == ".o") objs.push_back(e.path());
    std::sort(objs.begin(), objs.end());
    Disasm dis;
    std::string json = "[";
    size_t n = 0, exact = 0, reloc = 0, regs = 0;
    auto report = [&] {
        fprintf(stderr, "[bytecmp-results] %zu %zu %zu\n", n, reloc, regs);
    };
    uint64_t totO = 0, totN = 0;
    for (size_t oi = 0; oi < objs.size(); ++oi) {
        for (auto& [nm, fn] : CoffFunctions(ReadAll(objs[oi]))) {
            auto v = nameVa.find(nm);
            if (v == nameVa.end()) continue;
            auto sz = size.find(v->second);
            if (sz == size.end()) continue;
            std::string orig = pe.at((uint32_t)(v->second - pe.base), sz->second);
            bool ex = orig == fn.body;
            bool exr = ex;
            if (!ex && orig.size() == fn.body.size()) {   // equal once the 4-byte fields relocations patch are zeroed
                std::string a = orig, b = fn.body;
                for (uint32_t r : fn.relocs) for (uint32_t k = r; k < r + 4 && k < a.size(); ++k) a[k] = b[k] = 0;
                exr = a == b;
            }
            auto ia = dis.run(orig), ib = dis.run(fn.body);
            bool ro = exr;
            if (!ro && ia.size() == ib.size()) { ro = true; for (size_t k = 0; k < ia.size() && ro; ++k) ro = ia[k].norm == ib[k].norm; }
            double sim = Similarity(ia, ib);
            // (the name outside the fixed buffer: a C++ name runs to hundreds of characters and cut the row off mid-string)
            char buf[256];
            snprintf(buf, sizeof buf, "%s{\"va\": %llu, \"name\": \"", n ? ",\n " : "", (unsigned long long)v->second);
            json += buf;
            json += JsonEsc(nm);
            snprintf(buf, sizeof buf, "\", \"orig\": %zu, \"new\": %zu, \"exact\": %s, \"exact_reloc\": %s, \"regs_only\": %s, \"sim\": %.4f, \"ni_orig\": %zu, \"ni_new\": %zu}",
                     orig.size(), fn.body.size(), ex ? "true" : "false", exr ? "true" : "false", ro ? "true" : "false", sim, ia.size(), ib.size());
            json += buf;
            ++n; exact += ex; reloc += exr; regs += ro && !exr;
            totO += orig.size(); totN += fn.body.size();
            if (n == 1 || n % 100 == 0) report();
        }
        if ((oi + 1) % 4 == 0 || oi + 1 == objs.size()) { fprintf(stderr, "[bytecmp] %zu/%zu objects compared\n", oi + 1, objs.size()); fflush(stderr); }
    }
    report();
    json += "]\n";
    if (!WriteAll(outPath, json)) { fprintf(stderr, "[ERROR] bytecmp: cannot write %s\n", outPath.string().c_str()); return 2; }
    printf("functions compared: %zu (%s)\n", n, module.c_str());
    if (n == 0) { printf("no compiled function matched the tree: check that <obj dir> holds the compiled objects of <emit dir>\n"); return 3; }
    printf("byte-identical: %zu\nbyte-identical outside relocation fields: %zu\nsame instructions, registers only differ: %zu\n", exact, reloc, regs);
    printf("total code bytes: stock %llu, rebuilt %llu (%.2fx)\nrows: %s\n", (unsigned long long)totO, (unsigned long long)totN, totO ? (double)totN / (double)totO : 0.0, outPath.string().c_str());
    return 0;
}

// ---------------------------------------------------------------------------------------------------------------- recomp1
// One function, many candidate C bodies, one cl run: the fast verify loop of the edit search (tools/edit_model, tools/permute).

namespace {

// Instruction text for the aligned diff: capstone's text with RIP displacements masked (relocated) and branch targets
// inside the function as L_<off>, outside it as T (a relocated call / jump)
struct DInsn { std::string text, norm; uint32_t off = 0, len = 0; bool reloc = false; int64_t tgt = -1; };   // tgt: a local branch's target offset   // reloc: (object side) a relocation field lies in it

// the text with every number replaced by '#': an instruction whose immediate / displacement is a relocation field matches
// whatever value the linker writes there (`mov r8d, 0x750` in the image, `mov r8d, 0` + a relocation in the object)
std::string StripNums(const std::string& t) {
    std::string o; o.reserve(t.size());
    for (size_t i = 0; i < t.size();) {
        if (isdigit((unsigned char)t[i]) && (i == 0 || !isalpha((unsigned char)t[i - 1]))) { size_t j = i; if (t.compare(i, 2, "0x") == 0) j += 2; while (j < t.size() && isxdigit((unsigned char)t[j])) ++j; o += '#'; i = j; }
        else o += t[i++];
    }
    return o;
}

std::vector<DInsn> DisasmText(const std::string& b, const std::vector<uint32_t>* relocs = nullptr) {
    std::vector<DInsn> v;
    csh cs; if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return v;
    std::unordered_set<std::string> regs; for (int r = 1; r < X86_REG_ENDING; ++r) if (const char* n = cs_reg_name(cs, r)) regs.insert(n);
    cs_insn* ins = nullptr;
    size_t n = cs_disasm(cs, (const uint8_t*)b.data(), b.size(), 0, 0, &ins);
    for (size_t i = 0; i < n; ++i) {
        std::string m = ins[i].mnemonic, ops = ins[i].op_str, t;
        bool branch = m == "call" || m[0] == 'j' || m.compare(0, 4, "loop") == 0;
        // (capstone prints a target below 10 in decimal: `call 9`)
        bool num = !ops.empty() && (ops.compare(0, 2, "0x") == 0 ? ops.find_first_not_of("0123456789abcdefx") == std::string::npos : ops.find_first_not_of("0123456789") == std::string::npos);
        if (branch && num) {
            uint64_t tg = strtoull(ops.c_str(), nullptr, 0);
            // an object's branch to another function: its rel32 is a relocation (unresolved 0 reads as the next instruction)
            bool rel = false;
            if (relocs) for (uint32_t r : *relocs) if (r >= ins[i].address && r < ins[i].address + ins[i].size) { rel = true; break; }
            char lb[32]; if (!rel && tg < b.size() && m != "call") snprintf(lb, sizeof lb, "L_%llX", (unsigned long long)tg); else snprintf(lb, sizeof lb, "T");
            t = m + " " + lb;
        } else {
            for (size_t k = 0; k < ops.size();) {
                if (ops.compare(k, 6, "rip + ") == 0 || ops.compare(k, 6, "rip - ") == 0) { size_t q = k + 6; while (q < ops.size() && isalnum((unsigned char)ops[q])) ++q; t += "rip+D"; k = q; continue; }
                if (ops.compare(k, 4, "rip]") == 0) { t += "rip+D"; k += 3; continue; }   // an object's unresolved displacement: 0
                t += ops[k++];
            }
            t = m + (t.empty() ? "" : " " + t);
        }
        // the register-class form (bytecmp's regs_only) for alignment
        std::string nm = m + " ";
        for (size_t k = 0; k < t.size() && t.size() > m.size();) {
            if (k < m.size() + 1) { k = m.size() + 1; continue; }
            if (isalnum((unsigned char)t[k])) { size_t j = k; while (j < t.size() && isalnum((unsigned char)t[j])) ++j; std::string w = t.substr(k, j - k);
                if (regs.count(w)) { bool x = w[0] == 'x' || w[0] == 'y' || w[0] == 'z'; nm += x && w.compare(1, 2, "mm") == 0 ? std::string(1, w[0]) + "mm" : "R"; } else nm += w;
                k = j; } else nm += t[k++];
        }
        bool rl = false;
        if (relocs) for (uint32_t r : *relocs) if (r >= ins[i].address && r < ins[i].address + ins[i].size) { rl = true; break; }
        int64_t tgt = -1;
        if (branch && num && t.size() > m.size() + 3 && t.compare(m.size() + 1, 2, "L_") == 0) tgt = (int64_t)strtoull(ops.c_str(), nullptr, 0);
        v.push_back({ t, nm, (uint32_t)ins[i].address, (uint32_t)ins[i].size, rl, tgt });
    }
    if (n) cs_free(ins, n);
    cs_close(&cs);
    return v;
}

// Aligned listing of original vs rebuilt (LCS over the register-class form): "  " same, "~ " same shape (registers differ),
// "- " only in the original, "+ " only in the rebuild. Returns the edit count (inserted + removed + changed lines).
struct DiffRow { char tag; int ai, bi; };   // tag ' ' '~' '-' '+'; ai / bi: instruction index, -1 when absent

// Compare corresponding bytes within aligned instructions, normalizing object relocations.
static size_t MatchingBytes(const std::string& orig, const std::vector<DInsn>& a,
                            const std::string& body, const std::vector<DInsn>& b,
                            const std::vector<uint32_t>& relocs, const std::vector<DiffRow>& rows) {
    std::vector<bool> relocated(body.size());
    for (size_t r : relocs)
        for (size_t k = r; k < r + 4 && k < body.size(); ++k) relocated[k] = true;
    size_t matched = 0;
    for (const auto& row : rows) {
        if (row.ai < 0 || row.bi < 0) continue;
        const auto& x = a[row.ai];
        const auto& y = b[row.bi];
        for (uint32_t k = 0; k < std::min(x.len, y.len); ++k)
            matched += orig[x.off + k] == body[y.off + k] || relocated[y.off + k];
    }
    return matched;
}

size_t AlignedDiff(const std::vector<DInsn>& a, const std::vector<DInsn>& b, std::string* out, size_t* shapeOut = nullptr, std::vector<DiffRow>* rowsOut = nullptr) {
    size_t n = a.size(), m = b.size();
    if (n * m > 16'000'000) { if (out) *out += "  (too large to align: " + std::to_string(n) + " x " + std::to_string(m) + " instructions)\n"; if (shapeOut) *shapeOut = n + m; return n + m; }
    // same shape: equal register-class form, or equal but for the numbers where the object has a relocation field
    std::vector<std::string> as(n), bs(m);
    for (size_t i = 0; i < n; ++i) as[i] = StripNums(a[i].norm);
    for (size_t j = 0; j < m; ++j) bs[j] = b[j].reloc ? StripNums(b[j].norm) : std::string();
    // a local branch aligns by mnemonic (`jbe L`): its target offset moves whenever code before it changes length; after
    // alignment it is the same only when both targets are aligned instructions of each other
    auto lab = [](const DInsn& x) { return x.tgt >= 0 ? x.norm.substr(0, x.norm.find(' ')) + " L" : x.norm; };
    std::vector<std::string> ka(n), kb(m);
    for (size_t i = 0; i < n; ++i) ka[i] = lab(a[i]);
    for (size_t j = 0; j < m; ++j) kb[j] = lab(b[j]);
    auto eq = [&](size_t i, size_t j) { return ka[i] == kb[j] || (b[j].reloc && as[i] == bs[j]); };
    std::vector<uint32_t> L((n + 1) * (m + 1), 0);
    for (size_t i = n; i-- > 0;) for (size_t j = m; j-- > 0;)
        L[i * (m + 1) + j] = eq(i, j) ? L[(i + 1) * (m + 1) + j + 1] + 1 : std::max(L[(i + 1) * (m + 1) + j], L[i * (m + 1) + j + 1]);
    size_t i = 0, j = 0, edits = 0, shape = 0;   // shape: inserted + removed (the "~" lines differ only in registers / numbers)
    char buf[64];
    auto line = [&](const char* tag, const DInsn* x, const DInsn* y) {
        if (rowsOut) rowsOut->push_back({ tag[0], x ? (int)(x - a.data()) : -1, y ? (int)(y - b.data()) : -1 });
        if (!out) return;
        snprintf(buf, sizeof buf, "%s%5X %5s  ", tag, x ? x->off : 0, "");
        if (!x) snprintf(buf, sizeof buf, "%s%5s %5X  ", tag, "", y->off);
        *out += buf; *out += x ? x->text : y->text;
        if (x && y && x->text != y->text) { *out += "   | "; *out += y->text; }
        *out += "\n";
    };
    std::vector<std::pair<int, int>> pr;   // the alignment: (a index | -1, b index | -1)
    while (i < n && j < m) {
        if (eq(i, j)) pr.push_back({ (int)i++, (int)j++ });
        else if (L[(i + 1) * (m + 1) + j] >= L[i * (m + 1) + j + 1]) pr.push_back({ (int)i++, -1 });
        else pr.push_back({ -1, (int)j++ });
    }
    while (i < n) pr.push_back({ (int)i++, -1 });
    while (j < m) pr.push_back({ -1, (int)j++ });
    std::unordered_map<uint32_t, int> aAt, bAt; std::vector<int> a2b(n, -1);
    for (size_t q = 0; q < n; ++q) aAt[a[q].off] = (int)q;
    for (size_t q = 0; q < m; ++q) bAt[b[q].off] = (int)q;
    for (auto& [x, y] : pr) if (x >= 0 && y >= 0) a2b[x] = y;
    uint32_t aEnd = n ? a[n - 1].off + a[n - 1].len : 0, bEnd = m ? b[m - 1].off + b[m - 1].len : 0;
    auto sameTarget = [&](const DInsn& x, const DInsn& y) {
        auto ix = aAt.find((uint32_t)x.tgt), iy = bAt.find((uint32_t)y.tgt);
        if (ix != aAt.end() && iy != bAt.end()) return a2b[ix->second] == iy->second;
        return (uint64_t)x.tgt == aEnd && (uint64_t)y.tgt == bEnd;   // (both to the end)
    };
    for (auto& [x, y] : pr) {
        if (x >= 0 && y >= 0) {
            const DInsn &p = a[x], &q = b[y];
            bool same = p.tgt >= 0 && q.tgt >= 0 ? sameTarget(p, q)
                      : p.text == q.text || (q.reloc && StripNums(p.text) == StripNums(q.text));
            if (!same) ++edits;
            line(same ? "  " : "~ ", &p, &q);
        } else if (x >= 0) { line("- ", &a[x], nullptr); ++edits; ++shape; }
        else { line("+ ", nullptr, &b[y]); ++edits; ++shape; }
    }
    if (shapeOut) *shapeOut = shape;
    return edits;
}

// The aligned rows grouped into hunks -- runs of mismatched rows (~ - +) with fewer than 3 matching rows between them --
// each tied to the candidate's C lines through the rebuild's line table (`file`: the candidate's #line name). A row
// only in the original takes the line of the rebuilt row before it (or after it, at the start). JSON objects
// {"lo","hi","edits","listing"} joined with commas (json) or a text block appended to *text.
std::string Hunks(const std::vector<DInsn>& a, const std::vector<DInsn>& b, const std::vector<DiffRow>& rows,
                  const std::vector<CoffLine>& lt, const std::string& file, bool json, std::string* text,
                  const std::vector<std::pair<uint32_t, std::string>>* locals = nullptr) {
    // `[rsp + 0x12c]` -> "v1+0x10C": the rebuild's local whose slot the address falls in (the last one at or below it)
    auto stackNote = [&](const std::string& t) {
        std::string note;
        if (!locals || locals->empty()) return note;
        for (size_t k = t.find("[rsp"); k != std::string::npos; k = t.find("[rsp", k + 1)) {
            uint32_t x = 0; size_t q = k + 4;
            if (t.compare(q, 3, " + ") == 0) x = (uint32_t)strtoul(t.c_str() + q + 3, nullptr, 0); else if (t[q] != ']') continue;
            const std::pair<uint32_t, std::string>* hit = nullptr;
            for (auto& l : *locals) if (l.first <= x) hit = &l;
            if (!hit) continue;
            char nb[96]; if (x == hit->first) snprintf(nb, sizeof nb, "rsp+0x%X = %s", x, hit->second.c_str()); else snprintf(nb, sizeof nb, "rsp+0x%X = %s+0x%X", x, hit->second.c_str(), x - hit->first);
            note += note.empty() ? "   ; " : ", "; note += nb;
        }
        return note;
    };
    auto lineOf = [&](uint32_t off) {
        uint32_t ln = 0;
        for (auto& e : lt) {   // (the table names files by full path: z:\\...\\r1\\cand0)
            if (e.off > off) break;
            size_t f = e.file.size() >= file.size() ? e.file.size() - file.size() : std::string::npos;
            if (e.line && f != std::string::npos && e.file.compare(f, file.size(), file) == 0 && (f == 0 || e.file[f - 1] == '\\' || e.file[f - 1] == '/')) ln = e.line;
        }
        return ln;
    };
    std::vector<uint32_t> ln(rows.size(), 0);
    for (size_t r = 0; r < rows.size(); ++r) if (rows[r].bi >= 0) ln[r] = lineOf(b[rows[r].bi].off);
    for (size_t r = 1; r < rows.size(); ++r) if (rows[r].bi < 0) ln[r] = ln[r - 1];
    for (size_t r = rows.size(); r-- > 1;) if (!ln[r - 1]) ln[r - 1] = ln[r];
    std::string o; int nh = 0;
    for (size_t r = 0; r < rows.size();) {
        if (rows[r].tag == ' ') { ++r; continue; }
        size_t s = r, e = r, gap = 0;
        for (size_t q = r + 1; q < rows.size(); ++q) {
            if (rows[q].tag == ' ') { if (++gap >= 3) break; continue; }
            gap = 0; e = q;
        }
        uint32_t lo = 0, hi = 0; size_t ed = 0;
        for (size_t q = s; q <= e; ++q) { if (rows[q].tag != ' ') ++ed; if (ln[q]) { lo = lo ? std::min(lo, ln[q]) : ln[q]; hi = std::max(hi, ln[q]); } }
        std::string lst;
        for (size_t q = s >= 2 ? s - 2 : 0; q < std::min(rows.size(), e + 3); ++q) {
            const DInsn* x = rows[q].ai >= 0 ? &a[rows[q].ai] : nullptr; const DInsn* y = rows[q].bi >= 0 ? &b[rows[q].bi] : nullptr;
            char buf[48]; snprintf(buf, sizeof buf, "%c L%-4u ", rows[q].tag, ln[q]);
            lst += buf;
            if (rows[q].tag == '+') lst += std::string(40, ' ') + "| " + y->text + stackNote(y->text);
            else { std::string t = x->text; if (t.size() < 40) t.resize(40, ' '); lst += t; if (rows[q].tag == '~' || rows[q].tag == ' ') { if (y && y->text != x->text) lst += "| " + y->text; } lst += stackNote(y ? y->text : x->text); }
            lst += "\n";
        }
        if (json) { if (nh) o += ", "; o += "{\"lo\": " + std::to_string(lo) + ", \"hi\": " + std::to_string(hi) + ", \"edits\": " + std::to_string(ed) + ", \"listing\": \"" + JsonEsc(lst) + "\"}"; }
        else if (text) { *text += "  hunk " + std::to_string(nh) + ": C lines " + std::to_string(lo) + "-" + std::to_string(hi) + ", " + std::to_string(ed) + " edits  (original | rebuild)\n" + lst; }
        ++nh; r = e + 1;
    }
    return o;
}

std::string MakefileVal(const std::string& mk, const char* key) {   // `KEY ?= value`
    std::string k = std::string(key) + " ?=";
    for (auto& l : Lines(mk)) if (l.compare(0, k.size(), k) == 0) { std::string v = l.substr(k.size()); while (!v.empty() && v[0] == ' ') v.erase(0, 1); return v; }
    return std::string();
}

} // namespace

// EmitBehave.cpp: one object function run against the original (behavecmp's check), through an opaque environment
struct BehaveEnv;
BehaveEnv* OpenBehaveEnv(const std::string& pePath, const fs::path& emit);
void CloseBehaveEnv(BehaveEnv* e);
int BehaveOne(BehaveEnv& env, const std::string& objData, const std::string& sym, uint64_t va, uint32_t origLen, int seeds, std::string& why);
int BehaveQuick(BehaveEnv& env, const std::string& objData, const std::string& sym, uint64_t va, uint32_t origLen, int seeds, std::string& why);

int RunRecomp1Verb(const std::string& pePath, const std::string& module, const std::vector<std::pair<uint32_t, uint32_t>>& fns, int argc, char** argv) {
    const char* usage = "usage: reverseme recomp1 <module> <emit dir> <rva|va> [--cand F.c]... [--explain] [--lines] [--behave [--seeds N]] [--json] [--no-pch]\n";
    if (argc < 5) { fputs(usage, stderr); return 1; }
    fs::path emit = fs::absolute(argv[3]);
    uint64_t want = strtoull(argv[4], nullptr, 0);
    std::vector<std::string> candFiles; bool explain = false, json = false, pch = true, lines = false, behave = false; int seeds = 8;
    for (int i = 5; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--cand" && i + 1 < argc) candFiles.push_back(argv[++i]);
        else if (a == "--explain") explain = true;
        else if (a == "--lines") lines = true;
        else if (a == "--behave") behave = true;
        else if (a == "--seeds" && i + 1 < argc) seeds = std::max(1, atoi(argv[++i]));
        else if (a == "--json") json = true;
        else if (a == "--no-pch") pch = false;
        else { fputs(usage, stderr); return 1; }
    }
    Pe pe;
    if (!pe.load(pePath)) { fprintf(stderr, "[ERROR] recomp1: cannot read %s\n", pePath.c_str()); return 2; }
    uint32_t rva = (uint32_t)(want >= pe.base ? want - pe.base : want);
    uint64_t va = pe.base + rva;
    uint32_t fsize = 0;
    for (auto& [b, e] : fns) if (b == rva && e > b) { fsize = e - b; break; }
    if (!fsize) { fprintf(stderr, "[ERROR] recomp1: no function starts at rva 0x%X\n", rva); return 2; }
    fs::path tree = emit / "build" / "tree";
    if (!fs::exists(tree / "externs.h")) { fprintf(stderr, "[ERROR] recomp1: %s has no build/tree/externs.h (run msvcbuild first)\n", emit.string().c_str()); return 2; }
    // the function's source file (manifest.jsonl) and its region in it (from its RM:fn marker to the next function's comment)
    char vs[32]; snprintf(vs, sizeof vs, "\"va\":\"0x%llX\"", (unsigned long long)va);
    std::string file;
    for (auto& l : Lines(ReadAll(emit / "manifest.jsonl"))) {
        if (l.find(vs) == std::string::npos) continue;
        size_t f = l.find("\"file\":\""); if (f != std::string::npos) file = l.substr(f + 8, l.find('"', f + 8) - f - 8);
        break;
    }
    if (file.empty()) { fprintf(stderr, "[ERROR] recomp1: 0x%llX is not in %s/manifest.jsonl\n", (unsigned long long)va, emit.string().c_str()); return 2; }
    std::string region, name;
    // A function's region starts at its `/* RM:fn 0x<VA> */` marker. Trees emitted before that marker existed (or by a
    // non-MSVC emit) only have the block header `/* 0x<VA>  [how] */`: start there instead, so they work too.
    const std::vector<std::string> srcLines = Lines(ReadAll(emit / file));
    char mk[48]; snprintf(mk, sizeof mk, "/* RM:fn 0x%llX */", (unsigned long long)va);
    const bool haveMarker = std::find(srcLines.begin(), srcLines.end(), std::string(mk)) != srcLines.end();
    auto isStart = [&](const std::string& l) { uint64_t v; return haveMarker ? l == mk : (FnComment(l, v) && v == va); };
    {
        bool in = false;
        for (auto& l : srcLines) {
            if (!in) { if (isStart(l)) in = true; else continue; }
            // the region ends at the next block header (any, in marker mode; another function's, in header mode) or marker
            uint64_t v2; if (!isStart(l) && ((FnComment(l, v2) && (haveMarker || v2 != va)) || l.compare(0, 9, "/* RM:fn ") == 0)) break;
            region += l; region += '\n';
            if (name.empty() && !l.empty() && l[0] != ' ' && l[0] != '\t' && l[0] != '/' && l[0] != '#' && l.compare(0, 6, "RM_GS(") && l.compare(0, 9, "RM_PROBE(")) {
                for (size_t i = 0; i < l.size(); ++i) {
                    if (!(isalpha((unsigned char)l[i]) || l[i] == '_')) continue;
                    size_t j = i; while (j < l.size() && (isalnum((unsigned char)l[j]) || l[j] == '_')) ++j;
                    size_t k = j; while (k < l.size() && l[k] == ' ') ++k;
                    if (k < l.size() && l[k] == '(') {
                        if (l.compare(i, j - i, "__declspec") == 0) { while (k < l.size() && l[k] != ')') ++k; i = k; continue; }   // __declspec(noreturn): not the name
                        name = l.substr(i, j - i); break;
                    }
                    i = j;
                }
            }
        }
        if (region.empty() || name.empty()) { fprintf(stderr, "[ERROR] recomp1: no region for 0x%llX in %s\n", (unsigned long long)va, file.c_str()); return 2; }
    }
    // the file's OTHER functions, declared: a static helper of the same grouped file is in no header (externs.h declares
    // only what other files call). `static` goes -- cl rejects a referenced static function this TU never defines (C2129)
    // A function externs.h declares is left out: that declaration is the one every caller is compiled against, and a
    // definition whose signature an auto-fix or a person changed (kept apart as <name>__rm) must not contradict it here.
    std::string fileDecls;
    {
        std::set<std::string> declared;
        auto fnName = [](const std::string& l) {   // the identifier before the first `(`
            size_t q = l.find('('); if (q == std::string::npos) return std::string();
            while (q && l[q - 1] == ' ') --q;
            size_t b = q; while (b && (isalnum((unsigned char)l[b - 1]) || l[b - 1] == '_')) --b;
            return l.substr(b, q - b);
        };
        for (auto& l : Lines(ReadAll(emit / "externs.h"))) if (!l.empty() && l[0] != '/' && l[0] != '#' && l[0] != ' ' && l.find(';') != std::string::npos) { std::string n = fnName(l); if (!n.empty()) declared.insert(n); }
        bool other = false, inSig = false; std::string sig, apart;
        for (auto& l : srcLines) {
            // a block boundary: the RM:fn marker, or (a tree without markers) the `/* 0x<VA>  [how] */` header
            uint64_t bv = 0;
            bool boundary = haveMarker ? l.compare(0, 9, "/* RM:fn ") == 0 : FnComment(l, bv);
            if (boundary) { other = haveMarker ? l != mk : bv != va; inSig = false; sig.clear(); apart.clear(); continue; }
            if (!apart.empty() && l[0] != ' ' && l.find(" " + apart + "(") != std::string::npos && l.back() == ';') { if (!declared.count(apart)) fileDecls += l + "\n"; apart.clear(); continue; }   // its original prototype, after the kept-apart definition
            if (!other) continue;
            if (l.compare(0, 8, "#define ") == 0) { size_t e = l.find(' ', 8); if (e != std::string::npos && l.substr(e + 1) == l.substr(8, e - 8) + "__rm") apart = l.substr(8, e - 8); }
            if (!inSig) {
                if (l.empty() || l[0] == ' ' || l[0] == '\t' || l[0] == '/' || l[0] == '#' || l[0] == '{' || l[0] == '}' || !l.compare(0, 6, "RM_GS(") || !l.compare(0, 9, "RM_PROBE(")) continue;
                if (l.find('(') == std::string::npos) continue;
                inSig = true; sig.clear();
            }
            if (l == "{") {
                std::string d = sig;
                for (const char* kw : { "static ", "__declspec(noinline) " }) { size_t q; while ((q = d.find(kw)) != std::string::npos) d.erase(q, strlen(kw)); }
                while (!d.empty() && (d.back() == '\n' || d.back() == ' ')) d.pop_back();
                if (!d.empty() && apart.empty() && !declared.count(fnName(d))) fileDecls += d + ";\n";
                inSig = false; other = false; continue;
            }
            sig += l + "\n";
        }
    }
    std::vector<std::pair<std::string, std::string>> cands;   // (label, C text)
    if (candFiles.empty()) cands.push_back({ "current", region });
    for (auto& f : candFiles) { std::string t = ReadAll(f); if (t.empty()) { fprintf(stderr, "[ERROR] recomp1: cannot read %s\n", f.c_str()); return 2; } cands.push_back({ f, t }); }
    // each candidate under its own name: name__c<k> (whole-word rename, so a recursive call stays inside the candidate)
    auto renameSym = [&](const std::string& t, const std::string& to) {
        std::string o; o.reserve(t.size() + 64);
        for (size_t i = 0; i < t.size();) {
            if ((isalpha((unsigned char)t[i]) || t[i] == '_') && (i == 0 || !(isalnum((unsigned char)t[i - 1]) || t[i - 1] == '_'))) {
                size_t j = i; while (j < t.size() && (isalnum((unsigned char)t[j]) || t[j] == '_')) ++j;
                std::string w = t.substr(i, j - i); o += w == name ? to : w == name + "__rm" ? to + "__rm" : w; i = j;
            } else o += t[i++];
        }
        return o;
    };
    // flags: the tree's CFLAGS + the file's FILE_LANG / FILE_FLAGS (as msvcbuild builds it)
    std::string mkf = ReadAll(emit / "Makefile");
    std::vector<std::string> flags = Words(MakefileVal(mkf, "CFLAGS")), lang{ "/TP" };
    std::string stem = fs::path(file).stem().string();
    for (auto& l : Lines(mkf)) {
        std::string p = "obj/src/" + stem + ".obj: FILE_";
        if (l.compare(0, p.size(), p) != 0) continue;
        size_t pe2 = l.find(" += "), eq = l.find(" = ");
        if (l.compare(p.size(), 5, "FLAGS") == 0) { auto w = Words(l.substr(pe2 != std::string::npos ? pe2 + 4 : eq + 3)); flags.insert(flags.end(), w.begin(), w.end()); }
        else if (l.compare(p.size(), 4, "LANG") == 0 && eq != std::string::npos) lang = l.find("MSVC_LANG_C") != std::string::npos ? std::vector<std::string>{ "/TC", "/std:c11" } : Words(l.substr(eq + 3));
    }
    bool isC = !lang.empty() && lang[0] == "/TC";
    if (lines) flags.push_back("/Z7");   // CodeView line tables in the object (codegen is unchanged; its own precompiled header)
    if (!getenv("RM_MSVC_VER") || !*getenv("RM_MSVC_VER")) {   // the tree's toolset (as msvcbuild picks it)
        std::string v = MakefileVal(mkf, "MSVC_VER"), b = MakefileVal(mkf, "MSVC_CL_BUILD");
        const char* h = getenv("HOME");
        if (!v.empty() && !b.empty() && b != "0" && h && fs::exists(fs::path(h) / "tools" / "msvc" / (v + "." + b) / "bin" / "x64" / "cl.exe")) v += "." + b;
#ifdef _WIN32
        if (!v.empty()) _putenv_s("RM_MSVC_VER", v.c_str());
#else
        if (!v.empty()) setenv("RM_MSVC_VER", v.c_str(), 1);
#endif
    }
    std::vector<std::string> cl = ClFor(FindCl(""), std::string(), isC);
    // the work dir: the tree's headers, a precompiled externs.h per flag set (built once, rebuilt when externs.h is newer)
    fs::path w = emit / "build" / "r1"; std::error_code ec;
    fs::create_directories(w / "src", ec); fs::create_directories(w / "obj", ec);
    for (auto& e : fs::directory_iterator(tree, ec)) if (e.path().extension() == ".h") { fs::path d = w / e.path().filename(); if (!fs::exists(d)) fs::create_symlink(e.path(), d, ec); }
    std::string fl; for (auto& x : lang) fl += x + " "; for (auto& x : flags) fl += x + " ";
    uint64_t hsh = 1469598103934665603ull; for (char ch : fl + (getenv("RM_MSVC_VER") ? getenv("RM_MSVC_VER") : "")) { hsh ^= (uint8_t)ch; hsh *= 1099511628211ull; }
    char hx[24]; snprintf(hx, sizeof hx, "%012llx", (unsigned long long)(hsh & 0xFFFFFFFFFFFFull));
    std::string pchName = std::string("pch_") + hx;
    auto base = [&]() { std::vector<std::string> c = cl; for (auto& s : { "/nologo", "/c", "/W0", "/wd4716" }) c.push_back(s); c.insert(c.end(), lang.begin(), lang.end()); c.insert(c.end(), flags.begin(), flags.end()); return c; };
    if (pch) {
        fs::path pf = w / "obj" / (pchName + ".pch");
#ifndef _WIN32
        // parallel recomp1 runs on one tree: one of them builds a missing precompiled header, the others wait for it
        int lk = open((w / "obj" / (pchName + ".lock")).c_str(), O_CREAT | O_RDWR, 0644);
        if (lk >= 0) flock(lk, LOCK_EX);
        struct Unlock { int fd; ~Unlock() { if (fd >= 0) { flock(fd, LOCK_UN); close(fd); } } } unlock{ lk };
#endif
        bool stale = !fs::exists(pf) || fs::last_write_time(pf, ec) < fs::last_write_time(tree / "externs.h", ec);
        if (stale) {
            WriteAll(w / "src" / (pchName + ".c"), "#include \"../externs.h\"\n");
            auto c = base(); c.push_back("/Yc../externs.h"); c.push_back("/Fpobj/" + pchName + ".pch"); c.push_back("/Foobj/" + pchName + ".obj"); c.push_back("src/" + pchName + ".c");
            if (!RunStep(c, w, w / "obj" / (pchName + ".log"), "precompiled externs.h")) { fprintf(stderr, "[recomp1] precompiled header failed: compiling without\n"); pch = false; }
        }
    }
    // one translation unit: every candidate, renamed, with C linkage like the tree's (prelude.h's extern "C"). A candidate
    // the compiler names in an error (`cand<k>(line): error`) is set aside and the rest compile again, so one broken
    // candidate does not fail the batch
    char tn[64]; snprintf(tn, sizeof tn, "r1_%llX_%ld", (unsigned long long)va, (long)getpid());   // (another process may be at the same function)
    fs::path obj = w / "obj" / (std::string(tn) + ".obj"), log = w / "obj" / (std::string(tn) + ".log");
    struct Scratch { std::vector<fs::path> files; ~Scratch() { std::error_code e; for (auto& f : files) fs::remove(f, e); } } scratch{ { obj, log, w / "src" / (std::string(tn) + ".c") } };
    std::vector<std::string> cerr(cands.size());
    std::vector<char> active(cands.size(), 1);
    std::map<std::string, CoffFn> got;
    std::map<std::string, std::vector<CoffLine>> gotLines;
    std::string objData;
    std::map<std::string, std::vector<std::pair<uint32_t, std::string>>> gotLocals;
    for (int round = 0; round < 8; ++round) {
        std::string tu = "#include \"../externs.h\"\n";
        if (!isC) tu += "extern \"C\" {\n";
        tu += "#line 1 \"filedecls\"\n" + fileDecls;
        size_t na = 0;
        for (size_t k = 0; k < cands.size(); ++k) if (active[k]) { ++na; tu += "#line 1 \"cand" + std::to_string(k) + "\"\n" + renameSym(cands[k].second, name + "__c" + std::to_string(k)) + "\n"; }
        if (!isC) tu += "}\n";
        if (!na) break;
        WriteAll(w / "src" / (std::string(tn) + ".c"), tu);
        fs::remove(obj, ec);
        auto c = base();
        if (pch) { c.push_back("/Yu../externs.h"); c.push_back("/Fpobj/" + pchName + ".pch"); }
        c.push_back("/Foobj/" + std::string(tn) + ".obj"); c.push_back("src/" + std::string(tn) + ".c");
        int rc = -1; RunPool({ c }, { log.string() }, w, 1, [&](size_t, int r) { rc = r; });
        if (rc == 0 && fs::exists(obj)) { std::string od = ReadAll(obj); objData = od; got = CoffFunctions(od); if (lines) { gotLines = CoffLines(od); gotLocals = CoffLocals(od); } break; }
        std::string clog = ReadAll(log); size_t blamed = 0;
        for (auto& l : Lines(clog)) {
            if (l.find("error") == std::string::npos || l.compare(0, 4, "cand") != 0) continue;
            size_t k = (size_t)atoi(l.c_str() + 4);
            if (k < cands.size() && active[k]) { active[k] = 0; cerr[k] = l; ++blamed; }
        }
        if (!blamed) {   // an error outside every candidate (the harness, a header): all fail with it
            std::string first; for (auto& l : Lines(clog)) if (l.find("error") != std::string::npos) { first = l; break; }
            for (size_t k = 0; k < cands.size(); ++k) if (active[k]) { active[k] = 0; cerr[k] = first.empty() ? "cl failed (rc " + std::to_string(rc) + ")" : first; }
            break;
        }
    }
    std::string orig = pe.at(rva, fsize);
    auto ia = DisasmText(orig);
    if (!json) printf("recomp1 %s 0x%llX %s (%s, %u bytes, %zu instructions)  flags: %s%s\n", module.c_str(), (unsigned long long)va, name.c_str(), file.c_str(), fsize, ia.size(), fl.c_str(), pch ? "(precompiled externs.h)" : "");
    // --behave: each compiled candidate that is not byte-exact runs against the original (behavecmp's check: linked at
    // the original's address, seeded worlds, calls recorded). A fix that matches more bytes but drops a branch differs here
    const bool btime = getenv("REVERSEME_BEHAVE_TIME") != nullptr;
    auto tEnv0 = std::chrono::steady_clock::now();
    BehaveEnv* benv = behave ? OpenBehaveEnv(pePath, emit) : nullptr;
    if (btime && behave) fprintf(stderr, "[behave] env %.2f s\n", std::chrono::duration<double>(std::chrono::steady_clock::now() - tEnv0).count());
    if (behave && !benv) fprintf(stderr, "[recomp1] --behave: no behaviour check available (see above)\n");
    auto behaveOf = [&](const std::string& sym, std::string& why) -> std::string {
        if (!benv) { why = "no behaviour check"; return "uncheckable"; }
        auto word = [](int code, const std::string& why) -> std::string {
            if (code == 1) return "differs";
            if (code != 0) return "uncheckable";
            if (why.compare(0, 6, "STRUCT") == 0) return "ok";
            int cov = -1; size_t c = why.find("% of the original"); if (c != std::string::npos) { size_t b2 = why.rfind(' ', c); cov = atoi(why.c_str() + (b2 == std::string::npos ? 0 : b2 + 1)); }
            return (cov >= 0 && cov < 50) || atoi(why.c_str()) < 4 ? "partial" : "ok";   // (as behavecmp: half the original run, 4 worlds)
        };
        // a rebuild the structural compare settles (the original's bytes, or registers renamed one-to-one) needs neither
        // the emulator nor the original's callee summaries (the warm-up below: seconds per function)
        {
            int q = BehaveQuick(*benv, objData, sym, va, fsize, seeds, why);
            if (q >= 0) return word(q, why);
        }
        int code = 2;
        // the original's callee summaries, settled once per function here: each forked check inherits them, and a
        // `recomp1 --serve` process keeps them for every later request on the same function (and the callees it shares)
        static std::set<uint32_t> warmedRvas;
        bool warmed = !warmedRvas.insert(rva).second;
        // (the first check in a process pays for the original's side -- about 12 s on Reach; later ones take milliseconds:
        //  run the ORIGINAL against itself here once, so every forked candidate check inherits that work)
        if (!warmed) {
            std::string e, w;
            auto t0 = std::chrono::steady_clock::now();
            if (dcbridge::BehavePrepare(pePath, e)) {
                auto t1 = std::chrono::steady_clock::now();
                if (btime) fprintf(stderr, "[behave] load %.2f s\n", std::chrono::duration<double>(t1 - t0).count());
                std::string ob = pe.at(rva, fsize); std::vector<uint8_t> obv(ob.begin(), ob.end());
                dcbridge::BehaveCheck(pePath, rva, fsize, obv, fsize, {}, 1, w);
                if (btime) fprintf(stderr, "[behave] warm %.2f s\n", std::chrono::duration<double>(std::chrono::steady_clock::now() - t1).count());
            }
        }
#ifndef _WIN32
        // in a child: the checker runs machine code in an emulator, and a crash there must not take the batch with it
        if (getenv("REVERSEME_R1_NOFORK")) code = BehaveOne(*benv, objData, sym, va, fsize, seeds, why); else {
        int pfd[2]; if (pipe(pfd) != 0) { why = "pipe failed"; return "uncheckable"; }
        pid_t p = fork();
        if (p == 0) {
            close(pfd[0]); std::string w; int c = BehaveOne(*benv, objData, sym, va, fsize, seeds, w);
            std::string msg = std::to_string(c) + "\t" + w; ssize_t wr = write(pfd[1], msg.data(), msg.size()); (void)wr; close(pfd[1]); _exit(0);
        }
        close(pfd[1]); std::string msg; char buf[4096]; ssize_t n;
        while ((n = read(pfd[0], buf, sizeof buf)) > 0) msg.append(buf, (size_t)n);
        close(pfd[0]); int st = 0; if (p > 0) waitpid(p, &st, 0);
        if (msg.empty()) { why = "the checker crashed on this candidate"; return "uncheckable"; }
        code = atoi(msg.c_str()); why = msg.substr(msg.find('\t') + 1);
        }
#else
        code = BehaveOne(*benv, objData, sym, va, fsize, seeds, why);
#endif
        return word(code, why);
    };
    int best = 0;
    for (size_t k = 0; k < cands.size(); ++k) {
        std::string nm = name + "__c" + std::to_string(k);
        auto it = got.find(nm);
        std::string verdict, err; double sim = 0; size_t edits = 0, shape = 0, ni = 0, matchingBytes = 0; std::string diff, hunksJson, behaveJson, behaveText;
        if (it == got.end()) {
            verdict = "compile-error";
            err = !cerr[k].empty() ? cerr[k] : "no function " + nm + " in the object";
        } else {
            const CoffFn& fn = it->second;
            bool ex = orig == fn.body, exr = ex;
            if (!ex && orig.size() == fn.body.size()) { std::string a = orig, b = fn.body; for (uint32_t r : fn.relocs) for (uint32_t q = r; q < r + 4 && q < a.size(); ++q) a[q] = b[q] = 0; exr = a == b; }
            auto ib = DisasmText(fn.body, &fn.relocs); ni = ib.size();
            bool ro = exr; if (!ro && ia.size() == ib.size()) { ro = true; for (size_t q = 0; q < ia.size() && ro; ++q) ro = ia[q].norm == ib[q].norm; }
            std::vector<DiffRow> rows;
            edits = AlignedDiff(ia, ib, explain ? &diff : nullptr, &shape, lines ? &rows : nullptr);
            if (lines) {
                matchingBytes = exr ? orig.size() : MatchingBytes(orig, ia, fn.body, ib, fn.relocs, rows);
                hunksJson = Hunks(ia, ib, rows, gotLines[nm], "cand" + std::to_string(k), json, json ? nullptr : &diff, &gotLocals[nm]);
                // which original instructions are not reproduced ("-" / "~"), and where extra rebuilt ones sit (the
                // original instruction before each "+"): a caller can tell "fixed this piece, broke nothing else"
                std::string mo, ex; int prevA = -1;
                for (auto& r : rows) {
                    if (r.ai >= 0) { if (r.tag == '-' || r.tag == '~') mo += (mo.empty() ? "" : ",") + std::to_string(ia[r.ai].off); prevA = r.ai; }
                    else if (r.tag == '+') ex += (ex.empty() ? "" : ",") + std::to_string(prevA >= 0 ? (long long)ia[prevA].off : -1LL);
                }
                hunksJson += "], \"miss\": [" + mo + "], \"extra\": [" + ex;
            }
            sim = ia.size() + ib.size() ? 1.0 - (double)edits / (double)(ia.size() + ib.size()) : 0.0;
            verdict = ex ? "exact" : exr ? "exact_reloc" : ro ? "regs_only" : "differs";
            int tier = ex ? 4 : exr ? 3 : ro ? 2 : 1; best = std::max(best, tier);
            if (behave && !ex) { std::string bw; std::string bv = behaveOf(nm, bw); behaveJson = ", \"behave\": \"" + bv + "\", \"behave_why\": \"" + JsonEsc(bw) + "\""; behaveText = "  behave " + bv + ": " + bw + "\n"; }
            else if (behave) { behaveJson = ", \"behave\": \"ok\", \"behave_why\": \"byte-exact\""; }
        }
        if (json) printf("{\"cand\": %zu, \"label\": \"%s\", \"verdict\": \"%s\", \"edits\": %zu, \"shape\": %zu, \"score\": %.4f, \"ni_orig\": %zu, \"ni_new\": %zu, \"error\": \"%s\"%s}\n",
                         k, JsonEsc(cands[k].first).c_str(), verdict.c_str(), edits, shape, sim, ia.size(), ni, JsonEsc(err).c_str(),
                         ((explain ? ", \"listing\": \"" + JsonEsc(diff) + "\"" : std::string())
                          + (lines ? ", \"hunks\": [" + hunksJson + "], \"matching_bytes\": " + std::to_string(matchingBytes) : std::string())
                          + behaveJson).c_str());
        else {
            printf("  cand %zu %-24s %-13s", k, cands[k].first.c_str(), verdict.c_str());
            if (verdict == "compile-error") printf("  %s\n", err.c_str());
            else printf("  %zu edits (%zu inserted/removed)  score %.4f  (%zu vs %zu instructions)\n", edits, shape, sim, ia.size(), ni);
            if ((explain || lines) && !diff.empty()) fputs(diff.c_str(), stdout);
            if (!behaveText.empty()) fputs(behaveText.c_str(), stdout);
        }
    }
    if (benv) CloseBehaveEnv(benv);
    return best >= 2 ? 0 : 3;   // 0: some candidate matches (exact / reloc / regs-only)
}

} // namespace emitall
