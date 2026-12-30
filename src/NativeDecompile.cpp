#include "platform_compat.h"   // Win->Linux shim: fixed-width types, _stricmp/__try, MappedFile.
                               // Explicit include so this TU does not depend on header include order.
#include "NativeDecompile.h"
#include "BinaryCache.h"
#include "NativeAnalyze.h"
#include "NativeCFG.h"
#include "NativeEnumDetector.h"
#include "PeEditor.h"
#include "PluginHost.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <dirent.h>    // opendir/readdir/closedir — Linux replacement for FindFirstFileA
#include <fnmatch.h>   // fnmatch("*.proj", ...)

#include "capstone/capstone.h"
#include "CalleeArity.h"

extern std::string FindModuleDiskPath(const std::string& moduleName);
extern bool        BridgeQuery(const std::string& cmd, std::string& response);

// Portable stand-in for MSVC's _dupenv_s (matches the local helper in Symbols.cpp):
// returns a malloc'd copy of the named environment variable (caller frees with
// free()), or nullptr if unset. The old code's contract was "success => non-null".
static char* rm_dupenv(const char* name) {
    const char* v = std::getenv(name);
    if (!v) return nullptr;
    size_t n = std::strlen(v) + 1;
    char* out = (char*)std::malloc(n);
    if (out) std::memcpy(out, v, n);
    return out;
}

namespace NativeDecompile {

// Compile stamp of THIS translation unit — the one that actually emits pseudocode text.
// DecompCache::SelfId() folds it into the cache key so that rebuilding the emitter
// invalidates cached text AUTOMATICALLY, instead of depending on a human remembering to
// bump an integer. Forgetting that bump served pre-patch output from a patched binary and
// produced two false "the fix didn't work" conclusions before anyone noticed. __DATE__/
// __TIME__ are fixed when this TU is compiled, so the value only moves when this file or
// one of its headers actually changes — Cli.cpp verb edits leave the cache warm, which is
// the property the manual version was introduced to protect.
const char* EmitterBuildStamp() { return __DATE__ " " __TIME__; }

namespace {

// ---- ReverseMe .proj symbol source ----
//
// The GUI persists curated symbol names in `%LOCALAPPDATA%\ReverseMe\
// projects\<name>.proj` as `labels=` (function names) and `dataLabels=`
// (data globals), one [binary] block per loaded module. When the user
// points the CLI at one of those projects via REVERSEME_PROJECT or
// SetProjectPath(), we consult it BEFORE the Ghidra bridge, so a
// fully-named project gives `decompile-native` real names with zero
// network round-trips (and works completely Ghidra-less).
//
// Format reminder (text k=v, [binary] blocks, RVA-keyed pipe-list):
//   labels=0xRVA:Name|0xRVA:Name|...
//   dataLabels=0xRVA:Name|0xRVA:Name|...
// Tab matching: a [binary] is "ours" if any of name= / module= /
// basename(dll=) match the requested module (case-insensitive, .dll/
// .exe suffixes optional on either side).
// key = hex offset (e.g. 0x1C0), value = {structName, fieldName, fieldType}
struct StructField {
    std::string structName;
    std::string fieldName;
    std::string fieldType;
};
struct ProjectSymbols {
    std::map<uint32_t, std::string> funcLabels;  // RVA → fn name
    std::map<uint32_t, std::string> dataLabels;  // RVA → data name
    // structFields: offset → list of possible fields (same offset may
    // appear in different structs, so we keep all candidates).
    std::map<uint32_t, std::vector<StructField>> structFields;
    // tlsSlots: TLS offset → human-readable slot name.
    std::map<uint32_t, std::string> tlsSlots;
    // callAnnotations: callee RVA → list of (argIdx, enumName) pairs.
    // When a call to `sub_<imageBase+calleeRva>(...)` is emitted, the
    // Nth argument's hex literal is annotated with the enum symbol.
    struct CallAnnotation { int argIdx; std::string enumName; };
    std::multimap<uint32_t, CallAnnotation> callAnnotations;
    // funcTypes: funcRva → list of (paramIdx, typeName) pairs.
    // When decompiling a function whose RVA has entries, the signature
    // is rewritten to include the typed parameter names, and field
    // accesses through pointer-to-struct params are resolved.
    struct FuncParamType { int paramIdx; std::string typeName; };
    std::multimap<uint32_t, FuncParamType> funcTypes;
    bool                            loaded = false;
};
// Project-scoped manual enum catalog (#218). Triples `enumName:value:symbol`
// from the project file's `enums=` header line. Used at line-rewrite time
// to substitute `case 0xN:` / `== 0xN` with `case enumName_symbol:` /
// `== enumName_symbol`. Multiple enums sharing a value: substitution is
// skipped (ambiguous); the comment annotates all candidates.
struct EnumEntry {
    std::string enumName;
    std::string symbol;
};
struct ProjectEnums {
    // value → list of candidate (enumName, symbol). Multiple entries OK.
    std::multimap<uint64_t, EnumEntry> byValue;
    bool                               loaded = false;
};
static std::mutex                                g_projMu;
static std::string                               g_projPath;  // process-wide
static std::map<std::string, ProjectSymbols>     g_projCache; // key = projPath|moduleName
static ProjectEnums                              g_projEnums;
static bool                                      g_projEnumsLoaded = false;
static bool                                      g_projEnvChecked = false;

// Central project store, mirroring the GUI's ProjectsDir():
// %LOCALAPPDATA%\ReverseMe\projects on Windows. LOCALAPPDATA has no Linux
// analogue, so the Linux port uses the XDG data dir ($XDG_DATA_HOME, else
// $HOME/.local/share); if neither is set it falls back to a relative
// "projects" dir, matching the original's final fallback.
static std::string CliProjectsDir() {
    if (const char* xdg = std::getenv("XDG_DATA_HOME"))
        if (*xdg) return std::string(xdg) + "/ReverseMe/projects";
    if (const char* home = std::getenv("HOME"))
        if (*home) return std::string(home) + "/.local/share/ReverseMe/projects";
    return "projects";
}
// Accept a bare project NAME (e.g. "mcc") and resolve it to
// <ProjectsDir>\<name>.proj so callers don't have to type the full path.
// A value that already exists as a file, or that contains a path separator,
// is used verbatim. Returns the input unchanged if nothing resolves.
static std::string ResolveProjPath(const std::string& given) {
    if (given.empty()) return given;
    { std::ifstream t(given); if (t.good()) return given; }           // already a real path
    if (given.find('\\') != std::string::npos
        || given.find('/') != std::string::npos) return given;        // explicit path, leave as-is
    std::string name = given;
    if (name.size() < 5 || _stricmp(name.c_str() + name.size() - 5, ".proj") != 0)
        name += ".proj";
    std::string cand = CliProjectsDir() + "/" + name;
    { std::ifstream t(cand); if (t.good()) return cand; }
    return given;
}

static std::string LowerNoExt(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    auto dot = s.rfind('.');
    if (dot != std::string::npos) {
        std::string ext = s.substr(dot);
        if (ext == ".dll" || ext == ".exe") s.resize(dot);
    }
    return s;
}
static std::string Basename(const std::string& path) {
    auto slash = path.find_last_of("/\\");
    return (slash == std::string::npos) ? path : path.substr(slash + 1);
}

// Parse `0xRVA:Name|0xRVA:Name|...` into the destination map.
static void ParseLabelList(const std::string& v,
                            std::map<uint32_t, std::string>& dst) {
    size_t i = 0;
    while (i < v.size()) {
        size_t bar = v.find('|', i);
        std::string tok = v.substr(i, (bar == std::string::npos ? v.size() : bar) - i);
        i = (bar == std::string::npos) ? v.size() : (bar + 1);
        size_t colon = tok.find(':');
        if (colon == std::string::npos) continue;
        std::string rvaStr = tok.substr(0, colon);
        std::string name   = tok.substr(colon + 1);
        // Strip leading 0x.
        const char* p = rvaStr.c_str();
        if (rvaStr.size() > 2 && (p[1] == 'x' || p[1] == 'X')) p += 2;
        char* end = nullptr;
        unsigned long long rva = std::strtoull(p, &end, 16);
        if (end == p || name.empty()) continue;
        dst[(uint32_t) rva] = name;
    }
}

// Stream-parse the .proj, locate the [binary] block whose name=/module=
// /basename(dll=) matches `moduleName`, fill its labels into `out`.
static bool LoadProjectFor(const std::string& projPath,
                            const std::string& moduleName,
                            ProjectSymbols& out) {
    std::ifstream f(projPath);
    if (!f) return false;
    std::string wantKey = LowerNoExt(moduleName);
    bool        inBinary = false;
    bool        matched  = false;
    std::string blkName, blkModule, blkDllBase;
    std::string blkLabels, blkDataLabels;
    auto commitIfMatch = [&]() {
        if (!inBinary) return;
        bool hit = false;
        for (auto& s : { blkName, blkModule, blkDllBase }) {
            if (!s.empty() && LowerNoExt(s) == wantKey) { hit = true; break; }
        }
        if (hit) {
            ParseLabelList(blkLabels,     out.funcLabels);
            ParseLabelList(blkDataLabels, out.dataLabels);
            matched = true;
        }
        blkName.clear(); blkModule.clear(); blkDllBase.clear();
        blkLabels.clear(); blkDataLabels.clear();
    };
    // Helper: parse `structFields=structName.offset:fieldName:fieldType|...`
    auto parseStructFields = [&](const std::string& body) {
        size_t p = 0;
        while (p < body.size()) {
            size_t bar = body.find('|', p);
            std::string tok = body.substr(p, (bar == std::string::npos
                                                ? body.size() : bar) - p);
            p = (bar == std::string::npos) ? body.size() : (bar + 1);
            // Format: structName.offset:fieldName:fieldType
            size_t dot = tok.find('.');
            if (dot == std::string::npos) continue;
            size_t c1 = tok.find(':', dot + 1);
            if (c1 == std::string::npos) continue;
            size_t c2 = tok.find(':', c1 + 1);
            if (c2 == std::string::npos) continue;
            std::string sName = tok.substr(0, dot);
            std::string offStr = tok.substr(dot + 1, c1 - dot - 1);
            std::string fName = tok.substr(c1 + 1, c2 - c1 - 1);
            std::string fType = tok.substr(c2 + 1);
            const char* op = offStr.c_str();
            if (offStr.size() > 2 && (op[1] == 'x' || op[1] == 'X')) op += 2;
            char* ep = nullptr;
            unsigned long long off = std::strtoull(op, &ep, 16);
            if (ep == op || sName.empty() || fName.empty()) continue;
            out.structFields[(uint32_t)off].push_back(
                StructField{ sName, fName, fType });
        }
    };
    // Helper: parse `tlsSlots=0xOffset:name|...`
    auto parseTlsSlots = [&](const std::string& body) {
        size_t p = 0;
        while (p < body.size()) {
            size_t bar = body.find('|', p);
            std::string tok = body.substr(p, (bar == std::string::npos
                                                ? body.size() : bar) - p);
            p = (bar == std::string::npos) ? body.size() : (bar + 1);
            size_t colon = tok.find(':');
            if (colon == std::string::npos) continue;
            std::string offStr = tok.substr(0, colon);
            std::string name = tok.substr(colon + 1);
            const char* op = offStr.c_str();
            if (offStr.size() > 2 && (op[1] == 'x' || op[1] == 'X')) op += 2;
            char* ep = nullptr;
            unsigned long long off = std::strtoull(op, &ep, 16);
            if (ep == op || name.empty()) continue;
            out.tlsSlots[(uint32_t)off] = name;
        }
    };
    // Helper: parse `callAnnotations=calleeRva.argIdx:enumName|...`
    auto parseCallAnnotations = [&](const std::string& body) {
        size_t p = 0;
        while (p < body.size()) {
            size_t bar = body.find('|', p);
            std::string tok = body.substr(p, (bar == std::string::npos
                                                ? body.size() : bar) - p);
            p = (bar == std::string::npos) ? body.size() : (bar + 1);
            // Format: calleeRva.argIdx:enumName
            size_t dot = tok.find('.');
            if (dot == std::string::npos) continue;
            size_t colon = tok.find(':', dot + 1);
            if (colon == std::string::npos) continue;
            std::string rvaStr = tok.substr(0, dot);
            std::string idxStr = tok.substr(dot + 1, colon - dot - 1);
            std::string eName  = tok.substr(colon + 1);
            const char* rp = rvaStr.c_str();
            if (rvaStr.size() > 2 && (rp[1] == 'x' || rp[1] == 'X')) rp += 2;
            char* ep = nullptr;
            unsigned long long rva = std::strtoull(rp, &ep, 16);
            if (ep == rp || eName.empty()) continue;
            char* idxEnd = nullptr;
            int idx = (int) std::strtol(idxStr.c_str(), &idxEnd, 10);
            if (idxEnd == idxStr.c_str() || idx < 0 || idx > 3) continue;
            out.callAnnotations.emplace((uint32_t)rva,
                ProjectSymbols::CallAnnotation{ idx, eName });
        }
    };
    // Helper: parse `funcTypes=funcRva.paramIdx:typeName|...`
    auto parseFuncTypes = [&](const std::string& body) {
        size_t p = 0;
        while (p < body.size()) {
            size_t bar = body.find('|', p);
            std::string tok = body.substr(p, (bar == std::string::npos
                                                ? body.size() : bar) - p);
            p = (bar == std::string::npos) ? body.size() : (bar + 1);
            // Format: funcRva.paramIdx:typeName
            size_t dot = tok.find('.');
            if (dot == std::string::npos) continue;
            size_t colon = tok.find(':', dot + 1);
            if (colon == std::string::npos) continue;
            std::string rvaStr = tok.substr(0, dot);
            std::string idxStr = tok.substr(dot + 1, colon - dot - 1);
            std::string tName  = tok.substr(colon + 1);
            const char* rp = rvaStr.c_str();
            if (rvaStr.size() > 2 && (rp[1] == 'x' || rp[1] == 'X')) rp += 2;
            char* ep = nullptr;
            unsigned long long funcRva = std::strtoull(rp, &ep, 16);
            if (ep == rp || tName.empty()) continue;
            char* idxEnd = nullptr;
            int idx = (int) std::strtol(idxStr.c_str(), &idxEnd, 10);
            if (idxEnd == idxStr.c_str() || idx < 0) continue;
            out.funcTypes.emplace((uint32_t)funcRva,
                ProjectSymbols::FuncParamType{ idx, tName });
        }
    };
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line == "[binary]") {
            commitIfMatch();
            inBinary = true;
            continue;
        }
        // Project-level header (before any [binary]) is just ignored
        // for per-binary keys; structFields= and tlsSlots= are parsed
        // from the header as project-wide annotations.
        if (!line.empty() && line.front() == '[') {
            commitIfMatch();
            inBinary = false;
            continue;
        }
        // Parse header-level (project-wide) structFields= and tlsSlots=
        // even outside [binary] blocks.
        if (!inBinary) {
            auto eq = line.find('=');
            if (eq != std::string::npos) {
                std::string k = line.substr(0, eq);
                std::string v = line.substr(eq + 1);
                if (k == "structFields") parseStructFields(v);
                else if (k == "tlsSlots") parseTlsSlots(v);
                else if (k == "callAnnotations") parseCallAnnotations(v);
                else if (k == "funcTypes") parseFuncTypes(v);
            }
            continue;
        }
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        if      (k == "name")            blkName    = v;
        else if (k == "module")          blkModule  = v;
        else if (k == "dll")             blkDllBase = Basename(v);
        else if (k == "labels")          blkLabels.append(v);
        else if (k == "dataLabels")      blkDataLabels.append(v);
        else if (k == "structFields")    parseStructFields(v);
        else if (k == "tlsSlots")        parseTlsSlots(v);
        else if (k == "callAnnotations") parseCallAnnotations(v);
        else if (k == "funcTypes")       parseFuncTypes(v);
    }
    commitIfMatch();
    return matched;
}

// Load `enums=` triples from the project file's top-level header.
// Format: pipe-separated `enumName:value:symbol`. Loaded once per
// process; cached in g_projEnums. Caller holds g_projMu.
static void LoadProjectEnumsLocked() {
    if (g_projEnumsLoaded) return;
    g_projEnumsLoaded = true;
    if (g_projPath.empty()) return;
    std::ifstream f(g_projPath);
    if (!f) return;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line == "[binary]") break;   // stop at first per-binary block
        if (line.rfind("enums=", 0) != 0) continue;
        std::string body = line.substr(6);
        size_t p = 0;
        while (p < body.size()) {
            size_t bar = body.find('|', p);
            std::string tok = body.substr(p, (bar == std::string::npos
                                                ? body.size() : bar) - p);
            p = (bar == std::string::npos) ? body.size() : (bar + 1);
            // Format: enumName:value:symbol
            size_t c1 = tok.find(':');
            if (c1 == std::string::npos) continue;
            size_t c2 = tok.find(':', c1 + 1);
            if (c2 == std::string::npos) continue;
            std::string enumName = tok.substr(0, c1);
            std::string valStr   = tok.substr(c1 + 1, c2 - c1 - 1);
            std::string symbol   = tok.substr(c2 + 1);
            const char* vp = valStr.c_str();
            int rad = 10;
            if (valStr.size() > 1 && (valStr[1] == 'x' || valStr[1] == 'X')) {
                vp += 2; rad = 16;
            } else if (!valStr.empty() && valStr[0] == '0' && valStr.size() > 1) {
                rad = 16;
            }
            char* end = nullptr;
            uint64_t v = std::strtoull(vp, &end, rad);
            if (end == vp || enumName.empty() || symbol.empty()) continue;
            g_projEnums.byValue.emplace(v, EnumEntry{ enumName, symbol });
        }
        // Only one enums= line is expected — stop after first match.
        break;
    }
    g_projEnums.loaded = !g_projEnums.byValue.empty();
}

// Cached lookup for a given module within the current project. Returns
// nullptr if no project is configured or the module isn't present.
static const ProjectSymbols* GetProjectFor(const std::string& moduleName) {
    std::lock_guard<std::mutex> lk(g_projMu);
    if (!g_projEnvChecked) {
        g_projEnvChecked = true;
        if (g_projPath.empty()) {
            // rm_dupenv (getenv copy) replaces MSVC's _dupenv_s; contract is
            // the same — a non-null return means the var was set.
            char* env = rm_dupenv("REVERSEME_PROJECT");
            if (env && *env) {
                g_projPath = ResolveProjPath(env);
            }
            if (env) std::free(env);
        }
    }
    if (g_projPath.empty()) return nullptr;
    LoadProjectEnumsLocked();
    std::string key = g_projPath + "|" + LowerNoExt(moduleName);
    auto it = g_projCache.find(key);
    if (it != g_projCache.end()) return it->second.loaded ? &it->second : nullptr;
    ProjectSymbols ps;
    bool ok = LoadProjectFor(g_projPath, moduleName, ps);
    ps.loaded = ok;
    auto ins = g_projCache.emplace(key, std::move(ps));
    return ins.first->second.loaded ? &ins.first->second : nullptr;
}

// Snapshot of the enum catalog for use outside g_projMu (the post-
// process passes don't hold the mutex). Returns empty when no project
// is set or no enums defined.
static std::multimap<uint64_t, EnumEntry> SnapshotProjectEnums() {
    std::lock_guard<std::mutex> lk(g_projMu);
    if (!g_projEnvChecked) {
        g_projEnvChecked = true;
        if (g_projPath.empty()) {
            char* env = rm_dupenv("REVERSEME_PROJECT");
            if (env && *env) {
                g_projPath = ResolveProjPath(env);
            }
            if (env) std::free(env);
        }
    }
    LoadProjectEnumsLocked();
    return g_projEnums.byValue;
}

// ---- Process-wide decompiled-signature cache (Issue 9) ----
// Caches the parameter names extracted from each function's signature
// line after decompilation. Keyed by the function's VA (image-base-
// relative). Used at call sites: if the callee has been decompiled
// before, annotate `FUN_xxx(p1=A, p2=B)` instead of `FUN_xxx(A, B)`.
static std::mutex g_sigCacheMu;
static std::map<uint64_t, std::vector<std::string>> g_sigCache; // VA → param names

// ---- Process-wide PE cache ----
// Each Decompile() call used to re-read the whole DLL (~50MB for
// haloreach.dll) and re-parse its headers — pure waste when the same
// path comes back through the batch verb 32 times in a row. Cache the
// loaded Pe by disk path. Decompile() doesn't mutate the Pe (it only
// calls const-ish accessors + ReadAtRva), so sharing is safe across
// calls within a process. Mutex covers the cache map, not the Pe data
// (which is read-only after load).
struct PeCacheSlot {
    std::shared_ptr<PeEditor::Pe> pe;
    std::string                   err;
};
static std::mutex g_peCacheMu;
static std::map<std::string, PeCacheSlot> g_peCache;

static std::shared_ptr<PeEditor::Pe>
GetCachedPe(const std::string& path, std::string& outErr) {
    {
        std::lock_guard<std::mutex> lk(g_peCacheMu);
        auto it = g_peCache.find(path);
        if (it != g_peCache.end()) {
            if (!it->second.pe) outErr = it->second.err;
            return it->second.pe;
        }
    }
    // Load outside the lock so concurrent loads of different paths
    // don't serialize. Two threads racing on the SAME path will both
    // load and one will win the cache-insert; second load is wasted
    // but harmless (the shared_ptr handles its lifetime).
    auto sp = std::make_shared<PeEditor::Pe>();
    std::string err;
    if (!PeEditor::Load(path, *sp, err)) {
        std::lock_guard<std::mutex> lk(g_peCacheMu);
        g_peCache[path] = { nullptr, err };
        outErr = err;
        return nullptr;
    }
    std::lock_guard<std::mutex> lk(g_peCacheMu);
    auto& slot = g_peCache[path];
    if (slot.pe) return slot.pe;  // another thread already populated
    slot.pe = sp;
    slot.err.clear();
    return sp;
}

// ---- Per-PE pdata fn-starts cache ----
// Decompile() rebuilds the .pdata fn-start VA set on every call by
// walking the RUNTIME_FUNCTION table (~25k entries × 16-byte reads on
// haloreach). The set is invariant for a given PE, so cache it once.
// Keyed by PE path; mutex protects insert only — reads return a const
// ref into a stable map slot.
static std::mutex g_pdataCacheMu;
static std::map<std::string, std::set<uint64_t>> g_pdataCache;
static const std::set<uint64_t>&
GetCachedPdataFnStarts(const std::string& path, PeEditor::Pe& pe,
                         uint64_t imageBase) {
    {
        std::lock_guard<std::mutex> lk(g_pdataCacheMu);
        auto it = g_pdataCache.find(path);
        if (it != g_pdataCache.end()) return it->second;
    }
    std::set<uint64_t> built;
    if (pe.is64) {
        auto* opt = pe.opt64();
        if (opt && opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            auto& dir = pe.dataDirs()[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            uint32_t n = dir.Size / sizeof(RUNTIME_FUNCTION);
            for (uint32_t i = 0; i < n; i++) {
                RUNTIME_FUNCTION rf{};
                if (!PeEditor::ReadAtRva(pe, dir.VirtualAddress + i * sizeof(rf),
                                          &rf, sizeof(rf))) break;
                if (rf.BeginAddress != 0)
                    built.insert(imageBase + rf.BeginAddress);
            }
        }
    }
    std::lock_guard<std::mutex> lk(g_pdataCacheMu);
    auto& slot = g_pdataCache[path];
    if (slot.empty()) slot = std::move(built);
    return slot;
}

// ---- Per-PE vtable-scan cache (CORRECTNESS, not just speed) ----
//
// NativeAnalyze::FindVtables demangles RTTI type names through dbghelp's
// UnDecorateSymbolName. **dbghelp is documented as single-threaded**: every
// DbgHelp entry point must be serialised per process. Decompile() used to call
// FindVtables inline on every invocation, so a parallel sweep
// (`decompilegrep --jobs 16`) had 16 threads inside dbghelp's DName arena at
// once. Measured result: a hard c0000005 in dbghelp!UnDecorateSymbolName after
// ~8,000 of 14,674 functions, killing the whole process — the CLI exited with
// a segfault and an EMPTY output file (indistinguishable from "no matches").
//
// The scan is also invariant for a given PE, so caching it kills a whole-binary
// rescan per decompiled function at the same time. The mutex deliberately
// covers the SCAN as well as the map: that is what serialises dbghelp. Only the
// first caller per process pays; everyone else blocks once and then hits cache.
static std::mutex g_vtCacheMu;
static std::map<std::string, std::vector<NativeAnalyze::VtableHit>> g_vtCache;
// SEH-only wrapper (no C++ objects requiring unwinding in the __try scope) — a
// malformed RTTI name must not take the process down either.
static bool SafeFindVtablesRaw(const std::string& path, unsigned minSlots,
                               std::vector<NativeAnalyze::VtableHit>& out,
                               std::string& err) {
    bool ok = false;
    // Windows used SEH (__try/__except) so a malformed RTTI name could not take
    // the process down. The platform_compat SEH macros CANNOT be used here: every
    // standard header included above pulls in libstdc++'s <bits/exception_defines.h>,
    // which redefines __try to `try` (leaving __except unpaired) — it would not
    // compile. We guard with C++ try/catch instead. Behavior change (documented):
    // a genuine hardware fault (wild deref) is no longer isolated to this call;
    // main's signal handler still reports it.
    try { ok = NativeAnalyze::FindVtables(path, minSlots, out, err); }
    catch (...) { ok = false; }
    return ok;
}
static const std::vector<NativeAnalyze::VtableHit>&
GetCachedVtables(const std::string& path, unsigned minSlots) {
    std::lock_guard<std::mutex> lk(g_vtCacheMu);
    auto it = g_vtCache.find(path);
    if (it != g_vtCache.end()) return it->second;
    std::vector<NativeAnalyze::VtableHit> vts;
    std::string verr;
    if (!SafeFindVtablesRaw(path, minSlots, vts, verr)) vts.clear();
    // References into a std::map value are stable across later inserts, and the
    // vector itself is never mutated again — so returning a ref out of the lock
    // is safe for concurrent readers.
    return g_vtCache.emplace(path, std::move(vts)).first->second;
}

// ---- Per-PE function-hash cache (REVERSEME_SIGS path) ----
// HashAllFunctions is another whole-binary pass that Decompile() re-ran on EVERY call
// and, in a parallel sweep, from every worker at once. Invariant per PE, so cache and
// serialise it exactly like the vtable scan rather than leave a second instance of the
// bug latent behind an env var.
static std::mutex g_fnHashMu;
static std::map<std::string, std::vector<NativeAnalyze::FnHashEntry>> g_fnHashCache;
static bool SafeHashAllFunctionsRaw(const std::string& path,
                                    std::vector<NativeAnalyze::FnHashEntry>& out,
                                    std::string& err) {
    bool ok = false;
    // C++ try/catch guard, not the platform_compat SEH macros — see the note in
    // SafeFindVtablesRaw above (libstdc++ redefines __try to `try`).
    try { ok = NativeAnalyze::HashAllFunctions(path, out, err); }
    catch (...) { ok = false; }
    return ok;
}
static const std::vector<NativeAnalyze::FnHashEntry>&
GetCachedFnHashes(const std::string& path) {
    std::lock_guard<std::mutex> lk(g_fnHashMu);
    auto it = g_fnHashCache.find(path);
    if (it != g_fnHashCache.end()) return it->second;
    std::vector<NativeAnalyze::FnHashEntry> hs;
    std::string herr;
    if (!SafeHashAllFunctionsRaw(path, hs, herr)) hs.clear();
    return g_fnHashCache.emplace(path, std::move(hs)).first->second;
}

// ---- Shared Capstone handle (thread-local) ----
// `cs_open` allocates + initializes Capstone state (~5–10 ms). Doing it
// per-Decompile-call is wasteful when the worker process decompiles
// thousands of functions in a row. Use a thread-local pair (one for
// 32-bit, one for 64-bit modes) so each thread opens at most twice for
// its entire lifetime. Detail mode + the same options are pre-set; the
// caller just uses the handle and DOES NOT close it.
struct SharedCs {
    csh h64 = 0;
    csh h32 = 0;
    ~SharedCs() {
        if (h64) cs_close(&h64);
        if (h32) cs_close(&h32);
    }
};
static thread_local SharedCs t_sharedCs;
static csh GetSharedCs(bool is64) {
    csh& slot = is64 ? t_sharedCs.h64 : t_sharedCs.h32;
    if (slot) return slot;
    cs_err err = cs_open(CS_ARCH_X86,
                          is64 ? CS_MODE_64 : CS_MODE_32, &slot);
    if (err != CS_ERR_OK) { slot = 0; return 0; }
    cs_option(slot, CS_OPT_DETAIL, CS_OPT_ON);
    return slot;
}

// ---- Classification (same set as the panel's NonEmittedScanner) ----

const char* ClassifyInsn(const cs_insn& ins) {
    const cs_x86& x = ins.detail->x86;
    bool isCall = (ins.id == X86_INS_CALL);
    bool isJump = (ins.id >= X86_INS_JAE && ins.id <= X86_INS_JS)
               || ins.id == X86_INS_JMP;
    if ((isCall || isJump) && x.op_count > 0) {
        const auto& op = x.operands[0];
        if (op.type == X86_OP_MEM) return isCall ? "indirect_call" : "indirect_jump";
        if (op.type == X86_OP_REG && !isJump) return "indirect_call_reg";
    }
    if (x.prefix[0] == X86_PREFIX_LOCK) return "atomic_lock";
    if (ins.id == X86_INS_CMPXCHG || ins.id == X86_INS_CMPXCHG8B
        || ins.id == X86_INS_CMPXCHG16B || ins.id == X86_INS_XADD)
        return "atomic_op";
    if (ins.id == X86_INS_XCHG) {
        for (uint8_t i = 0; i < x.op_count; i++)
            if (x.operands[i].type == X86_OP_MEM) return "atomic_op";
    }
    if (ins.id == X86_INS_MFENCE || ins.id == X86_INS_LFENCE
        || ins.id == X86_INS_SFENCE || ins.id == X86_INS_PAUSE)
        return "fence";
    if (ins.id == X86_INS_CPUID || ins.id == X86_INS_RDTSC
        || ins.id == X86_INS_RDTSCP || ins.id == X86_INS_RDPMC
        || ins.id == X86_INS_RDMSR || ins.id == X86_INS_WRMSR)
        return "feature_probe";
    if (ins.id == X86_INS_SYSCALL || ins.id == X86_INS_SYSENTER
        || ins.id == X86_INS_SYSEXIT || ins.id == X86_INS_IRET
        || ins.id == X86_INS_IRETD || ins.id == X86_INS_IRETQ)
        return "syscall";
    if (ins.id == X86_INS_UD2 || ins.id == X86_INS_HLT) return "guard_or_panic";
    if (ins.id == X86_INS_INT3 || ins.id == X86_INS_INT) return "guard_or_panic";
    if (ins.id == X86_INS_XOR && x.op_count == 2) {
        const auto& op1 = x.operands[1];
        if (op1.type == X86_OP_MEM
            && (op1.mem.segment == X86_REG_GS || op1.mem.segment == X86_REG_FS)
            && op1.mem.disp == 0) return "security_cookie";
        if (op1.type == X86_OP_REG && op1.reg == X86_REG_RSP) return "security_cookie";
        if (op1.type == X86_OP_MEM && op1.mem.base == X86_REG_RSP) return "security_cookie";
    }
    return nullptr;
}

bool IsControlFlow(const cs_insn& ins, bool& isCall, bool& isJump,
                    bool& isCond, bool& isTerminator) {
    isCall = (ins.id == X86_INS_CALL);
    isJump = (ins.id == X86_INS_JMP)
          || (ins.id >= X86_INS_JAE && ins.id <= X86_INS_JS);
    isCond = (ins.id >= X86_INS_JAE && ins.id <= X86_INS_JS);
    isTerminator =
        (ins.id == X86_INS_RET || ins.id == X86_INS_RETF
         || ins.id == X86_INS_RETFQ
         || ins.id == X86_INS_UD2 || ins.id == X86_INS_HLT
         || ins.id == X86_INS_IRET || ins.id == X86_INS_IRETD
         || ins.id == X86_INS_IRETQ
         || (ins.id == X86_INS_JMP   // unconditional jmp terminates the BB
             // BUT only if it's an indirect/computed jmp OR jumps outside
             // the function — caller decides reachability separately
            ));
    return isCall || isJump || isTerminator;
}

// ---- Pseudo-C lifting ----

std::string RegName(csh h, x86_reg r) {
    const char* n = cs_reg_name(h, r);
    return n ? n : "?";
}

// Type tag for a memory access of given size.
const char* MemTypeFor(uint8_t size) {
    switch (size) {
        case 1:  return "u8";
        case 2:  return "u16";
        case 4:  return "u32";
        case 8:  return "u64";
        case 16: return "u128";
        default: return "uN";
    }
}

// Format just the ADDRESS expression inside a memory operand:
// "rax + 0x10" or "rsp + rdx*4 + 8" or "GS:0".
std::string FormatMemAddr(csh h, const cs_x86_op& op) {
    std::ostringstream oss;
    bool needPlus = false;
    if (op.mem.segment != X86_REG_INVALID) {
        oss << RegName(h, op.mem.segment) << ":";
    }
    if (op.mem.base != X86_REG_INVALID) {
        oss << RegName(h, op.mem.base);
        needPlus = true;
    }
    if (op.mem.index != X86_REG_INVALID) {
        if (needPlus) oss << " + ";
        oss << RegName(h, op.mem.index);
        if (op.mem.scale > 1) oss << "*" << (int) op.mem.scale;
        needPlus = true;
    }
    if (op.mem.disp != 0 || !needPlus) {
        int64_t d = op.mem.disp;
        if (d < 0) {
            if (needPlus) oss << " - "; else oss << "-";
            char buf[32]; snprintf(buf, sizeof(buf), "0x%llX",
                                    (unsigned long long)(-d));
            oss << buf;
        } else {
            if (needPlus) oss << " + ";
            char buf[32]; snprintf(buf, sizeof(buf), "0x%llX",
                                    (unsigned long long) d);
            oss << buf;
        }
    }
    return oss.str();
}

// On Windows x64, GS-segment + literal offset accesses are TEB fields.
// Recognize the common ones so e.g. `*(u64*)(gs:0x58)` renders as
// `TEB->ThreadLocalStoragePointer` — the canonical TLS dispatch root.
// Pure cosmetic — emitted as a `__readgsqword(0x58) /* TEB->… */` style.
const char* TebFieldName(uint64_t off) {
    switch (off) {
        case 0x00: return "TEB->NtTib.ExceptionList";
        case 0x08: return "TEB->NtTib.StackBase";
        case 0x10: return "TEB->NtTib.StackLimit";
        case 0x18: return "TEB->NtTib.Self";
        case 0x30: return "TEB->NtTib.Self";       // also self-ptr; alias
        case 0x40: return "TEB->ClientId.UniqueProcess";
        case 0x48: return "TEB->ClientId.UniqueThread";
        case 0x58: return "TEB->ThreadLocalStoragePointer";
        case 0x60: return "TEB->ProcessEnvironmentBlock";
        case 0x68: return "TEB->LastErrorValue";
        case 0x2C0: return "TEB->TlsSlots[0]";
        case 0x1480: return "TEB->TlsSlots[0]";
        case 0x1780: return "TEB->TlsExpansionSlots";
        default: return nullptr;
    }
}

// Format a full memory load: *(u64*)(rax + 0x10).
// Special-cases:
//   - stack addressing → local_N / arg_N names
//   - RIP-relative → "<resolved-name>" via ripDataNames lookup
//     (caller passes the map; null means "no resolution available").
//   - GS:literal → TEB field name (Windows x64 TLS dispatch root)
std::string FormatMemOp(csh h, const cs_insn& ins, const cs_x86_op& op,
                        const std::map<uint64_t, std::string>* ripDataNames,
                        const char* typeOverride = nullptr) {
    // GS: + literal disp → TEB field. Only fires for the "base ptr is GS,
    // no base register, no index" shape — i.e. the canonical TEB access.
    if (op.mem.segment == X86_REG_GS
        && op.mem.base == X86_REG_INVALID
        && op.mem.index == X86_REG_INVALID
        && op.mem.disp >= 0) {
        const char* nm = TebFieldName((uint64_t) op.mem.disp);
        if (nm) return std::string(nm);
        // Unknown GS offset — render as __readgsqword-style for clarity.
        char buf[64];
        std::snprintf(buf, sizeof(buf), "__readgs%s(0x%llX)",
                      (op.size == 8 ? "qword" :
                       op.size == 4 ? "dword" :
                       op.size == 2 ? "word"  : "byte"),
                      (unsigned long long) op.mem.disp);
        return std::string(buf);
    }
    // RIP-relative substitution
    if (ripDataNames != nullptr
        && op.mem.base == X86_REG_RIP
        && op.mem.index == X86_REG_INVALID) {
        uint64_t tgt = ins.address + ins.size + (uint64_t)op.mem.disp;
        auto it = ripDataNames->find(tgt);
        if (it != ripDataNames->end()) {
            // String literal target → load of *(u8*)"…" makes no sense;
            // render as the literal so the LEA path also reads naturally.
            // Symbol/g_label target → bare name (it's an lvalue).
            const std::string& nm = it->second;
            bool isLit = (!nm.empty() && (nm.front() == '"' || (nm.size() > 1 && nm[0] == 'L' && nm[1] == '"')));
            if (isLit) return nm;
            return nm;     // bare name — `if (g_flag != 0)` reads cleanly
        }
    }
    // Stack-local naming (RSP+N / RBP+N)
    if (op.mem.index == X86_REG_INVALID
        && op.mem.segment == X86_REG_INVALID) {
        const char* prefix = nullptr;
        long long disp = 0;
        if (op.mem.base == X86_REG_RSP) {
            prefix = "local"; disp = op.mem.disp;
        } else if (op.mem.base == X86_REG_RBP) {
            if      (op.mem.disp >= 0x10) { prefix = "arg";   disp = op.mem.disp; }
            else if (op.mem.disp <  0)    { prefix = "local"; disp = -op.mem.disp; }
        }
        if (prefix != nullptr) {
            char buf[40];
            snprintf(buf, sizeof(buf), "%s_%llX", prefix,
                     (unsigned long long)(disp < 0 ? -disp : disp));
            // Note: locals are addressable storage, so a "load" of
            // local_30 means the value AT that storage. We use the
            // bare name; tag the type via /* u64 */ comment downstream
            // if needed. Cleaner than "*(*((u64)&local_30))".
            return std::string(buf);
        }
    }
    std::ostringstream oss;
    const char* typeName = typeOverride ? typeOverride : MemTypeFor((uint8_t) op.size);
    oss << "*(" << typeName << "*)("
        << FormatMemAddr(h, op) << ")";
    return oss.str();
}

// Backward-compat overload used by LEA (LiftPseudo) and other places
// that don't have RIP-name resolution wired through.
std::string FormatMemOp(csh h, const cs_insn& ins, const cs_x86_op& op) {
    return FormatMemOp(h, ins, op, nullptr, nullptr);
}

// If this memory operand is RIP-relative (the common x64 pattern for
// global access), compute the absolute target address. Returns 0 if not
// RIP-relative or the address can't be computed.
uint64_t RipRelativeTarget(const cs_insn& ins, const cs_x86_op& op) {
    if (op.type != X86_OP_MEM) return 0;
    if (op.mem.base != X86_REG_RIP) return 0;
    return ins.address + ins.size + (uint64_t)op.mem.disp;
}

std::string FormatOp(csh h, const cs_insn& ins, const cs_x86_op& op,
                     const std::map<uint64_t, std::string>* ripDataNames,
                     const char* typeOverride = nullptr) {
    if (op.type == X86_OP_REG) return RegName(h, op.reg);
    if (op.type == X86_OP_IMM) {
        char buf[32];
        int64_t v = op.imm;
        if (v < 0 && v > -0x10000) snprintf(buf, sizeof(buf), "-0x%llX",
                                              (unsigned long long)(-v));
        else                       snprintf(buf, sizeof(buf), "0x%llX",
                                              (unsigned long long) v);
        return buf;
    }
    if (op.type == X86_OP_MEM) return FormatMemOp(h, ins, op, ripDataNames, typeOverride);
    return "?";
}

// Backward-compat overload (no RIP-name resolution).
std::string FormatOp(csh h, const cs_insn& ins, const cs_x86_op& op) {
    return FormatOp(h, ins, op, nullptr);
}

// ===================================================================
// DEFECT 2: symbolic constant tracking for mask operands.
// ===================================================================
//
// `test byte [rdx+0x80], r10b` where r10b was set to 1 far above rendered as
//
//     if ((lVar2->field_0x80 & iVar3) != 0) goto loc_51C370;
//
// The mask is INVISIBLE at the use site: iVar3 is just a per-web name and the
// reader has to scroll up (or diff against --raw) to learn it is the constant
// 1. Worse, `test dword [rdx+0x34], ecx` where `shlx ecx, r10d, esi` computed
// `1 << peer` rendered as an opaque `& iVar4`, hiding that the test selects
// ONE peer's bit rather than testing a set.
//
// RegSymTab maps a register family to a short SYMBOLIC description of its
// current value ("1", "(1 << p2)"). It is populated by a cheap linear pass and
// consulted only when formatting the operands of a flag setter, so it can
// never introduce a wrong value into a normal data-flow line: if we don't know
// the value we simply fall back to the existing rendering.
struct RegSymTab {
    // canonical 64-bit capstone reg id -> symbolic value text
    std::map<unsigned, std::string> v;
};

// Canonicalize any sub-register to its 64-bit family id, so a value written
// via `mov r10d, 1` is found when the use site reads `r10b`.
inline unsigned CanonReg64(unsigned r) {
    switch (r) {
        case X86_REG_RAX: case X86_REG_EAX: case X86_REG_AX: case X86_REG_AH: case X86_REG_AL: return X86_REG_RAX;
        case X86_REG_RBX: case X86_REG_EBX: case X86_REG_BX: case X86_REG_BH: case X86_REG_BL: return X86_REG_RBX;
        case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX: case X86_REG_CH: case X86_REG_CL: return X86_REG_RCX;
        case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX: case X86_REG_DH: case X86_REG_DL: return X86_REG_RDX;
        case X86_REG_RSI: case X86_REG_ESI: case X86_REG_SI: case X86_REG_SIL: return X86_REG_RSI;
        case X86_REG_RDI: case X86_REG_EDI: case X86_REG_DI: case X86_REG_DIL: return X86_REG_RDI;
        case X86_REG_RBP: case X86_REG_EBP: case X86_REG_BP: case X86_REG_BPL: return X86_REG_RBP;
        case X86_REG_RSP: case X86_REG_ESP: case X86_REG_SP: case X86_REG_SPL: return X86_REG_RSP;
        case X86_REG_R8:  case X86_REG_R8D:  case X86_REG_R8W:  case X86_REG_R8B:  return X86_REG_R8;
        case X86_REG_R9:  case X86_REG_R9D:  case X86_REG_R9W:  case X86_REG_R9B:  return X86_REG_R9;
        case X86_REG_R10: case X86_REG_R10D: case X86_REG_R10W: case X86_REG_R10B: return X86_REG_R10;
        case X86_REG_R11: case X86_REG_R11D: case X86_REG_R11W: case X86_REG_R11B: return X86_REG_R11;
        case X86_REG_R12: case X86_REG_R12D: case X86_REG_R12W: case X86_REG_R12B: return X86_REG_R12;
        case X86_REG_R13: case X86_REG_R13D: case X86_REG_R13W: case X86_REG_R13B: return X86_REG_R13;
        case X86_REG_R14: case X86_REG_R14D: case X86_REG_R14W: case X86_REG_R14B: return X86_REG_R14;
        case X86_REG_R15: case X86_REG_R15D: case X86_REG_R15W: case X86_REG_R15B: return X86_REG_R15;
        default: return r;
    }
}

// Per-instruction snapshot of known symbolic register values, consulted when
// rendering flag-setter operands. Set for the duration of one function's emit
// (thread_local so parallel decompiles in `dgrep` cannot interfere). A raw
// pointer rather than a parameter because LiftPseudo's operand rendering is
// reached from six different structural paths; threading it through all of
// them would leave some paths silently unfixed, which is exactly the failure
// mode this whole change set is about.
thread_local const std::map<uint64_t, RegSymTab>* g_regSymAt = nullptr;

// Look up the symbolic value of a flag-setter's register operand, if known.
// Returns empty when unknown -- callers then keep their existing rendering.
inline std::string SymValueFor(uint64_t insAddr, const cs_x86_op& op) {
    if (!g_regSymAt) return "";
    if (op.type != X86_OP_REG) return "";
    auto it = g_regSymAt->find(insAddr);
    if (it == g_regSymAt->end()) return "";
    auto vit = it->second.v.find(CanonReg64(op.reg));
    if (vit == it->second.v.end()) return "";
    return vit->second;
}

// Render a bitmask operand. A single-bit constant is additionally annotated
// `bitN` so `& 0x1` reads as "bit 0" without the reader doing the math.
inline std::string RenderMaskOperand(const std::string& text) {
    // Pure hex/decimal single-bit constant?
    const char* s = text.c_str();
    char* end = nullptr;
    unsigned long long uv = std::strtoull(s, &end, 0);
    if (end && *end == 0 && uv != 0 && (uv & (uv - 1)) == 0) {
        int bit = 0; unsigned long long t = uv;
        while (t > 1) { bit++; t >>= 1; }
        char b[64];
        std::snprintf(b, sizeof(b), "%s /*bit%d*/", text.c_str(), bit);
        return b;
    }
    return text;
}

// Render operand `i` of flag-setter `fs`. When the operand is a register whose
// value is a known constant / shift expression, print THAT instead of the
// register's per-web name -- the whole point of DEFECT 2 is that a mask must be
// legible at the point where it is applied.
inline std::string FormatFlagOperand(csh h, const cs_insn& fs, int i,
                                     const std::map<uint64_t, std::string>* ripDataNames,
                                     bool asMask) {
    const cs_x86_op& op = fs.detail->x86.operands[i];
    std::string sym = SymValueFor(fs.address, op);
    std::string text = sym.empty()
        ? FormatOp(h, fs, op, ripDataNames)
        : sym;
    if (op.type == X86_OP_IMM && sym.empty()) {
        // Immediates already print as constants; still annotate single bits.
        return asMask ? RenderMaskOperand(text) : text;
    }
    return asMask ? RenderMaskOperand(text) : text;
}

// DEFECT 3: a "CMP-like" flag setter is any 2-operand compare whose operands
// are the two things being compared. That includes the SSE/AVX scalar float
// compares, not just X86_INS_CMP. Treating `vcomiss xmm6, xmm0` as non-CMP
// left the consuming `jbe` with no operands to name and it rendered as
// `if ((unsigned)?? <= ??)` — an unreadable predicate on the branch that
// decides accept-vs-reject in +0x4C1160.
inline bool IsCmpLike(unsigned id) {
    switch (id) {
        case X86_INS_CMP:
        case X86_INS_COMISS:  case X86_INS_UCOMISS:
        case X86_INS_COMISD:  case X86_INS_UCOMISD:
        case X86_INS_VCOMISS: case X86_INS_VUCOMISS:
        case X86_INS_VCOMISD: case X86_INS_VUCOMISD:
            return true;
        default: return false;
    }
}
// Float compares set CF/ZF so MSVC uses the UNSIGNED jcc forms (JA/JBE/...),
// but the values are floats. Tagging the predicate "(unsigned)" is actively
// wrong there, so callers strip it for these.
inline bool IsFloatCmp(unsigned id) {
    return id != X86_INS_CMP && IsCmpLike(id);
}
// Strip the "(unsigned)" qualifier from a predicate string when the flags
// came from a float compare.
inline std::string PredForSetter(const char* pred, unsigned setterId) {
    std::string p = pred ? pred : "?";
    if (!IsFloatCmp(setterId)) return p;
    size_t u = p.find(" (unsigned)");
    if (u != std::string::npos) p.erase(u, std::strlen(" (unsigned)"));
    return p;
}

// Map ConditionCode → C operator for cmp/test + jcc patterns.
// `prevWasTest`: prior flag-setter was a TEST or arithmetic op (compare
// to zero); affects equality and signed/unsigned ordering predicates.
const char* JccPredicate(unsigned id, bool prevWasTest) {
    switch (id) {
        case X86_INS_JE:  return prevWasTest ? "== 0"  : "==";
        case X86_INS_JNE: return prevWasTest ? "!= 0"  : "!=";
        case X86_INS_JG:  return prevWasTest ? "> 0"   : ">";
        case X86_INS_JGE: return prevWasTest ? ">= 0"  : ">=";
        case X86_INS_JL:  return prevWasTest ? "< 0"   : "<";
        case X86_INS_JLE: return prevWasTest ? "<= 0"  : "<=";
        case X86_INS_JA:  return prevWasTest ? "!= 0 (unsigned)" : "> (unsigned)";
        case X86_INS_JAE: return prevWasTest ? ">= 0 (unsigned)" : ">= (unsigned)";
        case X86_INS_JB:  return prevWasTest ? "< 0 (unsigned)"  : "< (unsigned)";
        case X86_INS_JBE: return prevWasTest ? "== 0 (unsigned)" : "<= (unsigned)";
        case X86_INS_JS:  return "< 0 (signed)";
        case X86_INS_JNS: return ">= 0 (signed)";
        case X86_INS_JO:  return "(overflow)";
        case X86_INS_JNO: return "(!overflow)";
        case X86_INS_JP:  return "(parity)";
        case X86_INS_JNP: return "(!parity)";
        default:          return "?";
    }
}

// The INVERTED operator for each Jcc — used by CFG structuring to emit
// natural inverted conditions ("if (a != b)") instead of "if (!(a == b))".
const char* JccInvertedPredicate(unsigned id, bool prevWasTest) {
    switch (id) {
        case X86_INS_JE:  return prevWasTest ? "!= 0"  : "!=";
        case X86_INS_JNE: return prevWasTest ? "== 0"  : "==";
        case X86_INS_JG:  return prevWasTest ? "<= 0"  : "<=";
        case X86_INS_JGE: return prevWasTest ? "< 0"   : "<";
        case X86_INS_JL:  return prevWasTest ? ">= 0"  : ">=";
        case X86_INS_JLE: return prevWasTest ? "> 0"   : ">";
        case X86_INS_JA:  return prevWasTest ? "== 0 (unsigned)" : "<= (unsigned)";
        case X86_INS_JAE: return prevWasTest ? "< 0 (unsigned)"  : "< (unsigned)";
        case X86_INS_JB:  return prevWasTest ? ">= 0 (unsigned)" : ">= (unsigned)";
        case X86_INS_JBE: return prevWasTest ? "!= 0 (unsigned)" : "> (unsigned)";
        case X86_INS_JS:  return ">= 0 (signed)";
        case X86_INS_JNS: return "< 0 (signed)";
        default:          return "?";
    }
}

// Lift one instruction to a pseudo-C line. Returns empty for boring
// stack-management instructions (push/pop/leave/ret w/o value); those
// can be hidden from the pseudo column or shown via the asm anyway.
// `prev` is the previous instruction (used to look up cmp/test results
// referenced by a following jcc); `labelOf` translates branch-target
// VAs into a label name (e.g. "bb_3").
std::string LiftPseudo(csh h, const cs_insn& ins, const cs_insn* prev,
                       const cs_insn* flagPrev,
                       const std::map<uint64_t, std::string>& labelOf,
                       const std::map<uint32_t, std::string>& callNames,
                       const std::map<uint64_t, std::string>& ripDataNames,
                       uint64_t imageBase) {
    const cs_x86& x = ins.detail->x86;
    auto opStr = [&](int i) { return FormatOp(h, ins, x.operands[i], &ripDataNames); };
    // Typed variant for SSE instructions: memory operands get float/double
    // instead of the generic u32/u64 tag.
    auto opStrT = [&](int i, const char* ty) {
        return FormatOp(h, ins, x.operands[i], &ripDataNames, ty);
    };
    auto pStr  = [&](int i) {
        return prev ? FormatOp(h, *prev, prev->detail->x86.operands[i], &ripDataNames)
                    : std::string("?");
    };

    // Helper: detect whether a memory operand targets the stack frame
    // (RSP-based or RBP-based with negative displacement, i.e. local).
    auto isStackFrameWrite = [&](const cs_x86_op& op) -> bool {
        if (op.type != X86_OP_MEM) return false;
        if (op.mem.base == X86_REG_RSP) return true;
        if (op.mem.base == X86_REG_RBP && op.mem.disp < 0x10) return true;
        return false;
    };

    switch (ins.id) {
        // DEFECT 1: `movabs r64, imm64` (REX.W B8+rd) was NOT modeled. It fell
        // through to the `// <unmodeled: movabs>` marker, which means the
        // destination register kept its STALE per-web binding from an earlier
        // unrelated value. A subsequent `test rax, rbx` then rendered as
        // `(lVar13 & iVar8)` — a *set-membership* test against another
        // computed set — when the real code is `rbx & 0x1FFFFFFFFF`, i.e. a
        // plain constant bitmask ("is anything packed?"). That misread caused
        // a wrong root-cause during the 2026-08 Campaign-Evolved session.
        // Model it explicitly and render the imm64 as a constant.
        case X86_INS_MOVABS:
            if (x.op_count == 2 && x.operands[1].type == X86_OP_IMM) {
                char ib[64];
                unsigned long long uv = (unsigned long long) x.operands[1].imm;
                std::snprintf(ib, sizeof(ib), "0x%llX", uv);
                std::string line = opStr(0) + " = " + ib + ";";
                // Annotate obviously-mask-shaped constants (a run of low set
                // bits) with their bit-width so `0x1FFFFFFFFF` reads as
                // "low 37 bits" instead of as an opaque magic number.
                if (uv != 0 && (uv & (uv + 1)) == 0) {
                    int bits = 0; unsigned long long t = uv;
                    while (t) { bits++; t >>= 1; }
                    char nb[96];
                    std::snprintf(nb, sizeof(nb),
                                  "   /* CONSTANT movabs: low %d bits mask */", bits);
                    line += nb;
                } else {
                    line += "   /* CONSTANT movabs (imm64) */";
                }
                if (isStackFrameWrite(x.operands[0])) line += " // [stack]";
                return line;
            }
            if (x.op_count == 2) {
                // movabs moffs form (`mov rax, [abs64]`) — still a real move.
                return opStr(0) + " = " + opStr(1) + ";   /* movabs moffs */";
            }
            break;
        case X86_INS_MOV:
        case X86_INS_MOVZX:
        case X86_INS_MOVSX:
        case X86_INS_MOVSXD:
            if (x.op_count == 2) {
                std::string line = opStr(0) + " = " + opStr(1) + ";";
                if (isStackFrameWrite(x.operands[0])) line += " // [stack]";
                return line;
            }
            break;
        case X86_INS_LEA:
            if (x.op_count == 2 && x.operands[1].type == X86_OP_MEM) {
                // RIP-relative target with a resolved symbol → bare name.
                // Catches `lea rax, [rip+disp]` where disp lands on a
                // vtable, string, or other named global.
                const auto& m = x.operands[1];
                if (m.mem.base == X86_REG_RIP && m.mem.index == X86_REG_INVALID) {
                    uint64_t tgt = ins.address + ins.size + (uint64_t) m.mem.disp;
                    auto it = ripDataNames.find(tgt);
                    if (it != ripDataNames.end()) {
                        return opStr(0) + " = " + it->second + ";";
                    }
                }
                // LEA gives the EFFECTIVE ADDRESS — use the bare address
                // expression, not the dereferenced *(uN*)(...) form.
                return opStr(0) + " = (" + FormatMemAddr(h, x.operands[1]) + ");";
            }
            break;
        case X86_INS_ADD: if (x.op_count==2) return opStr(0)+" += "+opStr(1)+";"; break;
        case X86_INS_SUB: if (x.op_count==2) return opStr(0)+" -= "+opStr(1)+";"; break;
        case X86_INS_AND: if (x.op_count==2) return opStr(0)+" &= "+opStr(1)+";"; break;
        case X86_INS_OR:
            if (x.op_count == 2) {
                // `OR reg, -1` (or 0xFFFFFFFFFFFFFFFF) is the canonical
                // "set reg to -1" idiom. `OR reg, 0xFFFFFFFF` on a 32-bit
                // dest zero-extends and equally sets the full 64-bit reg
                // to 0xFFFFFFFF. In both cases the prior value of reg is
                // discarded by the OR — render as a plain assignment.
                if (x.operands[0].type == X86_OP_REG
                    && x.operands[1].type == X86_OP_IMM) {
                    int64_t imm = x.operands[1].imm;
                    int destSize = x.operands[0].size;
                    // 64-bit dest with imm == -1 (sign-extended 0xFF..FF)
                    if (destSize >= 8 && imm == -1)
                        return opStr(0) + " = -1;";
                    // 32-bit dest with imm == 0xFFFFFFFF (or -1)
                    if (destSize == 4
                        && (imm == (int64_t) 0xFFFFFFFF || imm == -1))
                        return opStr(0) + " = 0xFFFFFFFF;";
                    // 16-bit dest with imm == 0xFFFF
                    if (destSize == 2 && imm == (int64_t) 0xFFFF)
                        return opStr(0) + " = 0xFFFF;";
                    // 8-bit dest with imm == 0xFF
                    if (destSize == 1 && imm == (int64_t) 0xFF)
                        return opStr(0) + " = 0xFF;";
                }
                return opStr(0) + " |= " + opStr(1) + ";";
            }
            break;
        case X86_INS_SHL: if (x.op_count==2) return opStr(0)+" <<= "+opStr(1)+";"; break;
        case X86_INS_SHR: if (x.op_count==2) return opStr(0)+" >>= "+opStr(1)+";"; break;
        case X86_INS_SAR: if (x.op_count==2) return opStr(0)+" >>= "+opStr(1)+"; // signed"; break;
        case X86_INS_XOR:
            if (x.op_count == 2) {
                if (x.operands[0].type == X86_OP_REG
                    && x.operands[1].type == X86_OP_REG
                    && x.operands[0].reg == x.operands[1].reg) {
                    return opStr(0) + " = 0;";
                }
                return opStr(0) + " ^= " + opStr(1) + ";";
            }
            break;
        case X86_INS_INC: if (x.op_count==1) return opStr(0)+"++;"; break;
        case X86_INS_DEC: if (x.op_count==1) return opStr(0)+"--;"; break;
        case X86_INS_NEG: if (x.op_count==1) return opStr(0)+" = -"+opStr(0)+";"; break;
        case X86_INS_NOT: if (x.op_count==1) return opStr(0)+" = ~"+opStr(0)+";"; break;
        case X86_INS_IMUL:
            if (x.op_count == 2) return opStr(0) + " *= " + opStr(1) + ";";
            if (x.op_count == 3) return opStr(0) + " = " + opStr(1) + " * " + opStr(2) + ";";
            break;
        case X86_INS_MUL:    return "rdx:rax = rax * " + (x.op_count?opStr(0):std::string("?")) + ";";
        case X86_INS_DIV:    return "rax = rdx:rax / " + (x.op_count?opStr(0):std::string("?"))
                                  + "; rdx = remainder;";
        case X86_INS_IDIV:   return "rax = rdx:rax / " + (x.op_count?opStr(0):std::string("?"))
                                  + "; rdx = remainder; // signed";
        case X86_INS_ROL: if (x.op_count==2) return opStr(0)+" = rol("+opStr(0)+", "+opStr(1)+");"; break;
        case X86_INS_ROR: if (x.op_count==2) return opStr(0)+" = ror("+opStr(0)+", "+opStr(1)+");"; break;
        // BMI2 variable-shift (VEX-encoded, no flags). Three operands:
        // `shlx dst, src, cnt`. MUST be modeled — the big-endian bitstream
        // core (0x206560) uses these in the refill path; dropping them takes
        // the decoded bit from the wrong SSA value.
        case X86_INS_SHLX: if (x.op_count==3) return opStr(0)+" = "+opStr(1)+" << "+opStr(2)+";"; break;
        case X86_INS_SHRX: if (x.op_count==3) return opStr(0)+" = "+opStr(1)+" >> "+opStr(2)+";"; break;
        case X86_INS_SARX: if (x.op_count==3) return opStr(0)+" = "+opStr(1)+" >> "+opStr(2)+"; // signed"; break;
        // Byte-swap (endian flip). MUST be modeled: MSVC uses `bswap` to compare
        // big-endian on-disk FourCCs/BLF fields, e.g. `bswap edx; cmp edx, 0x5F626C66`
        // ("_blf"). Dropping it makes the compare read against un-swapped bytes and
        // silently misleads endianness analysis.
        case X86_INS_BSWAP: if (x.op_count==1) return opStr(0)+" = bswap("+opStr(0)+");"; break;
        case X86_INS_MOVBE: if (x.op_count==2) return opStr(0)+" = bswap("+opStr(1)+");   // movbe"; break;
        case X86_INS_BT:  if (x.op_count==2) return std::string("// bit test: ")+opStr(0)+" >> "+opStr(1); break;
        case X86_INS_BTS: if (x.op_count==2) return opStr(0)+" |= (1 << "+opStr(1)+");"; break;
        case X86_INS_BTR: if (x.op_count==2) return opStr(0)+" &= ~(1 << "+opStr(1)+");"; break;
        // SSE / SIMD: pretty-print as register-to-register copies of vector
        // values; lift just enough to make memcpy/memset folds visible.
        // SSE / SIMD — drop the trailing `// movaps` etc. annotations
        // (they read as raw assembly leaking through and add noise).
        // The lifted shape (`xmm6 = *(u128*)(...)`) already conveys
        // what's needed; users wanting the raw mnemonic can use --pseudo.
        // SSE and their VEX/AVX (`v`-prefixed) equivalents. The AVX loads/
        // stores are extremely common in modern MSVC codegen; leaving them
        // unmodeled silently drops the move (and now shows as an
        // `// <unmodeled: vmovups>` marker), so model them the same way.
        // CORRECTNESS: the 16-byte forms below are WHOLE-XMM moves and are
        // routinely used to copy PLAIN STRUCTS (two packed qwords, a handle +
        // an id, etc.), not floats. Typing them `float` actively misleads:
        // during the 2026-07 port work `vmovups xmm0,[rax+rcx*8]` followed by
        // `vmovd`/`vpextrq` extraction was rendered as `*(float*)`, when the
        // low dword was a handle and the high qword a uint64 XUID. Anyone
        // reading only the pseudocode concluded the function dealt in floats.
        // Model them as a 16-byte aggregate so the extractions type correctly.
        case X86_INS_MOVUPS: case X86_INS_MOVAPS:
        case X86_INS_MOVDQU: case X86_INS_MOVDQA:
        case X86_INS_VMOVUPS: case X86_INS_VMOVAPS:
        case X86_INS_VMOVDQU: case X86_INS_VMOVDQA:
            if (x.op_count == 3)
                return opStrT(0, "m128") + " = " + opStrT(2, "m128") + ";"
                     + "   /* 16-byte XMM move: aggregate/packed copy, NOT a float */";
            if (x.op_count == 2)
                return opStrT(0, "m128") + " = " + opStrT(1, "m128") + ";"
                     + "   /* 16-byte XMM move: aggregate/packed copy, NOT a float */";
            break;
        // Genuinely SCALAR single-precision: these really are floats.
        case X86_INS_MOVSS:
        case X86_INS_VMOVSS:
            // VEX scalar merge form has 3 operands (dst, src1, src2) — the
            // moved data is the LAST operand.
            if (x.op_count == 3)
                return opStrT(0, "float") + " = " + opStrT(2, "float") + ";";
            if (x.op_count == 2)
                return opStrT(0, "float") + " = " + opStrT(1, "float") + ";";
            break;
        case X86_INS_MOVSD:
        case X86_INS_VMOVSD:
            if (x.op_count == 3)
                return opStrT(0, "double") + " = " + opStrT(2, "double") + ";";
            if (x.op_count == 2)
                return opStrT(0, "double") + " = " + opStrT(1, "double") + ";";
            break;
        case X86_INS_MOVD:   case X86_INS_MOVQ:
        case X86_INS_VMOVD:  case X86_INS_VMOVQ:
            if (x.op_count == 2)
                return opStr(0) + " = " + opStr(1) + ";";
            break;
        // XMM LANE EXTRACTION. Previously unmodeled, which silently DROPPED
        // the most informative line in several functions: `vmovups` loads a
        // 16-byte struct and these pull the individual fields back out. In
        // the 2026-07 port work an unmodeled `vpextrq` hid the fact that a
        // uint64 XUID was being read out of the high lane.
        case X86_INS_PEXTRQ: case X86_INS_VPEXTRQ:
        case X86_INS_PEXTRD: case X86_INS_VPEXTRD:
        case X86_INS_PEXTRW: case X86_INS_VPEXTRW:
        case X86_INS_PEXTRB: case X86_INS_VPEXTRB: {
            if (x.op_count != 3) break;
            if (x.operands[2].type != X86_OP_IMM) break;
            const unsigned lane = (unsigned) x.operands[2].imm;
            unsigned laneBits = 64;
            switch (ins.id) {
                case X86_INS_PEXTRD: case X86_INS_VPEXTRD: laneBits = 32; break;
                case X86_INS_PEXTRW: case X86_INS_VPEXTRW: laneBits = 16; break;
                case X86_INS_PEXTRB: case X86_INS_VPEXTRB: laneBits = 8;  break;
                default: laneBits = 64; break;
            }
            char note[160];
            snprintf(note, sizeof(note),
                     "   /* extract %u-bit lane %u out of the 16-byte XMM value */",
                     laneBits, lane);
            char lanesuffix[48];
            snprintf(lanesuffix, sizeof(lanesuffix), ".u%u[%u]", laneBits, lane);
            return opStr(0) + " = " + opStr(1) + lanesuffix + ";" + note;
        }
        // SBB dst, src → dst = dst - src - CF (borrow). Modeled explicitly so
        // the borrow isn't silently dropped.
        case X86_INS_SBB:
            if (x.op_count == 2)
                return opStr(0) + " = " + opStr(0) + " - " + opStr(1) + " - carry;";
            break;
        case X86_INS_PXOR:
        case X86_INS_VPXOR:
            // VEX form: `vpxor dst, src1, src2` (3 operands).
            if (x.op_count == 3 && x.operands[1].type==X86_OP_REG
                && x.operands[2].type==X86_OP_REG
                && x.operands[1].reg == x.operands[2].reg) {
                return opStr(0) + " = 0;";
            }
            if (x.op_count == 3) return opStr(0)+" = "+opStr(1)+" ^ "+opStr(2)+";";
            if (x.op_count == 2 && x.operands[0].type==X86_OP_REG
                && x.operands[1].type==X86_OP_REG
                && x.operands[0].reg == x.operands[1].reg) {
                return opStr(0) + " = 0;";
            }
            if (x.op_count == 2) return opStr(0)+" ^= "+opStr(1)+";";
            break;
        case X86_INS_XORPS: case X86_INS_XORPD:
        case X86_INS_VXORPS: case X86_INS_VXORPD:
            if (x.op_count == 3 && x.operands[1].type==X86_OP_REG
                && x.operands[2].type==X86_OP_REG
                && x.operands[1].reg == x.operands[2].reg) {
                return opStr(0) + " = 0.0f;";
            }
            if (x.op_count == 2 && x.operands[0].type==X86_OP_REG
                && x.operands[1].type==X86_OP_REG
                && x.operands[0].reg == x.operands[1].reg) {
                return opStr(0) + " = 0.0f;";
            }
            break;
        case X86_INS_ADDSS:
            if (x.op_count==2) return opStr(0)+" += "+opStrT(1, "float")+";"; break;
        case X86_INS_ADDSD:
            if (x.op_count==2) return opStr(0)+" += "+opStrT(1, "double")+";"; break;
        case X86_INS_SUBSS:
            if (x.op_count==2) return opStr(0)+" -= "+opStrT(1, "float")+";"; break;
        case X86_INS_SUBSD:
            if (x.op_count==2) return opStr(0)+" -= "+opStrT(1, "double")+";"; break;
        case X86_INS_MULSS:
            if (x.op_count==2) return opStr(0)+" *= "+opStrT(1, "float")+";"; break;
        case X86_INS_MULSD:
            if (x.op_count==2) return opStr(0)+" *= "+opStrT(1, "double")+";"; break;
        case X86_INS_DIVSS:
            if (x.op_count==2) return opStr(0)+" /= "+opStrT(1, "float")+";"; break;
        case X86_INS_DIVSD:
            if (x.op_count==2) return opStr(0)+" /= "+opStrT(1, "double")+";"; break;
        case X86_INS_SQRTSS:
            if (x.op_count==2) return opStr(0)+" = sqrtf("+opStrT(1, "float")+");"; break;
        case X86_INS_SQRTSD:
            if (x.op_count==2) return opStr(0)+" = sqrt("+opStrT(1, "double")+");"; break;
        case X86_INS_RSQRTSS:
            if (x.op_count==2) return opStr(0)+" = rsqrtf("+opStrT(1, "float")+");"; break;
        case X86_INS_RCPSS:
            if (x.op_count==2) return opStr(0)+" = rcpf("+opStrT(1, "float")+");"; break;
        case X86_INS_CVTSI2SS:
            if (x.op_count==2) return opStr(0)+" = (float)"+opStr(1)+";"; break;
        case X86_INS_CVTSI2SD:
            if (x.op_count==2) return opStr(0)+" = (double)"+opStr(1)+";"; break;
        case X86_INS_CVTSS2SI: case X86_INS_CVTSD2SI:
            if (x.op_count==2) return opStr(0)+" = (int)"+opStr(1)+";"; break;
        case X86_INS_CVTTSS2SI: case X86_INS_CVTTSD2SI:
            if (x.op_count==2) return opStr(0)+" = (int)"+opStr(1)+"; // truncate"; break;
        case X86_INS_CVTSS2SD:
            if (x.op_count==2) return opStr(0)+" = (double)"+opStrT(1, "float")+";"; break;
        case X86_INS_CVTSD2SS:
            if (x.op_count==2) return opStr(0)+" = (float)"+opStrT(1, "double")+";"; break;
        case X86_INS_COMISS: case X86_INS_UCOMISS:
        case X86_INS_COMISD: case X86_INS_UCOMISD:
            // Float/double compare — sets EFLAGS like CMP. Hide; the
            // following jcc/setcc emits the condition.
            return "";
        case X86_INS_LEAVE: case X86_INS_ENTER:
        case X86_INS_NOP:
            return "";   // hidden — stack management or padding
        case X86_INS_PUSH:
            // PUSH that isn't part of the standard MSVC reg-save
            // prolog is meaningful (vararg call, non-local jmp setup).
            // Lift as `push(<reg>)` so the user sees it; later passes
            // can hide it again when paired with a matching POP epilog.
            if (x.op_count == 1)
                return std::string("push(") + opStr(0) + ");";
            break;
        case X86_INS_POP:
            // POP that isn't part of the epilog restores a value into
            // a register — lift as `<reg> = pop();` so it's visible.
            if (x.op_count == 1)
                return opStr(0) + " = pop();";
            break;
        case X86_INS_CMP:
        case X86_INS_TEST:
        // DEFECT 3: the VEX scalar compares belong here too — otherwise they
        // print as `// <unmodeled: vcomiss>` while the jcc that consumes them
        // prints `?? <= ??`, and the reader can't recover the predicate.
        case X86_INS_VCOMISS: case X86_INS_VUCOMISS:
        case X86_INS_VCOMISD: case X86_INS_VUCOMISD:
            // Hide; the following jcc/setcc/cmovcc emits the
            // condition. The post-pass that consumes these flag
            // setters knows the operand identities.
            return "";
        case X86_INS_SETE:  case X86_INS_SETNE: case X86_INS_SETG:
        case X86_INS_SETGE: case X86_INS_SETL:  case X86_INS_SETLE:
        case X86_INS_SETA:  case X86_INS_SETAE: case X86_INS_SETB:
        case X86_INS_SETBE: case X86_INS_SETS:  case X86_INS_SETNS:
        case X86_INS_SETO:  case X86_INS_SETNO: case X86_INS_SETP:
        case X86_INS_SETNP: {
            // SETcc dest, where dest := (flags match cc) ? 1 : 0.
            // Lift as `<dest> = (<flagPrev expr> <cmp> <rhs>) ? 1 : 0;`
            // using the most recent CMP/TEST as the flag source.
            if (x.op_count != 1) break;
            const cs_insn* fp = flagPrev ? flagPrev : prev;
            // Map SETcc id → equivalent JCC id so we can reuse the
            // existing predicate helpers.
            unsigned asJcc;
            switch (ins.id) {
                case X86_INS_SETE:  asJcc = X86_INS_JE;  break;
                case X86_INS_SETNE: asJcc = X86_INS_JNE; break;
                case X86_INS_SETG:  asJcc = X86_INS_JG;  break;
                case X86_INS_SETGE: asJcc = X86_INS_JGE; break;
                case X86_INS_SETL:  asJcc = X86_INS_JL;  break;
                case X86_INS_SETLE: asJcc = X86_INS_JLE; break;
                case X86_INS_SETA:  asJcc = X86_INS_JA;  break;
                case X86_INS_SETAE: asJcc = X86_INS_JAE; break;
                case X86_INS_SETB:  asJcc = X86_INS_JB;  break;
                case X86_INS_SETBE: asJcc = X86_INS_JBE; break;
                case X86_INS_SETS:  asJcc = X86_INS_JS;  break;
                case X86_INS_SETNS: asJcc = X86_INS_JNS; break;
                case X86_INS_SETO:  asJcc = X86_INS_JO;  break;
                case X86_INS_SETNO: asJcc = X86_INS_JNO; break;
                case X86_INS_SETP:  asJcc = X86_INS_JP;  break;
                case X86_INS_SETNP: asJcc = X86_INS_JNP; break;
                default: asJcc = 0; break;
            }
            std::string cond;
            if (fp) {
                const cs_x86& px = fp->detail->x86;
                std::string pred = PredForSetter(
                    JccPredicate(asJcc, fp->id == X86_INS_TEST), fp->id);
                if (IsCmpLike(fp->id) && px.op_count == 2) {
                    cond = FormatOp(h, *fp, px.operands[0], &ripDataNames)
                         + " " + pred + " "
                         + FormatOp(h, *fp, px.operands[1], &ripDataNames);
                } else if (fp->id == X86_INS_TEST && px.op_count == 2) {
                    if (px.operands[0].type == X86_OP_REG
                        && px.operands[1].type == X86_OP_REG
                        && px.operands[0].reg == px.operands[1].reg) {
                        cond = FormatFlagOperand(h, *fp, 0, &ripDataNames, false)
                             + " " + pred;
                    } else {
                        cond = "(" + FormatFlagOperand(h, *fp, 0, &ripDataNames, false)
                             + " & " + FormatFlagOperand(h, *fp, 1, &ripDataNames, true)
                             + ") " + pred;
                    }
                } else if (px.op_count >= 1
                           && px.operands[0].type != X86_OP_INVALID
                           && (asJcc == X86_INS_JE  || asJcc == X86_INS_JNE
                            || asJcc == X86_INS_JS  || asJcc == X86_INS_JNS
                            || asJcc == X86_INS_JG  || asJcc == X86_INS_JGE
                            || asJcc == X86_INS_JL  || asJcc == X86_INS_JLE)) {
                    // OR/AND/XOR/ADD/SUB/INC/DEC/SHL/SHR/SAR/NEG/BT all leave
                    // their result in operand[0]; ZF/SF reflect that result.
                    // For ZF-based and SF-based predicates we can recover the
                    // comparison as `<result> <pred> 0`.
                    cond = FormatOp(h, *fp, px.operands[0], &ripDataNames)
                         + " " + pred + " 0";
                }
            }
            if (cond.empty()) {
                // FIX 4(c): don't hide the predicate behind an opaque
                // <cond>. Show the raw flag-setting instruction so the
                // condition is still auditable (e.g. an SSE compare).
                const cs_insn* fpf = flagPrev ? flagPrev : prev;
                if (fpf) {
                    std::string raw = fpf->mnemonic;
                    if (fpf->op_str[0]) { raw += " "; raw += fpf->op_str; }
                    cond = std::string("<flags: ") + raw + " | " + ins.mnemonic + ">";
                } else cond = "<cond>";
            }
            return opStr(0) + " = (" + cond + ") ? 1 : 0;";
        }
        case X86_INS_CMOVE:  case X86_INS_CMOVNE: case X86_INS_CMOVG:
        case X86_INS_CMOVGE: case X86_INS_CMOVL:  case X86_INS_CMOVLE:
        case X86_INS_CMOVA:  case X86_INS_CMOVAE: case X86_INS_CMOVB:
        case X86_INS_CMOVBE: case X86_INS_CMOVS:  case X86_INS_CMOVNS:
        case X86_INS_CMOVO:  case X86_INS_CMOVNO: case X86_INS_CMOVP:
        case X86_INS_CMOVNP: {
            // CMOVcc dst, src — `if (cc) dst = src;`. Lifted as a
            // ternary: `dst = (cond) ? src : dst;` so the read of
            // dst is explicit.
            if (x.op_count != 2) break;
            const cs_insn* fp = flagPrev ? flagPrev : prev;
            unsigned asJcc;
            switch (ins.id) {
                case X86_INS_CMOVE:  asJcc = X86_INS_JE;  break;
                case X86_INS_CMOVNE: asJcc = X86_INS_JNE; break;
                case X86_INS_CMOVG:  asJcc = X86_INS_JG;  break;
                case X86_INS_CMOVGE: asJcc = X86_INS_JGE; break;
                case X86_INS_CMOVL:  asJcc = X86_INS_JL;  break;
                case X86_INS_CMOVLE: asJcc = X86_INS_JLE; break;
                case X86_INS_CMOVA:  asJcc = X86_INS_JA;  break;
                case X86_INS_CMOVAE: asJcc = X86_INS_JAE; break;
                case X86_INS_CMOVB:  asJcc = X86_INS_JB;  break;
                case X86_INS_CMOVBE: asJcc = X86_INS_JBE; break;
                case X86_INS_CMOVS:  asJcc = X86_INS_JS;  break;
                case X86_INS_CMOVNS: asJcc = X86_INS_JNS; break;
                case X86_INS_CMOVO:  asJcc = X86_INS_JO;  break;
                case X86_INS_CMOVNO: asJcc = X86_INS_JNO; break;
                case X86_INS_CMOVP:  asJcc = X86_INS_JP;  break;
                case X86_INS_CMOVNP: asJcc = X86_INS_JNP; break;
                default: asJcc = 0; break;
            }
            std::string cond;
            if (fp) {
                const cs_x86& px = fp->detail->x86;
                std::string pred = PredForSetter(
                    JccPredicate(asJcc, fp->id == X86_INS_TEST), fp->id);
                if (IsCmpLike(fp->id) && px.op_count == 2) {
                    cond = FormatOp(h, *fp, px.operands[0], &ripDataNames)
                         + " " + pred + " "
                         + FormatOp(h, *fp, px.operands[1], &ripDataNames);
                } else if (fp->id == X86_INS_TEST && px.op_count == 2) {
                    if (px.operands[0].type == X86_OP_REG
                        && px.operands[1].type == X86_OP_REG
                        && px.operands[0].reg == px.operands[1].reg) {
                        cond = FormatFlagOperand(h, *fp, 0, &ripDataNames, false)
                             + " " + pred;
                    } else {
                        cond = "(" + FormatFlagOperand(h, *fp, 0, &ripDataNames, false)
                             + " & " + FormatFlagOperand(h, *fp, 1, &ripDataNames, true)
                             + ") " + pred;
                    }
                } else if (px.op_count >= 1
                           && px.operands[0].type != X86_OP_INVALID
                           && (asJcc == X86_INS_JE  || asJcc == X86_INS_JNE
                            || asJcc == X86_INS_JS  || asJcc == X86_INS_JNS
                            || asJcc == X86_INS_JG  || asJcc == X86_INS_JGE
                            || asJcc == X86_INS_JL  || asJcc == X86_INS_JLE)) {
                    // OR/AND/XOR/ADD/SUB/INC/DEC/SHL/SHR/SAR/NEG/BT all leave
                    // their result in operand[0]; ZF/SF reflect that result.
                    // For ZF-based and SF-based predicates we can recover the
                    // comparison as `<result> <pred> 0`.
                    cond = FormatOp(h, *fp, px.operands[0], &ripDataNames)
                         + " " + pred + " 0";
                }
            }
            if (cond.empty()) {
                // FIX 4(c): surface the raw flag source rather than <cond>.
                const cs_insn* fpf = flagPrev ? flagPrev : prev;
                if (fpf) {
                    std::string raw = fpf->mnemonic;
                    if (fpf->op_str[0]) { raw += " "; raw += fpf->op_str; }
                    cond = std::string("<flags: ") + raw + " | " + ins.mnemonic + ">";
                } else cond = "<cond>";
            }
            // ---------------------------------------------------------------
            // MSVC FOLDED-NULL-ADJUSTOR ANNOTATION.
            //
            // MSVC compiles `p ? &p->field : nullptr` (the base-class /
            // interface adjustor) as:
            //     lea   dst, [p + K]     ; K = the real field offset
            //     mov   tmp, imm         ; imm is a FOLDED OFFSET, not an address
            //     test  p, p
            //     cmove dst, tmp
            // Rendered naively the bare `imm` reads exactly like a struct
            // offset. During the 2026-07 port work this single idiom produced
            // TWO wrong answers in a row about a delegate's layout (0x98, then
            // 0x58) before a live memory dump disproved both. Annotate it so
            // the immediate can never be mistaken for an address again.
            //
            // Conservative trigger: flag source is `test r, r` (a null check)
            // and the CMOVcc source operand is an immediate.
            if (x.operands[1].type == X86_OP_IMM) {
                const cs_insn* fpn = flagPrev ? flagPrev : prev;
                if (fpn && fpn->id == X86_INS_TEST) {
                    const cs_x86& tx = fpn->detail->x86;
                    if (tx.op_count == 2
                        && tx.operands[0].type == X86_OP_REG
                        && tx.operands[1].type == X86_OP_REG
                        && tx.operands[0].reg == tx.operands[1].reg) {
                        const char* baseName = cs_reg_name(h, tx.operands[0].reg);
                        char note[256];
                        snprintf(note, sizeof(note),
                                 "   /* MSVC folded-null adjustor on %s: the immediate 0x%llX is a "
                                 "FOLDED OFFSET, NOT an address or struct-field offset. Read as "
                                 "`%s ? <ptr computed above> : 0`. */",
                                 baseName ? baseName : "?",
                                 (unsigned long long) x.operands[1].imm,
                                 baseName ? baseName : "?");
                        return opStr(0) + " = (" + cond + ") ? "
                                        + opStr(1) + " : " + opStr(0) + ";" + note;
                    }
                }
            }
            return opStr(0) + " = (" + cond + ") ? "
                            + opStr(1) + " : " + opStr(0) + ";";
        }
        case X86_INS_RET: case X86_INS_RETF: case X86_INS_RETFQ:
            return "return;";
        case X86_INS_CALL: {
            // Resolve direct CALL imm via callNames map.
            std::string target;
            std::string vcallNote;
            if (x.op_count > 0) {
                if (x.operands[0].type == X86_OP_IMM) {
                    uint64_t vt = (uint64_t) x.operands[0].imm;
                    if (vt >= imageBase) {
                        uint32_t rva = (uint32_t)(vt - imageBase);
                        auto it = callNames.find(rva);
                        if (it != callNames.end()) target = it->second;
                    }
                    if (target.empty()) {
                        char buf[32]; snprintf(buf, sizeof(buf), "sub_%llX",
                                                 (unsigned long long) vt);
                        target = buf;
                    }
                } else {
                    // Indirect call through a RIP-relative memory operand
                    // (`call qword ptr [rip+disp]`). If the target resolves
                    // to a bare identifier in ripDataNames — an IAT import
                    // (memcpy / EnterCriticalSection / …) or a named global
                    // function pointer — render `name(...)` directly instead
                    // of `(*name)(...)`. The bare-identifier shape excludes
                    // vtable/computed calls (those render through registers
                    // or `*(T*)(...)` deref forms).
                    std::string rendered = opStr(0);
                    bool bareImport = false;
                    if (x.operands[0].type == X86_OP_MEM
                        && x.operands[0].mem.base == X86_REG_RIP
                        && x.operands[0].mem.index == X86_REG_INVALID
                        && !rendered.empty()
                        && (rendered[0] == '_' || (rendered[0] >= 'A' && rendered[0] <= 'Z')
                                               || (rendered[0] >= 'a' && rendered[0] <= 'z'))) {
                        bareImport = true;
                        for (char c : rendered) {
                            if (!(c == '_' || (c >= '0' && c <= '9')
                                  || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
                                bareImport = false; break;
                            }
                        }
                    }
                    if (bareImport) {
                        // Direct import/global-fnptr call — no vcall note.
                        return rendered + "(...);";
                    }
                    target = "(*" + rendered + ")";
                    // A RIP-relative target is an absolute global (IAT slot
                    // or named function pointer), NOT a `this`-relative
                    // vtable slot — never annotate it with a `vt[]`/`vcall`
                    // note (the disp is the rip-rel data offset, meaningless
                    // as a slot index). This also keeps mangled-name IAT
                    // imports (operator<<, etc.) from rendering a bogus
                    // `[vcall +0xHUGE]` tag.
                    if (x.operands[0].type == X86_OP_MEM
                        && x.operands[0].mem.base == X86_REG_RIP) {
                        return target + "(...);";
                    }
                    // Vcall slot annotation: `call qword ptr [base + N]`
                    // pattern — the disp identifies the vtable slot byte
                    // offset (0x0 = first slot, 0x8 = second, etc.).
                    if (x.operands[0].type == X86_OP_MEM
                        && x.operands[0].mem.base != X86_REG_INVALID
                        && x.operands[0].mem.index == X86_REG_INVALID
                        && x.operands[0].mem.disp >= 0) {
                        char vb[80];
                        uint64_t off = (uint64_t) x.operands[0].mem.disp;
                        // Slot index = byte offset / 8 (x64 pointer size).
                        // Show both forms so the reader sees the slot at
                        // a glance AND the raw disp for finding it in
                        // disasm / Ghidra. Form: `; vt[4]  (+0x20)`.
                        if ((off & 0x7) == 0) {
                            std::snprintf(vb, sizeof(vb),
                                "   /* vt[%llu]  (+0x%llX) */",
                                (unsigned long long)(off / 8),
                                (unsigned long long) off);
                        } else {
                            // Misaligned — not a normal vtable; show offset only.
                            std::snprintf(vb, sizeof(vb),
                                "   /* slot +0x%llX */",
                                (unsigned long long) off);
                        }
                        vcallNote = vb;
                    }
                }
            }
            return target + "(...);" + vcallNote;
        }
        case X86_INS_JMP: {
            if (x.op_count > 0 && x.operands[0].type == X86_OP_IMM) {
                uint64_t t = (uint64_t) x.operands[0].imm;
                auto it = labelOf.find(t);
                // DEFECT 3: name the ACTUAL target VA alongside the label.
                // Structural passes rewrite/merge labels; without the VA the
                // reader cannot tell which of several tails a branch reaches,
                // and cannot cross-check against --raw.
                if (it != labelOf.end()) {
                    char tb[48];
                    std::snprintf(tb, sizeof(tb), "   /* -> 0x%llX */",
                                  (unsigned long long) t);
                    return "goto " + it->second + ";" + tb;
                }
                char buf[32]; snprintf(buf, sizeof(buf), "goto loc_%llX;",
                                        (unsigned long long) t);
                return buf;
            }
            return "goto " + opStr(0) + ";   // indirect";
        }
        default: break;
    }
    // Jcc: lift cmp/test from the FLAG-SETTING prev + the jcc into an
    // if(...) goto LABEL. flagPrev is "most recent flag-setter walked
    // back through any intervening flag-preserving instructions", so a
    // `cmp ... ; mov ... ; je L` pattern still lifts correctly.
    if (ins.id >= X86_INS_JAE && ins.id <= X86_INS_JS) {
        std::string lhs, rhs;
        bool prevTest = false;
        const cs_insn* p = flagPrev ? flagPrev : prev;
        // For the pStr lambda we need to substitute prev with p for the
        // duration of this block.
        auto fStr = [&](int i) {
            return p ? FormatOp(h, *p, p->detail->x86.operands[i], &ripDataNames)
                     : std::string("?");
        };
        // BT/BTS/BTR/BTC set CF from the tested bit. JC (Capstone's
        // JB) → "bit set"; JNC (Capstone's JAE) → "bit clear". Lift
        // these specially since the regular CMP-style predicate
        // doesn't apply.
        if (p && (p->id == X86_INS_BT || p->id == X86_INS_BTS
                  || p->id == X86_INS_BTR || p->id == X86_INS_BTC)
            && p->detail->x86.op_count == 2
            && (ins.id == X86_INS_JAE || ins.id == X86_INS_JB)) {
            std::string base = fStr(0);
            std::string bit  = fStr(1);
            std::string bitExpr = "(" + base + " & (1 << " + bit + "))";
            std::string condition = (ins.id == X86_INS_JB)
                ? bitExpr + " != 0"        // JC: bit set
                : bitExpr + " == 0";       // JNC: bit clear
            std::string label = "loc_?";
            if (x.op_count > 0 && x.operands[0].type == X86_OP_IMM) {
                uint64_t t = (uint64_t) x.operands[0].imm;
                auto it = labelOf.find(t);
                if (it != labelOf.end()) label = it->second;
                else {
                    char buf[32]; snprintf(buf, sizeof(buf), "loc_%llX",
                                            (unsigned long long) t);
                    label = buf;
                }
            }
            // DEFECT 3: name the branch's TRUE target VA. Structural passes
            // rewrite and merge labels, so `goto loc_X` alone does not tell
            // the reader which tail is reached, and cannot be cross-checked
            // against --raw. The VA can.
            {
                char tb[48]; tb[0] = 0;
                if (x.op_count > 0 && x.operands[0].type == X86_OP_IMM)
                    std::snprintf(tb, sizeof(tb), "   /* -> 0x%llX */",
                                  (unsigned long long) x.operands[0].imm);
                return "if (" + condition + ") goto " + label + ";" + tb;
            }
        }
        if (p) {
            const cs_x86& px = p->detail->x86;
            if (IsCmpLike(p->id) && px.op_count == 2) {
                lhs = FormatFlagOperand(h, *p, 0, &ripDataNames, false);
                rhs = FormatFlagOperand(h, *p, 1, &ripDataNames, false);
            } else if (p->id == X86_INS_TEST && px.op_count == 2) {
                if (px.operands[0].type == X86_OP_REG
                    && px.operands[1].type == X86_OP_REG
                    && px.operands[0].reg == px.operands[1].reg) {
                    lhs = fStr(0);
                    prevTest = true;
                } else {
                    // DEFECT 2: prefer the tracked symbolic value for the mask
                    // operand. `test byte [rdx+0x80], r10b` (r10b = 1) must
                    // read `& 0x1 /*bit0*/`, not `& iVar3`.
                    lhs = "(" + FormatFlagOperand(h, *p, 0, &ripDataNames, false)
                        + " & " + FormatFlagOperand(h, *p, 1, &ripDataNames, true) + ")";
                    prevTest = true;
                }
            } else if ((p->id == X86_INS_SUB || p->id == X86_INS_DEC
                        || p->id == X86_INS_INC || p->id == X86_INS_ADD
                        || p->id == X86_INS_AND || p->id == X86_INS_OR
                        || p->id == X86_INS_XOR)
                       && px.op_count >= 1) {
                // Compare-against-zero shape: jcc tests the result of
                // an arithmetic op that updated flags.
                lhs = fStr(0);
                prevTest = true;
            }
        }
        std::string pred = PredForSetter(
            JccPredicate(ins.id, prevTest), p ? p->id : 0u);
        std::string condition;
        if (lhs.empty()) {
            condition = std::string("?? ") + pred + " ??";
        } else if (prevTest || rhs.empty()) {
            condition = lhs + " " + pred;
        } else {
            condition = lhs + " " + pred + " " + rhs;
        }
        std::string label = "loc_?";
        if (x.op_count > 0 && x.operands[0].type == X86_OP_IMM) {
            uint64_t t = (uint64_t) x.operands[0].imm;
            auto it = labelOf.find(t);
            if (it != labelOf.end()) label = it->second;
            else {
                char buf[32]; snprintf(buf, sizeof(buf), "loc_%llX",
                                        (unsigned long long) t);
                label = buf;
            }
        }
        // DEFECT 3: name the branch's TRUE target VA. Structural passes
        // rewrite and merge labels, so `goto loc_X` alone does not tell
        // the reader which tail is reached, and cannot be cross-checked
        // against --raw. The VA can.
        {
            char tb[48]; tb[0] = 0;
            if (x.op_count > 0 && x.operands[0].type == X86_OP_IMM)
                std::snprintf(tb, sizeof(tb), "   /* -> 0x%llX */",
                              (unsigned long long) x.operands[0].imm);
            return "if (" + condition + ") goto " + label + ";" + tb;
        }
    }
    return "";
}

// ---- Selector provenance ---------------------------------------------------
//
// A `switch` header must name the value actually dispatched on. Printing the
// raw register name is not a harmless loss of detail when that register has
// been REBOUND between function entry and the jump: the header then names a
// different value with full confidence. In CE's fn_1804C1210,
//
//     mov    rax, [rcx+0x18]
//     lea    rdx, [rip-0x4C121B]
//     movsxd rcx, dword [rax+0x5B460]      <-- RCX rebound here
//     mov    eax, [rdx+rcx*4+0x4C1248]
//     add    rax, rdx ; jmp rax
//
// RCX holds the session pointer at entry and the life-cycle enum at the jump.
// Rendering `switch (p1)` tells the reader the function dispatches on a
// pointer. The correct header is
//     switch (*(s32*)(*(u64*)(p1 + 0x18) + 0x5B460))
// so resolve the selector against its binding AT THE JUMP and expand the
// def chain, rather than naming the register.

// Canonicalize any GPR sub-register to its 64-bit family id.
static unsigned RegTo64Canon(unsigned r) {
    switch (r) {
        case X86_REG_AL: case X86_REG_AH: case X86_REG_AX: case X86_REG_EAX: case X86_REG_RAX: return X86_REG_RAX;
        case X86_REG_BL: case X86_REG_BH: case X86_REG_BX: case X86_REG_EBX: case X86_REG_RBX: return X86_REG_RBX;
        case X86_REG_CL: case X86_REG_CH: case X86_REG_CX: case X86_REG_ECX: case X86_REG_RCX: return X86_REG_RCX;
        case X86_REG_DL: case X86_REG_DH: case X86_REG_DX: case X86_REG_EDX: case X86_REG_RDX: return X86_REG_RDX;
        case X86_REG_SIL: case X86_REG_SI: case X86_REG_ESI: case X86_REG_RSI: return X86_REG_RSI;
        case X86_REG_DIL: case X86_REG_DI: case X86_REG_EDI: case X86_REG_RDI: return X86_REG_RDI;
        case X86_REG_BPL: case X86_REG_BP: case X86_REG_EBP: case X86_REG_RBP: return X86_REG_RBP;
        case X86_REG_SPL: case X86_REG_SP: case X86_REG_ESP: case X86_REG_RSP: return X86_REG_RSP;
        case X86_REG_R8B:  case X86_REG_R8W:  case X86_REG_R8D:  case X86_REG_R8:  return X86_REG_R8;
        case X86_REG_R9B:  case X86_REG_R9W:  case X86_REG_R9D:  case X86_REG_R9:  return X86_REG_R9;
        case X86_REG_R10B: case X86_REG_R10W: case X86_REG_R10D: case X86_REG_R10: return X86_REG_R10;
        case X86_REG_R11B: case X86_REG_R11W: case X86_REG_R11D: case X86_REG_R11: return X86_REG_R11;
        case X86_REG_R12B: case X86_REG_R12W: case X86_REG_R12D: case X86_REG_R12: return X86_REG_R12;
        case X86_REG_R13B: case X86_REG_R13W: case X86_REG_R13D: case X86_REG_R13: return X86_REG_R13;
        case X86_REG_R14B: case X86_REG_R14W: case X86_REG_R14D: case X86_REG_R14: return X86_REG_R14;
        case X86_REG_R15B: case X86_REG_R15W: case X86_REG_R15D: case X86_REG_R15: return X86_REG_R15;
        default: return r;
    }
}

// Which parameter slot (0..3 = rcx/rdx/r8/r9) does this 64-bit reg occupy?
static int ArgSlotOf64(unsigned r64) {
    switch (r64) {
        case X86_REG_RCX: return 0;
        case X86_REG_RDX: return 1;
        case X86_REG_R8:  return 2;
        case X86_REG_R9:  return 3;
        default: return -1;
    }
}

// Is this rendered expression just a number? A `switch` whose selector is a
// compile-time constant cannot be the real dispatch value -- it means the
// provenance walk latched onto a def from a different path (the classic symptom
// was `switch (0x1) { case 6: ... }`, which is nonsense on its face). Callers
// use this to fall back to the register name plus an explicit note rather than
// print a selector they cannot justify.
static bool IsNumericLiteralExpr(const std::string& s) {
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '(')) i++;
    size_t j = s.size();
    while (j > i && (s[j - 1] == ' ' || s[j - 1] == ')')) j--;
    if (i >= j) return false;
    std::string t = s.substr(i, j - i);
    if (t.empty()) return false;
    size_t k = 0;
    if (t[k] == '-' || t[k] == '+') k++;
    if (k + 1 < t.size() && t[k] == '0' && (t[k + 1] == 'x' || t[k + 1] == 'X')) {
        k += 2;
        if (k >= t.size()) return false;
        for (; k < t.size(); k++) if (!std::isxdigit((unsigned char) t[k])) return false;
        return true;
    }
    if (k >= t.size()) return false;
    for (; k < t.size(); k++) if (!std::isdigit((unsigned char) t[k])) return false;
    return true;
}

// The expression `reg64` holds immediately before `beforeAddr`. Walks back to
// the register's dominating definition and expands that definition's own
// register inputs, recursively, up to `depth`. Returns the raw register name
// when no clean definition is available -- an honest fallback, never a guess.
static std::string ResolveRegExprAt(csh h,
                                    const std::map<uint64_t, cs_insn*>& insnAt,
                                    unsigned reg64, uint64_t beforeAddr, int depth,
                                    const std::map<uint64_t, std::string>& labelOf,
                                    const std::map<uint32_t, std::string>& callNames,
                                    const std::map<uint64_t, std::string>& ripDataNames,
                                    uint64_t imageBase,
                                    const bool* paramUsed) {
    const char* rn = cs_reg_name(h, (x86_reg) reg64);
    std::string fallback = rn ? rn : "<reg>";
    // Locate the LAST definition of reg64 strictly before beforeAddr.
    cs_insn* def = nullptr; cs_insn* defPrev = nullptr; cs_insn* scanPrev = nullptr;
    bool clobberedByCall = false;
    for (auto it = insnAt.begin(); it != insnAt.end() && it->first < beforeAddr; ++it) {
        cs_insn* in = it->second;
        if (!in->detail) { scanPrev = in; continue; }
        const cs_x86& xx = in->detail->x86;
        if (in->id == X86_INS_CALL) {
            // A call clobbers the volatile regs; anything before it is dead.
            int s = ArgSlotOf64(reg64);
            if (s >= 0 || reg64 == X86_REG_RAX || reg64 == X86_REG_R10
                || reg64 == X86_REG_R11) { def = nullptr; clobberedByCall = true; }
            scanPrev = in; continue;
        }
        if (xx.op_count >= 1 && xx.operands[0].type == X86_OP_REG
            && RegTo64Canon(xx.operands[0].reg) == reg64) {
            if (in->id == X86_INS_MOV  || in->id == X86_INS_MOVSXD
             || in->id == X86_INS_MOVZX || in->id == X86_INS_MOVSX
             || in->id == X86_INS_LEA) {
                def = in; defPrev = scanPrev; clobberedByCall = false;
            } else {
                // Written by something we don't model (arithmetic, shifts...).
                // Do not claim to know the value.
                def = nullptr; clobberedByCall = false;
            }
        }
        scanPrev = in;
    }
    if (!def) {
        // Never redefined on the way here: if it is an argument register that
        // the function reads live-in, it IS the parameter.
        int slot = ArgSlotOf64(reg64);
        if (!clobberedByCall && slot >= 0 && paramUsed && paramUsed[slot])
            return std::string("p") + std::to_string(slot + 1);
        return fallback;
    }
    if (depth <= 0) return fallback;
    std::string lifted = LiftPseudo(h, *def, defPrev, nullptr, labelOf, callNames,
                                    ripDataNames, imageBase);
    size_t eq = lifted.find(" = ");
    if (eq == std::string::npos) return fallback;
    std::string rhs = lifted.substr(eq + 3);
    while (!rhs.empty() && (rhs.back() == ';' || rhs.back() == ' ')) rhs.pop_back();
    if (rhs.empty()) return fallback;
    // Never adopt a call or an annotated form as a selector expression.
    if (rhs.find("(...)") != std::string::npos || rhs.find("/*") != std::string::npos)
        return fallback;
    // Expand the registers this definition reads, from the def's own position.
    static const unsigned kGprs[] = {
        X86_REG_RAX, X86_REG_RBX, X86_REG_RCX, X86_REG_RDX, X86_REG_RSI, X86_REG_RDI,
        X86_REG_RBP, X86_REG_R8,  X86_REG_R9,  X86_REG_R10, X86_REG_R11, X86_REG_R12,
        X86_REG_R13, X86_REG_R14, X86_REG_R15,
    };
    for (unsigned g : kGprs) {
        const char* gn = cs_reg_name(h, (x86_reg) g);
        if (!gn) continue;
        std::string tok = gn;
        // Whole-word search for the register name in the RHS.
        size_t pos = 0; bool present = false;
        while ((pos = rhs.find(tok, pos)) != std::string::npos) {
            bool lOk = (pos == 0) || (!std::isalnum((unsigned char) rhs[pos - 1]) && rhs[pos - 1] != '_');
            size_t end = pos + tok.size();
            bool rOk = (end == rhs.size()) || (!std::isalnum((unsigned char) rhs[end]) && rhs[end] != '_');
            if (lOk && rOk) { present = true; break; }
            pos = end;
        }
        if (!present) continue;
        std::string sub = ResolveRegExprAt(h, insnAt, g, def->address, depth - 1,
                                           labelOf, callNames, ripDataNames,
                                           imageBase, paramUsed);
        if (sub == tok) continue;   // no progress
        // Replace whole-word occurrences.
        std::string out; out.reserve(rhs.size() + sub.size());
        size_t i2 = 0;
        while (i2 < rhs.size()) {
            size_t f = rhs.find(tok, i2);
            if (f == std::string::npos) { out += rhs.substr(i2); break; }
            bool lOk = (f == 0) || (!std::isalnum((unsigned char) rhs[f - 1]) && rhs[f - 1] != '_');
            size_t end = f + tok.size();
            bool rOk = (end == rhs.size()) || (!std::isalnum((unsigned char) rhs[end]) && rhs[end] != '_');
            out += rhs.substr(i2, f - i2);
            out += (lOk && rOk) ? sub : tok;
            i2 = end;
        }
        rhs = out;
    }
    return rhs;
}

// ---- Recursive-descent disassembly ----

struct DiscoveredInsn {
    cs_insn  ins;       // copy of cs_insn (detail allocated separately!)
    cs_detail detail;
};

// Disassemble one instruction at `addr` by translating to a file
// offset via PE, returning the cs_insn (caller takes ownership of
// cs_free). Returns nullptr on failure.
cs_insn* DisasmAt(csh h, const PeEditor::Pe& pe, uint64_t addr,
                   uint64_t imageBase) {
    if (addr < imageBase) return nullptr;
    uint32_t rva = (uint32_t)(addr - imageBase);
    uint8_t buf[16];
    int got = 0;
    for (int i = 0; i < 16; i++) {
        if (!PeEditor::ReadAtRva(pe, rva + i, buf + i, 1)) break;
        got = i + 1;
    }
    if (got == 0) return nullptr;
    cs_insn* ins = nullptr;
    size_t n = cs_disasm(h, buf, got, addr, 1, &ins);
    return n == 1 ? ins : nullptr;
}

// ---- SEH scope table parsing (T2.3) ----
//
// For MSVC x64, structured exception handling (__try/__except) is encoded
// in the PE .pdata / UNWIND_INFO. When a function's UNWIND_INFO carries
// UNW_FLAG_EHANDLER and its handler is __C_specific_handler, the data
// immediately following the handler RVA is a SCOPE_TABLE describing the
// try/except regions.
//
// ParseSehScopes() extracts these scope entries for a given function so
// the text post-pass can annotate the decompile output with __try/__except.

struct SehScope {
    uint32_t tryBeginRva;    // first instruction of __try
    uint32_t tryEndRva;      // first instruction AFTER __try
    uint32_t handlerRva;     // filter expression RVA (1 = EXCEPTION_EXECUTE_HANDLER)
    uint32_t jumpTargetRva;  // __except block entry
};

// Resolve whether `handlerRva` points to __C_specific_handler.
// Strategy: find the IAT slot for __C_specific_handler via the PE
// import table. Then check if handlerRva is a JMP [rip+disp32] thunk
// whose target is that IAT slot.
static bool IsCSpecificHandler(const PeEditor::Pe& pe, uint32_t handlerRva) {
    // Step 1: find the IAT slot RVA for __C_specific_handler.
    uint32_t iatSlotRva = 0;
    if (!PeEditor::FindImportIatRva(pe, "__C_specific_handler", iatSlotRva))
        return false;

    // Step 2: read the bytes at handlerRva. MSVC linker emits a 6-byte
    // `FF 25 <disp32>` thunk (jmp [rip+disp32]) that indirects through
    // the IAT slot.
    uint8_t thunk[6] = {};
    if (!PeEditor::ReadAtRva(pe, handlerRva, thunk, 6))
        return false;

    if (thunk[0] == 0xFF && thunk[1] == 0x25) {
        // disp32 is RIP-relative from the END of this 6-byte instruction.
        int32_t disp = 0;
        std::memcpy(&disp, thunk + 2, 4);
        uint32_t targetRva = handlerRva + 6 + (uint32_t)disp;
        return targetRva == iatSlotRva;
    }

    return false;
}

// A readable type name from an MSVC RTTI TypeDescriptor decorated name:
// ".?AVexception@std@@" -> "std::exception", ".H" -> "int". Best-effort; raw name on miss.
static std::string ReadableRttiType(const std::string& dec) {
    if (dec.empty()) return "?";
    if (dec.size() == 2 && dec[0] == '.') {
        switch (dec[1]) {
            case 'C': return "signed char"; case 'D': return "char"; case 'E': return "unsigned char";
            case 'F': return "short"; case 'G': return "unsigned short"; case 'H': return "int";
            case 'I': return "unsigned int"; case 'J': return "long"; case 'K': return "unsigned long";
            case 'M': return "float"; case 'N': return "double"; case 'O': return "long double";
            case '_': return "__int64"; case 'X': return "void";
        }
    }
    size_t p = dec.find("?A");                     // ".?AV<name>@<ns>@..@@" (V class, U struct, W enum)
    if (p != std::string::npos && p + 3 < dec.size()) {
        std::string body = dec.substr(p + 3);
        size_t at2 = body.rfind("@@");
        if (at2 != std::string::npos) body = body.substr(0, at2);
        std::vector<std::string> parts; std::string cur;
        for (char c : body) { if (c == '@') { parts.push_back(cur); cur.clear(); } else cur += c; }
        if (!cur.empty()) parts.push_back(cur);
        std::string out;
        for (auto it = parts.rbegin(); it != parts.rend(); ++it) { if (!out.empty()) out += "::"; out += *it; }
        if (!out.empty()) return out;
    }
    return dec;
}

// C++ catch handlers of a function: __CxxFrameHandler FuncInfo -> TryBlockMap -> HandlerType (ehdata.h, x64,
// image-relative). On x64 the catch blocks are out-of-line funclets reached through the EH runtime, so they
// are invisible in the function's own control flow; this surfaces them (caught type + catch-funclet address)
// so a try/catch function is not silently shown as "throws but never catches". "" when the function has none.
static std::string CxxCatchSummary(const PeEditor::Pe& pe, uint32_t fnRva, uint64_t imageBase) {
    if (!pe.is64) return "";
    auto* opt = pe.opt64();
    if (!opt || opt->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION) return "";
    auto& dir = pe.dataDirs()[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (dir.VirtualAddress == 0 || dir.Size == 0) return "";
    uint32_t nrf = dir.Size / sizeof(RUNTIME_FUNCTION);
    RUNTIME_FUNCTION rf{}; bool have = false;
    for (uint32_t i = 0; i < nrf; i++) {
        RUNTIME_FUNCTION cur{};
        if (!PeEditor::ReadAtRva(pe, dir.VirtualAddress + i * sizeof(cur), &cur, sizeof(cur))) break;
        if (cur.BeginAddress == fnRva) { rf = cur; have = true; break; }
    }
    if (!have) return "";
    uint32_t uiRva = rf.UnwindData;
    for (int guard = 0; guard < 8; ++guard) {      // follow CHAININFO to the root's unwind info
        if (uiRva & 1) return "";
        uint8_t hdr[4] = {};
        if (!PeEditor::ReadAtRva(pe, uiRva, hdr, 4)) return "";
        uint8_t flags = (hdr[0] >> 3) & 0x1F, codes = hdr[2];
        uint32_t off = 4 + (uint32_t)codes * 2 + ((codes & 1) ? 2 : 0);
        if (flags & 0x4) {                         // CHAININFO: a RUNTIME_FUNCTION follows
            RUNTIME_FUNCTION chain{};
            if (!PeEditor::ReadAtRva(pe, uiRva + off, &chain, sizeof(chain))) return "";
            uiRva = chain.UnwindData; continue;
        }
        if (!(flags & 0x3)) return "";             // no EHANDLER/UHANDLER
        uint32_t funcInfoRva = 0;
        if (!PeEditor::ReadAtRva(pe, uiRva + off + 4, &funcInfoRva, 4)) return "";
        uint32_t magic = 0;
        if (!PeEditor::ReadAtRva(pe, funcInfoRva, &magic, 4)) return "";
        if (!(magic >= 0x19930520 && magic <= 0x19930522)) return "";   // not a C++ FuncInfo
        uint32_t nTry = 0, tryMap = 0;
        if (!PeEditor::ReadAtRva(pe, funcInfoRva + 0x0C, &nTry, 4)) return "";
        if (!PeEditor::ReadAtRva(pe, funcInfoRva + 0x10, &tryMap, 4)) return "";
        if (nTry == 0 || nTry > 256 || tryMap == 0) return "";
        std::vector<std::string> handlers;
        for (uint32_t t = 0; t < nTry; ++t) {
            uint32_t tb[5] = {};
            if (!PeEditor::ReadAtRva(pe, tryMap + t * 20, tb, 20)) break;
            uint32_t nCatch = tb[3], hArr = tb[4];
            if (nCatch == 0 || nCatch > 256 || hArr == 0) continue;
            for (uint32_t c = 0; c < nCatch; ++c) {
                uint32_t ht[5] = {};               // HandlerType: [adjectives, dispType, dispCatchObj, dispHandler, dispFrame]
                if (!PeEditor::ReadAtRva(pe, hArr + c * 20, ht, 20)) break;
                uint32_t pType = ht[1], funclet = ht[3];
                std::string tn = "...";
                if (pType) {
                    char nm[256] = {};
                    if (PeEditor::ReadAtRva(pe, pType + 0x10, nm, sizeof(nm) - 1)) tn = ReadableRttiType(std::string(nm));
                }
                char buf[80]; snprintf(buf, sizeof buf, "sub_%llX", (unsigned long long)(imageBase + funclet));
                handlers.push_back("catch (" + tn + ")  -> " + buf);
            }
        }
        if (handlers.empty()) return "";
        std::string out = "  // C++ try/catch: " + std::to_string(handlers.size())
                        + " catch handler(s) (out-of-line EH funclets reached via __CxxFrameHandler, not in this function's control flow):\n";
        for (auto& h : handlers) out += "  //   " + h + "\n";
        return out;
    }
    return "";
}

static std::vector<SehScope> ParseSehScopes(const PeEditor::Pe& pe,
                                             uint32_t fnRva,
                                             uint32_t fnEndRva) {
    std::vector<SehScope> scopes;
    if (!pe.is64) return scopes;

    auto* opt = pe.opt64();
    if (!opt || opt->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION)
        return scopes;

    auto& dir = pe.dataDirs()[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (dir.VirtualAddress == 0 || dir.Size == 0) return scopes;

    // Linear scan for the matching RUNTIME_FUNCTION entry.
    uint32_t n = dir.Size / sizeof(RUNTIME_FUNCTION);
    RUNTIME_FUNCTION found{};
    bool haveRf = false;
    for (uint32_t i = 0; i < n; i++) {
        RUNTIME_FUNCTION rf{};
        if (!PeEditor::ReadAtRva(pe, dir.VirtualAddress + i * sizeof(rf),
                                  &rf, sizeof(rf))) break;
        if (rf.BeginAddress == fnRva) {
            found = rf;
            haveRf = true;
            break;
        }
    }
    if (!haveRf) return scopes;

    // Parse UNWIND_INFO at UnwindData.
    // Layout:
    //   UBYTE VersionAndFlags     (Version:3, Flags:5)
    //   UBYTE SizeOfProlog
    //   UBYTE CountOfCodes
    //   UBYTE FrameRegisterAndOffset
    //   UNWIND_CODE UnwindCode[CountOfCodes]   (each 2 bytes)
    //   // If CountOfCodes is odd, 2 bytes padding for alignment
    //   // If UNW_FLAG_EHANDLER or UNW_FLAG_UHANDLER:
    //   ULONG ExceptionHandler
    //   // For __C_specific_handler: SCOPE_TABLE follows
    uint32_t uiRva = found.UnwindData;
    // Bit 0 set in UnwindData means packed/compact unwind on some
    // platforms. On x64 MSVC this shouldn't happen for functions with
    // SEH, but guard against it.
    if (uiRva & 1) return scopes;
    uint8_t hdr[4] = {};
    if (!PeEditor::ReadAtRva(pe, uiRva, hdr, 4)) return scopes;

    uint8_t flags = (hdr[0] >> 3) & 0x1F;
    if (!(flags & 0x01)) return scopes;  // UNW_FLAG_EHANDLER = 1

    uint8_t countOfCodes = hdr[2];
    // Unwind codes start at offset 4. Each is 2 bytes. If count is odd,
    // an extra 2-byte pad aligns to 4 bytes.
    uint32_t codesSize = (uint32_t)countOfCodes * 2;
    if (countOfCodes & 1) codesSize += 2;  // alignment padding
    uint32_t handlerOff = 4 + codesSize;

    uint32_t exceptionHandlerRva = 0;
    if (!PeEditor::ReadAtRva(pe, uiRva + handlerOff,
                              &exceptionHandlerRva, 4)) return scopes;

    // Check if the handler is __C_specific_handler (the MSVC SEH handler).
    // Primary method: match the handler thunk to the __C_specific_handler
    // IAT import. Fallback: if no import is found (statically linked CRT),
    // we'll validate the scope table entries structurally.
    bool handlerConfirmed = IsCSpecificHandler(pe, exceptionHandlerRva);

    // SCOPE_TABLE starts right after the handler RVA.
    uint32_t scopeTableOff = handlerOff + 4;
    uint32_t scopeCount = 0;
    if (!PeEditor::ReadAtRva(pe, uiRva + scopeTableOff,
                              &scopeCount, 4)) return scopes;

    // Sanity: cap at 256 entries to avoid runaway reads on corrupt data.
    if (scopeCount == 0 || scopeCount > 256) return scopes;

    for (uint32_t i = 0; i < scopeCount; i++) {
        uint32_t entryOff = scopeTableOff + 4 + i * 16;
        uint32_t fields[4] = {};
        if (!PeEditor::ReadAtRva(pe, uiRva + entryOff, fields, 16))
            break;

        SehScope sc;
        sc.tryBeginRva   = fields[0];
        sc.tryEndRva     = fields[1];
        sc.handlerRva    = fields[2];
        sc.jumpTargetRva = fields[3];

        // Validate: try region must be within the function.
        if (sc.tryBeginRva < fnRva || sc.tryEndRva > fnEndRva)
            continue;
        if (sc.tryBeginRva >= sc.tryEndRva) continue;
        // JumpTarget=0 means __finally (unwind only) — skip for now;
        // we only annotate __try/__except.
        if (sc.jumpTargetRva == 0) continue;

        // If the handler wasn't confirmed as __C_specific_handler via
        // import matching, apply a structural validity check: the
        // JumpTarget must also fall within the function, and the
        // HandlerAddress must be either 1 (EXCEPTION_EXECUTE_HANDLER)
        // or a valid RVA within the image.
        if (!handlerConfirmed) {
            if (sc.jumpTargetRva < fnRva || sc.jumpTargetRva >= fnEndRva)
                continue;
            // HandlerAddress == 1 means EXCEPTION_EXECUTE_HANDLER constant.
            // Otherwise it must be a plausible code RVA (nonzero, within
            // the image's virtual extent).
            if (sc.handlerRva != 1) {
                uint32_t imgSize = pe.opt64() ? pe.opt64()->SizeOfImage : 0;
                if (sc.handlerRva == 0 || sc.handlerRva >= imgSize)
                    continue;
            }
        }

        scopes.push_back(sc);
    }

    return scopes;
}

}  // namespace

// ============================================================================
// PowerPC (Xbox 360) pseudo-C lifter — v1, linear register-transfer.
// The main Decompile() path is x86-only (x86 Capstone + x86 operand model), so
// PPC images route here. This is NOT a structuring decompiler yet: it lifts
// each PPC instruction to a C-like statement (loads/stores, arithmetic, calls,
// branches→goto, return), hides the prologue/epilog, and keeps anything it
// doesn't model as a `// raw:` comment so nothing is silently dropped.
// ============================================================================
static bool DecompilePPC(PeEditor::Pe& pe, const std::string& moduleName,
                         uint64_t rva, uint32_t maxBytes, std::string& out) {
    uint64_t imageBase = pe.imageBase;
    if (rva >= imageBase && rva < imageBase + 0x80000000ULL) rva -= imageBase;
    uint32_t fnBegin = (uint32_t)rva;

    // Function extent from PPC .pdata (big-endian packed RUNTIME_FUNCTION).
    uint32_t fnEnd = 0;
    if (pe.nt32) {
        auto& dir = pe.nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        auto bswap = [](uint32_t v){ return ((v&0xFF)<<24)|((v&0xFF00)<<8)|((v>>8)&0xFF00)|((v>>24)&0xFF); };
        uint32_t n = dir.Size / 8;
        for (uint32_t i = 0; i < n; i++) {
            uint8_t raw[8];
            if (!PeEditor::ReadAtRva(pe, dir.VirtualAddress + i*8, raw, 8)) break;
            uint32_t begin, data; std::memcpy(&begin,raw,4); std::memcpy(&data,raw+4,4);
            begin = bswap(begin); data = bswap(data);
            uint32_t brva = (imageBase && begin >= imageBase) ? (uint32_t)(begin - imageBase) : begin;
            uint32_t len  = ((data >> 8) & 0x3FFFFF) * 4;
            if (brva == fnBegin) { fnEnd = brva + len; break; }
            if (fnBegin > brva && fnBegin < brva + len) { fnBegin = brva; fnEnd = brva + len; break; }
        }
    }
    uint32_t span = maxBytes ? maxBytes : (fnEnd > fnBegin ? fnEnd - fnBegin : 0x200);
    if (span > 0x40000) span = 0x40000;

    std::vector<uint8_t> code(span);
    if (!PeEditor::ReadAtRva(pe, fnBegin, code.data(), span)) {
        out = "[ERROR] PPC: cannot read function bytes\n"; return false;
    }

    csh h = 0;
    if (cs_open(CS_ARCH_PPC, (cs_mode)(CS_MODE_BIG_ENDIAN | CS_MODE_64), &h) != CS_ERR_OK) {
        out = "[ERROR] PPC: cs_open failed\n"; return false;
    }
    cs_insn* insn = nullptr;
    size_t cnt = cs_disasm(h, code.data(), span, imageBase + fnBegin, 0, &insn);

    auto hx = [](uint64_t v){ char b[32]; std::snprintf(b,sizeof(b),"0x%llX",(unsigned long long)v); return std::string(b); };

    // Project labels (REVERSEME_PROJECT): resolve the function's own name and
    // every `bl` callee from the .proj's funcLabels (keyed by RVA). Without
    // this, PPC output never picks up imported names because DecompilePPC
    // returns before the x86 path's label-substitution pass runs.
    const ProjectSymbols* proj = GetProjectFor(moduleName);
    auto nameForRva = [&](uint32_t r)->std::string{
        if (proj) { auto it = proj->funcLabels.find(r); if (it != proj->funcLabels.end()) return it->second; }
        return std::string();
    };
    std::string fnName = nameForRva(fnBegin);
    char fnHdrName[300];
    if (!fnName.empty()) std::snprintf(fnHdrName, sizeof(fnHdrName), "%s", fnName.c_str());
    else                 std::snprintf(fnHdrName, sizeof(fnHdrName), "fn_%llX", (unsigned long long)(imageBase+fnBegin));

    std::string body;
    char hdr[640];
    std::snprintf(hdr, sizeof(hdr),
        "// PowerPC (Xbox360) pseudo-C  --  %s\n// %s  @ 0x%llX  (%u bytes, %zu insns)\n"
        "// v1 linear lift: r1=sp, r3..r10=args/retval (PPC ABI); branches shown as goto.\n\n"
        "int64_t %s(/* r3, r4, r5, ... */)\n{\n",
        moduleName.c_str(), fnHdrName, (unsigned long long)(imageBase+fnBegin),
        (unsigned)(fnEnd>fnBegin?fnEnd-fnBegin:span), cnt,
        fnHdrName);
    body = hdr;

    // op_str helpers ---------------------------------------------------------
    auto split = [](const std::string& s){
        std::vector<std::string> v; std::string cur;
        for (char c : s) { if (c==',') { v.push_back(cur); cur.clear(); } else if (c!=' ') cur.push_back(c); }
        if (!cur.empty()) v.push_back(cur);
        return v;
    };
    // parse "disp(rA)" or "(rA)" -> (disp, reg)
    auto memref = [](const std::string& o, std::string& reg)->std::string{
        size_t p = o.find('(');
        if (p==std::string::npos) { reg=o; return "0"; }
        std::string disp = o.substr(0,p);
        reg = o.substr(p+1); if (!reg.empty() && reg.back()==')') reg.pop_back();
        if (disp.empty()) disp="0";
        return disp;
    };
    auto isZero = [](const std::string& r){ return r=="r0" || r=="0"; };

    // Pre-pass: collect intra-function branch targets so the emit loop can
    // drop a `loc_<target>:` label before the destination instruction. Without
    // this, every `goto loc_0x...` dangles with no visible label. We key by the
    // exact operand string Capstone produced so the label matches the goto.
    std::map<uint64_t,std::string> labelByAddr;
    for (size_t i = 0; i < cnt; i++) {
        std::string mm = insn[i].mnemonic;
        if (mm.empty() || mm[0] != 'b') continue;
        if (mm=="bl"||mm=="bla"||mm=="blr"||mm=="blrl"||mm=="bctr"||mm=="bctrl") continue;
        auto toks = split(insn[i].op_str);
        for (auto it = toks.rbegin(); it != toks.rend(); ++it) {
            if (it->rfind("0x",0)==0 || it->rfind("0X",0)==0) {
                uint64_t t = strtoull(it->c_str()+2, nullptr, 16);
                labelByAddr[t] = *it;   // operand string exactly as the goto uses it
                break;
            }
        }
    }

    // Pre-pass 2: fold `lis rX,hi` + `addi rX,rX,lo` (or `ori rX,rX,lo`)
    // address-building idioms into a single resolved value. The pair computes
    // the absolute VA (hi<<16)+lo; resolve it to a string literal, a
    // func/data label, or a hex VA so the reader sees e.g. `r3 = "campaign-id"`
    // instead of `r3 = -0x7e00 << 16; r3 = r3 + 0xf10;`. Also surfaces string
    // references directly in the decompile.
    auto parseImm = [](const std::string& s)->long long { return strtoll(s.c_str(), nullptr, 0); };
    auto regNum = [](const std::string& s)->int {
        if (s.size()>=2 && s[0]=='r') { char* e=nullptr; long v=strtol(s.c_str()+1,&e,10); if(e && *e==0) return (int)v; }
        return -1;
    };
    auto resolveAddr = [&](uint64_t va)->std::string {
        uint32_t rva = (imageBase && va>=imageBase) ? (uint32_t)(va-imageBase) : (uint32_t)va;
        if (proj) {
            auto fi = proj->funcLabels.find(rva); if (fi!=proj->funcLabels.end()) return "&"+fi->second;
        }
        // A meaningful data label wins, but MSVC mangles every string literal
        // to a `??_C@...` symbol that demangles to the useless placeholder
        // `string' — in that case (or no label) read the real bytes and inline
        // the actual text.
        std::string dataName;
        if (proj) { auto di = proj->dataLabels.find(rva); if (di!=proj->dataLabels.end()) dataName = di->second; }
        bool placeholder = dataName.empty() || dataName[0]=='`'
                         || dataName.find("string'")!=std::string::npos;
        if (!placeholder) return dataName;
        uint8_t sb[64];
        if (PeEditor::ReadAtRva(pe, rva, sb, sizeof(sb))) {
            int n=0; bool printable=true;
            for (; n<(int)sizeof(sb); n++){ uint8_t c=sb[n]; if(c==0) break; if(c<0x20||c>0x7e){printable=false;break;} }
            if (printable && n>=3 && n<(int)sizeof(sb)) {
                std::string lit="\"";
                for (int j=0;j<n && j<40;j++){ char c=(char)sb[j]; if(c=='"'||c=='\\') lit+='\\'; lit+=c; }
                if (n>40) lit+="...";
                lit+="\""; return lit;
            }
        }
        if (!dataName.empty()) return dataName;   // placeholder, but bytes unreadable
        char hb[24]; std::snprintf(hb,sizeof(hb),"0x%llX",(unsigned long long)va); return hb;
    };
    std::map<size_t,std::string> foldStmt;   // insn idx -> "rD = <resolved>;"
    std::set<size_t> suppressIdx;            // lis insn indices to hide
    {
        uint32_t hiVal[32]; bool hiOk[32]; size_t hiIdx[32];
        for (int r=0;r<32;r++){ hiVal[r]=0; hiOk[r]=false; hiIdx[r]=0; }
        for (size_t i=0;i<cnt;i++){
            std::string mm=insn[i].mnemonic; auto aa=split(insn[i].op_str);
            auto AA=[&](int k){ return k<(int)aa.size()?aa[k]:std::string(); };
            if (mm=="lis"){
                int rD=regNum(AA(0));
                if (rD>=0){ hiVal[rD]=((uint32_t)(uint16_t)parseImm(AA(1)))<<16; hiOk[rD]=true; hiIdx[rD]=i; }
            } else if (mm=="addi"){
                int rD=regNum(AA(0)), rA=regNum(AA(1));
                if (rD>=0 && rA>0 && hiOk[rA] && (i-hiIdx[rA])<=8){
                    uint64_t tva=(uint64_t)((int64_t)hiVal[rA]+(int16_t)parseImm(AA(2)));
                    foldStmt[i]=AA(0)+" = "+resolveAddr(tva)+";";
                    if (rD==rA) suppressIdx.insert(hiIdx[rA]);  // in-place: lis result fully consumed
                }
                if (rD>=0 && rD!=rA) hiOk[rD]=false;            // shared-hi base in rA survives
                else if (rD>=0 && rD==rA) hiOk[rD]=false;
            } else if (mm=="ori"){
                int rD=regNum(AA(0)), rS=regNum(AA(1));
                if (rD>=0 && rS>0 && hiOk[rS] && (i-hiIdx[rS])<=8){
                    uint64_t tva=hiVal[rS] | (uint16_t)parseImm(AA(2));
                    foldStmt[i]=AA(0)+" = "+resolveAddr(tva)+";";
                    if (rD==rS) suppressIdx.insert(hiIdx[rS]);
                }
                if (rD>=0 && rD!=rS) hiOk[rD]=false;
            } else {
                int rD=regNum(AA(0)); if (rD>=0) hiOk[rD]=false;  // any other write invalidates the hi
            }
        }
    }

    for (size_t i = 0; i < cnt; i++) {
        std::string m = insn[i].mnemonic;
        std::string ops = insn[i].op_str;
        auto a = split(ops);
        uint64_t ad = insn[i].address;
        std::string line;   // the lifted statement (empty => hidden)
        std::string note;

        // Emit a label if any branch targets this instruction.
        { auto lit = labelByAddr.find(ad);
          if (lit != labelByAddr.end()) { body += "loc_"; body += lit->second; body += ":\n"; } }

        auto A=[&](int k){ return k<(int)a.size()?a[k]:std::string("?"); };

        // prologue / epilog — hide (frame mgmt, not program logic)
        bool hide = false;
        if (m=="mflr"||m=="mtlr"||m=="nop") hide=true;
        else if ((m=="stw"||m=="lwz"||m=="std"||m=="ld") && ops.find("(r1)")!=std::string::npos
                 && (ops.find("r12")==0 || ops.find("r31")==0 || ops.find("r30")==0
                     || ops.find("r29")==0 || ops.find("r28")==0)) hide=true; // saved-reg spill
        else if ((m=="stwu"||m=="addi") && (A(0)=="r1")) hide=true;            // frame alloc/free

        if (hide) { /* skip */ }
        else if (m=="li")            line = A(0)+" = "+A(1)+";";
        else if (m=="lis")           { if (suppressIdx.count(i)) line.clear(); else line = A(0)+" = "+A(1)+" << 16;"; }
        else if (m=="mr"||m=="mr.")  line = A(0)+" = "+A(1)+";";
        else if (m=="addi")          { auto fit=foldStmt.find(i); if(fit!=foldStmt.end()) line=fit->second; else line = A(0)+" = "+(isZero(A(1))?A(2):A(1)+" + "+A(2))+";"; }
        else if (m=="addis")         line = A(0)+" = "+A(1)+" + ("+A(2)+" << 16);";
        else if (m=="add"||m=="add.")line = A(0)+" = "+A(1)+" + "+A(2)+";";
        else if (m=="subf"||m=="subf.") line = A(0)+" = "+A(2)+" - "+A(1)+";";
        else if (m=="subfic")        line = A(0)+" = "+A(2)+" - "+A(1)+";";
        else if (m=="neg")           line = A(0)+" = -"+A(1)+";";
        else if (m=="and"||m=="and.")line = A(0)+" = "+A(1)+" & "+A(2)+";";
        else if (m=="andi."||m=="andis.") line = A(0)+" = "+A(1)+" & "+A(2)+";";
        else if (m=="or"||m=="or.")  line = (A(1)==A(2)) ? (A(0)+" = "+A(1)+";") : (A(0)+" = "+A(1)+" | "+A(2)+";");
        else if (m=="ori")           { auto fit=foldStmt.find(i); if(fit!=foldStmt.end()) line=fit->second; else line = A(0)+" = "+A(1)+" | "+A(2)+";"; }
        else if (m=="oris")          line = A(0)+" = "+A(1)+" | "+A(2)+";";
        else if (m=="xor"||m=="xor.")line = A(0)+" = "+A(1)+" ^ "+A(2)+";";
        else if (m=="slw"||m=="sld"||m=="slwi"||m=="sldi") line = A(0)+" = "+A(1)+" << "+A(2)+";";
        else if (m=="srw"||m=="srd"||m=="srwi"||m=="srdi") line = A(0)+" = "+A(1)+" >> "+A(2)+";";
        else if (m=="mullw"||m=="mulli"||m=="mulld") line = A(0)+" = "+A(1)+" * "+A(2)+";";
        else if (m=="divw"||m=="divwu"||m=="divd")   line = A(0)+" = "+A(1)+" / "+A(2)+";";
        else if (m=="lwz"||m=="lwzx"){ std::string r; std::string d=memref(A(1),r); line=A(0)+" = *(uint32_t*)("+r+" + "+d+");"; }
        else if (m=="lbz"||m=="lbzx"){ std::string r; std::string d=memref(A(1),r); line=A(0)+" = *(uint8_t*)("+r+" + "+d+");"; }
        else if (m=="lhz"||m=="lha") { std::string r; std::string d=memref(A(1),r); line=A(0)+" = *(uint16_t*)("+r+" + "+d+");"; }
        else if (m=="ld"||m=="ldx") { std::string r; std::string d=memref(A(1),r); line=A(0)+" = *(uint64_t*)("+r+" + "+d+");"; }
        else if (m=="lfs"||m=="lfd"){ std::string r; std::string d=memref(A(1),r); line=A(0)+" = *(double*)("+r+" + "+d+");"; }
        else if (m=="stw"||m=="stwx"){ std::string r; std::string d=memref(A(1),r); line="*(uint32_t*)("+r+" + "+d+") = "+A(0)+";"; }
        else if (m=="stb"||m=="stbx"){ std::string r; std::string d=memref(A(1),r); line="*(uint8_t*)("+r+" + "+d+") = "+A(0)+";"; }
        else if (m=="sth")          { std::string r; std::string d=memref(A(1),r); line="*(uint16_t*)("+r+" + "+d+") = "+A(0)+";"; }
        else if (m=="std"||m=="stdx"){ std::string r; std::string d=memref(A(1),r); line="*(uint64_t*)("+r+" + "+d+") = "+A(0)+";"; }
        else if (m=="cmpw"||m=="cmpd"||m=="cmplw"||m=="cmpld"||
                 m=="cmpwi"||m=="cmpdi"||m=="cmplwi"||m=="cmpldi") {
            // Capstone omits the implicit cr0 dest when it's cr0, so operands
            // may be (rA, rB/imm) at [0,1] OR (crN, rA, rB/imm) at [1,2].
            int base = (!a.empty() && a[0].rfind("cr",0)==0) ? 1 : 0;
            line = "cr0 = ("+A(base)+" <=> "+A(base+1)+");";
        }
        else if (m=="bl") {
            std::string tgt = A(0);
            bool hasPfx = (tgt.rfind("0x",0)==0 || tgt.rfind("0X",0)==0);
            uint64_t tva = std::strtoull(hasPfx ? tgt.c_str()+2 : tgt.c_str(), nullptr, 16);
            uint32_t trva = (imageBase && tva >= imageBase) ? (uint32_t)(tva - imageBase) : (uint32_t)tva;
            std::string nm = nameForRva(trva);
            if (nm.empty()) nm = "sub_" + (hasPfx ? tgt.substr(2) : tgt);
            line = "r3 = " + nm + "(r3, r4, r5, r6, r7, r8);";
        }
        else if (m=="b"||m=="ba")    line = "goto loc_"+A(0)+";";
        else if (m=="bctr"||m=="bctrl") line = (m=="bctrl") ? "r3 = (*(func*)ctr)(r3, r4, ...);" : "goto *ctr;";
        else if (m=="blr")           line = "return r3;";
        else if (m.rfind("beq",0)==0) line = "if (cr0 == 0) goto loc_"+A(a.size()>1?1:0)+";";
        else if (m.rfind("bne",0)==0) line = "if (cr0 != 0) goto loc_"+A(a.size()>1?1:0)+";";
        else if (m.rfind("blt",0)==0) line = "if (cr0 < 0) goto loc_"+A(a.size()>1?1:0)+";";
        else if (m.rfind("bgt",0)==0) line = "if (cr0 > 0) goto loc_"+A(a.size()>1?1:0)+";";
        else if (m.rfind("ble",0)==0) line = "if (cr0 <= 0) goto loc_"+A(a.size()>1?1:0)+";";
        else if (m.rfind("bge",0)==0) line = "if (cr0 >= 0) goto loc_"+A(a.size()>1?1:0)+";";
        // Capstone's generic conditional branch forms: "bt <crbit>, target" /
        // "bf <crbit>, target" where <crbit> mentions eq/lt/gt. cmpw lifts to a
        // spaceship cr0 (<0,0,>0), so eq->==0, lt-><0, gt->>0; bf negates.
        else if (m=="bt"||m=="bf") {
            std::string crbit = A(0), tgt = a.empty()?std::string("?"):a.back();
            std::string cond = crbit.find("eq")!=std::string::npos ? "cr0 == 0"
                             : crbit.find("lt")!=std::string::npos ? "cr0 < 0"
                             : crbit.find("gt")!=std::string::npos ? "cr0 > 0" : "cr0 /*?*/";
            if (m=="bf") cond = crbit.find("eq")!=std::string::npos ? "cr0 != 0"
                             : crbit.find("lt")!=std::string::npos ? "cr0 >= 0"
                             : crbit.find("gt")!=std::string::npos ? "cr0 <= 0" : "!(cr0)";
            line = "if (" + cond + ") goto loc_" + tgt + ";";
        }
        else if (m=="cntlzw"||m=="cntlzd") line = A(0)+" = count_leading_zeros("+A(1)+");";
        else if (m=="xori"||m=="xoris")    line = A(0)+" = "+A(1)+" ^ "+A(2)+";";
        else if (m=="extsb"||m=="extsh"||m=="extsw"
              || m=="extsb."||m=="extsh."||m=="extsw.") line = A(0)+" = (int)"+A(1)+";  // sign-extend";
        else if (m=="rlwinm"||m=="rlwinm."||m=="rldicl"||m=="rldicl."||m=="rldicr"||m=="rldicr."
              || m=="clrlwi"||m=="clrlwi."||m=="clrldi"||m=="clrldi."||m=="extrwi"||m=="rlwnm")
            line = A(0)+" = bitfield("+ops+");";
        // ---- extended/simplified mnemonics that previously leaked as raw ----
        // `sub rD,rA,rB` is the simplified form of subf with operands swapped:
        // rD = rA - rB (NOT rB - rA like subf above).
        else if (m=="sub"||m=="sub."||m=="subc"||m=="subc.") line = A(0)+" = "+A(1)+" - "+A(2)+";";
        else if (m=="addic"||m=="addic.")  line = A(0)+" = "+A(1)+" + "+A(2)+";";
        else if (m=="addc"||m=="addc."||m=="adde"||m=="adde.") line = A(0)+" = "+A(1)+" + "+A(2)+";  // +carry";
        else if (m=="addze"||m=="addze.")  line = A(0)+" = "+A(1)+" + carry;";
        else if (m=="addme"||m=="addme.")  line = A(0)+" = "+A(1)+" - 1 + carry;";
        else if (m=="subfe"||m=="subfe.")  line = A(0)+" = "+A(2)+" - "+A(1)+" - !carry;";
        else if (m=="subfze"||m=="subfze.")line = A(0)+" = -"+A(1)+" - !carry;";
        else if (m=="subfme"||m=="subfme.")line = A(0)+" = -"+A(1)+" - 1 + carry;";
        else if (m=="srawi"||m=="srawi."||m=="sraw"||m=="sraw."||m=="srad"||m=="srad."||m=="sradi"||m=="sradi.")
                                            line = A(0)+" = (int32_t)"+A(1)+" >> "+A(2)+";";
        else if (m=="rotlwi"||m=="rotlwi."||m=="rotlw"||m=="rotlw."||m=="rotldi"||m=="rotld")
                                            line = A(0)+" = rotl32("+A(1)+", "+A(2)+");";
        else if (m=="rlwimi"||m=="rlwimi.")line = A(0)+" = bitfield_insert("+ops+");";
        else if (m=="not"||m=="not.")      line = A(0)+" = ~"+A(1)+";";
        else if (m=="nand"||m=="nand.")    line = A(0)+" = ~("+A(1)+" & "+A(2)+");";
        else if (m=="nor"||m=="nor.")      line = A(0)+" = ~("+A(1)+" | "+A(2)+");";
        else if (m=="eqv"||m=="eqv.")      line = A(0)+" = ~("+A(1)+" ^ "+A(2)+");";
        else if (m=="andc"||m=="andc.")    line = A(0)+" = "+A(1)+" & ~"+A(2)+";";
        else if (m=="orc"||m=="orc.")      line = A(0)+" = "+A(1)+" | ~"+A(2)+";";
        else if (m=="mulhw"||m=="mulhw."||m=="mulhwu"||m=="mulhwu.")
                                            line = A(0)+" = ("+A(1)+" * "+A(2)+") >> 32;";
        else if (m=="divw."||m=="divwu."||m=="divd."||m=="divdu"||m=="divdu.")
                                            line = A(0)+" = "+A(1)+" / "+A(2)+";";
        else if (m=="fmr"||m=="fmr."||m=="fmr"||m=="fabs"||m=="fneg"||m=="fmr.") line = A(0)+" = "+A(1)+";";
        else if (m=="fadd"||m=="fadds"||m=="fadd."||m=="fadds.") line = A(0)+" = "+A(1)+" + "+A(2)+";";
        else if (m=="fsub"||m=="fsubs"||m=="fsub."||m=="fsubs.") line = A(0)+" = "+A(1)+" - "+A(2)+";";
        else if (m=="fmul"||m=="fmuls"||m=="fmul."||m=="fmuls.") line = A(0)+" = "+A(1)+" * "+A(2)+";";
        else if (m=="fdiv"||m=="fdivs"||m=="fdiv."||m=="fdivs.") line = A(0)+" = "+A(1)+" / "+A(2)+";";
        else if (m=="mtctr")               line = "ctr = "+A(0)+";";
        else if (m=="mfctr")               line = A(0)+" = ctr;";
        else if (m=="mtcr"||m=="mtcrf"||m=="mtlr"||m=="mfcr")   line.clear();   // CR/LR mgmt — noise
        // load/store with base-register update (rA += disp side effect)
        else if (m=="lwzu"){ std::string r; std::string d=memref(A(1),r); line=A(0)+" = *(uint32_t*)("+r+" + "+d+");  "+r+" += "+d+";"; }
        else if (m=="lbzu"){ std::string r; std::string d=memref(A(1),r); line=A(0)+" = *(uint8_t*)("+r+" + "+d+");  "+r+" += "+d+";"; }
        else if (m=="lhzu"){ std::string r; std::string d=memref(A(1),r); line=A(0)+" = *(uint16_t*)("+r+" + "+d+");  "+r+" += "+d+";"; }
        else if (m=="ldu") { std::string r; std::string d=memref(A(1),r); line=A(0)+" = *(uint64_t*)("+r+" + "+d+");  "+r+" += "+d+";"; }
        else if (m=="stwu"){ std::string r; std::string d=memref(A(1),r); line="*(uint32_t*)("+r+" + "+d+") = "+A(0)+";  "+r+" += "+d+";"; }
        else if (m=="stbu"){ std::string r; std::string d=memref(A(1),r); line="*(uint8_t*)("+r+" + "+d+") = "+A(0)+";  "+r+" += "+d+";"; }
        else if (m=="sthu"){ std::string r; std::string d=memref(A(1),r); line="*(uint16_t*)("+r+" + "+d+") = "+A(0)+";  "+r+" += "+d+";"; }
        else if (m=="stdu"){ std::string r; std::string d=memref(A(1),r); line="*(uint64_t*)("+r+" + "+d+") = "+A(0)+";  "+r+" += "+d+";"; }
        // indexed half/float stores not covered by the main store block
        else if (m=="sthx") line = "*(uint16_t*)("+A(1)+" + "+A(2)+") = "+A(0)+";";
        else if (m=="lhzx"||m=="lhax") line = A(0)+" = *(uint16_t*)("+A(1)+" + "+A(2)+");";
        else if (m=="stfs"||m=="stfsx") { std::string r; std::string d=memref(A(1),r); line="*(float*)("+r+" + "+d+") = "+A(0)+";"; }
        else if (m=="stfd"||m=="stfdx") { std::string r; std::string d=memref(A(1),r); line="*(double*)("+r+" + "+d+") = "+A(0)+";"; }
        // CTR-counted loop branches and the generic conditional forms
        else if (m=="bdnz"||m=="bdnz+"||m=="bdnz-") line = "if (--ctr != 0) goto loc_"+(a.empty()?std::string("?"):a.back())+";";
        else if (m=="bdz"||m=="bdz+"||m=="bdz-")    line = "if (--ctr == 0) goto loc_"+(a.empty()?std::string("?"):a.back())+";";
        else if (m=="bc"||m=="bca"||m=="bcl"||m=="bc+"||m=="bc-")
            line = "if (/* cr cond */ cr0) goto loc_"+(a.empty()?std::string("?"):a.back())+";";
        else if (m=="bclr"||m=="bclrl"||m=="bclr+"||m=="bclr-") line = "if (/* cr cond */ cr0) return r3;";
        else if (m=="bcctr"||m=="bcctrl")  line = "if (/* cr cond */ cr0) goto *ctr;";
        // trap instructions (bounds/div checks) and memory barriers
        else if (m=="twi"||m=="tw"||m=="tdi"||m=="td") line = "trap("+A(1)+", "+A(2)+");  // "+m;
        else if (m=="sync"||m=="lwsync"||m=="isync"||m=="eieio"||m=="ptesync") line = "memory_barrier();  // "+m;
        else if (m=="dcbf"||m=="dcbst"||m=="dcbt"||m=="dcbtst"||m=="dcbz"||m=="icbi") line.clear();  // cache hints — noise
        else { note = "// raw: " + m + " " + ops; }

        // Drop no-op self-assignments (mr rX,rX / or rX,rX,rX) — pure noise.
        if (!line.empty()) {
            size_t eq = line.find(" = ");
            if (eq != std::string::npos) {
                std::string lhs = line.substr(0, eq), rhs = line.substr(eq + 3);
                if (!rhs.empty() && rhs.back() == ';') rhs.pop_back();
                if (lhs == rhs) line.clear();
            }
        }
        char addr[16]; std::snprintf(addr,sizeof(addr),"%08llX", (unsigned long long)ad);
        if (!line.empty()) { body += "    "; body += line; body += "      // "; body += addr; body += "\n"; }
        else if (!note.empty()) { body += "    "; body += note; body += "  "; body += addr; body += "\n"; }
        // hidden insns contribute nothing
    }
    body += "}\n";
    if (insn) cs_free(insn, cnt);
    cs_close(&h);
    out = body;
    return true;
}

bool Decompile(const std::string& moduleName,
               uint64_t rva,
               uint32_t maxBytes,
               const std::string& dllOverride,
               bool pseudo,
               bool clean,
               bool pretty,
               bool withContext,
               bool noBridge,
               std::string& out) {
    // Resolve the disk path first — we need it to peek at .pdata for the
    // function's exact end RVA before deciding on a maxBytes default.
    std::string diskPath = !dllOverride.empty() ? dllOverride
                                                : FindModuleDiskPath(moduleName);
    if (diskPath.empty()) {
        out = "[ERROR] could not find " + moduleName + " on disk\n";
        return false;
    }
    // Get the PE via the process-wide cache. First call loads from
    // disk (~50ms for a big DLL); subsequent calls for the same path
    // hit the cache (~free). Massive win for the GUI's batched sweep
    // which decompiles many functions from one binary in a row.
    std::string err;
    auto peSp = GetCachedPe(diskPath, err);
    if (!peSp) {
        out = "[ERROR] PE load failed (" + diskPath + "): " + err + "\n";
        return false;
    }
    PeEditor::Pe& pe = *peSp;

    // PowerPC (Xbox 360) images route to the dedicated PPC lifter — the x86
    // path below assumes x86 Capstone + x86 operand/ABI model.
    {
        uint16_t machine = pe.nt64 ? pe.nt64->FileHeader.Machine
                          : (pe.nt32 ? pe.nt32->FileHeader.Machine : 0);
        if (machine == 0x01F2 || machine == 0x01F0 || machine == 0x01F1)
            return DecompilePPC(pe, moduleName, rva, maxBytes, out);
    }

    // Shared per-thread Capstone handle — opened lazily on first use,
    // reused for the rest of the worker's lifetime. Don't cs_close it
    // here; the thread_local destructor handles cleanup at thread exit.
    csh handle = GetSharedCs(pe.is64);
    if (!handle) {
        out = "[ERROR] cs_open failed (shared csh)\n";
        return false;
    }

    uint64_t imageBase = pe.is64 ? (uint64_t)pe.opt64()->ImageBase
                                  : (uint64_t)pe.opt32()->ImageBase;
    // Accept either an RVA or a full VA. If `rva` is already past the
    // image base we assume the caller passed a VA; convert.
    if (rva >= imageBase && rva < imageBase + 0x80000000ULL) {
        rva -= imageBase;
    }
    uint64_t fnEntryVA = imageBase + rva;

    // ---- Resolve function extent (default --bytes from .pdata) ----
    //
    // If the caller didn't specify --bytes, look this function up in the
    // x64 .pdata exception table to find its exact end RVA. Most fns are
    // a few hundred to a few KiB; the prior 64-KiB blanket default was
    // both over-cautious (let recursive-descent wander into other fns)
    // and under-cautious (large fns like the jt switch at +0x14648c
    // exceed 4 KiB and need ≥ ~4 KiB to render fully).
    uint32_t fnEndRva = 0;   // populated from .pdata if available
    // ISSUE C: independent of the (possibly user-capped) maxBytes window,
    // record what .pdata says this function's natural extent is, so a
    // window-truncated listing can say how much it is missing.
    uint32_t pdataEndRva = 0;
    if (pe.is64) {
        auto* opt0 = pe.opt64();
        if (opt0 && opt0->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            auto& dir0 = pe.dataDirs()[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            uint32_t n0 = dir0.Size / sizeof(RUNTIME_FUNCTION);
            for (uint32_t i = 0; i < n0; i++) {
                RUNTIME_FUNCTION rf{};
                if (!PeEditor::ReadAtRva(pe, dir0.VirtualAddress + i * sizeof(rf),
                                          &rf, sizeof(rf))) break;
                if (rf.BeginAddress <= (uint32_t)rva && rf.EndAddress > (uint32_t)rva)
                    pdataEndRva = rf.EndAddress;
                // MSVC splits a function over contiguous .pdata entries;
                // keep extending while entries abut the running end.
                else if (pdataEndRva && rf.BeginAddress == pdataEndRva
                         && rf.EndAddress > pdataEndRva)
                    pdataEndRva = rf.EndAddress;
            }
        }
    }
    if (maxBytes == 0 && pe.is64) {
        auto* opt = pe.opt64();
        if (opt && opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            auto& dir = pe.dataDirs()[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            uint32_t n = dir.Size / sizeof(RUNTIME_FUNCTION);
            // First try exact match, then containing match. A
            // containing match auto-redirects mid-function addresses
            // to the parent function's entry point.
            uint32_t bestBegin = 0, bestEnd = 0;
            for (uint32_t i = 0; i < n; i++) {
                RUNTIME_FUNCTION rf{};
                if (!PeEditor::ReadAtRva(pe, dir.VirtualAddress + i * sizeof(rf),
                                          &rf, sizeof(rf))) break;
                if (rf.BeginAddress == (uint32_t)rva && rf.EndAddress > (uint32_t)rva) {
                    bestBegin = rf.BeginAddress;
                    bestEnd   = rf.EndAddress;
                    break;
                }
                if (rf.BeginAddress < (uint32_t)rva && rf.EndAddress > (uint32_t)rva) {
                    if (bestBegin == 0 || rf.BeginAddress > bestBegin) {
                        bestBegin = rf.BeginAddress;
                        bestEnd   = rf.EndAddress;
                    }
                }
            }
            if (bestBegin != 0) {
                if (bestBegin != (uint32_t)rva) {
                    rva = bestBegin;
                    fnEntryVA = imageBase + rva;
                }
                fnEndRva = bestEnd;
                maxBytes = (bestEnd - (uint32_t)rva) + 32;
            }
        }
    }
    if (maxBytes == 0)         maxBytes = 64 * 1024;       // fallback if not in .pdata
    if (maxBytes > 0x100000)   maxBytes = 0x100000;        // 1 MiB hard cap
    if (fnEndRva == 0)         fnEndRva = (uint32_t)(rva + maxBytes);

    // ---- SEH scope table (T2.3) ----
    // Parse __try/__except regions from .pdata/UNWIND_INFO for this fn.
    // Empty when the function has no SEH or when the handler isn't
    // __C_specific_handler (the MSVC language-specific SEH handler).
    std::vector<SehScope> sehScopes = ParseSehScopes(pe, (uint32_t)rva, fnEndRva);

    // ---- Pre-load .pdata function starts ----
    //
    // For complaint #20: a function may end in `add rsp, N; pop ...;
    // jmp <next>` where <next> is the actual continuation of the same
    // logical function (no .pdata entry of its own) — that orphan tail
    // should be followed and inlined. But if <next> IS its own .pdata
    // entry, the JMP is a tail-call to a separate function — leave the
    // extent alone and surface an annotation instead.
    //
    // Use the process-wide pdata cache so a sweep doesn't rebuild
    // this 25k-entry set per function. Built once on first call for
    // each PE; subsequent calls return a const-ref into the cache.
    const std::set<uint64_t>& pdataFnStarts =
        GetCachedPdataFnStarts(diskPath, pe, imageBase);
    // Code-reader for CalleeArity (parameter / return summaries of this function and its callees).
    rmarity::Image arImg;
    arImg.id = &pe; arImg.fnStarts = &pdataFnStarts;
    arImg.read = [&pe, imageBase](uint64_t va, uint8_t* b, size_t n) -> bool {
        if (va < imageBase) return false;
        uint32_t r = (uint32_t)(va - imageBase);
        for (size_t k = n; k >= 1; k /= 2)
            if (PeEditor::ReadAtRva(pe, r, b, k)) { if (k < n) memset(b + k, 0, n - k); return true; }
        return false; };
    // Track orphan-tail extensions so we don't run away — cap at 2x
    // original extent OR an absolute 64KiB ceiling, whichever is less.
    const uint64_t origMaxBytes = maxBytes;
    const uint64_t maxBytesCap = std::min<uint64_t>(origMaxBytes * 2, 0x10000);
    std::vector<std::pair<uint64_t, std::string>> tailCallSites;   // (jmp_va, target_label)

    // ---- Recursive-descent reachability ----
    // We collect every reachable instruction starting at fnEntryVA,
    // following all branches whose targets fall within the function.
    // Stops naturally when all queued addresses are terminators.
    std::map<uint64_t, cs_insn*> insnAt;     // addr -> cs_insn (owned)
    std::set<uint64_t>           branchTargets;
    // How many distinct branches target each BB. A BB with refCount > 1
    // (multiple jumps land there) must keep its `bb_X:` label visible
    // even when the structural pass consumes ONE of those branches into
    // an `if (...) {` construct — otherwise the other gotos dangle.
    std::map<uint64_t, int>      branchRefCount;
    branchTargets.insert(fnEntryVA);
    std::deque<uint64_t>         worklist;
    worklist.push_back(fnEntryVA);
    uint64_t bytesSeen = 0;
    uint64_t maxReachableAddr = fnEntryVA;
    int      undecodableCount = 0;
    int      callOutCount     = 0;
    int      unresolvedIndirectJmps = 0;   // for #4 — LAB_* extent warning
    // ISSUE C: was the decode cut short by the --bytes window rather than by
    // reaching a real function end? Record every address we refused to decode
    // because it fell outside [fnEntryVA, fnEntryVA+maxBytes). maxBytes can
    // GROW later (orphan tail-JMP), so an address recorded here may end up
    // decoded after all; the render step filters those out.
    std::set<uint64_t> windowDropped;

    while (!worklist.empty()) {
        uint64_t addr = worklist.front(); worklist.pop_front();
        if (insnAt.count(addr)) continue;
        if (addr < fnEntryVA || (addr - fnEntryVA) >= maxBytes) {
            // Out of bound — either tail-call to another function or a
            // CALL target (which we never follow as inline anyway).
            // ISSUE C: if the address is still inside the function's real
            // .pdata extent, the ONLY reason we're dropping it is the
            // --bytes window. Record that so the listing can say so.
            if (addr >= fnEntryVA && pdataEndRva
                && (addr - imageBase) < pdataEndRva) {
                windowDropped.insert(addr);
            }
            continue;
        }
        cs_insn* ins = DisasmAt(handle, pe, addr, imageBase);
        if (!ins) { undecodableCount++; continue; }
        insnAt[addr] = ins;
        bytesSeen += ins->size;
        if (addr + ins->size > maxReachableAddr)
            maxReachableAddr = addr + ins->size;

        bool isCall, isJump, isCond, isTerm;
        IsControlFlow(*ins, isCall, isJump, isCond, isTerm);
        const cs_x86& x = ins->detail->x86;

        if (isCall) {
            // CALLs don't continue inside our function (the callee is
            // a separate function). Fall through to next instruction.
            callOutCount++;
            worklist.push_back(addr + ins->size);
        } else if (isJump) {
            // JMP target (direct) is reachable; for conditional, fall
            // through is also reachable. Indirect jumps stop the chain
            // unless we have an analysis to enumerate targets.
            if (x.op_count > 0 && x.operands[0].type == X86_OP_IMM) {
                uint64_t t = (uint64_t)x.operands[0].imm;
                branchTargets.insert(t);
                branchRefCount[t]++;
                bool inBound = (t >= fnEntryVA && (t - fnEntryVA) < maxBytes);
                if (inBound) {
                    worklist.push_back(t);
                } else if (!isCond) {
                    // Out-of-bound unconditional JMP — tail call or
                    // orphan continuation (complaint #20).
                    if (pdataFnStarts.count(t)) {
                        // Tail-call to a separate .pdata function.
                        char buf[48];
                        std::snprintf(buf, sizeof(buf), "FUN_%llX",
                                      (unsigned long long)t);
                        tailCallSites.push_back({ addr, buf });
                    } else if (t >= fnEntryVA && (t - fnEntryVA) < maxBytesCap) {
                        // Orphan continuation. Extend the extent and
                        // follow. The complaint's repro:
                        //   fn_417380 ends in `jmp 0x180417F5C` where
                        //   0x180417F5C is NOT in .pdata as its own fn.
                        maxBytes = (t - fnEntryVA) + 0x800;
                        if (maxBytes > maxBytesCap) maxBytes = maxBytesCap;
                        worklist.push_back(t);
                    }
                }
            }
            // Indirect register JMP — try jumptable recovery. MSVC
            // emits dense switches as `jmp rax` preceded by a table
            // lookup. If we can resolve the table, every case target
            // joins the worklist; otherwise the JMP genuinely ends the
            // chain (vtable dispatch or function-pointer call).
            else if (!isCond && x.op_count > 0
                     && x.operands[0].type == X86_OP_REG) {
                uint32_t jmpRva = (uint32_t)(addr - imageBase);
                uint32_t fnEndGuess = (uint32_t)((fnEntryVA + maxBytes) - imageBase);
                NativeAnalyze::JumpTable jt;
                if (NativeAnalyze::RecoverJumptable(pe, handle,
                        rva, fnEndGuess, jmpRva, jt)) {
                    for (uint32_t tgtRva : jt.targets) {
                        uint64_t tgtVa = imageBase + tgtRva;
                        branchTargets.insert(tgtVa);
                        branchRefCount[tgtVa]++;
                        if (tgtVa >= fnEntryVA
                            && (tgtVa - fnEntryVA) < maxBytes)
                            worklist.push_back(tgtVa);
                    }
                    if (jt.defaultRva != 0) {
                        uint64_t defVa = imageBase + jt.defaultRva;
                        branchTargets.insert(defVa);
                        branchRefCount[defVa]++;
                        if (defVa >= fnEntryVA
                            && (defVa - fnEntryVA) < maxBytes)
                            worklist.push_back(defVa);
                    }
                } else {
                    // FIX 3: the lib's RecoverJumptable misses the MSVC
                    // image-base-relative variant:
                    //   lea base,[rip-X]   (base == imageBase, RVA 0)
                    //   movsxd idx,[obj+STOFF]
                    //   mov  eax,[base+idx*4+TABLERVA]
                    //   add  rax,base
                    //   jmp  rax
                    // Table entries are 4-byte offsets from imageBase. Walk
                    // back from the `jmp reg` to recover it ourselves so the
                    // case bodies (which sit between the jmp and the table at
                    // end-of-function) decode instead of truncating.
                    bool recovered = false;
                    unsigned jmpReg = x.operands[0].reg;
                    // Walk back over the small fixed idiom window for the
                    //   add jmpReg, baseReg
                    //   mov jmpReg32, [baseReg + idx*4 + TABLERVA]
                    // pair. The `lea baseReg,[rip-X]` that established
                    // baseReg == imageBase may be far back at function entry
                    // (MSVC reuses one base register for MULTIPLE nested
                    // dispatch tables), so we don't require it in-window —
                    // instead we confirm baseReg currently holds imageBase by
                    // scanning the already-decoded stream for that lea, and
                    // the table-range check below guards correctness.
                    cs_insn* addI = nullptr; cs_insn* movI = nullptr;
                    unsigned baseReg = 0; int64_t tableDisp = 0;
                    {
                        auto rit = insnAt.find(addr);
                        int steps = 0;
                        while (rit != insnAt.begin() && steps < 8) {
                            --rit; steps++;
                            cs_insn* p = rit->second;
                            const cs_x86& px = p->detail->x86;
                            if (!addI && p->id == X86_INS_ADD && px.op_count == 2
                                && px.operands[0].type == X86_OP_REG
                                && px.operands[0].reg == jmpReg
                                && px.operands[1].type == X86_OP_REG) {
                                addI = p; baseReg = px.operands[1].reg; continue;
                            }
                            if (addI && !movI
                                && (p->id == X86_INS_MOV || p->id == X86_INS_MOVSXD)
                                && px.op_count == 2
                                && px.operands[0].type == X86_OP_REG
                                && px.operands[1].type == X86_OP_MEM
                                && px.operands[1].mem.base == baseReg
                                && px.operands[1].mem.index != X86_REG_INVALID) {
                                movI = p; tableDisp = px.operands[1].mem.disp; break;
                            }
                        }
                    }
                    // Confirm baseReg was loaded with imageBase somewhere in
                    // the function prologue (any earlier `lea baseReg,[rip-X]`
                    // whose target is the image base).
                    bool baseIsImgBase = false;
                    if (addI && movI) {
                        for (auto& [a2, p2] : insnAt) {
                            if (a2 >= addr) break;
                            if (p2->id != X86_INS_LEA) continue;
                            const cs_x86& p2x = p2->detail->x86;
                            if (p2x.op_count == 2
                                && p2x.operands[0].type == X86_OP_REG
                                && p2x.operands[0].reg == baseReg
                                && p2x.operands[1].type == X86_OP_MEM
                                && p2x.operands[1].mem.base == X86_REG_RIP) {
                                uint64_t lt = p2->address + p2->size
                                            + (uint64_t) p2x.operands[1].mem.disp;
                                if (lt == imageBase) baseIsImgBase = true;
                            }
                        }
                    }
                    if (addI && movI && baseIsImgBase && tableDisp > 0) {
                        uint64_t jtVA = imageBase + (uint64_t) tableDisp;
                        uint32_t jtRva = (uint32_t) tableDisp;
                        for (int k = 0; k < 256; k++) {
                            int32_t e = 0;
                            if (!PeEditor::ReadAtRva(pe, jtRva + k * 4, &e, 4)) break;
                            uint64_t tv = imageBase + (uint64_t)(int64_t) e;
                            if (tv < fnEntryVA || tv >= jtVA) break;   // off the table
                            branchTargets.insert(tv);
                            branchRefCount[tv]++;
                            if ((tv - fnEntryVA) < maxBytes) worklist.push_back(tv);
                            recovered = true;
                        }
                    }
                    if (!recovered) {
                        // Genuinely unrecoverable — vtable dispatch, function
                        // pointer call, or some other indirect. Track for #4
                        // so the user knows the extent estimate may be missing
                        // code reachable only through this branch.
                        unresolvedIndirectJmps++;
                    }
                }
            }
            // Indirect MEM JMP (e.g. `jmp qword [vtbl+0x18]`) — same
            // class of "we can't enumerate targets statically."
            else if (!isCond && x.op_count > 0
                     && x.operands[0].type == X86_OP_MEM) {
                unresolvedIndirectJmps++;
            }
            if (isCond) {
                worklist.push_back(addr + ins->size);
                if (ins->size > 0) {
                    branchTargets.insert(addr + ins->size);
                    branchRefCount[addr + ins->size]++;
                }
            }
        } else if (isTerm) {
            // RET/UD2/HLT/IRET — dead end, no successor.
        } else {
            // Normal sequential instruction. Continue to next.
            worklist.push_back(addr + ins->size);
        }
    }

    if (insnAt.empty()) {
        out = "[ERROR] no instructions decoded at RVA 0x"
            + std::to_string(rva) + "\n";
        // No cs_close — handle is shared via t_sharedCs.
        return false;
    }

    // ---- FIX 1: stack-probe (__chkstk / _alloca_probe) recognition ----
    //
    // MSVC emits large-frame prologues as:
    //     mov  eax, <frameSize>
    //     call <__chkstk>          ; touches guard pages, returns size in rax
    //     sub  rsp, rax            ; actually reserve the frame
    // The probe takes its size in EAX (NOT rcx) and preserves the volatile
    // arg registers rcx/rdx/r8/r9. Treating the `call` as a normal callee
    // (a) invents a phantom rcx arg, (b) clobbers rdx/r8/r9 in the value
    // tracker, so the FIRST real param read after the prologue (e.g.
    // `cmp [rdx],2`) mis-renders off an uninitialized frame var. Recognize
    // these calls up-front so the emit + arg-inference passes can skip them.
    std::set<uint64_t> stackProbeCalls;    // CALL instr addresses that are probes
    std::set<uint32_t> stackProbeTargets;  // probe callee RVAs
    stackProbeTargets.insert(0x7890C0);    // known __chkstk in this DLL
    {
        auto findPrevInsn = [&](uint64_t a) -> cs_insn* {
            auto it = insnAt.lower_bound(a);
            if (it == insnAt.begin()) return nullptr;
            --it;
            if (it->first + it->second->size == a) return it->second;
            return nullptr;
        };
        // Shape pass: `mov eax,imm ; call T ; sub rsp,rax` marks T as a probe
        // target (so sibling calls to the same helper are also caught).
        for (auto& [a, c] : insnAt) {
            if (c->id != X86_INS_CALL) continue;
            const cs_x86& cx = c->detail->x86;
            if (cx.op_count < 1 || cx.operands[0].type != X86_OP_IMM) continue;
            uint64_t tgt = (uint64_t) cx.operands[0].imm;
            if (tgt < imageBase) continue;
            uint32_t tgtRva = (uint32_t)(tgt - imageBase);
            // next == sub rsp, rax ?
            bool nextSubRspRax = false;
            auto nit = insnAt.find(c->address + c->size);
            if (nit != insnAt.end()) {
                cs_insn* n = nit->second;
                const cs_x86& nx = n->detail->x86;
                if (n->id == X86_INS_SUB && nx.op_count == 2
                    && nx.operands[0].type == X86_OP_REG
                    && nx.operands[0].reg == X86_REG_RSP
                    && nx.operands[1].type == X86_OP_REG
                    && nx.operands[1].reg == X86_REG_RAX)
                    nextSubRspRax = true;
            }
            // prev == mov eax/rax, imm ?
            bool prevMovEax = false;
            cs_insn* p = findPrevInsn(c->address);
            if (p && p->id == X86_INS_MOV) {
                const cs_x86& px = p->detail->x86;
                if (px.op_count == 2 && px.operands[0].type == X86_OP_REG
                    && (px.operands[0].reg == X86_REG_EAX
                        || px.operands[0].reg == X86_REG_RAX)
                    && px.operands[1].type == X86_OP_IMM)
                    prevMovEax = true;
            }
            if (nextSubRspRax && prevMovEax) {
                stackProbeCalls.insert(c->address);
                stackProbeTargets.insert(tgtRva);
            }
        }
        // Target pass: any direct call to a known probe target is a probe.
        for (auto& [a, c] : insnAt) {
            if (c->id != X86_INS_CALL) continue;
            const cs_x86& cx = c->detail->x86;
            if (cx.op_count < 1 || cx.operands[0].type != X86_OP_IMM) continue;
            uint64_t tgt = (uint64_t) cx.operands[0].imm;
            if (tgt < imageBase) continue;
            if (stackProbeTargets.count((uint32_t)(tgt - imageBase)))
                stackProbeCalls.insert(c->address);
        }
    }

    // ---- Parameter inference (Microsoft x64 ABI) ----
    // Walk instructions in linear order from the entry. For each
    // potential arg register (RCX, RDX, R8, R9, XMM0..XMM3) classify
    // it as "param" if we observe a READ before any WRITE, or
    // "not-used / unknown" otherwise. This gives the function signature.
    // We stop at the first CALL or branch — past that point flow gets
    // complicated and the original arg value is gone anyway.
    auto regGroupId = [](x86_reg r) -> int {
        // Group GPRs by 64-bit class. Used for both arg-detection and
        // call-arg backward walk.
        switch (r) {
            case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX:  case X86_REG_CL:  case X86_REG_CH:  return 0;
            case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX:  case X86_REG_DL:  case X86_REG_DH:  return 1;
            case X86_REG_R8:  case X86_REG_R8D: case X86_REG_R8W: case X86_REG_R8B:                    return 2;
            case X86_REG_R9:  case X86_REG_R9D: case X86_REG_R9W: case X86_REG_R9B:                    return 3;
            default: return -1;
        }
    };
    bool paramUsed[4] = { false, false, false, false };  // RCX RDX R8 R9
    bool paramWritten[4] = { false, false, false, false };
    {
        int budget = 24;     // peek into the entry BB only
        for (auto& [addr, ins] : insnAt) {
            if (budget-- <= 0) break;
            bool isCall, isJump, isCond, isTerm;
            IsControlFlow(*ins, isCall, isJump, isCond, isTerm);
            // FIX 1: a stack probe preserves rcx/rdx/r8/r9 and does not end
            // the entry block — walk through it so a param first read AFTER
            // the prologue probe (e.g. `cmp [rdx],2`) is still classified.
            if (isCall && stackProbeCalls.count(addr)) continue;
            if (isCall || isJump || isCond || isTerm) break;
            const cs_x86& x = ins->detail->x86;
            // Classify this instruction's effect on each arg register FIRST,
            // then apply reads before writes.
            //
            // Doing it operand-by-operand in place was wrong in both
            // directions. A memory operand's base/index is genuinely read even
            // when operand[0] writes that same register (`MOVZX EDX,[RDX]`
            // reads RDX-as-pointer and writes RDX-as-result), which is why the
            // old code forced paramUsed unconditionally there -- but that
            // "unconditionally" also overrode writes from EARLIER instructions.
            // In fn_1804C1210:
            //     lea    rdx, [rip-0x4C121B]        ; +0x04  RDX is DEAD here
            //     mov    eax, [rdx+rcx*4+0x4C1248]  ; +0x12  base RDX
            // the +0x12 base-read resurrected RDX as a parameter, so a 1-arg
            // function was published as `fn_1804C1210(p1, p2)`. An over-reported
            // arity is worse than an unknown one: it reads as confident and a
            // caller supplies a second argument the callee never accepts.
            //
            // Correct rule (standard live-in): a register is a parameter only if
            // some path reads it BEFORE writing it. Within one instruction the
            // read happens first; across instructions an earlier write kills it.
            bool readsG[4]  = { false, false, false, false };
            bool writesG[4] = { false, false, false, false };
            // `xor r9d, r9d` (and `sub r,r`) is the MSVC idiom for `r = 0`. Its
            // source operand is not a real read -- the result does not depend on
            // the incoming value. Counting it as a read makes every zeroed
            // scratch register look live-in, which promotes it to a parameter
            // and, through the positional prefix-fill, inflates a 1-arg function
            // to 4 args. Treat the idiom as write-only.
            bool zeroIdiom =
                (ins->id == X86_INS_XOR || ins->id == X86_INS_SUB
                 || ins->id == X86_INS_PXOR || ins->id == X86_INS_XORPS
                 || ins->id == X86_INS_XORPD)
                && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[1].type == X86_OP_REG
                && x.operands[0].reg == x.operands[1].reg;
            for (uint8_t i = 0; i < x.op_count; i++) {
                const auto& op = x.operands[i];
                // For the destination operand (op 0), a register operand
                // is a WRITE for MOV/LEA; for arithmetic it's a read+write.
                bool isDest = (i == 0);
                bool isWriteOnly =
                    isDest && (ins->id == X86_INS_MOV || ins->id == X86_INS_LEA
                               || ins->id == X86_INS_MOVZX || ins->id == X86_INS_MOVSX
                               || ins->id == X86_INS_MOVSXD || ins->id == X86_INS_XOR
                               || ins->id == X86_INS_MOVUPS || ins->id == X86_INS_MOVAPS
                               || ins->id == X86_INS_MOVDQU || ins->id == X86_INS_MOVDQA);
                if (op.type == X86_OP_REG) {
                    int g = regGroupId(op.reg);
                    if (g >= 0) { if (isWriteOnly || zeroIdiom) writesG[g] = true; else readsG[g] = true; }
                } else if (op.type == X86_OP_MEM) {
                    int g1 = regGroupId(op.mem.base);
                    int g2 = regGroupId(op.mem.index);
                    for (int g : { g1, g2 }) if (g >= 0) readsG[g] = true;
                }
            }
            for (int g = 0; g < 4; g++)
                if (readsG[g] && !paramWritten[g]) paramUsed[g] = true;
            for (int g = 0; g < 4; g++)
                if (writesG[g] && !paramUsed[g]) paramWritten[g] = true;
        }
    }
    // ---- Arity FLOOR from home-slot spills -------------------------------
    //
    // Win64 reserves 32 bytes of "home space" above the return address for the
    // four register arguments: at function entry [rsp+8]=rcx, [rsp+0x10]=rdx,
    // [rsp+0x18]=r8, [rsp+0x20]=r9. A store of an argument register into ITS
    // OWN home slot is the compiler spilling that INCOMING argument, which is
    // mechanical proof the argument is live -- no dataflow required.
    // `4c 89 44 24 18` (mov [rsp+0x18], r8) proves arity >= 3 from two
    // instructions.
    //
    // This is a hard FLOOR that overrides a live-in scan which failed to see
    // the read. That failure mode is not cosmetic: a 3-argument engine function
    // published with a 1-argument signature got called with one argument and
    // crashed the target process.
    //
    // Two guards keep it evidence-based:
    //   * The SOURCE register must own the slot. `48 89 5c 24 10`
    //     (mov [rsp+0x10], rbx) writes arg2's home slot but is a callee-save of
    //     RBX, not an argument -- counting it would invent a parameter.
    //   * We stop at the first instruction that moves RSP. After a push/sub the
    //     displacements no longer name home slots, and a mis-read slot would
    //     fabricate arity. Stopping early can only LOSE evidence, never invent
    //     it, which is the right direction for a floor.
    {
        int homeFloor = 0;
        int budget = 24;
        for (auto& [addr, ins] : insnAt) {
            if (budget-- <= 0) break;
            bool isCall, isJump, isCond, isTerm;
            IsControlFlow(*ins, isCall, isJump, isCond, isTerm);
            if (isCall && stackProbeCalls.count(addr)) continue;
            if (isCall || isJump || isCond || isTerm) break;
            const cs_x86& x = ins->detail->x86;
            // Any RSP adjustment invalidates the home-slot displacements.
            if (ins->id == X86_INS_PUSH || ins->id == X86_INS_POP) break;
            if ((ins->id == X86_INS_SUB || ins->id == X86_INS_ADD)
                && x.op_count == 2 && x.operands[0].type == X86_OP_REG
                && x.operands[0].reg == X86_REG_RSP) break;
            if (ins->id != X86_INS_MOV || x.op_count != 2) continue;
            if (x.operands[0].type != X86_OP_MEM
                || x.operands[0].mem.base != X86_REG_RSP
                || x.operands[0].mem.index != X86_REG_INVALID) continue;
            if (x.operands[1].type != X86_OP_REG) continue;
            int slot;
            switch (x.operands[0].mem.disp) {
                case 0x08: slot = 0; break;
                case 0x10: slot = 1; break;
                case 0x18: slot = 2; break;
                case 0x20: slot = 3; break;
                default: continue;
            }
            if (regGroupId(x.operands[1].reg) != slot) continue;   // callee-save, not an arg
            if (slot + 1 > homeFloor) homeFloor = slot + 1;
        }
        for (int k = 0; k < homeFloor; k++) { paramUsed[k] = true; paramWritten[k] = false; }
    }
    // Win64 argument registers are POSITIONAL: a function cannot receive arg N
    // without also receiving args 1..N-1. Fill the prefix so a signature can
    // never print a gap like `fn(p1, p3)` -- which reads as a 2-arg function
    // and is the same wrong-arity trap in a different costume.
    bool paramAbiFilled[4] = { false, false, false, false };
    {
        int top = -1;
        for (int k = 0; k < 4; k++) if (paramUsed[k]) top = k;
        for (int k = 0; k < top; k++)
            if (!paramUsed[k]) { paramUsed[k] = true; paramAbiFilled[k] = true; }
    }
    // ---- Return-type inference ----
    //
    // On the Microsoft x64 ABI the return value travels in RAX (or a
    // narrower sub-register for narrower types). Walk every instruction
    // and look for writes to the RAX family. The WIDEST write that
    // happens before any RET path tells us the return width. If RAX is
    // never written at all (modulo entry zero-zero patterns), the
    // function is void.
    int returnWidth = 0;     // 0 = void, 1/2/4/8 = bytes
    // Complaint #27: if the function explicitly sets AL/EAX/RAX FROM a
    // callee-saved GP register near its epilog (the MSVC idiom for "I
    // stored the return value in r14b/r15b across the body"), that's a
    // strong signal we should propagate the NV-reg as the return value.
    // returnSeedReg holds the capstone reg id of that NV-reg (or 0).
    unsigned returnSeedReg = 0;
    {
        // Helper: is this op a write to the RAX family at width W?
        auto raxWriteWidth = [](unsigned reg) -> int {
            switch (reg) {
                case X86_REG_AL: case X86_REG_AH:        return 1;
                case X86_REG_AX:                         return 2;
                case X86_REG_EAX:                        return 4;
                case X86_REG_RAX:                        return 8;
                default:                                 return 0;
            }
        };
        auto isNvGp = [](unsigned r) {
            switch (r) {
                case X86_REG_RBX: case X86_REG_EBX: case X86_REG_BX:
                case X86_REG_BL:  case X86_REG_BH:
                case X86_REG_RBP: case X86_REG_EBP: case X86_REG_BP: case X86_REG_BPL:
                case X86_REG_RSI: case X86_REG_ESI: case X86_REG_SI: case X86_REG_SIL:
                case X86_REG_RDI: case X86_REG_EDI: case X86_REG_DI: case X86_REG_DIL:
                case X86_REG_R12: case X86_REG_R12D: case X86_REG_R12W: case X86_REG_R12B:
                case X86_REG_R13: case X86_REG_R13D: case X86_REG_R13W: case X86_REG_R13B:
                case X86_REG_R14: case X86_REG_R14D: case X86_REG_R14W: case X86_REG_R14B:
                case X86_REG_R15: case X86_REG_R15D: case X86_REG_R15W: case X86_REG_R15B:
                    return true;
                default: return false;
            }
        };
        // First pass: widest RAX-family write seen (original logic).
        for (auto& [_addr, ins] : insnAt) {
            const cs_x86& x = ins->detail->x86;
            if (x.op_count < 1) continue;
            if (x.operands[0].type != X86_OP_REG) continue;
            int w = raxWriteWidth(x.operands[0].reg);
            if (w == 0) continue;
            if (w > returnWidth) returnWidth = w;
        }
        // Second pass: look for `MOV AL/EAX/RAX, <NV-GP>` or `MOVZX/
        // MOVSX EAX, <NV-GP-byte/word>`. These are the canonical
        // "return the flag stored in r14b" patterns. If found, OVERRIDE
        // returnWidth to the source NV-reg's natural width (1 for
        // r14b/r15b/etc., 4 for r14d). The wider RAX writes elsewhere
        // are typically inline cookie loads or callee return-slots —
        // not the function's own return value.
        for (auto& [_addr, ins] : insnAt) {
            const cs_x86& x = ins->detail->x86;
            if (x.op_count != 2) continue;
            if (x.operands[0].type != X86_OP_REG
                || x.operands[1].type != X86_OP_REG) continue;
            if (raxWriteWidth(x.operands[0].reg) == 0) continue;
            if (!isNvGp(x.operands[1].reg)) continue;
            if (ins->id != X86_INS_MOV && ins->id != X86_INS_MOVZX
                && ins->id != X86_INS_MOVSX) continue;
            // The source NV-reg's natural byte width determines the
            // return type: MOV AL, R15B → 1; MOVZX EAX, R15W → 2;
            // MOV EAX, R15D → 4.
            unsigned srcReg = x.operands[1].reg;
            int srcW =
                  (srcReg == X86_REG_BL  || srcReg == X86_REG_BH
                || srcReg == X86_REG_BPL || srcReg == X86_REG_SIL
                || srcReg == X86_REG_DIL
                || srcReg == X86_REG_R12B || srcReg == X86_REG_R13B
                || srcReg == X86_REG_R14B || srcReg == X86_REG_R15B) ? 1
              : (srcReg == X86_REG_BX  || srcReg == X86_REG_BP
                || srcReg == X86_REG_SI || srcReg == X86_REG_DI
                || srcReg == X86_REG_R12W || srcReg == X86_REG_R13W
                || srcReg == X86_REG_R14W || srcReg == X86_REG_R15W) ? 2
              : (srcReg == X86_REG_EBX || srcReg == X86_REG_EBP
                || srcReg == X86_REG_ESI || srcReg == X86_REG_EDI
                || srcReg == X86_REG_R12D || srcReg == X86_REG_R13D
                || srcReg == X86_REG_R14D || srcReg == X86_REG_R15D) ? 4
              : 8;
            // Track only the FIRST seen — typical functions have one
            // epilog pattern.
            if (returnSeedReg == 0) {
                returnSeedReg = srcReg;
                returnWidth = srcW;
            }
        }
    }
    // Return kind from the path-aware summary (CalleeArity): what rax / xmm0 hold at the RETs,
    // with call results typed by their callees. "Some instruction anywhere writes rax" (above)
    // calls a function that only uses rax as a scratch register non-void.
    bool returnsFloat = false;
    if (clean) {
        rmarity::Summary self = rmarity::Analyze(arImg, fnEntryVA);
        if (self.ok && !self.partial) {
            if (self.ret == 0) { returnWidth = 0; returnSeedReg = 0; }
            else if (self.ret == 1 && returnWidth == 0) returnWidth = 8;
            else if (self.ret == 2) { returnWidth = 0; returnSeedReg = 0; returnsFloat = true; }
        }
    }
    // ---- Stack-arg detection (Win64 args 5+) ----
    //
    // Win64 ABI: args 1-4 in RCX/RDX/R8/R9, args 5+ on the stack at
    //   [callsite_rsp + 0x28 + (N-5)*8]    (after the return addr +
    //   home slots, where N is the 1-based arg index).
    // Inside the callee, after prolog pushes + `sub rsp, imm`, those
    // same slots are at [rsp + frame_size + 0x28 + (N-5)*8].
    //
    // We compute frame_size by walking the prolog: each `push reg` adds
    // 8; each `sub rsp, imm` adds imm. We also account for the SCRATCH
    // ALIAS prolog form (`mov rax, rsp` + stores via rax) — in that
    // case the entry-rsp accesses through rax-alias are at the SAME
    // logical offset (no frame_size offset since rax is captured before
    // sub rsp).
    //
    // Then we walk every instruction; any `[rsp + N]` with N matching
    // a stack-arg slot is marked as that arg's index. Any `[<alias>
    // + M]` where the alias captured rsp BEFORE the sub-rsp uses M
    // directly — alias accesses preserve the entry-rsp frame.
    uint64_t frameSize = 0;
    std::set<unsigned> entryAliases;     // rsp aliases captured BEFORE sub-rsp
    {
        // Walk insnAt in address order. Track running frame offset and
        // the set of regs that captured rsp BEFORE any sub-rsp.
        bool sawSubRsp = false;
        int scanned = 0;
        for (auto& [addr, ins] : insnAt) {
            if (++scanned > 24) break;
            if (!ins || !ins->detail) continue;
            const cs_x86& x = ins->detail->x86;
            // mov <reg>, rsp before sub-rsp → entry alias
            if (!sawSubRsp && ins->id == X86_INS_MOV && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[1].type == X86_OP_REG
                && x.operands[1].reg == X86_REG_RSP) {
                entryAliases.insert(x.operands[0].reg);
                continue;
            }
            if (ins->id == X86_INS_PUSH && x.op_count == 1
                && x.operands[0].type == X86_OP_REG) {
                frameSize += 8;
                continue;
            }
            if (ins->id == X86_INS_SUB && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[0].reg == X86_REG_RSP
                && x.operands[1].type == X86_OP_IMM) {
                frameSize += (uint64_t) x.operands[1].imm;
                sawSubRsp = true;
                continue;
            }
            // Stop scanning past prolog when we see a non-prolog insn
            // AFTER sub-rsp.
            if (sawSubRsp) break;
        }
    }
    // Detect which stack-args are referenced. argSlotUsed[k] = true if
    // arg index (5+k) is read/written somewhere.
    std::vector<bool> argSlotUsed(16, false);   // p5..p20
    auto entrySlotFor = [&](const cs_x86_op& op) -> int {
        // Returns 0-based slot index (0 = p5) for this mem op, or -1.
        if (op.type != X86_OP_MEM) return -1;
        if (op.mem.index != X86_REG_INVALID) return -1;
        if (op.mem.segment != X86_REG_INVALID) return -1;
        uint64_t entryOff = 0;
        if (op.mem.base == X86_REG_RSP) {
            // [rsp + N] inside body: entry offset = N - frame_size.
            if ((uint64_t) op.mem.disp < frameSize) return -1;
            entryOff = (uint64_t) op.mem.disp - frameSize;
        } else if (entryAliases.count(op.mem.base)) {
            // [<alias> + N]: alias captured rsp at entry → entry offset = N.
            if (op.mem.disp < 0) return -1;
            entryOff = (uint64_t) op.mem.disp;
        } else {
            return -1;
        }
        // Stack-arg slot base: 0x28 (8 ret addr + 32 home slots).
        if (entryOff < 0x28) return -1;
        uint64_t rel = entryOff - 0x28;
        if (rel % 8 != 0) return -1;
        int idx = (int) (rel / 8);
        if (idx >= (int) argSlotUsed.size()) return -1;
        return idx;
    };
    for (auto& [addr, ins] : insnAt) {
        if (!ins || !ins->detail) continue;
        const cs_x86& x = ins->detail->x86;
        for (uint8_t i = 0; i < x.op_count; i++) {
            int k = entrySlotFor(x.operands[i]);
            if (k >= 0) argSlotUsed[k] = true;
        }
    }
    // Build a rename map: entry-offset (post-frame) → "p<N>" name. The
    // post-pass uses this to rewrite `local_<HEX>` and the `[<alias>
    // + N]` lifts.
    // Key = the displayed (rsp + N)-equivalent offset in the BODY (so
    // local_<HEX> matches this naturally).
    std::map<uint64_t, std::string> stackArgName;
    for (int k = 0; k < (int) argSlotUsed.size(); k++) {
        if (!argSlotUsed[k]) continue;
        uint64_t bodyOff = frameSize + 0x28 + (uint64_t) k * 8;
        stackArgName[bodyOff] = std::string("p") + std::to_string(5 + k);
    }

    // Render the inferred signature.
    std::string signatureLine;
    {
        const char* paramNames[4] = { "rcx", "rdx", "r8", "r9" };
        std::vector<std::string> params;
        for (int i = 0; i < 4; i++) {
            // A slot the body never reads, present only because the Win64
            // positional ABI forbids gaps, is labelled as such. It IS an
            // argument the caller must pass, but claiming the body uses it
            // would be an unearned assertion -- and if arg1 is a float in
            // xmm0 the integer slot is genuinely unused.
            if (paramUsed[i]) params.push_back(std::string("p") + std::to_string(i+1)
                                               + " /* " + paramNames[i]
                                               + (paramAbiFilled[i] ? ", unread: ABI slot" : "")
                                               + " */");
        }
        // Stack-args (Win64 arg 5+) — emit CONTIGUOUS slots up to the
        // highest used index. Slots that aren't read by the body still
        // belong to the caller's stack frame; emitting them as
        // `undefined p<N>` makes the indexing unambiguous and avoids
        // the "p5, p12, p18" gap-list that implies false arity
        // (complaint #28). If no stack-args are used at all, emit
        // nothing for slots 5+.
        int maxUsed = -1;
        for (int k = (int) argSlotUsed.size() - 1; k >= 0; k--) {
            if (argSlotUsed[k]) { maxUsed = k; break; }
        }
        // Positional arity from this function's own code (CalleeArity): register slots up to the
        // highest one any path reads before writing, including slots passed straight through to a
        // callee. The body scan above misses pass-through and leaves gaps (`p1, p2, p5`).
        if (clean) {
            rmarity::Summary self = rmarity::Analyze(arImg, fnEntryVA);
            if (self.ok) {
                int nreg = std::min(self.nargs, 4);
                for (int i = 0; i < 4; i++) if (paramUsed[i] && i + 1 > nreg && !paramAbiFilled[i]) nreg = i + 1;
                maxUsed = self.nargs > 4 ? self.nargs - 5 : -1;     // stack args: the path-aware count, not the body scan
                if (maxUsed >= 0) nreg = 4;
                params.clear();
                for (int i = 0; i < nreg; i++)
                    params.push_back(std::string("p") + std::to_string(i + 1) + " /* " + paramNames[i]
                                     + (paramUsed[i] ? "" : ", unread") + " */");
            }
        }
        for (int k = 0; k <= maxUsed; k++) {
            char b[64];
            if (k >= (int) argSlotUsed.size()) { std::snprintf(b, sizeof(b), "p%d /* stack +0x%llX */", 5 + k, (unsigned long long)(0x28 + k * 8)); params.push_back(b); continue; }
            if (argSlotUsed[k]) {
                std::snprintf(b, sizeof(b),
                              "p%d /* stack +0x%llX */",
                              5 + k,
                              (unsigned long long)(0x28 + k * 8));
            } else {
                std::snprintf(b, sizeof(b),
                              "undefined p%d /* stack +0x%llX, unread */",
                              5 + k,
                              (unsigned long long)(0x28 + k * 8));
            }
            params.push_back(b);
        }
        signatureLine = "fn_" + std::string(8, '?');
        char buf[40];
        snprintf(buf, sizeof(buf), "fn_%08llX",
                 (unsigned long long)(imageBase + rva));
        const char* retType = returnsFloat ? "float" : "void";
        switch (returnWidth) {
            case 1: retType = "uint8_t";  break;
            case 2: retType = "uint16_t"; break;
            case 4: retType = "int32_t";  break;
            case 8: retType = "int64_t";  break;
        }
        signatureLine = std::string(retType) + " " + buf + "(";
        for (size_t i = 0; i < params.size(); i++) {
            if (i) signatureLine += ", ";
            signatureLine += params[i];
        }
        signatureLine += ")";
        // Complaint #27: when the function's return value comes from an
        // NV-reg stashed across the body (`mov al, r15b` at the epilog),
        // surface the source register in the signature so the reader can
        // grep the body for the corresponding write. The per-web naming
        // renames r15b to some bVarN, but knowing the underlying NV-reg
        // is the searchable handle.
        if (returnSeedReg != 0) {
            const char* nm = cs_reg_name(handle, (x86_reg) returnSeedReg);
            if (nm) {
                signatureLine += std::string("  // return ") + nm;
            }
        }

        // Issue 9: cache the parameter names for this function so
        // that future calls to other functions that CALL this one
        // can annotate the arguments with the callee's param names.
        {
            std::vector<std::string> cleanNames;
            for (auto& p : params) {
                // Entries look like "p1 /* rcx */" or "undefined p7 ...".
                // Extract just the p<N> token.
                std::string tok;
                for (size_t k = 0; k < p.size(); k++) {
                    if (p[k] == 'p' && k + 1 < p.size()
                        && std::isdigit((unsigned char) p[k+1])) {
                        size_t e = k + 1;
                        while (e < p.size() && std::isdigit((unsigned char) p[e])) e++;
                        tok = p.substr(k, e - k);
                        break;
                    }
                }
                if (!tok.empty()) cleanNames.push_back(tok);
                else cleanNames.push_back("?");
            }
            if (!cleanNames.empty()) {
                std::lock_guard<std::mutex> lk(g_sigCacheMu);
                g_sigCache[imageBase + rva] = std::move(cleanNames);
            }
        }
    }

    // ---- Pre-resolve RIP-relative data targets via the bridge ----
    // Walk every instruction whose memory operand is RIP-relative and
    // pre-fetch the symbol name at the absolute target. This turns
    // `cmp byte ptr [rip + 0x4a14fac], bl` into the much more readable
    // `cmp byte ptr [g_engineCommandPending], bl` (or whatever).
    //
    // Project-first: if the user pointed REVERSEME_PROJECT (or called
    // SetProjectPath) at a .proj, we look up the data label there before
    // touching the bridge. Loop runs whenever ANY source is available.
    const ProjectSymbols* proj = GetProjectFor(moduleName);
    std::map<uint64_t, std::string> ripDataNames;
    if (!noBridge || proj) for (auto& [addr, ins] : insnAt) {
        const cs_x86& x = ins->detail->x86;
        for (uint8_t i = 0; i < x.op_count; i++) {
            uint64_t tgt = RipRelativeTarget(*ins, x.operands[i]);
            if (tgt == 0) continue;
            if (ripDataNames.count(tgt)) continue;
            if (ripDataNames.size() >= 128) break;
            // 1) Project lookup (free, no I/O after first load).
            if (proj && tgt >= imageBase) {
                uint32_t targetRva = (uint32_t)(tgt - imageBase);
                auto pi = proj->dataLabels.find(targetRva);
                if (pi != proj->dataLabels.end()) {
                    ripDataNames[tgt] = pi->second;
                    continue;
                }
            }
            // 2) Bridge fallback (skipped under --no-bridge).
            if (noBridge) continue;
            char hex[32]; snprintf(hex, sizeof(hex), "0x%llX", (unsigned long long)tgt);
            std::string resp;
            if (!BridgeQuery("SYMAT " + moduleName + " " + hex, resp)) continue;
            // SYMAT response format: "<addr> -> <name>" or "<addr> -> (none)".
            // Pull the post-arrow token, validate it's an identifier-shape.
            size_t p = 0;
            while (p < resp.size()) {
                size_t lf = resp.find('\n', p);
                std::string line = resp.substr(p, (lf == std::string::npos ? resp.size() : lf) - p);
                p = (lf == std::string::npos) ? resp.size() : (lf + 1);
                while (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty() || line.front() == '/') continue;
                size_t arrow = line.find("->");
                if (arrow == std::string::npos) continue;
                std::string name = line.substr(arrow + 2);
                while (!name.empty() && name.front() == ' ') name.erase(0, 1);
                while (!name.empty() && (name.back() == ' ' || name.back() == '\r')) name.pop_back();
                if (name.empty() || name == "(none)") break;
                // Reject non-identifier-shaped tokens.
                bool ok = (name[0] == '_' || (name[0] >= 'A' && name[0] <= 'Z')
                                          || (name[0] >= 'a' && name[0] <= 'z'));
                for (char c : name) {
                    if (!(c == '_' || (c >= '0' && c <= '9')
                          || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
                        ok = false; break;
                    }
                }
                if (ok) ripDataNames[tgt] = name;
                break;
            }
        }
    }

    // ---- Pre-populate ripDataNames with native vtable hits ----
    //
    // Native, no-bridge scan via NativeAnalyze::FindVtables. Any LEA
    // whose RIP-relative target lands on a vtable (a run of ≥3 valid
    // .text pointers in .rdata) renders as `lVarX = vtbl_<rva>;` —
    // immediately telling the reader "this is a virtual-call setup".
    // Bookkeeping cap so a 1000-vtable binary doesn't bloat ripDataNames
    // when most aren't referenced here anyway.
    {
        // Cached + dbghelp-serialised (see GetCachedVtables). Calling
        // FindVtables directly here races dbghelp across decompile workers and
        // access-violates — that was the `decompilegrep --jobs N` crash.
        const std::vector<NativeAnalyze::VtableHit>& vts =
            GetCachedVtables(diskPath, 3);
        int added = 0;
        for (auto& v : vts) {
            if (added++ > 4096) break;
            uint64_t va = imageBase + v.rva;
            if (ripDataNames.count(va)) continue;   // bridge already named it
            char buf[40];
            if (!v.typeName.empty()) {
                std::snprintf(buf, sizeof(buf), "%s::vtbl",
                              v.typeName.c_str());
            } else {
                std::snprintf(buf, sizeof(buf), "vtbl_%X", v.rva);
            }
            ripDataNames[va] = buf;
        }
    }

    // ---- Pre-resolve direct-CALL targets ----
    // Project lookup first (free, in-memory), then bridge (skipped when
    // --no-bridge or when project already named it).
    // A direct CALL rel32 is always "resolved" — the target address is
    // known from the instruction encoding. Having a symbolic name (from
    // the project or the bridge) is a bonus, tracked separately as
    // `named` for the output header.
    std::map<uint32_t, std::string> nameCache;
    int resolved = 0, named = 0;
    for (auto& [addr, ins] : insnAt) {
        if (ins->id != X86_INS_CALL) continue;
        const cs_x86& x = ins->detail->x86;
        if (x.op_count == 0 || x.operands[0].type != X86_OP_IMM) continue;
        uint64_t tgt = (uint64_t)x.operands[0].imm;
        if (tgt < imageBase) continue;
        uint32_t tgtRva = (uint32_t)(tgt - imageBase);
        // The target address IS computed from rel32 — count as resolved
        // regardless of whether we find a symbolic name below.
        resolved++;
        if (nameCache.count(tgtRva)) continue;
        if (nameCache.size() >= 256) continue;
        if (proj) {
            auto pi = proj->funcLabels.find(tgtRva);
            if (pi != proj->funcLabels.end()) {
                nameCache[tgtRva] = pi->second;
                named++;
                continue;
            }
        }
        if (noBridge) continue;
        char hex[32]; snprintf(hex, sizeof(hex), "0x%llX", (unsigned long long)tgt);
        std::string resp;
        if (!BridgeQuery("ENTRY " + moduleName + " " + hex, resp)) {
            continue;
        }
        std::string nm;
        size_t p = 0;
        while (p < resp.size()) {
            size_t lf = resp.find('\n', p);
            std::string line = resp.substr(p, (lf == std::string::npos ? resp.size() : lf) - p);
            p = (lf == std::string::npos) ? resp.size() : (lf + 1);
            size_t colon = line.find(':');
            if (colon == std::string::npos) continue;
            std::string key = line.substr(0, colon);
            std::string val = line.substr(colon + 1);
            // Trim leading `//` + whitespace AND trailing whitespace on the
            // key. The bridge formats lines as `// Function : FUN_X` with
            // a leading `// ` and a SPACE between the key and the colon —
            // the trailing-space trim was missing, so `key` was "Function "
            // (with a trailing space) and `key == "Function"` never matched.
            while (!key.empty() && (key[0]==' '||key[0]=='/'||key[0]=='\t')) key.erase(0,1);
            while (!key.empty() && (key.back()==' '||key.back()=='\t')) key.pop_back();
            while (!val.empty() && (val.back()==' '||val.back()=='\r')) val.pop_back();
            while (!val.empty() && val.front()==' ') val.erase(0,1);
            if (key == "Function" || key == "Name") {
                size_t ws = val.find_first_of(" \t");
                nm = (ws == std::string::npos) ? val : val.substr(0, ws);
                break;
            }
        }
        if (!nm.empty()) { nameCache[tgtRva] = nm; named++; }
    }

    // ---- IAT import resolution (system / CRT functions) ----
    //
    // Imported functions (EnterCriticalSection, memcpy/memset when they
    // come from a CRT/api-ms DLL, malloc/free, …) are reached one of two
    // ways:
    //   (a) DIRECT  `call rel32` → a 6-byte `jmp [rip+disp]` thunk in
    //       .text whose disp lands on the IAT slot. The compiler emits one
    //       such thunk per import and calls it directly. Without resolution
    //       these render as `sub_<thunkVA>(...)`.
    //   (b) INDIRECT `call qword ptr [rip+disp]` straight through the IAT
    //       slot (no thunk). These render as `(*g_<slotVA>)(...)`.
    //
    // We build (1) an IAT-slot-VA → name map by walking the import table,
    // and (2) a thunk-VA → name map by scanning .text for `FF 25` jump
    // thunks that target a known IAT slot. Then:
    //   * thunk targets get a real name in nameCache (fixes the direct
    //     `call thunk` case → `memcpy(...)`),
    //   * IAT slot VAs get a real name in ripDataNames (fixes the indirect
    //     `call [rip+IAT]` case; the CALL lifter special-cases a bare
    //     imported name so it renders `EnterCriticalSection(...)` rather
    //     than `(*EnterCriticalSection)(...)`).
    // All from the on-disk PE — no bridge, no project required.
    std::map<uint64_t, std::string> iatNames;    // IAT slot VA → import name
    {
        auto* dd = pe.dataDirs();
        if (dd && pe.numDataDirs() > IMAGE_DIRECTORY_ENTRY_IMPORT) {
            auto& idir = dd[IMAGE_DIRECTORY_ENTRY_IMPORT];
            if (idir.VirtualAddress != 0 && idir.Size != 0) {
                auto readCStr = [&](uint32_t r) -> std::string {
                    std::string s;
                    for (uint32_t i = 0; i < 256; i++) {
                        uint8_t c = 0;
                        if (!PeEditor::ReadAtRva(pe, r + i, &c, 1)) break;
                        if (!c) break;
                        s.push_back((char) c);
                    }
                    return s;
                };
                for (uint32_t di = 0;; di++) {
                    IMAGE_IMPORT_DESCRIPTOR imp{};
                    if (!PeEditor::ReadAtRva(pe, idir.VirtualAddress + di * sizeof(imp),
                                              &imp, sizeof(imp))) break;
                    if (imp.Name == 0 && imp.FirstThunk == 0) break;
                    uint32_t intRva = imp.OriginalFirstThunk ? imp.OriginalFirstThunk
                                                             : imp.FirstThunk;
                    uint32_t iatRva = imp.FirstThunk;
                    if (intRva == 0 || iatRva == 0) continue;
                    // DLL name stem, for naming BY-ORDINAL imports. HNL/SNL export by
                    // ordinal only, so an ordinal import (e.g. WS2_32 #14 = sendto) has
                    // no name string at all — skipping it left the call site as a raw
                    // `g_142xxxxx` global, ungreppable. A synthetic `<stem>_ord<N>` name
                    // is a valid identifier the CALL lifter renders like any other import.
                    std::string stem;
                    if (imp.Name) { stem = readCStr(imp.Name);
                        size_t dot = stem.find_last_of('.'); if (dot != std::string::npos) stem.erase(dot);
                        for (auto& ch : stem) if (!isalnum((unsigned char)ch)) ch = '_'; }
                    if (stem.empty()) stem = "imp";
                    for (uint32_t i = 0; i < 4096; i++) {
                        if (pe.is64) {
                            uint64_t thunk = 0;
                            if (!PeEditor::ReadAtRva(pe, intRva + i * 8, &thunk, 8)) break;
                            if (thunk == 0) break;
                            if (thunk & 0x8000000000000000ULL) {          // by-ordinal
                                iatNames[imageBase + iatRva + i * 8] = stem + "_ord" + std::to_string((unsigned)(thunk & 0xFFFF));
                                continue;
                            }
                            uint16_t hint = 0;
                            PeEditor::ReadAtRva(pe, (uint32_t)thunk, &hint, 2);
                            std::string nm = readCStr((uint32_t)thunk + 2);
                            if (!nm.empty())
                                iatNames[imageBase + iatRva + i * 8] = nm;
                        } else {
                            uint32_t thunk = 0;
                            if (!PeEditor::ReadAtRva(pe, intRva + i * 4, &thunk, 4)) break;
                            if (thunk == 0) break;
                            if (thunk & 0x80000000) {                     // by-ordinal
                                iatNames[imageBase + iatRva + i * 4] = stem + "_ord" + std::to_string((unsigned)(thunk & 0xFFFF));
                                continue;
                            }
                            std::string nm = readCStr(thunk + 2);
                            if (!nm.empty())
                                iatNames[imageBase + iatRva + i * 4] = nm;
                        }
                    }
                }
            }
        }
    }
    // Scan .text for `FF 25 <disp32>` jump thunks landing on a known IAT
    // slot; map the thunk's own VA → the import name. Bounded single linear
    // pass over .text (cheap even on large DLLs).
    if (pe.is64 && !iatNames.empty()) {
        auto* textSec = PeEditor::FindSectionByName(pe, ".text");
        if (textSec) {
            uint32_t base = textSec->VirtualAddress;
            uint32_t size = textSec->Misc.VirtualSize;
            std::vector<uint8_t> buf(size);
            bool ok = true;
            for (uint32_t i = 0; i < size; i++) {
                if (!PeEditor::ReadAtRva(pe, base + i, &buf[i], 1)) { size = i; ok = (i > 6); break; }
            }
            if (ok) {
                for (uint32_t off = 0; off + 6 <= size; off++) {
                    if (buf[off] != 0xFF || buf[off + 1] != 0x25) continue;
                    int32_t disp = 0;
                    std::memcpy(&disp, &buf[off + 2], 4);
                    uint64_t thunkVA = imageBase + base + off;
                    uint64_t slotVA  = thunkVA + 6 + (int64_t)disp;
                    auto it = iatNames.find(slotVA);
                    if (it == iatNames.end()) continue;
                    uint32_t thunkRva = base + off;
                    // Direct `call thunk` resolution: a thunk that already
                    // has a project/bridge name is left alone.
                    auto nc = nameCache.find(thunkRva);
                    if (nc == nameCache.end()) {
                        nameCache[thunkRva] = it->second;
                        named++;
                    }
                }
            }
        }
    }
    // Indirect `call [rip+IAT]` resolution: name the IAT slot itself so
    // FormatMemOp renders the import name. Overrides any synthetic g_<VA>
    // the string/data fallback may have assigned, but never a real
    // project/bridge symbol (those won't be a bare g_<hex>).
    for (auto& [slotVA, nm] : iatNames) {
        auto it = ripDataNames.find(slotVA);
        if (it == ripDataNames.end() || it->second.empty()
            || (it->second.size() > 2 && it->second[0] == 'g' && it->second[1] == '_'))
            ripDataNames[slotVA] = nm;
    }

    // ---- Statically-linked CRT recognition ----
    //
    // memcpy/memset/memmove (and friends) are frequently statically linked
    // — no import, just a local leaf function. Two name sources, applied to
    // UNNAMED direct-call targets only (project/bridge/import names win):
    //
    //   (1) FLIRT-style sig DB (REVERSEME_SIGS): the same high-precision
    //       exact + masked tiers that `explain`/`digest` use. Wires the
    //       existing signature pipeline into `func`/decompile-native, which
    //       previously ignored it entirely.
    //   (2) Direct idiom recognition for the canonical MSVC memset / memcpy
    //       / memmove leaf bodies (`rep stosb`/`rep movsb`, the SSE fill /
    //       copy loops). Works with no sig DB at all — covers the common
    //       case where these three show up as bare `sub_<addr>` leaves.
    {
        // (1) REVERSEME_SIGS — load exact + masked tiers, name unnamed
        //     direct-call targets. Mirrors LoadSigNamesForModule's guards
        //     (unique name per hash; masked tier requires size match).
        const char* sigsEnv = std::getenv("REVERSEME_SIGS");
        size_t sn = sigsEnv ? std::strlen(sigsEnv) : 0;
        if (sn != 0 && sn < 1024) {
            std::string sigsPath(sigsEnv, sn);
            struct SigVal { std::string name; uint32_t size; };
            std::map<uint64_t, std::vector<SigVal>> exactMap, maskedMap;
            auto addSig = [](std::map<uint64_t, std::vector<SigVal>>& m, uint64_t hh,
                             const std::string& nm, uint32_t sz) {
                if (!hh) return; auto& v = m[hh];
                for (auto& s : v) if (s.name == nm) return;
                v.push_back({nm, sz});
            };
            std::ifstream sf(sigsPath);
            if (sf) {
                std::string ln;
                while (std::getline(sf, ln)) {
                    if (!ln.empty() && ln.back() == '\r') ln.pop_back();
                    if (ln.empty() || ln[0] == '#') continue;
                    std::vector<std::string> col; size_t cp = 0;
                    while (true) {
                        auto t = ln.find('\t', cp);
                        col.push_back(ln.substr(cp, (t == std::string::npos ? ln.size() : t) - cp));
                        if (t == std::string::npos) break; cp = t + 1;
                    }
                    if (col.size() >= 5) {
                        uint32_t sz = (uint32_t)std::strtoul(col[3].c_str(), nullptr, 10);
                        addSig(exactMap,  std::strtoull(col[0].c_str(), nullptr, 16), col[4], sz);
                        addSig(maskedMap, std::strtoull(col[1].c_str(), nullptr, 16), col[4], sz);
                    } else if (col.size() == 4) {
                        addSig(exactMap, std::strtoull(col[0].c_str(), nullptr, 16), col[3],
                               (uint32_t)std::strtoul(col[2].c_str(), nullptr, 10));
                    }
                }
                // Same treatment as the vtable scan: a whole-binary pass that is invariant per
                // PE must not be re-run (and possibly run concurrently) once per decompiled
                // function. Cached + serialised behind one mutex.
                {
                    const std::vector<NativeAnalyze::FnHashEntry>& hashes = GetCachedFnHashes(diskPath);
                    for (auto& e : hashes) {
                        if (e.size < 16) continue;
                        if (nameCache.count(e.beginRva)) continue;   // already named
                        if (e.hash) {
                            auto it = exactMap.find(e.hash);
                            if (it != exactMap.end() && it->second.size() == 1) {
                                nameCache[e.beginRva] = it->second[0].name; named++; continue;
                            }
                        }
                        if (e.maskedHash && e.size >= 24) {
                            auto it = maskedMap.find(e.maskedHash);
                            if (it != maskedMap.end() && it->second.size() == 1
                                && it->second[0].size == e.size) {
                                nameCache[e.beginRva] = it->second[0].name; named++;
                            }
                        }
                    }
                }
            }
        }

        // (2) Direct idiom recognition for statically-linked memset / memcpy.
        //     Only fires on a GENUINE tiny CRT leaf stub — not any function
        //     that happens to contain an inlined `rep` fill/copy. Guards:
        //       * function span (next .pdata start − begin) must be small
        //         (<= 0x60); the canonical rep-based CRT stubs are ~16-48 B,
        //         while real game functions with inlined fills run 150 B+.
        //       * the defining `rep stos`/`rep movs` must appear early AND a
        //         `ret` must follow it within ~16 bytes (the stub does almost
        //         nothing but the string op).
        //       * exactly one of stos/movs may appear (so a copy-then-clear
        //         helper isn't mislabeled).
        //     This deliberately under-claims (memmove, the big SSE variants,
        //     and any non-trivial stub stay `sub_`) to never emit a wrong
        //     name — a false `memcpy` label is worse than an unnamed leaf.
        auto crtIdiom = [&](uint32_t fnRva) -> const char* {
            // Span via next .pdata function start (cached set is sorted).
            uint64_t fnVA = imageBase + fnRva;
            auto nx = pdataFnStarts.upper_bound(fnVA);
            uint64_t span = (nx != pdataFnStarts.end()) ? (*nx - fnVA) : 0x80;
            if (span == 0 || span > 0x60) return nullptr;   // too big to be a rep stub
            uint32_t want = (uint32_t)std::min<uint64_t>(span, 0x60);
            uint8_t b[0x60] = {};
            uint32_t got = 0;
            for (; got < want; got++)
                if (!PeEditor::ReadAtRva(pe, fnRva + got, &b[got], 1)) break;
            if (got < 8) return nullptr;
            //   F3 AA            rep stosb
            //   F3 48 AB / F3 AB rep stos[q|d]
            //   F3 A4            rep movsb
            //   F3 48 A5 / F3 A5 rep movs[q|d]
            int stosAt = -1, movsAt = -1, repLen = 0;
            for (uint32_t i = 0; i + 1 < got; i++) {
                if (b[i] != 0xF3) continue;
                uint8_t n1 = b[i + 1];
                uint8_t n2 = (i + 2 < got) ? b[i + 2] : 0;
                if (n1 == 0xAA)                                  { stosAt = i; repLen = 2; }
                else if (n1 == 0xAB)                             { stosAt = i; repLen = 2; }
                else if ((n1 == 0x48 || n1 == 0x66) && n2 == 0xAB) { stosAt = i; repLen = 3; }
                else if (n1 == 0xA4)                             { movsAt = i; repLen = 2; }
                else if (n1 == 0xA5)                             { movsAt = i; repLen = 2; }
                else if ((n1 == 0x48 || n1 == 0x66) && n2 == 0xA5) { movsAt = i; repLen = 3; }
            }
            // Exactly one kind of rep string op.
            if ((stosAt >= 0) == (movsAt >= 0)) return nullptr;
            int repAt = (stosAt >= 0) ? stosAt : movsAt;
            // A `ret` (C3) must follow the rep op within ~16 bytes — the stub
            // does little else. Anything longer is a real function.
            bool retSoon = false;
            for (uint32_t i = (uint32_t)(repAt + repLen);
                 i < got && i <= (uint32_t)(repAt + repLen + 16); i++)
                if (b[i] == 0xC3) { retSoon = true; break; }
            if (!retSoon) return nullptr;
            return (stosAt >= 0) ? "memset" : "memcpy";
        };
        // Collect this function's direct-call targets and test each once.
        std::set<uint32_t> calleeRvas;
        for (auto& [addr, ins] : insnAt) {
            if (ins->id != X86_INS_CALL) continue;
            const cs_x86& x = ins->detail->x86;
            if (x.op_count == 0 || x.operands[0].type != X86_OP_IMM) continue;
            uint64_t tv = (uint64_t)x.operands[0].imm;
            if (tv < imageBase) continue;
            calleeRvas.insert((uint32_t)(tv - imageBase));
        }
        for (uint32_t cr : calleeRvas) {
            if (nameCache.count(cr)) continue;             // already named
            const char* idiom = crtIdiom(cr);
            if (idiom) { nameCache[cr] = idiom; named++; }
        }
    }

    // ---- Noreturn callee detection (Ghidra-gap T1.4) ----
    //
    // CRT / SEH / failfast helpers that don't return — calls to these
    // mean "execution stops here." Without this, the CFG keeps tracing
    // fallthrough past `call __report_gsfailure` into adjacent code
    // (padding, the next function's prologue, etc.), producing phantom
    // BBs and dead `goto bb_X` lines. Match by FULL name OR a trailing
    // suffix (Ghidra/PDB often prefix with `__imp_` or namespace it).
    static const std::set<std::string> kNoreturnNames = {
        "__report_gsfailure", "_CxxThrowException",
        "abort", "_abort", "terminate", "_terminate",
        "__fastfail", "RaiseFailFastException",
        "exit", "_exit", "ExitProcess", "ExitThread", "TerminateProcess",
        "_invoke_watson",
        "_invalid_parameter_noinfo_noreturn",
        "_invalid_parameter_noinfo",
        "_Xinvalid_argument", "_Xlength_error", "_Xout_of_range",
        "_Xoverflow_error", "_Xruntime_error", "_Xbad_alloc",
        "_Xbad_function_call",
        "longjmp", "_longjmp",
        "FailFast", "DbgRaiseAssertionFailure",
        "__report_rangecheckfailure",
        "_purecall", "__purecall",
        "throw_exception", "throw_bad_alloc",
    };
    std::set<uint64_t> noreturnTargets;
    for (auto& [rva, nm] : nameCache) {
        // Tail-match: "std::abort" or "ns::terminate" both qualify when
        // the suffix after the last :: is in the noreturn set.
        size_t cc = nm.rfind("::");
        std::string tail = (cc != std::string::npos) ? nm.substr(cc + 2) : nm;
        if (kNoreturnNames.count(tail) || kNoreturnNames.count(nm)) {
            noreturnTargets.insert(imageBase + rva);
        }
    }

    // ---- Native cross-function context fallback ----
    //
    // For every RIP-relative reference and direct CALL that the bridge
    // failed to name, do native byte-level resolution against the PE:
    //
    //   (1) RIP-rel disp32 → string literal: read up to 256 bytes at the
    //       target. If it's ASCII (≥4 printable terminated by null) OR
    //       UTF-16 LE (≥4 wchars terminated by L'\0'), inline as a
    //       short C-string literal (truncated for length).
    //
    //   (2) CALL target → callee hint: open the callee, walk its first
    //       ~512 bytes looking for LEA r64, [rip+disp32] whose target
    //       RVA is an ASCII string. Use the FIRST distinctive string
    //       (length ≥ 4, not a common token) as a one-line callee hint.
    //       Appended as `/* refs "string" */` comment on the call site.
    //
    // Both passes use ONLY PeEditor::ReadAtRva — no Ghidra round-trip.
    // Bridge resolution above is preferred when available because it
    // gives real symbol names; this fills the gap for fully-stripped
    // binaries.
    std::map<uint32_t, std::string> callHints;   // callee RVA → distinctive string hint
    // Pass (1) below is what turns a bare `rip + 0xNNN` into the string literal
    // or `g_<VA>` the reader needs, and it was gated on `withContext`. But `func`
    // calls Decompile with withContext=false, so the CLEANED pseudo-C -- the
    // default output everyone reads -- printed `*(u32*)(rip + 0xC0B240)` and
    // `(rip + 0x309AD45)` while `--raw` resolved the very same operand to
    // `L"haloreach\\haloreach.dll"`. That forced hand arithmetic
    // (instruction-end + displacement) on every global, which is both slow and
    // a transcription-error source. Run the resolver whenever we are emitting
    // pretty output; only the expensive callee-hint sweep stays behind
    // withContext.
    if (withContext || pretty) {
        auto readStringAt = [&](uint64_t va, int maxLen, std::string& asciiOut, bool& wideOut) -> bool {
            asciiOut.clear();
            wideOut = false;
            if (va < imageBase) return false;
            uint32_t rva_local = (uint32_t)(va - imageBase);
            std::vector<uint8_t> buf(maxLen);
            for (int i = 0; i < maxLen; i++) {
                if (!PeEditor::ReadAtRva(pe, rva_local + i, &buf[i], 1)) {
                    if (i == 0) return false;
                    buf.resize(i); break;
                }
            }
            // ASCII attempt: count printable until null.
            int run = 0;
            for (; run < (int)buf.size(); run++) {
                uint8_t c = buf[run];
                if (c == 0) break;
                if (c < 0x20 || c > 0x7E) { run = -1; break; }
            }
            if (run >= 4 && run < (int)buf.size() && buf[run] == 0) {
                asciiOut.assign((char*)&buf[0], run);
                wideOut = false;
                return true;
            }
            // UTF-16 LE attempt: byte[2i+1]==0 and byte[2i] printable.
            int wrun = 0;
            for (; 2*wrun + 1 < (int)buf.size(); wrun++) {
                uint8_t c0 = buf[2*wrun], c1 = buf[2*wrun + 1];
                if (c0 == 0 && c1 == 0) break;
                if (c1 != 0 || c0 < 0x20 || c0 > 0x7E) { wrun = -1; break; }
            }
            if (wrun >= 4 && 2*wrun + 1 < (int)buf.size()
                && buf[2*wrun] == 0 && buf[2*wrun + 1] == 0) {
                asciiOut.clear();
                for (int i = 0; i < wrun; i++) asciiOut.push_back((char) buf[2*i]);
                wideOut = true;
                return true;
            }
            return false;
        };
        // (1) Inline string literals for un-named RIP-rel targets.
        for (auto& [addr, ins] : insnAt) {
            const cs_x86& x = ins->detail->x86;
            for (uint8_t i = 0; i < x.op_count; i++) {
                uint64_t tgt = RipRelativeTarget(*ins, x.operands[i]);
                if (tgt == 0) continue;
                if (ripDataNames.count(tgt)) continue;       // already named by bridge
                std::string s; bool wide;
                if (!readStringAt(tgt, 256, s, wide)) {
                    // Not a string. Tag with a synthetic g_xxx label
                    // using the FULL VA (image-base + RVA) so the name
                    // matches the addresses the user sees in the disasm
                    // pane / debugger / Ghidra. Previously we used the
                    // bare RVA, which made `g_4E3BB90` non-obviously
                    // refer to VA 0x184E3BB90 on haloreach.
                    char buf[40];
                    std::snprintf(buf, sizeof(buf), "g_%llX",
                                  (unsigned long long) tgt);
                    ripDataNames[tgt] = buf;
                    continue;
                }
                // Truncate only very long strings; user reported the
                // previous 48-char cap clipped important error/format
                // strings inside call args. UE-style identifiers and
                // diagnostic messages can be 200+ chars and still fit
                // on a single decompile line — only cap when truly huge.
                if (s.size() > 256) s = s.substr(0, 253) + "...";
                // Escape quotes + backslashes for the literal form.
                std::string esc; esc.reserve(s.size() + 4);
                for (char c : s) {
                    if (c == '"') esc += "\\\"";
                    else if (c == '\\') esc += "\\\\";
                    else esc.push_back(c);
                }
                std::string lit = (wide ? std::string("L\"") : std::string("\""))
                                  + esc + "\"";
                ripDataNames[tgt] = lit;
            }
        }
        // (2) Callee hints: walk each unique direct-call target's body for
        // a distinctive string-referencing LEA, use the first as a hint.
        // Cap byte-read per callee for speed.
        // Callee-hint sweep reads up to 512 bytes of every distinct callee, so
        // keep it on the explicit --with-context opt-in rather than paying for
        // it on every `func`.
        auto* textSec = withContext ? PeEditor::FindSectionByName(pe, ".text") : nullptr;
        if (textSec) {
            for (auto& [addr, ins] : insnAt) {
                if (ins->id != X86_INS_CALL) continue;
                const cs_x86& x = ins->detail->x86;
                if (x.op_count == 0 || x.operands[0].type != X86_OP_IMM) continue;
                uint64_t calleeVA = (uint64_t)x.operands[0].imm;
                if (calleeVA < imageBase) continue;
                uint32_t calleeRva = (uint32_t)(calleeVA - imageBase);
                if (callHints.count(calleeRva)) continue;
                // Open a Capstone-iter on the callee's first 512 bytes.
                const int probe = 512;
                std::vector<uint8_t> cbuf(probe);
                uint32_t scanLen = 0;
                for (int i = 0; i < probe; i++) {
                    if (!PeEditor::ReadAtRva(pe, calleeRva + i, &cbuf[i], 1)) break;
                    scanLen = i + 1;
                }
                if (scanLen < 8) continue;
                // Reuse the thread-local Capstone handle instead of
                // open/closing a fresh one per callee. For a function
                // with 50 callees this saves ~250ms of cs_open setup.
                csh ch = GetSharedCs(/*is64=*/true);
                if (!ch) continue;
                cs_insn* it = cs_malloc(ch);
                const uint8_t* p2 = cbuf.data();
                size_t left = scanLen;
                uint64_t addr2 = calleeVA;
                std::string firstHint;
                int insns = 0;
                while (left > 0 && insns < 60 && firstHint.empty()) {
                    if (!cs_disasm_iter(ch, &p2, &left, &addr2, it)) break;
                    insns++;
                    if (it->id != X86_INS_LEA && it->id != X86_INS_MOV) continue;
                    const cs_x86& cx = it->detail->x86;
                    for (uint8_t k = 0; k < cx.op_count; k++) {
                        uint64_t tgt2 = RipRelativeTarget(*it, cx.operands[k]);
                        if (tgt2 == 0) continue;
                        std::string s; bool wide;
                        if (!readStringAt(tgt2, 96, s, wide)) continue;
                        // Filter generic / common stdlib strings.
                        if (s.size() < 5) continue;
                        if (s.find("crypto") != std::string::npos) continue;
                        if (s.find("openssl") != std::string::npos) continue;
                        if (s.find("OPENSSL") != std::string::npos) continue;
                        if (s.find("ASN1") != std::string::npos) continue;
                        if (s.find("EVP_") != std::string::npos) continue;
                        if (s.find(".cpp") != std::string::npos) continue;
                        if (s.find(".c") == s.size() - 2) continue;
                        if (s.size() > 60) s = s.substr(0, 57) + "...";
                        firstHint = s;
                        break;
                    }
                }
                cs_free(it, 1);
                // No cs_close — `ch` is the thread-local shared handle.
                if (!firstHint.empty()) callHints[calleeRva] = firstHint;
            }
        }
    }

    // ISSUE C: resolve the truncation state now that maxBytes has stopped
    // growing. An address only counts as lost if it was never decoded and is
    // genuinely outside the final window.
    bool     windowTruncated = false;
    uint64_t firstTruncAddr  = 0;
    for (uint64_t a : windowDropped) {
        if (insnAt.count(a)) continue;                       // decoded after all
        if ((a - fnEntryVA) < maxBytes) continue;            // window later grew past it
        if (!windowTruncated || a < firstTruncAddr) firstTruncAddr = a;
        windowTruncated = true;
    }

    // ---- Build per-basic-block labels ----
    // Use RVA-based labels (`loc_XXXXXXX`) instead of sequential `bb_N`
    // so that goto targets are meaningful and cross-referenceable with
    // the disassembly output.
    std::map<uint64_t, std::string> labelOf;
    for (auto it = insnAt.begin(); it != insnAt.end(); ++it) {
        if (branchTargets.count(it->first)) {
            uint32_t labelRva = (uint32_t)(it->first - imageBase);
            char buf[24]; snprintf(buf, sizeof(buf), "loc_%X", labelRva);
            labelOf[it->first] = buf;
        }
    }

    // ---- Function name + owning-class probe ----
    //
    // Ask the bridge for this function's own name. If the bridge has a
    // real symbol (anything other than `FUN_<hex>`/`SUB_<hex>`/`LAB_<hex>`)
    // we use it; otherwise we surface the address-derived placeholder.
    // From the name we also extract an owning-class hint:
    //   - snake_case prefix (`SessionConnection_DispatchCommand` →
    //     class `SessionConnection`, method `DispatchCommand`)
    //   - C++-mangled / demangled `Class::Method` form
    // This gives the reader a one-line "you are inside <Class>" anchor
    // at the top of every decompile.
    std::string fnRealName, fnOwnerClass, fnMethodName;
    // Project lookup wins outright if it has a name for this entry.
    if (proj && fnEntryVA >= imageBase) {
        uint32_t entryRva = (uint32_t)(fnEntryVA - imageBase);
        auto pi = proj->funcLabels.find(entryRva);
        if (pi != proj->funcLabels.end()) fnRealName = pi->second;
    }
    if (fnRealName.empty() && !noBridge) {
        char hex[32]; std::snprintf(hex, sizeof(hex), "0x%llX",
                                     (unsigned long long) fnEntryVA);
        std::string resp;
        if (BridgeQuery("ENTRY " + moduleName + " " + hex, resp)) {
            size_t p2 = 0;
            while (p2 < resp.size()) {
                size_t lf = resp.find('\n', p2);
                std::string line = resp.substr(p2,
                    (lf == std::string::npos ? resp.size() : lf) - p2);
                p2 = (lf == std::string::npos) ? resp.size() : (lf + 1);
                size_t colon = line.find(':');
                if (colon == std::string::npos) continue;
                std::string key = line.substr(0, colon);
                std::string val = line.substr(colon + 1);
                while (!key.empty() && (key[0]==' '||key[0]=='/'||key[0]=='\t')) key.erase(0,1);
                while (!key.empty() && (key.back()==' '||key.back()=='\t')) key.pop_back();
                while (!val.empty() && (val.back()==' '||val.back()=='\r')) val.pop_back();
                while (!val.empty() && val.front()==' ') val.erase(0,1);
                if (key == "Function" || key == "Name") {
                    size_t ws = val.find_first_of(" \t");
                    fnRealName = (ws == std::string::npos) ? val : val.substr(0, ws);
                    break;
                }
            }
        }
        // Filter out Ghidra default labels.
        auto isPlaceholder = [](const std::string& n) {
            if (n.size() < 5) return false;
            return n.substr(0, 4) == "FUN_" || n.substr(0, 4) == "SUB_"
                || n.substr(0, 4) == "LAB_" || n.substr(0, 4) == "DAT_";
        };
        if (!fnRealName.empty() && !isPlaceholder(fnRealName)) {
            // C++ `Class::Method` form takes priority.
            size_t cc = fnRealName.find("::");
            if (cc != std::string::npos) {
                fnOwnerClass = fnRealName.substr(0, cc);
                fnMethodName = fnRealName.substr(cc + 2);
            } else {
                // Snake-case: take the LAST underscore as the class/method
                // boundary if there's at least one underscore.
                size_t us = fnRealName.find('_');
                if (us != std::string::npos && us > 0 && us + 1 < fnRealName.size()) {
                    fnOwnerClass = fnRealName.substr(0, us);
                    fnMethodName = fnRealName.substr(us + 1);
                }
            }
        }
    }

    // ---- Suggested name from callee string hints (Fix 3) ----
    // When the function has no real name and --with-context collected
    // callee-hint strings, check if any hint looks like a plausible
    // function identifier (alphanumeric + underscores, 4+ chars, starts
    // with a letter or underscore). The first match becomes a
    // "suggested name" in the output header.
    std::string suggestedName;
    if (fnRealName.empty() && !callHints.empty()) {
        for (auto& [_rva, hint] : callHints) {
            if (hint.size() < 4) continue;
            // Must start with letter or underscore.
            char c0 = hint[0];
            if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z')
                  || c0 == '_')) continue;
            // Rest must be alphanumeric or underscore.
            bool ok = true;
            for (size_t i = 1; i < hint.size(); i++) {
                char c = hint[i];
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '_') continue;
                ok = false; break;
            }
            if (!ok) continue;
            suggestedName = hint;
            break;
        }
    }

    // ---- Render ----
    std::ostringstream oss;
    oss << "// decompile-native " << moduleName
        << "+0x" << std::hex << rva << std::dec << "\n";
    if (!fnRealName.empty()) {
        oss << "//   name : " << fnRealName << "\n";
        if (!fnOwnerClass.empty()) {
            oss << "//   class: " << fnOwnerClass
                << "    method: " << fnMethodName << "\n";
        }
    }
    if (!suggestedName.empty()) {
        oss << "//   suggested name: " << suggestedName << "\n";
    }
    oss << "//   PE: " << diskPath << "\n";
    oss << "//   reachable: " << insnAt.size() << " instructions, "
        << bytesSeen << " bytes, "
        << labelOf.size() << " basic blocks\n";
    oss << "//   resolved " << resolved << " direct calls"
        << " (" << named << " named)"
        << (undecodableCount ? "  (skipped " + std::to_string(undecodableCount)
                                + " undecodable bytes)" : "")
        << "\n";
    if (unresolvedIndirectJmps > 0) {
        oss << "//   WARNING: " << unresolvedIndirectJmps
            << " unresolved indirect JMP" << (unresolvedIndirectJmps>1?"s":"")
            << " encountered (vtable dispatch / fnptr / non-MSVC switch). "
            << "Extent estimate below may be MISSING code reachable only "
            << "through those branches. Pass an explicit --bytes <N> to widen "
            << "the scan, or use cfg-native to inspect the CFG.\n";
    }
    // ISSUE C: distinguish the DECODED extent (what this listing actually
    // covers) from the ESTIMATED/natural extent (what .pdata says the
    // function really spans). Previously one "estimated extent" line
    // conflated the two, so a --bytes-truncated listing looked complete.
    oss << "//   decoded extent : 0x" << std::hex << rva
        << " .. 0x" << (maxReachableAddr - imageBase) << std::dec
        << "  (" << (maxReachableAddr - fnEntryVA) << " bytes)";
    if (maxBytes > origMaxBytes) {
        oss << "  [extended past .pdata via orphan tail-JMP]";
    }
    oss << "\n";
    if (pdataEndRva && pdataEndRva > rva) {
        oss << "//   estimated extent: 0x" << std::hex << rva
            << " .. 0x" << pdataEndRva << std::dec
            << "  (" << (pdataEndRva - (uint32_t)rva)
            << " bytes, from .pdata)\n";
    }
    if (windowTruncated) {
        uint64_t haveOff = maxReachableAddr - fnEntryVA;
        uint64_t atLeast = (pdataEndRva > rva) ? (pdataEndRva - (uint32_t)rva)
                                               : haveOff;
        uint64_t suggest = ((atLeast + 0x400) / 0x400) * 0x400;
        oss << "//   !! TRUNCATED by the --bytes window at +0x" << std::hex
            << (firstTruncAddr - fnEntryVA) << std::dec
            << "; function extent is at least +0x" << std::hex << atLeast
            << std::dec << ".\n"
            << "//      re-run with --bytes " << suggest
            << " (or --full) to see the rest\n";
    }
    if (!tailCallSites.empty()) {
        for (auto& tc : tailCallSites) {
            oss << "//   NOTE: tail-call at +0x" << std::hex
                << ((tc.first - imageBase) & 0xFFFFFFFF) << std::dec
                << " jumps to " << tc.second
                << " — extent does NOT include the continuation\n";
        }
    }
    oss << "//\n";

    // ---- funcTypes signature rewrite ----
    // When the project defines funcTypes= entries for this function's RVA,
    // rewrite parameter tokens in the signature line from `pN /* reg */`
    // to `typeName pN /* reg */`.
    std::map<int, std::string> funcParamTypeMap; // paramIdx (0-based) → typeName
    if (proj && !proj->funcTypes.empty()) {
        uint32_t fnRva = (uint32_t) rva;
        auto range = proj->funcTypes.equal_range(fnRva);
        for (auto it = range.first; it != range.second; ++it) {
            funcParamTypeMap[it->second.paramIdx] = it->second.typeName;
        }
        if (!funcParamTypeMap.empty()) {
            // Rewrite each `pN /* reg */` token to `typeName pN /* reg */`
            // inside the signature line's parenthesized parameter list.
            size_t openParen = signatureLine.find('(');
            if (openParen != std::string::npos) {
                std::string prefix = signatureLine.substr(0, openParen + 1);
                std::string rest   = signatureLine.substr(openParen + 1);
                size_t closeParen = rest.rfind(')');
                std::string suffix;
                if (closeParen != std::string::npos) {
                    suffix = rest.substr(closeParen);
                    rest   = rest.substr(0, closeParen);
                }
                // Split params on ", " boundaries.
                std::vector<std::string> paramTokens;
                {
                    size_t p = 0;
                    while (p < rest.size()) {
                        size_t comma = rest.find(", ", p);
                        if (comma == std::string::npos) {
                            paramTokens.push_back(rest.substr(p));
                            break;
                        }
                        paramTokens.push_back(rest.substr(p, comma - p));
                        p = comma + 2;
                    }
                }
                for (auto& [paramIdx, typeName] : funcParamTypeMap) {
                    // Parameter index is 0-based, but param names are p1, p2, ...
                    std::string pName = "p" + std::to_string(paramIdx + 1);
                    for (auto& tok : paramTokens) {
                        // Match tokens starting with `pN ` or exactly `pN`
                        if (tok.substr(0, pName.size()) == pName
                            && (tok.size() == pName.size()
                                || tok[pName.size()] == ' ')) {
                            // Don't double-prefix if already typed.
                            if (tok.find(typeName) == std::string::npos) {
                                tok = typeName + " " + tok;
                            }
                        }
                        // Also handle `undefined pN ...` (unused stack-args)
                        std::string undPat = "undefined " + pName;
                        if (tok.substr(0, undPat.size()) == undPat) {
                            if (tok.find(typeName) == std::string::npos) {
                                // Replace `undefined` with the actual type
                                tok = typeName + tok.substr(9); // skip "undefined"
                            }
                        }
                    }
                }
                // Rebuild the signature line.
                signatureLine = prefix;
                for (size_t i = 0; i < paramTokens.size(); i++) {
                    if (i) signatureLine += ", ";
                    signatureLine += paramTokens[i];
                }
                signatureLine += suffix;
            }
        }
    }

    oss << signatureLine << "\n{\n";

    // ---- Build per-instruction "last flag-setting instruction" map ----
    // Walking backward from each jcc/setcc to find the actual flag-setter
    // (cmp/test/sub/add/and/or/xor/inc/dec/...) lets us lift Jcc patterns
    // even when an unrelated mov sits between the compare and the branch.
    // Stops at branch instructions (control-flow merges break the chain).
    auto isFlagSetter = [](unsigned id) {
        switch (id) {
            case X86_INS_CMP: case X86_INS_TEST:
            case X86_INS_SUB: case X86_INS_ADD:
            case X86_INS_AND: case X86_INS_OR:  case X86_INS_XOR:
            case X86_INS_INC: case X86_INS_DEC:
            case X86_INS_NEG: case X86_INS_SHL: case X86_INS_SHR:
            case X86_INS_SAR:
            // Bit-test family sets CF from the tested bit. JC/JNC
            // following BT read this flag — without listing BT here,
            // the walk-back finds a stale CMP and emits a meaningless
            // comparison.
            case X86_INS_BT:  case X86_INS_BTS:
            case X86_INS_BTR: case X86_INS_BTC:
            // SSE float/double compare — sets ZF/PF/CF like CMP.
            // DEFECT 3: the VEX (`v`-prefixed) forms were MISSING here.
            // MSVC emits `vcomiss` almost exclusively on AVX targets, so the
            // walk-back found no flag setter and the following `jbe` rendered
            // as `if ((unsigned)?? <= ??)`. An unreadable predicate on the
            // branch that decides accept-vs-reject is how +0x4C1160's
            // `interval <= 0` fallthrough got misread as a failure exit.
            case X86_INS_COMISS:  case X86_INS_UCOMISS:
            case X86_INS_COMISD: case X86_INS_UCOMISD:
            case X86_INS_VCOMISS: case X86_INS_VUCOMISS:
            case X86_INS_VCOMISD: case X86_INS_VUCOMISD:
                return true;
            default: return false;
        }
    };
    std::map<uint64_t, cs_insn*> flagSetterOf;   // jcc addr -> flag-setting prev
    cs_insn* lastSetter = nullptr;
    auto isFlagConsumer = [](unsigned id) {
        // Conditional jumps, conditional sets, and conditional moves
        // all READ the flags but don't modify them. Each one needs to
        // know which CMP/TEST/SUB set the flags they're reading.
        if (id >= X86_INS_JAE && id <= X86_INS_JS) return true;
        switch (id) {
            case X86_INS_SETE:  case X86_INS_SETNE: case X86_INS_SETG:
            case X86_INS_SETGE: case X86_INS_SETL:  case X86_INS_SETLE:
            case X86_INS_SETA:  case X86_INS_SETAE: case X86_INS_SETB:
            case X86_INS_SETBE: case X86_INS_SETS:  case X86_INS_SETNS:
            case X86_INS_SETO:  case X86_INS_SETNO: case X86_INS_SETP:
            case X86_INS_SETNP:
            case X86_INS_CMOVE:  case X86_INS_CMOVNE: case X86_INS_CMOVG:
            case X86_INS_CMOVGE: case X86_INS_CMOVL:  case X86_INS_CMOVLE:
            case X86_INS_CMOVA:  case X86_INS_CMOVAE: case X86_INS_CMOVB:
            case X86_INS_CMOVBE: case X86_INS_CMOVS:  case X86_INS_CMOVNS:
            case X86_INS_CMOVO:  case X86_INS_CMOVNO: case X86_INS_CMOVP:
            case X86_INS_CMOVNP:
                return true;
            default: return false;
        }
    };
    for (auto& [addr, ins] : insnAt) {
        bool isCall, isJump, isCond, isTerm;
        IsControlFlow(*ins, isCall, isJump, isCond, isTerm);
        // Conditional jumps AND SETcc/CMOVcc all consume the most
        // recent flag-setter — track them all so downstream lifting
        // can reach back to the CMP/TEST.
        if (isCond || isFlagConsumer(ins->id)) {
            flagSetterOf[addr] = lastSetter;
        }
        if (isFlagSetter(ins->id)) lastSetter = ins;
        // Reset only on UNCONDITIONAL jumps or terminators. A jcc reads
        // flags but doesn't modify them — multiple back-to-back jccs
        // (e.g. `cmp r9d, 0x1F; jg X; jz Y`) all share the same cmp.
        // Resetting on a plain jcc would lose the cmp for the second one,
        // producing `if (?? == ??)` in the output.
        if ((isJump && !isCond) || isTerm) lastSetter = nullptr;
        // CALL clobbers flags (technically not all, but conservatively
        // we drop the chain across calls).
        if (isCall) lastSetter = nullptr;
    }

    // ---- DEFECT 2: symbolic constant / shift tracking ----
    //
    // A straight-line forward pass that records, at each instruction, what we
    // know symbolically about each register. It models only the few forms that
    // actually produce mask operands in MSVC output:
    //
    //   mov  r10d, 1          -> r10 = "0x1"
    //   xor  eax, eax         -> rax = "0x0"
    //   movabs rax, imm64     -> rax = "0x..."
    //   shlx ecx, r10d, esi   -> rcx = "(0x1 << esi)"
    //   shl  ecx, N           -> rcx = "(<prev> << N)"
    //
    // Anything else KILLS the entry for the written register, so we can never
    // report a value that has been superseded. The table is consulted only
    // when rendering flag-setter operands, so a wrong-but-conservative miss
    // just falls back to the existing per-web name.
    //
    // Path sensitivity is REQUIRED here, not optional. MSVC hoists
    // `mov r10d, 1` above a loop and puts the masked test inside it, so a pass
    // that simply clears state at every branch target never sees the constant
    // at the use site. Conversely, a "whole function invariant" shortcut is
    // unsound: a later call clobbers the register on some paths.
    //
    // So: a real forward dataflow fixpoint over the address-ordered
    // instructions. The state at an instruction is the MEET (agreement) of its
    // predecessors' out-states; a register survives a merge only when every
    // predecessor agrees on its symbolic value. That is exactly the condition
    // under which printing the value at the use site cannot be wrong.
    std::map<uint64_t, RegSymTab> regSymAt;
    {
        // ---- predecessors ----
        std::vector<uint64_t> order;
        order.reserve(insnAt.size());
        for (auto& [a, _i] : insnAt) order.push_back(a);
        std::map<uint64_t, std::vector<uint64_t>> preds;
        for (size_t k = 0; k < order.size(); k++) {
            uint64_t a = order[k];
            cs_insn* in = insnAt[a];
            const cs_x86& xi = in->detail->x86;
            bool iC, iJ, iCo, iT;
            IsControlFlow(*in, iC, iJ, iCo, iT);
            bool fallsThrough = !iT && !(iJ && !iCo);
            if (fallsThrough && k + 1 < order.size())
                preds[order[k + 1]].push_back(a);
            if ((iJ || iCo) && xi.op_count > 0
                && xi.operands[0].type == X86_OP_IMM) {
                uint64_t tgt = (uint64_t) xi.operands[0].imm;
                if (insnAt.count(tgt)) preds[tgt].push_back(a);
            }
        }

        // ---- transfer function ----
        auto transfer = [&](cs_insn* ins, RegSymTab cur) -> RegSymTab {
            const cs_x86& xs = ins->detail->x86;
            bool isCall2, isJump2, isCond2, isTerm2;
            IsControlFlow(*ins, isCall2, isJump2, isCond2, isTerm2);
            if (isCall2) {
                // A call clobbers the volatile registers. Stack probes are the
                // documented exception (they preserve everything but RAX), and
                // they sit in the prologue right before the arg/mask setup, so
                // treating them as full clobbers would kill exactly the values
                // we need.
                if (stackProbeCalls.count(ins->address)) {
                    cur.v.erase((unsigned) X86_REG_RAX);
                } else {
                    for (unsigned vr : { (unsigned)X86_REG_RAX, (unsigned)X86_REG_RCX,
                                         (unsigned)X86_REG_RDX, (unsigned)X86_REG_R8,
                                         (unsigned)X86_REG_R9,  (unsigned)X86_REG_R10,
                                         (unsigned)X86_REG_R11 })
                        cur.v.erase(vr);
                }
                return cur;
            }
            auto kill = [&](const cs_x86_op& op) {
                if (op.type == X86_OP_REG) cur.v.erase(CanonReg64(op.reg));
            };
            // Register written by THIS instruction (its symbolic name would
            // denote the NEW value at any later use, so it must not appear in
            // the expression describing the new value).
            unsigned dstReg = (xs.op_count >= 1 && xs.operands[0].type == X86_OP_REG)
                ? CanonReg64(xs.operands[0].reg) : 0u;
            auto symOf = [&](const cs_x86_op& op) -> std::string {
                if (op.type == X86_OP_IMM) {
                    char b[32];
                    std::snprintf(b, sizeof(b), "0x%llX",
                                  (unsigned long long) op.imm);
                    return b;
                }
                if (op.type == X86_OP_REG) {
                    auto it = cur.v.find(CanonReg64(op.reg));
                    if (it != cur.v.end()) return it->second;
                    // BUG: `shlx edx, r10d, edx` would otherwise yield
                    // "(0x1 << edx)" for rdx -- but `edx` afterwards IS the
                    // result, so the expression describes itself and reads as
                    // a completely different mask at the use site. Refuse.
                    if (dstReg != 0 && CanonReg64(op.reg) == dstReg) return "";
                    const char* nm = cs_reg_name(handle, op.reg);
                    return nm ? std::string(nm) : std::string();
                }
                return "";
            };
            switch (ins->id) {
                case X86_INS_MOV:
                case X86_INS_MOVABS:
                    if (xs.op_count == 2 && xs.operands[0].type == X86_OP_REG
                        && xs.operands[1].type == X86_OP_IMM) {
                        char b[32];
                        std::snprintf(b, sizeof(b), "0x%llX",
                                      (unsigned long long) xs.operands[1].imm);
                        cur.v[CanonReg64(xs.operands[0].reg)] = b;
                    } else if (xs.op_count == 2
                               && xs.operands[0].type == X86_OP_REG
                               && xs.operands[1].type == X86_OP_REG) {
                        // Register copy propagates the symbolic value.
                        auto it = cur.v.find(CanonReg64(xs.operands[1].reg));
                        if (it != cur.v.end())
                            cur.v[CanonReg64(xs.operands[0].reg)] = it->second;
                        else kill(xs.operands[0]);
                    } else if (xs.op_count >= 1) {
                        kill(xs.operands[0]);
                    }
                    break;
                case X86_INS_XOR:
                    if (xs.op_count == 2 && xs.operands[0].type == X86_OP_REG
                        && xs.operands[1].type == X86_OP_REG
                        && xs.operands[0].reg == xs.operands[1].reg)
                        cur.v[CanonReg64(xs.operands[0].reg)] = "0x0";
                    else if (xs.op_count >= 1) kill(xs.operands[0]);
                    break;
                case X86_INS_SHLX:
                    // BMI2 `shlx dst, src, cnt`. This is exactly how MSVC
                    // builds a per-peer bit: `shlx ecx, r10d, esi` = 1 << peer.
                    if (xs.op_count == 3 && xs.operands[0].type == X86_OP_REG) {
                        std::string src = symOf(xs.operands[1]);
                        std::string cnt = symOf(xs.operands[2]);
                        if (!src.empty() && !cnt.empty())
                            cur.v[CanonReg64(xs.operands[0].reg)] =
                                "(" + src + " << " + cnt + ")";
                        else kill(xs.operands[0]);
                    }
                    break;
                case X86_INS_SHL:
                    if (xs.op_count == 2 && xs.operands[0].type == X86_OP_REG) {
                        std::string base = symOf(xs.operands[0]);
                        std::string cnt  = symOf(xs.operands[1]);
                        if (!base.empty() && !cnt.empty())
                            cur.v[CanonReg64(xs.operands[0].reg)] =
                                "(" + base + " << " + cnt + ")";
                        else kill(xs.operands[0]);
                    }
                    break;
                default:
                    // Unknown effect: kill the explicit destination and every
                    // register capstone reports as written. Never leave a stale
                    // symbolic value behind (same principle as DEFECT 1(b)).
                    if (xs.op_count >= 1
                        && xs.operands[0].type == X86_OP_REG
                        && (xs.operands[0].access & CS_AC_WRITE))
                        kill(xs.operands[0]);
                    if (ins->detail)
                        for (uint8_t wi = 0; wi < ins->detail->regs_write_count; wi++) {
                            unsigned c = CanonReg64(ins->detail->regs_write[wi]);
                            if (c == X86_REG_EFLAGS || c == X86_REG_RSP
                                || c == X86_REG_RIP) continue;
                            cur.v.erase(c);
                        }
                    break;
            }
            return cur;
        };

        // ---- fixpoint ----
        std::map<uint64_t, RegSymTab> outState;
        bool changed = true;
        int rounds = 0;
        while (changed && rounds++ < 12) {
            changed = false;
            for (uint64_t a : order) {
                RegSymTab in;
                auto pIt = preds.find(a);
                if (a == fnEntryVA || pIt == preds.end() || pIt->second.empty()) {
                    // Function entry (or unreachable): nothing known.
                } else {
                    // The meet is INTERSECTION, so the iteration must start
                    // from TOP ("everything agrees") and shrink. Seeding from
                    // BOTTOM (empty) is the classic bug: a loop header whose
                    // back edge is not yet evaluated collapses to empty on
                    // round 1, and intersection can never grow it back --
                    // every in-loop use then loses the constant. So a
                    // not-yet-evaluated predecessor contributes nothing to the
                    // meet (optimistic), and the fixpoint removes anything the
                    // back edge actually disagrees on in later rounds.
                    bool first = true;
                    for (uint64_t p : pIt->second) {
                        auto oIt = outState.find(p);
                        if (oIt == outState.end()) continue;   // TOP
                        if (first) { in = oIt->second; first = false; continue; }
                        for (auto it = in.v.begin(); it != in.v.end(); ) {
                            auto o = oIt->second.v.find(it->first);
                            if (o == oIt->second.v.end() || o->second != it->second)
                                it = in.v.erase(it);
                            else ++it;
                        }
                    }
                }
                if (regSymAt[a].v != in.v) { regSymAt[a].v = in.v; changed = true; }
                RegSymTab out = transfer(insnAt[a], in);
                auto oIt = outState.find(a);
                if (oIt == outState.end() || oIt->second.v != out.v) {
                    outState[a] = out; changed = true;
                }
            }
        }
    }
    // Install for the duration of this function's emit. RAII so early returns
    // (the CFG-struct path returns early) cannot leave a dangling pointer.
    struct RegSymScope {
        RegSymScope(const std::map<uint64_t, RegSymTab>* t) { g_regSymAt = t; }
        ~RegSymScope() { g_regSymAt = nullptr; }
    } regSymScope(&regSymAt);

    // ===============================================================
    // CFG-driven structural recovery (flag-gated alternate emit path)
    // ===============================================================
    //
    // When REVERSEME_CFG_STRUCT=1 is set, bypass the textual goto-chain
    // inference + post-pass entirely and emit structured C by walking a
    // proper region tree built from a real CFG (dominators / post-doms /
    // natural loops via NativeCFG). Default (flag unset) is UNTOUCHED:
    // we fall straight through to the legacy emitter below, byte-for-byte.
    //
    // The header comment block + signature + `{` are already in `oss` at
    // this point, so the structured path reuses them and only replaces
    // the BODY emission. On the structured path we run the plugin hooks
    // and return early — the legacy emit loop + post-pass are skipped.
    {
        const char* cfgStructEnv = std::getenv("REVERSEME_CFG_STRUCT");
        // Preserve the original "exactly the one-char string \"1\"" semantics.
        bool useCfgStruct = (cfgStructEnv && cfgStructEnv[0] == '1' && cfgStructEnv[1] == '\0');
        if (useCfgStruct) {
            // ---- Build the NativeCFG instruction stream ----
            std::vector<NativeCFG::InsnInfo> cfgInsns;
            cfgInsns.reserve(insnAt.size());
            for (auto& [addr, ins] : insnAt) {
                NativeCFG::InsnInfo ii{};
                ii.addr = addr;
                ii.size = ins->size;
                bool iCall, iJump, iCond, iTerm;
                IsControlFlow(*ins, iCall, iJump, iCond, iTerm);
                const cs_x86& x = ins->detail->x86;
                ii.isCall = iCall;
                ii.isReturn = (ins->id == X86_INS_RET || ins->id == X86_INS_RETF
                               || ins->id == X86_INS_RETFQ
                               || ins->id == X86_INS_UD2 || ins->id == X86_INS_HLT
                               || ins->id == X86_INS_IRET || ins->id == X86_INS_IRETD
                               || ins->id == X86_INS_IRETQ);
                if (iCond) {
                    ii.isCondBranch = true;
                    if (x.op_count > 0 && x.operands[0].type == X86_OP_IMM)
                        ii.branchTarget = (uint64_t) x.operands[0].imm;
                } else if (ins->id == X86_INS_JMP) {
                    if (x.op_count > 0 && x.operands[0].type == X86_OP_IMM) {
                        ii.isUncondBranch = true;
                        ii.branchTarget = (uint64_t) x.operands[0].imm;
                    } else {
                        // Indirect JMP we couldn't enumerate inline.
                        ii.isIndirectExit = true;
                    }
                }
                cfgInsns.push_back(ii);
            }

            NativeCFG::CFG cfg;
            bool built = NativeCFG::Build(cfgInsns, branchTargets, cfg);

            std::string structBody;
            bool emittedStruct = false;
            if (built && !cfg.blocks.empty()) {
                NativeCFG::Analyze(cfg);
                NativeCFG::Region root = NativeCFG::BuildRegionTree(cfg);

                std::ostringstream sos;

                // Every address that some Jcc/JMP in the function can jump
                // to. Exactly these addresses can show up in a `goto loc_X;`
                // we emit, so a BB starting at one of them MUST carry a
                // `loc_X:` label or the goto would dangle. Fall-through-only
                // BBs (never a jump target) stay label-free for clean output.
                std::set<uint64_t> jumpTargets;
                for (const auto& ii : cfgInsns) {
                    if ((ii.isCondBranch || ii.isUncondBranch)
                        && ii.branchTarget != 0)
                        jumpTargets.insert(ii.branchTarget);
                    for (uint64_t t : ii.extraTargets) jumpTargets.insert(t);
                }
                // BBs we've already rendered (avoid double-emit, and drive
                // the leftover-block sweep after the region walk).
                std::set<uint64_t> emittedBBs;

                // Reverse-lookup: BB end address (exclusive) for a given entry.
                auto bbEndAddr = [&](uint64_t entry) -> uint64_t {
                    auto it = cfg.blocks.find(entry);
                    return (it != cfg.blocks.end()) ? it->second.endAddr : 0;
                };
                auto bbTerminatorAddr = [&](uint64_t entry) -> uint64_t {
                    auto it = cfg.blocks.find(entry);
                    return (it != cfg.blocks.end()) ? it->second.terminatorAddr : 0;
                };

                auto indentStr = [](int n) {
                    std::string s; for (int i = 0; i < n; i++) s += "    "; return s;
                };

                // Extract the (already-inverted, when requested) condition
                // from a conditional-branch terminator. Reuses the same
                // logic the legacy emitter uses (LiftPseudo for the raw
                // condition; JccInvertedPredicate for the negated form).
                auto condFromJcc = [&](uint64_t bbEntry, bool invert) -> std::string {
                    uint64_t termAddr = bbTerminatorAddr(bbEntry);
                    auto tIt = insnAt.find(termAddr);
                    if (tIt == insnAt.end()) return invert ? "!(<cond>)" : "<cond>";
                    cs_insn* term = tIt->second;
                    cs_insn* fp = nullptr;
                    auto fIt = flagSetterOf.find(term->address);
                    if (fIt != flagSetterOf.end()) fp = fIt->second;
                    cs_insn* prevInsn = nullptr;
                    if (tIt != insnAt.begin()) { auto pp = tIt; --pp; prevInsn = pp->second; }
                    cs_insn* p = fp ? fp : prevInsn;
                    if (p) {
                        const cs_x86& px = p->detail->x86;
                        bool prevTest = (p->id == X86_INS_TEST);
                        const char* pred0 = invert
                            ? JccInvertedPredicate(term->id, prevTest)
                            : JccPredicate(term->id, prevTest);
                        std::string predS = PredForSetter(pred0, p->id);
                        const char* pred = predS.c_str();
                        if (IsCmpLike(p->id) && px.op_count == 2) {
                            return FormatOp(handle, *p, px.operands[0], &ripDataNames)
                                 + " " + pred + " "
                                 + FormatOp(handle, *p, px.operands[1], &ripDataNames);
                        } else if (p->id == X86_INS_TEST && px.op_count == 2) {
                            if (px.operands[0].type == X86_OP_REG
                                && px.operands[1].type == X86_OP_REG
                                && px.operands[0].reg == px.operands[1].reg) {
                                return FormatFlagOperand(handle, *p, 0, &ripDataNames, false)
                                     + " " + pred;
                            }
                            return "(" + FormatFlagOperand(handle, *p, 0, &ripDataNames, false)
                                 + " & " + FormatFlagOperand(handle, *p, 1, &ripDataNames, true)
                                 + ") " + pred;
                        } else if ((p->id == X86_INS_SUB || p->id == X86_INS_DEC
                                    || p->id == X86_INS_INC || p->id == X86_INS_ADD
                                    || p->id == X86_INS_AND || p->id == X86_INS_OR
                                    || p->id == X86_INS_XOR) && px.op_count >= 1) {
                            return FormatOp(handle, *p, px.operands[0], &ripDataNames)
                                 + " " + pred + " 0";
                        }
                    }
                    // Fall back to the LiftPseudo non-inverted text.
                    std::string lifted = LiftPseudo(handle, *term, prevInsn, fp,
                                                    labelOf, nameCache,
                                                    ripDataNames, imageBase);
                    size_t lo = lifted.find("if (");
                    size_t go = lifted.find(") goto");
                    std::string c;
                    if (lo != std::string::npos && go != std::string::npos && go > lo + 4)
                        c = lifted.substr(lo + 4, go - (lo + 4));
                    if (c.empty()) {
                        // FIX 4(c): emit the raw flag-setter + branch rather
                        // than an opaque <cond> so the control flow stays
                        // auditable (SSE compares, BT-based branches, etc.).
                        std::string raw;
                        if (p) { raw = p->mnemonic; if (p->op_str[0]) { raw += " "; raw += p->op_str; } }
                        std::string jm = term->mnemonic;
                        if (!raw.empty())
                            c = "<flags: " + raw + " | " + jm + ">";
                        else
                            c = "<branch: " + jm + ">";
                    }
                    return invert ? ("!(" + c + ")") : c;
                };

                // Emit the lifted body of a single basic block. By default
                // the terminator branch instruction (Jcc/JMP) is suppressed
                // (its control flow is represented structurally); RET stays.
                // `emitTerminatorGoto` forces a trailing goto/return for the
                // raw block path.
                auto emitBlockBody = [&](uint64_t bbEntry, int ind,
                                         bool suppressBranchTerm) {
                    emittedBBs.insert(bbEntry);
                    // Keep a visible `loc_X:` label on any BB that some
                    // Jcc/JMP in the function can jump to. Those are exactly
                    // the addresses a `goto loc_X;` we emit can reference, so
                    // the label MUST exist or the goto would dangle. BBs that
                    // are only ever reached by fall-through stay label-free,
                    // which keeps structured if/else bodies clean.
                    if (jumpTargets.count(bbEntry)) {
                        auto lblIt = labelOf.find(bbEntry);
                        if (lblIt != labelOf.end())
                            sos << indentStr(ind) << lblIt->second << ":\n";
                    }
                    uint64_t endA = bbEndAddr(bbEntry);
                    uint64_t termA = bbTerminatorAddr(bbEntry);
                    cs_insn* prevI = nullptr;
                    auto bIt = insnAt.lower_bound(bbEntry);
                    // prev for the first insn = the instruction physically
                    // before bbEntry (for flag/copy context).
                    if (bIt != insnAt.begin()) { auto pp = bIt; --pp; prevI = pp->second; }
                    for (auto it = bIt; it != insnAt.end() && it->first < endA; ++it) {
                        cs_insn* ins2 = it->second;
                        bool iCall, iJump, iCond, iTerm;
                        IsControlFlow(*ins2, iCall, iJump, iCond, iTerm);
                        bool isBranch = iCond
                                        || (ins2->id == X86_INS_JMP);
                        // Suppress the structural terminator branch.
                        if (suppressBranchTerm && it->first == termA && isBranch) {
                            prevI = ins2; continue;
                        }
                        cs_insn* fp2 = nullptr;
                        auto fIt2 = flagSetterOf.find(ins2->address);
                        if (fIt2 != flagSetterOf.end()) fp2 = fIt2->second;
                        std::string pc = LiftPseudo(handle, *ins2, prevI, fp2,
                                                    labelOf, nameCache,
                                                    ripDataNames, imageBase);
                        if (!pc.empty())
                            sos << indentStr(ind) << pc << "\n";
                        prevI = ins2;
                    }
                };

                // Recursive region emitter.
                std::function<void(const NativeCFG::Region&, int)> emitRegion;
                emitRegion = [&](const NativeCFG::Region& r, int ind) {
                    using NativeCFG::RegionKind;
                    switch (r.kind) {
                        case RegionKind::Sequence: {
                            for (const auto& c : r.children) emitRegion(c, ind);
                            break;
                        }
                        case RegionKind::Block: {
                            // Sentinel invert-marker (entry==1) carries no code.
                            if (r.entry == 1) break;
                            emitBlockBody(r.entry, ind, /*suppressBranchTerm*/true);
                            break;
                        }
                        case RegionKind::IfThen: {
                            // children: [body]  OR  [invMarker, body]
                            bool invert = false;
                            const NativeCFG::Region* body = nullptr;
                            if (!r.children.empty()) {
                                if (r.children[0].kind == RegionKind::Block
                                    && r.children[0].entry == 1) {
                                    invert = true;
                                    if (r.children.size() > 1) body = &r.children[1];
                                } else {
                                    body = &r.children[0];
                                }
                            }
                            // Emit the head BB's straight-line body first.
                            emitBlockBody(r.entry, ind, /*suppressBranchTerm*/true);
                            // The taken edge is succs[0]; when merge==fall
                            // we want `if (taken-cond)`, when merge==taken
                            // (invert) we want the negated condition.
                            std::string cond = condFromJcc(r.entry, invert);
                            sos << indentStr(ind) << "if (" << cond << ") {\n";
                            if (body) emitRegion(*body, ind + 1);
                            sos << indentStr(ind) << "}\n";
                            break;
                        }
                        case RegionKind::IfThenElse: {
                            emitBlockBody(r.entry, ind, /*suppressBranchTerm*/true);
                            std::string cond = condFromJcc(r.entry, /*invert*/false);
                            sos << indentStr(ind) << "if (" << cond << ") {\n";
                            if (r.children.size() > 0) emitRegion(r.children[0], ind + 1);
                            // Render the else region, then only attach an
                            // `else { ... }` arm when it actually produced
                            // code — an empty else is pure noise.
                            size_t mark = sos.str().size();
                            if (r.children.size() > 1) emitRegion(r.children[1], ind + 1);
                            std::string elseBody = sos.str().substr(mark);
                            // Roll back the raw else body we just appended;
                            // we re-emit it under a proper `} else {` when
                            // non-empty.
                            {
                                std::string full = sos.str();
                                full.resize(mark);
                                sos.str(std::string());
                                sos << full;
                            }
                            if (!elseBody.empty()) {
                                sos << indentStr(ind) << "} else {\n";
                                sos << elseBody;
                            }
                            sos << indentStr(ind) << "}\n";
                            break;
                        }
                        case RegionKind::Loop: {
                            // BuildRegionTree hands us only a Block placeholder
                            // for the loop body (entry == header) and then
                            // skips the rest of the loop body, so we can't
                            // rely on the region tree to emit the body BBs.
                            // To avoid LOSING code we emit a labeled-goto
                            // fallback: print every BB in the natural-loop
                            // body (header first, then the rest in address
                            // order) with its real terminator. Each block's
                            // Jcc/JMP terminator is rendered by LiftPseudo as
                            // an explicit `if (cond) goto loc_X;` / `goto
                            // loc_X;` so the back-edge and exits are visible
                            // and correct. emitBlockBody emits the loc_X:
                            // labels for the multi-predecessor join points
                            // (header + any others) so the gotos resolve.
                            // We do NOT synthesize a `while`/`do` wrapper —
                            // that would risk wrong control flow without a
                            // fully-recovered body tree.
                            uint64_t hdr = r.entry;
                            std::set<uint64_t> emitted;
                            // Header first (keeps source order intuitive).
                            emitBlockBody(hdr, ind, /*suppressBranchTerm*/false);
                            emitted.insert(hdr);
                            auto lbIt = cfg.loopBodies.find(hdr);
                            if (lbIt != cfg.loopBodies.end()) {
                                // Body nodes in ascending address order.
                                for (uint64_t bn : lbIt->second) {
                                    if (emitted.count(bn)) continue;
                                    emitBlockBody(bn, ind, /*suppressBranchTerm*/false);
                                    emitted.insert(bn);
                                }
                            }
                            break;
                        }
                        case RegionKind::Switch: {
                            // Not produced by the current BuildRegionTree;
                            // fall back to a raw block dump if encountered.
                            emitBlockBody(r.entry, ind, /*suppressBranchTerm*/false);
                            break;
                        }
                        case RegionKind::Goto: {
                            // Unstructured exit — emit an explicit goto to
                            // the target BB's label.
                            auto lblIt = labelOf.find(r.entry);
                            if (lblIt != labelOf.end())
                                sos << indentStr(ind) << "goto " << lblIt->second << ";\n";
                            else {
                                char buf[32];
                                std::snprintf(buf, sizeof(buf), "goto loc_%llX;",
                                              (unsigned long long) r.entry);
                                sos << indentStr(ind) << buf << "\n";
                            }
                            break;
                        }
                    }
                };

                emitRegion(root, 1);

                // ---- Leftover-block sweep ----
                // BuildRegionTree can stop classifying at an unstructured
                // point, leaving some BBs unvisited. Those BBs hold real
                // code AND are frequently the target of a `goto loc_X;` we
                // already emitted — dropping them would lose code and leave
                // dangling gotos. Emit every still-unvisited block here as a
                // labeled raw block (with its terminator rendered as an
                // explicit goto/return) in address order. This guarantees:
                //   * no instruction is lost, and
                //   * every emitted `goto loc_X;` has a matching `loc_X:`.
                {
                    bool wroteHeader = false;
                    for (auto& [bbEntry, bb] : cfg.blocks) {
                        if (emittedBBs.count(bbEntry)) continue;
                        if (!wroteHeader) {
                            sos << "    // ---- unstructured tail (labeled "
                                   "blocks) ----\n";
                            wroteHeader = true;
                        }
                        // Force a label even if not a jump target, so the
                        // reader can locate it; emitBlockBody adds the label
                        // for jump-target BBs, but a non-target leftover is
                        // rare — give it one anyway for navigability.
                        if (!jumpTargets.count(bbEntry)) {
                            auto lblIt = labelOf.find(bbEntry);
                            if (lblIt != labelOf.end())
                                sos << "    " << lblIt->second << ":\n";
                        }
                        emitBlockBody(bbEntry, 1, /*suppressBranchTerm*/false);
                    }
                }

                structBody = sos.str();
                emittedStruct = !structBody.empty();
            }

            if (emittedStruct) {
                oss << "    // [CFG-structured emit: REVERSEME_CFG_STRUCT=1]\n";
                oss << structBody;
                oss << "}\n";

                std::string body = oss.str();

                // Surface C++ catch handlers (out-of-line EH funclets, invisible in control flow) inside the
                // body, right after the opening brace, so a try/catch is not shown as "throws but never catches".
                // Done on the final body string so it survives the plain view's leading-comment strip.
                {
                    std::string ehCatch = CxxCatchSummary(pe, (uint32_t)rva, (uint64_t)imageBase);
                    if (!ehCatch.empty()) {
                        size_t brace = body.find("{\n");
                        if (brace != std::string::npos) body.insert(brace + 2, ehCatch);
                    }
                }

                // Free per-insn allocations (handle is shared — don't close).
                for (auto& [addr, ins] : insnAt) cs_free(ins, 1);

                // Run plugin decompile-hooks, same as the legacy path.
                {
                    ReverseMe::DecompileContext ctx;
                    ctx.moduleName = moduleName;
                    ctx.rva        = (uint32_t) rva;
                    ctx.imageBase  = imageBase;
                    ctx.dllPath    = diskPath;
                    body = PluginHost::ApplyDecompileHooks(ctx, std::move(body));
                }
                out = std::move(body);
                return true;
            }
            // If we couldn't build/emit a CFG body, fall through to the
            // legacy emitter so the user still gets output.
        }
    }

    // ---- Track CALL argument registers (Microsoft x64 ABI) ----
    // For each CALL, walk back up to 8 instructions in address order to
    // find the most-recent write to RCX/RDX/R8/R9. Surface those as
    // "arg hints" beside the call in the rendered output.
    struct CallArgs {
        std::string rcx, rdx, r8, r9;
        // DEFECT 4: Win64 passes args 5+ on the stack, at [rsp+0x20],
        // [rsp+0x28], ... (0x00..0x18 is the callee's home space for the four
        // register args). Omitting them under-reports arity: the call to
        // sub_18051C8B0 takes SIX args but the comment showed four, so a
        // hand-written 4-arg call would pass garbage for the flag that drives
        // an internal check. stackArgs[i] is the arg at [rsp + 0x20 + i*8].
        std::vector<std::string> stackArgs;
        // True when the walk-back was cut short (prior call / branch) with
        // slots still unresolved, so the reported arity is a LOWER BOUND.
        bool arityUncertain = false;
        // WHICH barrier cut the scan. "a prior call or branch" told the reader
        // nothing actionable; naming the barrier says whether the information
        // is recoverable at all (a clobbering CALL means the value is genuinely
        // gone; a multi-predecessor join means it depends on the path taken).
        const char* uncertainCause = "";
    };
    std::map<uint64_t, CallArgs> callArgsAt;
    // Exact predecessor-edge count over the instructions we actually decoded.
    //
    // branchRefCount cannot be used for this: it is accumulated by the
    // recursive-descent worklist, which can revisit an address, so its value is
    // "how many times the walker noticed an edge", not "how many predecessors
    // this block has". Testing it for == 1 silently never matched, which made
    // the scan-widening below dead code.
    //
    // Here each edge is counted exactly once: a direct branch contributes an
    // edge to its target, and every instruction that is not an unconditional
    // jump or a terminator contributes a fall-through edge to the next
    // instruction.
    std::map<uint64_t, int> predEdges;
    {
        for (auto& [addr, ins] : insnAt) {
            bool isCall2, isJump2, isCond2, isTerm2;
            IsControlFlow(*ins, isCall2, isJump2, isCond2, isTerm2);
            const cs_x86& xx = ins->detail->x86;
            if (isJump2 && xx.op_count > 0 && xx.operands[0].type == X86_OP_IMM)
                predEdges[(uint64_t) xx.operands[0].imm]++;
            bool uncondJmp = (ins->id == X86_INS_JMP);
            if (!uncondJmp && !isTerm2)
                predEdges[addr + ins->size]++;
        }
    }
    auto regClassOf = [](x86_reg r) -> int {
        // Map any sub-register to its 64-bit class index:
        //  0=RCX, 1=RDX, 2=R8, 3=R9.
        switch (r) {
            case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX:  case X86_REG_CL:  case X86_REG_CH:
                return 0;
            case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX:  case X86_REG_DL:  case X86_REG_DH:
                return 1;
            case X86_REG_R8:  case X86_REG_R8D: case X86_REG_R8W: case X86_REG_R8B:
                return 2;
            case X86_REG_R9:  case X86_REG_R9D: case X86_REG_R9W: case X86_REG_R9B:
                return 3;
            default: return -1;
        }
    };
    {
        // Linear iteration over insnAt (sorted by addr). For each CALL,
        // we walk back through the in-memory-order predecessors.
        std::vector<cs_insn*> linear;
        linear.reserve(insnAt.size());
        for (auto& [a, ins] : insnAt) linear.push_back(ins);
        for (size_t i = 0; i < linear.size(); i++) {
            if (linear[i]->id != X86_INS_CALL) continue;
            // FIX 1: stack probes take size in EAX, not rcx — no ABI args.
            if (stackProbeCalls.count(linear[i]->address)) continue;
            CallArgs ca;
            std::string* slots[4] = { &ca.rcx, &ca.rdx, &ca.r8, &ca.r9 };
            std::vector<std::string> stackArgSlots;
            int filled = 0;
            // Track WHY each slot is still empty: 0=walked to fn entry
            // without seeing a write or clobber (so reg = entry-time
            // param value), 1=hit a prior CALL/branch (clobbered ⇒
            // unknown), 2=walked the full back-window (still unknown).
            // After the walk, slots in state 0 fall through to "p<N>"
            // — this fixes complaint #22 where Bitstream_ReadBits(p1, X)
            // was rendering as `Bitstream_ReadBits(X)` because the
            // walk-back never re-touched RCX (nothing rewrote it).
            int reason[4] = { 2, 2, 2, 2 };
            // Walk further (up to 24) — fixed-arity Win64 callees often
            // have arg setup spread across many lines (call-arg
            // computation, struct-field loads, etc.).
            int j = (int) i - 1;
            for (; j >= 0 && (i - j) <= 24 && filled < 4; j--) {
                cs_insn* p = linear[j];
                if (p->id == X86_INS_CALL) {
                    // FIX 1: a stack probe preserves rcx/rdx/r8/r9 — walk
                    // straight through it instead of treating it as a
                    // clobbering call barrier.
                    if (stackProbeCalls.count(p->address)) continue;
                    for (int k = 0; k < 4; k++)
                        if (slots[k]->empty()) reason[k] = 1;
                    ca.uncertainCause = "a prior CALL clobbered the arg registers";
                    break;                                       // earlier call clobbers
                }
                bool isCall, isJump, isCond, isTerm;
                IsControlFlow(*p, isCall, isJump, isCond, isTerm);
                if (isJump || isTerm) {
                    // Widen the scan across a SINGLE DOMINATING PREDECESSOR.
                    //
                    // Stopping dead at the first branch is why `[arity
                    // UNCERTAIN]` fired on nearly every __fastcall whose
                    // arguments are set up in the block above the call. When the
                    // instruction we are about to step over is a CONDITIONAL
                    // jump, the block containing our call is that jump's
                    // FALL-THROUGH, so the jump's block really is a predecessor.
                    // If it is the ONLY one, everything it computed still holds
                    // at the call and the walk can safely continue.
                    //
                    // "Only one predecessor" is `predEdges[fallThrough] == 1`
                    // (see the predEdges construction above -- one entry per
                    // real CFG edge).
                    //
                    // An UNCONDITIONAL jmp is different: the code after it is
                    // reached only by an explicit branch from somewhere else, so
                    // the preceding block is NOT a predecessor and we must stop.
                    // Likewise a RET/terminator.
                    bool canWiden = false;
                    if (isCond && !isTerm) {
                        uint64_t fallThrough = p->address + p->size;
                        auto rc = predEdges.find(fallThrough);
                        if (rc != predEdges.end() && rc->second == 1) canWiden = true;
                    }
                    if (!canWiden) {
                        for (int k = 0; k < 4; k++)
                            if (slots[k]->empty()) reason[k] = 1;
                        ca.uncertainCause = isCond
                            ? "the scan reached a join with several predecessors"
                            : "the scan reached an unconditional branch";
                        break;
                    }
                    continue;   // step over the jcc into its dominating block
                }
                // DEFECT 4: `mov [rsp+0x20], X` / `mov [rsp+0x28], X` are the
                // stack-passed arguments 5, 6, ... Record them (nearest write
                // to the call wins, matching the register-slot rule).
                {
                    const cs_x86& psx = p->detail->x86;
                    if (psx.op_count == 2
                        && psx.operands[0].type == X86_OP_MEM
                        && psx.operands[0].mem.base == X86_REG_RSP
                        && psx.operands[0].mem.index == X86_REG_INVALID
                        && psx.operands[0].mem.disp >= 0x20
                        && psx.operands[0].mem.disp < 0x20 + 16 * 8
                        && ((psx.operands[0].mem.disp - 0x20) % 8) == 0
                        && (p->id == X86_INS_MOV || p->id == X86_INS_MOVQ)) {
                        size_t si = (size_t)((psx.operands[0].mem.disp - 0x20) / 8);
                        if (stackArgSlots.size() <= si) stackArgSlots.resize(si + 1);
                        if (stackArgSlots[si].empty()) {
                            if (psx.operands[1].type == X86_OP_REG) {
                                // Resolve the register through the same
                                // walk-back we already do for arg regs: the
                                // common shape is `lea rax,[rsp+0x30]` then
                                // `mov [rsp+0x28], rax`, and printing a bare
                                // `rax` there tells the reader nothing.
                                std::string rv;
                                for (int q = j - 1; q >= 0 && (j - q) <= 8; q--) {
                                    cs_insn* pq = linear[q];
                                    const cs_x86& qx = pq->detail->x86;
                                    if (qx.op_count < 1
                                        || qx.operands[0].type != X86_OP_REG
                                        || qx.operands[0].reg != psx.operands[1].reg)
                                        continue;
                                    if (pq->id == X86_INS_LEA
                                        && qx.operands[1].type == X86_OP_MEM
                                        && qx.operands[1].mem.base == X86_REG_RSP
                                        && qx.operands[1].mem.index == X86_REG_INVALID) {
                                        char lb[40];
                                        std::snprintf(lb, sizeof(lb), "local_%llX",
                                            (unsigned long long) qx.operands[1].mem.disp);
                                        rv = lb;
                                    } else if (pq->id == X86_INS_MOV
                                               && qx.op_count == 2
                                               && qx.operands[1].type == X86_OP_IMM) {
                                        rv = FormatOp(handle, *pq, qx.operands[1],
                                                      &ripDataNames);
                                    }
                                    break;
                                }
                                stackArgSlots[si] = rv.empty()
                                    ? FormatOp(handle, *p, psx.operands[1], &ripDataNames)
                                    : rv;
                            } else {
                                stackArgSlots[si] =
                                    FormatOp(handle, *p, psx.operands[1], &ripDataNames);
                            }
                        }
                    }
                }
                // Only count MOV / LEA / MOVZX / MOVSX / MOVSXD as
                // arg-setup; arith into RCX/RDX rarely is a clean arg.
                // EXCEPT: `xor reg, reg` is the MSVC idiom for `reg = 0`
                // (complaint #21: `memset(p4, 0, 0xA10)` was missing its
                // 0 fill because `xor edx, edx` wasn't recognized).
                bool isZeroIdiom = false;
                {
                    const cs_x86& px2 = p->detail->x86;
                    if (p->id == X86_INS_XOR && px2.op_count == 2
                        && px2.operands[0].type == X86_OP_REG
                        && px2.operands[1].type == X86_OP_REG
                        && px2.operands[0].reg == px2.operands[1].reg) {
                        isZeroIdiom = true;
                    }
                }
                if (!isZeroIdiom
                    && p->id != X86_INS_MOV && p->id != X86_INS_LEA
                    && p->id != X86_INS_MOVZX && p->id != X86_INS_MOVSX
                    && p->id != X86_INS_MOVSXD) continue;
                const cs_x86& px = p->detail->x86;
                if (px.op_count < 1 || px.operands[0].type != X86_OP_REG) continue;
                int cls = regClassOf(px.operands[0].reg);
                if (cls < 0) continue;
                if (!slots[cls]->empty()) continue;   // already have a more recent write
                std::string val;
                if (isZeroIdiom) {
                    val = "0";
                } else if (px.op_count == 2) {
                    // Special case for LEA: FormatOp on `[base+disp]`
                    // returns the load-name (e.g. `*(uN*)(base+disp)` or
                    // `arg_<disp>`/`local_<disp>` for stack slots), but
                    // LEA computes the ADDRESS, not the value at it. For
                    // the call-args printer the user wants the address
                    // expression. Closes #16 (stack base) and the
                    // sub-issue under #23 (`LEA EDX, [R12-0xC]` was
                    // lifting as `*(u32*)(0x10 - 0xC)` after R12's
                    // literal got folded in — turning a 4-bit-count
                    // arg into a phantom memory read).
                    if (p->id == X86_INS_LEA
                        && px.operands[1].type == X86_OP_MEM
                        && px.operands[1].mem.segment == X86_REG_INVALID) {
                        const auto& m = px.operands[1].mem;
                        // RIP-relative LEA: resolve to the named symbol /
                        // string / synthetic g_<VA> we populated up front.
                        // Without this, args like `memset((rip + 0xN), ...)`
                        // leak raw `rip + disp` strings into call sites —
                        // exactly the audit-flagged pattern. Mirrors the
                        // resolution the plain LEA emitter does at line 610.
                        if (m.base == X86_REG_RIP
                            && m.index == X86_REG_INVALID) {
                            uint64_t tgt = p->address + p->size
                                         + (uint64_t) m.disp;
                            auto rit = ripDataNames.find(tgt);
                            if (rit != ripDataNames.end()) {
                                val = rit->second;
                                *slots[cls] = val;
                                filled++;
                                continue;
                            }
                        }
                        // Stack-base LEA (`lea rcx, [rsp+N]`): render as the
                        // address-of the named local. Without this, args
                        // like `SessionConnection_CopyPeerInfo(p2, (rsp + 0x70))`
                        // leak `rsp + N` into the source. We don't emit the
                        // explicit `&` since locals are already addresses
                        // in the lifted output (matches what local_N means
                        // elsewhere in the decompile).
                        if ((m.base == X86_REG_RSP || m.base == X86_REG_RBP)
                            && m.index == X86_REG_INVALID) {
                            long long disp = m.disp;
                            const char* prefix = nullptr;
                            long long abs = 0;
                            if (m.base == X86_REG_RSP) {
                                prefix = "local"; abs = disp;
                            } else { // RBP
                                if      (disp >= 0x10) { prefix = "arg";   abs = disp; }
                                else if (disp <  0)    { prefix = "local"; abs = -disp; }
                            }
                            if (prefix) {
                                char buf[40];
                                std::snprintf(buf, sizeof(buf), "%s_%llX",
                                    prefix,
                                    (unsigned long long)(abs < 0 ? -abs : abs));
                                val = buf;
                                *slots[cls] = val;
                                filled++;
                                continue;
                            }
                        }
                        std::string baseName = (m.base != X86_REG_INVALID)
                            ? cs_reg_name(handle, m.base) : "";
                        std::string indexName = (m.index != X86_REG_INVALID)
                            ? cs_reg_name(handle, m.index) : "";
                        std::string expr;
                        if (!baseName.empty()) expr = baseName;
                        if (!indexName.empty()) {
                            if (!expr.empty()) expr += " + ";
                            expr += indexName;
                            if (m.scale != 1) {
                                char sb[16];
                                std::snprintf(sb, sizeof(sb), "*%d", m.scale);
                                expr += sb;
                            }
                        }
                        long long d = m.disp;
                        if (d != 0 || expr.empty()) {
                            char buf[48];
                            if (d >= 0) {
                                if (!expr.empty())
                                    std::snprintf(buf, sizeof(buf), " + 0x%llX",
                                                  (unsigned long long) d);
                                else
                                    std::snprintf(buf, sizeof(buf), "0x%llX",
                                                  (unsigned long long) d);
                            } else {
                                std::snprintf(buf, sizeof(buf), " - 0x%llX",
                                              (unsigned long long) -d);
                            }
                            expr += buf;
                        }
                        val = std::string("(") + expr + ")";
                    } else {
                        val = FormatOp(handle, *p, px.operands[1], &ripDataNames);
                    }
                } else {
                    val = "?";
                }
                *slots[cls] = val;
                filled++;
            }
            // Did we walk all the way to function entry without seeing a
            // clobber for some slot? Then that reg still holds the
            // entry-time param. Use p1/p2/p3/p4 — same names the
            // signature emitter uses. Skip if the function doesn't
            // declare that param (paramUsed[k] is false).
            if (j < 0) {
                for (int k = 0; k < 4; k++)
                    if (slots[k]->empty()) reason[k] = 0;
            }
            const char* paramNames[4] = { "p1", "p2", "p3", "p4" };
            for (int k = 0; k < 4; k++) {
                if (!slots[k]->empty()) continue;
                if (reason[k] != 0) continue;
                if (!paramUsed[k]) continue;
                *slots[k] = paramNames[k];
            }
            // `filled < 4` alone does not mean uncertainty (a 2-arg callee
            // legitimately leaves two slots unset). Uncertainty is when the
            // walk-back was CUT SHORT by a prior call or a branch while a slot
            // was still unresolved -- then we genuinely could not see the
            // setup and the arity we report is only a lower bound.
            for (int k = 0; k < 4; k++)
                if (slots[k]->empty() && reason[k] == 1) ca.arityUncertain = true;
            ca.stackArgs = stackArgSlots;
            callArgsAt[linear[i]->address] = ca;
        }
    }

    // ---- Call-site argument lists (machine marker, rendered by the CLI's final text pass) ----
    // The walk-back above only sees argument setup in the straight-line code before a call, so
    // any earlier call or join hides it. The CALLEE's own code says exactly which slots it
    // reads (CalleeArity.h), so the arity comes from there; the argument VALUES are the
    // argument registers themselves, which the per-web namer then renames to whatever variable
    // holds them at the call. `/*@A a, b */` after `(...)` is turned into `(a, b)` at the end
    // of the pipeline (DecompFinish.h), after every pass that keys on `(...)` has run.
    auto callArgMarker = [&](const cs_insn* in) -> std::string {
        if (!clean || !in || (in->id != X86_INS_CALL && in->id != X86_INS_JMP) || !in->detail) return "";
        if (stackProbeCalls.count(in->address)) return "";
        const cs_x86& cx = in->detail->x86;
        auto ait = callArgsAt.find(in->address);
        const CallArgs* ca = ait != callArgsAt.end() ? &ait->second : nullptr;
        int n = -1; char kind[20] = {};
        if (cx.op_count == 1 && cx.operands[0].type == X86_OP_IMM) {
            rmarity::Summary S = rmarity::Analyze(arImg, (uint64_t) cx.operands[0].imm);
            if (S.ok && !S.variadic) { n = S.nargs; memcpy(kind, S.kind, sizeof kind); }
        }
        if (n < 0) {                         // unknown / indirect / variadic: what the call site sets up
            n = 0;
            if (ca) {
                const std::string* v[4] = { &ca->rcx, &ca->rdx, &ca->r8, &ca->r9 };
                for (int k = 0; k < 4; ++k) if (!v[k]->empty()) n = k + 1;
                // Stack slots only count as arguments 5+ when all four registers were set up and
                // the slots run contiguously from [rsp+0x20]; otherwise a `mov [rsp+0x30], rax`
                // is just a local spill the walk-back happened to see.
                if (n == 4) for (const auto& sa : ca->stackArgs) { if (sa.empty()) break; ++n; }
                if (n == 0 && ca->arityUncertain) return "";      // nothing seen: leave `(...)`
            }
        }
        static const char* ir[4] = { "rcx", "rdx", "r8", "r9" };
        static const char* fr[4] = { "xmm0", "xmm1", "xmm2", "xmm3" };
        // A walk-back value that names no register (constant, global, string, local_X address,
        // p<N>) is exact at the call; anything register-based is left to the per-web namer.
        auto regFree = [](const std::string& v) -> bool {
            static const std::set<std::string> R = { "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15",
                "eax","ebx","ecx","edx","esi","edi","ebp","esp","r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d",
                "ax","bx","cx","dx","si","di","al","bl","cl","dl","sil","dil","r8w","r9w","r8b","r9b","rip" };
            if (v.empty() || v == "?") return false;
            for (size_t i = 0; i < v.size();) {
                if (std::isalpha((unsigned char) v[i]) || v[i] == '_') {
                    size_t j = i; while (j < v.size() && (std::isalnum((unsigned char) v[j]) || v[j] == '_')) ++j;
                    if (R.count(v.substr(i, j - i)) || v.compare(i, 3, "xmm") == 0) return false;
                    i = j;
                } else ++i;
            }
            return true; };
        auto noComment = [](std::string v) -> std::string {     // walk-back values may carry `/* 'unit' */`
            for (size_t c; (c = v.find("/*")) != std::string::npos; ) {
                size_t e = v.find("*/", c + 2); if (e == std::string::npos) { v.erase(c); break; }
                size_t b = c; while (b > 0 && v[b - 1] == ' ') --b;
                v.erase(b, e + 2 - b); }
            return v; };
        std::string m = "   /*@A ";
        for (int k = 0; k < n && k < 16; ++k) {
            if (k) m += ", ";
            const std::string* wb = !ca ? nullptr : k == 0 ? &ca->rcx : k == 1 ? &ca->rdx : k == 2 ? &ca->r8 : k == 3 ? &ca->r9 : nullptr;
            if (k < 4 && kind[k] != 'f' && wb && regFree(noComment(*wb))) m += noComment(*wb);
            else if (k < 4) m += kind[k] == 'f' ? fr[k] : ir[k];
            else {
                size_t si = (size_t)(k - 4);
                if (ca && si < ca->stackArgs.size() && !ca->stackArgs[si].empty()) m += noComment(ca->stackArgs[si]);
                else { char lb[24]; std::snprintf(lb, sizeof lb, "local_%X", (unsigned)(0x20 + si * 8)); m += lb; }   // the outgoing slot itself
            }
        }
        return m + " */";
    };

    // ---- Return value: reaching definitions of rax at each RET ----
    // A backward walk over the decoded CFG from each RET to the nearest writes of rax (a CALL
    // counts: it leaves its result there). The def lines get `/*@D<va>*/` and the RET gets
    // `/*@R<va>,...*/`; DecompFinish turns that into `return <what the def line assigned>;`.
    // Text-order guessing ("the nearest assignment above the return") picked whatever variable
    // was assigned last in the listing, e.g. 0x678780's `return iVar2;` (the rdx web).
    std::map<uint64_t, std::vector<uint64_t>> retDefs;
    std::set<uint64_t> retDefSet;
    if (clean && returnWidth > 0) {
        std::map<uint64_t, std::vector<uint64_t>> preds;
        for (auto& [a, in] : insnAt) {
            bool c1, j1, cd1, t1; IsControlFlow(*in, c1, j1, cd1, t1);
            const cs_x86& xx = in->detail->x86;
            if (j1 && xx.op_count > 0 && xx.operands[0].type == X86_OP_IMM) preds[(uint64_t) xx.operands[0].imm].push_back(a);
            if (in->id != X86_INS_JMP && !t1 && in->id != X86_INS_RET) preds[a + in->size].push_back(a);
        }
        auto writesRax = [&](cs_insn* in) -> bool {
            if (in->id == X86_INS_CALL) return !stackProbeCalls.count(in->address);
            cs_regs rd, wr; uint8_t nr = 0, nw = 0;
            if (cs_regs_access(handle, in, rd, &nr, wr, &nw) != CS_ERR_OK) return false;
            for (uint8_t k = 0; k < nw; ++k)
                if (wr[k] == X86_REG_RAX || wr[k] == X86_REG_EAX || wr[k] == X86_REG_AX || wr[k] == X86_REG_AL) return true;
            return false; };
        for (auto& [a, in] : insnAt) {
            if (in->id != X86_INS_RET) continue;
            std::set<uint64_t> defs, seen; bool unknown = false;
            std::vector<uint64_t> st = preds.count(a) ? preds[a] : std::vector<uint64_t>{};
            if (st.empty()) unknown = true;
            while (!st.empty() && !unknown) {
                uint64_t p = st.back(); st.pop_back();
                if (!seen.insert(p).second) continue;
                auto it = insnAt.find(p); if (it == insnAt.end()) { unknown = true; break; }
                if (writesRax(it->second)) { defs.insert(p); continue; }
                auto pr = preds.find(p);
                if (pr == preds.end() || pr->second.empty()) { unknown = true; break; }   // entry or unlinked block
                for (uint64_t q : pr->second) st.push_back(q);
            }
            if (unknown || defs.empty() || defs.size() > 8) continue;
            retDefs[a].assign(defs.begin(), defs.end());
            retDefSet.insert(defs.begin(), defs.end());
        }
    }

    // ---- Structured-control-flow detection ----
    // Detect simple if-then-end patterns and emit `if (!cond) { ... }`
    // blocks instead of `if (cond) goto bb_X;` + goto chains. Bigger
    // structures (if-else, loops, switch) are TODO; we emit gotos for
    // anything we don't recognise so the output is still complete.
    //
    // Definitions (X = the BB ending in the conditional jump):
    //   thenStart = X.fallthrough        // body of the "then" branch
    //   afterEnd  = X.jcc_target         // the merge point AFTER the if
    //
    // For the if-then-end shape we require:
    //   1. thenStart is a basic block (labelOf has it).
    //   2. thenStart's predecessor set = {X} only.
    //   3. The instruction immediately PRECEDING afterEnd is a JMP to
    //      afterEnd OR a fall-through (i.e. the last insn of thenStart's
    //      block ends right before afterEnd).
    //   4. afterEnd > thenStart (forward jcc, not a back-edge — that's a
    //      loop, handled separately).
    //
    // Decoration outputs per-instruction:
    //   cfgHidden[addr]  : skip rendering this instruction (jcc/jmp the
    //                      structure replaces).
    //   cfgPrefix[addr]  : emit this string BEFORE the instruction line.
    //   cfgSuffix[addr]  : emit AFTER (used for `}` at end of block).
    //   cfgIndent[addr]  : indent level (multiplied by 4 spaces).
    std::map<uint64_t, bool>         cfgHidden;
    std::map<uint64_t, std::string>  cfgPrefix;
    std::map<uint64_t, std::string>  cfgSuffix;
    std::map<uint64_t, int>          cfgIndent;
    {
        // Build per-BB info: predecessors + terminator.
        std::vector<uint64_t> bbStarts;
        for (auto& [a, _l] : labelOf) bbStarts.push_back(a);
        std::sort(bbStarts.begin(), bbStarts.end());
        auto nextBbStart = [&](uint64_t a) -> uint64_t {
            auto it = std::upper_bound(bbStarts.begin(), bbStarts.end(), a);
            return it == bbStarts.end() ? UINT64_MAX : *it;
        };

        // Predecessor count + terminator per BB.
        std::map<uint64_t, int>      predCount;
        std::map<uint64_t, cs_insn*> terminator;
        for (uint64_t bb : bbStarts) {
            uint64_t nb = nextBbStart(bb);
            // Find last instruction strictly before `nb`.
            cs_insn* last = nullptr;
            auto it = insnAt.lower_bound(bb);
            for (; it != insnAt.end() && it->first < nb; ++it) last = it->second;
            terminator[bb] = last;
            if (!last) continue;
            bool isCall, isJump, isCond, isTerm;
            IsControlFlow(*last, isCall, isJump, isCond, isTerm);
            const cs_x86& x = last->detail->x86;
            // Successors → bump predecessor counts.
            if (isJump || isCond) {
                if (x.op_count > 0 && x.operands[0].type == X86_OP_IMM) {
                    uint64_t t = (uint64_t) x.operands[0].imm;
                    if (labelOf.count(t)) predCount[t]++;
                }
                if (isCond) {
                    uint64_t f = last->address + last->size;
                    if (labelOf.count(f)) predCount[f]++;
                }
            } else if (!isTerm) {
                // Fall through to next BB
                uint64_t f = last->address + last->size;
                if (labelOf.count(f)) predCount[f]++;
            }
        }

        // Walk BBs and try to apply the if-then-end pattern.
        std::set<uint64_t> structured;
        // Bookkeeping so a LATER pass that claims the same jcc can retract the
        // if-then cleanly. Without this, folding a `cmp/jcc` into a switch left
        // the already-parked `if (<cond>) {` header and its `}` behind, wrapping
        // an unrelated block in a condition that no longer guards it.
        // key = terminator (jcc) address -> {thenStart, afterEnd}
        std::map<uint64_t, std::pair<uint64_t, uint64_t>> ifThenRegion;
        for (uint64_t bb : bbStarts) {
            cs_insn* term = terminator[bb];
            if (!term) continue;
            bool isCall, isJump, isCond, isTerm;
            IsControlFlow(*term, isCall, isJump, isCond, isTerm);
            if (!isCond) continue;
            const cs_x86& tx = term->detail->x86;
            if (tx.op_count == 0 || tx.operands[0].type != X86_OP_IMM) continue;
            uint64_t afterEnd = (uint64_t) tx.operands[0].imm;
            uint64_t thenStart = term->address + term->size;
            // Both must be real BB starts; thenStart must have ONE pred (us).
            if (!labelOf.count(thenStart) || !labelOf.count(afterEnd)) continue;
            if (predCount[thenStart] != 1) continue;
            if (afterEnd <= thenStart) continue;             // not a forward branch
            // thenStart's terminator must either JMP to afterEnd OR be
            // a fall-through that lands exactly at afterEnd.
            cs_insn* thenTerm = terminator[thenStart];
            if (!thenTerm) continue;
            bool tCall, tJump, tCond, tTerm;
            IsControlFlow(*thenTerm, tCall, tJump, tCond, tTerm);
            bool reachesAfterEnd = false;
            uint64_t jmpAddrToHide = 0;
            if (tJump && !tCond) {
                const cs_x86& tt = thenTerm->detail->x86;
                if (tt.op_count > 0 && tt.operands[0].type == X86_OP_IMM
                    && (uint64_t) tt.operands[0].imm == afterEnd) {
                    reachesAfterEnd = true;
                    jmpAddrToHide   = thenTerm->address;
                }
            }
            if (!reachesAfterEnd) {
                // Fall-through check: last insn ends right before afterEnd.
                if (thenTerm->address + thenTerm->size == afterEnd
                    && !tJump && !tCond && !tTerm && !tCall) {
                    reachesAfterEnd = true;
                }
                // Also accept the case where thenTerm is a CALL (no
                // structured control transfer) and lands at afterEnd.
                if (!reachesAfterEnd && tCall
                    && thenTerm->address + thenTerm->size == afterEnd) {
                    reachesAfterEnd = true;
                }
            }
            if (!reachesAfterEnd) continue;
            // Don't re-structure if anything inside [thenStart, afterEnd)
            // was already restructured.
            bool overlap = false;
            for (uint64_t s : structured) if (s >= thenStart && s < afterEnd) { overlap = true; break; }
            if (overlap) continue;

            // Apply decorations. The condition we WANT is "NOT(jcc)".
            // The jcc-lifted text already says "if (X) goto bb_AFTER".
            // We emit "if (!(X)) {" then the body indented, then "}".
            // For exact predicate inversion we'd need a Jcc→inverse map;
            // a simple "!(...)" wrap is OK and the user reads naturally.
            // Hide the jcc instruction itself; the "if (...) {" line is
            // inserted at thenStart instead.
            cfgHidden[term->address] = true;
            if (jmpAddrToHide) cfgHidden[jmpAddrToHide] = true;

            // Re-render the jcc as the condition. The existing
            // LiftPseudo output for the jcc would be `if (...) goto X;`.
            // We need the condition expression only; cheap path is to
            // call LiftPseudo, take the substring between `if (` and `)`.
            cs_insn* fp = nullptr;
            auto fIt2 = flagSetterOf.find(term->address);
            if (fIt2 != flagSetterOf.end()) fp = fIt2->second;
            // For prev, walk back one insn (immediate predecessor in
            // sorted order) — doesn't matter much for jcc since fp wins.
            cs_insn* prevInsn = nullptr;
            auto pit = insnAt.find(term->address);
            if (pit != insnAt.begin()) { auto pp = pit; --pp; prevInsn = pp->second; }
            std::string lifted = LiftPseudo(handle, *term, prevInsn, fp,
                                              labelOf, nameCache,
                                              ripDataNames, imageBase);
            std::string condition;
            size_t lo = lifted.find("if (");
            size_t go = lifted.find(") goto");
            if (lo != std::string::npos && go != std::string::npos && go > lo + 4) {
                condition = lifted.substr(lo + 4, go - (lo + 4));
            }
            // Use the INVERTED jcc predicate so we get "if (a != b)"
            // rather than "if (!(a == b))". Parses the cmp-style
            // condition out of the lifted text and rebuilds it with
            // the inverse operator from JccInvertedPredicate.
            std::string headerLine;
            {
                std::string invertedCond;
                // Re-run the lift via the inverted-predicate path. We
                // do it ad-hoc here rather than refactoring LiftPseudo
                // to know about inversion — cheaper and contained.
                cs_insn* p = fp ? fp : prevInsn;
                if (p) {
                    const cs_x86& px = p->detail->x86;
                    bool prevTest = (p->id == X86_INS_TEST);
                    std::string invPredS = PredForSetter(
                        JccInvertedPredicate(term->id, prevTest), p ? p->id : 0u);
                    const char* invPred = invPredS.c_str();
                    if (IsCmpLike(p->id) && px.op_count == 2) {
                        invertedCond = FormatOp(handle, *p, px.operands[0], &ripDataNames)
                                     + " " + invPred + " "
                                     + FormatOp(handle, *p, px.operands[1], &ripDataNames);
                    } else if (p->id == X86_INS_TEST && px.op_count == 2) {
                        if (px.operands[0].type == X86_OP_REG
                            && px.operands[1].type == X86_OP_REG
                            && px.operands[0].reg == px.operands[1].reg) {
                            invertedCond = FormatFlagOperand(handle, *p, 0, &ripDataNames, false)
                                         + " " + invPred;
                        } else {
                            invertedCond = "(" + FormatFlagOperand(handle, *p, 0, &ripDataNames, false)
                                         + " & " + FormatFlagOperand(handle, *p, 1, &ripDataNames, true)
                                         + ") " + invPred;
                        }
                    }
                }
                if (!invertedCond.empty()) {
                    headerLine = "if (" + invertedCond + ") {";
                } else if (!condition.empty()) {
                    headerLine = "if (!(" + condition + ")) {";
                } else {
                    headerLine = "if (!(<cond>)) {";
                }
            }
            cfgPrefix[thenStart] = headerLine;
            // Accumulate closes when multiple if-thens share the same
            // merge point. Each `}` goes on its own line; the emitter
            // de-indents each close by one level (innermost first).
            if (cfgSuffix.count(afterEnd))
                cfgSuffix[afterEnd] += "\n}";
            else
                cfgSuffix[afterEnd]  = "}";
            // Bump indent on every instruction in [thenStart, afterEnd).
            for (auto it = insnAt.lower_bound(thenStart);
                 it != insnAt.end() && it->first < afterEnd; ++it) {
                cfgIndent[it->first] += 1;
            }
            structured.insert(thenStart);
            ifThenRegion[term->address] = { thenStart, afterEnd };
        }

        // ---- if-then-ELSE detection ----
        // Iterate in REVERSE address order so nested (inner) patterns
        // get detected first, mark their ranges as `structured`, and
        // outer overlapping patterns then skip via the overlap check.
        // Result: innermost if-else gets the structured render; outer
        // ones fall back to goto. Better than the prior "nothing fires"
        // — but still goto-soup for deeply nested code.
        // A proper tree-based emitter (Task #75) would compose nested
        // structures cleanly; this is the stop-gap.
        for (auto it = bbStarts.rbegin(); it != bbStarts.rend(); ++it) {
            uint64_t bb = *it;
            cs_insn* term = terminator[bb];
            if (!term) continue;
            bool isCall, isJump, isCond, isTerm;
            IsControlFlow(*term, isCall, isJump, isCond, isTerm);
            if (!isCond) continue;
            const cs_x86& tx = term->detail->x86;
            if (tx.op_count == 0 || tx.operands[0].type != X86_OP_IMM) continue;
            uint64_t aStart = (uint64_t) tx.operands[0].imm;           // taken
            uint64_t bStart = term->address + term->size;               // fallthrough
            if (!labelOf.count(aStart) || !labelOf.count(bStart)) continue;
            if (predCount[aStart] != 1 || predCount[bStart] != 1) continue;
            if (cfgHidden.count(term->address)) continue;              // already
            cs_insn* aTerm = terminator[aStart];
            cs_insn* bTerm = terminator[bStart];
            if (!aTerm || !bTerm) continue;
            bool aCall, aJump, aCond, aTermFlag;  IsControlFlow(*aTerm, aCall, aJump, aCond, aTermFlag);
            bool bCall, bJump, bCond, bTermFlag;  IsControlFlow(*bTerm, bCall, bJump, bCond, bTermFlag);
            // B must end in unconditional jmp → C.
            if (!bJump || bCond) continue;
            const cs_x86& bx = bTerm->detail->x86;
            if (bx.op_count == 0 || bx.operands[0].type != X86_OP_IMM) continue;
            uint64_t cFromB = (uint64_t) bx.operands[0].imm;
            // A must terminate either by jmp → C OR by RET (in which
            // case the "else" branch doesn't have to join). Or fall
            // through to C (rare with jcc/jmp shape).
            uint64_t cFromA = 0;
            if (aJump && !aCond) {
                const cs_x86& ax = aTerm->detail->x86;
                if (ax.op_count > 0 && ax.operands[0].type == X86_OP_IMM)
                    cFromA = (uint64_t) ax.operands[0].imm;
            } else if (aTermFlag) {
                // RET → A doesn't join, but we can still emit if-else
                // and let the "else" branch end with return. The merge
                // point is just C from B.
                cFromA = cFromB;
            } else if (!aJump && !aCond && !aTermFlag && !aCall
                       && (aTerm->address + aTerm->size) == cFromB) {
                cFromA = cFromB;
            } else {
                continue;
            }
            if (cFromA != cFromB) continue;
            uint64_t mergeC = cFromB;
            // B's jmp must join INSIDE this function. A jmp to another function is a tail call
            // (`return callee(...)`), and hiding it as the else-branch's exit edge dropped the call.
            if (!labelOf.count(mergeC)) continue;
            // Both [aStart, ...] and [bStart, ...] must not overlap any
            // already-structured region.
            bool overlap = false;
            for (uint64_t s : structured) {
                if ((s >= aStart && s < mergeC) || (s >= bStart && s < mergeC)) {
                    overlap = true; break;
                }
            }
            if (overlap) continue;
            // Decide emission ordering based on MEMORY order of A vs B.
            // The branches must be rendered in address-order; we adjust
            // the condition (and which branch gets the IF header) so
            // that the resulting C reads correctly.
            //
            //   Case 1: A < B (jcc target precedes fallthrough)
            //     bb_A:   ...    ← "if (cond) {"
            //     bb_B:   ...    ← "} else {"
            //     bb_C:          ← "}"
            //
            //   Case 2: A > B (forward jcc, fallthrough comes first)
            //     bb_B:   ...    ← "if (!cond) {"
            //     bb_A:   ...    ← "} else {"
            //     bb_C:          ← "}"
            cs_insn* fp = nullptr;
            auto fIt2 = flagSetterOf.find(term->address);
            if (fIt2 != flagSetterOf.end()) fp = fIt2->second;
            cs_insn* prevInsn = nullptr;
            auto pit = insnAt.find(term->address);
            if (pit != insnAt.begin()) { auto pp = pit; --pp; prevInsn = pp->second; }
            // Compute the condition string. Use inverted predicate
            // when the rendered branch is the fallthrough (B-first).
            auto buildCond = [&](bool inverted) -> std::string {
                cs_insn* p = fp ? fp : prevInsn;
                if (!p) return inverted ? "<cond>" : "<cond>";
                const cs_x86& px = p->detail->x86;
                const char* pred0b = inverted
                    ? JccInvertedPredicate(term->id, p->id == X86_INS_TEST)
                    : JccPredicate(term->id, p->id == X86_INS_TEST);
                std::string predS2 = PredForSetter(pred0b, p->id);
                const char* pred = predS2.c_str();
                bool prevTest = (p->id == X86_INS_TEST);
                if (IsCmpLike(p->id) && px.op_count == 2) {
                    return FormatOp(handle, *p, px.operands[0], &ripDataNames)
                         + " " + pred + " "
                         + FormatOp(handle, *p, px.operands[1], &ripDataNames);
                }
                if (prevTest && px.op_count == 2) {
                    if (px.operands[0].type == X86_OP_REG
                        && px.operands[1].type == X86_OP_REG
                        && px.operands[0].reg == px.operands[1].reg) {
                        return FormatFlagOperand(handle, *p, 0, &ripDataNames, false)
                             + " " + pred;
                    }
                    return "(" + FormatFlagOperand(handle, *p, 0, &ripDataNames, false)
                         + " & " + FormatFlagOperand(handle, *p, 1, &ripDataNames, true)
                         + ") " + pred;
                }
                // Arithmetic/logical ops leave their result in operand[0] and
                // set ZF/SF from it: render `<result> <pred> 0`.
                if ((p->id == X86_INS_SUB || p->id == X86_INS_DEC
                     || p->id == X86_INS_INC || p->id == X86_INS_ADD
                     || p->id == X86_INS_AND || p->id == X86_INS_OR
                     || p->id == X86_INS_XOR) && px.op_count >= 1) {
                    return FormatOp(handle, *p, px.operands[0], &ripDataNames)
                         + " " + pred + " 0";
                }
                // FIX 4(c): raw flag-setter + branch instead of opaque <cond>.
                {
                    std::string raw = p->mnemonic;
                    if (p->op_str[0]) { raw += " "; raw += p->op_str; }
                    std::string cc = "<flags: " + raw + " | " + std::string(term->mnemonic) + ">";
                    return inverted ? ("!(" + cc + ")") : cc;
                }
            };

            // Hide control-flow instructions the structured form replaces.
            cfgHidden[term->address]  = true;       // the jcc
            cfgHidden[bTerm->address] = true;       // B's terminator (jmp → C)
            if (aJump && !aCond) cfgHidden[aTerm->address] = true;  // A's jmp → C

            if (aStart < bStart) {
                // Case 1: A is the THEN, B is the ELSE.
                cfgPrefix[aStart] = "if (" + buildCond(false) + ") {";
                cfgSuffix[bStart] = "} else {";
            } else {
                // Case 2: B (fallthrough) renders as THEN with inverted cond.
                cfgPrefix[bStart] = "if (" + buildCond(true) + ") {";
                cfgSuffix[aStart] = "} else {";
            }
            cfgSuffix[mergeC] = "}";
            // Indent both branches +1.
            for (auto it = insnAt.lower_bound(aStart);
                 it != insnAt.end() && it->first < mergeC; ++it)
                cfgIndent[it->first] += 1;
            for (auto it = insnAt.lower_bound(bStart);
                 it != insnAt.end() && it->first < mergeC; ++it) {
                if (it->first >= aStart && it->first < mergeC) continue;  // already bumped
                cfgIndent[it->first] += 1;
            }
            structured.insert(aStart);
            structured.insert(bStart);
        }

        // Shared helper used by both switch detectors and (eventually)
        // other CFG passes: starting at `va`, walk forward through any
        // hidden instructions (cfgHidden — prolog/epilog cleanup that's
        // already been suppressed). If the first NON-hidden instruction
        // is a RET, the target is just an epilog redirect and any goto
        // to it should be rewritten as `return;`.
        auto isReturnTarget = [&](uint64_t va) -> bool {
            auto it = insnAt.find(va);
            int budget = 16;
            while (it != insnAt.end() && budget-- > 0) {
                if (!cfgHidden.count(it->first)) {
                    return (it->second->id == X86_INS_RET
                         || it->second->id == X86_INS_RETF
                         || it->second->id == X86_INS_RETFQ);
                }
                ++it;
            }
            return false;
        };

        // ---- Jump-table switch detection ----
        //
        // MSVC emits dense `switch` statements as an indirect JMP through
        // a 4-byte-offset table in .rdata. Canonical pattern (operands
        // can be permuted across surrounding instructions):
        //
        //   cmp  <reg>, N                 ; bounds check
        //   ja   <default>
        //   lea  <jt_reg>, [rip + jt_rva] ; jump-table base
        //   movsxd <off_reg>, dword ptr [<jt_reg> + <reg>*4]
        //   add  <off_reg>, <jt_reg>      ; absolute target VA
        //   jmp  <off_reg>
        //
        // The table at jt_rva is N+1 entries of int32_t, each one a
        // SIGNED offset from jt_rva to the case body's VA. We detect by
        // finding an indirect JMP, walking back to spot the lea/movsxd/
        // add chain, then reading N+1 entries from the PE.
        {
            // Find every BB whose terminator is an indirect JMP.
            std::set<uint64_t> jtConsumed;     // BBs already absorbed into a jt-switch
            for (uint64_t bb : bbStarts) {
                cs_insn* term = terminator[bb];
                if (!term) continue;
                if (term->id != X86_INS_JMP) continue;
                const cs_x86& tx = term->detail->x86;
                if (tx.op_count == 0) continue;
                if (tx.operands[0].type != X86_OP_REG) continue;   // need indirect-reg jmp
                unsigned offReg = tx.operands[0].reg;
                // Walk back from term within this BB looking for the
                // `add <offReg>, <jtReg>` and earlier `movsxd <offReg>,
                // [<jtReg> + <idxReg>*4]` and `lea <jtReg>, [rip+disp]`.
                std::vector<cs_insn*> bbIns;
                uint64_t nbStart = nextBbStart(bb);
                for (auto it = insnAt.lower_bound(bb);
                     it != insnAt.end() && it->first < nbStart; ++it) {
                    bbIns.push_back(it->second);
                }
                if (bbIns.size() < 4) continue;
                // Normalize a Capstone register id to its 64-bit canonical
                // form so we can match RAX vs EAX vs AX vs AL as the same
                // logical register.
                auto regTo64 = [](unsigned r) -> unsigned {
                    switch (r) {
                        case X86_REG_AL: case X86_REG_AH: case X86_REG_AX: case X86_REG_EAX: case X86_REG_RAX: return X86_REG_RAX;
                        case X86_REG_BL: case X86_REG_BH: case X86_REG_BX: case X86_REG_EBX: case X86_REG_RBX: return X86_REG_RBX;
                        case X86_REG_CL: case X86_REG_CH: case X86_REG_CX: case X86_REG_ECX: case X86_REG_RCX: return X86_REG_RCX;
                        case X86_REG_DL: case X86_REG_DH: case X86_REG_DX: case X86_REG_EDX: case X86_REG_RDX: return X86_REG_RDX;
                        case X86_REG_SIL: case X86_REG_SI: case X86_REG_ESI: case X86_REG_RSI: return X86_REG_RSI;
                        case X86_REG_DIL: case X86_REG_DI: case X86_REG_EDI: case X86_REG_RDI: return X86_REG_RDI;
                        case X86_REG_BPL: case X86_REG_BP: case X86_REG_EBP: case X86_REG_RBP: return X86_REG_RBP;
                        case X86_REG_SPL: case X86_REG_SP: case X86_REG_ESP: case X86_REG_RSP: return X86_REG_RSP;
                        case X86_REG_R8B: case X86_REG_R8W: case X86_REG_R8D: case X86_REG_R8: return X86_REG_R8;
                        case X86_REG_R9B: case X86_REG_R9W: case X86_REG_R9D: case X86_REG_R9: return X86_REG_R9;
                        case X86_REG_R10B: case X86_REG_R10W: case X86_REG_R10D: case X86_REG_R10: return X86_REG_R10;
                        case X86_REG_R11B: case X86_REG_R11W: case X86_REG_R11D: case X86_REG_R11: return X86_REG_R11;
                        case X86_REG_R12B: case X86_REG_R12W: case X86_REG_R12D: case X86_REG_R12: return X86_REG_R12;
                        case X86_REG_R13B: case X86_REG_R13W: case X86_REG_R13D: case X86_REG_R13: return X86_REG_R13;
                        case X86_REG_R14B: case X86_REG_R14W: case X86_REG_R14D: case X86_REG_R14: return X86_REG_R14;
                        case X86_REG_R15B: case X86_REG_R15W: case X86_REG_R15D: case X86_REG_R15: return X86_REG_R15;
                        default: return r;
                    }
                };
                unsigned offReg64 = regTo64(offReg);
                // Find add + (movsxd|mov) + lea in reverse, with register
                // normalization so EDX↔RDX etc. match.
                cs_insn* addIns = nullptr;
                cs_insn* movsxdIns = nullptr;
                cs_insn* leaIns = nullptr;
                unsigned jtReg64 = 0;
                unsigned idxReg64 = 0;
                int64_t  movDisp = 0;     // disp inside the JT lookup MOV/MOVSXD
                for (auto it = bbIns.rbegin(); it != bbIns.rend(); ++it) {
                    cs_insn* in = *it;
                    if (!addIns && in->id == X86_INS_ADD) {
                        const cs_x86& xx = in->detail->x86;
                        if (xx.op_count == 2
                            && xx.operands[0].type == X86_OP_REG
                            && regTo64(xx.operands[0].reg) == offReg64
                            && xx.operands[1].type == X86_OP_REG) {
                            addIns = in;
                            jtReg64 = regTo64(xx.operands[1].reg);
                        }
                        continue;
                    }
                    if (addIns && !movsxdIns
                        && (in->id == X86_INS_MOVSXD
                            || in->id == X86_INS_MOV)) {
                        const cs_x86& xx = in->detail->x86;
                        if (xx.op_count == 2
                            && xx.operands[0].type == X86_OP_REG
                            && regTo64(xx.operands[0].reg) == offReg64
                            && xx.operands[1].type == X86_OP_MEM
                            && regTo64(xx.operands[1].mem.base) == jtReg64) {
                            movsxdIns = in;
                            idxReg64 = regTo64(xx.operands[1].mem.index);
                            movDisp  = xx.operands[1].mem.disp;
                        }
                        continue;
                    }
                    if (addIns && movsxdIns && !leaIns
                        && in->id == X86_INS_LEA) {
                        const cs_x86& xx = in->detail->x86;
                        if (xx.op_count == 2
                            && xx.operands[0].type == X86_OP_REG
                            && regTo64(xx.operands[0].reg) == jtReg64
                            && xx.operands[1].type == X86_OP_MEM) {
                            // RIP-rel form: base=RIP, disp = signed offset
                            // Absolute form: base=INVALID, disp = absolute VA
                            const auto& m = xx.operands[1].mem;
                            if (m.base == X86_REG_RIP) {
                                leaIns = in;
                                break;
                            }
                            if (m.base == X86_REG_INVALID && m.index == X86_REG_INVALID) {
                                leaIns = in;
                                break;
                            }
                        }
                    }
                }
                if (!addIns || !movsxdIns || !leaIns) continue;
                // Compute jt_reg base value (RIP-rel target or absolute).
                uint64_t leaTarget;
                {
                    const auto& m = leaIns->detail->x86.operands[1].mem;
                    if (m.base == X86_REG_RIP) {
                        leaTarget = leaIns->address + leaIns->size + (uint64_t)m.disp;
                    } else {
                        leaTarget = (uint64_t) m.disp;
                    }
                }
                // The actual JT base is `leaTarget + movDisp` (the MOV
                // can also have its own displacement, e.g. when
                // jt_reg holds imageBase and movDisp is the RVA of the
                // table).
                uint64_t jtVA = leaTarget + (uint64_t) movDisp;
                if (jtVA < imageBase) continue;
                uint32_t jtRva = (uint32_t)(jtVA - imageBase);
                // Walk back further to find `cmp <idxReg>, N` and `ja <default>`.
                // We allow the bounds-check to be in a PREDECESSOR BB.
                int caseCount = 0;
                uint64_t defaultVA = 0;
                {
                    // Scan all instructions from the BB head and earlier
                    // looking for the cmp ... + ja shape. For simplicity
                    // we look only within the current BB and its single
                    // immediate predecessor (via address-order map).
                    cs_insn* bestCmp = nullptr;
                    cs_insn* bestJa  = nullptr;
                    auto matchCmp = [&](cs_insn* in) -> bool {
                        if (!in) return false;
                        if (in->id != X86_INS_CMP) return false;
                        const cs_x86& xx = in->detail->x86;
                        if (xx.op_count != 2) return false;
                        // Allow idxReg or any sub-reg of idxReg.
                        if (xx.operands[0].type != X86_OP_REG) return false;
                        if (xx.operands[1].type != X86_OP_IMM) return false;
                        return true;
                    };
                    // Find latest cmp before this BB's start (looking
                    // for the bounds check that precedes the lea+jmp).
                    auto it = insnAt.find(leaIns->address);
                    while (it != insnAt.begin()) {
                        --it;
                        if (it->second->id == X86_INS_JA && !bestJa) {
                            bestJa = it->second;
                        } else if (matchCmp(it->second)) {
                            bestCmp = it->second;
                            break;
                        }
                        // Stop if we cross another BB head.
                        if (labelOf.count(it->first) && it->first != bb) break;
                    }
                    if (bestCmp) {
                        caseCount = (int)bestCmp->detail->x86.operands[1].imm + 1;
                    }
                    if (bestJa
                        && bestJa->detail->x86.op_count >= 1
                        && bestJa->detail->x86.operands[0].type == X86_OP_IMM) {
                        defaultVA = (uint64_t)bestJa->detail->x86.operands[0].imm;
                    }
                }
                // FIX 3: image-base-relative jump tables (the MSVC
                // `mov eax,[base+idx*4+TABLERVA]; add rax,base` idiom where
                // `base` is the module image base) frequently have NO
                // `cmp idxReg,N` bounds check in the function itself — the
                // range is guaranteed by a caller / a preceding state
                // machine. Without the cmp, caseCount stays 0 and the whole
                // switch is dropped (bare `goto rax`, and the case bodies —
                // which sit between the jmp and the table at end-of-function
                // — never decode, truncating the function). Recover the
                // count directly from the table: entries are 4-byte offsets
                // from `leaTarget` (== imageBase here); every real case body
                // lies in [fnEntryVA, tableVA), so read until an entry points
                // outside that window (or a conservative cap).
                if (caseCount <= 0) {
                    // Without a bounds `cmp` the length is INFERRED, and the
                    // window test alone is not enough: MSVC emits jump tables
                    // for one function back-to-back, and the next table's
                    // entries also point inside this function's window. The
                    // walk then runs straight through table A into table B and
                    // reports one switch with twice the cases — a 12-entry
                    // table was reported as `case 0..23`, and a reader who
                    // trusts that mis-reads the state machine entirely.
                    //
                    // So stop at the next address this function references as a
                    // table base. Never extend a table past another table.
                    uint32_t stopRva = 0xFFFFFFFFu;
                    for (auto& kv : insnAt) {
                        cs_insn* q = kv.second;
                        if (!q || !q->detail) continue;
                        const cs_x86& qx = q->detail->x86;
                        for (int oi = 0; oi < qx.op_count; ++oi) {
                            const cs_x86_op& op = qx.operands[oi];
                            if (op.type != X86_OP_MEM) continue;
                            uint64_t cand = 0;
                            if (op.mem.base == X86_REG_RIP)
                                cand = q->address + q->size + (uint64_t)op.mem.disp;      // lea reg,[rip+table]
                            else if (op.mem.index != X86_REG_INVALID && op.mem.scale == 4 && op.mem.disp > 0)
                                cand = imageBase + (uint64_t)op.mem.disp;                 // [base + idx*4 + tableRva]
                            if (!cand || cand < imageBase) continue;
                            uint32_t r = (uint32_t)(cand - imageBase);
                            if (r > jtRva && r < stopRva) stopRva = r;
                        }
                    }
                    int maxEntries = 256;
                    if (stopRva != 0xFFFFFFFFu && stopRva > jtRva)
                        maxEntries = (int)((stopRva - jtRva) / 4 < 256 ? (stopRva - jtRva) / 4 : 256);
                    int k = 0;
                    for (; k < maxEntries; k++) {
                        int32_t e = 0;
                        if (!PeEditor::ReadAtRva(pe, jtRva + k * 4, &e, 4)) break;
                        uint64_t tv = leaTarget + (uint64_t)(int64_t) e;
                        // Case bodies precede the table (table is at the end
                        // of the function); a target that escapes the
                        // [fnEntryVA, jtVA) window means we've walked off the
                        // end of the real table into unrelated bytes.
                        if (tv < fnEntryVA || tv >= jtVA) break;
                    }
                    caseCount = k;
                }
                if (caseCount <= 0 || caseCount > 256) continue;   // sanity
                // Read jump table entries.
                std::vector<int32_t> entries;
                entries.reserve(caseCount);
                bool tableOK = true;
                for (int k = 0; k < caseCount; k++) {
                    int32_t e = 0;
                    if (!PeEditor::ReadAtRva(pe, jtRva + k * 4, &e, 4)) {
                        tableOK = false; break;
                    }
                    entries.push_back(e);
                }
                if (!tableOK) continue;
                // Compute case body VAs and build (caseVal, targetVA).
                std::vector<std::pair<int64_t,uint64_t>> jtCases;
                std::string twoLevelNote;
                // For image-base tables embedded in .text, the table DATA is inside the function extent
                // and the recursive-descent sweep decodes those bytes as bogus instructions (the table's
                // RVAs decode as `xchg`/`pop`/garbage and leak into the nearest label block). Record the
                // resolved data extent [jtRva, jtDataEndRva) so we can hide it from the listing below.
                uint32_t jtDataEndRva = 0;
                // TWO-LEVEL (byte-indexed) image-base-relative tables. MSVC emits a small DWORD
                // value-table holding the DISTINCT handler RVAs, immediately followed by a BYTE
                // index-table mapping each switch index -> a value-table slot. The bounds `cmp idx,N`
                // counts the BYTE indices (e.g. 19), but only the first few DWORDs are real handler
                // RVAs; the rest are the byte-table bytes reinterpreted as int32 and resolve to junk
                // (entry 0 -> imageBase -> the "MZ" DOS header, decoded as `pop r10`). The old code
                // trusted the cmp bound, seeded those junk targets, and decoded DATA as code past the
                // dispatch. Detect the shape the same way the worklist recovery does — an entry that
                // escapes [fnEntryVA, jtVA) — and, when the trailing byte table validates, model the
                // real index -> slot -> RVA map exactly (as the `cases` verb already does). Gated on
                // the image-base form (leaTarget == imageBase) so RIP-relative .rdata tables are
                // untouched; for a genuine one-level table every entry is in-window and this is a no-op.
                bool twoLevel = false;
                if (leaTarget == imageBase) {
                    int slotCount = 0;
                    for (; slotCount < caseCount; ++slotCount) {
                        uint64_t tv = imageBase + (uint64_t)(int64_t)entries[slotCount];
                        if (tv < fnEntryVA || tv >= jtVA) break;      // first non-body entry: value-table ends here
                    }
                    if (slotCount >= 1 && slotCount < caseCount) {
                        uint32_t byteTblRva = jtRva + (uint32_t)slotCount * 4;   // byte index-table follows the DWORDs
                        std::vector<uint8_t> idxToSlot(caseCount, 0);
                        bool bytesOK = true;
                        for (int i = 0; i < caseCount; ++i) {
                            uint8_t sidx = 0;
                            if (!PeEditor::ReadAtRva(pe, byteTblRva + i, &sidx, 1) || sidx >= slotCount) { bytesOK = false; break; }
                            idxToSlot[i] = sidx;
                        }
                        char nb[176];
                        if (bytesOK) {
                            for (int i = 0; i < caseCount; ++i)
                                jtCases.push_back({ (int64_t)i, imageBase + (uint64_t)(int64_t)entries[idxToSlot[i]] });
                            std::snprintf(nb, sizeof nb,
                                "  /* two-level jump table @ +0x%X: %d index(es) -> %d handler(s) via byte table @ +0x%X */",
                                jtRva, caseCount, slotCount, byteTblRva);
                            jtDataEndRva = byteTblRva + (uint32_t)caseCount;   // DWORD value-table + BYTE index-table
                        } else {
                            // Byte table did not validate: emit only the real DWORD handlers, never the junk.
                            for (int k = 0; k < slotCount; ++k)
                                jtCases.push_back({ (int64_t)k, imageBase + (uint64_t)(int64_t)entries[k] });
                            std::snprintf(nb, sizeof nb,
                                "  /* image-base jump table @ +0x%X: %d handler(s) (index bound %d; byte index table unresolved) */",
                                jtRva, slotCount, caseCount);
                            jtDataEndRva = byteTblRva + (uint32_t)caseCount;
                        }
                        twoLevelNote = nb;
                        twoLevel = true;
                    }
                }
                if (!twoLevel) {
                    for (int k = 0; k < caseCount; k++) {
                        // Entries encode SIGNED offsets relative to the LEA
                        // target (jt_reg's loaded value). target = leaTarget + entry.
                        uint64_t targetVA = leaTarget + (uint64_t)(int64_t)entries[k];
                        jtCases.push_back({ (int64_t) k, targetVA });
                    }
                    // A one-level image-base table is also embedded in .text; its DWORD data is the extent.
                    if (leaTarget == imageBase) jtDataEndRva = jtRva + (uint32_t)caseCount * 4;
                }
                // The recursive-descent never followed our indirect JMP,
                // so case-body BBs aren't in insnAt yet. Disassemble each
                // case body on-demand here so the body walker can find
                // its instructions. Also build callArgsAt entries for
                // any CALLs we discover — the main callArgsAt pass ran
                // before case bodies were known.
                {
                    std::set<uint64_t> seedSet;
                    for (auto& [_v, tg] : jtCases) seedSet.insert(tg);
                    if (defaultVA) seedSet.insert(defaultVA);
                    for (uint64_t seed : seedSet) {
                        if (insnAt.count(seed)) continue;
                        // Collect the new linear sequence so we can
                        // back-walk CALLs at the end.
                        std::vector<cs_insn*> seq;
                        uint64_t cur = seed;
                        int budget = 64;
                        while (budget-- > 0) {
                            if (insnAt.count(cur)) break;
                            cs_insn* ins2 = DisasmAt(handle, pe, cur, imageBase);
                            if (!ins2) break;
                            insnAt[cur] = ins2;
                            seq.push_back(ins2);
                            bool isCall, isJump, isCond, isTerm;
                            IsControlFlow(*ins2, isCall, isJump, isCond, isTerm);
                            if (isTerm) break;
                            if (isJump && !isCond) break;
                            cur = ins2->address + ins2->size;
                        }
                        // Build callArgsAt entries for newly-disassembled
                        // CALLs in this sequence.
                        for (size_t k = 0; k < seq.size(); k++) {
                            if (seq[k]->id != X86_INS_CALL) continue;
                            CallArgs ca;
                            std::string* slots[4] = { &ca.rcx, &ca.rdx, &ca.r8, &ca.r9 };
                            int filled = 0;
                            for (int j = (int) k - 1; j >= 0 && ((int)k - j) <= 12 && filled < 4; j--) {
                                cs_insn* p = seq[j];
                                if (p->id == X86_INS_CALL) break;
                                bool isCall2, isJump2, isCond2, isTerm2;
                                IsControlFlow(*p, isCall2, isJump2, isCond2, isTerm2);
                                if (isJump2 || isTerm2) break;
                                if (p->id != X86_INS_MOV && p->id != X86_INS_LEA
                                    && p->id != X86_INS_MOVZX && p->id != X86_INS_MOVSX
                                    && p->id != X86_INS_MOVSXD) continue;
                                const cs_x86& px = p->detail->x86;
                                if (px.op_count < 1 || px.operands[0].type != X86_OP_REG) continue;
                                int cls = regClassOf(px.operands[0].reg);
                                if (cls < 0) continue;
                                if (!slots[cls]->empty()) continue;
                                std::string val = (px.op_count == 2)
                                    ? FormatOp(handle, *p, px.operands[1], &ripDataNames)
                                    : std::string("?");
                                *slots[cls] = val;
                                filled++;
                            }
                            callArgsAt[seq[k]->address] = ca;
                        }
                    }
                }
                // Same case-body inlining as the linear-chain branch.
                std::set<uint64_t> caseTargets;
                for (auto& c : jtCases) caseTargets.insert(c.second);
                std::map<uint64_t, int> jmpDestCount;
                auto walkBody = [&](uint64_t bodyStart,
                                     std::vector<cs_insn*>& bodyInsns,
                                     uint64_t& exitTarget,
                                     bool& endsInReturn) -> void {
                    bodyInsns.clear();
                    exitTarget = 0;
                    endsInReturn = false;
                    uint64_t cur = bodyStart;
                    while (true) {
                        auto it = insnAt.find(cur);
                        if (it == insnAt.end()) break;
                        cs_insn* in = it->second;
                        if (cur != bodyStart && caseTargets.count(cur)) break;
                        bool isCall, isJump, isCond, isTerm;
                        IsControlFlow(*in, isCall, isJump, isCond, isTerm);
                        bodyInsns.push_back(in);
                        // Check JMP first — IsControlFlow marks JMP as
                        // BOTH isJump and isTerm, but for our purposes an
                        // unconditional JMP is a redirection (with exit
                        // target captured) rather than a return.
                        if (isJump && !isCond) {
                            const cs_x86& xx = in->detail->x86;
                            if (xx.op_count >= 1
                                && xx.operands[0].type == X86_OP_IMM)
                                exitTarget = (uint64_t) xx.operands[0].imm;
                            break;
                        }
                        if (isTerm) { endsInReturn = true; break; }
                        auto nit = std::next(it);
                        if (nit == insnAt.end()) break;
                        cur = nit->first;
                        if (bodyInsns.size() > 64) break;
                    }
                };
                for (auto& [_v, tg] : jtCases) {
                    std::vector<cs_insn*> b; uint64_t e; bool r;
                    walkBody(tg, b, e, r);
                    if (e) jmpDestCount[e]++;
                }
                uint64_t epilogVA = 0;
                int epilogCount = 0;
                for (auto& [d, n] : jmpDestCount) {
                    if (n > epilogCount) { epilogCount = n; epilogVA = d; }
                }
                auto renderBody2 = [&](uint64_t bodyStart,
                                        int caseIndent) -> std::vector<std::string> {
                    std::vector<std::string> lines;
                    std::vector<cs_insn*> body;
                    uint64_t exitT; bool endsInReturn;
                    walkBody(bodyStart, body, exitT, endsInReturn);
                    cs_insn* localPrev = nullptr;
                    for (cs_insn* in : body) {
                        cfgHidden[in->address] = true;
                        bool isCall, isJump, isCond, isTerm;
                        IsControlFlow(*in, isCall, isJump, isCond, isTerm);
                        if (isJump && !isCond && exitT) continue;
                        const cs_insn* flagPrev2 = nullptr;
                        auto fitL = flagSetterOf.find(in->address);
                        if (fitL != flagSetterOf.end()) flagPrev2 = fitL->second;
                        std::string pc = LiftPseudo(handle, *in, localPrev,
                                                      flagPrev2, labelOf,
                                                      nameCache, ripDataNames,
                                                      imageBase);
                        // Mirror the main loop's annotation pipeline so
                        // CALLs inside switch case bodies get args + vcall
                        // slot + callee-hint comments. Otherwise the
                        // inline-arg post-pass has nothing to grab from.
                        if (in->id == X86_INS_CALL && !pc.empty()) {
                            pc += callArgMarker(in);
                            auto ait = callArgsAt.find(in->address);
                            if (ait != callArgsAt.end()) {
                                const auto& ca = ait->second;
                                std::vector<std::string> parts;
                                if (!ca.rcx.empty()) parts.push_back("rcx=" + ca.rcx);
                                if (!ca.rdx.empty()) parts.push_back("rdx=" + ca.rdx);
                                if (!ca.r8.empty())  parts.push_back("r8="  + ca.r8);
                                if (!ca.r9.empty())  parts.push_back("r9="  + ca.r9);
                                // DEFECT 4: Win64 args 5+ travel on the stack at
                                // [rsp+0x20], [rsp+0x28], ... Omitting them under-reported
                                // arity -- sub_18051C8B0 takes SIX args but only four were
                                // shown, so a hand-written 4-arg call passes garbage for the
                                // flag driving an internal check.
                                for (size_t si = 0; si < ca.stackArgs.size(); si++) {
                                    char sb[80];
                                    std::snprintf(sb, sizeof(sb), "[rsp+0x%llX]=",
                                                  (unsigned long long)(0x20 + si * 8));
                                    parts.push_back(std::string(sb)
                                        + (ca.stackArgs[si].empty() ? "?" : ca.stackArgs[si]));
                                }
                                if (!parts.empty()) {
                                    pc += "   /* args: ";
                                    for (size_t kk = 0; kk < parts.size(); kk++) {
                                        if (kk) pc += ", ";
                                        pc += parts[kk];
                                    }
                                    if (ca.arityUncertain)
                                        pc += std::string(", ...? [arity UNCERTAIN: arg setup not visible -- ")
                                              + (ca.uncertainCause[0] ? ca.uncertainCause
                                                                      : "the scan window ran out")
                                              + "]";
                                    pc += " */";
                                }
                            }
                        }
                        if (!pc.empty()) {
                            std::string indent;
                            for (int k = 0; k < caseIndent; k++) indent += "    ";
                            lines.push_back(indent + pc);
                        }
                        localPrev = in;
                    }
                    std::string tail;
                    for (int k = 0; k < caseIndent; k++) tail += "    ";
                    if (endsInReturn) {
                        // already includes "return;"
                    } else if (exitT == epilogVA && epilogVA != 0) {
                        // The exit converges to the switch's shared merge
                        // point — natural `break;` even if that merge is
                        // itself just the function epilog. The original
                        // source almost certainly wrote `break;` and let
                        // the function's `return` statement land after
                        // the switch's closing brace.
                        tail += "break;";
                        lines.push_back(tail);
                    } else if (exitT != 0 && isReturnTarget(exitT)) {
                        // The exit jumps to a return-only block that's
                        // NOT the switch's primary merge (e.g. a second
                        // return site within the function). Render as
                        // direct return.
                        tail += "return;";
                        lines.push_back(tail);
                    } else if (exitT != 0) {
                        char gbuf[64];
                        auto loIt2 = labelOf.find(exitT);
                        if (loIt2 != labelOf.end()) {
                            std::snprintf(gbuf, sizeof(gbuf), "goto %s;",
                                          loIt2->second.c_str());
                        } else {
                            std::snprintf(gbuf, sizeof(gbuf), "goto loc_%llX;",
                                          (unsigned long long) exitT);
                        }
                        tail += gbuf;
                        lines.push_back(tail);
                    }
                    return lines;
                };
                // Switch selector. Resolve the index register to the expression
                // it holds AT THE DISPATCH, not to its name at function entry --
                // the register is routinely rebound in between, and printing the
                // entry name silently renames the dispatched value (see the
                // ResolveRegExprAt comment: `switch (p1)` for a dispatch on
                // `*(s32*)(*(u64*)(p1+0x18) + 0x5B460)`).
                const char* swRegRaw = cs_reg_name(handle, (x86_reg) idxReg64);
                if (!swRegRaw) swRegRaw = "<reg>";
                std::string swReg = ResolveRegExprAt(handle, insnAt, idxReg64,
                                                     movsxdIns ? movsxdIns->address
                                                               : term->address,
                                                     3, labelOf, nameCache,
                                                     ripDataNames, imageBase, paramUsed);
                if (swReg.empty()) swReg = swRegRaw;
                // Never publish a constant as the dispatch value.
                std::string swNote;
                if (IsNumericLiteralExpr(swReg)) {
                    swReg = swRegRaw;
                    swNote = "  /* selector provenance unresolved: shown as the raw"
                             " register at the jump */";
                }
                swNote += twoLevelNote;   // clean note for a two-level/byte-indexed image-base table
                std::ostringstream sw;
                sw << "switch (" << swReg << ")" << swNote << " {  /* jump-table @ +0x"
                   << std::hex << jtRva << std::dec << " */";
                for (size_t li = 0; li < jtCases.size(); li++) {
                    {
                        int64_t cv = jtCases[li].first;
                        sw << "\n    case " << cv << ":";
                        // ASCII-printable hint — Ghidra renders these as
                        // char-literals; we annotate so the reader sees
                        // both the numeric and char form. Skip control
                        // chars and the dispatch index range (≤ 0x20)
                        // which would just be misleading.
                        if (cv >= 0x21 && cv <= 0x7E && cv != '\'' && cv != '\\') {
                            sw << "  // '" << (char) cv << "'";
                        }
                    }
                    auto bodyLines = renderBody2(jtCases[li].second, 2);
                    if (bodyLines.empty()) {
                        // Empty body — likely jumps directly to epilog
                        // or another case body that was already rendered.
                        sw << "\n        // falls through";
                    } else {
                        for (auto& bl : bodyLines) sw << "\n" << bl;
                    }
                }
                if (defaultVA) {
                    sw << "\n    default:";
                    auto bodyLines = renderBody2(defaultVA, 2);
                    if (bodyLines.empty()) {
                        char gbuf[80];
                        auto loIt3 = labelOf.find(defaultVA);
                        if (loIt3 != labelOf.end()) {
                            std::snprintf(gbuf, sizeof(gbuf),
                                          "        goto %s;",
                                          loIt3->second.c_str());
                        } else {
                            std::snprintf(gbuf, sizeof(gbuf),
                                          "        goto loc_%llX;",
                                          (unsigned long long) defaultVA);
                        }
                        sw << "\n" << gbuf;
                    } else {
                        for (auto& bl : bodyLines) sw << "\n" << bl;
                    }
                }
                sw << "\n}";
                // Hide all the instructions in [bb, term.end), the dispatch
                // logic itself.
                for (auto it = insnAt.lower_bound(bb);
                     it != insnAt.end() && it->first <= term->address; ++it) {
                    cfgHidden[it->first] = true;
                }
                // Park the switch prefix at bb (the first dispatch insn).
                cfgPrefix[bb] = sw.str();
                jtConsumed.insert(bb);
                // Hide the resolved jump-table DATA bytes: for an image-base table embedded in .text the
                // recursive-descent sweep decoded them as bogus instructions that otherwise leak into the
                // nearest label block (`loc_XXXX: <unmodeled: xchg> ...`). Suppress that whole range so the
                // listing stops at the real dispatch, not in the middle of the table.
                if (jtDataEndRva > jtRva) {
                    uint64_t dLo = imageBase + jtRva, dHi = imageBase + jtDataEndRva;
                    for (auto it = insnAt.lower_bound(dLo); it != insnAt.end() && it->first < dHi; ++it)
                        cfgHidden[it->first] = true;
                }
            }
        }

        // ---- Switch-chain detection ----
        //
        // The MSVC compiler emits sparse / small `switch` statements as a
        // linear chain of subtract-and-test instructions instead of a
        // jump table. Pattern (on x64):
        //
        //   bb_0:  sub r9d, 0x6        ; consumes case `6`
        //          je   case_6_body
        //   bb_1:  sub r9d, 0x6        ; consumes another 6 (total = 12)
        //          je   case_12_body
        //   bb_2:  sub r9d, 0x2        ; total = 14
        //          je   case_14_body
        //   ...
        //
        // After the chain, the residual is compared against the LAST case
        // value (and jumps to "default"). Each `sub/je` body is a
        // separate target.
        //
        // Detection: a run of ≥3 consecutive BBs where each BB is exactly
        // `sub <reg>, imm + je <target>` (modulo flag-preserving move
        // helpers) and the same `<reg>` is used throughout. We compute the
        // running sum of immediates from the chain head and produce a
        // synthetic `switch (<reg>) { case K: goto <target>; ... }` block.
        // The original sub/je pairs get hidden via cfgHidden.
        {
            // Build per-BB info: is this BB a chain link? If yes, capture
            // (reg, immediateSubtractedFromIt, jumpTargetOnZero).
            struct ChainLink {
                bool     valid = false;
                unsigned reg = 0;
                int32_t  imm = 0;
                uint64_t tgt = 0;
                cs_insn* subIns = nullptr;
                cs_insn* jccIns = nullptr;
            };
            std::map<uint64_t, ChainLink> chainAt;
            for (uint64_t bb : bbStarts) {
                uint64_t nb = nextBbStart(bb);
                // Iterate insns in this BB.
                cs_insn* subI = nullptr;
                cs_insn* jccI = nullptr;
                int insnCount = 0;
                for (auto it = insnAt.lower_bound(bb);
                     it != insnAt.end() && it->first < nb; ++it) {
                    insnCount++;
                    cs_insn* ins2 = it->second;
                    if (ins2->id == X86_INS_SUB
                        && ins2->detail->x86.op_count == 2
                        && ins2->detail->x86.operands[0].type == X86_OP_REG
                        && ins2->detail->x86.operands[1].type == X86_OP_IMM) {
                        subI = ins2;
                    } else if (ins2->id == X86_INS_JE && subI != nullptr) {
                        jccI = ins2;
                        break;
                    }
                }
                if (insnCount > 3) continue;   // chain links are short
                if (!subI || !jccI) continue;
                const cs_x86& sx = subI->detail->x86;
                const cs_x86& jx = jccI->detail->x86;
                if (jx.op_count == 0 || jx.operands[0].type != X86_OP_IMM) continue;
                ChainLink cl;
                cl.valid = true;
                cl.reg = sx.operands[0].reg;
                cl.imm = (int32_t) sx.operands[1].imm;
                cl.tgt = (uint64_t) jx.operands[0].imm;
                cl.subIns = subI;
                cl.jccIns = jccI;
                chainAt[bb] = cl;
            }
            // Walk bbStarts forming maximal chains.
            std::set<uint64_t> consumed;
            for (size_t bi = 0; bi < bbStarts.size(); bi++) {
                uint64_t head = bbStarts[bi];
                if (consumed.count(head)) continue;
                auto ch = chainAt.find(head);
                if (ch == chainAt.end()) continue;
                unsigned chainReg = ch->second.reg;
                // Gather links sharing the same register.
                std::vector<std::pair<uint64_t,ChainLink>> links;
                size_t bj = bi;
                while (bj < bbStarts.size()) {
                    auto cj = chainAt.find(bbStarts[bj]);
                    if (cj == chainAt.end()) break;
                    if (cj->second.reg != chainReg) break;
                    links.push_back({ bbStarts[bj], cj->second });
                    bj++;
                }
                if (links.size() < 3) continue;
                // Compute case values (running cumulative sums).
                std::vector<std::pair<int64_t,uint64_t>> cases;   // (caseValue, targetVA)
                int64_t acc = 0;
                for (auto& [bbAddr, link] : links) {
                    acc += link.imm;
                    cases.push_back({ acc, link.tgt });
                }
                // ---- Trailing `cmp <reg>, K` link -----------------------------
                // MSVC closes a sub/je chain by comparing the RESIDUAL against
                // the final case value instead of subtracting again:
                //     sub edx,1 / je case_5
                //     cmp edx,1 / jne default        <-- this is case 6 (acc 5 + 1)
                // Omitting this link was not merely incomplete, it FABRICATED
                // control flow. The chain hides every `sub`, so the register still
                // carried its entry-time name when the generic if-printer reached
                // the leftover `cmp`; MCC+0x1E4C28 therefore printed a trailing
                //     if (p2 == 0x1) { lVar = L"haloreach\\haloreach.dll"; }
                // for what is really `case 6:`. A reader concludes the engine id 1
                // maps to haloreach when 1 is in fact a different title entirely.
                // Fold the terminator in as a real case, and record where control
                // goes when NOTHING matches so the switch can close with a
                // `default:` instead of silently falling into the next block.
                uint64_t tailBodyVA = 0, tailDefaultVA = 0;
                int64_t  tailCaseVal = 0;
                cs_insn* tailCmp = nullptr; cs_insn* tailJcc = nullptr;
                if (bj < bbStarts.size()) {
                    uint64_t tb = bbStarts[bj], tnb = nextBbStart(bbStarts[bj]);
                    cs_insn* cmpI = nullptr; cs_insn* jccI = nullptr; int cnt = 0;
                    for (auto it = insnAt.lower_bound(tb);
                         it != insnAt.end() && it->first < tnb; ++it) {
                        cnt++;
                        cs_insn* in2 = it->second;
                        const cs_x86& xx = in2->detail->x86;
                        if (in2->id == X86_INS_CMP && xx.op_count == 2
                            && xx.operands[0].type == X86_OP_REG
                            && xx.operands[0].reg == chainReg
                            && xx.operands[1].type == X86_OP_IMM) {
                            cmpI = in2;
                        } else if ((in2->id == X86_INS_JE || in2->id == X86_INS_JNE) && cmpI) {
                            jccI = in2; break;
                        }
                    }
                    if (cmpI && jccI && cnt <= 3
                        && jccI->detail->x86.op_count >= 1
                        && jccI->detail->x86.operands[0].type == X86_OP_IMM) {
                        uint64_t jt = (uint64_t) jccI->detail->x86.operands[0].imm;
                        uint64_t ft = 0;                        // fallthrough of the jcc
                        auto jit = insnAt.find(jccI->address);
                        if (jit != insnAt.end()) {
                            auto n2 = std::next(jit);
                            if (n2 != insnAt.end()) ft = n2->first;
                        }
                        int64_t k = (int64_t) cmpI->detail->x86.operands[1].imm;
                        if (jccI->id == X86_INS_JE) { tailBodyVA = jt; tailDefaultVA = ft; }
                        else                        { tailBodyVA = ft; tailDefaultVA = jt; }
                        if (tailBodyVA) {
                            tailCaseVal = acc + k;
                            tailCmp = cmpI; tailJcc = jccI;
                            // Register the tail body as a case target so sibling
                            // bodies stop walking at it and the epilog vote sees it.
                            cases.push_back({ tailCaseVal, tailBodyVA });
                        }
                    }
                }
                // Collect the set of every case-target so we know when a
                // case body falls into another case's start (we'll stop
                // walking there to avoid double-rendering).
                std::set<uint64_t> caseTargets;
                for (auto& c : cases) caseTargets.insert(c.second);
                // Find the "common epilog" — the most frequent jump
                // destination from case bodies. A jmp to this address
                // from inside a case body becomes `break;`.
                std::map<uint64_t, int> jmpDestCount;
                auto walkCaseBody = [&](uint64_t bodyStart,
                                        std::vector<cs_insn*>& bodyInsns,
                                        uint64_t& exitTarget,
                                        bool& endsInReturn) -> void {
                    bodyInsns.clear();
                    exitTarget = 0;
                    endsInReturn = false;
                    uint64_t cur = bodyStart;
                    while (true) {
                        auto it = insnAt.find(cur);
                        if (it == insnAt.end()) break;
                        cs_insn* in = it->second;
                        // Stop if we've wandered into another case start
                        // (other than the one we're walking).
                        if (cur != bodyStart && caseTargets.count(cur)) break;
                        // Stop on terminators.
                        bool isCall, isJump, isCond, isTerm;
                        IsControlFlow(*in, isCall, isJump, isCond, isTerm);
                        bodyInsns.push_back(in);
                        if (isTerm) { endsInReturn = true; break; }
                        if (isJump && !isCond) {
                            // unconditional jmp — record its target
                            const cs_x86& xx = in->detail->x86;
                            if (xx.op_count >= 1
                                && xx.operands[0].type == X86_OP_IMM)
                                exitTarget = (uint64_t) xx.operands[0].imm;
                            break;
                        }
                        // Move to next sequential insn.
                        auto nit = std::next(it);
                        if (nit == insnAt.end()) break;
                        cur = nit->first;
                        // Defensive cap to avoid runaway walks.
                        if (bodyInsns.size() > 64) break;
                    }
                };
                // First pre-pass: walk all bodies just to count exit-jmp
                // destinations, so we can identify the common epilog.
                for (auto& [caseVal, tgt] : cases) {
                    std::vector<cs_insn*> body;
                    uint64_t exitT; bool retE;
                    walkCaseBody(tgt, body, exitT, retE);
                    if (exitT) jmpDestCount[exitT]++;
                }
                uint64_t epilogVA = 0;
                int epilogCount = 0;
                for (auto& [d, n] : jmpDestCount) {
                    if (n > epilogCount) { epilogCount = n; epilogVA = d; }
                }
                // Helper: render one case body as a vector of indented
                // pseudo-C lines. Uses the existing LiftPseudo helper
                // for consistency with the rest of the body. Marks every
                // insn we render so the flat loop hides them.
                // Epilog-shape predicate (mirrors the prolog/epilog hider
                // in the pretty-pass — that pass runs AFTER us so its
                // cfgHidden marks aren't visible here yet). When a case
                // body falls through into the function's true tail, the
                // walkCaseBody return-trace pulls every epilog insn in
                // with it; without this skip, every case body ends with
                // `local_C0 ^= rsp; __security_check_cookie(...); lVar = (rsp+0xN);
                // rsp = lVar; lVar = pop(); ... return lVarN;`.
                auto isEpilogShape = [&](cs_insn* p) -> bool {
                    if (!p || !p->detail) return false;
                    unsigned id = p->id;
                    const cs_x86& x = p->detail->x86;
                    auto isNvGp = [](unsigned r) {
                        return r == X86_REG_RBX || r == X86_REG_RBP
                            || r == X86_REG_RSI || r == X86_REG_RDI
                            || r == X86_REG_R12 || r == X86_REG_R13
                            || r == X86_REG_R14 || r == X86_REG_R15;
                    };
                    // add/sub rsp, imm
                    if ((id == X86_INS_ADD || id == X86_INS_SUB)
                        && x.op_count == 2
                        && x.operands[0].type == X86_OP_REG
                        && x.operands[0].reg == X86_REG_RSP
                        && x.operands[1].type == X86_OP_IMM) return true;
                    // pop NV-reg
                    if (id == X86_INS_POP && x.op_count == 1
                        && x.operands[0].type == X86_OP_REG
                        && isNvGp(x.operands[0].reg)) return true;
                    // lea r11, [rsp+N]  (stack-restore alias setup)
                    if (id == X86_INS_LEA && x.op_count == 2
                        && x.operands[0].type == X86_OP_REG
                        && x.operands[0].reg == X86_REG_R11
                        && x.operands[1].type == X86_OP_MEM
                        && x.operands[1].mem.base == X86_REG_RSP) return true;
                    // mov rsp, r11  (restore rsp from alias)
                    if (id == X86_INS_MOV && x.op_count == 2
                        && x.operands[0].type == X86_OP_REG
                        && x.operands[0].reg == X86_REG_RSP
                        && x.operands[1].type == X86_OP_REG
                        && x.operands[1].reg == X86_REG_R11) return true;
                    // mov NV-reg, [rsp+N] / [r11+N] (NV-reg restore)
                    if (id == X86_INS_MOV && x.op_count == 2
                        && x.operands[0].type == X86_OP_REG
                        && isNvGp(x.operands[0].reg)
                        && x.operands[1].type == X86_OP_MEM
                        && (x.operands[1].mem.base == X86_REG_RSP
                            || x.operands[1].mem.base == X86_REG_R11)) return true;
                    // xor rcx, rsp (security cookie XOR)
                    if (id == X86_INS_XOR && x.op_count == 2
                        && x.operands[0].type == X86_OP_REG
                        && x.operands[0].reg == X86_REG_RCX
                        && x.operands[1].type == X86_OP_REG
                        && x.operands[1].reg == X86_REG_RSP) return true;
                    // mov rcx, [rsp+N] / [rbp+N] (load saved cookie)
                    if (id == X86_INS_MOV && x.op_count == 2
                        && x.operands[0].type == X86_OP_REG
                        && x.operands[0].reg == X86_REG_RCX
                        && x.operands[1].type == X86_OP_MEM
                        && (x.operands[1].mem.base == X86_REG_RSP
                            || x.operands[1].mem.base == X86_REG_RBP)) return true;
                    // movaps/movups/movdqa/movdqu NV-XMM, [rsp+N]/[r11+N] (XMM restore)
                    if ((id == X86_INS_MOVAPS || id == X86_INS_MOVUPS
                         || id == X86_INS_MOVDQA || id == X86_INS_MOVDQU)
                        && x.op_count == 2
                        && x.operands[0].type == X86_OP_REG
                        && x.operands[1].type == X86_OP_MEM
                        && (x.operands[1].mem.base == X86_REG_RSP
                            || x.operands[1].mem.base == X86_REG_R11)) {
                        unsigned r = x.operands[0].reg;
                        if (r == X86_REG_XMM6  || r == X86_REG_XMM7
                         || r == X86_REG_XMM8  || r == X86_REG_XMM9
                         || r == X86_REG_XMM10 || r == X86_REG_XMM11
                         || r == X86_REG_XMM12 || r == X86_REG_XMM13
                         || r == X86_REG_XMM14 || r == X86_REG_XMM15) return true;
                    }
                    return false;
                };
                // call __security_check_cookie — only safe to drop when
                // the immediately-prior insn (within this case body) was
                // an epilog-shape insn. Otherwise it's a real call we'd
                // be dropping by mistake.
                auto isSecurityCookieCall = [&](cs_insn* p, cs_insn* prev) -> bool {
                    if (!p || !p->detail || !prev) return false;
                    if (p->id != X86_INS_CALL) return false;
                    const cs_x86& x = p->detail->x86;
                    if (x.op_count != 1
                        || x.operands[0].type != X86_OP_IMM) return false;
                    // We don't have the symbol name handy without a bridge
                    // round-trip; rely on the structural cue that the
                    // previous insn was epilog-shaped (xor rcx,rsp or the
                    // mov rcx,[rsp+N] cookie load).
                    return isEpilogShape(prev);
                };

                auto renderBody = [&](uint64_t bodyStart,
                                       int caseIndent) -> std::vector<std::string> {
                    std::vector<std::string> lines;
                    std::vector<cs_insn*> body;
                    uint64_t exitT; bool endsInReturn;
                    walkCaseBody(bodyStart, body, exitT, endsInReturn);
                    cs_insn* localPrev = nullptr;
                    cs_insn* lastRaw   = nullptr;  // for cookie-call heuristic
                    for (cs_insn* in : body) {
                        cfgHidden[in->address] = true;
                        // Skip prolog/epilog patterns that get pulled in when
                        // the case body falls through to the function tail.
                        if (isEpilogShape(in)
                            || isSecurityCookieCall(in, lastRaw)) {
                            lastRaw = in;
                            continue;
                        }
                        lastRaw = in;
                        bool isCall, isJump, isCond, isTerm;
                        IsControlFlow(*in, isCall, isJump, isCond, isTerm);
                        if (isJump && !isCond && exitT) continue;
                        const cs_insn* flagPrev2 = nullptr;
                        auto fitL = flagSetterOf.find(in->address);
                        if (fitL != flagSetterOf.end()) flagPrev2 = fitL->second;
                        std::string pc = LiftPseudo(handle, *in, localPrev,
                                                      flagPrev2, labelOf,
                                                      nameCache, ripDataNames,
                                                      imageBase);
                        // Mirror the main loop's CALL-args annotation so
                        // calls inside the linear-chain switch's case
                        // bodies get inlined args via the post-pass.
                        if (in->id == X86_INS_CALL && !pc.empty()) {
                            pc += callArgMarker(in);
                            auto ait = callArgsAt.find(in->address);
                            if (ait != callArgsAt.end()) {
                                const auto& ca = ait->second;
                                std::vector<std::string> parts;
                                if (!ca.rcx.empty()) parts.push_back("rcx=" + ca.rcx);
                                if (!ca.rdx.empty()) parts.push_back("rdx=" + ca.rdx);
                                if (!ca.r8.empty())  parts.push_back("r8="  + ca.r8);
                                if (!ca.r9.empty())  parts.push_back("r9="  + ca.r9);
                                // DEFECT 4: Win64 args 5+ travel on the stack at
                                // [rsp+0x20], [rsp+0x28], ... Omitting them under-reported
                                // arity -- sub_18051C8B0 takes SIX args but only four were
                                // shown, so a hand-written 4-arg call passes garbage for the
                                // flag driving an internal check.
                                for (size_t si = 0; si < ca.stackArgs.size(); si++) {
                                    char sb[80];
                                    std::snprintf(sb, sizeof(sb), "[rsp+0x%llX]=",
                                                  (unsigned long long)(0x20 + si * 8));
                                    parts.push_back(std::string(sb)
                                        + (ca.stackArgs[si].empty() ? "?" : ca.stackArgs[si]));
                                }
                                if (!parts.empty()) {
                                    pc += "   /* args: ";
                                    for (size_t kk = 0; kk < parts.size(); kk++) {
                                        if (kk) pc += ", ";
                                        pc += parts[kk];
                                    }
                                    if (ca.arityUncertain)
                                        pc += std::string(", ...? [arity UNCERTAIN: arg setup not visible -- ")
                                              + (ca.uncertainCause[0] ? ca.uncertainCause
                                                                      : "the scan window ran out")
                                              + "]";
                                    pc += " */";
                                }
                            }
                        }
                        if (!pc.empty()) {
                            std::string indent;
                            for (int k = 0; k < caseIndent; k++) indent += "    ";
                            lines.push_back(indent + pc);
                        }
                        localPrev = in;
                    }
                    // Append the break/return.
                    std::string tail;
                    for (int k = 0; k < caseIndent; k++) tail += "    ";
                    if (endsInReturn) {
                        // The terminator was a RET — body already includes
                        // "return;" via LiftPseudo, no extra line needed.
                    } else if (exitT == epilogVA && epilogVA != 0) {
                        tail += "break;";
                        lines.push_back(tail);
                    } else if (exitT != 0) {
                        // Non-epilog jmp; preserve as goto so the user
                        // can find where it goes.
                        char gbuf[64];
                        auto loIt2 = labelOf.find(exitT);
                        if (loIt2 != labelOf.end()) {
                            std::snprintf(gbuf, sizeof(gbuf), "goto %s;",
                                          loIt2->second.c_str());
                        } else {
                            std::snprintf(gbuf, sizeof(gbuf), "goto loc_%llX;",
                                          (unsigned long long) exitT);
                        }
                        tail += gbuf;
                        lines.push_back(tail);
                    }
                    return lines;
                };
                // Build the inlined switch block as a single multi-line
                // string parked at cfgPrefix[head].
                // ---- Resolve the discriminant to the register's DOMINATING
                // load, not the raw register name. A two-part comparison chain
                // split by `cmp r,K; jg .hi` — where the high half sits after an
                // intervening CALL in address order (e.g. a type-8 handler call)
                // — would otherwise have its high-half `switch(reg)` mis-renamed
                // by the LINEAR (address-order) naming pass to a clobbered /
                // post-CALL pseudo-var (the `switch(iVar3)` bug). Naming the
                // discriminant from the register's initial def makes BOTH halves
                // render with the true switch input identically. Falls back to
                // the raw register name when there's no simple MOV def. ----
                std::string discExpr;
                {
                    cs_insn* defIns = nullptr; cs_insn* defPrev = nullptr; cs_insn* scanPrev = nullptr;
                    for (auto it = insnAt.begin(); it != insnAt.end() && it->first < head; ++it) {
                        cs_insn* in2 = it->second;
                        const cs_x86& xx = in2->detail->x86;
                        if (in2->id == X86_INS_MOV && xx.op_count == 2
                            && xx.operands[0].type == X86_OP_REG
                            && xx.operands[0].reg == chainReg) {
                            defIns = in2; defPrev = scanPrev;   // keep the LAST (dominating) def
                        }
                        scanPrev = in2;
                    }
                    if (defIns) {
                        const cs_insn* fp = nullptr;
                        auto fit = flagSetterOf.find(defIns->address);
                        if (fit != flagSetterOf.end()) fp = fit->second;
                        std::string lifted = LiftPseudo(handle, *defIns, defPrev, fp,
                                                        labelOf, nameCache, ripDataNames, imageBase);
                        size_t eq = lifted.find(" = ");
                        if (eq != std::string::npos) {
                            std::string rhs = lifted.substr(eq + 3);
                            while (!rhs.empty() && (rhs.back() == ';' || rhs.back() == ' ')) rhs.pop_back();
                            // Adopt only a clean, side-effect-free sub-expression.
                            if (!rhs.empty() && rhs.find("call") == std::string::npos)
                                discExpr = rhs;
                        }
                    }
                }
                const char* regNameRaw = cs_reg_name(handle, chainReg);
                if (!regNameRaw) regNameRaw = "<reg>";
                std::string regName = discExpr.empty() ? std::string(regNameRaw) : discExpr;
                // Prefer the full provenance chain when it resolves to something
                // more specific than the bare register (same rebinding hazard as
                // the jump-table selector above).
                {
                    std::string prov = ResolveRegExprAt(handle, insnAt,
                                          RegTo64Canon(chainReg), head, 3,
                                          labelOf, nameCache, ripDataNames,
                                          imageBase, paramUsed);
                    const char* c64 = cs_reg_name(handle, (x86_reg) RegTo64Canon(chainReg));
                    if (!prov.empty() && prov != (c64 ? c64 : "") && prov != regNameRaw
                        && !IsNumericLiteralExpr(prov))
                        regName = prov;
                }
                // A decrement chain cannot be dispatching on a constant. When the
                // discriminant resolves to a literal the walk crossed a path
                // boundary, so say the provenance is unknown instead of printing
                // `switch (0x1) { case 6: ... }`.
                std::string chainNote;
                if (IsNumericLiteralExpr(regName)) {
                    regName = regNameRaw;
                    chainNote = "  /* selector provenance unresolved: shown as the raw"
                                " register at the chain head */";
                }
                std::ostringstream sw;
                sw << "switch (" << regName << ")" << chainNote << " {";
                for (size_t li = 0; li < links.size(); li++) {
                    auto& [bbAddr, link] = links[li];
                    consumed.insert(bbAddr);
                    cfgHidden[link.subIns->address] = true;
                    cfgHidden[link.jccIns->address] = true;
                    // Hide the case-target BB label so it doesn't
                    // re-appear at its original location.
                    if (labelOf.count(link.tgt)) {
                        // Leave the label in labelOf — we just don't emit
                        // it because all of the BB's insns are hidden.
                    }
                    {
                        int64_t cv = cases[li].first;
                        sw << "\n    case " << cv << ":";
                        if (cv >= 0x21 && cv <= 0x7E && cv != '\'' && cv != '\\') {
                            sw << "  // '" << (char) cv << "'";
                        }
                    }
                    auto bodyLines = renderBody(link.tgt, 2);
                    for (auto& bl : bodyLines) sw << "\n" << bl;
                }
                // Emit the folded `cmp <reg>, K` terminator as its own case, then
                // close the switch with an explicit `default:` so no path can
                // silently fall out of the switch into whatever block happens to
                // be printed next.
                if (tailCmp && tailJcc && tailBodyVA) {
                    sw << "\n    case " << tailCaseVal << ":";
                    if (tailCaseVal >= 0x21 && tailCaseVal <= 0x7E
                        && tailCaseVal != '\'' && tailCaseVal != '\\')
                        sw << "  // '" << (char) tailCaseVal << "'";
                    auto tl = renderBody(tailBodyVA, 2);
                    for (auto& bl : tl) sw << "\n" << bl;
                    cfgHidden[tailCmp->address] = true;
                    cfgHidden[tailJcc->address] = true;
                    // The if-then pass ran earlier and may already have turned
                    // this same jcc into `if (<cond>) { ... }`. That header is
                    // now a lie -- the comparison it names is the switch
                    // dispatch, which we have just rendered as `case N:`.
                    // Retract the header, its closing brace, and the indent it
                    // added, so the block it wrapped is not presented as
                    // conditional on a test that no longer appears.
                    auto ifIt = ifThenRegion.find(tailJcc->address);
                    if (ifIt != ifThenRegion.end()) {
                        uint64_t tS = ifIt->second.first, aE = ifIt->second.second;
                        cfgPrefix.erase(tS);
                        auto sfIt = cfgSuffix.find(aE);
                        if (sfIt != cfgSuffix.end()) {
                            // Remove exactly one accumulated `}`.
                            std::string& sv = sfIt->second;
                            size_t nl = sv.rfind("\n}");
                            if (nl != std::string::npos) sv.erase(nl);
                            else if (sv == "}")          cfgSuffix.erase(sfIt);
                        }
                        for (auto it3 = insnAt.lower_bound(tS);
                             it3 != insnAt.end() && it3->first < aE; ++it3)
                            if (cfgIndent[it3->first] > 0) cfgIndent[it3->first] -= 1;
                    }
                    if (tailDefaultVA) {
                        char gbuf[80];
                        auto loIt4 = labelOf.find(tailDefaultVA);
                        if (loIt4 != labelOf.end())
                            std::snprintf(gbuf, sizeof(gbuf), "        goto %s;",
                                          loIt4->second.c_str());
                        else
                            std::snprintf(gbuf, sizeof(gbuf), "        goto loc_%llX;",
                                          (unsigned long long) tailDefaultVA);
                        sw << "\n    default:\n" << gbuf;
                    }
                }
                sw << "\n}";
                cfgPrefix[head] = sw.str();
                // Suffix `}` would close the switch — but our prefix
                // already closes it. Leave no extra suffix.
                // Mark consumed so outer loops don't re-walk these.
                for (auto& [bbAddr, _l] : links) consumed.insert(bbAddr);
                if (tailCmp && bj < bbStarts.size()) { consumed.insert(bbStarts[bj]); bj++; }
                // The epilog BB is also hidden if it's just bookkeeping
                // (rare).
                bi = bj - 1;  // skip past consumed range
            }
        }

        // ---- do-while loop detection ----
        // Find back-edges: a BB whose terminator is a conditional jcc to
        // an address ≤ the BB's own start. Render as:
        //   do {
        //       <body>
        //   } while (cond);
        // The body decorations (if-then-else inside the loop) have already
        // been applied; we just wrap with an outer do/while and indent.
        // Skip when an outer wrap would conflict with an existing prefix
        // at the loop head (e.g. an "if (...) {" that thought it owned
        // that address). That case is rare for simple loops.
        for (uint64_t bb : bbStarts) {
            cs_insn* term = terminator[bb];
            if (!term) continue;
            bool isCall, isJump, isCond, isTerm;
            IsControlFlow(*term, isCall, isJump, isCond, isTerm);
            if (!isCond) continue;
            if (cfgHidden.count(term->address)) continue;
            const cs_x86& tx = term->detail->x86;
            if (tx.op_count == 0 || tx.operands[0].type != X86_OP_IMM) continue;
            uint64_t tgt = (uint64_t) tx.operands[0].imm;
            if (tgt > term->address) continue;          // forward branch, not a back-edge
            if (!labelOf.count(tgt)) continue;
            // Conflict check: skip if loop head already has a structured prefix.
            if (cfgPrefix.count(tgt)) continue;
            // Conflict check: skip if any byte in [tgt, term->address) is
            // already hidden in a way that the body would render incoherently.
            // (Hidden jcc/jmp from inner if-then-else is fine; we only worry
            // about prefixes/suffixes that would mis-bracket.)
            bool conflict = false;
            for (auto it = cfgSuffix.upper_bound(tgt);
                 it != cfgSuffix.end() && it->first <= term->address; ++it) {
                // A suffix at a position strictly inside [tgt, term.end)
                // means an inner `}` lands inside our loop body — that's OK
                // as long as it's matched by a prefix that's also inside.
                // We don't enforce strictly; downstream rendering tolerates.
                (void) it;
            }
            (void) conflict;
            // Build the loop condition from the flag setter (same logic
            // as if-then). The jcc means "loop while jcc taken" so we
            // use the NON-inverted predicate.
            cs_insn* fp = nullptr;
            auto fIt = flagSetterOf.find(term->address);
            if (fIt != flagSetterOf.end()) fp = fIt->second;
            cs_insn* prevI = nullptr;
            auto pit = insnAt.find(term->address);
            if (pit != insnAt.begin()) { auto pp = pit; --pp; prevI = pp->second; }
            // Check whether the test's primary register is updated
            // anywhere inside the loop body. If not, the condition is
            // a constant-after-loop-head test (basically `while (true)`
            // with internal early-exits doing the real work). Emit
            // `true` so the reader isn't misled by `while (bVar4 != 0)`
            // where bVar4 was set ONCE before the loop entered.
            auto regUpdatedInBody = [&](unsigned reg) -> bool {
                if (reg == X86_REG_INVALID) return false;
                // Canonicalize: r9/r9d/r9w/r9b all share the same web.
                auto rootOf = [](unsigned r) -> unsigned {
                    switch (r) {
                        case X86_REG_AL: case X86_REG_AH: case X86_REG_AX: case X86_REG_EAX: case X86_REG_RAX: return X86_REG_RAX;
                        case X86_REG_BL: case X86_REG_BH: case X86_REG_BX: case X86_REG_EBX: case X86_REG_RBX: return X86_REG_RBX;
                        case X86_REG_CL: case X86_REG_CH: case X86_REG_CX: case X86_REG_ECX: case X86_REG_RCX: return X86_REG_RCX;
                        case X86_REG_DL: case X86_REG_DH: case X86_REG_DX: case X86_REG_EDX: case X86_REG_RDX: return X86_REG_RDX;
                        case X86_REG_SIL: case X86_REG_SI: case X86_REG_ESI: case X86_REG_RSI: return X86_REG_RSI;
                        case X86_REG_DIL: case X86_REG_DI: case X86_REG_EDI: case X86_REG_RDI: return X86_REG_RDI;
                        case X86_REG_BPL: case X86_REG_BP: case X86_REG_EBP: case X86_REG_RBP: return X86_REG_RBP;
                        case X86_REG_R8B: case X86_REG_R8W: case X86_REG_R8D: case X86_REG_R8:  return X86_REG_R8;
                        case X86_REG_R9B: case X86_REG_R9W: case X86_REG_R9D: case X86_REG_R9:  return X86_REG_R9;
                        case X86_REG_R10B: case X86_REG_R10W: case X86_REG_R10D: case X86_REG_R10: return X86_REG_R10;
                        case X86_REG_R11B: case X86_REG_R11W: case X86_REG_R11D: case X86_REG_R11: return X86_REG_R11;
                        case X86_REG_R12B: case X86_REG_R12W: case X86_REG_R12D: case X86_REG_R12: return X86_REG_R12;
                        case X86_REG_R13B: case X86_REG_R13W: case X86_REG_R13D: case X86_REG_R13: return X86_REG_R13;
                        case X86_REG_R14B: case X86_REG_R14W: case X86_REG_R14D: case X86_REG_R14: return X86_REG_R14;
                        case X86_REG_R15B: case X86_REG_R15W: case X86_REG_R15D: case X86_REG_R15: return X86_REG_R15;
                        default: return r;
                    }
                };
                unsigned target = rootOf(reg);
                uint64_t afterT2 = term->address + term->size;
                for (auto it2 = insnAt.lower_bound(tgt);
                     it2 != insnAt.end() && it2->first < afterT2; ++it2) {
                    cs_insn* in = it2->second;
                    // Skip ONLY the JCC itself. The flag-setter (CMP/
                    // TEST/SUB/INC etc.) may also BE a body update —
                    // `dec rax; jnz loop` has DEC as both the loop
                    // counter mutation AND the predecessor of JNZ.
                    if (in == term) continue;
                    const cs_x86& ix = in->detail->x86;
                    if (ix.op_count < 1) continue;
                    if (ix.operands[0].type != X86_OP_REG) continue;
                    if (rootOf(ix.operands[0].reg) != target) continue;
                    // Pure CMP/TEST don't mutate — skip those.
                    if (in->id == X86_INS_CMP || in->id == X86_INS_TEST) continue;
                    // Mutating opcodes.
                    switch (in->id) {
                        case X86_INS_MOV: case X86_INS_MOVZX: case X86_INS_MOVSX:
                        case X86_INS_LEA: case X86_INS_ADD: case X86_INS_SUB:
                        case X86_INS_INC: case X86_INS_DEC: case X86_INS_AND:
                        case X86_INS_OR:  case X86_INS_XOR: case X86_INS_SHL:
                        case X86_INS_SHR: case X86_INS_SAR: case X86_INS_IMUL:
                        case X86_INS_NOT: case X86_INS_NEG: case X86_INS_ROL:
                        case X86_INS_ROR:
                            return true;
                        default: break;
                    }
                }
                // Also: an indirect CALL or any direct CALL clobbers
                // caller-save regs (RAX, RCX, RDX, R8-R11). If the
                // test reg is one of those AND the body has any CALL,
                // treat as updated (otherwise the reg's value at the
                // back-edge is whatever the callee returned).
                bool isCallerSave = (target == X86_REG_RAX || target == X86_REG_RCX
                                  || target == X86_REG_RDX || target == X86_REG_R8
                                  || target == X86_REG_R9  || target == X86_REG_R10
                                  || target == X86_REG_R11);
                if (isCallerSave) {
                    for (auto it2 = insnAt.lower_bound(tgt);
                         it2 != insnAt.end() && it2->first < afterT2; ++it2) {
                        if (it2->second->id == X86_INS_CALL) return true;
                    }
                }
                return false;
            };
            auto buildLoopCond = [&]() -> std::string {
                cs_insn* p = fp ? fp : prevI;
                if (!p) return "<cond>";
                const cs_x86& px = p->detail->x86;
                std::string predS3 = PredForSetter(
                    JccPredicate(term->id, p->id == X86_INS_TEST), p->id);
                const char* pred = predS3.c_str();
                // Identify the primary register being tested (operand 0
                // for CMP/TEST/arithmetic). If it isn't mutated inside
                // the loop body, the test is dead and the loop is
                // effectively `while (true)` with internal exits.
                unsigned testReg = X86_REG_INVALID;
                if (px.op_count >= 1 && px.operands[0].type == X86_OP_REG)
                    testReg = px.operands[0].reg;
                if (testReg != X86_REG_INVALID && !regUpdatedInBody(testReg)) {
                    return "true";
                }
                if (IsCmpLike(p->id) && px.op_count == 2) {
                    return FormatOp(handle, *p, px.operands[0], &ripDataNames)
                         + " " + pred + " "
                         + FormatOp(handle, *p, px.operands[1], &ripDataNames);
                }
                if (p->id == X86_INS_TEST && px.op_count == 2) {
                    if (px.operands[0].type == X86_OP_REG
                        && px.operands[1].type == X86_OP_REG
                        && px.operands[0].reg == px.operands[1].reg) {
                        return FormatFlagOperand(handle, *p, 0, &ripDataNames, false)
                             + " " + pred;
                    }
                    return "(" + FormatFlagOperand(handle, *p, 0, &ripDataNames, false)
                         + " & " + FormatFlagOperand(handle, *p, 1, &ripDataNames, true)
                         + ") " + pred;
                }
                if ((p->id == X86_INS_DEC || p->id == X86_INS_SUB
                     || p->id == X86_INS_ADD || p->id == X86_INS_INC
                     || p->id == X86_INS_AND || p->id == X86_INS_OR
                     || p->id == X86_INS_XOR)
                    && px.op_count >= 1) {
                    return FormatOp(handle, *p, px.operands[0], &ripDataNames)
                         + " " + pred + " 0";
                }
                // FIX 4(c): raw flag-setter + branch instead of opaque <cond>.
                {
                    std::string raw = p->mnemonic;
                    if (p->op_str[0]) { raw += " "; raw += p->op_str; }
                    return "<flags: " + raw + " | " + std::string(term->mnemonic) + ">";
                }
            };
            // Hide the jcc and emit `do { ... } while (cond);`.
            cfgHidden[term->address] = true;
            // Prepend "do {" to head: if there's no existing prefix, install one.
            std::string doStr = "do {";
            if (cfgPrefix.count(tgt)) {
                // Existing prefix wins (e.g. if-header lands here). Skip.
                cfgHidden[term->address] = false;
                continue;
            }
            cfgPrefix[tgt] = doStr;
            // The suffix goes AT the byte immediately AFTER the terminator.
            uint64_t afterTerm = term->address + term->size;
            std::string whileStr = "} while (" + buildLoopCond() + ");";
            // If a suffix already exists at afterTerm, append (rare).
            if (cfgSuffix.count(afterTerm))
                cfgSuffix[afterTerm] = whileStr + " " + cfgSuffix[afterTerm];
            else
                cfgSuffix[afterTerm] = whileStr;
            // Bump indent on every instruction in [tgt, afterTerm).
            for (auto it = insnAt.lower_bound(tgt);
                 it != insnAt.end() && it->first < afterTerm; ++it) {
                cfgIndent[it->first] += 1;
            }
        }
    }

    // ---- Pretty pass: hide prolog/epilog + xmm round-trips ----
    //
    // Goal: strip the boilerplate that humans don't read — the MSVC
    // stack-save prolog, the matching epilog, no-op xmm round-trips
    // (movups/movdqu through a temp), and the opening bb_0 label.
    //
    // Heuristic (conservative — false positives are visible bugs):
    //
    //   Prolog: scan from fn entry forward. Hide any of:
    //     - mov [rsp+N], r{bx,bp,si,di,12-15}    (NV save)
    //     - mov [r11+N], r{bx,bp,si,di,12-15}    (NV save via r11=rsp alias)
    //     - push r{bx,bp,si,di,12-15}            (NV save via push)
    //     - sub rsp, imm                          (stack reservation)
    //     - mov r11, rsp                          (frame-pointer alias)
    //     - lea rbp, [rsp+N]
    //   Stop at the first instruction that doesn't match.
    //
    //   Epilog: scan from fn end backward. Hide any of:
    //     - mov r{bx,bp,si,di,12-15}, [rsp+N]    (NV restore)
    //     - mov r{bx,bp,si,di,12-15}, [r11+N]
    //     - pop r{bx,bp,si,di,12-15}
    //     - add rsp, imm
    //   Plus copy-restore lines just before RET like `al = bl;` (return-value
    //   propagation from a saved flag). Keep the RET itself.
    //
    //   XMM round-trip: pattern `movups xmmN, [mem]` immediately followed
    //   by `movdqu [other_mem], xmmN` is a copy via xmm. Hide BOTH; the
    //   end result (other_mem = mem) is recovered as a synthetic line.
    if (pretty && clean) {
        // 1) Hide prolog / epilog.
        //
        // MSVC interleaves saves and reuses a GP-reg as an rsp alias:
        //   mov  rax, rsp                    ; scratch alias for rsp
        //   mov  [rax + 8],  rbx             ; GP save VIA ALIAS rax
        //   mov  [rax + 10], rbp
        //   mov  [rax + 18], rsi
        //   push rdi                         ; more GP saves
        //   push r12
        //   push r13
        //   sub  rsp, 0x70                   ; frame alloc
        //   mov  rbx, [rsp + 0xb8]           ; ← BODY starts here…
        //   movsx edi, [rsp + 0xc0]
        //   movaps [rax - 0x28], xmm6        ; …yet XMM saves still going
        //   movaps [rax - 0x38], xmm7
        //
        // Old code (a) only knew rsp/r11/rbp as bases (never `rax`) and
        // (b) broke on first non-match — losing all XMM saves. Fix:
        //   - Pre-scan head for any `mov <reg>, rsp` / `lea <reg>, [rsp]`
        //     and treat those regs as rsp aliases for the whole function.
        //   - Scan the WHOLE function (not just first 40 insns) and hide
        //     every save/restore that matches a callee-save pattern
        //     through rsp or an alias, plus push/pop NV-reg and the
        //     stack adjust.
        // Body code essentially never spills xmm6..15 or push/pops NV-GP,
        // so false-positives don't happen.
        auto isNvGpReg = [](unsigned r) {
            return r == X86_REG_RBX || r == X86_REG_RBP || r == X86_REG_RSI
                || r == X86_REG_RDI || r == X86_REG_R12 || r == X86_REG_R13
                || r == X86_REG_R14 || r == X86_REG_R15;
        };
        auto isNvXmmReg = [](unsigned r) {
            return r == X86_REG_XMM6  || r == X86_REG_XMM7
                || r == X86_REG_XMM8  || r == X86_REG_XMM9
                || r == X86_REG_XMM10 || r == X86_REG_XMM11
                || r == X86_REG_XMM12 || r == X86_REG_XMM13
                || r == X86_REG_XMM14 || r == X86_REG_XMM15;
        };
        auto isParamReg = [](unsigned r) {
            return r == X86_REG_RCX || r == X86_REG_RDX
                || r == X86_REG_R8  || r == X86_REG_R9;
        };

        // Collect rsp aliases from the WHOLE function. Frame-pointer
        // setup can also appear in the epilog (e.g. `lea r11, [rsp+0x70]`
        // right before SSE restores via `[r11-N]`).
        std::set<unsigned> rspAliases = { X86_REG_RSP };
        for (auto& [addr, ins] : insnAt) {
            if (!ins || !ins->detail) continue;
            const cs_x86& x = ins->detail->x86;
            if (ins->id == X86_INS_MOV && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[1].type == X86_OP_REG
                && x.operands[1].reg == X86_REG_RSP) {
                rspAliases.insert(x.operands[0].reg);
            }
            else if (ins->id == X86_INS_LEA && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[1].type == X86_OP_MEM
                && x.operands[1].mem.base == X86_REG_RSP
                && x.operands[1].mem.index == X86_REG_INVALID) {
                rspAliases.insert(x.operands[0].reg);
            }
        }
        auto isStackBase = [&](unsigned r) {
            return rspAliases.count(r) > 0;
        };

        auto isPrologInsn = [&](cs_insn* p) -> bool {
            if (!p || !p->detail) return false;
            unsigned id = p->id;
            const cs_x86& x = p->detail->x86;
            // sub/add rsp, imm  (frame alloc / release)
            if ((id == X86_INS_SUB || id == X86_INS_ADD)
                && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[0].reg == X86_REG_RSP
                && x.operands[1].type == X86_OP_IMM) return true;
            // push / pop NV-GP
            if ((id == X86_INS_PUSH || id == X86_INS_POP)
                && x.op_count == 1
                && x.operands[0].type == X86_OP_REG
                && isNvGpReg(x.operands[0].reg)) return true;
            // mov <gp>, rsp (frame-pointer / alias setup)
            if (id == X86_INS_MOV && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[1].type == X86_OP_REG
                && x.operands[1].reg == X86_REG_RSP) return true;
            // mov rsp, <stack-alias>  (stack tear-down via alias)
            if (id == X86_INS_MOV && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[0].reg == X86_REG_RSP
                && x.operands[1].type == X86_OP_REG
                && isStackBase(x.operands[1].reg)) return true;
            // lea <gp>, [rsp+N]  (frame-pointer setup)
            if (id == X86_INS_LEA && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[1].type == X86_OP_MEM
                && x.operands[1].mem.base == X86_REG_RSP
                && x.operands[1].mem.index == X86_REG_INVALID) return true;
            // mov [stack+N], NV-GP/param-reg (callee save / home-slot save)
            if (id == X86_INS_MOV && x.op_count == 2
                && x.operands[0].type == X86_OP_MEM
                && x.operands[0].mem.index == X86_REG_INVALID
                && isStackBase(x.operands[0].mem.base)
                && x.operands[1].type == X86_OP_REG) {
                unsigned r = x.operands[1].reg;
                if (isNvGpReg(r) || isParamReg(r)) return true;
            }
            // mov NV-GP, [stack+N]  (callee restore)
            if (id == X86_INS_MOV && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && isNvGpReg(x.operands[0].reg)
                && x.operands[1].type == X86_OP_MEM
                && x.operands[1].mem.index == X86_REG_INVALID
                && isStackBase(x.operands[1].mem.base)) return true;
            // movaps/movups/movdqa/movdqu [stack+N], NV-XMM (SSE save)
            if ((id == X86_INS_MOVAPS || id == X86_INS_MOVUPS
                 || id == X86_INS_MOVDQA || id == X86_INS_MOVDQU)
                && x.op_count == 2
                && x.operands[0].type == X86_OP_MEM
                && x.operands[0].mem.index == X86_REG_INVALID
                && isStackBase(x.operands[0].mem.base)
                && x.operands[1].type == X86_OP_REG
                && isNvXmmReg(x.operands[1].reg)) return true;
            // movaps/movups/movdqa/movdqu NV-XMM, [stack+N] (SSE restore)
            if ((id == X86_INS_MOVAPS || id == X86_INS_MOVUPS
                 || id == X86_INS_MOVDQA || id == X86_INS_MOVDQU)
                && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && isNvXmmReg(x.operands[0].reg)
                && x.operands[1].type == X86_OP_MEM
                && x.operands[1].mem.index == X86_REG_INVALID
                && isStackBase(x.operands[1].mem.base)) return true;
            return false;
        };
        for (auto& [addr, ins] : insnAt) {
            if (isPrologInsn(ins)) cfgHidden[addr] = true;
        }
        // 1a) Hide security-cookie VERIFY sequence: `xor reg, rsp; call X`.
        // Catches `__security_check_cookie` calls that the epilog walker
        // misses for small functions without a frame adjust (inEpilogTail
        // never flips → existing rule doesn't fire). Scan the whole
        // function — any direct CALL immediately preceded by an
        // `xor reg, rsp` is the cookie verifier; the preceding `mov reg,
        // [stack+N]` (cookie load) is grabbed too.
        {
            std::vector<std::pair<uint64_t, cs_insn*>> seqAll;
            seqAll.reserve(insnAt.size());
            for (auto& [a, p] : insnAt) seqAll.push_back({a, p});
            for (size_t k = 1; k + 1 < seqAll.size(); k++) {
                cs_insn* prevIns = seqAll[k - 1].second;
                cs_insn* curIns  = seqAll[k].second;
                if (!prevIns || !curIns
                    || !prevIns->detail || !curIns->detail) continue;
                const cs_x86& xprev = prevIns->detail->x86;
                if (prevIns->id != X86_INS_XOR
                    || xprev.op_count != 2
                    || xprev.operands[0].type != X86_OP_REG
                    || xprev.operands[1].type != X86_OP_REG
                    || xprev.operands[1].reg != X86_REG_RSP) continue;
                const cs_x86& xcur = curIns->detail->x86;
                if (curIns->id != X86_INS_CALL
                    || xcur.op_count != 1
                    || xcur.operands[0].type != X86_OP_IMM) continue;
                // Hide the xor + the call.
                cfgHidden[seqAll[k - 1].first] = true;
                cfgHidden[seqAll[k].first]     = true;
                // Also hide the immediately-prior cookie load:
                // `mov <same reg>, [rsp+N]` / `[rbp+N]`.
                if (k >= 2) {
                    cs_insn* loadIns = seqAll[k - 2].second;
                    if (loadIns && loadIns->detail) {
                        const cs_x86& xl = loadIns->detail->x86;
                        if (loadIns->id == X86_INS_MOV
                            && xl.op_count == 2
                            && xl.operands[0].type == X86_OP_REG
                            && xl.operands[0].reg == xprev.operands[0].reg
                            && xl.operands[1].type == X86_OP_MEM
                            && (xl.operands[1].mem.base == X86_REG_RSP
                                || xl.operands[1].mem.base == X86_REG_RBP)) {
                            cfgHidden[seqAll[k - 2].first] = true;
                        }
                    }
                }
            }
        }
        // 1b) Hide security-cookie save sequence at function entry.
        // MSVC emits three insns to stash the cookie into a stack slot:
        //   mov  rax, qword ptr [security_cookie]   ; RIP-rel load
        //   xor  rax, rsp                            ; obfuscate w/ rsp
        //   mov  qword ptr [rsp + 0xN], rax          ; save to stack
        // The epilog later loads the slot, xors with rsp again, and calls
        // __security_check_cookie. The epilog-hider already handles the
        // tail half via the `xor rcx, rsp` rule; here we cover the head.
        // Pattern-match on `xor <gpr>, rsp` (any GPR — rare outside cookie
        // code) and back/forward-scan to grab the load + save insns.
        {
            std::vector<std::pair<uint64_t, cs_insn*>> linear;
            linear.reserve(insnAt.size());
            for (auto& [a, p] : insnAt) linear.push_back({a, p});
            for (size_t k = 0; k < linear.size(); k++) {
                cs_insn* p = linear[k].second;
                if (!p || !p->detail) continue;
                const cs_x86& x = p->detail->x86;
                if (p->id != X86_INS_XOR || x.op_count != 2) continue;
                if (x.operands[0].type != X86_OP_REG) continue;
                if (x.operands[1].type != X86_OP_REG
                    || x.operands[1].reg != X86_REG_RSP) continue;
                unsigned cookieReg = x.operands[0].reg;
                cfgHidden[linear[k].first] = true;
                // Backward: a single `mov <cookieReg>, [rip+disp]` directly
                // before the xor (skip already-hidden insns we may have
                // marked as prolog).
                for (size_t bk = k; bk-- > 0; ) {
                    cs_insn* pb = linear[bk].second;
                    if (cfgHidden.count(linear[bk].first)) continue;
                    if (!pb || !pb->detail) break;
                    const cs_x86& xb = pb->detail->x86;
                    if (pb->id == X86_INS_MOV && xb.op_count == 2
                        && xb.operands[0].type == X86_OP_REG
                        && xb.operands[0].reg == cookieReg
                        && xb.operands[1].type == X86_OP_MEM
                        && xb.operands[1].mem.base == X86_REG_RIP) {
                        cfgHidden[linear[bk].first] = true;
                    }
                    break;
                }
                // Forward: a single `mov [stack+N], <cookieReg>` directly
                // after the xor.
                for (size_t fk = k + 1; fk < linear.size(); fk++) {
                    cs_insn* pf = linear[fk].second;
                    if (cfgHidden.count(linear[fk].first)) continue;
                    if (!pf || !pf->detail) break;
                    const cs_x86& xf = pf->detail->x86;
                    if (pf->id == X86_INS_MOV && xf.op_count == 2
                        && xf.operands[0].type == X86_OP_MEM
                        && (xf.operands[0].mem.base == X86_REG_RSP
                            || xf.operands[0].mem.base == X86_REG_RBP)
                        && xf.operands[1].type == X86_OP_REG
                        && xf.operands[1].reg == cookieReg) {
                        cfgHidden[linear[fk].first] = true;
                    }
                    break;
                }
            }
        }
        // 2) Hide epilog.
        auto isEpilogInsn = [&](cs_insn* p) -> bool {
            if (!p || !p->detail) return false;
            unsigned id = p->id;
            const cs_x86& x = p->detail->x86;
            // add rsp, imm
            if (id == X86_INS_ADD && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[0].reg == X86_REG_RSP
                && x.operands[1].type == X86_OP_IMM) return true;
            // pop NV-reg
            if (id == X86_INS_POP && x.op_count == 1
                && x.operands[0].type == X86_OP_REG) {
                unsigned r = x.operands[0].reg;
                if (r == X86_REG_RBX || r == X86_REG_RBP || r == X86_REG_RSI
                    || r == X86_REG_RDI || r == X86_REG_R12 || r == X86_REG_R13
                    || r == X86_REG_R14 || r == X86_REG_R15) return true;
            }
            // mov NV-reg, [rsp+N] / [r11+N]
            if (id == X86_INS_MOV && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[1].type == X86_OP_MEM
                && (x.operands[1].mem.base == X86_REG_RSP
                    || x.operands[1].mem.base == X86_REG_R11)) {
                unsigned r = x.operands[0].reg;
                if (r == X86_REG_RBX || r == X86_REG_RBP || r == X86_REG_RSI
                    || r == X86_REG_RDI || r == X86_REG_R12 || r == X86_REG_R13
                    || r == X86_REG_R14 || r == X86_REG_R15) return true;
            }
            // lea r11, [rsp + frameSize]  — MSVC large-frame epilog
            // restores RSP via R11. Without this, the epilog leaks
            // `lVar = (rsp + 0x1A0); ... rsp = lVar;` into the output.
            if (id == X86_INS_LEA && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[0].reg == X86_REG_R11
                && x.operands[1].type == X86_OP_MEM
                && x.operands[1].mem.base == X86_REG_RSP) return true;
            // mov rsp, r11  — RSP restore from R11 frame-alias.
            if (id == X86_INS_MOV && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[0].reg == X86_REG_RSP
                && x.operands[1].type == X86_OP_REG
                && x.operands[1].reg == X86_REG_R11) return true;
            // xor rcx, rsp  — security-cookie XOR (paired with the
            // call to __security_check_cookie just below).
            if (id == X86_INS_XOR && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[0].reg == X86_REG_RCX
                && x.operands[1].type == X86_OP_REG
                && x.operands[1].reg == X86_REG_RSP) return true;
            // mov rcx, [rsp+N] / [rbp+N]  — load saved cookie before XOR.
            if (id == X86_INS_MOV && x.op_count == 2
                && x.operands[0].type == X86_OP_REG
                && x.operands[0].reg == X86_REG_RCX
                && x.operands[1].type == X86_OP_MEM
                && (x.operands[1].mem.base == X86_REG_RSP
                    || x.operands[1].mem.base == X86_REG_RBP)) return true;
            return false;
        };
        // Separate predicate: the security-cookie sequence
        // `mov rcx, [rsp+N]; xor rcx, rsp; call __security_check_cookie`.
        // We hide the CALL only when it sits between the xor and the
        // stack-restore (i.e. we've already walked past `mov rsp, r11`
        // or similar in the backward walk).
        auto isCookieCheckCall = [&](cs_insn* p) -> bool {
            if (!p || !p->detail) return false;
            const cs_x86& x = p->detail->x86;
            return p->id == X86_INS_CALL
                && x.op_count == 1
                && x.operands[0].type == X86_OP_IMM;
        };
        // Find every RET-terminated tail (could be multiple in a function);
        // walk backward from each RET hiding epilog-shaped insns.
        std::vector<uint64_t> retAddrs;
        for (auto& [addr, ins] : insnAt) {
            if (ins->id == X86_INS_RET || ins->id == X86_INS_RETF)
                retAddrs.push_back(addr);
        }
        for (uint64_t retAddr : retAddrs) {
            auto it = insnAt.find(retAddr);
            if (it == insnAt.begin()) continue;
            // Track whether we've entered the stack-restore portion
            // (saw `mov rsp, r11` or `add rsp, imm`). Once we've passed
            // it, we can also safely hide the security-cookie CALL
            // because we know we're in the epilog tail.
            bool inEpilogTail = false;
            while (it != insnAt.begin()) {
                auto prev = std::prev(it);
                if (cfgHidden.count(prev->first)) { it = prev; continue; }
                cs_insn* p = prev->second;
                bool isEp = isEpilogInsn(p);
                // Mark stack-restore for the inEpilogTail flag.
                if (isEp && p && p->detail) {
                    const cs_x86& x = p->detail->x86;
                    if ((p->id == X86_INS_MOV
                         && x.op_count == 2
                         && x.operands[0].type == X86_OP_REG
                         && x.operands[0].reg == X86_REG_RSP)
                        || (p->id == X86_INS_ADD
                            && x.op_count == 2
                            && x.operands[0].type == X86_OP_REG
                            && x.operands[0].reg == X86_REG_RSP)) {
                        inEpilogTail = true;
                    }
                    // `xor reg, rsp` is the security-cookie XOR; for small
                    // functions without a frame adjust, this is the only
                    // signal that we're inside the cookie verify sequence.
                    // Once seen, treat the next call (going backward, which
                    // means the call AFTER the xor at emit-time) as
                    // hideable. Closes audit complaint: `__security_check_cookie(p11);`
                    // surviving in 2/150 fns.
                    if (p->id == X86_INS_XOR && x.op_count == 2
                        && x.operands[0].type == X86_OP_REG
                        && x.operands[1].type == X86_OP_REG
                        && x.operands[1].reg == X86_REG_RSP) {
                        inEpilogTail = true;
                    }
                }
                if (!isEp) {
                    // Allow CALL only when we're past the stack-restore
                    // (it's the security-cookie call). After hiding it,
                    // stop walking — a function has at most ONE
                    // __security_check_cookie, so further CALLs in the
                    // body MUST NOT be hidden.
                    if (inEpilogTail && isCookieCheckCall(p)) {
                        cfgHidden[prev->first] = true;
                        it = prev;
                        // Continue ONE more step to also hide the
                        // immediately-prior `xor rcx, rsp` and
                        // `mov rcx, [rsp+N]` cookie-load (which are
                        // epilog-tagged), then break.
                        while (it != insnAt.begin()) {
                            auto pp = std::prev(it);
                            if (cfgHidden.count(pp->first)) { it = pp; continue; }
                            if (!isEpilogInsn(pp->second)) break;
                            cfgHidden[pp->first] = true;
                            it = pp;
                        }
                        break;
                    }
                    break;
                }
                cfgHidden[prev->first] = true;
                it = prev;
            }
        }
        // 3) XMM round-trip collapse: `movups xmmN, [memA]` immediately
        // followed by `movdqu [memB], xmmN` — hide both. Subtle: clears
        // the noise but loses the assignment. Acceptable because in real
        // code the source operand is almost always a stack local that's
        // about to be passed as an arg or stored elsewhere — and the
        // raw line `xmm0 = local_30; local_30 = xmm0;` reads as a no-op
        // which is worse than just dropping it. (In practice MSVC emits
        // these to alias a 16-byte struct into an outgoing arg slot.)
        std::vector<std::pair<uint64_t,cs_insn*>> seq;
        for (auto& [addr, ins] : insnAt) seq.push_back({addr, ins});
        for (size_t i = 0; i + 1 < seq.size(); i++) {
            cs_insn* a = seq[i].second;
            cs_insn* b = seq[i+1].second;
            if (a->id == X86_INS_MOVUPS && b->id == X86_INS_MOVDQU) {
                const cs_x86& xa = a->detail->x86;
                const cs_x86& xb = b->detail->x86;
                if (xa.op_count == 2 && xb.op_count == 2
                    && xa.operands[0].type == X86_OP_REG
                    && xb.operands[1].type == X86_OP_REG
                    && xa.operands[0].reg == xb.operands[1].reg) {
                    cfgHidden[seq[i].first]   = true;
                    cfgHidden[seq[i+1].first] = true;
                }
            }
        }
    }

    // ================================================================
    // ISSUE A/B: resolve RIP-relative data references.
    //
    // `call 0x...` already gets a `; -> name` annotation, but LEA/MOV/CMP/
    // TEST/PUSH against `[rip +/- K]` did not, so every data reference had
    // to be resolved by hand. Annotate EVERY rip-relative operand with:
    //     module+rva, containing section, symbol name (if known),
    //     and the C string contents when the target is a string in a
    //     read-only section.
    //
    // ISSUE B: `lea reg,[rip - K]` whose target is exactly RVA 0 is MSVC
    // materialising the image base. Track those registers so subsequent
    // `[reg + BIG]` operands can be annotated as absolute RVAs.
    // ================================================================
    auto secNameForRva = [&](uint32_t r) -> std::string {
        auto* s = PeEditor::SectionContainingRva(pe, r);
        if (!s) return std::string();
        char nm[9] = {0};
        std::memcpy(nm, s->Name, 8);
        return std::string(nm);
    };
    auto secIsReadOnlyData = [&](uint32_t r) -> bool {
        auto* s = PeEditor::SectionContainingRva(pe, r);
        if (!s) return false;
        if (s->Characteristics & IMAGE_SCN_MEM_WRITE) return false;
        return (s->Characteristics & IMAGE_SCN_MEM_READ) != 0;
    };
    // Read a NUL-terminated ASCII (or UTF-16LE) string at a VA. Independent
    // of the --with-context reader above, which is scoped to that branch.
    auto ripReadString = [&](uint64_t va, int maxLen,
                             std::string& outStr, bool& wideOut) -> bool {
        outStr.clear(); wideOut = false;
        if (va < imageBase) return false;
        uint32_t r0 = (uint32_t)(va - imageBase);
        std::vector<uint8_t> buf(maxLen);
        int got = 0;
        for (int i = 0; i < maxLen; i++) {
            if (!PeEditor::ReadAtRva(pe, r0 + i, &buf[i], 1)) break;
            got = i + 1;
        }
        if (got < 5) return false;
        buf.resize(got);
        int run = 0;
        for (; run < (int)buf.size(); run++) {
            uint8_t c = buf[run];
            if (c == 0) break;
            if (c < 0x20 || c > 0x7E) { run = -1; break; }
        }
        if (run >= 4 && run < (int)buf.size() && buf[run] == 0) {
            outStr.assign((char*)&buf[0], run);
            return true;
        }
        int wrun = 0;
        for (; 2*wrun + 1 < (int)buf.size(); wrun++) {
            uint8_t c0 = buf[2*wrun], c1 = buf[2*wrun + 1];
            if (c0 == 0 && c1 == 0) break;
            if (c1 != 0 || c0 < 0x20 || c0 > 0x7E) { wrun = -1; break; }
        }
        if (wrun >= 4 && 2*wrun + 1 < (int)buf.size()
            && buf[2*wrun] == 0 && buf[2*wrun + 1] == 0) {
            for (int i = 0; i < wrun; i++) outStr.push_back((char)buf[2*i]);
            wideOut = true;
            return true;
        }
        return false;
    };
    // Build the `-> +0xRVA .section  "str"` annotation for a resolved
    // absolute target VA. `isBaseRel` switches the suffix wording.
    auto describeTarget = [&](uint64_t tgtVA, bool isBaseRel) -> std::string {
        if (tgtVA < imageBase) return std::string();
        uint64_t rel = tgtVA - imageBase;
        if (rel > 0xFFFFFFFFull) return std::string();
        uint32_t r0 = (uint32_t)rel;
        std::ostringstream a;
        a << "-> +0x" << std::hex << std::uppercase << r0
          << std::nouppercase << std::dec;
        if (r0 == 0) { a << " (module base)"; return a.str(); }
        std::string sec = secNameForRva(r0);
        if (!sec.empty()) a << " " << sec;
        // Known function / already-labelled symbol wins over raw bytes.
        bool namedTgt = false;
        {
            auto nc = nameCache.find(r0);
            if (nc != nameCache.end()) { a << "  " << nc->second; namedTgt = true; }
            else if (proj) {
                auto pl = proj->funcLabels.find(r0);
                if (pl != proj->funcLabels.end()) { a << "  " << pl->second; namedTgt = true; }
            }
        }
        if (!namedTgt) {
            auto dn = ripDataNames.find(tgtVA);
            if (dn != ripDataNames.end() && !dn->second.empty()
                && dn->second[0] != 'g') {
                a << "  " << dn->second; namedTgt = true;
            }
        }
        if (!namedTgt && secIsReadOnlyData(r0)) {
            std::string s; bool wide = false;
            if (ripReadString(tgtVA, 128, s, wide)) {
                if (s.size() > 48) s = s.substr(0, 45) + "...";
                std::string esc;
                for (char c : s) {
                    if (c == '"')       esc += "\\\"";
                    else if (c == '\\') esc += "\\\\";
                    else                esc.push_back(c);
                }
                a << (wide ? "  L\"" : "  \"") << esc << "\"";
            }
        }
        if (isBaseRel) a << "  (base-relative)";
        return a.str();
    };
    // Registers currently known to hold the module base (ISSUE B).
    std::set<unsigned> baseRegs;
    auto reg64 = [](x86_reg r) -> unsigned {
        switch (r) {
            case X86_REG_EAX: case X86_REG_AX: case X86_REG_AL: return X86_REG_RAX;
            case X86_REG_ECX: case X86_REG_CX: case X86_REG_CL: return X86_REG_RCX;
            case X86_REG_EDX: case X86_REG_DX: case X86_REG_DL: return X86_REG_RDX;
            case X86_REG_EBX: case X86_REG_BX: case X86_REG_BL: return X86_REG_RBX;
            case X86_REG_ESI: case X86_REG_SI: return X86_REG_RSI;
            case X86_REG_EDI: case X86_REG_DI: return X86_REG_RDI;
            case X86_REG_R8D:  case X86_REG_R8W:  return X86_REG_R8;
            case X86_REG_R9D:  case X86_REG_R9W:  return X86_REG_R9;
            case X86_REG_R10D: case X86_REG_R10W: return X86_REG_R10;
            case X86_REG_R11D: case X86_REG_R11W: return X86_REG_R11;
            case X86_REG_R12D: case X86_REG_R12W: return X86_REG_R12;
            case X86_REG_R13D: case X86_REG_R13W: return X86_REG_R13;
            case X86_REG_R14D: case X86_REG_R14W: return X86_REG_R14;
            case X86_REG_R15D: case X86_REG_R15W: return X86_REG_R15;
            default: return (unsigned)r;
        }
    };
    // Annotation for one instruction; empty when nothing is resolvable.
    auto ripAnnotationFor = [&](const cs_insn& in) -> std::string {
        const cs_x86& xx = in.detail->x86;
        // A rip-relative operand takes priority (direct, exact).
        for (uint8_t i = 0; i < xx.op_count; i++) {
            uint64_t t = RipRelativeTarget(in, xx.operands[i]);
            if (!t) continue;
            std::string d = describeTarget(t, /*isBaseRel*/false);
            if (!d.empty()) return d;
        }
        // Otherwise: [baseReg + BIG] where baseReg holds the image base.
        for (uint8_t i = 0; i < xx.op_count; i++) {
            const cs_x86_op& op = xx.operands[i];
            if (op.type != X86_OP_MEM) continue;
            if (op.mem.base == X86_REG_RIP || op.mem.base == X86_REG_INVALID) continue;
            if (!baseRegs.count(reg64(op.mem.base))) continue;
            if (op.mem.disp <= 0) continue;
            std::string d = describeTarget(imageBase + (uint64_t)op.mem.disp,
                                            /*isBaseRel*/true);
            if (!d.empty()) return d;
        }
        return std::string();
    };
    // Update baseRegs after emitting instruction `in`.
    auto updateBaseRegs = [&](const cs_insn& in) {
        const cs_x86& xx = in.detail->x86;
        if (in.id == X86_INS_LEA && xx.op_count == 2
            && xx.operands[0].type == X86_OP_REG) {
            uint64_t t = RipRelativeTarget(in, xx.operands[1]);
            unsigned d = reg64(xx.operands[0].reg);
            if (t == imageBase) baseRegs.insert(d);
            else                baseRegs.erase(d);
            return;
        }
        // Any other write to a tracked register invalidates it. Use
        // Capstone's regs_write set so implicit clobbers count too.
        for (uint8_t i = 0; i < in.detail->regs_write_count; i++)
            baseRegs.erase(reg64((x86_reg)in.detail->regs_write[i]));
        if (xx.op_count >= 1 && xx.operands[0].type == X86_OP_REG
            && xx.operands[0].access & CS_AC_WRITE)
            baseRegs.erase(reg64(xx.operands[0].reg));
        if (in.id == X86_INS_CALL) {
            // Volatile registers are destroyed across a call.
            for (unsigned r : { (unsigned)X86_REG_RAX, (unsigned)X86_REG_RCX,
                                (unsigned)X86_REG_RDX, (unsigned)X86_REG_R8,
                                (unsigned)X86_REG_R9,  (unsigned)X86_REG_R10,
                                (unsigned)X86_REG_R11 })
                baseRegs.erase(r);
        }
    };

    cs_insn* prev = nullptr;
    // RAW-MODE INVARIANT (bug 1): a raw disassembly listing must show EVERY
    // decoded instruction. The structured-CFG pass hides jcc/jmp terminators
    // it replaces with `if (...) {` markers plus prolog/epilog noise; in
    // pretty/clean mode that's the point, but in raw mode it silently DROPPED
    // control-transfer instructions and made branchy code read as
    // straight-line fallthrough (opposite semantics). Never hide in raw mode.
    //
    // The same invariant must cover the DECORATIONS, not just the hiding. The
    // structural passes park reconstructed pseudo-C in cfgPrefix/cfgSuffix
    // (`switch (...) { case 0: ... }`, `if (...) {`, `} else {`, `do {`), and
    // those were still emitted in raw mode -- so `func +0x4BE630 --raw` answered
    // with a rendered switch instead of a disassembly listing, while a function
    // WITHOUT a jump table answered with real bytes for the identical flags.
    // --raw is the independent check a reader falls back on to VERIFY a
    // reconstruction; substituting the reconstruction for the bytes removes the
    // only cross-check the tool has, on exactly the construct (jump tables)
    // whose case maps have already been caught fabricating. Raw means raw.
    if (!clean) { cfgHidden.clear(); cfgPrefix.clear(); cfgSuffix.clear(); cfgIndent.clear(); }
    // Tiling check: consecutive emitted instructions must exactly tile the
    // decoded region. Any hole (bytes the recursive-descent sweep never
    // reached) is reported LOUDLY instead of being silently omitted.
    uint64_t tileNext = 0; bool tileHave = false;
    auto emitIndent = [&](int level) {
        for (int k = 0; k < level; k++) oss << "    ";
    };
    for (auto& [addr, ins] : insnAt) {
        if (!clean) {
            if (tileHave && addr > tileNext) {
                // Distinguish harmless inter-block alignment padding (multi-byte NOP /
                // int3 fill) from a REAL hole, which means the sweep missed code.
                bool allPad = true;
                for (uint64_t a2 = tileNext; a2 < addr && allPad; ++a2) {
                    uint8_t b2 = 0;
                    if (a2 < imageBase
                        || !PeEditor::ReadAtRva(pe, (uint32_t)(a2 - imageBase), &b2, 1)) { allPad = false; break; }
                    if (b2 != 0x90 && b2 != 0xCC && b2 != 0x66 && b2 != 0x0F
                        && b2 != 0x1F && b2 != 0x84 && b2 != 0x00) allPad = false;
                }
                oss << "  // !! GAP " << (addr - tileNext) << " byte(s) at +0x"
                    << std::hex << std::uppercase << (tileNext - fnEntryVA)
                    << std::nouppercase << std::dec
                    << (allPad ? " not decoded (looks like alignment padding)"
                               : " NOT DECODED — instructions missing from this listing")
                    << "\n";
            } else if (tileHave && addr < tileNext) {
                oss << "  // !! OVERLAP " << (tileNext - addr) << " byte(s) at +0x"
                    << std::hex << std::uppercase << (addr - fnEntryVA)
                    << std::nouppercase << std::dec << " (instructions overlap)\n";
            }
            tileNext = addr + ins->size; tileHave = true;
        }
        // Structured CFG: hidden instructions are skipped entirely —
        // EXCEPT when this address carries a cfgPrefix/cfgSuffix/label
        // that still needs to render (e.g. switch-chain head where the
        // chain's sub+je are both hidden but the `switch (..) { case K: ... }`
        // header must appear).
        if (cfgHidden.count(addr)) {
            bool hasDeco = (cfgPrefix.count(addr) > 0
                            || cfgSuffix.count(addr) > 0
                            || labelOf.count(addr) > 0);
            if (!hasDeco) { prev = ins; continue; }
            // If this BB's instructions are ALL hidden AND there's no
            // prefix/suffix landing here, suppress the label too — it
            // would render as a bare `bb_X:` with no body below.
            // (Pretty mode aggressively hides epilog BBs which then
            // would dangle their label.)
            bool entireBbHidden = labelOf.count(addr) > 0
                                && !cfgPrefix.count(addr)
                                && !cfgSuffix.count(addr);
            if (entireBbHidden) {
                // Walk from addr until the next BB start (or end of
                // insnAt) — if every insn is hidden, suppress the label.
                auto it = insnAt.find(addr);
                while (it != insnAt.end()) {
                    if (!cfgHidden.count(it->first)) {
                        entireBbHidden = false; break;
                    }
                    ++it;
                    if (it != insnAt.end() && labelOf.count(it->first)) break;
                }
            }
            // Emit the decorations (suffix → label → prefix) but skip
            // the instruction body itself.
            int indent2 = cfgIndent.count(addr) ? cfgIndent[addr] : 0;
            if (cfgSuffix.count(addr)) {
                for (int k = 0; k < indent2; k++) oss << "    ";
                oss << cfgSuffix[addr] << "\n";
            }
            if (labelOf.count(addr)) {
                bool labelHidden = (cfgPrefix.count(addr) > 0
                                    || cfgSuffix.count(addr) > 0);
                if (pretty && addr == fnEntryVA) labelHidden = true;
                if (entireBbHidden) labelHidden = true;
                // Multi-target BBs must keep their label so other gotos
                // can resolve. The structural pass only consumes one
                // branch (the originating Jcc); >1 ref means others
                // still need bb_<N>:.
                auto rcIt = branchRefCount.find(addr);
                if (rcIt != branchRefCount.end() && rcIt->second > 1)
                    labelHidden = false;
                if (!labelHidden) {
                    if (clean) {
                        oss << "\n";
                        for (int k = 0; k < indent2; k++) oss << "    ";
                        oss << labelOf[addr] << ":\n";
                    } else {
                        oss << "\n" << labelOf[addr] << ":   // +0x"
                            << std::hex << (addr - fnEntryVA) << std::dec << "\n";
                    }
                }
            }
            if (cfgPrefix.count(addr)) {
                int outer = indent2 - 1; if (outer < 0) outer = 0;
                const std::string& pfx = cfgPrefix[addr];
                if (pfx.find('\n') == std::string::npos) {
                    for (int k = 0; k < outer; k++) oss << "    ";
                    oss << pfx << "\n";
                } else {
                    size_t lp = 0;
                    while (lp <= pfx.size()) {
                        size_t nl = pfx.find('\n', lp);
                        std::string part = pfx.substr(lp,
                            nl == std::string::npos ? pfx.size() - lp
                                                    : nl - lp);
                        for (int k = 0; k < outer; k++) oss << "    ";
                        oss << part << "\n";
                        if (nl == std::string::npos) break;
                        lp = nl + 1;
                    }
                }
            }
            prev = ins; continue;
        }
        int indent = cfgIndent.count(addr) ? cfgIndent[addr] : 0;
        // Suffix-then-label-then-prefix order on the boundary:
        // close any pending `}` before the new label, then the label
        // itself, then the per-instruction prefix (the `if (...) {` for
        // the body that's about to start).
        if (cfgSuffix.count(addr)) {
            // Suffix may contain multiple lines (e.g. "}\n}" when several
            // if-thens share the same merge point). Emit each line at a
            // DECREASING indent — the outermost-but-still-pending `}`
            // lands at the deepest indent, the very outer one at the
            // shallowest. We don't have per-line indent metadata, so the
            // emitter walks lines top-to-bottom and decreases the indent
            // by one per `}` line.
            const std::string& sfx = cfgSuffix[addr];
            int closeLine = 0;
            // Count the number of `}` lines so we can size the indents.
            int totalCloses = 0;
            for (size_t s = 0; s < sfx.size(); s++) {
                if (sfx[s] == '\n') totalCloses++;
            }
            totalCloses++;
            size_t lp = 0;
            while (lp <= sfx.size()) {
                size_t nl = sfx.find('\n', lp);
                std::string part = sfx.substr(lp,
                    nl == std::string::npos ? sfx.size() - lp : nl - lp);
                // Inner closes first (deepest indent), outer last.
                int thisIndent = indent + (totalCloses - 1 - closeLine);
                if (thisIndent < 0) thisIndent = 0;
                emitIndent(thisIndent);
                oss << part << "\n";
                closeLine++;
                if (nl == std::string::npos) break;
                lp = nl + 1;
            }
        }
        if (labelOf.count(addr)) {
            // Hide the label entirely when this BB is consumed by a
            // structured CFG construct (the prefix's `if (...) {` makes
            // the label noise inside the block).
            bool labelHidden = (cfgPrefix.count(addr) > 0
                                || cfgSuffix.count(addr) > 0);
            // Pretty mode: also hide the opening bb_0 (function entry —
            // the `{` after the signature already implies it).
            if (pretty && addr == fnEntryVA) labelHidden = true;
            // Multi-target BBs: keep the label so dangling `goto bb_<N>;`
            // references from OTHER branches still resolve.
            auto rcIt = branchRefCount.find(addr);
            if (rcIt != branchRefCount.end() && rcIt->second > 1)
                labelHidden = false;
            if (!labelHidden) {
                if (clean) {
                    oss << "\n";
                    emitIndent(indent);
                    oss << labelOf[addr] << ":\n";
                } else {
                    oss << "\n" << labelOf[addr] << ":   // +0x"
                        << std::hex << (addr - fnEntryVA) << std::dec << "\n";
                }
            }
        }
        if (cfgPrefix.count(addr)) {
            // Prefix is the "if (...) {" header — emit at the OUTER
            // indent so the contents (at `indent`) line up one level in.
            // Multi-line prefixes (subtract-chain switch with inlined
            // case bodies) get each line re-indented so the baked
            // indentation lifts to the right scope; otherwise the
            // first line sits at `outer` while case/`}` lines collapse
            // to column 0 and break switch nesting downstream.
            int outer = indent - 1; if (outer < 0) outer = 0;
            const std::string& pfx = cfgPrefix[addr];
            if (pfx.find('\n') == std::string::npos) {
                emitIndent(outer);
                oss << pfx << "\n";
            } else {
                size_t lp = 0;
                while (lp <= pfx.size()) {
                    size_t nl = pfx.find('\n', lp);
                    std::string part = pfx.substr(lp,
                        nl == std::string::npos ? pfx.size() - lp
                                                : nl - lp);
                    emitIndent(outer);
                    oss << part << "\n";
                    if (nl == std::string::npos) break;
                    lp = nl + 1;
                }
            }
        }

        if (!clean) {
            // Offset + bytes column
            oss << "  +0x";
            char off[16]; snprintf(off, sizeof(off), "%04llX",
                (unsigned long long)(addr - fnEntryVA));
            oss << off << "  ";
            const int byteCols = 7;
            for (int b = 0; b < byteCols; b++) {
                if (b < ins->size) {
                    char hb[4]; snprintf(hb, sizeof(hb), "%02x ", ins->bytes[b]);
                    oss << hb;
                } else {
                    oss << "   ";
                }
            }
            if (ins->size > byteCols) oss << ".. ";
            else                      oss << "   ";
        } else {
            // Clean mode: indent by structured CFG level + 1 (the +1 is
            // the standard 4-space body indent inside a label).
            emitIndent(indent + 1);
        }

        // Pseudo column (if requested) or raw mnemonic.
        std::string asmStr = ins->mnemonic;
        if (ins->op_str[0]) { asmStr.push_back(' '); asmStr += ins->op_str; }

        if (pseudo) {
            // Use the flag-setter walked-back over flag-preserving
            // intermediate insns for Jcc lifting; for everything else
            // use the immediate textual predecessor.
            const cs_insn* flagPrev = nullptr;
            auto fIt = flagSetterOf.find(addr);
            if (fIt != flagSetterOf.end()) flagPrev = fIt->second;
            std::string pc = LiftPseudo(handle, *ins, prev, flagPrev,
                                         labelOf, nameCache,
                                         ripDataNames, imageBase);

            // FIX 1: render stack-probe calls (and the paired `sub rsp,rax`)
            // as a plain stack-allocation note rather than a callee, so no
            // phantom rcx arg is shown and no downstream clobber/value-track
            // pass mistakes them for a real call.
            bool probeHandled = false;
            if (ins->id == X86_INS_CALL && stackProbeCalls.count(addr)) {
                uint64_t allocSz = 0;
                cs_insn* pm = prev;   // preceding `mov eax, imm`
                if (pm && pm->id == X86_INS_MOV) {
                    const cs_x86& pmx = pm->detail->x86;
                    if (pmx.op_count == 2 && pmx.operands[1].type == X86_OP_IMM)
                        allocSz = (uint64_t) pmx.operands[1].imm;
                }
                char sb[64];
                if (allocSz)
                    std::snprintf(sb, sizeof(sb),
                                  "// stack alloc 0x%llX",
                                  (unsigned long long) allocSz);
                else
                    std::snprintf(sb, sizeof(sb), "// stack probe");
                pc = sb;
                probeHandled = true;
            } else if (ins->id == X86_INS_SUB && prev
                       && stackProbeCalls.count(prev->address)
                       && ins->detail->x86.op_count == 2
                       && ins->detail->x86.operands[0].type == X86_OP_REG
                       && ins->detail->x86.operands[0].reg == X86_REG_RSP
                       && ins->detail->x86.operands[1].type == X86_OP_REG
                       && ins->detail->x86.operands[1].reg == X86_REG_RAX) {
                // The `sub rsp, rax` that consummates the probe — fold away.
                pc.clear();
                probeHandled = true;
            } else if (ins->id == X86_INS_MOV
                       && ins->detail->x86.op_count == 2
                       && ins->detail->x86.operands[0].type == X86_OP_REG
                       && (ins->detail->x86.operands[0].reg == X86_REG_EAX
                           || ins->detail->x86.operands[0].reg == X86_REG_RAX)
                       && ins->detail->x86.operands[1].type == X86_OP_IMM
                       && stackProbeCalls.count(addr + ins->size)) {
                // The `mov eax, <frameSize>` feeding the probe — its value is
                // already shown in the following `// stack alloc` note; drop
                // the redundant dead assignment.
                pc.clear();
                probeHandled = true;
            }

            // FIX 4(b): surface genuinely-unmodeled instructions instead of
            // silently deleting them. LiftPseudo returns "" both for boring
            // ops we intentionally hide (nop/push/pop/cmp/test/…) AND for
            // instructions it doesn't model at all (exotic SIMD/BMI/etc.).
            // For the latter, emit an inline marker so the reader knows a
            // real operation was dropped from this line.
            if (pc.empty() && !probeHandled) {
                auto isHiddenBoring = [](unsigned id) -> bool {
                    switch (id) {
                        case X86_INS_NOP:   case X86_INS_LEAVE: case X86_INS_ENTER:
                        case X86_INS_CMP:   case X86_INS_TEST:
                        case X86_INS_PUSH:  case X86_INS_POP:
                        case X86_INS_RET:   case X86_INS_RETF:  case X86_INS_RETFQ:
                        case X86_INS_COMISS:  case X86_INS_UCOMISS:
                        case X86_INS_COMISD:  case X86_INS_UCOMISD:
                        case X86_INS_VCOMISS: case X86_INS_VUCOMISS:
                        case X86_INS_VCOMISD: case X86_INS_VUCOMISD:
                        case X86_INS_INT3:  case X86_INS_HLT:   case X86_INS_PAUSE:
                        case X86_INS_ENDBR64: case X86_INS_ENDBR32:
                        case X86_INS_CDQ:   case X86_INS_CQO:   case X86_INS_CDQE:
                        case X86_INS_CWDE:  case X86_INS_CBW:   case X86_INS_CWD:
                        case X86_INS_FNOP:  case X86_INS_WAIT:
                        case X86_INS_PREFETCH:  case X86_INS_PREFETCHW:
                        case X86_INS_PREFETCHT0: case X86_INS_PREFETCHT1:
                        case X86_INS_PREFETCHT2: case X86_INS_PREFETCHNTA:
                        case X86_INS_CLD:   case X86_INS_STD:   case X86_INS_LFENCE:
                        case X86_INS_SFENCE: case X86_INS_MFENCE:
                        case X86_INS_VZEROUPPER: case X86_INS_VZEROALL:
                        case X86_INS_FEMMS: case X86_INS_EMMS:
                            return true;
                        default: return false;
                    }
                };
                // Also skip anything already handled as a Jcc/SETcc/CMOVcc
                // (those never return "") and the flag-setter class above.
                if (!isHiddenBoring(ins->id)) {
                    std::string mn = ins->mnemonic;
                    // DEFECT 1(b): a bare `// <unmodeled: X>` comment DELETES
                    // the def. The per-web namer then leaves the destination
                    // register bound to whatever value it held BEFORE this
                    // instruction, so downstream uses silently read a STALE
                    // binding and look like a meaningful data dependence.
                    // (`movabs rax, imm64` + `test rax, rbx` rendered as
                    // `lVar13 & iVar8` — a set-membership test that never
                    // existed.) Emit an explicit `UNKNOWN_<reg>` def for every
                    // register this instruction writes so the unknown-ness is
                    // visible at the use site.
                    std::vector<std::string> wrote;
                    if (ins->detail) {
                        for (uint8_t wi = 0; wi < ins->detail->regs_write_count; wi++) {
                            x86_reg wr = (x86_reg) ins->detail->regs_write[wi];
                            if (wr == X86_REG_EFLAGS || wr == X86_REG_RSP
                                || wr == X86_REG_RIP || wr == X86_REG_INVALID)
                                continue;
                            const char* wn = cs_reg_name(handle, wr);
                            if (!wn) continue;
                            wrote.push_back(wn);
                        }
                        // Explicit destination operand (Capstone often reports
                        // implicit writes only; op0 with ACCESS_WRITE is the
                        // architectural destination).
                        const cs_x86& xw = ins->detail->x86;
                        if (xw.op_count >= 1 && xw.operands[0].type == X86_OP_REG
                            && (xw.operands[0].access & CS_AC_WRITE)) {
                            const char* wn = cs_reg_name(handle, xw.operands[0].reg);
                            if (wn && std::find(wrote.begin(), wrote.end(),
                                                std::string(wn)) == wrote.end())
                                wrote.push_back(wn);
                        }
                    }
                    const cs_x86& xu = ins->detail->x86;
                    if (wrote.size() == 1 && xu.op_count >= 1 && xu.operands[0].type == X86_OP_REG
                        && (xu.operands[0].access & CS_AC_WRITE)) {
                        // One destination register: render the instruction as an intrinsic-style
                        // call over its operands (`xmm0 = __mulps(xmm0, xmm1);`). The destination
                        // still gets a fresh def (the stale-binding defect above), and the reader
                        // sees the real operation and its inputs instead of `UNKNOWN_xmm0`.
                        std::string args;
                        for (int oi = 0; oi < xu.op_count; ++oi) {
                            if (oi == 0 && !(xu.operands[0].access & CS_AC_READ)) continue;
                            if (!args.empty()) args += ", ";
                            args += FormatOp(handle, *ins, xu.operands[oi], &ripDataNames);
                        }
                        pc = wrote[0] + " = __" + mn + "(" + args + ");";
                    } else if (!wrote.empty()) {
                        pc.clear();
                        for (size_t wj = 0; wj < wrote.size(); wj++) {
                            if (wj) pc += " ";
                            pc += wrote[wj] + " = UNKNOWN_" + wrote[wj] + ";";
                        }
                        pc += "   // <unmodeled: " + mn + "> — value NOT tracked";
                    } else {
                        pc = "// <unmodeled: " + mn + ">";
                    }
                }
            }

            // Annotate CALL with arg-register values inferred from the
            // most-recent MOV writes to RCX/RDX/R8/R9 within the
            // preceding 12 instructions (Microsoft x64 ABI).
            std::string callArgsAnnot;
            if (ins->id == X86_INS_CALL) {
                auto ait = callArgsAt.find(addr);
                if (ait != callArgsAt.end()) {
                    const auto& ca = ait->second;
                    std::vector<std::string> parts;
                    if (!ca.rcx.empty()) parts.push_back("rcx=" + ca.rcx);
                    if (!ca.rdx.empty()) parts.push_back("rdx=" + ca.rdx);
                    if (!ca.r8.empty())  parts.push_back("r8="  + ca.r8);
                    if (!ca.r9.empty())  parts.push_back("r9="  + ca.r9);
                    // DEFECT 4: Win64 args 5+ travel on the stack at
                    // [rsp+0x20], [rsp+0x28], ... Omitting them under-reported
                    // arity -- sub_18051C8B0 takes SIX args but only four were
                    // shown, so a hand-written 4-arg call passes garbage for the
                    // flag driving an internal check.
                    for (size_t si = 0; si < ca.stackArgs.size(); si++) {
                        char sb[80];
                        std::snprintf(sb, sizeof(sb), "[rsp+0x%llX]=",
                                      (unsigned long long)(0x20 + si * 8));
                        parts.push_back(std::string(sb)
                            + (ca.stackArgs[si].empty() ? "?" : ca.stackArgs[si]));
                    }
                    if (!parts.empty()) {
                        callArgsAnnot = "   /* args: ";
                        for (size_t i = 0; i < parts.size(); i++) {
                            if (i) callArgsAnnot += ", ";
                            callArgsAnnot += parts[i];
                        }
                        if (ca.arityUncertain)
                            callArgsAnnot += std::string(", ...? [arity UNCERTAIN: arg setup not visible -- ")
                                              + (ca.uncertainCause[0] ? ca.uncertainCause
                                                                      : "the scan window ran out")
                                              + "]";
                        callArgsAnnot += " */";
                    }
                }
            }
            // Append the callee-hint string (from --with-context's native
            // callee-scan) when present.
            if (ins->id == X86_INS_CALL && withContext) {
                const cs_x86& xc = ins->detail->x86;
                if (xc.op_count > 0 && xc.operands[0].type == X86_OP_IMM) {
                    uint64_t cv = (uint64_t) xc.operands[0].imm;
                    if (cv >= imageBase) {
                        uint32_t cr = (uint32_t)(cv - imageBase);
                        auto hit = callHints.find(cr);
                        if (hit != callHints.end()) {
                            // Escape quotes in the hint string for the comment.
                            std::string h = hit->second;
                            for (size_t qi = 0; qi < h.size(); qi++) {
                                if (h[qi] == '*' && qi + 1 < h.size() && h[qi+1] == '/') {
                                    h.insert(qi + 1, " ");
                                }
                            }
                            callArgsAnnot += "   /* callee refs \"" + h + "\" */";
                        }
                    }
                }
            }
            // Noreturn marker — surfaces calls to abort/terminate/etc.
            // so the reader knows the function exits here (lines after
            // are unreachable in the source semantics, even when the
            // CFG fell through during emit).
            if (ins->id == X86_INS_CALL) {
                const cs_x86& xc = ins->detail->x86;
                if (xc.op_count > 0
                    && xc.operands[0].type == X86_OP_IMM
                    && noreturnTargets.count((uint64_t) xc.operands[0].imm)) {
                    callArgsAnnot += "   /* noreturn */";
                }
            }
            // Variadic format-string detection (Ghidra-gap T3.6).
            // When the call's RCX or RDX arg is a string literal containing
            // `%` format specifiers, count them and emit
            // `/* fmt → N args */`. Lets the reader know which trailing
            // arg slots matter for a printf/sprintf-style call without
            // having to parse the format string by hand.
            if (ins->id == X86_INS_CALL) {
                auto ait2 = callArgsAt.find(addr);
                if (ait2 != callArgsAt.end()) {
                    auto countFmt = [](const std::string& v) -> int {
                        // Look at the arg's value, which for a string literal
                        // is rendered as `"..."`. If it's a quoted literal
                        // containing % specifiers (not %% which is literal),
                        // count them.
                        if (v.size() < 3 || v.front() != '"') return -1;
                        int n = 0;
                        for (size_t i = 1; i + 1 < v.size(); i++) {
                            if (v[i] != '%') continue;
                            char nc = v[i + 1];
                            if (nc == '%') { i++; continue; }
                            if (nc == 0 || nc == '"') break;
                            n++;
                        }
                        return n;
                    };
                    // RCX first (printf/wprintf), RDX second (sprintf/snprintf
                    // family — buf, fmt, ...).
                    int n = countFmt(ait2->second.rcx);
                    if (n < 0) n = countFmt(ait2->second.rdx);
                    if (n > 0) {
                        char fb[40];
                        std::snprintf(fb, sizeof(fb),
                            "   /* fmt → %d args */", n);
                        callArgsAnnot += fb;
                    }
                }
            }
            // Annotate `mov reg, eax/rax` immediately after a CALL as
            // capturing the return value — but ONLY when the
            // destination is a REGISTER. A `mov [mem], al` consumes
            // the return value without keeping a live alias to it; in
            // that case AL is typically reassigned before the RET and
            // the misleading `/* return value */` comment hides the
            // real return-value computation downstream.
            std::string retValAnnot;
            if (prev && prev->id == X86_INS_CALL
                && ins->id == X86_INS_MOV
                && ins->detail->x86.op_count == 2
                && ins->detail->x86.operands[0].type == X86_OP_REG
                && ins->detail->x86.operands[1].type == X86_OP_REG) {
                x86_reg src = ins->detail->x86.operands[1].reg;
                if (src == X86_REG_RAX || src == X86_REG_EAX
                    || src == X86_REG_AX  || src == X86_REG_AL) {
                    retValAnnot = "   /* return value */";
                }
            }
            // DEFECT 3: label EVERY return site distinctly. A function with
            // several tails (compute-result / return-bl / hard-fail) rendered
            // as three indistinguishable `return;` lines, so a Jcc landing on
            // the ACCEPT tail read as the failure exit. In +0x4C1160 that made
            // `jbe` at +0x32 (interval <= 0 => "no rate limit", returns 1)
            // look like the rejection path. Annotating the RET's own offset
            // lets the reader cross-check against --raw, and naming the value
            // register makes returns that yield DIFFERENT values impossible to
            // confuse with each other.
            if ((ins->id == X86_INS_RET || ins->id == X86_INS_RETF
                 || ins->id == X86_INS_RETFQ)
                && pc.rfind("return", 0) == 0) {
                char rb[96];
                const char* vname = nullptr;
                switch (returnWidth) {
                    case 1: vname = "al";  break;
                    case 2: vname = "ax";  break;
                    case 4: vname = "eax"; break;
                    case 8: vname = "rax"; break;
                    default: break;
                }
                if (vname)
                    std::snprintf(rb, sizeof(rb),
                                  "   /* ret@+0x%llX, yields %s */",
                                  (unsigned long long)(addr - fnEntryVA), vname);
                else
                    std::snprintf(rb, sizeof(rb),
                                  "   /* ret@+0x%llX, void */",
                                  (unsigned long long)(addr - fnEntryVA));
                pc += rb;
            }
            if (!pc.empty() && ins->id == X86_INS_CALL) pc += callArgMarker(ins);
            // Tail call: `jmp <another .pdata function>` is `return callee(args);`, not a goto
            // into the middle of someone else's code.
            if (clean && ins->id == X86_INS_JMP && ins->detail->x86.op_count == 1
                && ins->detail->x86.operands[0].type == X86_OP_IMM) {
                uint64_t t = (uint64_t) ins->detail->x86.operands[0].imm;
                bool inFn = t >= fnEntryVA && (t - fnEntryVA) < maxBytes;
                // Also a jmp to code this decode never followed (a leaf function without .pdata).
                if (!inFn && t != fnEntryVA && (pdataFnStarts.count(t) || !insnAt.count(t))) {
                    char nb[48]; std::snprintf(nb, sizeof nb, "return sub_%llX(...);", (unsigned long long) t);
                    pc = nb + callArgMarker(ins);
                }
            }
            if (!pc.empty()) pc += callArgsAnnot + retValAnnot;
            if (!pc.empty() && retDefSet.count(addr)) {
                char db[40]; std::snprintf(db, sizeof db, "   /*@D%llX*/", (unsigned long long) addr); pc += db; }
            if (!pc.empty() && retDefs.count(addr)) {
                std::string rm = "   /*@R";
                for (size_t k = 0; k < retDefs[addr].size(); ++k) { char db[24]; std::snprintf(db, sizeof db, "%s%llX", k ? "," : "", (unsigned long long) retDefs[addr][k]); rm += db; }
                pc += rm + "*/"; }
            if (clean) {
                // Pseudo-only emission. Skip stack-management / hidden
                // ops entirely to keep the output dense and Ghidra-like.
                if (pc.empty()) {
                    // Skip without a line; the loop's trailing
                    // newline-after-tag below would emit a blank line,
                    // so jump to the next iteration after updating prev.
                    prev = ins;
                    continue;
                }
                oss << pc;
            } else if (pc.empty()) {
                oss << "                                                    // "
                    << asmStr;
            } else {
                // Left-align pseudo in ~50 cols.
                std::string padded = pc;
                while (padded.size() < 50) padded.push_back(' ');
                oss << padded << "// " << asmStr;
            }
        } else {
            oss << asmStr;
            // Direct-CALL name annotation
            if (ins->id == X86_INS_CALL && ins->detail->x86.op_count > 0
                && ins->detail->x86.operands[0].type == X86_OP_IMM) {
                uint64_t tgtVA = (uint64_t)ins->detail->x86.operands[0].imm;
                if (tgtVA >= imageBase) {
                    uint32_t tgtRva = (uint32_t)(tgtVA - imageBase);
                    auto it = nameCache.find(tgtRva);
                    if (it != nameCache.end()) oss << "   ; -> " << it->second;
                }
            }
        }

        const char* tag = ClassifyInsn(*ins);
        if (tag) {
            // For indirect calls through memory (vtable calls), show
            // the slot offset: `; [vcall +0xNN]` instead of plain
            // `; [indirect_call]`. This lets the reader identify which
            // vtable slot is being dispatched.
            if (std::strcmp(tag, "indirect_call") == 0
                && ins->detail->x86.op_count > 0
                && ins->detail->x86.operands[0].type == X86_OP_MEM
                && ins->detail->x86.operands[0].mem.base == X86_REG_RIP) {
                // RIP-relative indirect call = absolute global / IAT slot,
                // NOT a vtable slot. The disp is a data offset, not a slot
                // index, so don't render a misleading `vcall +0xHUGE`.
                oss << "   ; [indirect_call]";
            } else if (std::strcmp(tag, "indirect_call") == 0
                && ins->detail->x86.op_count > 0
                && ins->detail->x86.operands[0].type == X86_OP_MEM) {
                int64_t disp = ins->detail->x86.operands[0].mem.disp;
                if (disp > 0) {
                    char vcBuf[32];
                    std::snprintf(vcBuf, sizeof(vcBuf), "vcall +0x%llX",
                                  (unsigned long long)disp);
                    oss << "   ; [" << vcBuf << "]";
                } else if (disp < 0) {
                    char vcBuf[32];
                    std::snprintf(vcBuf, sizeof(vcBuf), "vcall -0x%llX",
                                  (unsigned long long)(-disp));
                    oss << "   ; [" << vcBuf << "]";
                } else {
                    oss << "   ; [vcall +0x0]";
                }
            } else {
                oss << "   ; [" << tag << "]";
            }
        }
        // ISSUE A/B: resolved data reference for rip-relative (and
        // module-base-relative) operands. Raw listing only — pretty mode
        // already inlines string/global names into the pseudo-C text.
        if (!clean) {
            std::string ripA = ripAnnotationFor(*ins);
            if (!ripA.empty()) oss << "   ; " << ripA;
        }
        updateBaseRegs(*ins);
        oss << "\n";
        prev = ins;
    }

    oss << "}\n";
    // ISSUE C: a --bytes-truncated listing must SAY it stopped early, at the
    // point the reader is looking (the bottom), not only in the header.
    if (windowTruncated) {
        uint64_t atLeast = (pdataEndRva > rva) ? (pdataEndRva - (uint32_t)rva)
                                               : (maxReachableAddr - fnEntryVA);
        uint64_t suggest = ((atLeast + 0x400) / 0x400) * 0x400;
        char tb[256];
        std::snprintf(tb, sizeof(tb),
            "// !! TRUNCATED by --bytes %llu at +0x%llX; function extent is at least +0x%llX.\n"
            "//    re-run with --bytes %llu (or --full) to see the rest\n",
            (unsigned long long)origMaxBytes,
            (unsigned long long)(firstTruncAddr - fnEntryVA),
            (unsigned long long)atLeast,
            (unsigned long long)suggest);
        oss << tb;
    }

    std::string body = oss.str();

    // Surface C++ catch handlers (out-of-line EH funclets, invisible in this function's control flow) inside
    // the body, after the opening brace, so a try/catch is not shown as "throws but never catches" (legacy path).
    {
        std::string ehCatch = CxxCatchSummary(pe, (uint32_t)rva, (uint64_t)imageBase);
        if (!ehCatch.empty()) {
            size_t brace = body.find("{\n");
            if (brace != std::string::npos) body.insert(brace + 2, ehCatch);
        }
    }

    // ---- Pretty post-pass: text-level copy propagation ----
    //
    // Walk the rendered output line-by-line. When a line is exactly a
    // simple `dstReg = srcReg;` (after indent, optional trailing comment),
    // suppress that line and substitute later uses of `dstReg` with
    // `srcReg` until either is overwritten or we cross a basic-block
    // boundary / control-flow break. Reduces noise like:
    //
    //   rsi = r8;
    //   r9  = r8;
    //   sub_X(...);          // r9=r8 (which is rsi (which is p3))
    //
    // to:
    //
    //   sub_X(...);          // r9=p3
    //
    // Conservative: only fires when the substitution target appears
    // STANDALONE (whole-word) in the consuming line. Anchored register
    // names (rax, rcx, rdx, rbx, rsi, rdi, rbp, rsp, r8..r15 — and their
    // dword/word/byte variants) covered.
    //
    // Gated on `clean` (not `pretty && clean`) so --clean mode also
    // benefits from the line-based post-passes — call-return capture,
    // enum annotation, structural cleanups, etc. Sub-passes that need
    // per-web naming or context still self-gate on `withContext`.
    if (clean) {
        // Split into lines.
        std::vector<std::string> lines;
        {
            size_t start = 0;
            for (size_t i = 0; i <= body.size(); i++) {
                if (i == body.size() || body[i] == '\n') {
                    lines.push_back(body.substr(start, i - start));
                    start = i + 1;
                }
            }
            if (!lines.empty() && lines.back().empty()) lines.pop_back();
        }
        // Register name table (canonical 64-bit) → all sub-register forms
        // that we should also rewrite. e.g. propagating rsi → r8 should
        // also turn `esi` into `r8d`, `si` into `r8w`, etc. To stay safe
        // for v5 we only propagate the EXACT name (rsi→r8) and let
        // sub-reg occurrences fall through unchanged. Real C decompilers
        // do width tracking; we don't yet.
        static const std::vector<std::string> regs = {
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
            "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp",
            "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
        };
        auto isRegName = [&](const std::string& s) -> bool {
            for (auto& r : regs) if (s == r) return true;
            return false;
        };
        auto trimL = [](const std::string& s) -> std::string {
            size_t i = 0;
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
            return s.substr(i);
        };
        // Detect `dst = src;` shape. Returns true and sets dst/src if so.
        // Allows trailing `;` and an optional inline comment `// ...`.
        auto matchCopy = [&](const std::string& l, std::string& dst, std::string& src) -> bool {
            std::string t = trimL(l);
            // Find `=` not part of `==` / `!=` / `<=` / `>=`.
            size_t eq = std::string::npos;
            for (size_t i = 0; i < t.size(); i++) {
                if (t[i] == '=') {
                    if (i > 0 && (t[i-1]=='!' || t[i-1]=='<' || t[i-1]=='>' || t[i-1]=='=')) continue;
                    if (i + 1 < t.size() && t[i+1] == '=') continue;
                    eq = i; break;
                }
            }
            if (eq == std::string::npos) return false;
            std::string lhs = t.substr(0, eq);
            std::string rhs = t.substr(eq + 1);
            // Trim.
            while (!lhs.empty() && (lhs.back()==' '||lhs.back()=='\t')) lhs.pop_back();
            while (!rhs.empty() && (rhs.front()==' '||rhs.front()=='\t')) rhs = rhs.substr(1);
            // Strip trailing `;` and anything from `//` or `/*` onward.
            size_t cmt = rhs.find("//");
            if (cmt != std::string::npos) rhs = rhs.substr(0, cmt);
            cmt = rhs.find("/*");
            if (cmt != std::string::npos) rhs = rhs.substr(0, cmt);
            while (!rhs.empty() && (rhs.back()==' '||rhs.back()=='\t'||rhs.back()==';')) rhs.pop_back();
            if (!isRegName(lhs) || !isRegName(rhs)) return false;
            dst = lhs; src = rhs;
            return true;
        };
        auto isBlockBoundary = [](const std::string& s) {
            std::string t = s;
            // Trim leading ws
            size_t i = 0;
            while (i < t.size() && (t[i]==' '||t[i]=='\t')) i++;
            t = t.substr(i);
            if (t.empty()) return false;
            // Labels (bb_*:, loc_*:, name:), block delimiters, control-flow keywords
            if ((t.find("bb_") == 0 || t.find("loc_") == 0) && t.find(":") != std::string::npos) return true;
            if (t.find("LAB_") == 0 && t.find(":") != std::string::npos) return true;
            if (t == "{" || t == "}") return true;
            if (t.find("if (") == 0) return true;
            if (t.find("} else") == 0) return true;
            if (t.find("do {") == 0) return true;
            if (t.find("} while") == 0) return true;
            if (t.find("while (") == 0) return true;
            if (t.find("goto ") == 0) return true;
            if (t.find("return") == 0) return true;
            // Switch-related boundaries — without these, a literal-inline
            // pass running over a `iVar = 0` def at the top of a function
            // would propagate into every case body, mangling expressions
            // like `iVar25 + 0x110C` into `0 + 0x110C`.
            if (t.find("switch (") == 0) return true;
            if (t.find("case ") == 0) return true;
            if (t.find("default:") == 0) return true;
            if (t.find("break;") == 0) return true;
            return false;
        };
        // Whole-word substitute: replace `from` with `to` in `s` when
        // `from` appears as a whole identifier (boundaries are not
        // alphanumeric or `_`).
        auto subWord = [](std::string s, const std::string& from, const std::string& to) -> std::string {
            std::string out;
            out.reserve(s.size());
            size_t i = 0;
            while (i < s.size()) {
                bool match = (i + from.size() <= s.size()
                              && s.compare(i, from.size(), from) == 0);
                if (match) {
                    bool lb = (i == 0) || !(std::isalnum((unsigned char)s[i-1]) || s[i-1] == '_');
                    bool rb = (i + from.size() == s.size())
                          || !(std::isalnum((unsigned char)s[i+from.size()])
                               || s[i+from.size()] == '_');
                    if (lb && rb) {
                        out += to;
                        i += from.size();
                        continue;
                    }
                }
                out.push_back(s[i++]);
            }
            return out;
        };
        // Detect whether a line WRITES (reassigns) the given reg —
        // anything of the form `<reg> =` (not ==) or `<reg>++`, `<reg>--`
        // counts. Conservative: also bail if the reg appears with `&=`,
        // `|=`, etc.
        // Map a 64-bit canonical reg name → its sub-register names so a
        // write to (e.g.) `ecx` correctly invalidates `rcx`'s tracked
        // value. Used by writesReg below.
        auto subRegsOf = [](const std::string& r64) -> std::vector<std::string> {
            if (r64 == "rax") return {"rax","eax","ax","ah","al"};
            if (r64 == "rbx") return {"rbx","ebx","bx","bh","bl"};
            if (r64 == "rcx") return {"rcx","ecx","cx","ch","cl"};
            if (r64 == "rdx") return {"rdx","edx","dx","dh","dl"};
            if (r64 == "rsi") return {"rsi","esi","si","sil"};
            if (r64 == "rdi") return {"rdi","edi","di","dil"};
            if (r64 == "rbp") return {"rbp","ebp","bp","bpl"};
            if (r64 == "rsp") return {"rsp","esp","sp","spl"};
            if (r64 == "r8")  return {"r8","r8d","r8w","r8b"};
            if (r64 == "r9")  return {"r9","r9d","r9w","r9b"};
            if (r64 == "r10") return {"r10","r10d","r10w","r10b"};
            if (r64 == "r11") return {"r11","r11d","r11w","r11b"};
            if (r64 == "r12") return {"r12","r12d","r12w","r12b"};
            if (r64 == "r13") return {"r13","r13d","r13w","r13b"};
            if (r64 == "r14") return {"r14","r14d","r14w","r14b"};
            if (r64 == "r15") return {"r15","r15d","r15w","r15b"};
            return { r64 };
        };
        auto writesReg = [&](const std::string& l, const std::string& reg) -> bool {
            // Build the list of textual names to check. If `reg` is a
            // canonical 64-bit name, check every sub-register too —
            // `ecx = ...` is a write to RCX. If it's an alias like `p1`,
            // just check that token.
            std::vector<std::string> names = subRegsOf(reg);
            for (auto& nm : names) {
                std::string s = subWord(l, nm, "@@RWMARK@@");
                size_t p = s.find("@@RWMARK@@");
                if (p == std::string::npos) continue;
                size_t q = p + std::strlen("@@RWMARK@@");
                while (q < s.size() && (s[q] == ' ' || s[q] == '\t')) q++;
                if (q < s.size() && (s[q] == '=' || s[q] == '+' || s[q] == '-'
                                      || s[q] == '*' || s[q] == '/' || s[q] == '&'
                                      || s[q] == '|' || s[q] == '^')) {
                    if (s[q] == '=' && q + 1 < s.size() && s[q+1] == '=') continue;   // ==
                    if (q + 1 < s.size() && s[q+1] == '=') return true;
                    if (s[q] == '+' && q + 1 < s.size() && s[q+1] == '+') return true;
                    if (s[q] == '-' && q + 1 < s.size() && s[q+1] == '-') return true;
                    if (s[q] == '=') return true;
                }
            }
            return false;
        };
        // Pass: for each line that's a simple reg-copy, suppress and
        // forward-substitute within the same block.
        std::vector<bool> drop(lines.size(), false);
        for (size_t i = 0; i < lines.size(); i++) {
            if (drop[i]) continue;
            std::string dst, src;
            if (!matchCopy(lines[i], dst, src)) continue;
            // Forward substitute until block boundary or reassignment.
            bool used = false;
            for (size_t j = i + 1; j < lines.size(); j++) {
                if (isBlockBoundary(lines[j])) break;
                if (writesReg(lines[j], dst)) break;   // dst clobbered downstream
                if (writesReg(lines[j], src)) break;   // src clobbered — substitution would change meaning
                // Substitute.
                std::string before = lines[j];
                lines[j] = subWord(lines[j], dst, src);
                if (lines[j] != before) used = true;
            }
            // Drop the copy itself only if it was used downstream — otherwise
            // it might still convey meaning (e.g. setting up a callee-save).
            if (used) drop[i] = true;
        }
        // ---- Per-web variable naming (Ghidra-style SSA-lite) ----
        //
        // Each register WRITE starts a new "version" of that register
        // with its own pseudo-variable name. Reads use the current
        // version of the source register. So:
        //
        //   rax = foo();         // → lVar1 = foo();
        //   ecx = rax + 4;       //   iVar2 = lVar1 + 4;
        //   rax = bar(ecx);      //   lVar3 = bar(iVar2);
        //                            // ^ new web for rax — the lVar1
        //                            //   value's lifetime ended at the bar() call.
        //
        // Prefix chosen by the LHS register's WIDTH:
        //   8 bytes → l   (long / qword)
        //   4 bytes → i   (int / dword)
        //   2 bytes → s   (short / word)
        //   1 byte  → b   (byte)
        //
        // Params (rcx/rdx/r8/r9) start as p1..p4 and stay that way
        // until clobbered by a later WRITE.
        //
        // This is what Ghidra calls "per-web" naming: the same physical
        // register gets DIFFERENT pseudo-variable names in different
        // scopes when its value is replaced.
        //
        // Widened from `withContext` to `pretty` so --pretty mode also
        // gets pseudo-vars instead of raw register names — the GUI
        // defaults to --pretty when "Context" is unchecked and users
        // (rightly) read raw `r12d`/`r9w`/`xmm6` as "assembly leaking."
        if (pretty) {
            const char* regs64[4] = { "rcx", "rdx", "r8", "r9" };
            // Map: canonical 64-bit reg → current display name.
            std::map<std::string, std::string> regMap;
            // Counters for fresh pseudo-var names per type prefix.
            int varCounters[5] = {0, 0, 0, 0, 0};  // [b, s, i, l, x(xmm)]
            auto prefixIdxFor = [](int width) {
                switch (width) {
                    // XMM is 16 bytes and is used just as often for PACKED
                    // INTEGER / struct data as for floats. Naming it `fVar`
                    // asserts a type the instruction never established, and
                    // has actively misled analysis (a handle+XUID pair read
                    // as floats). `xVar` names the register class without
                    // claiming a scalar type.
                    case 16: return 4;     // XMM → xVar
                    case 8: return 3;
                    case 4: return 2;
                    case 2: return 1;
                    case 1: return 0;
                    default: return 2;     // unknown → assume int
                }
            };
            auto prefixChar = [](int idx) {
                static const char* p = "bsilx";
                return p[idx];
            };
            // Seed params — map ALL sub-register variants (Issue 3:
            // without this, `mov r13d, r8d` in the prolog sees r8d as
            // unmapped and creates a spurious iVar instead of p3).
            {
                static const std::vector<std::string> paramSubs[4] = {
                    {"rcx","ecx","cx","ch","cl"},
                    {"rdx","edx","dx","dh","dl"},
                    {"r8","r8d","r8w","r8b"},
                    {"r9","r9d","r9w","r9b"},
                };
                for (int i = 0; i < 4; i++) {
                    if (!paramUsed[i]) continue;
                    std::string pn = std::string("p") + std::to_string(i + 1);
                    for (auto& sub : paramSubs[i]) regMap[sub] = pn;
                }
            }
            // Track which canonical regs have ever been given a name
            // (including param seeds). Used by the Issue 2 fallback
            // to avoid re-mapping a clobbered register back to a param.
            std::set<std::string> everMapped;
            for (auto& kv : regMap) everMapped.insert(kv.first);
            // Map any reg name (including sub-regs like `eax`, `al`) to
            // its canonical 64-bit family name. XMM regs are their own
            // canonical family (each xmm slot is independent).
            auto canon = [](const std::string& r) -> std::string {
                static const std::vector<std::pair<std::string,std::string>> g = {
                    {"rax","rax"},{"eax","rax"},{"ax","rax"},{"ah","rax"},{"al","rax"},
                    {"rbx","rbx"},{"ebx","rbx"},{"bx","rbx"},{"bh","rbx"},{"bl","rbx"},
                    {"rcx","rcx"},{"ecx","rcx"},{"cx","rcx"},{"ch","rcx"},{"cl","rcx"},
                    {"rdx","rdx"},{"edx","rdx"},{"dx","rdx"},{"dh","rdx"},{"dl","rdx"},
                    {"rsi","rsi"},{"esi","rsi"},{"si","rsi"},{"sil","rsi"},
                    {"rdi","rdi"},{"edi","rdi"},{"di","rdi"},{"dil","rdi"},
                    {"rbp","rbp"},{"ebp","rbp"},{"bp","rbp"},{"bpl","rbp"},
                    {"r8","r8"},{"r8d","r8"},{"r8w","r8"},{"r8b","r8"},
                    {"r9","r9"},{"r9d","r9"},{"r9w","r9"},{"r9b","r9"},
                    {"r10","r10"},{"r10d","r10"},{"r10w","r10"},{"r10b","r10"},
                    {"r11","r11"},{"r11d","r11"},{"r11w","r11"},{"r11b","r11"},
                    {"r12","r12"},{"r12d","r12"},{"r12w","r12"},{"r12b","r12"},
                    {"r13","r13"},{"r13d","r13"},{"r13w","r13"},{"r13b","r13"},
                    {"r14","r14"},{"r14d","r14"},{"r14w","r14"},{"r14b","r14"},
                    {"r15","r15"},{"r15d","r15"},{"r15w","r15"},{"r15b","r15"},
                    {"xmm0","xmm0"},  {"xmm1","xmm1"},  {"xmm2","xmm2"},  {"xmm3","xmm3"},
                    {"xmm4","xmm4"},  {"xmm5","xmm5"},  {"xmm6","xmm6"},  {"xmm7","xmm7"},
                    {"xmm8","xmm8"},  {"xmm9","xmm9"},  {"xmm10","xmm10"},{"xmm11","xmm11"},
                    {"xmm12","xmm12"},{"xmm13","xmm13"},{"xmm14","xmm14"},{"xmm15","xmm15"},
                };
                for (auto& kv : g) if (kv.first == r) return kv.second;
                return "";
            };
            auto widthOf = [](const std::string& r) -> int {
                if (r.empty()) return 0;
                if (r == "rax" || r == "rbx" || r == "rcx" || r == "rdx"
                    || r == "rsi" || r == "rdi" || r == "rbp" || r == "rsp"
                    || r == "r8" || r == "r9" || r == "r10" || r == "r11"
                    || r == "r12" || r == "r13" || r == "r14" || r == "r15") return 8;
                if (r == "eax" || r == "ebx" || r == "ecx" || r == "edx"
                    || r == "esi" || r == "edi" || r == "ebp"
                    || r == "r8d" || r == "r9d" || r == "r10d" || r == "r11d"
                    || r == "r12d" || r == "r13d" || r == "r14d" || r == "r15d") return 4;
                if (r == "ax" || r == "bx" || r == "cx" || r == "dx"
                    || r == "si" || r == "di" || r == "bp"
                    || r == "r8w" || r == "r9w" || r == "r10w" || r == "r11w"
                    || r == "r12w" || r == "r13w" || r == "r14w" || r == "r15w") return 2;
                if (r == "al" || r == "ah" || r == "bl" || r == "bh"
                    || r == "cl" || r == "ch" || r == "dl" || r == "dh"
                    || r == "sil" || r == "dil" || r == "bpl" || r == "spl"
                    || r == "r8b" || r == "r9b" || r == "r10b" || r == "r11b"
                    || r == "r12b" || r == "r13b" || r == "r14b" || r == "r15b") return 1;
                // XMM regs map to a synthetic width 16 so prefixIdxFor
                // returns 'f' (the float prefix).
                if (r.size() >= 4 && r[0] == 'x' && r[1] == 'm' && r[2] == 'm') return 16;
                return 0;
            };
            // Skip preamble until the function-body `{`.
            bool inBody = false;
            // Index of the most recent line that renders a CALL and whose RAX
            // result has not yet been bound to a name. When the function reads
            // RAX after that call, we mint the name AND write the binding back
            // onto the call line, so the returned value is visible as a def
            // instead of appearing out of nowhere. -1 = nothing pending.
            long long pendingRetCallLine = -1;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                if (!inBody) {
                    if (lines[i] == "{") inBody = true;
                    continue;
                }
                // Find the `=` (excluding `==`/`!=`/`<=`/`>=`).
                std::string l = lines[i];
                size_t eqAt = std::string::npos;
                for (size_t j = 0; j < l.size(); j++) {
                    if (l[j] == '=') {
                        if (j > 0 && (l[j-1]=='!'||l[j-1]=='<'||l[j-1]=='>'||l[j-1]=='='))
                            continue;
                        if (j + 1 < l.size() && l[j+1] == '=') continue;
                        eqAt = j; break;
                    }
                }
                // Determine if this is a `<reg> = <rhs>;` assignment to a
                // bare register (versus, say, `*(...) = ...` which we
                // leave alone).
                std::string lhsReg, lhsRegCanon;
                int        lhsWidth = 0;
                if (eqAt != std::string::npos) {
                    std::string lhs = l.substr(0, eqAt);
                    // Trim whitespace.
                    size_t ls = 0;
                    while (ls < lhs.size() && (lhs[ls] == ' ' || lhs[ls] == '\t')) ls++;
                    while (!lhs.empty() && (lhs.back() == ' ' || lhs.back() == '\t')) lhs.pop_back();
                    lhs = lhs.substr(ls);
                    // Pure-identifier shape?
                    bool ident = !lhs.empty();
                    for (char c : lhs) {
                        if (!(std::isalnum((unsigned char) c) || c == '_')) { ident = false; break; }
                    }
                    if (ident) {
                        std::string can = canon(lhs);
                        if (!can.empty()) {
                            lhsReg = lhs;
                            lhsRegCanon = can;
                            lhsWidth = widthOf(lhs);
                        }
                    }
                }
                // ---- Lazy allocate pseudo-vars for unmapped reads ----
                //
                // After a CALL we erase caller-save regs from regMap
                // (they're clobbered). If the FUNCTION reads one again
                // before reassigning it (`if (rax == 0)`, `*(u32*)(rdx + 0xN)`),
                // we'd leak the raw register name. Pre-scan the read side
                // of this line, find any bare register tokens with no
                // current mapping, and allocate a fresh pseudo-var sized
                // by the register's width. That gives us the iVar7/lVar9
                // style Ghidra produces.
                {
                    static const std::vector<std::string> allRegs = {
                        "rax","eax","ax","ah","al",
                        "rbx","ebx","bx","bh","bl",
                        "rcx","ecx","cx","ch","cl",
                        "rdx","edx","dx","dh","dl",
                        "rsi","esi","si","sil",
                        "rdi","edi","di","dil",
                        "rbp","ebp","bp","bpl",
                        "r8","r8d","r8w","r8b",
                        "r9","r9d","r9w","r9b",
                        "r10","r10d","r10w","r10b",
                        "r11","r11d","r11w","r11b",
                        "r12","r12d","r12w","r12b",
                        "r13","r13d","r13w","r13b",
                        "r14","r14d","r14w","r14b",
                        "r15","r15d","r15w","r15b",
                        "xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7",
                        "xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15",
                    };
                    static const std::vector<std::vector<std::string>> familyGroups = {
                        {"rax","eax","ax","ah","al"},
                        {"rbx","ebx","bx","bh","bl"},
                        {"rcx","ecx","cx","ch","cl"},
                        {"rdx","edx","dx","dh","dl"},
                        {"rsi","esi","si","sil"},
                        {"rdi","edi","di","dil"},
                        {"rbp","ebp","bp","bpl"},
                        {"r8","r8d","r8w","r8b"},
                        {"r9","r9d","r9w","r9b"},
                        {"r10","r10d","r10w","r10b"},
                        {"r11","r11d","r11w","r11b"},
                        {"r12","r12d","r12w","r12b"},
                        {"r13","r13d","r13w","r13b"},
                        {"r14","r14d","r14w","r14b"},
                        {"r15","r15d","r15w","r15b"},
                        {"xmm0"},  {"xmm1"},  {"xmm2"},  {"xmm3"},
                        {"xmm4"},  {"xmm5"},  {"xmm6"},  {"xmm7"},
                        {"xmm8"},  {"xmm9"},  {"xmm10"}, {"xmm11"},
                        {"xmm12"}, {"xmm13"}, {"xmm14"}, {"xmm15"},
                    };
                    auto containsWord = [](const std::string& s, const std::string& w) {
                        size_t pos = 0;
                        while ((pos = s.find(w, pos)) != std::string::npos) {
                            bool lOk = (pos == 0)
                                || (!std::isalnum((unsigned char) s[pos - 1])
                                    && s[pos - 1] != '_');
                            size_t end = pos + w.size();
                            bool rOk = (end == s.size())
                                || (!std::isalnum((unsigned char) s[end])
                                    && s[end] != '_');
                            if (lOk && rOk) return true;
                            pos = end;
                        }
                        return false;
                    };
                    // Look at the READ side. For a CLEAN `<reg> = rhs;`
                    // (lhsReg non-empty) that's the RHS only; the LHS is
                    // a fresh def the assignment-handler downstream will
                    // allocate. For everything else — including compound
                    // assigns like `ecx += -0x6;` where the LHS is BOTH
                    // read and written — scan the whole line so the bare
                    // register on the left gets a name too.
                    std::string readView =
                        (eqAt != std::string::npos && !lhsReg.empty())
                          ? l.substr(eqAt + 1)
                          : l;
                    for (auto& rn : allRegs) {
                        if (rn == lhsReg) continue;  // LHS, not a read
                        auto it = regMap.find(rn);
                        if (it != regMap.end() && it->second != rn) continue;
                        if (!containsWord(readView, rn)) continue;
                        // Issue 2: For registers that map to a parameter
                        // slot (RCX→p1, RDX→p2, R8→p3, R9→p4) and that
                        // parameter was detected as used by the function,
                        // re-use the parameter name instead of allocating
                        // a fresh uninit pseudo-var. For RAX read before
                        // any write, use "retval_from_caller". Only apply
                        // these fallbacks for the FIRST lazy-allocate of
                        // this register — if it was previously mapped and
                        // then erased (e.g. by call-clobber), subsequent
                        // reads are new values that need fresh pseudo-vars.
                        std::string canRn = canon(rn);
                        std::string newName;
                        bool usedParamFallback = false;
                        if (!everMapped.count(rn)) {
                            // Map canonical reg → param index.
                            int pIdx2 = -1;
                            if (canRn == "rcx") pIdx2 = 0;
                            else if (canRn == "rdx") pIdx2 = 1;
                            else if (canRn == "r8")  pIdx2 = 2;
                            else if (canRn == "r9")  pIdx2 = 3;
                            if (pIdx2 >= 0 && paramUsed[pIdx2]) {
                                newName = std::string("p") + std::to_string(pIdx2 + 1);
                                usedParamFallback = true;
                            } else if (canRn == "rax" && pendingRetCallLine < 0) {
                                // `retval_from_caller` claims the value arrived
                                // in RAX from OUR caller. That is only true
                                // before this function makes any call of its
                                // own. Once a call has executed, RAX holds THAT
                                // call's result, and naming it
                                // `retval_from_caller` attributes the value to
                                // the wrong producer -- the same class of error
                                // as the stale-binding bug, just upstream.
                                newName = "retval_from_caller";
                                usedParamFallback = true;
                            }
                        }
                        if (!usedParamFallback) {
                            int w = widthOf(rn);
                            int pIdx = prefixIdxFor(w);
                            newName = std::string(1, prefixChar(pIdx))
                                    + "Var"
                                    + std::to_string(++varCounters[pIdx]);
                        }
                        // Bind the fresh RAX name back onto the CALL that
                        // produced it, so `if (lVarN != 0)` after a call reads
                        // as a check on the call's RETURN VALUE with a visible
                        // def, not as a variable that appears from nowhere.
                        // Only when the call and the use sit in the same
                        // straight-line run: an intervening label or brace
                        // means control can reach the use without the call.
                        if (canRn == "rax" && !usedParamFallback
                            && pendingRetCallLine >= 0
                            && (size_t)pendingRetCallLine < i) {
                            bool straightLine = true;
                            for (size_t bi2 = (size_t)pendingRetCallLine + 1; bi2 < i; ++bi2) {
                                if (drop[bi2]) continue;
                                const std::string& bl = lines[bi2];
                                size_t bp = bl.find_first_not_of(" \t");
                                if (bp == std::string::npos) continue;
                                if (bl[bp] == '{' || bl[bp] == '}') { straightLine = false; break; }
                                if (bl.find(':') != std::string::npos
                                    && bl.compare(bp, 4, "loc_") == 0) { straightLine = false; break; }
                            }
                            if (straightLine) {
                                std::string& cl = lines[(size_t)pendingRetCallLine];
                                size_t ip = cl.find_first_not_of(" \t");
                                if (ip == std::string::npos) ip = 0;
                                cl = cl.substr(0, ip) + newName + " = " + cl.substr(ip);
                            }
                            pendingRetCallLine = -1;   // bound once
                        }
                        bool seeded = false;
                        for (auto& g : familyGroups) {
                            if (std::find(g.begin(), g.end(), canRn) != g.end()) {
                                for (auto& sub : g) {
                                    regMap[sub] = newName;
                                    everMapped.insert(sub);
                                }
                                seeded = true;
                                break;
                            }
                        }
                        if (!seeded) {
                            regMap[rn] = newName;
                            everMapped.insert(rn);
                        }
                    }
                }

                // Substitute READS first (RHS only when there's an `=`).
                auto applySubs = [&](std::string& s) {
                    for (auto& [reg, alias] : regMap) {
                        if (alias == reg) continue;
                        s = subWord(s, reg, alias);
                    }
                };
                if (eqAt != std::string::npos && !lhsReg.empty()) {
                    // Plain `<reg> = rhs;` — preserve LHS, sub RHS only.
                    std::string lhsTxt = l.substr(0, eqAt);
                    std::string rhsTxt = l.substr(eqAt);
                    applySubs(rhsTxt);
                    lines[i] = lhsTxt + rhsTxt;
                } else {
                    // Compound assign, conditional, indirect-write, etc.
                    // The LHS is also a read — sub everywhere.
                    applySubs(lines[i]);
                }
                // Now if this was a `<reg> = <rhs>;` write, decide
                // between:
                //   (a) PURE COPY of another named identifier (param,
                //       pseudo-var, local, arg) — propagate the alias
                //       instead of allocating a new pseudo-var. Drops
                //       the line entirely (it's redundant). This keeps
                //       `mov rdi, rcx` rendered as p1 throughout instead
                //       of bumping rdi to lVar2 just to copy p1's value.
                //   (b) Any other expression — bump a new pseudo-var
                //       and rewrite the LHS.
                if (!lhsReg.empty()) {
                    // Extract just the RHS (after the `=`, before `;`).
                    std::string rhsStr;
                    {
                        size_t eq2 = lines[i].find(" = ");
                        if (eq2 != std::string::npos) {
                            rhsStr = lines[i].substr(eq2 + 3);
                            while (!rhsStr.empty()
                                && (rhsStr.front() == ' ' || rhsStr.front() == '\t')) rhsStr.erase(0, 1);
                            while (!rhsStr.empty()
                                && (rhsStr.back() == ' ' || rhsStr.back() == '\t' || rhsStr.back() == ';')) rhsStr.pop_back();
                        }
                    }
                    // Is RHS a pure identifier? We only copy-prop when
                    // the RHS is a SEMANTICALLY-STABLE identifier —
                    // params (p1..p4), locals (local_X), args (arg_X),
                    // globals (g_X). We do NOT propagate pseudo-vars
                    // (iVar/lVar/bVar/sVar) because those names are just
                    // sequential counters from per-web naming and
                    // propagating them lets bogus values bleed (e.g.
                    // `rdx = iVar25` where iVar25 happens to hold 0
                    // would mark `rdx + 0x110C` as `iVar25 + 0x110C` →
                    // the literal-inline pass then turns that into
                    // `0 + 0x110C`, mangling the real `p2 + 0x110C`).
                    bool isPureIdent = !rhsStr.empty();
                    for (char ch : rhsStr) {
                        if (!(std::isalnum((unsigned char) ch) || ch == '_')) {
                            isPureIdent = false; break;
                        }
                    }
                    bool isStableIdent = isPureIdent && (
                           (rhsStr.size() == 2 && rhsStr[0] == 'p'
                            && rhsStr[1] >= '1' && rhsStr[1] <= '4')
                        || rhsStr.find("local_") == 0
                        || rhsStr.find("arg_")   == 0
                        || rhsStr.find("g_")     == 0);
                    if (isStableIdent) {
                        // Copy-prop: map LHS family → RHS (without new var).
                        // Drop the now-redundant line.
                        static const std::vector<std::vector<std::string>> groups = {
                            {"rax","eax","ax","ah","al"},
                            {"rbx","ebx","bx","bh","bl"},
                            {"rcx","ecx","cx","ch","cl"},
                            {"rdx","edx","dx","dh","dl"},
                            {"rsi","esi","si","sil"},
                            {"rdi","edi","di","dil"},
                            {"rbp","ebp","bp","bpl"},
                            {"r8","r8d","r8w","r8b"},
                            {"r9","r9d","r9w","r9b"},
                            {"r10","r10d","r10w","r10b"},
                            {"r11","r11d","r11w","r11b"},
                            {"r12","r12d","r12w","r12b"},
                            {"r13","r13d","r13w","r13b"},
                            {"r14","r14d","r14w","r14b"},
                            {"r15","r15d","r15w","r15b"},
                        };
                        for (auto& g : groups) {
                            if (std::find(g.begin(), g.end(), lhsRegCanon) != g.end()) {
                                for (auto& sub : g) { regMap[sub] = rhsStr; everMapped.insert(sub); }
                                break;
                            }
                        }
                        regMap[lhsRegCanon] = rhsStr;
                        everMapped.insert(lhsRegCanon);
                        drop[i] = true;
                        continue;
                    }
                    int idx = prefixIdxFor(lhsWidth);
                    int n = ++varCounters[idx];
                    char nameBuf[24];
                    std::snprintf(nameBuf, sizeof(nameBuf), "%cVar%d",
                                  prefixChar(idx), n);
                    std::string newName = nameBuf;
                    // Rewrite the LHS substring in the line.
                    lines[i] = subWord(lines[i], lhsReg, newName);
                    // Update mapping. We map ALL aliases of this reg
                    // family to the new name so subsequent reads of
                    // `eax` (after `rax = ...`) also pick up the new name.
                    regMap[lhsRegCanon] = newName;
                    // Sub-reg synonyms: setting rax also reassigns eax/ax/al.
                    // We only track the canonical 64-bit name in regMap;
                    // subWord handles all reads via the canonical lookup
                    // because we registered canonical-only — but reads
                    // mention sub-regs by name and won't match. Fix:
                    // also map every sub-reg of this family to newName.
                    static const std::vector<std::vector<std::string>> groups = {
                        {"rax","eax","ax","ah","al"},
                        {"rbx","ebx","bx","bh","bl"},
                        {"rcx","ecx","cx","ch","cl"},
                        {"rdx","edx","dx","dh","dl"},
                        {"rsi","esi","si","sil"},
                        {"rdi","edi","di","dil"},
                        {"rbp","ebp","bp","bpl"},
                        {"r8","r8d","r8w","r8b"},
                        {"r9","r9d","r9w","r9b"},
                        {"r10","r10d","r10w","r10b"},
                        {"r11","r11d","r11w","r11b"},
                        {"r12","r12d","r12w","r12b"},
                        {"r13","r13d","r13w","r13b"},
                        {"r14","r14d","r14w","r14b"},
                        {"r15","r15d","r15w","r15b"},
                    };
                    for (auto& g : groups) {
                        if (std::find(g.begin(), g.end(), lhsRegCanon) != g.end()) {
                            // everMapped must record explicit WRITES too, not
                            // just the param seeds and lazy allocations. It is
                            // the "has this register ever held a value we named"
                            // flag that gates the `retval_from_caller` fallback;
                            // leaving writes out of it meant a register defined
                            // in the body, then clobbered by a CALL, was re-read
                            // as `retval_from_caller` -- attributing the value to
                            // the CALLER when it is in fact the result of the
                            // call two lines above.
                            for (auto& sub : g) { regMap[sub] = newName; everMapped.insert(sub); }
                            break;
                        }
                    }
                    everMapped.insert(lhsRegCanon);
                } else if (eqAt != std::string::npos) {
                    // Non-bare-reg write (e.g. `*(u64*)(...) = ...`).
                    // No mapping changes — RHS reads already substituted.
                } else {
                    // Side-effect line. Detect any reg writes (compound
                    // ops like `eax += ...`) and clear their mappings.
                    for (auto it = regMap.begin(); it != regMap.end(); ) {
                        if (writesReg(lines[i], it->first)) {
                            it = regMap.erase(it);
                        } else {
                            ++it;
                        }
                    }
                }
                // ---- Call-clobber: invalidate caller-save mappings ----
                // The Microsoft x64 ABI specifies rax/rcx/rdx/r8/r9/r10/r11
                // as caller-save. After a CALL, their prior values are
                // gone — leaving stale regMap entries pointing at the
                // OLD aliases causes wrong substitutions (the canonical
                // case is `if (eax == -1)` after a call rendering as
                // `if (oldAlias == -1)` instead of checking the new
                // return value).
                {
                    // Heuristic: a CALL renders as `<name>(...);` or
                    // `<name>(args);` — an identifier followed by `(`
                    // with a matching `)` and a trailing `;`. The
                    // identifier shape includes `sub_`, `FUN_`, named
                    // imports, or plain ident-followed-by-paren.
                    bool looksLikeCall = false;
                    std::string& l = lines[i];
                    size_t lp = 0;
                    while (lp < l.size() && (l[lp] == ' ' || l[lp] == '\t')) lp++;
                    if (lp + 1 < l.size() && (std::isalpha((unsigned char) l[lp]) || l[lp] == '_')) {
                        size_t id = lp;
                        while (id < l.size()
                               && (std::isalnum((unsigned char) l[id]) || l[id] == '_')) id++;
                        if (id < l.size() && l[id] == '(') looksLikeCall = true;
                    }
                    // CORRECTNESS: INDIRECT calls (vtable dispatch, function
                    // pointers) are lifted by LiftPseudo as `(*<expr>)(...)`,
                    // which starts with '(' and so never matched the
                    // identifier-followed-by-'(' shape above. RAX therefore kept
                    // its PRE-CALL binding across the call, and the classic
                    //     mov rax,[rcx]      ; rax = vtable ptr   -> lVar3
                    //     call [rax+0x28]    ; rax = RETURN VALUE
                    //     test rax,rax       ; check the RETURN VALUE
                    // rendered as `if (lVar3 != 0)` — a null-check on the VTABLE
                    // POINTER rather than on the call's result. That inverts the
                    // meaning of the guard. Match the indirect shape too.
                    if (!looksLikeCall && lp < l.size() && l[lp] == '(') {
                        // `(*expr)(` — the call operator right after the closing
                        // paren of the dereferenced callee expression.
                        size_t cp = l.find(")(", lp);
                        if (cp != std::string::npos && lp + 1 < l.size() && l[lp + 1] == '*')
                            looksLikeCall = true;
                    }
                    if (looksLikeCall) {
                        static const std::vector<std::string> callerSaves = {
                            "rax","rcx","rdx","r8","r9","r10","r11",
                            "eax","ecx","edx","r8d","r9d","r10d","r11d",
                            "ax","cx","dx","r8w","r9w","r10w","r11w",
                            "al","cl","dl","r8b","r9b","r10b","r11b","ah","ch","dh",
                        };
                        for (auto& nm : callerSaves) regMap.erase(nm);
                        // This call now owns RAX; the next read of RAX is its
                        // return value.
                        pendingRetCallLine = (long long) i;
                    } else if (!lhsRegCanon.empty() && lhsRegCanon == "rax") {
                        // RAX redefined by something other than a call — the
                        // pending call's result is dead.
                        pendingRetCallLine = -1;
                    }
                }
                // Drop self-assigns produced by substitution.
                {
                    std::string t = lines[i];
                    while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) t.erase(0, 1);
                    while (!t.empty() && (t.back() == ' ' || t.back() == '\t' || t.back() == ';')) t.pop_back();
                    size_t eqPos = t.find(" = ");
                    if (eqPos != std::string::npos) {
                        std::string lhsT = t.substr(0, eqPos);
                        std::string rhsT = t.substr(eqPos + 3);
                        if (!lhsT.empty() && lhsT == rhsT) drop[i] = true;
                    }
                }
            }
        }

        // ---- Expression folding (single-use def inlining) ----
        //
        // For each line shaped `regX = <expr>;`, look ahead within the
        // same basic block (stopping at any block boundary or CALL):
        //   - If regX is READ exactly once before being reassigned or
        //     clobbered (CALL clobbers caller-save regs), inline <expr>
        //     into that single use and DROP the def line.
        //   - Recursive: the inlined <expr> may itself contain regs that
        //     are also single-use, so we sweep multiple passes until no
        //     more folds happen.
        //
        // Produces Ghidra-style compound expressions like
        //   uVar = *(uint*)(*(longlong*)(*(longlong*)(TEB + idx*8) + 0x20) + 0x308 + (...) * 4);
        // instead of N separate intermediate assignments.
        //
        // Conservative cap: only fires when the RHS doesn't contain
        // sub_X(...) (calls have side effects we mustn't reorder) and
        // the target register is one of the canonical x86-64 GPRs.
        if (withContext) {
            // Caller-save regs invalidated by a CALL.
            static const std::set<std::string> callerSave = {
                "rax","rcx","rdx","r8","r9","r10","r11",
                "eax","ecx","edx","r8d","r9d","r10d","r11d",
                "ax","cx","dx","r8w","r9w","r10w","r11w",
                "al","cl","dl","r8b","r9b","r10b","r11b",
            };
            // Match `<reg> = <rhs>;` (after trim). Returns "" rhs if not a
            // simple assignment we can fold.
            auto matchDef = [](const std::string& l,
                                std::string& reg, std::string& rhs) -> bool {
                std::string t = l;
                size_t i0 = 0;
                while (i0 < t.size() && (t[i0]==' '||t[i0]=='\t')) i0++;
                std::string body0 = t.substr(i0);
                // Trim trailing.
                while (!body0.empty() && (body0.back()==' '||body0.back()=='\t')) body0.pop_back();
                if (body0.empty() || body0.back() != ';') return false;
                body0.pop_back();   // drop ';'
                // Find ` = ` (with surrounding spaces to avoid `==`).
                size_t eq = body0.find(" = ");
                if (eq == std::string::npos) return false;
                std::string lhs = body0.substr(0, eq);
                std::string r   = body0.substr(eq + 3);
                // LHS must be a bare register name.
                if (lhs.empty()) return false;
                for (char c : lhs) {
                    if (!(std::isalnum((unsigned char) c) || c == '_')) return false;
                }
                reg = lhs;
                rhs = r;
                return true;
            };
            auto containsCall = [](const std::string& s) -> bool {
                // Any call-shaped construct.
                if (s.find("sub_") != std::string::npos) return true;
                if (s.find("(...)") != std::string::npos) return true;
                if (s.find("FUN_") != std::string::npos) return true;
                // Heuristic: an identifier followed immediately by `(`.
                size_t p = 0;
                while ((p = s.find('(', p)) != std::string::npos) {
                    if (p == 0) { p++; continue; }
                    char c = s[p-1];
                    if (std::isalnum((unsigned char) c) || c == '_') return true;
                    p++;
                }
                return false;
            };
            // Memory loads are observable side-effects (volatile, MMIO,
            // aliasing). Folding them through copy-prop loses the
            // explicit load statement, which the user often wants to
            // see. Keep the def as a standalone line.
            auto containsMemLoad = [](const std::string& s) -> bool {
                static const char* needles[] = {
                    "*(u8*)",  "*(u16*)", "*(u32*)", "*(u64*)",
                    "*(s8*)",  "*(s16*)", "*(s32*)", "*(s64*)",
                    "*(f32*)", "*(f64*)",
                };
                for (auto* n : needles) {
                    if (s.find(n) != std::string::npos) return true;
                }
                return false;
            };
            // Count whole-word matches of `name` in `text`.
            auto countWord = [](const std::string& text, const std::string& name) -> int {
                int n = 0;
                size_t p = 0;
                while ((p = text.find(name, p)) != std::string::npos) {
                    bool lb = (p == 0) || !(std::isalnum((unsigned char) text[p-1]) || text[p-1] == '_');
                    bool rb = (p + name.size() == text.size())
                          || !(std::isalnum((unsigned char) text[p+name.size()])
                               || text[p+name.size()] == '_');
                    if (lb && rb) n++;
                    p += name.size();
                }
                return n;
            };
            // Whole-word substitute.
            auto subAll = [](std::string s, const std::string& from,
                              const std::string& to) -> std::string {
                std::string out; out.reserve(s.size());
                size_t i = 0;
                while (i < s.size()) {
                    bool m = (i + from.size() <= s.size()
                              && s.compare(i, from.size(), from) == 0);
                    if (m) {
                        bool lb = (i == 0) || !(std::isalnum((unsigned char) s[i-1]) || s[i-1] == '_');
                        bool rb = (i + from.size() == s.size())
                              || !(std::isalnum((unsigned char) s[i+from.size()])
                                   || s[i+from.size()] == '_');
                        if (lb && rb) {
                            // Wrap the substitution in parens unless it's already a primary
                            // expression (single ident, literal, or already parenthesized).
                            bool needParens = false;
                            for (char c : to) {
                                if (c == '+' || c == '-' || c == '*' || c == '/'
                                    || c == '&' || c == '|' || c == '^' || c == ' ') {
                                    needParens = true; break;
                                }
                            }
                            // Already-parenthesized expressions or pointer derefs are fine.
                            if (!to.empty() && (to.front() == '(' || to.front() == '*'
                                                || to.front() == '"'))
                                needParens = false;
                            out += needParens ? "(" + to + ")" : to;
                            i += from.size();
                            continue;
                        }
                    }
                    out.push_back(s[i++]);
                }
                return out;
            };
            // Multi-pass fold until no more folds happen.
            bool changed = true;
            int passes = 0;
            while (changed && passes < 6) {
                changed = false;
                passes++;
                for (size_t i = 0; i < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string defReg, defRhs;
                    if (!matchDef(lines[i], defReg, defRhs)) continue;
                    // Don't fold call-bearing RHS (side effects).
                    if (containsCall(defRhs)) continue;
                    // Issue 1: Don't fold a return-register capture
                    // when the preceding non-dropped line is a bare
                    // CALL. The call-return capture pass (runs later)
                    // needs the two-line pattern intact to produce
                    // `bVar = FUN_xxx(...)`.  Without this guard, the
                    // expression folder inlines the return-value read
                    // into a downstream `if (...)`, destroying the
                    // pattern and making the variable assignment
                    // invisible.
                    {
                        std::string rTrim = defRhs;
                        while (!rTrim.empty() && (rTrim.front()==' '||rTrim.front()=='\t')) rTrim.erase(0,1);
                        while (!rTrim.empty() && (rTrim.back()==' '||rTrim.back()=='\t')) rTrim.pop_back();
                        bool isRetReg = (rTrim=="rax"||rTrim=="eax"||rTrim=="ax"||rTrim=="al"
                                         ||rTrim=="retval_from_caller");
                        if (isRetReg) {
                            // Find the preceding non-dropped line.
                            bool prevIsCall = false;
                            for (size_t pi = i; pi > 0; ) {
                                --pi;
                                if (drop[pi]) continue;
                                // Bare call shape: `<ident>(...);\s*(// ...)?`
                                std::string pt = lines[pi];
                                size_t s0 = 0;
                                while (s0 < pt.size() && (pt[s0]==' '||pt[s0]=='\t')) s0++;
                                pt = pt.substr(s0);
                                if (!pt.empty()
                                    && (std::isalpha((unsigned char)pt[0]) || pt[0]=='_' || pt[0]=='*')
                                    && pt.find('(') != std::string::npos
                                    && pt.find(");") != std::string::npos
                                    && pt.find(" = ") == std::string::npos) {
                                    prevIsCall = true;
                                }
                                break;
                            }
                            if (prevIsCall) continue;
                        }
                    }
                    // Memory loads: normally we don't fold them because
                    // they're observable (volatile, MMIO, aliasing). But
                    // for pointer-chain walks — where the loaded value is
                    // immediately re-used as the base of ANOTHER load —
                    // folding produces readable Ghidra-style nested
                    // derefs (`*(u32*)(*(u64*)(p1+0x28)+0x10)`) instead
                    // of an opaque temporary. Decide here and let the
                    // call-clobber guard below stop us if a side-effect
                    // sits between def and use.
                    bool defIsMemLoad = containsMemLoad(defRhs);
                    bool allowMemFold = false;
                    if (defIsMemLoad) {
                        // Scan ahead to find the (unique) use line and
                        // check whether defReg appears inside a `*(uN*)(...)`
                        // dereference there. If so we're chaining loads
                        // and the fold is a readability win.
                        int  uc = 0;
                        size_t ul = (size_t) -1;
                        bool   clob = false;
                        bool   sawWriteBetween = false;
                        for (size_t jj = i + 1;
                             jj < lines.size() && !clob; jj++) {
                            if (drop[jj]) continue;
                            if (isBlockBoundary(lines[jj])) { clob = true; break; }
                            if (containsCall(lines[jj])) { clob = true; break; }
                            // Memory STORE between def and use would
                            // potentially mutate the source pointer's
                            // target → can't safely re-execute the load.
                            // Match `*(uN*)(...) = ...` on the LHS.
                            {
                                std::string ts = lines[jj];
                                size_t p0 = 0;
                                while (p0 < ts.size()
                                       && (ts[p0] == ' ' || ts[p0] == '\t')) p0++;
                                if (ts.compare(p0, 3, "*(u") == 0
                                 || ts.compare(p0, 3, "*(s") == 0
                                 || ts.compare(p0, 3, "*(f") == 0) {
                                    // The line is some `*(...) = ...;` write.
                                    size_t eq = ts.find(" = ", p0);
                                    if (eq != std::string::npos) {
                                        sawWriteBetween = true;
                                        clob = true;
                                        break;
                                    }
                                }
                            }
                            int c = countWord(lines[jj], defReg);
                            if (c == 0) continue;
                            uc += c; ul = jj;
                            if (uc > 1) { clob = true; break; }
                        }
                        if (!sawWriteBetween && uc == 1 && ul != (size_t) -1) {
                            // Check the use line for a `*(uN*)(... defReg ...)`
                            // pattern — i.e. defReg is read as a pointer base.
                            const std::string& U = lines[ul];
                            static const char* kPrefixes[] = {
                                "*(u8*)(",  "*(u16*)(", "*(u32*)(", "*(u64*)(",
                                "*(s8*)(",  "*(s16*)(", "*(s32*)(", "*(s64*)(",
                                "*(f32*)(", "*(f64*)("
                            };
                            for (const char* pre : kPrefixes) {
                                size_t plen = std::strlen(pre);
                                size_t pos = 0;
                                while ((pos = U.find(pre, pos)) != std::string::npos) {
                                    // Find matching ')' and look for defReg between.
                                    int depth = 1;
                                    size_t scan = pos + plen;
                                    size_t close = std::string::npos;
                                    while (scan < U.size() && depth > 0) {
                                        if (U[scan] == '(') depth++;
                                        else if (U[scan] == ')') {
                                            depth--;
                                            if (depth == 0) { close = scan; break; }
                                        }
                                        scan++;
                                    }
                                    if (close != std::string::npos) {
                                        std::string inner = U.substr(pos + plen,
                                            close - (pos + plen));
                                        if (countWord(inner, defReg) > 0) {
                                            allowMemFold = true;
                                            break;
                                        }
                                    }
                                    pos += plen;
                                }
                                if (allowMemFold) break;
                            }
                        }
                    }
                    if (defIsMemLoad && !allowMemFold) continue;
                    // Only fold canonical x86 register names OR the
                    // SSA-style pseudo-vars introduced by the per-web
                    // naming pass (iVar1/lVar2/bVar3/sVar4).
                    static const std::set<std::string> foldable = {
                        "rax","rbx","rcx","rdx","rsi","rdi","rbp",
                        "r8","r9","r10","r11","r12","r13","r14","r15",
                        "eax","ebx","ecx","edx","esi","edi","ebp",
                        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d",
                        "ax","bx","cx","dx","r8w","r9w","r10w","r11w",
                        "al","bl","cl","dl","r8b","r9b","r10b","r11b",
                    };
                    bool isSsaPseudo = false;
                    if (defReg.size() >= 5 && defReg.substr(1, 3) == "Var") {
                        char p = defReg[0];
                        if (p == 'b' || p == 's' || p == 'i' || p == 'l') {
                            bool allDigits = true;
                            for (size_t k = 4; k < defReg.size(); k++) {
                                if (!std::isdigit((unsigned char) defReg[k])) { allDigits = false; break; }
                            }
                            isSsaPseudo = allDigits;
                        }
                    }
                    if (!foldable.count(defReg) && !isSsaPseudo) continue;
                    // ---- Literal inlining (no single-use limit) ----
                    // If RHS is a trivial constant (digit / 0xN / -N),
                    // substitute it at every downstream use until the
                    // var is reassigned or we leave the block. Then drop
                    // the def. This kills the `iVar28 = 0; local_X =
                    // iVar28;` pattern dead in its tracks.
                    {
                        std::string lit = defRhs;
                        while (!lit.empty() && (lit.front() == ' ' || lit.front() == '\t')) lit.erase(0, 1);
                        while (!lit.empty() && (lit.back() == ' ' || lit.back() == '\t')) lit.pop_back();
                        bool isLiteral = !lit.empty();
                        size_t lc = 0;
                        if (lit[0] == '-') lc = 1;
                        if (lc + 1 < lit.size() && lit[lc] == '0'
                            && (lit[lc+1] == 'x' || lit[lc+1] == 'X')) lc += 2;
                        if (lc >= lit.size()) isLiteral = false;
                        for (size_t k = lc; k < lit.size() && isLiteral; k++) {
                            if (!std::isxdigit((unsigned char) lit[k])) isLiteral = false;
                        }
                        if (isLiteral) {
                            bool used = false;
                            for (size_t j = i + 1; j < lines.size(); j++) {
                                if (drop[j]) continue;
                                if (isBlockBoundary(lines[j])) {
                                    // Allow literal substitution INTO an
                                    // `if (` or `} else if (` line that
                                    // reads our variable (comparison
                                    // context). This lets `iVar = 0;
                                    // if (iVar == x)` collapse properly.
                                    std::string bt = lines[j];
                                    size_t bp = 0;
                                    while (bp < bt.size()
                                           && (bt[bp]==' '||bt[bp]=='\t')) bp++;
                                    std::string btrim = bt.substr(bp);
                                    if ((btrim.find("if (") == 0
                                         || btrim.find("} else if (") == 0)
                                        && countWord(lines[j], defReg) > 0) {
                                        std::string trial = subAll(lines[j],
                                                                    defReg, lit);
                                        if (trial != lines[j]) {
                                            lines[j] = trial;
                                            used = true;
                                        }
                                    }
                                    break;
                                }
                                // Reassignment to defReg ends the run.
                                std::string lhsR, rhsR;
                                if (matchDef(lines[j], lhsR, rhsR)
                                    && lhsR == defReg) break;
                                int c = countWord(lines[j], defReg);
                                if (c == 0) continue;
                                // SAFETY: don't substitute the literal
                                // into the LHS of a compound assign.
                                // `EAX = 0x40; EAX -= ECX;` mustn't
                                // become `0x40 -= ECX;` (invalid C —
                                // can't assign to a literal). Instead
                                // fuse the two lines into a single
                                // expression on line j.
                                {
                                    // Trim leading ws to check the LHS.
                                    std::string tj = lines[j];
                                    size_t p0 = 0;
                                    while (p0 < tj.size()
                                           && (tj[p0] == ' ' || tj[p0] == '\t')) p0++;
                                    if (p0 + defReg.size() < tj.size()
                                        && tj.compare(p0, defReg.size(), defReg) == 0) {
                                        size_t after = p0 + defReg.size();
                                        // After the LHS, look for ` <op>= `
                                        // (compound assignment). Skip whitespace.
                                        size_t s = after;
                                        while (s < tj.size() && tj[s] == ' ') s++;
                                        // Compound ops: + - ^ | & * / % followed by =.
                                        if (s + 1 < tj.size()
                                            && (tj[s] == '+' || tj[s] == '-'
                                             || tj[s] == '^' || tj[s] == '|'
                                             || tj[s] == '&' || tj[s] == '*'
                                             || tj[s] == '/' || tj[s] == '%')
                                            && tj[s + 1] == '=') {
                                            // Fuse: lines[j] = "<defReg> = <lit> <op> <rhs>;"
                                            std::string op(1, tj[s]);
                                            size_t rhsStart = s + 2;
                                            while (rhsStart < tj.size()
                                                   && tj[rhsStart] == ' ') rhsStart++;
                                            std::string rhsT = tj.substr(rhsStart);
                                            // Strip trailing semicolon for clean fuse.
                                            while (!rhsT.empty()
                                                   && (rhsT.back() == ' '
                                                       || rhsT.back() == ';'))
                                                rhsT.pop_back();
                                            std::string lead = tj.substr(0, p0);
                                            lines[j] = lead + defReg + " = "
                                                     + lit + " " + op + " "
                                                     + rhsT + ";";
                                            used = true;
                                            continue;
                                        }
                                        // Plain `=` (not compound) — also
                                        // a write target; skip too.
                                        if (s < tj.size() && tj[s] == '=') continue;
                                    }
                                    // Shift-assigns: `<= 0xN`, `>>= 0xN`
                                    // (two-char op + `=`).
                                    if (p0 + defReg.size() < tj.size()
                                        && tj.compare(p0, defReg.size(), defReg) == 0) {
                                        size_t after = p0 + defReg.size();
                                        size_t s = after;
                                        while (s < tj.size() && tj[s] == ' ') s++;
                                        if (s + 2 < tj.size()
                                            && ((tj[s] == '<' && tj[s+1] == '<')
                                             || (tj[s] == '>' && tj[s+1] == '>'))
                                            && tj[s+2] == '=') {
                                            std::string op = tj.substr(s, 2);
                                            size_t rhsStart = s + 3;
                                            while (rhsStart < tj.size()
                                                   && tj[rhsStart] == ' ') rhsStart++;
                                            std::string rhsT = tj.substr(rhsStart);
                                            while (!rhsT.empty()
                                                   && (rhsT.back() == ' '
                                                       || rhsT.back() == ';'))
                                                rhsT.pop_back();
                                            std::string lead = tj.substr(0, p0);
                                            lines[j] = lead + defReg + " = "
                                                     + lit + " " + op + " "
                                                     + rhsT + ";";
                                            used = true;
                                            continue;
                                        }
                                    }
                                }
                                std::string trial = subAll(lines[j], defReg, lit);
                                // Safety: a substitution into address
                                // arithmetic that produces `(0 + N)` or
                                // `(0 - N)` is almost certainly wrong
                                // (the register held a real address, the
                                // earlier `xor reg, reg` cleared a
                                // DIFFERENT use). Reject those.
                                if (lit == "0"
                                    && (trial.find("(0 + ") != std::string::npos
                                     || trial.find("(0 - ") != std::string::npos)) {
                                    continue;
                                }
                                lines[j] = trial;
                                used = true;
                            }
                            if (used) { drop[i] = true; changed = true; }
                            continue;
                        }
                    }
                    // Walk forward looking for the next read of defReg.
                    int useCount = 0;
                    size_t useLine = (size_t) -1;
                    bool clobbered = false;
                    for (size_t j = i + 1; j < lines.size() && !clobbered; j++) {
                        if (drop[j]) continue;
                        if (isBlockBoundary(lines[j])) { clobbered = true; break; }
                        // A call clobbers caller-save regs.
                        if (containsCall(lines[j]) && callerSave.count(defReg)) {
                            // Still allow the call's argument annotation
                            // to consume this reg's value IF the call
                            // line itself reads our reg. But to keep it
                            // simple we just stop folding at the call.
                            int c = countWord(lines[j], defReg);
                            if (c > 0) { useCount += c; useLine = j; }
                            clobbered = true;
                            break;
                        }
                        int c = countWord(lines[j], defReg);
                        if (c > 0) {
                            // Is this line a write to defReg? If so, we
                            // either consume our def or the write is a
                            // pure clobber (depending on whether the
                            // write expression itself reads defReg).
                            std::string lhsReg, lhsRhs;
                            bool isAssign = matchDef(lines[j], lhsReg, lhsRhs);
                            if (isAssign && lhsReg == defReg) {
                                // Counts as use of defReg in lhsRhs if
                                // any, then the LHS reassignment.
                                int ru = countWord(lhsRhs, defReg);
                                if (ru > 0) { useCount += ru; useLine = j; }
                                clobbered = true;
                                break;
                            }
                            // Sub-register write also clobbers.
                            if (isAssign && !lhsReg.empty()) {
                                // Check whether the LHS sub-reg
                                // corresponds to our defReg.
                                bool isSubWrite = false;
                                // Quick hack: defReg is in some 64-bit
                                // canonical reg group; check via sub-reg list.
                                static const std::vector<std::vector<std::string>> groups = {
                                    {"rax","eax","ax","ah","al"},
                                    {"rbx","ebx","bx","bh","bl"},
                                    {"rcx","ecx","cx","ch","cl"},
                                    {"rdx","edx","dx","dh","dl"},
                                    {"rsi","esi","si","sil"},
                                    {"rdi","edi","di","dil"},
                                    {"rbp","ebp","bp","bpl"},
                                    {"r8","r8d","r8w","r8b"},
                                    {"r9","r9d","r9w","r9b"},
                                    {"r10","r10d","r10w","r10b"},
                                    {"r11","r11d","r11w","r11b"},
                                    {"r12","r12d","r12w","r12b"},
                                    {"r13","r13d","r13w","r13b"},
                                    {"r14","r14d","r14w","r14b"},
                                    {"r15","r15d","r15w","r15b"},
                                };
                                for (auto& g : groups) {
                                    bool defIn = false, lhsIn = false;
                                    for (auto& n : g) {
                                        if (n == defReg) defIn = true;
                                        if (n == lhsReg) lhsIn = true;
                                    }
                                    if (defIn && lhsIn && defReg != lhsReg) {
                                        isSubWrite = true; break;
                                    }
                                }
                                if (isSubWrite) {
                                    // Count any read of defReg in lhsRhs.
                                    int ru = countWord(lhsRhs, defReg);
                                    if (ru > 0) { useCount += ru; useLine = j; }
                                    clobbered = true;
                                    break;
                                }
                            }
                            // Plain read.
                            useCount += c;
                            useLine = j;
                            // Don't break — keep counting; if >1, we can't fold.
                            if (useCount > 1) { clobbered = true; break; }
                        }
                    }
                    if (useCount == 1 && useLine != (size_t) -1) {
                        // Inline defRhs at the use site, RHS only.
                        // Same LHS-preservation logic as the carry-forward.
                        std::string ul = lines[useLine];
                        size_t eqAt = std::string::npos;
                        for (size_t j = 0; j < ul.size(); j++) {
                            if (ul[j] == '=') {
                                if (j > 0 && (ul[j-1]=='!'||ul[j-1]=='<'||ul[j-1]=='>'||ul[j-1]=='='))
                                    continue;
                                if (j + 1 < ul.size() && ul[j+1] == '=') continue;
                                eqAt = j; break;
                            }
                        }
                        if (eqAt != std::string::npos) {
                            std::string lhsPart = ul.substr(0, eqAt);
                            std::string rhsPart = ul.substr(eqAt);
                            rhsPart = subAll(rhsPart, defReg, defRhs);
                            lines[useLine] = lhsPart + rhsPart;
                        } else {
                            lines[useLine] = subAll(ul, defReg, defRhs);
                        }
                        drop[i] = true;
                        changed = true;
                    }
                }
            }
        }

        // ---- Constant expression simplification (Issue 8) ----
        //
        // After expression inlining, patterns like `(x + 0x8) + 0x4`
        // or `(x + 0x8) - 0x4` appear where two consecutive add/sub
        // operations with constant hex operands can be folded:
        //   (x + A) + B  →  x + (A+B)
        //   (x + A) - B  →  x + (A-B)  (if A-B > 0), x - (B-A) (if A-B < 0)
        //   (x - A) + B  →  x + (B-A)  (if B-A > 0), x - (A-B) (if A-B > 0)
        //   (x - A) - B  →  x - (A+B)
        // Recognises the `(<expr> +/- 0xH) +/- 0xH` text shape.
        if (withContext) {
            auto parseHex = [](const std::string& s) -> int64_t {
                if (s.empty()) return 0;
                bool neg = (s[0] == '-');
                size_t off = neg ? 1 : 0;
                while (off < s.size() && s[off] == ' ') off++;
                if (off + 2 < s.size() && s[off] == '0'
                    && (s[off+1] == 'x' || s[off+1] == 'X')) off += 2;
                int64_t v = 0;
                for (size_t k = off; k < s.size(); k++) {
                    char c = s[k];
                    if (c >= '0' && c <= '9') v = v*16 + (c - '0');
                    else if (c >= 'a' && c <= 'f') v = v*16 + 10 + (c - 'a');
                    else if (c >= 'A' && c <= 'F') v = v*16 + 10 + (c - 'A');
                    else break;
                }
                return neg ? -v : v;
            };
            auto isHexLit = [](const std::string& s) -> bool {
                if (s.size() < 3) return false;
                size_t off = 0;
                if (s[0] == '-') off = 1;
                if (off + 2 >= s.size()) return false;
                if (s[off] != '0' || (s[off+1] != 'x' && s[off+1] != 'X')) return false;
                for (size_t k = off + 2; k < s.size(); k++) {
                    char c = s[k];
                    if (!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F'))) return false;
                }
                return true;
            };
            // Scan every non-dropped line for `(<stuff> +/- 0xA) +/- 0xB`.
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];
                // Iterate, looking for `) + 0x` or `) - 0x` patterns.
                bool changed8 = true;
                int foldPasses = 0;
                while (changed8 && foldPasses < 4) {
                    changed8 = false;
                    foldPasses++;
                    size_t pos = 0;
                    while (pos < l.size()) {
                        // Find `) + 0x` or `) - 0x`.
                        size_t cp = l.find(") + 0x", pos);
                        char outerOp = '+';
                        if (cp == std::string::npos) {
                            cp = l.find(") - 0x", pos);
                            outerOp = '-';
                        }
                        if (cp == std::string::npos) {
                            // Also try `) + 0X` / `) - 0X`.
                            cp = l.find(") + 0X", pos);
                            outerOp = '+';
                            if (cp == std::string::npos) {
                                cp = l.find(") - 0X", pos);
                                outerOp = '-';
                            }
                        }
                        if (cp == std::string::npos) break;
                        // Extract outer constant B (starts at cp+4).
                        size_t bStart = cp + 4;
                        size_t bEnd = bStart;
                        if (bEnd < l.size() && l[bEnd] == '0'
                            && bEnd + 1 < l.size()
                            && (l[bEnd+1] == 'x' || l[bEnd+1] == 'X')) bEnd += 2;
                        while (bEnd < l.size() && std::isxdigit((unsigned char)l[bEnd])) bEnd++;
                        std::string bStr = l.substr(bStart, bEnd - bStart);
                        if (!isHexLit(bStr)) { pos = cp + 1; continue; }
                        int64_t bVal = parseHex(bStr);
                        // Find the matching open `(` for the `)` at cp.
                        int depth = 0;
                        size_t openParen = std::string::npos;
                        for (size_t k = cp; k > 0; ) {
                            k--;
                            if (l[k] == ')') depth++;
                            else if (l[k] == '(') {
                                if (depth == 0) { openParen = k; break; }
                                depth--;
                            }
                        }
                        if (openParen == std::string::npos) { pos = cp + 1; continue; }
                        // Inside the parens: <expr> <op> 0x<A>.
                        std::string inner = l.substr(openParen + 1, cp - openParen - 1);
                        // Find the LAST ` + 0x` or ` - 0x` in inner at depth 0.
                        size_t innerOp = std::string::npos;
                        char innerOpCh = 0;
                        {
                            int dp = 0;
                            for (size_t k = 0; k + 5 < inner.size(); k++) {
                                if (inner[k] == '(') dp++;
                                else if (inner[k] == ')') dp--;
                                else if (dp == 0 && inner[k] == ' '
                                         && (inner[k+1] == '+' || inner[k+1] == '-')
                                         && inner[k+2] == ' '
                                         && inner[k+3] == '0'
                                         && (inner[k+4] == 'x' || inner[k+4] == 'X')) {
                                    innerOp = k + 1;
                                    innerOpCh = inner[k+1];
                                }
                            }
                        }
                        if (innerOp == std::string::npos) { pos = cp + 1; continue; }
                        std::string expr = inner.substr(0, innerOp - 1);
                        std::string aStr = inner.substr(innerOp + 2);
                        while (!aStr.empty() && aStr.front() == ' ') aStr.erase(0, 1);
                        if (!isHexLit(aStr)) { pos = cp + 1; continue; }
                        int64_t aVal = parseHex(aStr);
                        // Apply signs: inner: +A → +aVal, -A → -aVal.
                        int64_t signedA = (innerOpCh == '+') ? aVal : -aVal;
                        int64_t signedB = (outerOp == '+') ? bVal : -bVal;
                        int64_t combined = signedA + signedB;
                        // Build replacement: `<expr> + 0xCOMBINED` or `<expr> - 0xCOMBINED`.
                        char buf[32];
                        std::string replacement;
                        if (combined == 0) {
                            replacement = expr;
                        } else if (combined > 0) {
                            std::snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)combined);
                            replacement = "(" + expr + " + " + buf + ")";
                        } else {
                            std::snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)(-combined));
                            replacement = "(" + expr + " - " + buf + ")";
                        }
                        l = l.substr(0, openParen) + replacement + l.substr(bEnd);
                        changed8 = true;
                        // Re-scan from the start of the replacement.
                        pos = openParen;
                    }
                }
            }
        }

        // ---- Struct-field hints for parameters ----
        //
        // When the user writes C++ code like `p1->field_10`, the compiler
        // emits `mov reg, [p1 + 0x10]` which we currently render as
        // `*(u64*)(p1 + 0x10)`. Rewrite that arrow-form when the base is
        // a known parameter (p1..p4) so the output reads like C++.
        // We only fire on positive constant displacements (the common
        // member-access shape) and leave negative offsets / register
        // indices alone (those are usually arithmetic, not field access).
        if (withContext) {
            // Build the pattern matchers as a list: for each (paramName,
            // typeWidth), look for `*(uW*)(<paramName> + 0xN)` and
            // rewrite to `<paramName>->field_N`. Iterate widths so we
            // can target both u8/u16/u32/u64 ptr-derefs.
            const char* paramNames[4] = { "p1", "p2", "p3", "p4" };
            const char* widthTags[4]  = { "u8", "u16", "u32", "u64" };
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];
                for (auto pn : paramNames) {
                    for (auto wt : widthTags) {
                        // Pattern: *(<wt>*)(<pn> + 0xH)   or
                        //          *(<wt>*)(<pn>)         (zero offset)
                        // Replace with <pn>->field_H (or <pn>[0] for zero).
                        std::string pat1 = std::string("*(") + wt + "*)(" + pn + " + 0x";
                        size_t pos = 0;
                        while ((pos = l.find(pat1, pos)) != std::string::npos) {
                            size_t after = pos + pat1.size();
                            std::string hex;
                            while (after < l.size()
                                && std::isxdigit((unsigned char) l[after])) {
                                hex.push_back(l[after++]);
                            }
                            if (after < l.size() && l[after] == ')' && !hex.empty()) {
                                std::string rep = std::string(pn) + "->field_" + hex;
                                l.replace(pos, (after + 1) - pos, rep);
                                pos += rep.size();
                            } else {
                                pos += pat1.size();
                            }
                        }
                        // Bare base form: *(<wt>*)(<pn>) — render as `*<pn>`.
                        std::string pat2 = std::string("*(") + wt + "*)(" + pn + ")";
                        pos = 0;
                        std::string rep2 = std::string("*") + pn;
                        while ((pos = l.find(pat2, pos)) != std::string::npos) {
                            l.replace(pos, pat2.size(), rep2);
                            pos += rep2.size();
                        }
                    }
                }
            }
        }

        // ---- Inline call-arg comments back into the parens ----
        //
        // The CALL-arg annotator emits `sub_X(...);   /* args: rcx=A,
        // rdx=B, r8=C, r9=D */`. Real C/C++ decompilers put the args
        // directly inside the parens. Rewrite by parsing the comment,
        // extracting the argument values (the part after `=`), and
        // substituting `(...)` with `(A, B, C, D)`. Drop the comment.
        //
        // Complaint #31: when no args were captured at all (no /* args:
        // ... */ comment), the leftover `(...)` reads as C variadic
        // syntax — misleading for fixed-arity functions whose args we
        // simply couldn't trace. Rewrite bare `(...);` to `();
        // /* args unknown */` so the reader knows it's a missing-info
        // case, not a `printf`-style variadic.
        if (withContext) {
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];
                size_t callStart = l.find("(...);");
                if (callStart == std::string::npos) continue;
                size_t commentAt = l.find("/* args:", callStart);
                if (commentAt == std::string::npos) {
                    // No args captured. Rewrite bare `(...);` to `();`
                    // with an unknown-args annotation so it doesn't
                    // read as variadic.
                    l.replace(callStart, 6, "();   /* args unknown */");
                    continue;
                }
                size_t commentEnd = l.find("*/", commentAt);
                if (commentEnd == std::string::npos) continue;
                // Pull the args comment body (between "args:" and "*/").
                std::string body0 = l.substr(commentAt + 8, commentEnd - commentAt - 8);
                // Trim leading/trailing spaces.
                while (!body0.empty() && (body0.front() == ' ' || body0.front() == '\t')) body0.erase(0, 1);
                while (!body0.empty() && (body0.back() == ' ' || body0.back() == '\t')) body0.pop_back();
                // Split on `,` and extract the value after `=`.
                std::vector<std::string> args;
                size_t p = 0;
                while (p < body0.size()) {
                    size_t comma = body0.find(',', p);
                    std::string tok = body0.substr(p,
                        (comma == std::string::npos ? body0.size() : comma) - p);
                    p = (comma == std::string::npos) ? body0.size() : comma + 1;
                    // Trim
                    while (!tok.empty() && (tok.front() == ' ' || tok.front() == '\t')) tok.erase(0, 1);
                    while (!tok.empty() && (tok.back()  == ' ' || tok.back()  == '\t')) tok.pop_back();
                    size_t eq = tok.find('=');
                    if (eq != std::string::npos) args.push_back(tok.substr(eq + 1));
                }
                // Issue 9: look up the callee's cached param names.
                // Extract function name from before the `(`.
                std::vector<std::string> calleeParamNames;
                {
                    std::string pre = l.substr(0, callStart);
                    // Find the function name right before `(...)`.
                    // Shape: `FUN_XXXXXXXX` or `fn_XXXXXXXX` or a label name.
                    // Walk backwards from callStart to find the identifier.
                    size_t nameEnd = pre.size();
                    while (nameEnd > 0 && (pre[nameEnd-1] == ' ' || pre[nameEnd-1] == '\t')) nameEnd--;
                    size_t nameStart = nameEnd;
                    while (nameStart > 0 && (std::isalnum((unsigned char)pre[nameStart-1])
                           || pre[nameStart-1] == '_')) nameStart--;
                    std::string calleeName = pre.substr(nameStart, nameEnd - nameStart);
                    // Try to extract VA from FUN_XXXXXXXX or fn_XXXXXXXX pattern.
                    uint64_t calleeVa = 0;
                    if (calleeName.size() >= 5
                        && (calleeName.substr(0, 4) == "FUN_" || calleeName.substr(0, 3) == "fn_")) {
                        size_t hexStart = calleeName.find('_') + 1;
                        char* end = nullptr;
                        calleeVa = std::strtoull(calleeName.c_str() + hexStart, &end, 16);
                    }
                    if (calleeVa != 0) {
                        std::lock_guard<std::mutex> lk(g_sigCacheMu);
                        auto sit = g_sigCache.find(calleeVa);
                        if (sit != g_sigCache.end()) {
                            calleeParamNames = sit->second;
                        }
                    }
                }
                // Build the joined arg string, annotating with
                // callee parameter names when available.
                std::string joined;
                for (size_t k = 0; k < args.size(); k++) {
                    if (k) joined += ", ";
                    if (k < calleeParamNames.size()) {
                        joined += calleeParamNames[k] + "=" + args[k];
                    } else {
                        joined += args[k];
                    }
                }
                // Find the trailing comment with optional callee hint after.
                // Standard form: `(...);   /* args: ... */[   /* hint */]`.
                // Replace `(...);` with `(joined);` and strip the args comment.
                std::string before = l.substr(0, callStart);
                std::string after  = l.substr(commentEnd + 2);
                // Strip leading whitespace from `after` so the result
                // doesn't have extra spaces.
                while (!after.empty() && (after.front() == ' ' || after.front() == '\t')) after.erase(0, 1);
                l = before + "(" + joined + ");" + (after.empty() ? "" : "   " + after);
            }
        }

        // ---- Dead-store elimination ----
        //
        // Per-web naming + transitive carry-forward sometimes leave
        // dead assignments like `lVar77 = lVar2;` where lVar77 is never
        // read again before the block ends. Sweep through and drop them.
        //
        // Conservative rules:
        //   - LHS is a pseudo-var: `[bsil]Var\d+` (the per-web names).
        //   - LHS doesn't appear as a READ in any later line within the
        //     same block (until we hit a `}`, `break;`, `return;`,
        //     `goto`, or a CALL that could resurrect the variable).
        //   - RHS doesn't have side effects (skip lines with `(...)` /
        //     `sub_X(` / `++` / `--`).
        if (withContext) {
            auto isPseudoVarName = [](const std::string& s) {
                if (s.size() < 5) return false;
                char p = s[0];
                if (p != 'b' && p != 's' && p != 'i' && p != 'l') return false;
                if (s.substr(1, 3) != "Var") return false;
                for (size_t k = 4; k < s.size(); k++) {
                    if (!std::isdigit((unsigned char) s[k])) return false;
                }
                return true;
            };
            auto trimLR = [](std::string s) {
                while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.erase(0, 1);
                while (!s.empty() && (s.back()  == ' ' || s.back()  == '\t')) s.pop_back();
                return s;
            };
            // Whole-word "is the var read" test on a line.
            auto wordReadsVar = [](const std::string& l, const std::string& v) -> bool {
                size_t p = 0;
                while ((p = l.find(v, p)) != std::string::npos) {
                    bool lb = (p == 0) || !(std::isalnum((unsigned char) l[p-1]) || l[p-1] == '_');
                    bool rb = (p + v.size() == l.size())
                          || !(std::isalnum((unsigned char) l[p+v.size()])
                               || l[p+v.size()] == '_');
                    if (lb && rb) return true;
                    p += v.size();
                }
                return false;
            };
            auto isBlockEnd = [&trimLR](const std::string& l) {
                std::string t = trimLR(l);
                if (t.empty()) return false;
                if (t == "}") return true;
                if (t.find("break;") == 0) return true;
                if (t.find("return") == 0) return true;
                if (t.find("goto ") == 0) return true;
                if (t.find("case ") == 0) return true;
                if (t.find("default:") == 0) return true;
                return false;
            };
            // Sweep.
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trimLR(lines[i]);
                // Strip trailing ;
                std::string body0 = t;
                if (!body0.empty() && body0.back() == ';') body0.pop_back();
                while (!body0.empty() && (body0.back() == ' ' || body0.back() == '\t')) body0.pop_back();
                // Find first ` = ` (not ==, <=, etc).
                size_t eq = body0.find(" = ");
                if (eq == std::string::npos) continue;
                std::string lhs = body0.substr(0, eq);
                std::string rhs = body0.substr(eq + 3);
                // LHS must be a pure pseudo-var identifier.
                if (!isPseudoVarName(lhs)) continue;
                // RHS shouldn't contain a call (side effect).
                if (rhs.find('(') != std::string::npos) continue;
                // Walk forward looking for a read of lhs.
                bool isRead = false;
                for (size_t j = i + 1; j < lines.size(); j++) {
                    if (drop[j]) continue;
                    if (isBlockEnd(lines[j])) break;
                    if (wordReadsVar(lines[j], lhs)) { isRead = true; break; }
                }
                if (!isRead) drop[i] = true;
            }
        }

        // ---- Call return-value capture ----
        //
        // x64 ABI puts the return value in RAX. The lifted decomp emits
        // a `mov reg, eax` (or rax/ax/al) right after a call to capture
        // it. Fold the two lines:
        //   sub_X(args);
        //   lVar5 = rax;     // (or eax/ax/al)
        // into one:
        //   lVar5 = sub_X(args);
        //
        // Conservative: only fire when the FIRST line is a "bare call"
        // (matches `<ident>(...);` with no LHS assignment) and the NEXT
        // line is `<lhs> = (rax|eax|ax|al);` exactly.
        if (withContext) {
            auto trimIndent = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(k);
            };
            auto leadingIndent = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(0, k);
            };
            for (size_t i = 0; i + 1 < lines.size(); i++) {
                if (drop[i] || drop[i + 1]) continue;
                std::string t1 = trimIndent(lines[i]);
                std::string t2 = trimIndent(lines[i + 1]);
                // Line 1: must be a bare call expression ending in `);`.
                // Reject if it already has an `=` (already a captured-return).
                if (t1.empty() || t1.back() != ';') continue;
                if (t1.find(" = ") != std::string::npos) continue;
                // Must look like `<ident>(`.
                size_t op = 0;
                if (!(std::isalpha((unsigned char) t1[op]) || t1[op] == '_'
                      || t1[op] == '*' /* indirect call (*reg)(...) */)) continue;
                size_t paren = t1.find('(');
                if (paren == std::string::npos) continue;
                // Must end in `);` (possibly followed by a comment).
                size_t endPar = t1.rfind(");");
                if (endPar == std::string::npos) continue;
                // Strip any trailing comment off line 1.
                std::string callLine = t1.substr(0, endPar + 2);   // includes ");"
                std::string afterCall = t1.substr(endPar + 2);     // possibly /* hint */
                // Line 2: must be `<lhs> = rax;` or sub-reg variants.
                // Also accept `retval_from_caller` (Issue 2 naming).
                // Per-web naming now re-maps RAX to its raw name
                // after a call-clobber so this pattern matches.
                static const char* retRegs[] = { "rax", "eax", "ax", "al", "retval_from_caller" };
                std::string ret;
                size_t eq2 = t2.find(" = ");
                if (eq2 == std::string::npos) continue;
                std::string rhs = t2.substr(eq2 + 3);
                while (!rhs.empty() && (rhs.back() == ' ' || rhs.back() == '\t' || rhs.back() == ';')) rhs.pop_back();
                bool isRetReg = false;
                for (auto* r : retRegs) if (rhs == r) { isRetReg = true; break; }
                if (!isRetReg) continue;
                std::string lhsName = t2.substr(0, eq2);
                while (!lhsName.empty() && (lhsName.back() == ' ' || lhsName.back() == '\t')) lhsName.pop_back();
                if (lhsName.empty()) continue;
                // Build fused line: <indent><lhs> = <callLine><afterCall>
                std::string fused = leadingIndent(lines[i])
                                  + lhsName + " = " + callLine
                                  + (afterCall.empty() ? "" : afterCall);
                lines[i] = fused;
                drop[i + 1] = true;
                // Forward-substitute: subsequent reads of rax/eax/ax/al
                // are reads of the captured value. Rewrite them to the
                // new LHS until rax is reassigned or another call
                // clobbers it. Bail at block boundaries.
                static const std::vector<std::string> subRegs = { "rax", "eax", "ax", "al" };
                for (size_t j = i + 2; j < lines.size(); j++) {
                    if (drop[j]) continue;
                    std::string tj = trimIndent(lines[j]);
                    if (tj.empty()) break;
                    if (tj == "}" || tj == "{") break;
                    if (tj.rfind("case ", 0) == 0) break;
                    if (tj.rfind("default:", 0) == 0) break;
                    if (tj.rfind("break;", 0) == 0) break;
                    if (tj.rfind("return", 0) == 0) break;
                    if (tj.rfind("goto ", 0) == 0) break;
                    if (tj.find(":") != std::string::npos
                        && tj.find("loc_") != std::string::npos
                        && tj.find('=') == std::string::npos) break;
                    bool reassigned = false;
                    size_t eqj = tj.find(" = ");
                    if (eqj != std::string::npos) {
                        std::string lhsj = tj.substr(0, eqj);
                        while (!lhsj.empty() && (lhsj.back() == ' ' || lhsj.back() == '\t')) lhsj.pop_back();
                        for (auto& r : subRegs) if (lhsj == r) { reassigned = true; break; }
                    }
                    std::string& lj = lines[j];
                    for (auto& r : subRegs) {
                        size_t pos = 0;
                        while ((pos = lj.find(r, pos)) != std::string::npos) {
                            bool lbOk = (pos == 0) || (!std::isalnum((unsigned char) lj[pos - 1]) && lj[pos - 1] != '_');
                            size_t end = pos + r.size();
                            bool rbOk = (end == lj.size()) || (!std::isalnum((unsigned char) lj[end]) && lj[end] != '_');
                            if (lbOk && rbOk) {
                                lj.replace(pos, r.size(), lhsName);
                                pos += lhsName.size();
                            } else {
                                pos = end;
                            }
                        }
                    }
                    // Detect a call on this line — any reassignment OR
                    // call statement clobbers rax.
                    bool isCall = false;
                    {
                        std::string tt = trimIndent(lj);
                        size_t lp = 0;
                        if (!tt.empty() && (std::isalpha((unsigned char) tt[lp]) || tt[lp] == '_')) {
                            size_t id = lp;
                            while (id < tt.size() && (std::isalnum((unsigned char) tt[id]) || tt[id] == '_')) id++;
                            if (id < tt.size() && tt[id] == '(') isCall = true;
                        }
                        // `<lhs> = name(...)` is also a call.
                        size_t eqp = tt.find(" = ");
                        if (!isCall && eqp != std::string::npos) {
                            size_t k = eqp + 3;
                            if (k < tt.size() && (std::isalpha((unsigned char) tt[k]) || tt[k] == '_')) {
                                size_t id = k;
                                while (id < tt.size() && (std::isalnum((unsigned char) tt[id]) || tt[id] == '_')) id++;
                                if (id < tt.size() && tt[id] == '(') isCall = true;
                            }
                        }
                    }
                    if (reassigned || isCall) break;
                }
            }
        }

        // ---- Indirect-call return-value rename ----
        //
        // The pattern `(*lVar4)(args); if (lVar4 == 0) ...` is
        // semantically wrong — the test should examine the call's
        // RETURN value (RAX), not the original function-pointer
        // variable. Per-web naming reused lVar4 for the post-call
        // RAX read because the CALL's clobber wasn't modeled as a
        // web-break.
        //
        // Detect: bare `(*<pseudoVar>)(args);` followed by
        // `if (<same pseudoVar> COMP ...)`. Allocate a fresh pseudo
        // (next unused lVar number) for the return value, capture it
        // into that var, and rewrite the test to use the new var.
        if (withContext) {
            auto trimIC = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto leadIC = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(0, k);
            };
            // Pre-scan max pseudoVar index in use → use max+1 for
            // freshly-allocated return-capture vars.
            int maxIdx = 0;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                const std::string& l = lines[i];
                size_t p = 0;
                while (p < l.size()) {
                    char c = l[p];
                    if ((c == 'b' || c == 's' || c == 'i' || c == 'l')
                        && p + 4 < l.size()
                        && l[p + 1] == 'V' && l[p + 2] == 'a' && l[p + 3] == 'r'
                        && std::isdigit((unsigned char) l[p + 4])) {
                        bool lb = (p == 0)
                               || !(std::isalnum((unsigned char) l[p - 1])
                                    || l[p - 1] == '_');
                        if (lb) {
                            size_t e = p + 4;
                            while (e < l.size() && std::isdigit((unsigned char) l[e])) e++;
                            try {
                                int idx = std::stoi(l.substr(p + 4, e - (p + 4)));
                                if (idx > maxIdx) maxIdx = idx;
                            } catch (...) {}
                            p = e; continue;
                        }
                    }
                    p++;
                }
            }
            int nextIdx = maxIdx + 1;
            for (size_t i = 0; i + 1 < lines.size(); i++) {
                if (drop[i] || drop[i + 1]) continue;
                std::string t1 = trimIC(lines[i]);
                // Indirect-call shape: `(*<pseudoVar>)(args);`.
                if (t1.size() < 6 || t1[0] != '(' || t1[1] != '*') continue;
                size_t closeParen = t1.find(')');
                if (closeParen == std::string::npos) continue;
                std::string callTarget = t1.substr(2, closeParen - 2);
                // Must be a pseudo-var.
                if (callTarget.size() < 5) continue;
                char p0 = callTarget[0];
                if (p0 != 'b' && p0 != 's' && p0 != 'i' && p0 != 'l') continue;
                if (callTarget.substr(1, 3) != "Var") continue;
                bool digOnly = true;
                for (size_t k = 4; k < callTarget.size(); k++) {
                    if (!std::isdigit((unsigned char) callTarget[k])) {
                        digOnly = false; break;
                    }
                }
                if (!digOnly) continue;
                // Must end in `);` (call form).
                if (t1.rfind(");") == std::string::npos) continue;
                // Next line: `if (<callTarget> COMP ...)`.
                std::string t2 = trimIC(lines[i + 1]);
                if (t2.rfind("if (", 0) != 0) continue;
                std::string prefix = "if (" + callTarget;
                if (t2.rfind(prefix, 0) != 0) continue;
                size_t afterVar = prefix.size();
                if (afterVar >= t2.size()) continue;
                char op = t2[afterVar];
                if (op != ' ' && op != '=' && op != '!'
                    && op != '<' && op != '>') continue;
                // Allocate fresh var.
                std::string fresh;
                {
                    // Reuse type prefix from callTarget but pick fresh
                    // index (uniform 'l' for ptr-returning indirect
                    // calls).
                    char pfx = (p0 == 'b') ? 'b' : 'l';
                    fresh = std::string(1, pfx) + "Var" + std::to_string(nextIdx++);
                }
                // Rewrite the call line: `<fresh> = (*<target>)(args);`.
                size_t semi = t1.find(';');
                std::string callExpr = (semi != std::string::npos)
                    ? t1.substr(0, semi)
                    : t1;
                std::string tail = (semi != std::string::npos)
                    ? t1.substr(semi)
                    : ";";
                lines[i] = leadIC(lines[i]) + fresh + " = " + callExpr + tail;
                // Rewrite the test line: replace `if (<target>` with
                // `if (<fresh>`.
                std::string& l2 = lines[i + 1];
                size_t replacePos = l2.find(prefix);
                if (replacePos != std::string::npos) {
                    l2 = l2.substr(0, replacePos)
                       + "if (" + fresh
                       + l2.substr(replacePos + prefix.size());
                }
            }
        }

        // ---- Call return-value capture (store-of-AL pattern) ----
        //
        // For `sub_X(...); *(T*)(dst) = al;` — the call's return is
        // stored to memory but the call line is bare (return discarded
        // at lift time). The store references `al`/`eax`/`rax`/etc.
        // (or an unbound pseudo-var after per-web naming) which looks
        // like an undefined name. Fold the two lines into
        // `*(T*)(dst) = sub_X(...);`.
        //
        // Fires regardless of mode (--clean vs default) — the bug
        // manifests in both: bare `al` in --clean, unbound `bVar1` in
        // default. Both forms get collapsed.
        if (clean) {
            auto trimSC = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto leadSC = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(0, k);
            };
            static const std::vector<std::string> retNames = {
                "rax", "eax", "ax", "al"
            };
            auto isPseudo = [](const std::string& s) {
                if (s.size() < 5) return false;
                char p = s[0];
                if (p != 'b' && p != 's' && p != 'i' && p != 'l') return false;
                if (s.substr(1, 3) != "Var") return false;
                for (size_t k = 4; k < s.size(); k++)
                    if (!std::isdigit((unsigned char) s[k])) return false;
                return true;
            };
            // Pre-scan: which pseudo-vars are assigned anywhere?
            // (Used to detect "rhs is unbound pseudo-var → came from
            // RAX read after the bare CALL.")
            std::set<std::string> assignedPseudos;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trimSC(lines[i]);
                size_t eq = t.find(" = ");
                if (eq == std::string::npos) continue;
                std::string lhs = t.substr(0, eq);
                while (!lhs.empty() && (lhs.back() == ' '
                                        || lhs.back() == '\t')) lhs.pop_back();
                if (isPseudo(lhs)) assignedPseudos.insert(lhs);
            }
            for (size_t i = 0; i + 1 < lines.size(); i++) {
                if (drop[i] || drop[i + 1]) continue;
                std::string t1 = trimSC(lines[i]);
                if (t1.empty()) continue;
                // Strip any trailing comment off line 1.
                std::string callExpr, callTail;
                size_t endPar = t1.rfind(");");
                if (endPar == std::string::npos) continue;
                callExpr = t1.substr(0, endPar + 2);
                callTail = t1.substr(endPar + 2);
                // The remainder after `);` should be empty, a
                // `/* ... */` comment, a trailing `; [tag]` classifier
                // annotation, or just `;`.
                {
                    std::string r = callTail;
                    while (!r.empty() && (r.front() == ' ' || r.front() == '\t'))
                        r.erase(0, 1);
                    bool ok = r.empty()
                           || r.compare(0, 2, "/*") == 0
                           || r == ";"
                           || r.compare(0, 3, "; [") == 0
                           || r.compare(0, 5, ";   ;") == 0;
                    if (!ok) continue;
                }
                if (callExpr.empty() || callExpr.back() != ';') continue;
                if (callExpr.find(" = ") != std::string::npos) continue;
                // Bare-call shape: starts with `<ident>(`, `*<ident>(`,
                // or `(*<expr>)(`. The CALL annotation tag (e.g.
                // `; [indirect_call]`) is part of callTail / comment.
                if (!(std::isalpha((unsigned char) t1[0]) || t1[0] == '_'
                      || t1[0] == '*' || t1[0] == '(')) continue;
                // Next line: `*(T*)(dst) = al;` or `*(T*)(dst) = rax;`
                // — a memory store of the RAX-family return.
                std::string t2 = trimSC(lines[i + 1]);
                if (t2.empty() || t2.back() != ';') continue;
                size_t eq = t2.find(" = ");
                if (eq == std::string::npos) continue;
                std::string lhs = t2.substr(0, eq);
                std::string rhs = t2.substr(eq + 3);
                while (!rhs.empty() && (rhs.back() == ' '
                                        || rhs.back() == '\t'
                                        || rhs.back() == ';')) rhs.pop_back();
                bool isRet = false;
                for (auto& r : retNames) if (rhs == r) { isRet = true; break; }
                // Also accept an unbound per-web pseudo-var on RHS:
                // that's the per-web-renamed AL/RAX read that never
                // got bound.
                if (!isRet && isPseudo(rhs) && !assignedPseudos.count(rhs))
                    isRet = true;
                if (!isRet) continue;
                while (!lhs.empty() && (lhs.front() == ' ' || lhs.front() == '\t'))
                    lhs.erase(0, 1);
                if (lhs.empty() || lhs[0] != '*') continue;
                std::string fused = leadSC(lines[i + 1]) + lhs + " = "
                                  + callExpr
                                  + (callTail.empty() ? "" : callTail);
                lines[i + 1] = fused;
                drop[i] = true;
            }
        }

        // ---- Call return-value capture (per-web-named test) ----
        //
        // After per-web naming runs, lines like
        //
        //     sub_X(...);
        //     if (bVar7 == 0) return;
        //
        // appear where bVar7 was allocated for the AL/RAX read after
        // the CALL but never bound to the call itself. Capture as:
        //
        //     bVar7 = sub_X(...);
        //     if (bVar7 == 0) return;
        //
        // Conservative — only fires when:
        //   - line i  = `sub_X(...);` with no `=`
        //   - line i+1 = `if (<pseudoVar> [<>=!]= ...) ...` where pseudoVar
        //     matches `[bisl]Var\d+` AND has no prior assignment in the
        //     function body (i.e. it's currently unbound).
        if (withContext) {
            auto trimIndent2 = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(k);
            };
            auto leadIndent2 = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(0, k);
            };
            auto isPseudoVar = [](const std::string& s) {
                if (s.size() < 5) return false;
                char p = s[0];
                if (p != 'b' && p != 's' && p != 'i' && p != 'l') return false;
                if (s.substr(1, 3) != "Var") return false;
                for (size_t k = 4; k < s.size(); k++)
                    if (!std::isdigit((unsigned char) s[k])) return false;
                return true;
            };
            // Pre-scan: which pseudoVars are assigned anywhere?
            std::set<std::string> assignedVars;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trimIndent2(lines[i]);
                size_t eq = t.find(" = ");
                if (eq == std::string::npos) continue;
                std::string lhs = t.substr(0, eq);
                while (!lhs.empty() && (lhs.back() == ' ' || lhs.back() == '\t')) lhs.pop_back();
                if (isPseudoVar(lhs)) assignedVars.insert(lhs);
            }
            // Walk for the capture pattern.
            for (size_t i = 0; i + 1 < lines.size(); i++) {
                if (drop[i] || drop[i + 1]) continue;
                std::string t1 = trimIndent2(lines[i]);
                if (t1.empty() || t1.back() != ';') continue;
                if (t1.find(" = ") != std::string::npos) continue;
                // Bare-call shape: `<ident>(...);`
                if (t1.empty()
                    || !(std::isalpha((unsigned char) t1[0]) || t1[0] == '_'
                         || t1[0] == '*')) continue;
                size_t paren = t1.find('(');
                if (paren == std::string::npos) continue;
                size_t endPar = t1.rfind(");");
                if (endPar == std::string::npos) continue;
                std::string callLine = t1.substr(0, endPar + 2);
                std::string afterCall = t1.substr(endPar + 2);
                // Next line: `if (<pseudoVar> CMP ...)`.
                std::string t2 = trimIndent2(lines[i + 1]);
                if (t2.rfind("if (", 0) != 0) continue;
                size_t varStart = 4;
                size_t varEnd = varStart;
                while (varEnd < t2.size()
                       && (std::isalnum((unsigned char) t2[varEnd])
                           || t2[varEnd] == '_')) varEnd++;
                if (varEnd == varStart) continue;
                std::string varName = t2.substr(varStart, varEnd - varStart);
                if (!isPseudoVar(varName)) continue;
                // Must be a comparison: ` == `, ` != `, ` < `, ` > `, ` <= `, ` >= `.
                size_t afterVar = varEnd;
                while (afterVar < t2.size() && t2[afterVar] == ' ') afterVar++;
                if (afterVar >= t2.size()) continue;
                char op = t2[afterVar];
                if (op != '=' && op != '!' && op != '<' && op != '>') continue;
                // Variable must be currently unbound.
                if (assignedVars.count(varName)) continue;
                // Capture.
                std::string fused = leadIndent2(lines[i])
                                  + varName + " = " + callLine
                                  + (afterCall.empty() ? "" : afterCall);
                lines[i] = fused;
                assignedVars.insert(varName);
            }
        }

        // ---- TLS-index labeling ----
        //
        // The TLS access pattern emitted by MSVC reads `_tls_index` from
        // an .rdata slot via `mov eax, dword ptr [rip + N]`. Our lifter
        // emits `*(u32*)(rip + 0xN)*8` inside the TEB-walk; Ghidra labels
        // the slot as `_tls_index` and emits `(ulonglong)_tls_index * 8`.
        // Cosmetically rewrite the inner expression to `_tls_index * 8`
        // when it appears inside a `(TEB->ThreadLocalStoragePointer) + ...`
        // expression.
        if (withContext) {
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];
                // Quick reject if we don't see the TLS pattern marker.
                if (l.find("ThreadLocalStoragePointer") == std::string::npos) continue;
                // Find every `*(u32*)(rip + 0xN)*8` within this line and
                // rewrite to `_tls_index * 8`.
                size_t pos = 0;
                while (true) {
                    size_t open = l.find("*(u32*)(rip +", pos);
                    if (open == std::string::npos) break;
                    // Find the matching `)*8` close — paren balance from `(rip`.
                    size_t scan = open + std::string("*(u32*)(").size() - 1; // points at the '('
                    int depth = 1;
                    size_t k = scan + 1;
                    while (k < l.size() && depth > 0) {
                        if (l[k] == '(') depth++;
                        else if (l[k] == ')') depth--;
                        if (depth == 0) break;
                        k++;
                    }
                    if (k >= l.size() || depth != 0) { pos = open + 1; continue; }
                    // After the `)`, check for `*8`.
                    if (k + 2 >= l.size() || l[k + 1] != '*' || l[k + 2] != '8') { pos = open + 1; continue; }
                    // Replace [open .. k+2] inclusive with `_tls_index * 8`.
                    l.replace(open, (k + 3) - open, "_tls_index * 8");
                    pos = open + std::string("_tls_index * 8").size();
                }
            }
        }

        // ---- Redundant nested-if elimination ----
        //
        // A common compiled pattern is:
        //   cmp ecx, 4 / ja bb_fail / ... / cmp ecx, 4 / ja bb_fail / ...
        // which lifts to:
        //   if (iVar > 3) goto bb_fail;
        //   ...some code that doesn't write ecx...
        //   if (iVar > 3) goto bb_fail;
        //
        // After the structural pass turns these into `if (X) { ... }` and
        // nests them, we end up with stacked `if (X) { if (X) { if (X) {`
        // chains. Ghidra (with proper SSA + dead-store analysis) recognises
        // the second/third comparisons as redundant and removes them. We
        // do a textual peephole: if two consecutive non-blank lines (or
        // a `{` and the next non-blank) are both `if (<COND>) {` with the
        // SAME condition string, drop the inner one (and its matching
        // closing `}`) — they're guaranteed-true given the outer.
        //
        // Conservative: we only fire when the conditions are textually
        // identical AND the inner `if` is the literal next non-blank line
        // after the outer `{`. That dodges the "intervening write to the
        // variable" risk — if something modifies the value, the inner if
        // is necessary.
        if (withContext) {
            auto leadIndent = [](const std::string& s) {
                size_t i = 0;
                while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
                return i;
            };
            auto trimSv = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto extractCond = [&](const std::string& line, std::string& cond) {
                std::string t = trimSv(line);
                if (t.rfind("if (", 0) != 0) return false;
                if (t.empty() || t.back() != '{') return false;
                size_t closeP = t.rfind(") {");
                if (closeP == std::string::npos) return false;
                cond = t.substr(4, closeP - 4);
                return true;
            };
            // The lifter emits `}` lazily — many opens have no matching
            // close (37 opens vs 10 closes is normal output for a big
            // function). So we use INDENTATION as the structural signal,
            // not brace counting:
            //
            //   if (X) {           ← outer at indent N
            //       if (X) {       ← inner at indent N+I (same cond)
            //
            // When two consecutive non-blank `if (X) {` lines have the
            // same condition and the inner is indented further, drop the
            // inner open. Best-effort: also drop the first `}` at the
            // inner's indent that sits inside the inner block range.
            // Run to a fixed point so chains of 3+ redundant ifs collapse
            // fully in one go.
            bool changed = true;
            int rounds = 0;
            while (changed && rounds++ < 8) {
                changed = false;
                for (size_t i = 0; i + 1 < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string cond;
                    if (!extractCond(lines[i], cond)) continue;
                    size_t outerIndent = leadIndent(lines[i]);
                    size_t j = i + 1;
                    while (j < lines.size()
                           && (drop[j] || trimSv(lines[j]).empty())) j++;
                    if (j >= lines.size()) break;
                    std::string cond2;
                    if (!extractCond(lines[j], cond2)) continue;
                    if (cond != cond2) continue;
                    size_t innerIndent = leadIndent(lines[j]);
                    if (innerIndent <= outerIndent) continue;
                    drop[j] = true;
                    changed = true;
                    // Try to drop the matching `}` of the inner if. Walk
                    // forward looking for the first `}` line at the inner
                    // indent, stopping if we exit the inner block (indent
                    // drops back to outer or below).
                    for (size_t k = j + 1; k < lines.size(); k++) {
                        if (drop[k]) continue;
                        std::string t = trimSv(lines[k]);
                        if (t.empty()) continue;
                        size_t kIndent = leadIndent(lines[k]);
                        if (kIndent <= outerIndent) break;
                        if (t == "}" && kIndent == innerIndent) {
                            drop[k] = true;
                            break;
                        }
                    }
                }
            }
        }

        // ---- Short-circuit AND collapse ----
        //
        // When the compiler emits:
        //   cmp X, 0 / je fail / cmp Y, 0 / je fail / cmp Z, 0 / je fail / body
        // the structural pass renders it as nested ifs:
        //   if (X != 0) {
        //       if (Y != 0) {
        //           if (Z != 0) {
        //               body
        //           }
        //       }
        //   }
        // Ghidra collapses this to `if ((X != 0) && (Y != 0) && (Z != 0))`
        // because the inner block runs only when ALL outer conds are true.
        //
        // The collapse is safe when:
        //   1. The inner `if (Y) {` is the FIRST non-blank/non-label line
        //      after the outer `if (X) {`.
        //   2. The outer if has no `else`.
        //   3. The inner is the SOLE statement inside the outer (i.e. the
        //      outer's `}` immediately follows the inner's `}`).
        //
        // Run to a fixed point so chains of 3+ ifs collapse fully.
        if (withContext) {
            auto leadIndent = [](const std::string& s) {
                size_t i = 0;
                while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
                return i;
            };
            auto trimSv = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto extractCond = [&](const std::string& line, std::string& cond) {
                std::string t = trimSv(line);
                if (t.rfind("if (", 0) != 0) return false;
                if (t.empty() || t.back() != '{') return false;
                size_t closeP = t.rfind(") {");
                if (closeP == std::string::npos) return false;
                cond = t.substr(4, closeP - 4);
                return true;
            };
            // Walk forward from `start`, skipping drop[]/blank lines, and
            // return the index of the first content line at indent equal
            // to `expectedIndent` whose trimmed body matches `expectedBody`.
            // Returns lines.size() if not found within the search window.
            // The lifter emits a single shared body for compound
            // predicates (multiple Jccs all jumping to the same fail
            // merge) — the closes appear in a wall far away from the
            // opens, and there's often sibling code at outer indent
            // between. We don't try to find the matching close here.
            // Instead the collapse pass requires only "inner-if is the
            // first non-blank line after outer-if's open" and rewrites
            // the opens, accepting that there will be one extra `}` at
            // the merge wall (which the brace-balance is loose about
            // anyway). The over-counting will be cleaned up downstream.

            // Walk for compound predicates. The fold rule:
            //   Line i: `if (X) {` at indent N
            //   Line j (next non-blank): `if (Y) {` at indent > N
            //   No code between i+1 and j-1 (only blanks)
            // → Combine: `if ((X) && (Y)) {`, drop the inner open.
            // We do NOT try to drop the matching `}` of the inner — the
            // lifter's brace emission for compound predicates puts all
            // closes at a shared merge wall, hard to associate. The
            // extra close is harmless (just a stray `}` near the merge).
            bool changed = true;
            int rounds = 0;
            while (changed && rounds++ < 16) {
                changed = false;
                for (size_t i = 0; i + 1 < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string outerCond;
                    if (!extractCond(lines[i], outerCond)) continue;
                    size_t outerIndent = leadIndent(lines[i]);
                    // Next non-blank non-dropped line MUST be the inner if.
                    size_t j = i + 1;
                    while (j < lines.size()
                           && (drop[j] || trimSv(lines[j]).empty())) j++;
                    if (j >= lines.size()) break;
                    std::string innerCond;
                    if (!extractCond(lines[j], innerCond)) continue;
                    size_t innerIndent = leadIndent(lines[j]);
                    if (innerIndent <= outerIndent) continue;
                    // Combine.
                    std::string lead(outerIndent, ' ');
                    lines[i] = lead + "if ((" + outerCond
                                    + ") && (" + innerCond + ")) {";
                    drop[j] = true;
                    // Re-indent the body that LIVED at innerIndent so it
                    // now sits at outerIndent+1 level. We don't know
                    // where the inner block ends (no close-matching), so
                    // we walk forward while indent > outerIndent and
                    // shift by (innerIndent - outerIndent). Stop at the
                    // first line at indent <= outerIndent OR a label at
                    // root (those mark scope changes).
                    size_t shift = innerIndent - outerIndent;
                    for (size_t k = j + 1; k < lines.size(); k++) {
                        if (drop[k]) continue;
                        std::string tk = trimSv(lines[k]);
                        if (tk.empty()) continue;
                        size_t kIndent = leadIndent(lines[k]);
                        bool isLabel = (!tk.empty() && tk.back() == ':');
                        if (kIndent <= outerIndent && !isLabel) break;
                        // Only shift lines that were strictly inside the
                        // inner block (indent > outerIndent). Labels at
                        // indent <= outerIndent are skipped (continue).
                        if (kIndent < shift) continue;
                        std::string& lk = lines[k];
                        if (lk.size() >= shift) lk.erase(0, shift);
                    }
                    changed = true;
                }
            }
        }

        // ---- Equality-prelude → switch-case fold ----
        //
        // MSVC binary-search dispatch puts equality predicates BEFORE
        // the main switch:
        //   if (iVar3 == 0x1F) goto bb_98;
        //   if (iVar3 == 0x15) goto bb_48;
        //   switch (iVar3) { case 6: ...; case 12: ...; }
        //
        // The case 0x1F / case 0x15 bodies live at bb_98 / bb_48 inside
        // the function (often inside another nested switch). They're
        // GENUINELY part of the switch — just hoisted out by the
        // compiler for binary-search speed.
        //
        // Fold them back in: for each `if (VAR == VAL) goto BB;` line
        // that DIRECTLY precedes a `switch (VAR) {` (skipping blanks +
        // range checks like `if (VAR > MAX) ...`), drop the predicate
        // and insert `case VAL: goto BB;` at the TOP of the switch.
        // Visually the switch grows from 27 cases to N — Ghidra-shaped.
        //
        // Conservative: VAR on the predicate must match the switch var
        // textually. Don't recurse into nested switches (bb_106 etc).
        if (withContext) {
            auto trimSv5 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            bool changed = true;
            int rounds = 0;
            while (changed && rounds++ < 16) {
            changed = false;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trimSv5(lines[i]);
                if (t.rfind("switch (", 0) != 0) continue;
                size_t closeP = t.find(") {");
                if (closeP == std::string::npos) continue;
                std::string switchVar = t.substr(8, closeP - 8);
                // Walk BACKWARD collecting equality predicates.
                struct Pair { std::string val; std::string bb; };
                std::vector<Pair> pairs;
                std::vector<size_t> dropIdx;
                size_t k = i;
                while (k > 0) {
                    k--;
                    if (drop[k]) continue;
                    std::string tk = trimSv5(lines[k]);
                    if (tk.empty()) continue;
                    if (tk.rfind("if (" + switchVar + " >", 0) == 0
                        || tk.rfind("if (" + switchVar + " <", 0) == 0) {
                        continue;
                    }
                    // Skip orphan `bb_N:` labels (the BS prelude often
                    // has them between predicates; they're hint-only,
                    // not real code).
                    if (tk.size() > 1 && tk.back() == ':') continue;
                    std::string prefix = "if (" + switchVar + " == ";
                    if (tk.rfind(prefix, 0) != 0) break;  // not a prelude line
                    size_t valStart = prefix.size();
                    size_t valEnd = tk.find(')', valStart);
                    if (valEnd == std::string::npos) break;
                    std::string val = tk.substr(valStart, valEnd - valStart);
                    // Must end with ` goto <BB>;`.
                    size_t gp = tk.find(" goto ", valEnd);
                    if (gp == std::string::npos) break;
                    size_t bbStart = gp + 6;
                    size_t bbEnd = tk.find(';', bbStart);
                    if (bbEnd == std::string::npos) break;
                    std::string bb = tk.substr(bbStart, bbEnd - bbStart);
                    pairs.push_back({val, bb});
                    dropIdx.push_back(k);
                }
                if (pairs.empty()) continue;
                // Drop the predicate lines.
                for (size_t d : dropIdx) drop[d] = true;
                // Build the new case entries. Insert just AFTER the
                // `switch (...) {` line at the same indent + 4.
                size_t switchIndent = 0;
                while (switchIndent < lines[i].size()
                       && lines[i][switchIndent] == ' ') switchIndent++;
                std::string caseLead((switchIndent + 4), ' ');
                std::vector<std::string> inserts;
                // Reverse so the first-listed predicate becomes the
                // last case-entry inserted (preserving original source
                // order: bb_98 prelude was checked before bb_48 prelude;
                // we want case 0x1F to appear before case 0x15 or
                // vice-versa depending on display preference).
                for (auto it = pairs.rbegin(); it != pairs.rend(); ++it) {
                    inserts.push_back(caseLead + "case " + it->val + ": goto " + it->bb + ";");
                }
                // Splice into `lines` after index i. We rebuild the
                // whole vector for simplicity (small N).
                std::vector<std::string> nl;
                std::vector<char>        nd;
                nl.reserve(lines.size() + inserts.size());
                nd.reserve(lines.size() + inserts.size());
                for (size_t kk = 0; kk < lines.size(); kk++) {
                    nl.push_back(lines[kk]);
                    nd.push_back(drop[kk]);
                    if (kk == i) {
                        for (auto& s : inserts) {
                            nl.push_back(s);
                            nd.push_back(false);
                        }
                    }
                }
                lines = std::move(nl);
                drop.assign(nd.begin(), nd.end());
                changed = true;
                break;  // restart outer scan with the new line indices
            }
            }
        }

        // (case-body inline pass relocated to run AFTER the
        // goto-to-return rewrite — that pass turns `goto bb_211;` into
        // `return;` and is a prerequisite for the case-inline body to
        // pass its end-in-terminator check. See "Inline case K: goto
        // bb_X bodies" later in this function.)

        // ---- Subtract-chain trailing-case fold ----
        //
        // MSVC dispatches sparse switch cases via a subtract chain
        // instead of a jumptable:
        //
        //   sub r9d, 1; jz case_A
        //   sub r9d, 1; jz case_B
        //   sub r9d, 1; jz case_C
        //   sub r9d, 2; jnz epilog   ; last test inverted
        //   <case_D body, falls through>
        //
        // In our lifted output this appears AFTER the main switch
        // closes:
        //
        //   }                                  ; <-- main switch close
        //   iVar86 -= 0x2;
        //   if (iVar86 != 0) return;
        //   <case body lifted, no label>
        //
        // The earlier subs of the chain typically got folded into the
        // main switch as case entries (via the equality-prelude fold).
        // The final sub + JNZ epilog + fall-through is the LAST case
        // of the chain — it's a real switch case the user wants visible.
        //
        // Detect this pattern and wrap the body in a comment marker
        // showing "subtract-chain case" so the user knows the tail
        // belongs to the dispatch.
        if (withContext) {
            auto trimSv7 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            // Find the last switch close. If the very next non-blank
            // lines match the subtract-chain final-case pattern, inject
            // an annotation marker.
            size_t lastSwitchCloseIdx = std::string::npos;
            int braceDepth = 0;
            std::vector<int> switchOpensDepth;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trimSv7(lines[i]);
                if (t.rfind("switch (", 0) == 0
                    && !t.empty() && t.back() == '{') {
                    switchOpensDepth.push_back(braceDepth);
                    braceDepth++;
                    continue;
                }
                for (char ch : t) {
                    if (ch == '{') braceDepth++;
                    else if (ch == '}') {
                        braceDepth--;
                        if (!switchOpensDepth.empty()
                            && switchOpensDepth.back() == braceDepth) {
                            switchOpensDepth.pop_back();
                            lastSwitchCloseIdx = i;
                        }
                    }
                }
            }
            if (lastSwitchCloseIdx != std::string::npos
                && lastSwitchCloseIdx + 2 < lines.size()) {
                // Walk forward from the close looking for the chain
                // pattern. Skip blanks.
                size_t a = lastSwitchCloseIdx + 1;
                while (a < lines.size()
                       && (drop[a] || trimSv7(lines[a]).empty())) a++;
                if (a < lines.size()) {
                    std::string la = trimSv7(lines[a]);
                    // Pattern check: `<ident> -= 0x<hex>;`
                    bool matchSub = false;
                    {
                        size_t pp = la.find(" -= ");
                        if (pp != std::string::npos
                            && !la.empty() && la.back() == ';') {
                            // identifier check
                            bool idOk = pp > 0;
                            for (size_t k = 0; k < pp; k++) {
                                if (!(std::isalnum((unsigned char) la[k])
                                      || la[k] == '_')) { idOk = false; break; }
                            }
                            if (idOk) matchSub = true;
                        }
                    }
                    if (matchSub) {
                        size_t b = a + 1;
                        while (b < lines.size()
                               && (drop[b] || trimSv7(lines[b]).empty())) b++;
                        if (b < lines.size()) {
                            std::string lb = trimSv7(lines[b]);
                            // Pattern: `if (<ident> != 0) return;`
                            bool matchTest =
                                (lb.rfind("if (", 0) == 0
                                 && lb.find(" != 0) return;") != std::string::npos);
                            if (matchTest) {
                                // We've identified the subtract-chain
                                // tail. Inject a marker BEFORE the
                                // subtract line so the user sees this
                                // is a hoisted case body.
                                size_t indent = 0;
                                while (indent < lines[a].size()
                                       && lines[a][indent] == ' ') indent++;
                                std::string marker(indent, ' ');
                                marker += "// --- below: subtract-chain case-body (sparse switch tail) ---";
                                std::vector<std::string> nl;
                                std::vector<char>        nd;
                                nl.reserve(lines.size() + 1);
                                nd.reserve(lines.size() + 1);
                                for (size_t kk = 0; kk < lines.size(); kk++) {
                                    if (kk == a) {
                                        nl.push_back(marker);
                                        nd.push_back(false);
                                    }
                                    nl.push_back(lines[kk]);
                                    nd.push_back(drop[kk]);
                                }
                                lines = std::move(nl);
                                drop.assign(nd.begin(), nd.end());
                            }
                        }
                    }
                }
            }
        }

        // ---- Switch binary-search prelude fold ----
        //
        // For dense switches the compiler emits a binary-search prelude:
        //
        //   if (idx > 0x1F) goto bb_106;          ; range check (handles > max)
        //   if (idx == 0x1F) goto bb_98;          ; literal-case dispatch
        //   if (idx > 0x15) goto bb_59;           ; binary-search split
        //   if (idx == 0x15) goto bb_48;          ; literal-case dispatch
        //   switch (idx) { case 6: ...; case 12: ...; ... }
        //
        // Each `if (idx > X) goto bb_Y;` is a binary-search split — the
        // bb_Y label contains the "rest" of the case dispatch. The
        // `if (idx == VAL) goto bb_Z;` lines are case dispatches for
        // individual cases that didn't fit the linear table.
        //
        // We can't fully rebuild the switch from this textual form, but
        // we CAN drop the predicates that target a goto already inside
        // the switch. If `bb_106` is the function's exit (already
        // rewritten to `return;` above), the line becomes
        // `if (cond) return;` which is fine. Otherwise the gotos are
        // genuine case-body dispatches and we leave them alone.
        //
        // (Real binary-search reconstruction would need to inspect each
        // target's body and merge into the switch as new `case VAL:`
        // entries — a future enhancement that needs full CFG awareness.)

        // ---- Common-exit goto→return rewrite ----
        //
        // Most large MSVC-compiled functions have a SINGLE exit BB that
        // every error/cleanup path jumps to — it does the security-
        // cookie check, restores callee-saves, and rets. In our output
        // this surfaces as N goto-references to a single `bb_X:` label
        // whose body is the function epilog (hidden by the pretty pass).
        //
        // Effect on readability: a function with 50 error checks shows
        // 50 `goto bb_211;` lines, when the user wants to see 50
        // `return;` statements. This pass:
        //   1. Counts how many distinct `bb_<N>` labels appear in
        //      `goto bb_<N>;` lines.
        //   2. Picks the most-targeted label (the "common exit").
        //   3. If it has at least 3 callers (heuristic: real exit, not
        //      a regular merge), rewrites every `goto <that>;` to
        //      `return;`, including the inline `if (cond) goto <that>;`
        //      form (becomes `if (cond) return;`).
        //   4. Drops the now-orphan label line if no `goto` references
        //      remain.
        //
        // The win on fn_180429FC0: 30+ `goto bb_211;` collapse to
        // `return;`, eliminating the orphan label at the function tail
        // and the entire wall-of-closes mess that surrounded it.
        if (withContext) {
            std::map<std::string, int> gotoCount;
            auto extractGotoTarget = [](const std::string& line,
                                         std::string& tgt) {
                size_t p = line.find("goto ");
                if (p == std::string::npos) return false;
                size_t s = p + 5;
                size_t e = s;
                while (e < line.size()
                       && (std::isalnum((unsigned char) line[e])
                           || line[e] == '_')) e++;
                if (e == s) return false;
                // Must be followed by `;` (possibly after whitespace).
                size_t k = e;
                while (k < line.size() && (line[k] == ' ' || line[k] == '\t')) k++;
                if (k >= line.size() || line[k] != ';') return false;
                tgt = line.substr(s, e - s);
                return true;
            };
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string tgt;
                if (extractGotoTarget(lines[i], tgt)) gotoCount[tgt]++;
            }
            // Pick the most-targeted label (≥3 references).
            std::string commonExit;
            int maxN = 0;
            for (auto& [k, v] : gotoCount) {
                if (v > maxN && (k.rfind("bb_", 0) == 0 || k.rfind("loc_", 0) == 0)) { maxN = v; commonExit = k; }
            }
            if (maxN >= 3 && !commonExit.empty()) {
                std::string gotoStr   = "goto " + commonExit + ";";
                std::string labelStr  = commonExit + ":";
                int rewrites = 0;
                for (size_t i = 0; i < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string& l = lines[i];
                    size_t p = l.find(gotoStr);
                    if (p == std::string::npos) continue;
                    // Replace `goto bb_X;` → `return;`. Works in both
                    // standalone (`goto bb_X;`) and inline-conditional
                    // (`if (cond) goto bb_X;`) forms because we only
                    // touch the substring.
                    l.replace(p, gotoStr.size(), "return;");
                    rewrites++;
                }
                if (rewrites > 0) {
                    // The label may now be unreferenced. Drop the label
                    // line if so. Also drop any preceding/following
                    // blank lines and the line(s) that hold the now-
                    // dead epilog (typically `bb_211:` then nothing).
                    bool anyLeft = false;
                    for (auto& l : lines) {
                        if (l.find(gotoStr) != std::string::npos) {
                            anyLeft = true; break;
                        }
                    }
                    if (!anyLeft) {
                        for (size_t i = 0; i < lines.size(); i++) {
                            if (drop[i]) continue;
                            std::string t = lines[i];
                            while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) t.erase(0, 1);
                            while (!t.empty() && (t.back() == ' ' || t.back() == '\t')) t.pop_back();
                            if (t == labelStr) drop[i] = true;
                        }
                    }
                }
            }
        }

        // ---- Single-use BB inline ----
        //
        // When a BB is referenced by EXACTLY ONE `goto bb_X;`, its body
        // can be inlined at the goto site and the original definition
        // dropped. MSVC commonly hoists rarely-taken branch bodies to
        // the function tail; without inlining, the user sees a `goto`
        // to a `bb_X:` label way at the end of the function instead of
        // the body where the branch logic actually lives.
        //
        // The body of bb_X extends from the line right after `bb_X:` up
        // to (but NOT including) the next `bb_<N>:` label, OR the next
        // line at indent <= bb_X's indent that closes its enclosing
        // block. We use a stop heuristic: stop at the first `}` line at
        // indent < bb_X's contents.
        //
        // Conservative: only inline when the goto is on its own line
        // (`goto bb_X;` standalone, not `if (cond) goto bb_X;`) so we
        // don't need to wrap the body in a conditional. The result is
        // a clean inline drop-in.
        if (withContext) {
            auto trimSv6 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto leadIndent6 = [](const std::string& s) {
                size_t i = 0;
                while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
                return i;
            };
            bool changed = true;
            int rounds = 0;
            while (changed && rounds++ < 8) {
                changed = false;
                // Count `goto bb_<N>;` references per label.
                std::map<std::string, int> refCount;
                std::map<std::string, size_t> refSite; // label → unique goto line idx
                for (size_t i = 0; i < lines.size(); i++) {
                    if (drop[i]) continue;
                    const std::string& l = lines[i];
                    size_t pos = 0;
                    while ((pos = l.find("goto ", pos)) != std::string::npos) {
                        size_t s = pos + 5;
                        size_t e = s;
                        while (e < l.size()
                               && (std::isalnum((unsigned char) l[e]) || l[e] == '_'))
                            e++;
                        if (e > s) {
                            std::string nm = l.substr(s, e - s);
                            refCount[nm]++;
                            refSite[nm] = i;
                        }
                        pos = e;
                    }
                }
                // For each single-use label, find its definition and
                // inline its body at the goto site.
                for (auto& [label, count] : refCount) {
                    if (count != 1) continue;
                    if (label.rfind("bb_", 0) != 0 && label.rfind("loc_", 0) != 0) continue;
                    // Find label definition.
                    size_t defIdx = std::string::npos;
                    for (size_t i = 0; i < lines.size(); i++) {
                        if (drop[i]) continue;
                        std::string t = trimSv6(lines[i]);
                        if (t == label + ":") { defIdx = i; break; }
                    }
                    if (defIdx == std::string::npos) continue;
                    // FALL-THROUGH PRED GUARD (fn_180402A70 bb_TAIL bug):
                    // refCount above only counts `goto bb_X` references.
                    // A BB labeled `bb_X:` can also have a *fall-through*
                    // predecessor — the BB physically preceding it whose
                    // last instruction wasn't a terminator. Inlining
                    // bb_X into a single goto site silently drops the
                    // fall-through pred's path to bb_X, corrupting any
                    // shared-tail CALL whose args were phi-merged across
                    // both preds. Refuse to inline if the line above
                    // `bb_X:` doesn't end with a hard terminator.
                    {
                        bool hasFallthroughPred = false;
                        for (int64_t pi = (int64_t)defIdx - 1; pi >= 0; pi--) {
                            if (drop[pi]) continue;
                            std::string pt = trimSv6(lines[pi]);
                            if (pt.empty()) continue;
                            // Hard terminators — no fall-through.
                            bool isTerm =
                                pt == "return;"
                                || (pt.rfind("return ", 0) == 0
                                    && !pt.empty() && pt.back() == ';')
                                || pt == "break;"
                                || pt == "continue;"
                                || (pt.rfind("goto ", 0) == 0
                                    && !pt.empty() && pt.back() == ';'
                                    && pt.find(' ', 5) == std::string::npos);
                            if (!isTerm) hasFallthroughPred = true;
                            break;
                        }
                        if (hasFallthroughPred) continue;
                    }
                    // The goto site is either `goto bb_X;` (standalone)
                    // or `if (cond) goto bb_X;` (conditional). Both are
                    // safe to inline — standalone just substitutes the
                    // body; conditional wraps the body in `if (cond) { }`.
                    size_t siteIdx = refSite[label];
                    if (defIdx == siteIdx) continue;  // self-ref
                    std::string siteTrim = trimSv6(lines[siteIdx]);
                    bool isStandalone = (siteTrim == "goto " + label + ";");
                    bool isConditional = false;
                    std::string condText;
                    if (!isStandalone) {
                        // Pattern: `if (<cond>) goto <label>;`
                        std::string suffix = " goto " + label + ";";
                        if (siteTrim.rfind("if (", 0) == 0
                            && siteTrim.size() > suffix.size()
                            && siteTrim.substr(siteTrim.size() - suffix.size()) == suffix) {
                            // Extract <cond> between `if (` and matching `)`.
                            int dd = 1;
                            size_t cs = 4;
                            size_t ce = cs;
                            while (ce < siteTrim.size() && dd > 0) {
                                if (siteTrim[ce] == '(') dd++;
                                else if (siteTrim[ce] == ')') {
                                    if (--dd == 0) break;
                                }
                                ce++;
                            }
                            if (dd == 0 && ce > cs) {
                                condText = siteTrim.substr(cs, ce - cs);
                                isConditional = true;
                            }
                        }
                    }
                    if (!isStandalone && !isConditional) continue;
                    // Extract bb_X's body: from defIdx+1 until next
                    // `bb_<N>:` / `case N:` / `default:` line OR until
                    // a `}` at indent <= label's indent.
                    //
                    // Track relative brace depth so `case N:` lines
                    // INSIDE a nested switch (e.g. when bb_X contains a
                    // chain-detected `switch (...) { case 3: ... }`) do
                    // NOT terminate the body — they belong to the
                    // nested switch, not the outer scope.
                    size_t labelIndent = leadIndent6(lines[defIdx]);
                    size_t bodyEnd = lines.size();
                    int relDepth = 0;
                    for (size_t k = defIdx + 1; k < lines.size(); k++) {
                        if (drop[k]) continue;
                        std::string t = trimSv6(lines[k]);
                        if (t.empty()) continue;
                        // Another label / case at outer body scope → stop.
                        if (relDepth == 0
                            && !t.empty() && t.back() == ':'
                            && (t.rfind("bb_", 0) == 0
                                || t.rfind("loc_", 0) == 0
                                || t.rfind("case ", 0) == 0
                                || t == "default:")) {
                            bodyEnd = k;
                            break;
                        }
                        // Close brace at outer scope → stop.
                        if (relDepth == 0 && t == "}"
                            && leadIndent6(lines[k]) < labelIndent) {
                            bodyEnd = k;
                            break;
                        }
                        // Update relative depth from this line's braces.
                        for (char c : t) {
                            if (c == '{')      relDepth++;
                            else if (c == '}') relDepth--;
                        }
                        if (relDepth < 0) relDepth = 0;
                    }
                    // The body is too risky to inline if it contains
                    // structural opens (brace ifs) without matching
                    // closes inside the body — would unbalance braces.
                    // For now allow but cap at 50 lines for safety.
                    if (bodyEnd - defIdx > 50) continue;
                    // STRUCTURAL GUARD: refuse to inline if the body
                    // contains a `} while (...)` (do-while close) —
                    // the loop boundary's closing brace lands at an
                    // address that doesn't match the goto-site's
                    // scope, and inlining drags it into the if-then
                    // that gated the goto.
                    bool unsafeInline = false;
                    for (size_t k = defIdx + 1; k < bodyEnd; k++) {
                        if (drop[k]) continue;
                        const std::string& l = lines[k];
                        if (l.find("} while (") != std::string::npos
                            || l.find("while (true)") != std::string::npos) {
                            unsafeInline = true; break;
                        }
                    }
                    if (unsafeInline) continue;
                    // Capture body lines (skip the label line itself).
                    std::vector<std::string> body;
                    for (size_t k = defIdx + 1; k < bodyEnd; k++) {
                        if (drop[k]) continue;
                        body.push_back(lines[k]);
                    }
                    if (body.empty()) continue;
                    // Re-indent body lines: strip labelIndent leading
                    // chars and prepend the goto site's indent.
                    size_t gotoIndent = leadIndent6(lines[siteIdx]);
                    auto reindent = [&](const std::string& l) {
                        size_t cur = 0;
                        while (cur < l.size() && (l[cur] == ' ' || l[cur] == '\t')) cur++;
                        std::string trail = l.substr(cur);
                        size_t newIndent = (cur > labelIndent)
                            ? gotoIndent + (cur - labelIndent)
                            : gotoIndent;
                        return std::string(newIndent, ' ') + trail;
                    };
                    // Drop the goto line + the label line + the body
                    // lines at original site, then splice the
                    // re-indented body in at the goto site.
                    drop[siteIdx] = true;
                    drop[defIdx]  = true;
                    for (size_t k = defIdx + 1; k < bodyEnd; k++) drop[k] = true;
                    std::vector<std::string> nl;
                    std::vector<char>        nd;
                    nl.reserve(lines.size() + body.size() + 4);
                    nd.reserve(lines.size() + body.size() + 4);
                    for (size_t kk = 0; kk < lines.size(); kk++) {
                        nl.push_back(lines[kk]);
                        nd.push_back(drop[kk]);
                        if (kk == siteIdx) {
                            if (isConditional) {
                                // Emit:  if (<cond>) {
                                //            <body indented +4>
                                //        }
                                std::string gotoLead(gotoIndent, ' ');
                                nl.push_back(gotoLead + "if (" + condText + ") {");
                                nd.push_back(false);
                                size_t innerIndent = gotoIndent + 4;
                                for (auto& bl : body) {
                                    size_t cur = 0;
                                    while (cur < bl.size() && bl[cur] == ' ') cur++;
                                    std::string trail = bl.substr(cur);
                                    size_t ni = (cur > labelIndent)
                                        ? innerIndent + (cur - labelIndent)
                                        : innerIndent;
                                    nl.push_back(std::string(ni, ' ') + trail);
                                    nd.push_back(false);
                                }
                                nl.push_back(gotoLead + "}");
                                nd.push_back(false);
                            } else {
                                for (auto& bl : body) {
                                    nl.push_back(reindent(bl));
                                    nd.push_back(false);
                                }
                            }
                        }
                    }
                    lines = std::move(nl);
                    drop.assign(nd.begin(), nd.end());
                    changed = true;
                    break;   // restart with rebuilt indices
                }
            }
        }

        // ---- OR-chain inline (multi-ref BB) ----
        //
        // When N consecutive `if (cond_i) goto bb_X;` lines all target
        // the same bb_X (where bb_X has a real body), the compiler
        // emitted what was originally:
        //
        //   if (cond_A || cond_B || cond_C) {
        //       bb_X body...
        //   }
        //
        // We reconstruct that by:
        //   1. Finding a contiguous chain of `if (cond_i) goto bb_X;`
        //      (no other code between).
        //   2. Verifying that those are ALL the references to bb_X.
        //   3. Combining cond_1..cond_N with ` || `.
        //   4. Inlining bb_X's body inside `if (combined) { ... }`
        //      at the chain start.
        //   5. Dropping bb_X's label + body.
        if (withContext) {
            auto trimC = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto leadIndC = [](const std::string& s) {
                size_t i = 0;
                while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
                return i;
            };
            bool changed = true;
            int rounds = 0;
            while (changed && rounds++ < 8) {
                changed = false;
                // Index all goto refs per target.
                std::map<std::string, std::vector<size_t>> gotoSites;
                for (size_t i = 0; i < lines.size(); i++) {
                    if (drop[i]) continue;
                    const std::string& l = lines[i];
                    size_t pos = 0;
                    while ((pos = l.find("goto ", pos)) != std::string::npos) {
                        size_t s = pos + 5;
                        size_t e = s;
                        while (e < l.size()
                               && (std::isalnum((unsigned char) l[e]) || l[e] == '_'))
                            e++;
                        if (e > s) {
                            std::string nm = l.substr(s, e - s);
                            gotoSites[nm].push_back(i);
                        }
                        pos = e;
                    }
                }
                for (auto& [label, sites] : gotoSites) {
                    if (sites.size() < 2) continue;
                    if (label.rfind("bb_", 0) != 0 && label.rfind("loc_", 0) != 0) continue;
                    // All sites must be contiguous (consecutive after
                    // skipping blanks) AND all of the form
                    // `if (<cond>) goto <label>;` (no standalone gotos
                    // mixed in — those need different treatment).
                    bool contiguous = true;
                    for (size_t k = 1; k < sites.size(); k++) {
                        // Walk from sites[k-1]+1 to sites[k]; all
                        // intermediate non-blank lines must be empty.
                        for (size_t j = sites[k - 1] + 1; j < sites[k]; j++) {
                            if (drop[j]) continue;
                            if (!trimC(lines[j]).empty()) { contiguous = false; break; }
                        }
                        if (!contiguous) break;
                    }
                    if (!contiguous) continue;
                    // Extract conds.
                    std::vector<std::string> conds;
                    std::string gotoStr = " goto " + label + ";";
                    bool allCond = true;
                    for (size_t s : sites) {
                        std::string t = trimC(lines[s]);
                        if (t.rfind("if (", 0) != 0
                            || t.size() < gotoStr.size()
                            || t.substr(t.size() - gotoStr.size()) != gotoStr) {
                            allCond = false; break;
                        }
                        // Extract <cond> between `if (` and matching `)`.
                        int dd = 1;
                        size_t cs = 4;
                        size_t ce = cs;
                        while (ce < t.size() && dd > 0) {
                            if (t[ce] == '(') dd++;
                            else if (t[ce] == ')') {
                                if (--dd == 0) break;
                            }
                            ce++;
                        }
                        if (dd != 0 || ce <= cs) { allCond = false; break; }
                        conds.push_back(t.substr(cs, ce - cs));
                    }
                    if (!allCond) continue;
                    // Find label definition.
                    size_t defIdx = std::string::npos;
                    for (size_t i = 0; i < lines.size(); i++) {
                        if (drop[i]) continue;
                        if (trimC(lines[i]) == label + ":") { defIdx = i; break; }
                    }
                    if (defIdx == std::string::npos) continue;
                    // Extract body: from defIdx+1 until next label /
                    // case / `}` at outer indent.
                    size_t labelIndent = leadIndC(lines[defIdx]);
                    size_t bodyEnd = lines.size();
                    for (size_t k = defIdx + 1; k < lines.size(); k++) {
                        if (drop[k]) continue;
                        std::string t = trimC(lines[k]);
                        if (t.empty()) continue;
                        if (!t.empty() && t.back() == ':'
                            && (t.rfind("bb_", 0) == 0
                                || t.rfind("loc_", 0) == 0
                                || t.rfind("case ", 0) == 0
                                || t == "default:")) {
                            bodyEnd = k; break;
                        }
                        if (t == "}" && leadIndC(lines[k]) < labelIndent) {
                            bodyEnd = k; break;
                        }
                    }
                    if (bodyEnd - defIdx > 50) continue;
                    std::vector<std::string> body;
                    size_t actualBodyEnd = defIdx + 1;
                    int braceBalance = 0;
                    for (size_t k = defIdx + 1; k < bodyEnd; k++) {
                        actualBodyEnd = k + 1;
                        if (drop[k]) continue;
                        const std::string& bl = lines[k];
                        for (char ch : bl) {
                            if (ch == '{') braceBalance++;
                            else if (ch == '}') braceBalance--;
                        }
                        if (braceBalance < 0) { body.clear(); break; }
                        body.push_back(bl);
                        std::string bt = trimC(bl);
                        if (bt == "return;") {
                            if (braceBalance != 0) body.clear();
                            break;
                        }
                    }
                    if (body.empty()) continue;
                    // Use the actual end (where we stopped) for the
                    // drop range — don't drop past it.
                    bodyEnd = actualBodyEnd;
                    // Build combined cond as `(c1) || (c2) || ... || (cN)`.
                    std::string combined;
                    for (size_t k = 0; k < conds.size(); k++) {
                        if (k) combined += " || ";
                        combined += "(" + conds[k] + ")";
                    }
                    // Drop the chain lines + the label + the body.
                    for (size_t s : sites) drop[s] = true;
                    drop[defIdx] = true;
                    for (size_t k = defIdx + 1; k < bodyEnd; k++) drop[k] = true;
                    // Emit the new `if (combined) { body }` at the
                    // FIRST chain site, indented to match.
                    size_t chainIndent = leadIndC(lines[sites[0]]);
                    std::vector<std::string> nl;
                    std::vector<char>        nd;
                    nl.reserve(lines.size() + body.size() + 4);
                    nd.reserve(lines.size() + body.size() + 4);
                    bool injected = false;
                    for (size_t kk = 0; kk < lines.size(); kk++) {
                        if (kk == sites[0] && !injected) {
                            std::string lead(chainIndent, ' ');
                            nl.push_back(lead + "if (" + combined + ") {");
                            nd.push_back(false);
                            size_t inner = chainIndent + 4;
                            for (auto& bl : body) {
                                size_t cur = 0;
                                while (cur < bl.size() && bl[cur] == ' ') cur++;
                                std::string trail = bl.substr(cur);
                                size_t ni = (cur > labelIndent)
                                    ? inner + (cur - labelIndent) : inner;
                                nl.push_back(std::string(ni, ' ') + trail);
                                nd.push_back(false);
                            }
                            nl.push_back(lead + "}");
                            nd.push_back(false);
                            injected = true;
                        }
                        nl.push_back(lines[kk]);
                        nd.push_back(drop[kk]);
                    }
                    lines = std::move(nl);
                    drop.assign(nd.begin(), nd.end());
                    changed = true;
                    break;
                }
            }
        }

        // ---- Single-statement-body if flatten ----
        //
        // The structural pass wraps single-goto bodies in if-blocks:
        //
        //   if (iVar > 0x1F) {
        //       goto bb_X;
        //   }
        //
        // This is leftover from binary-search prelude rendering. Ghidra
        // flattens this to `if (iVar > 0x1F) goto bb_X;`. Detect the
        // pattern and flatten — combine the open + body + close into
        // one line.
        //
        // Conservative: only fire when the body is EXACTLY one line
        // that ends with `;` (statement), not a nested if/loop/etc.
        if (withContext) {
            auto trimP = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            bool changed = true;
            int rounds = 0;
            while (changed && rounds++ < 8) {
                changed = false;
                for (size_t i = 0; i + 2 < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string t = trimP(lines[i]);
                    // Must be `if (<cond>) {`.
                    if (t.rfind("if (", 0) != 0) continue;
                    if (t.empty() || t.back() != '{') continue;
                    // Find body (next non-blank non-dropped).
                    size_t j = i + 1;
                    while (j < lines.size()
                           && (drop[j] || trimP(lines[j]).empty())) j++;
                    if (j >= lines.size()) break;
                    std::string body = trimP(lines[j]);
                    // Body must be a single simple statement: ends with
                    // `;` and contains no `{` (no nested block).
                    if (body.empty() || body.back() != ';') continue;
                    if (body.find('{') != std::string::npos) continue;
                    // Next non-blank non-dropped must be `}`.
                    size_t k = j + 1;
                    while (k < lines.size()
                           && (drop[k] || trimP(lines[k]).empty())) k++;
                    if (k >= lines.size()) break;
                    if (trimP(lines[k]) != "}") continue;
                    // Flatten: rewrite the open line as `if (<cond>) <body>`.
                    // Extract the cond between `if (` and matching `)`.
                    int dd = 1;
                    size_t cs = 4;
                    size_t ce = cs;
                    while (ce < t.size() && dd > 0) {
                        if (t[ce] == '(') dd++;
                        else if (t[ce] == ')') {
                            if (--dd == 0) break;
                        }
                        ce++;
                    }
                    if (dd != 0 || ce <= cs) continue;
                    std::string cond = t.substr(cs, ce - cs);
                    // Preserve leading indent of the open line.
                    size_t indent = 0;
                    while (indent < lines[i].size()
                           && lines[i][indent] == ' ') indent++;
                    std::string lead(indent, ' ');
                    // If the body is itself `if (Y) <stmt>;`, combine
                    // with AND so we don't produce the ugly chained
                    // `if (X) if (Y) ...` form.
                    std::string flatLine;
                    if (body.rfind("if (", 0) == 0) {
                        // Extract inner cond + inner stmt.
                        int dd2 = 1;
                        size_t cs2 = 4;
                        size_t ce2 = cs2;
                        while (ce2 < body.size() && dd2 > 0) {
                            if (body[ce2] == '(') dd2++;
                            else if (body[ce2] == ')') {
                                if (--dd2 == 0) break;
                            }
                            ce2++;
                        }
                        if (dd2 == 0 && ce2 > cs2 && ce2 + 1 < body.size()) {
                            std::string innerCond = body.substr(cs2, ce2 - cs2);
                            // Skip the `) ` between cond and stmt.
                            size_t stmtStart = ce2 + 1;
                            while (stmtStart < body.size() && body[stmtStart] == ' ')
                                stmtStart++;
                            std::string innerStmt = body.substr(stmtStart);
                            flatLine = lead + "if ((" + cond + ") && ("
                                     + innerCond + ")) " + innerStmt;
                        }
                    }
                    if (flatLine.empty())
                        flatLine = lead + "if (" + cond + ") " + body;
                    lines[i] = flatLine;
                    drop[j] = true;
                    drop[k] = true;
                    changed = true;
                }
            }
        }

        // ---- Dead-label elimination ----
        //
        // After goto→return, switch-collapse, and structural recovery,
        // many `bb_<N>:` labels remain in the output but have NO live
        // `goto bb_<N>;` reference. They're noise from the original
        // basic-block structure. Drop the labels (the line below the
        // label gets re-indented naturally by the indent-normalisation
        // pass).
        //
        // Conservative: only drop labels whose trimmed line is EXACTLY
        // `<name>:`. Don't touch labels with body content on the same
        // line (rare; usually a render anomaly).
        if (withContext) {
            auto trimSv3 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            // Collect all referenced labels.
            std::set<std::string> referenced;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                const std::string& l = lines[i];
                size_t pos = 0;
                while ((pos = l.find("goto ", pos)) != std::string::npos) {
                    size_t s = pos + 5;
                    size_t e = s;
                    while (e < l.size()
                           && (std::isalnum((unsigned char) l[e]) || l[e] == '_'))
                        e++;
                    if (e > s) referenced.insert(l.substr(s, e - s));
                    pos = e;
                }
            }
            // Drop unreferenced label lines.
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trimSv3(lines[i]);
                if (t.size() < 2 || t.back() != ':') continue;
                std::string name = t.substr(0, t.size() - 1);
                if (name.empty()) continue;
                // Bare-label shape: `<name>:`.
                bool isIdent = (std::isalpha((unsigned char) name[0])
                                || name[0] == '_');
                if (!isIdent) continue;
                for (char c : name) {
                    if (!(std::isalnum((unsigned char) c) || c == '_')) {
                        isIdent = false; break;
                    }
                }
                if (!isIdent) continue;
                if (referenced.count(name)) continue;
                drop[i] = true;
            }
        }

        // ---- Label hoist out of if-blocks ----
        //
        // When a `bb_X:` label is the LAST statement inside an `if {}`
        // block AND the goto that targets bb_X comes from OUTSIDE that
        // if-block, the label is structurally in the wrong place. C
        // allows it but reads as if `bb_X:` belongs to the if's body
        // when it's really the post-if branch target.
        //
        //   Wrong:                    Right:
        //   if (cond) {               if (cond) {
        //       ...                       ...
        //       bb_10:    ← !!         }
        //   }                          bb_10:
        //
        // Hoist by moving the label line to AFTER the `}` close.
        // Conservative — only when the label sits immediately before
        // the if's close (no other code between).
        if (withContext) {
            auto trimSv4 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto leadIndentSv4 = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(0, k);
            };
            for (size_t i = 0; i + 1 < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trimSv4(lines[i]);
                if (t.size() < 2 || t.back() != ':') continue;
                if (t.rfind("bb_", 0) != 0
                    && t.rfind("loc_", 0) != 0) continue;
                // Look at next non-dropped non-blank line.
                size_t j = i + 1;
                while (j < lines.size()
                       && (drop[j] || trimSv4(lines[j]).empty())) j++;
                if (j >= lines.size()) continue;
                std::string tj = trimSv4(lines[j]);
                if (tj != "}") continue;
                // Label at deeper indent than close → label is inside.
                size_t labIndent  = leadIndentSv4(lines[i]).size();
                size_t closeIndent= leadIndentSv4(lines[j]).size();
                if (labIndent <= closeIndent) continue;
                // Hoist: re-indent label to match the close, then move
                // it to AFTER the close.
                std::string hoisted = std::string(closeIndent, ' ') + t;
                drop[i] = true;
                // Insert after j.
                lines.insert(lines.begin() + (j + 1), hoisted);
                drop.insert(drop.begin() + (j + 1), 0);
                // i now points to the dropped-original-label line;
                // continue the outer loop normally.
            }
        }

        // ---- Empty-if elimination ----
        //
        // After goto→return rewrites and structural collapse, some
        // if-blocks end up with NO body (just `if (cond) { }`). These
        // are dead checks — usually the body was a single goto that
        // got rewritten to return, and the structural close immediately
        // followed. Drop them.
        if (withContext) {
            auto trimSv2 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            bool changed = true;
            int passes = 0;
            while (changed && passes++ < 8) {
                changed = false;
                for (size_t i = 0; i + 1 < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string t = trimSv2(lines[i]);
                    if (t.rfind("if (", 0) != 0) continue;
                    if (t.empty() || t.back() != '{') continue;
                    // Next non-blank line must be `}`.
                    size_t j = i + 1;
                    while (j < lines.size()
                           && (drop[j] || trimSv2(lines[j]).empty())) j++;
                    if (j >= lines.size()) break;
                    std::string tj = trimSv2(lines[j]);
                    if (tj != "}") continue;
                    drop[i] = true;
                    drop[j] = true;
                    changed = true;
                }
            }
            // Second pass: drop empty `} else { }` triplets.
            changed = true;
            passes = 0;
            while (changed && passes++ < 8) {
                changed = false;
                for (size_t i = 0; i + 2 < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string t = trimSv2(lines[i]);
                    if (t != "} else {") continue;
                    size_t j = i + 1;
                    while (j < lines.size()
                           && (drop[j] || trimSv2(lines[j]).empty())) j++;
                    if (j >= lines.size()) break;
                    if (trimSv2(lines[j]) != "}") continue;
                    // The else-branch is empty. Drop `} else {` and the
                    // closing `}` so it becomes just the original if's
                    // close brace (which sits before this `} else {`).
                    drop[i] = true;
                    drop[j] = true;
                    // Also need to emit a plain `}` to close the original
                    // if. Find it: walk backward from i looking for the
                    // matching `if (...) {`. Simplest: synthesize a `}`
                    // on a new line preserved by indent.
                    std::string lead;
                    for (char ch : lines[i]) {
                        if (ch == ' ' || ch == '\t') lead += ch;
                        else break;
                    }
                    // Replace `} else {` with `}`.
                    lines[i] = lead + "}";
                    drop[i] = false;
                    changed = true;
                }
            }
        }

        // ---- Bug #203 (generalized): Fix `return if (cond) expr` ----
        //
        // The goto-to-return rewrite + return-value-promotion sometimes
        // produces malformed lines like `return if (cond) expr;` where
        // the return keyword precedes the if. The correct C syntax is
        // `if (cond) return expr;`. Handle all variants:
        //   `return if (cond) return;`  → `if (cond) return;` + `return;`
        //   `return if (cond) expr;`    → `if (cond) return expr;`
        if (withContext) {
            auto trimBug203 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trimBug203(lines[i]);
                if (t.rfind("return if (", 0) != 0) continue;
                // Extract leading indent.
                size_t indent = 0;
                while (indent < lines[i].size()
                       && (lines[i][indent] == ' ' || lines[i][indent] == '\t'))
                    indent++;
                std::string lead = lines[i].substr(0, indent);
                // rest = everything after "return " → "if (<cond>) <body>;"
                std::string rest = t.substr(7); // skip "return "
                // Find the closing `)` of the if-condition.
                if (rest.rfind("if (", 0) != 0) continue;
                int depth = 0;
                size_t closeP = std::string::npos;
                for (size_t k = 3; k < rest.size(); k++) {
                    if (rest[k] == '(') depth++;
                    else if (rest[k] == ')') {
                        if (depth == 0) { closeP = k; break; }
                        depth--;
                    }
                }
                if (closeP == std::string::npos) continue;
                // body = everything after `) ` (skip whitespace).
                size_t bodyStart = closeP + 1;
                while (bodyStart < rest.size()
                       && (rest[bodyStart] == ' ' || rest[bodyStart] == '\t'))
                    bodyStart++;
                std::string body = rest.substr(bodyStart);
                std::string condPart = rest.substr(0, closeP + 1); // "if (<cond>)"
                if (body == "return;" || body.empty()) {
                    // Special case: `return if (cond) return;` →
                    // line 1: `if (cond) return;`, line 2: `return;`
                    lines[i] = lead + condPart + " return;";
                    lines.insert(lines.begin() + (int64_t)(i + 1), lead + "return;");
                    drop.insert(drop.begin() + (int64_t)(i + 1), (char) 0);
                    i++; // skip the newly inserted line
                } else {
                    // General case: `return if (cond) expr;` →
                    // `if (cond) return expr;`
                    lines[i] = lead + condPart + " return " + body;
                }
            }
        }

        // ---- Task #143: Counter-loop -> for-loop recognition ----
        //
        // Detect the pattern:
        //   <init>;           // e.g. "iVar1 = 0;"
        //   while (<cond>) {  // e.g. "while (iVar1 < 0x10) {"
        //       ...body...
        //       <update>;     // e.g. "iVar1 = iVar1 + 1;" or "iVar1++;"
        //   }
        //
        // and rewrite as:
        //   for (<init>; <cond>; <update>) {
        //       ...body (without the update line)...
        //   }
        //
        // Conservative: only fires when the init is a simple `var = expr;`,
        // the update references the same variable, and the variable name
        // appears in the while condition.
        if (withContext) {
            auto trimFor143 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto leadFor143 = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(0, k);
            };
            // Helper: check if a token char (identifier boundary check).
            auto isTokFor143 = [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z') || c == '_';
            };
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string tw = trimFor143(lines[i]);
                // Must be a `while (<cond>) {` line.
                if (tw.rfind("while (", 0) != 0) continue;
                if (tw.empty() || tw.back() != '{') continue;
                // Extract the condition: everything between outer parens.
                size_t condOpen = tw.find('(');
                if (condOpen == std::string::npos) continue;
                // Find matching close paren (before the trailing ` {`).
                int depth = 1;
                size_t condClose = condOpen;
                while (++condClose < tw.size() && depth > 0) {
                    if (tw[condClose] == '(') depth++;
                    else if (tw[condClose] == ')') {
                        if (--depth == 0) break;
                    }
                }
                if (condClose >= tw.size() || depth != 0) continue;
                std::string cond = tw.substr(condOpen + 1, condClose - condOpen - 1);
                // Find the previous non-blank, non-dropped line (the init).
                int64_t initIdx = -1;
                for (int64_t j = (int64_t)i - 1; j >= 0; j--) {
                    if (drop[j]) continue;
                    std::string tj = trimFor143(lines[j]);
                    if (tj.empty()) continue;
                    initIdx = j;
                    break;
                }
                if (initIdx < 0) continue;
                std::string initTrimmed = trimFor143(lines[initIdx]);
                // The init must be a simple assignment: `var = expr;`
                // Must end with `;` and contain ` = ` (but not `==`).
                if (initTrimmed.empty() || initTrimmed.back() != ';') continue;
                // Strip trailing `;` for processing.
                std::string initBody = initTrimmed.substr(0, initTrimmed.size() - 1);
                size_t eqPos = initBody.find(" = ");
                if (eqPos == std::string::npos) continue;
                std::string varName = initBody.substr(0, eqPos);
                // Trim whitespace from var name.
                while (!varName.empty() && (varName.back() == ' ' || varName.back() == '\t'))
                    varName.pop_back();
                while (!varName.empty() && (varName.front() == ' ' || varName.front() == '\t'))
                    varName.erase(0, 1);
                // Var must be a single identifier (no spaces, parens, etc.).
                if (varName.empty()) continue;
                bool simpleVar = true;
                for (char c : varName) {
                    if (!isTokFor143(c)) { simpleVar = false; break; }
                }
                if (!simpleVar) continue;
                // The variable name must appear in the condition.
                {
                    size_t vp = cond.find(varName);
                    if (vp == std::string::npos) continue;
                    // Token boundary check.
                    bool leftOk = (vp == 0) || !isTokFor143(cond[vp - 1]);
                    bool rightOk = (vp + varName.size() >= cond.size())
                                || !isTokFor143(cond[vp + varName.size()]);
                    if (!leftOk || !rightOk) continue;
                }
                // Find the last non-blank, non-`}`, non-dropped line
                // inside the while body. First, find the matching `}`
                // for the while.
                int braceDepth = 1;
                size_t closeIdx = 0;
                bool foundClose = false;
                for (size_t j = i + 1; j < lines.size(); j++) {
                    if (drop[j]) continue;
                    std::string tj = trimFor143(lines[j]);
                    if (tj.empty()) continue;
                    for (char c : tj) {
                        if (c == '{') braceDepth++;
                        else if (c == '}') braceDepth--;
                    }
                    if (braceDepth == 0) {
                        closeIdx = j;
                        foundClose = true;
                        break;
                    }
                }
                if (!foundClose) continue;
                // Find last non-blank, non-`}` line inside body
                // (between i+1 and closeIdx-1).
                int64_t updateIdx = -1;
                for (int64_t j = (int64_t)closeIdx - 1; j > (int64_t)i; j--) {
                    if (drop[j]) continue;
                    std::string tj = trimFor143(lines[j]);
                    if (tj.empty()) continue;
                    if (tj == "}") continue;
                    updateIdx = j;
                    break;
                }
                if (updateIdx < 0) continue;
                std::string updateTrimmed = trimFor143(lines[updateIdx]);
                // The update must end with `;`.
                if (updateTrimmed.empty() || updateTrimmed.back() != ';') continue;
                std::string updateBody = updateTrimmed.substr(0, updateTrimmed.size() - 1);
                // The update must reference the same variable.
                {
                    size_t vp = updateBody.find(varName);
                    if (vp == std::string::npos) continue;
                    bool leftOk = (vp == 0) || !isTokFor143(updateBody[vp - 1]);
                    bool rightOk = (vp + varName.size() >= updateBody.size())
                                || !isTokFor143(updateBody[vp + varName.size()]);
                    if (!leftOk || !rightOk) continue;
                }
                // All checks passed. Rewrite.
                // 1. Drop the init line.
                drop[initIdx] = true;
                // 2. Change `while (<cond>) {` to `for (<init>; <cond>; <update>) {`.
                std::string lead = leadFor143(lines[i]);
                lines[i] = lead + "for (" + initBody + "; " + cond + "; " + updateBody + ") {";
                // 3. Drop the update line from the body.
                drop[updateIdx] = true;
            }
        }

        // ---- Task #147: Drop redundant switch-case equality checks ----
        //
        // MSVC sometimes emits a redundant equality check at the top of a
        // case body:
        //
        //   switch (iVar3) {
        //     case 6:
        //       if (iVar3 == 6) {   // <-- redundant, the case label implies this
        //         ...
        //       }
        //       break;
        //   }
        //
        // Also fires when a different pseudo-var name is used for the same
        // register (per-web naming artefact):
        //
        //   switch (iVar3) {
        //     case 6:
        //       if (lVar2 == 6) {   // lVar2 is the same reg, different web
        //
        // Drop the redundant `if (VAR == N) {` line and its matching `}`.
        // Conservative: only fires when the `case N:` value matches the
        // literal in the `if` exactly, and the if-body is the ONLY content
        // of the case (i.e. the matching `}` is at the right depth).
        if (withContext) {
            auto trim147 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto lead147 = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(0, k);
            };
            auto isPseudoVar = [](const std::string& s) {
                // Match iVar, lVar, sVar, uVar, bVar, etc. patterns
                if (s.size() < 3) return false;
                if (s[1] != 'V' && s[1] != 'v') return false;
                if (s.size() >= 4 && (s[2] == 'a' || s[2] == 'A')
                    && (s[3] == 'r' || s[3] == 'R')) return true;
                return false;
            };
            // Track switch nesting. For each `switch (VAR) {`, collect VAR
            // and the brace depth, then check case bodies.
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trim147(lines[i]);
                if (t.rfind("switch (", 0) != 0) continue;
                size_t closeP = t.find(") {");
                if (closeP == std::string::npos) continue;
                std::string switchVar = t.substr(8, closeP - 8);
                std::string switchLead = lead147(lines[i]);

                // Walk the switch body.
                int braceD = 1; // opened by the `{` on the switch line
                for (size_t j = i + 1; j < lines.size() && braceD > 0; j++) {
                    if (drop[j]) continue;
                    std::string tj = trim147(lines[j]);
                    if (tj.empty()) continue;

                    // Track braces.
                    for (char c : tj) {
                        if (c == '{') braceD++;
                        else if (c == '}') braceD--;
                    }
                    if (braceD <= 0) break;

                    // Look for `case N:` lines.
                    if (tj.rfind("case ", 0) != 0) continue;
                    size_t colonPos = tj.find(':');
                    if (colonPos == std::string::npos) continue;
                    std::string caseVal = tj.substr(5, colonPos - 5);
                    // Trim trailing spaces from caseVal.
                    while (!caseVal.empty()
                           && (caseVal.back() == ' ' || caseVal.back() == '\t'))
                        caseVal.pop_back();
                    if (caseVal.empty()) continue;

                    // Find the next non-blank, non-dropped line after the case.
                    int64_t nextIdx = -1;
                    for (size_t k = j + 1; k < lines.size(); k++) {
                        if (drop[k]) continue;
                        std::string tk = trim147(lines[k]);
                        if (tk.empty()) continue;
                        nextIdx = (int64_t)k;
                        break;
                    }
                    if (nextIdx < 0) continue;
                    std::string tn = trim147(lines[nextIdx]);

                    // Check for `if (VAR == N) {` or `if (OTHERVAR == N) {`
                    // where OTHERVAR is a pseudo-var (iVar/lVar/etc).
                    // Build the two expected patterns:
                    //   if (switchVar == caseVal) {
                    //   if (<pseudoVar> == caseVal) {
                    bool matchExact = (tn == "if (" + switchVar + " == " + caseVal + ") {");
                    bool matchPseudo = false;
                    if (!matchExact && tn.rfind("if (", 0) == 0
                        && tn.back() == '{') {
                        // Extract the var from `if (VAR == LITERAL) {`.
                        size_t eqPos = tn.find(" == ");
                        if (eqPos != std::string::npos) {
                            std::string ifVar = tn.substr(4, eqPos - 4);
                            size_t closeIfP = tn.rfind(") {");
                            if (closeIfP != std::string::npos) {
                                std::string ifVal = tn.substr(
                                    eqPos + 4, closeIfP - (eqPos + 4));
                                if (ifVal == caseVal && isPseudoVar(ifVar)) {
                                    matchPseudo = true;
                                }
                            }
                        }
                    }

                    if (!matchExact && !matchPseudo) continue;

                    // Found a redundant check. Find its matching `}`.
                    int ifBrace = 1;
                    int64_t closeIdx = -1;
                    for (size_t k = (size_t)nextIdx + 1; k < lines.size(); k++) {
                        if (drop[k]) continue;
                        std::string tk = trim147(lines[k]);
                        if (tk.empty()) continue;
                        for (char c : tk) {
                            if (c == '{') ifBrace++;
                            else if (c == '}') ifBrace--;
                        }
                        if (ifBrace == 0) {
                            // Confirm this line is just `}` (possibly
                            // with trailing whitespace).
                            if (tk == "}") closeIdx = (int64_t)k;
                            break;
                        }
                    }
                    if (closeIdx < 0) continue;

                    // Drop the `if (...)  {` line and its matching `}`.
                    drop[nextIdx] = true;
                    drop[closeIdx] = true;

                    // De-indent the lines between them by one level (4 spaces
                    // or 1 tab).
                    for (size_t k = (size_t)nextIdx + 1; k < (size_t)closeIdx; k++) {
                        if (drop[k]) continue;
                        std::string& lk = lines[k];
                        if (lk.size() >= 4 && lk.substr(0, 4) == "    ")
                            lk = lk.substr(4);
                        else if (!lk.empty() && lk[0] == '\t')
                            lk = lk.substr(1);
                    }
                }
            }
        }

        // ---- Task #150: do-while closing-brace cleanup ----
        //
        // The do-while structural recovery sometimes leaves cosmetic
        // artefacts:
        //   1. A blank line immediately before `} while (cond);`
        //   2. The `} while (` indent doesn't match the opening `do {`
        //
        // Fix both: strip trailing blanks before `} while (`, and align
        // the `} while (` indent to its matching `do {`.
        if (withContext) {
            auto trim150 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto lead150 = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(0, k);
            };

            // First pass: find `do {` lines and record (index, indent).
            // Then find their matching `} while (` and fix up.
            // We use a stack to handle nesting.
            struct DoInfo { size_t idx; std::string indent; };
            std::vector<DoInfo> doStack;

            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trim150(lines[i]);
                if (t.empty()) continue;

                // Push on `do {`.
                if (t == "do {" || t.rfind("do {", 0) == 0) {
                    // Confirm it actually contains `do {` (not `double` etc).
                    // `do {` must be the whole trimmed content, OR `do {`
                    // followed by a comment.
                    bool isDo = (t == "do {");
                    if (!isDo && t.size() > 4
                        && (t[3] == ' ' || t[3] == '\t' || t[3] == '/'))
                        isDo = true;
                    if (isDo) {
                        doStack.push_back({i, lead150(lines[i])});
                        continue;
                    }
                }

                // Check for `} while (`.
                if (t.rfind("} while (", 0) == 0) {
                    // Fix 1: drop blank lines immediately before this line.
                    for (int64_t b = (int64_t)i - 1; b >= 0; b--) {
                        if (drop[b]) continue;
                        std::string tb = trim150(lines[b]);
                        if (tb.empty()) {
                            drop[b] = true;
                        } else {
                            break; // hit a real statement, stop
                        }
                    }

                    // Fix 2: align indent to matching `do {`.
                    if (!doStack.empty()) {
                        DoInfo& top = doStack.back();
                        std::string curLead = lead150(lines[i]);
                        if (curLead != top.indent) {
                            // Replace the leading whitespace.
                            lines[i] = top.indent + t;
                        }
                        doStack.pop_back();
                    }
                    continue;
                }

                // Track braces for do-stack: if we see a `}` that isn't
                // `} while (`, we need to NOT pop the do-stack (the `}`
                // belongs to an inner block). But if a `do {` was opened
                // and we see its brace-matched `}` that ISN'T a while,
                // the do was actually part of a different construct
                // (shouldn't happen in well-formed output). Leave the
                // stack alone — the `} while (` will pop it later.
            }
        }

        // ---- Compound-predicate paren flattening ----
        //
        // The short-circuit AND fold emits `if ((A) && (B))` and later
        // chains them as `if (((A && B)) && (C && D))` etc. Mathematically
        // correct but visually noisy. Detect doubled parens around AND
        // operands and remove the outer pair when it adds no precedence.
        //
        // Pattern: `((<term> && <term>))` → `(<term> && <term>)`.
        // Repeated to a fixed point.
        if (withContext) {
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];
                // Cheap reject: must contain `&&`.
                if (l.find("&&") == std::string::npos) continue;
                bool changed = true;
                int rounds = 0;
                while (changed && rounds++ < 8) {
                    changed = false;
                    // Find `((` (outer + inner open in immediate
                    // succession). Find the matching close of the OUTER
                    // `(`. If the matching close of the INNER `(` is the
                    // char right BEFORE the outer close (i.e. `))`),
                    // the outer pair is redundant — drop it.
                    size_t p = 0;
                    while (p + 1 < l.size()) {
                        size_t pos = l.find("((", p);
                        if (pos == std::string::npos) break;
                        // Find matching close of OUTER `(` at `pos`.
                        int depth = 1;
                        size_t q = pos;
                        while (++q < l.size()) {
                            if (l[q] == '(') depth++;
                            else if (l[q] == ')') {
                                if (--depth == 0) break;
                            }
                        }
                        if (q >= l.size() || depth != 0) { p = pos + 1; continue; }
                        // q points at the outer's `)`.  For `((X))`,
                        // the inner `)` must be at q-1.
                        if (q == 0 || l[q - 1] != ')') { p = pos + 1; continue; }
                        // Confirm the `(` at pos+1 matches the `)` at q-1.
                        int d2 = 1;
                        size_t r = pos + 1;
                        while (++r < q - 1) {
                            if (l[r] == '(') d2++;
                            else if (l[r] == ')') {
                                if (--d2 == 0) break;
                            }
                        }
                        if (r != q - 1 || d2 != 1) { p = pos + 1; continue; }
                        // Safe to drop outer parens: remove `)` at q
                        // then `(` at pos.
                        l.erase(q, 1);
                        l.erase(pos, 1);
                        changed = true;
                        break;
                    }
                }
            }
        }

        // ---- Wrap long `&&` predicates onto multiple lines ----
        //
        // Compound short-circuit conditionals chain into single lines
        // that easily run past 120-200 chars. Break them at top-level
        // `&&` operators: each operand goes on its own line, indented
        // one level deeper than the `if`. Operator goes at the start
        // of the next line (K&R style).
        //
        //   if (A && B && C && D) {            // > threshold
        // becomes
        //   if (A
        //       && B
        //       && C
        //       && D) {
        //
        // Conservative: only fire for lines that exceed `wrapAt` chars
        // AND contain at least one top-level `&&`. Top-level means at
        // paren-depth 1 (inside the if's outermost parens).
        if (withContext) {
            const size_t wrapAt = 100;
            auto trimSv4 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            // ---- Phase 1: structured split at top-level && ----
            // Try to keep paren-balance per line. Works for single-line
            // if-headers that fit a clean top-level pattern.
            for (int wrapRound = 0; wrapRound < 6; wrapRound++) {
            std::vector<std::string> rebuilt;
            std::vector<char>        rebuiltDrop;
            rebuilt.reserve(lines.size());
            rebuiltDrop.reserve(lines.size());
            bool anyWrap = false;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) {
                    rebuilt.push_back(lines[i]);
                    rebuiltDrop.push_back(true);
                    continue;
                }
                const std::string& l = lines[i];
                if (l.size() <= wrapAt) {
                    rebuilt.push_back(l);
                    rebuiltDrop.push_back(false);
                    continue;
                }
                // Must look like `<indent>if (<cond>) {` OR be a wrap
                // continuation `<indent>&& (<cond>...) [{]` from a
                // previous pass — both should wrap further when they're
                // still too wide.
                std::string body = trimSv4(l);
                bool isIf  = (body.rfind("if (", 0) == 0
                              && !body.empty() && body.back() == '{');
                bool isCont = (body.rfind("&& (", 0) == 0);
                if (!isIf && !isCont) {
                    rebuilt.push_back(l);
                    rebuiltDrop.push_back(false);
                    continue;
                }
                // Extract `<cond>` between the outer parens. For `if`
                // the outer `(` sits at body[3]; for `&& (` continuation
                // it sits at body[3] too.
                size_t indent = 0;
                while (indent < l.size() && (l[indent] == ' ' || l[indent] == '\t')) indent++;
                // Both "if (" and "&& (" are 4 chars; the `(` sits at
                // indent+3 in either case.
                size_t openP = indent + 3;   // position of outer `(`
                if (openP >= l.size() || l[openP] != '(') {
                    rebuilt.push_back(l);
                    rebuiltDrop.push_back(false);
                    continue;
                }
                int depth = 1;
                size_t closeP = openP;
                while (++closeP < l.size() && depth > 0) {
                    if (l[closeP] == '(') depth++;
                    else if (l[closeP] == ')') {
                        if (--depth == 0) break;
                    }
                }
                if (closeP >= l.size() || depth != 0) {
                    rebuilt.push_back(l);
                    rebuiltDrop.push_back(false);
                    continue;
                }
                std::string cond = l.substr(openP + 1, closeP - openP - 1);
                // Find top-level `&&` split points (paren depth == 0
                // inside `cond`).
                std::vector<std::pair<size_t, size_t>> parts;  // start, end pairs
                size_t partStart = 0;
                int dd = 0;
                for (size_t k = 0; k + 1 < cond.size(); k++) {
                    char c = cond[k];
                    if (c == '(') dd++;
                    else if (c == ')') dd--;
                    else if (dd == 0 && c == '&' && cond[k + 1] == '&') {
                        parts.push_back({partStart, k});
                        partStart = k + 2;
                        k++;
                    }
                }
                parts.push_back({partStart, cond.size()});
                if (parts.size() < 2) {
                    rebuilt.push_back(l);
                    rebuiltDrop.push_back(false);
                    continue;
                }
                // Trim each part of leading/trailing whitespace.
                auto trim = [](const std::string& s) {
                    size_t a = 0, b = s.size();
                    while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                    while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                    return s.substr(a, b - a);
                };
                std::string lead(indent, ' ');
                std::string cont(indent + 4, ' ');   // continuation indent
                // For `if` headers the first line uses `if (`; for
                // continuation lines we preserve the `&& (` style.
                std::string firstPrefix = isIf ? "if (" : "&& (";
                // First line: `<indent>if (<part0>` or `<indent>&& (<part0>`
                std::string p0 = trim(cond.substr(parts[0].first,
                                                    parts[0].second - parts[0].first));
                rebuilt.push_back(lead + firstPrefix + p0);
                rebuiltDrop.push_back(false);
                // Middle parts: `<cont>&& <partI>`
                for (size_t k = 1; k + 1 < parts.size(); k++) {
                    std::string pk = trim(cond.substr(parts[k].first,
                                                       parts[k].second - parts[k].first));
                    rebuilt.push_back(cont + "&& " + pk);
                    rebuiltDrop.push_back(false);
                }
                // Last part: `<cont>&& <partN>) {`
                std::string pn = trim(cond.substr(parts.back().first,
                                                    parts.back().second - parts.back().first));
                // Re-attach trailing content after the closing `)`. For
                // a standard `if (...) {` it's just ` {`; for `&& (...)`
                // continuation it's `)` followed by whatever the prior
                // pass left there.
                std::string trailing = l.substr(closeP);  // includes `)` onwards
                rebuilt.push_back(cont + "&& " + pn + trailing);
                rebuiltDrop.push_back(false);
                anyWrap = true;
            }
            lines = std::move(rebuilt);
            drop.assign(rebuiltDrop.begin(), rebuiltDrop.end());
            if (!anyWrap) break;
            }
            // ---- Phase 2: aggressive split-on-every-`&&` ----
            // Any line still > wrapAt that has `&& ` gets broken at
            // EVERY `&& ` occurrence regardless of paren depth. Each
            // continuation lands at +4 from the original indent. Parens
            // may be imbalanced per line (e.g. an inner `(` ends up on
            // a different line than its `)`) but the overall string is
            // still valid C — and far more readable than a 200-char
            // line that scrolls off-screen.
            std::vector<std::string> rebuilt2;
            std::vector<char>        rebuiltDrop2;
            rebuilt2.reserve(lines.size());
            rebuiltDrop2.reserve(lines.size());
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) {
                    rebuilt2.push_back(lines[i]);
                    rebuiltDrop2.push_back(true);
                    continue;
                }
                const std::string& l = lines[i];
                if (l.size() <= wrapAt) {
                    rebuilt2.push_back(l);
                    rebuiltDrop2.push_back(false);
                    continue;
                }
                if (l.find(" && ") == std::string::npos) {
                    rebuilt2.push_back(l);
                    rebuiltDrop2.push_back(false);
                    continue;
                }
                // Capture leading indent.
                size_t indent = 0;
                while (indent < l.size() && (l[indent] == ' ' || l[indent] == '\t')) indent++;
                std::string cont(indent + 4, ' ');
                // Walk and split at every ` && ` (with leading space).
                size_t pos = 0;
                bool firstChunk = true;
                while (pos < l.size()) {
                    size_t nx = l.find(" && ", pos);
                    if (nx == std::string::npos) {
                        std::string chunk = l.substr(pos);
                        if (firstChunk) {
                            rebuilt2.push_back(chunk);
                        } else {
                            // Strip leading whitespace from chunk; the
                            // `&&` is its own prefix.
                            size_t s = 0;
                            while (s < chunk.size() && chunk[s] == ' ') s++;
                            rebuilt2.push_back(cont + "&& " + chunk.substr(s));
                        }
                        rebuiltDrop2.push_back(false);
                        break;
                    }
                    if (firstChunk) {
                        rebuilt2.push_back(l.substr(pos, nx - pos));
                        rebuiltDrop2.push_back(false);
                        firstChunk = false;
                    } else {
                        std::string chunk = l.substr(pos, nx - pos);
                        size_t s = 0;
                        while (s < chunk.size() && chunk[s] == ' ') s++;
                        rebuilt2.push_back(cont + "&& " + chunk.substr(s));
                        rebuiltDrop2.push_back(false);
                    }
                    pos = nx + 4;  // skip " && "
                }
            }
            lines = std::move(rebuilt2);
            drop.assign(rebuiltDrop2.begin(), rebuiltDrop2.end());
        }

        // ---- Blank-line collapse ----
        //
        // Many post-passes drop lines, leaving runs of blank/whitespace-
        // only lines that visually punctuate the function with dead air.
        // Collapse any run of 2+ blanks into a single blank.
        if (withContext) {
            bool prevBlank = false;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = lines[i];
                while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) t.erase(0, 1);
                while (!t.empty() && (t.back() == ' ' || t.back() == '\t')) t.pop_back();
                bool isBlank = t.empty();
                if (isBlank && prevBlank) drop[i] = true;
                prevBlank = isBlank;
            }
        }

        // ---- Return-value modeling ----
        //
        // The lifter emits bare `return;` at every RET site. For
        // non-void functions (we know the inferred width via
        // returnWidth) the user wants `return <var>;` showing what's
        // in RAX. Per-web has already renamed RAX writes to pseudo
        // vars by this point, so we work textually:
        //
        //   For each `return;` line:
        //     - Walk backward in scope (until label/case/{/}, return,
        //       or a CALL since calls clobber RAX).
        //     - Find the most recent `<pseudoVar> = <expr>;` line.
        //     - If found, convert to `return <pseudoVar>;`.
        //
        // Conservative — only fires for non-void functions and only
        // when the candidate var is a per-web pseudo (bVar/iVar/lVar/
        // sVarN), to avoid promoting stack locals or arbitrary state
        // into a return value.
        // DEFECT 3: was `withContext` only. The default `func` invocation
        // runs pretty WITHOUT context, so users got bare `return;` at every
        // tail and could not tell an accept-return from a fail-return. That is
        // the exact confusion that made +0x4C1160's `jbe` read as a failure.
        if ((withContext || pretty) && returnWidth > 0) {
            auto trimR = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto leadR = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(0, k);
            };
            auto isPseudo = [](const std::string& s) {
                if (s.size() < 5) return false;
                char p = s[0];
                if (p != 'b' && p != 's' && p != 'i' && p != 'l') return false;
                if (s.substr(1, 3) != "Var") return false;
                for (size_t k = 4; k < s.size(); k++)
                    if (!std::isdigit((unsigned char) s[k])) return false;
                return true;
            };
            // Detect a BARE call-statement line (`sub_X(args);`,
            // `func_name(args);`, `(**ptr)(args);` etc — anything that
            // ends in `);` and has no `=` before the first `(`).
            // Complaint #33: when the immediate prior line is a bare
            // call, the function's return value IS that call's result
            // (because the call sets RAX last); promote the call into
            // the return statement and drop the standalone call line.
            auto isBareCall = [&](const std::string& tj) -> bool {
                if (tj.size() < 4) return false;
                // A C keyword followed by `(` is CONTROL FLOW, not a call.
                // Without this, `if (x >= 0x25) goto loc_X;` passes the
                // "identifier immediately before (" test (the `f` of `if`) and
                // gets promoted into `return if (...) goto ...;`.
                {
                    static const char* kw[] = { "if", "while", "for", "switch",
                                                "return", "else", "do", "goto",
                                                "case", "sizeof" };
                    size_t w = 0;
                    while (w < tj.size()
                           && (std::isalnum((unsigned char) tj[w]) || tj[w] == '_')) w++;
                    std::string head = tj.substr(0, w);
                    for (const char* k : kw) if (head == k) return false;
                }
                // A statement containing a `goto` is never a promotable call.
                if (tj.find("goto ") != std::string::npos) return false;
                // Must end with `;` (possibly + trailing comment).
                size_t semi = tj.rfind(';');
                if (semi == std::string::npos) return false;
                // Find the first `(` — must come BEFORE any `=` to
                // qualify as a bare-call statement.
                size_t openP = tj.find('(');
                if (openP == std::string::npos) return false;
                // Scan for an LHS `=` before `(`.
                for (size_t k = 0; k < openP; k++) {
                    if (tj[k] != '=') continue;
                    char prev = (k > 0) ? tj[k-1] : ' ';
                    char next = (k + 1 < tj.size()) ? tj[k+1] : ' ';
                    if (prev == '!' || prev == '<' || prev == '>'
                        || prev == '+' || prev == '-' || prev == '*'
                        || prev == '/' || prev == '%' || prev == '&'
                        || prev == '|' || prev == '^' || prev == '='
                        || next == '=') continue;
                    return false;     // it's an assignment, not a call
                }
                // The char preceding `(` must look like a function:
                // an identifier (alpha/digit/_) or `)` (call through a
                // ptr like `(*fn)(args)`). If it's `*` or `+` etc., the
                // `(` is a grouping paren in a sub-expression (e.g.
                // `*(u32*)(addr);` is a memory READ statement, not a
                // call) — exclude.
                size_t k2 = openP;
                while (k2 > 0 && (tj[k2-1] == ' ' || tj[k2-1] == '\t')) k2--;
                if (k2 == 0) return false;
                char pre = tj[k2-1];
                bool callShape = (pre >= 'a' && pre <= 'z')
                              || (pre >= 'A' && pre <= 'Z')
                              || (pre >= '0' && pre <= '9')
                              || pre == '_' || pre == ')';
                if (!callShape) return false;
                return true;
            };
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trimR(lines[i]);
                // Match `return;` (also `return;   /* comment */` etc.).
                if (t.rfind("return;", 0) != 0) continue;
                if (t.size() > 7 && t[7] != ' ' && t[7] != '\t'
                    && t[7] != '/') continue;
                if (t.find("/*@R") != std::string::npos) continue;   // resolved from the CFG (DecompFinish)
                // Walk backward in scope. STOPS:
                //  - structural boundary (label/case/do/while/switch/brace)
                //  - a bare CALL (clobbered RAX — but FIRST we try
                //    promoting it into the return statement)
                //  - the first reachable assignment to a pseudo-var (use it)
                std::string candidateVar;
                std::string promoteCall;     // call text to promote
                size_t      promoteIdx = (size_t)-1;
                int linesScanned = 0;
                for (size_t j = i; j > 0; ) {
                    j--;
                    if (drop[j]) continue;
                    std::string tj = trimR(lines[j]);
                    if (tj.empty()) continue;
                    if (++linesScanned > 30) break;
                    if (tj == "}" || tj == "{") break;
                    if (tj.rfind("case ", 0) == 0) break;
                    if (tj.rfind("default:", 0) == 0) break;
                    if (tj.rfind("do {", 0) == 0) break;
                    if (tj.find("} while (") != std::string::npos) break;
                    if (tj.find("switch (") != std::string::npos) break;
                    // Labels are transparent.
                    if (!tj.empty() && tj.back() == ':') continue;
                    // Bare call → promote (highest priority — closest to
                    // RAX-clobber site).
                    if (isBareCall(tj)) {
                        // Strip trailing `;` (and any trailing comment).
                        size_t semi = tj.rfind(';');
                        std::string callText = tj.substr(0, semi);
                        promoteCall = callText;
                        promoteIdx = j;
                        break;
                    }
                    // Pseudo-var assignment — candidate for the
                    // "return <var>;" rewrite.
                    size_t eq = tj.find(" = ");
                    if (eq == std::string::npos) continue;
                    std::string lhs = tj.substr(0, eq);
                    while (!lhs.empty() && (lhs.back() == ' '
                                            || lhs.back() == '\t')) lhs.pop_back();
                    if (!isPseudo(lhs)) continue;
                    candidateVar = lhs;
                    break;
                }
                std::string tail = (t.size() > 7)
                    ? t.substr(7)
                    : std::string();
                if (!promoteCall.empty()) {
                    lines[i] = leadR(lines[i]) + "return " + promoteCall + ";" + tail;
                    drop[promoteIdx] = true;
                } else if (!candidateVar.empty()) {
                    lines[i] = leadR(lines[i]) + "return " + candidateVar + ";" + tail;
                }
            }
        }

        // ---- Orphan pseudo-var header annotation (complaint #30) ----
        //
        // Per-web naming lazily allocates a fresh `iVar`/`bVar`/`lVar`
        // on every read of an unmapped reg (e.g. after a CALL clobbers
        // RAX). When the body then USES that pseudo without ever
        // assigning to it, the reader sees lines like `iVar3 = sVar1;`
        // where neither side was defined. That's confusing.
        //
        // Collect every pseudo-var name used in the body, partition by
        // whether it ever appeared as the LHS of an assignment, and
        // emit a one-line `// orphan: <names>` header at the function
        // open-brace so the reader knows which names are
        // never-written. (Cheaper than synthesizing fake `= ???` defs
        // inline — those would clash with structural passes.)
        if (pretty) {
            auto trimSv30 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto isTokChar = [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z') || c == '_';
            };
            auto looksPseudo = [](const std::string& s) {
                if (s.size() < 5) return false;
                char p = s[0];
                if (p != 'b' && p != 's' && p != 'i' && p != 'l' && p != 'f') return false;
                if (s.substr(1, 3) != "Var") return false;
                for (size_t k = 4; k < s.size(); k++)
                    if (!std::isdigit((unsigned char) s[k])) return false;
                return true;
            };
            std::set<std::string> seen, defined;
            for (size_t li = 0; li < lines.size(); li++) {
                if (drop[li]) continue;
                const std::string& l = lines[li];
                size_t kk = 0;
                while (kk < l.size() && (l[kk] == ' ' || l[kk] == '\t')) kk++;
                if (kk + 1 < l.size() && l[kk] == '/' && l[kk+1] == '/') continue;
                // Find each pseudo-var-shaped token.
                size_t pos = 0;
                while (pos < l.size()) {
                    // Find next alpha char.
                    while (pos < l.size() && !((l[pos]=='b'||l[pos]=='s'||l[pos]=='i'
                                                ||l[pos]=='l'||l[pos]=='f')
                                               && (pos==0||!isTokChar(l[pos-1])))) pos++;
                    if (pos >= l.size()) break;
                    size_t end = pos;
                    while (end < l.size() && isTokChar(l[end])) end++;
                    std::string tok = l.substr(pos, end - pos);
                    if (looksPseudo(tok)) {
                        seen.insert(tok);
                        // Check if it's an LHS write here.
                        size_t r = end;
                        while (r < l.size() && (l[r] == ' ' || l[r] == '\t')) r++;
                        if (r < l.size()) {
                            if (l[r] == '=' && (r+1 >= l.size() || l[r+1] != '=')) {
                                defined.insert(tok);
                            }
                            else if (r + 1 < l.size() && l[r+1] == '='
                                && (l[r] == '+' || l[r] == '-' || l[r] == '*'
                                    || l[r] == '/' || l[r] == '&' || l[r] == '|'
                                    || l[r] == '^')) {
                                // Compound assignment counts as defined-via-self-use
                                // (it reads first then writes — still partially defined).
                                defined.insert(tok);
                            }
                            else if (r + 2 < l.size() && l[r+2] == '='
                                && ((l[r]=='<'&&l[r+1]=='<')||(l[r]=='>'&&l[r+1]=='>'))) {
                                defined.insert(tok);
                            }
                            else if ((l[r]=='+' && r+1<l.size() && l[r+1]=='+')
                                  || (l[r]=='-' && r+1<l.size() && l[r+1]=='-')) {
                                defined.insert(tok);
                            }
                        }
                    }
                    pos = end + 1;
                }
            }
            std::set<std::string> orphanSet;
            for (auto& s : seen) if (!defined.count(s)) orphanSet.insert(s);

            // ---- Call-return capture (audit #3) ----
            // An orphan pseudo-var (read-before-write) whose FIRST use sits
            // immediately after a bare CALL statement is almost always that
            // call's return value (rax -> iVar/lVar/uVar/bVar, xmm0 -> fVar)
            // that the lifter didn't capture. Rewrite the call line to assign
            // into the orphan, turning
            //     sub_X(...);  fVar4 = fVar3;
            // into
            //     fVar3 = sub_X(...);  fVar4 = fVar3;
            // which defines the var and makes the dataflow explicit. Only
            // fires when the orphan does NOT appear on the call line itself
            // (so we never mis-capture a value passed as a call argument).
            {
                auto isCodeLine = [&](size_t i) -> bool {
                    if (drop[i]) return false;
                    std::string t = trimSv30(lines[i]);
                    if (t.empty()) return false;
                    if (t.size() >= 2 && t[0] == '/' && t[1] == '/') return false;
                    return true;
                };
                auto lineHasTok = [&](const std::string& l, const std::string& tok) -> bool {
                    size_t p = l.find(tok);
                    while (p != std::string::npos) {
                        bool lok = (p == 0 || !isTokChar(l[p-1]));
                        bool rok = (p + tok.size() >= l.size() || !isTokChar(l[p + tok.size()]));
                        if (lok && rok) return true;
                        p = l.find(tok, p + 1);
                    }
                    return false;
                };
                // A bare call statement: `callee(...);` (or `(*...)(...)`) with
                // no top-level assignment and no control-flow keyword head.
                auto isBareCall = [&](const std::string& raw) -> bool {
                    std::string t = trimSv30(raw);
                    size_t cpos = t.find("//");
                    if (cpos != std::string::npos) t = trimSv30(t.substr(0, cpos));
                    size_t scpos = t.find(';');
                    if (scpos == std::string::npos) return false;
                    std::string stmt = t.substr(0, scpos);
                    size_t paren = stmt.find('(');
                    if (paren == std::string::npos) return false;
                    std::string head = trimSv30(stmt.substr(0, paren));
                    if (head.empty()) return false;
                    if (head.find('=') != std::string::npos) return false;   // has LHS
                    if (head == "if" || head == "while" || head == "for"
                        || head == "switch" || head == "return" || head == "goto")
                        return false;
                    char c0 = head[0];
                    if (!((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z')
                          || c0 == '_' || c0 == '(')) return false;
                    return true;
                };
                // Iterate a stable snapshot; capture erases from orphanSet.
                std::vector<std::string> cand(orphanSet.begin(), orphanSet.end());
                for (const std::string& o : cand) {
                    int fu = -1;
                    for (size_t i = 0; i < lines.size(); i++) {
                        if (!isCodeLine(i)) continue;
                        if (lineHasTok(lines[i], o)) { fu = (int)i; break; }
                    }
                    if (fu <= 0) continue;
                    int cl = -1;
                    for (int i = fu - 1; i >= 0; i--)
                        if (isCodeLine((size_t)i)) { cl = i; break; }
                    if (cl < 0) continue;
                    if (lineHasTok(lines[cl], o)) continue;   // o is a call arg
                    if (!isBareCall(lines[cl])) continue;
                    std::string raw = lines[cl];
                    size_t ind = 0;
                    while (ind < raw.size() && (raw[ind] == ' ' || raw[ind] == '\t')) ind++;
                    lines[cl] = raw.substr(0, ind) + o + " = " + trimSv30(raw);
                    orphanSet.erase(o);
                }
            }

            std::vector<std::string> orphans(orphanSet.begin(), orphanSet.end());
            if (!orphans.empty()) {
                // User feedback: enumerating 5-15 orphan names in a
                // single comment makes most decompiles harder to read
                // than they help. The reader can already see WHERE each
                // orphan appears in the body — they just need to know
                // why it's there. Emit a tight one-line summary instead
                // of the full enumeration. Below 5 orphans we keep the
                // listing (small enough to be useful); above 5 we just
                // print the count + a hint about origins.
                std::sort(orphans.begin(), orphans.end());
                for (size_t li = 0; li < lines.size(); li++) {
                    if (drop[li]) continue;
                    std::string t = trimSv30(lines[li]);
                    if (t != "{") continue;
                    std::string note;
                    if (orphans.size() <= 5) {
                        note = "    // (uninit-in-scope vars: ";
                        for (size_t k = 0; k < orphans.size(); k++) {
                            if (k) note += ", ";
                            note += orphans[k];
                        }
                        note += " — from caller regs / prior CALL retvals)";
                    } else if (orphans.size() <= 20) {
                        char buf[200];
                        std::snprintf(buf, sizeof(buf),
                            "    // (%zu uninit-in-scope vars — caller regs / prior CALL retvals)",
                            orphans.size());
                        note = buf;
                    }
                    // else: suppress entirely for very large functions (>20 orphans — just noise)
                    if (!note.empty()) {
                        lines.insert(lines.begin() + (li + 1), note);
                        drop.insert(drop.begin() + (li + 1), (char) 0);
                    }
                    break;
                }
            }
        }

        // ---- Bracket-balance fix-up ----
        //
        // The structural passes can emit unmatched braces — both
        // unmatched `{` (no close) and unmatched `}` (stray closes
        // from the multi-suffix accumulator). Sanitize at the end:
        //   1. Scan the line stream tracking depth from `{` and `}`.
        //   2. Drop any `}` that would take depth below 0.
        //   3. After the final non-dropped line, if depth > 0, append
        //      that many `}` lines (each one indent unit less).
        if (withContext) {
            int depth = 0;
            // We only care about the FIRST function-level depth (so the
            // function ends with depth 0). Track the indent of the last
            // useful line so appended closes look natural.
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                const std::string& l = lines[i];
                int lineDelta = 0;
                int lineOpens = 0, lineCloses = 0;
                for (char ch : l) {
                    if (ch == '{') { lineDelta++; lineOpens++; }
                    else if (ch == '}') { lineDelta--; lineCloses++; }
                }
                // If this line would drive depth < 0, AND the line is a
                // BARE `}` (whitespace + `}`), drop the line. (We're
                // not going to surgically remove individual `}` chars
                // from compound lines — only the bare-close case.)
                if (depth + lineDelta < 0) {
                    std::string t = l;
                    while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) t.erase(0, 1);
                    while (!t.empty() && (t.back() == ' ' || t.back() == '\t')) t.pop_back();
                    if (t == "}") {
                        drop[i] = true;
                        // depth unchanged (the close is gone).
                        continue;
                    }
                }
                depth += lineDelta;
            }
            // Append missing closes at the end.
            if (depth > 0) {
                while (depth > 0) {
                    lines.push_back(std::string((depth - 1) * 4, ' ') + "}");
                    drop.push_back(false);
                    depth--;
                }
            }
        }

        // ---- Enum-table annotation ----
        //
        // For each `switch (...) { ... }` block in the output, gather
        // the case values inside. If those case values match a
        // string-table init pattern elsewhere in the binary (a
        // "registrar" — see NativeEnumDetector), annotate each matched
        // case with the symbolic name as a `// "name"` comment.
        //
        // Conservative — only annotates if at least 3 cases match AND
        // the match ratio ≥ 0.6. Unmatched switches (state machines,
        // ad-hoc enums with no registrar) get no annotation.
        //
        // The detector is run lazily once per PE (cached in a function-
        // local static keyed by disk path), so the cost is amortized
        // across many decompile calls against the same binary.
        if (withContext) {
            struct CatalogCache {
                std::string                                pePath;
                std::vector<NativeEnumDetector::EnumTable> tables;
            };
            static std::map<std::string, CatalogCache> s_cache;
            std::vector<NativeEnumDetector::EnumTable>* tablesPtr = nullptr;
            auto it = s_cache.find(diskPath);
            if (it != s_cache.end()) {
                tablesPtr = &it->second.tables;
            } else {
                CatalogCache c;
                c.pePath = diskPath;
                std::string detErr;
                NativeEnumDetector::Scan(diskPath, c.tables, detErr);
                auto ins = s_cache.emplace(diskPath, std::move(c));
                tablesPtr = &ins.first->second.tables;
            }

            auto trimE = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            // Parse `case <int>:` line — returns true and sets `cv` if
            // matched. Accepts trailing whitespace + trailing comment.
            auto parseCase = [&](const std::string& line, int64_t& cv) {
                std::string t = trimE(line);
                if (t.rfind("case ", 0) != 0) return false;
                size_t p = 5;
                while (p < t.size() && t[p] == ' ') p++;
                // Accept decimal, hex, or character-literal forms.
                int base = 10;
                size_t valStart = p;
                if (p + 1 < t.size() && t[p] == '0'
                    && (t[p + 1] == 'x' || t[p + 1] == 'X')) {
                    base = 16; valStart = p + 2; p += 2;
                }
                size_t valEnd = valStart;
                while (valEnd < t.size()
                       && ((base == 10 && std::isdigit((unsigned char) t[valEnd]))
                        || (base == 16
                            && (std::isxdigit((unsigned char) t[valEnd])))))
                    valEnd++;
                if (valEnd == valStart) return false;
                std::string num = t.substr(valStart, valEnd - valStart);
                try { cv = std::stoll(num, nullptr, base); }
                catch (...) { return false; }
                while (valEnd < t.size() && t[valEnd] == ' ') valEnd++;
                if (valEnd >= t.size() || t[valEnd] != ':') return false;
                return true;
            };
            // Walk lines, find `switch (...) {` open lines, collect
            // case values + line indices for EACH switch block in the
            // function. We don't annotate eagerly — instead we gather
            // all switches first, then aggregate their case-sets to
            // pick the best matching table.
            //
            // Rationale: a large dispatcher (fn_180429FC0) often has
            // its single logical switch fragmented into multiple
            // smaller `switch (...) { case ... }` blocks by the
            // structural recovery (binary-search prelude + multiple
            // subtract-chains nested into else-branches). Treating
            // them per-block would fail the spread test individually
            // even though the aggregate case-set spans most of the
            // table. So we pool all in-function switches and run
            // PickBest once over the union.
            struct SwitchBlock {
                std::vector<int64_t> cases;
                std::vector<size_t>  caseLines;
            };
            std::vector<SwitchBlock> blocks;
            std::vector<size_t> openStack;
            std::vector<int>    openDepth;
            int depth = 0;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                const std::string& l = lines[i];
                std::string t = trimE(l);
                bool opensSwitch = (t.rfind("switch (", 0) == 0
                                    && !t.empty() && t.back() == '{');
                if (opensSwitch) {
                    openStack.push_back(blocks.size());
                    openDepth.push_back(depth);
                    blocks.emplace_back();
                    depth++;
                    continue;
                }
                for (char c : t) {
                    if (c == '{') depth++;
                    else if (c == '}') {
                        depth--;
                        if (!openStack.empty()
                            && depth == openDepth.back()) {
                            openStack.pop_back();
                            openDepth.pop_back();
                        }
                    }
                }
                if (!openStack.empty()) {
                    int64_t cv = 0;
                    if (parseCase(l, cv)) {
                        blocks[openStack.back()].cases.push_back(cv);
                        blocks[openStack.back()].caseLines.push_back(i);
                    }
                }
            }
            if (!blocks.empty()) {
                // Aggregate case-set across all switches in this fn.
                std::vector<int64_t> aggregate;
                for (auto& b : blocks) {
                    for (auto cv : b.cases) aggregate.push_back(cv);
                }
                const auto* tbl = NativeEnumDetector::PickBest(
                    *tablesPtr, aggregate);
                if (tbl) {
                    for (auto& b : blocks) {
                        for (size_t k = 0; k < b.caseLines.size(); k++) {
                            const auto* nm =
                                NativeEnumDetector::LookupSlot(
                                    *tbl, b.cases[k]);
                            if (!nm) continue;
                            std::string& cl = lines[b.caseLines[k]];
                            size_t cm = cl.find("  // '");
                            if (cm != std::string::npos
                                && cm + 7 < cl.size()
                                && cl[cm + 7] == '\'') {
                                cl = cl.substr(0, cm);
                            }
                            cl += "  // \"" + *nm + "\"";
                        }
                    }
                }
            }

            // ---- Immediate-literal enum annotation (complaint #18) ----
            // Beyond switches, code constantly compares against / assigns
            // codec sub-indexes (cmd 0x23 sub-fields, etc.). For any
            // detected enum table, annotate lines containing
            // `field_8 == 0x<N>` or `... == <N>` where N is a known slot
            // index. Conservative: only fires on `== 0xNN` / `== NN` to
            // avoid noise on bitfield masks. Skips comments + already-
            // annotated lines.
            if (tablesPtr && !tablesPtr->empty()) {
                // Per-table (slot → name) so we can disambiguate when
                // multiple tables share an index (cmd dispatcher slot 17
                // ≠ codec sub-table slot 17). Each table is tagged with a
                // short label derived from its first entry — e.g. the
                // msg-dispatcher first entry is "ping" so we label its
                // namespace `msg.*`, the codec/state tables get a label
                // from their first entry too.
                struct TblInfo {
                    std::string nsTag;                       // e.g. "msg"
                    std::map<int64_t, std::string> idxToName;
                };
                std::vector<TblInfo> infos;
                for (auto& t : *tablesPtr) {
                    TblInfo ti;
                    if (!t.entries.empty()) {
                        // Use first slot's name's leading word as ns tag.
                        const std::string& first = t.entries.front().name;
                        size_t dash = first.find('-');
                        ti.nsTag = (dash == std::string::npos) ? first
                                                               : first.substr(0, dash);
                    }
                    for (auto& e : t.entries) ti.idxToName[(int64_t) e.slot] = e.name;
                    infos.push_back(std::move(ti));
                }
                auto wordEnd = [](const std::string& s, size_t pos) {
                    if (pos >= s.size()) return true;
                    char c = s[pos];
                    return c == ')' || c == ' ' || c == ';'
                        || c == ',' || c == '\t' || c == '\0';
                };
                for (size_t li = 0; li < lines.size(); li++) {
                    if (drop[li]) continue;
                    std::string& l = lines[li];
                    if (l.empty()) continue;
                    if (l.find("//") == 0) continue;
                    if (l.find("  // \"") != std::string::npos) continue;
                    if (l.find("/* [") != std::string::npos) continue;  // already annotated
                    // Only annotate on case labels or switch-variable
                    // comparisons — NOT arbitrary `== 0xN` on any line
                    // (those are often game-mode checks, flag tests, etc.)
                    {
                        std::string trimmed = l;
                        size_t ws = 0;
                        while (ws < trimmed.size() && (trimmed[ws] == ' ' || trimmed[ws] == '\t')) ws++;
                        trimmed = trimmed.substr(ws);
                        bool isCaseLine = (trimmed.find("case ") == 0);
                        bool isSwitchCmp = (l.find("field_8 ==") != std::string::npos)
                                        || (l.find("field_8 !=") != std::string::npos);
                        if (!isCaseLine && !isSwitchCmp) continue;
                    }
                    // Try every slot index 0..255; the first table whose
                    // index has a known name wins. If multiple tables
                    // would match the SAME idx, we emit `ns1.name | ns2.name`
                    // so the reader can pick the right one for context.
                    for (int64_t idx = 0; idx <= 0xFF; idx++) {
                        char needHi[16], needLo[16];
                        std::snprintf(needHi, sizeof(needHi), "== 0x%llX",
                                      (unsigned long long) idx);
                        std::snprintf(needLo, sizeof(needLo), "== 0x%llx",
                                      (unsigned long long) idx);
                        auto findHit = [&](const std::string& nd) -> size_t {
                            size_t p = 0;
                            while ((p = l.find(nd, p)) != std::string::npos) {
                                if (wordEnd(l, p + nd.size())) return p;
                                p += nd.size();
                            }
                            return std::string::npos;
                        };
                        bool hit = (findHit(needHi) != std::string::npos)
                                || (findHit(needLo) != std::string::npos);
                        if (!hit) continue;
                        // Collect candidates from all tables.
                        std::vector<std::string> cands;
                        for (auto& ti : infos) {
                            auto it = ti.idxToName.find(idx);
                            if (it == ti.idxToName.end()) continue;
                            std::string label;
                            if (!ti.nsTag.empty()) label = ti.nsTag + ".";
                            label += it->second;
                            cands.push_back(label);
                        }
                        if (cands.empty()) continue;
                        std::string note = "  /* [" + std::to_string(idx) + "] ";
                        for (size_t k = 0; k < cands.size(); k++) {
                            if (k) note += " | ";
                            note += cands[k];
                        }
                        note += " */";
                        if (l.find(note) == std::string::npos) l += note;
                        break;
                    }
                }
            }
        }

        // ---- Manual enum substitution (#218) ----
        //
        // Project-defined `enums=` triples take precedence over hex
        // immediates in `case 0xN:` labels and `== 0xN` / `!= 0xN`
        // comparisons. When the value has exactly ONE candidate enum
        // entry, we substitute the hex with `<enumName>_<symbol>`
        // (a flat C-style name; we don't emit `enumName::symbol` since
        // the type system isn't tracked yet). When multiple enums share
        // the value, we leave the hex and append a `/* enum candidates:
        // ... */` comment so the user can pick the right one manually.
        {
            auto enums = SnapshotProjectEnums();
            if (!enums.empty()) {
                auto subst = [&](std::string& l, size_t hexStart,
                                  size_t hexEnd, uint64_t v) {
                    auto range = enums.equal_range(v);
                    int count = 0;
                    for (auto it = range.first; it != range.second; ++it) count++;
                    if (count == 0) return;
                    if (count == 1) {
                        const auto& e = range.first->second;
                        std::string sym = e.enumName + "_" + e.symbol;
                        l.replace(hexStart, hexEnd - hexStart, sym);
                    } else {
                        std::string note = "  /* enum candidates: ";
                        bool first = true;
                        for (auto it = range.first; it != range.second; ++it) {
                            if (!first) note += ", ";
                            first = false;
                            note += it->second.enumName + "::" + it->second.symbol;
                        }
                        note += " */";
                        if (l.find(note) == std::string::npos) l += note;
                    }
                };
                for (size_t li = 0; li < lines.size(); li++) {
                    if (drop[li]) continue;
                    std::string& l = lines[li];
                    if (l.empty()) continue;
                    // Pattern 1: `case 0xN:`. Find any `case ` followed
                    // by hex literal, substitute the hex.
                    size_t pos = 0;
                    while ((pos = l.find("case ", pos)) != std::string::npos) {
                        size_t hs = pos + 5;
                        while (hs < l.size() && l[hs] == ' ') hs++;
                        if (hs + 2 < l.size() && l[hs] == '0'
                            && (l[hs+1] == 'x' || l[hs+1] == 'X')) {
                            size_t he = hs + 2;
                            while (he < l.size()
                                   && std::isxdigit((unsigned char) l[he])) he++;
                            if (he > hs + 2) {
                                uint64_t v = std::strtoull(
                                    l.substr(hs + 2, he - hs - 2).c_str(),
                                    nullptr, 16);
                                subst(l, hs, he, v);
                            }
                        }
                        pos = hs + 2;
                    }
                    // Pattern 2: `<op> 0xN` where <op> is == / != / < /
                    // > / <= / >=. Only when the hex isn't part of a
                    // larger expression (preceded by space, followed by
                    // a non-hex char). Limit to comparison contexts to
                    // avoid clobbering size constants in `*(u32*)(p+0x20)`.
                    static const char* kCmpOps[] = { "==", "!=", "<=", ">=" };
                    for (auto* op : kCmpOps) {
                        size_t opos = 0;
                        while ((opos = l.find(op, opos)) != std::string::npos) {
                            size_t hs = opos + std::strlen(op);
                            while (hs < l.size() && l[hs] == ' ') hs++;
                            if (hs + 2 < l.size() && l[hs] == '0'
                                && (l[hs+1] == 'x' || l[hs+1] == 'X')) {
                                size_t he = hs + 2;
                                while (he < l.size()
                                       && std::isxdigit((unsigned char) l[he])) he++;
                                if (he > hs + 2) {
                                    uint64_t v = std::strtoull(
                                        l.substr(hs + 2, he - hs - 2).c_str(),
                                        nullptr, 16);
                                    subst(l, hs, he, v);
                                }
                            }
                            opos += std::strlen(op);
                        }
                    }
                }
            }
        }

        // ---- Switch-local goto→break rewrite ----
        //
        // Inside a `switch (...) { ... }` block, the case bodies often
        // end with `goto bb_X;` where bb_X is the common merge point
        // (post-switch). Ghidra renders these as `break;`. We do the
        // same by:
        //   1. Walking the line stream tracking switch nesting (open/close
        //      via "switch (" and matching "}").
        //   2. For each switch block, count `goto bb_X;` occurrences per
        //      target inside the block.
        //   3. The MOST-FREQUENT target is the post-switch merge — rewrite
        //      every `goto <that>;` (and `if (cond) goto <that>;`)
        //      within the block to `break;`.
        if (withContext) {
            // Find switch block ranges (open line + close line indices).
            struct SwitchBlock { size_t open; size_t close; };
            std::vector<SwitchBlock> blocks;
            std::vector<size_t> stack;
            int braceDepth = 0;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                const std::string& l = lines[i];
                // Count `switch (` opens.
                size_t pp = 0;
                while ((pp = l.find("switch (", pp)) != std::string::npos) {
                    stack.push_back(i);
                    pp += 8;
                }
                // Count `}` closes (only count "pure } lines" + lines
                // ending in "}" to avoid over-matching).
                std::string t = l;
                while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) t.erase(0, 1);
                while (!t.empty() && (t.back()  == ' ' || t.back()  == '\t')) t.pop_back();
                if (t == "}" && !stack.empty()) {
                    SwitchBlock sb{ stack.back(), i };
                    stack.pop_back();
                    blocks.push_back(sb);
                }
            }
            // For each block, find most-frequent goto target.
            for (auto& sb : blocks) {
                std::map<std::string, int> counts;
                for (size_t i = sb.open + 1; i < sb.close; i++) {
                    if (drop[i]) continue;
                    const std::string& l = lines[i];
                    size_t gp = l.find("goto bb_");
                    if (gp == std::string::npos) gp = l.find("goto loc_");
                    if (gp == std::string::npos) continue;
                    size_t es = l.find(';', gp);
                    if (es == std::string::npos) continue;
                    std::string tgt = l.substr(gp + 5, es - (gp + 5));
                    while (!tgt.empty() && (tgt.back() == ' ' || tgt.back() == '\t')) tgt.pop_back();
                    counts[tgt]++;
                }
                std::string best;
                int bestN = 0;
                for (auto& [k, n] : counts) {
                    if (n > bestN) { bestN = n; best = k; }
                }
                if (best.empty() || bestN < 2) continue;
                // SAFETY: only rewrite to `break;` if the target label
                // has NO body content of its own. bb_X is a true
                // post-switch merge when `bb_X:` is followed immediately
                // by another label / EOF / function close. If bb_X has
                // real code (assignments, calls, etc.), the goto is
                // dispatching to a specific case body that the compiler
                // hoisted out — rewriting to `break;` would LOSE that
                // body.
                auto trimX = [](const std::string& s) {
                    size_t a = 0, b = s.size();
                    while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                    while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                    return s.substr(a, b - a);
                };
                bool targetHasBody = false;
                for (size_t i = 0; i < lines.size(); i++) {
                    if (drop[i]) continue;
                    if (trimX(lines[i]) != best + ":") continue;
                    // Found label. Check next non-blank line.
                    for (size_t k = i + 1; k < lines.size(); k++) {
                        if (drop[k]) continue;
                        std::string t = trimX(lines[k]);
                        if (t.empty()) continue;
                        // Another label / case / close / blank → empty body.
                        if (!t.empty() && t.back() == ':') break;
                        if (t == "}" || t.rfind("case ", 0) == 0
                            || t.rfind("default:", 0) == 0) break;
                        // Any real code → has body.
                        targetHasBody = true;
                        break;
                    }
                    break;
                }
                if (targetHasBody) continue;
                std::string needle = "goto " + best + ";";
                for (size_t i = sb.open + 1; i < sb.close; i++) {
                    if (drop[i]) continue;
                    std::string& l = lines[i];
                    size_t p = 0;
                    while ((p = l.find(needle, p)) != std::string::npos) {
                        l.replace(p, needle.size(), "break;");
                        p += 6;
                    }
                }
            }
        }

        // ---- Goto-to-return/break rewrite ----
        //
        // Any `goto bb_X;` (or `if (cond) goto bb_X;`) where bb_X is a
        // return-only target (its instructions are all hidden epilog
        // cleanup followed by RET) should render as `return;` /
        // `if (cond) return;` instead. Inside a switch we use `break;`
        // instead so we don't return early from the surrounding fn.
        //
        // We track switch nesting by counting `switch (` opens and `}`
        // closes per line during the walk.
        if (withContext) {
            // Build label → address map (reverse of labelOf).
            std::map<std::string, uint64_t> labelToAddr;
            for (auto& [a, n] : labelOf) labelToAddr[n] = a;
            // "Return-only" target: walking forward from `va`, we hit
            // RET without crossing any CALL or jump (cond or uncond).
            // Skips hidden insns (prolog/epilog cleanup) AND
            // straight-line moves like `mov rax, X` (return-value setup)
            // and stack restores.
            std::map<uint64_t, bool> retCache;
            std::function<bool(uint64_t, int)> isReturnOnly;
            isReturnOnly = [&](uint64_t va, int depth) -> bool {
                if (depth > 4) return false;        // cycle guard
                auto cIt = retCache.find(va);
                if (cIt != retCache.end()) return cIt->second;
                bool r = false;
                auto j = insnAt.find(va);
                int budget = 24;
                while (j != insnAt.end() && budget-- > 0) {
                    cs_insn* in = j->second;
                    unsigned id = in->id;
                    if (id == X86_INS_RET || id == X86_INS_RETF
                        || id == X86_INS_RETFQ) { r = true; break; }
                    bool isCall, isJump, isCond, isTerm;
                    IsControlFlow(*in, isCall, isJump, isCond, isTerm);
                    // Unconditional JMP → recurse into its target.
                    if (isJump && !isCond) {
                        const cs_x86& xx = in->detail->x86;
                        if (xx.op_count >= 1
                            && xx.operands[0].type == X86_OP_IMM) {
                            uint64_t tgt = (uint64_t) xx.operands[0].imm;
                            r = isReturnOnly(tgt, depth + 1);
                        }
                        break;
                    }
                    if (isCall || isCond || isTerm) break;
                    ++j;
                }
                retCache[va] = r;
                return r;
            };
            int switchDepth = 0;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];
                // Update switch nesting first (before we transform).
                {
                    size_t p = 0;
                    while ((p = l.find("switch (", p)) != std::string::npos) {
                        switchDepth++;
                        p += 8;
                    }
                    // Closing braces — match `}` at start of line / shape.
                    // To avoid over-counting, only count lines that are
                    // purely "}" (possibly indented).
                    std::string t = l;
                    while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) t.erase(0, 1);
                    while (!t.empty() && (t.back()  == ' ' || t.back()  == '\t')) t.pop_back();
                    if (t == "}" && switchDepth > 0) switchDepth--;
                }
                // Look for a `goto bb_<N>;` substring.
                size_t gp = l.find("goto bb_");
                if (gp == std::string::npos) gp = l.find("goto loc_");
                if (gp == std::string::npos) continue;
                size_t endSemi = l.find(';', gp);
                if (endSemi == std::string::npos) continue;
                std::string label = l.substr(gp + 5, endSemi - (gp + 5));
                // Trim trailing spaces from label.
                while (!label.empty() && (label.back() == ' ' || label.back() == '\t')) label.pop_back();
                // Resolve label to address.
                uint64_t addr = 0;
                auto laIt = labelToAddr.find(label);
                if (laIt != labelToAddr.end()) addr = laIt->second;
                else if (label.find("loc_") == 0) {
                    // Parse the hex.
                    addr = std::strtoull(label.c_str() + 4, nullptr, 16);
                }
                if (addr == 0 || !isReturnOnly(addr, 0)) continue;
                // Rewrite. Inside a switch → break, else → return.
                std::string repl = (switchDepth > 0) ? "break;" : "return;";
                l.replace(gp, (endSemi + 1) - gp, repl);
            }
        }

        // ---- Inline `case K: goto bb_X;` bodies (Ghidra parity) ----
        //
        // After the prelude-fold pass we get lines like
        //   case 0x1F: goto bb_98;
        //   case 0x15: goto bb_48;
        // which lose all the case's semantic content. Ghidra inlines
        // the body under the case (since the binary-search prelude
        // folded into the switch, bb_98 has no other reachable
        // predecessor by construction). Walk every `case K: goto bb_X;`
        // line, find the `bb_X:` label, copy the body lines that follow
        // up to the next label / block-close / terminator, re-indent
        // to match the case, splice in. Drop the goto. Don't touch the
        // source bb_X: site — other paths may still target it.
        //
        // MUST run AFTER the goto-to-return rewrite above — otherwise
        // body lines like `if (...) goto bb_211;` (where bb_211 is the
        // function epilog) haven't been collapsed to `if (...) return;`,
        // and the body-ends-in-terminator gate fails.
        if (withContext) {
            auto trimSv9 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto leadingWs9 = [](const std::string& s) {
                size_t k = 0;
                while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
                return s.substr(0, k);
            };
            bool changed = true;
            int rounds = 0;
            while (changed && rounds++ < 8) {
                changed = false;
                // Build label → line index lookup.
                std::map<std::string, size_t> labelLine;
                for (size_t i = 0; i < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string t = trimSv9(lines[i]);
                    if (t.size() < 2 || t.back() != ':') continue;
                    if (t.rfind("bb_", 0) != 0 && t.rfind("loc_", 0) != 0
                        && t.rfind("LAB_", 0) != 0) continue;
                    std::string lbl = t.substr(0, t.size() - 1);
                    labelLine[lbl] = i;
                }
                for (size_t i = 0; i < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string t = trimSv9(lines[i]);
                    if (t.rfind("case ", 0) != 0) continue;
                    size_t colon = t.find(':');
                    if (colon == std::string::npos) continue;
                    size_t gp = t.find("goto ", colon);
                    if (gp == std::string::npos) continue;
                    size_t bbS = gp + 5;
                    size_t bbE = t.find(';', bbS);
                    if (bbE == std::string::npos) continue;
                    std::string lbl = trimSv9(t.substr(bbS, bbE - bbS));
                    auto li = labelLine.find(lbl);
                    if (li == labelLine.end()) continue;
                    size_t labelIdx = li->second;
                    if (labelIdx <= i) continue;
                    // Walk forward from the label collecting body lines.
                    std::vector<std::string> bodyLines;
                    size_t srcDepthBase = leadingWs9(lines[labelIdx]).size();
                    for (size_t j = labelIdx + 1; j < lines.size(); j++) {
                        if (drop[j]) continue;
                        std::string ts = trimSv9(lines[j]);
                        if (ts.empty()) { bodyLines.push_back(""); continue; }
                        if (ts.rfind("case ", 0) == 0
                            || ts.rfind("default:", 0) == 0) break;
                        if (ts.size() > 1 && ts.back() == ':'
                            && (ts.rfind("bb_", 0) == 0
                                || ts.rfind("loc_", 0) == 0
                                || ts.rfind("LAB_", 0) == 0)) break;
                        size_t ls = leadingWs9(lines[j]).size();
                        if (!ts.empty() && ts[0] == '}'
                            && ls < srcDepthBase) break;
                        bodyLines.push_back(lines[j]);
                        if (ts == "return;" || ts.rfind("return ", 0) == 0
                            || ts == "break;" || ts == "continue;"
                            || (ts.rfind("goto ", 0) == 0 && ts.back() == ';'))
                            break;
                    }
                    if (bodyLines.empty()) continue;
                    // End-in-terminator gate.
                    std::string last;
                    for (auto it = bodyLines.rbegin(); it != bodyLines.rend(); ++it) {
                        std::string lt = trimSv9(*it);
                        if (!lt.empty()) { last = lt; break; }
                    }
                    bool terminates =
                        last == "return;" || last.rfind("return ", 0) == 0
                     || last == "break;"  || last == "continue;"
                     || (last.rfind("goto ", 0) == 0
                         && !last.empty() && last.back() == ';');
                    if (!terminates) continue;
                    // Re-indent body to case-indent + 4.
                    std::string caseIndent = leadingWs9(lines[i]);
                    std::string bodyIndent = caseIndent + "    ";
                    size_t srcBase = std::string::npos;
                    for (auto& bl : bodyLines) {
                        std::string ts = trimSv9(bl);
                        if (ts.empty()) continue;
                        srcBase = leadingWs9(bl).size();
                        break;
                    }
                    if (srcBase == std::string::npos) continue;
                    std::vector<std::string> reindented;
                    for (auto& bl : bodyLines) {
                        std::string ts = trimSv9(bl);
                        if (ts.empty()) { reindented.push_back(""); continue; }
                        size_t ind = leadingWs9(bl).size();
                        if (ind < srcBase) ind = srcBase;
                        reindented.push_back(bodyIndent
                            + std::string(ind - srcBase, ' ')
                            + ts);
                    }
                    // Replace `case K: goto bb_X;` with `case K:`
                    // + reindented body.
                    std::string newCase = caseIndent
                        + t.substr(0, colon + 1);
                    // Carry over any trailing comment after the goto's
                    // `;` (e.g. `// "player-refuse"`).
                    if (bbE + 1 < t.size()) {
                        std::string tail = t.substr(bbE + 1);
                        size_t k = 0;
                        while (k < tail.size() && (tail[k] == ' ' || tail[k] == '\t')) k++;
                        if (k + 1 < tail.size() && tail[k] == '/' && tail[k+1] == '/') {
                            newCase += "  " + tail.substr(k);
                        }
                    }
                    std::vector<std::string> nl;
                    std::vector<char>        nd;
                    nl.reserve(lines.size() + reindented.size());
                    nd.reserve(lines.size() + reindented.size());
                    for (size_t kk = 0; kk < lines.size(); kk++) {
                        if (kk == i) {
                            nl.push_back(newCase);
                            nd.push_back(false);
                            for (auto& s : reindented) {
                                nl.push_back(s);
                                nd.push_back(false);
                            }
                        } else {
                            nl.push_back(lines[kk]);
                            nd.push_back(drop[kk]);
                        }
                    }
                    lines = std::move(nl);
                    drop.assign(nd.begin(), nd.end());
                    changed = true;
                    break;
                }
            }
        }

        // ---- Stack-arg rename: local_<HEX> → p<N> for Win64 arg5+ slots ----
        //
        // Win64 args 5+ arrive on the stack at [callsite_rsp + 0x28 +
        // (N-5)*8]; inside the callee that becomes [rsp + frame_size +
        // 0x28 + (N-5)*8]. The FormatMemOp pass renders these as
        // `local_<HEX>`. Rename to `p<N>` so they read as parameters
        // (Ghidra does this; without it, stack args look like locals).
        //
        // Also rewrites bare `local_<HEX>` writes (which the lifter
        // emits when a memory store has only a base+disp with no
        // index) — those are dead-spill-init writes the caller wrote
        // its args to, and showing them as `p<N> = <expr>;` is
        // misleading. Drop the line if it's a self-write
        // (`p5 = something_from_p5_path`) or replace `local_<HEX>` on
        // both sides.
        if (pretty && !stackArgName.empty()) {
            // Build a list of (local_<HEX>, p<N>) pairs.
            std::vector<std::pair<std::string, std::string>> renames;
            for (auto& kv : stackArgName) {
                char b[32];
                std::snprintf(b, sizeof(b), "local_%llX",
                              (unsigned long long) kv.first);
                renames.push_back({ b, kv.second });
            }
            auto isTokChar = [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z') || c == '_';
            };
            // Complaint #29: pre-scan to find each rename key's first
            // textual occurrence. If FIRST occurrence is a WRITE (LHS
            // of `=`/`+=`/etc.) the slot was written-before-read by
            // the function body — it's a local, not a param-arrival.
            // Skip the rename so it stays `local_<HEX>` rather than
            // becoming a misleading `p<N> = ...;`.
            //
            // Same logic as the arg_<HEX> reclassifier (complaint #24);
            // factored here because stack-arg slots above the home area
            // can also be reused as locals when the function allocates
            // a deep frame.
            {
                std::set<std::string> drops;
                for (auto& r : renames) {
                    for (size_t li = 0; li < lines.size(); li++) {
                        if (drop[li]) continue;
                        const std::string& l = lines[li];
                        // Skip comment lines.
                        size_t kk = 0;
                        while (kk < l.size() && (l[kk] == ' ' || l[kk] == '\t')) kk++;
                        if (kk + 1 < l.size() && l[kk] == '/' && l[kk+1] == '/') continue;
                        size_t at = l.find(r.first);
                        if (at == std::string::npos) continue;
                        bool leftOk = (at == 0) || !isTokChar(l[at - 1]);
                        size_t end = at + r.first.size();
                        bool rightOk = (end >= l.size()) || !isTokChar(l[end]);
                        if (!leftOk || !rightOk) continue;
                        // First occurrence of this key — check if it's
                        // on the LHS of an assignment.
                        size_t p = end;
                        while (p < l.size() && (l[p] == ' ' || l[p] == '\t')) p++;
                        bool isWrite = false;
                        if (p < l.size()) {
                            if (l[p] == '=' && (p + 1 >= l.size() || l[p+1] != '=')) {
                                isWrite = true;
                            }
                            else if (p + 1 < l.size() && l[p+1] == '=') {
                                char c = l[p];
                                if (c == '+' || c == '-' || c == '*'
                                    || c == '/' || c == '%' || c == '&'
                                    || c == '|' || c == '^') isWrite = true;
                            }
                            else if (p + 2 < l.size() && l[p+2] == '='
                                     && ((l[p] == '<' && l[p+1] == '<')
                                      || (l[p] == '>' && l[p+1] == '>'))) {
                                isWrite = true;
                            }
                            else if (l[p] == '+' && p + 1 < l.size() && l[p+1] == '+') isWrite = true;
                            else if (l[p] == '-' && p + 1 < l.size() && l[p+1] == '-') isWrite = true;
                        }
                        if (isWrite) drops.insert(r.first);
                        break;     // first occurrence decides — stop scanning
                    }
                }
                if (!drops.empty()) {
                    std::vector<std::pair<std::string, std::string>> kept;
                    for (auto& r : renames)
                        if (!drops.count(r.first)) kept.push_back(r);
                    renames.swap(kept);
                    // Also mark the slot as NOT-a-param in the
                    // signature so the emitted `pN` isn't a phantom.
                    // (We only built stackArgName; updating the
                    // signature line textually here.)
                    std::set<std::string> droppedNames;
                    for (auto& d : drops) {
                        // Map local_<HEX> back to p<N> via stackArgName.
                        for (auto& kv : stackArgName) {
                            char b[32];
                            std::snprintf(b, sizeof(b), "local_%llX",
                                          (unsigned long long) kv.first);
                            if (b == d) {
                                droppedNames.insert(kv.second);
                                break;
                            }
                        }
                    }
                    // Strip `p<N> /* stack +0x... */, ` or `, p<N> /* ... */`
                    // tokens from the function signature line.
                    if (!droppedNames.empty() && !lines.empty()) {
                        // Find the signature line: starts with the
                        // return type ending in `(...` — easiest is
                        // line index 0 (we emit it first).
                        for (size_t li = 0; li < lines.size() && li < 6; li++) {
                            std::string& l = lines[li];
                            if (l.find("fn_") == std::string::npos
                                || l.find('(') == std::string::npos) continue;
                            for (auto& nm : droppedNames) {
                                // Try `, <nm> /* stack ... */` first.
                                std::string needle = ", " + nm + " /* stack ";
                                size_t at = l.find(needle);
                                if (at != std::string::npos) {
                                    size_t close = l.find("*/", at);
                                    if (close != std::string::npos) {
                                        l.erase(at, (close + 2) - at);
                                        continue;
                                    }
                                }
                                needle = nm + " /* stack ";
                                at = l.find(needle);
                                if (at != std::string::npos) {
                                    size_t close = l.find("*/", at);
                                    if (close != std::string::npos) {
                                        size_t e = close + 2;
                                        // Eat trailing `, ` if present.
                                        if (e < l.size() && l[e] == ',') e++;
                                        if (e < l.size() && l[e] == ' ') e++;
                                        l.erase(at, e - at);
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }
            for (size_t li = 0; li < lines.size(); li++) {
                if (drop[li]) continue;
                std::string& l = lines[li];
                std::string out;
                out.reserve(l.size() + 16);
                size_t pos = 0;
                while (pos < l.size()) {
                    // Find earliest match among any rename key.
                    size_t bestAt = std::string::npos;
                    size_t bestLen = 0;
                    const std::string* bestRepl = nullptr;
                    for (auto& r : renames) {
                        size_t at = l.find(r.first, pos);
                        if (at == std::string::npos) continue;
                        if (at < bestAt) {
                            bestAt = at;
                            bestLen = r.first.size();
                            bestRepl = &r.second;
                        }
                    }
                    if (bestAt == std::string::npos) {
                        out.append(l, pos, std::string::npos);
                        break;
                    }
                    // Token boundary check.
                    bool leftOk = (bestAt == 0) || !isTokChar(l[bestAt - 1]);
                    bool rightOk = (bestAt + bestLen >= l.size())
                                || !isTokChar(l[bestAt + bestLen]);
                    if (!leftOk || !rightOk) {
                        out.append(l, pos, bestAt + bestLen - pos);
                        pos = bestAt + bestLen;
                        continue;
                    }
                    out.append(l, pos, bestAt - pos);
                    out += *bestRepl;
                    pos = bestAt + bestLen;
                }
                l = std::move(out);
            }
        }

        // ---- Stack-alias mem-ref → local_<HEX> (complaint #32) ----
        //
        // When the prolog captures `MOV reg, RSP` or `LEA reg, [RSP+N]`,
        // the per-web naming renames `reg` to some `lVarN` pseudo. The
        // prolog-hide pass then drops the SETUP line from visible
        // output, but later body code still uses `lVarN` as a base for
        // negative-offset writes:
        //   *(u128*)(lVar1 - 0x68) = fVar3;
        // That reads as a struct-field write instead of the local-spill
        // it really is. Rewrite to `local_<HEX>`.
        //
        // Approach: scan EVERY line (including dropped ones — the lifted
        // text is still present, just suppressed from final output) for
        // alias-setup patterns:
        //   `<pseudo> = rsp;`              alias offset = 0
        //   `<pseudo> = (rsp + 0x<X>);`    alias offset = +X
        //   `<pseudo> = (rsp - 0x<X>);`    alias offset = -X
        // Then for each `*(uN*)(<pseudo> +/- 0x<Y>)` mem-ref, compute
        // the entry-rsp-relative offset and emit `local_<HEX>`.
        if (pretty) {
            auto trimSv32 = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            // Map pseudo-name → entry-rsp-offset (0, +N, or -N).
            std::map<std::string, int64_t> aliasOffset;
            for (size_t li = 0; li < lines.size(); li++) {
                std::string t = trimSv32(lines[li]);
                if (t.empty()) continue;
                // Strip trailing comment / `;`.
                size_t cmt = t.find("//");
                if (cmt != std::string::npos) t = trimSv32(t.substr(0, cmt));
                if (!t.empty() && t.back() == ';') t.pop_back();
                t = trimSv32(t);
                // Need `<pseudo> = <rhs>`.
                size_t eq = t.find(" = ");
                if (eq == std::string::npos) continue;
                std::string lhs = trimSv32(t.substr(0, eq));
                std::string rhs = trimSv32(t.substr(eq + 3));
                // Pseudo name shape: bVar/sVar/iVar/lVar/fVar/p<N> +
                // digits, OR rbp (the explicit frame-pointer reg name
                // we never rewrite at per-web for unwrittenness).
                bool looksPseudo = false;
                if (lhs.size() >= 4
                    && (lhs[0] == 'b' || lhs[0] == 's' || lhs[0] == 'i'
                     || lhs[0] == 'l' || lhs[0] == 'f')
                    && lhs.substr(1, 3) == "Var") {
                    looksPseudo = true;
                    for (size_t k = 4; k < lhs.size(); k++)
                        if (!std::isdigit((unsigned char) lhs[k])) {
                            looksPseudo = false; break;
                        }
                }
                if (!looksPseudo) continue;
                int64_t off = INT64_MIN;
                if (rhs == "rsp") off = 0;
                else if (rhs.size() > 6
                         && rhs.substr(0, 5) == "(rsp "
                         && rhs.back() == ')') {
                    char sign = rhs[5];
                    if (sign != '+' && sign != '-') continue;
                    // skip "(rsp + " or "(rsp - "
                    size_t numAt = 7;
                    while (numAt < rhs.size() && (rhs[numAt] == ' ')) numAt++;
                    if (numAt + 2 >= rhs.size()) continue;
                    if (rhs[numAt] != '0' || (rhs[numAt+1] != 'x'
                                              && rhs[numAt+1] != 'X')) continue;
                    uint64_t v = 0;
                    size_t k = numAt + 2;
                    bool any = false;
                    while (k < rhs.size() - 1) {
                        char c = rhs[k];
                        if (c >= '0' && c <= '9') v = v*16 + (c - '0');
                        else if (c >= 'a' && c <= 'f') v = v*16 + 10 + (c - 'a');
                        else if (c >= 'A' && c <= 'F') v = v*16 + 10 + (c - 'A');
                        else break;
                        k++;
                        any = true;
                    }
                    if (!any) continue;
                    off = (sign == '+') ? (int64_t) v : -(int64_t) v;
                }
                if (off == INT64_MIN) continue;
                // First-seen wins (alias is set up once; later writes
                // to the same pseudo are different webs).
                if (!aliasOffset.count(lhs)) {
                    aliasOffset[lhs] = off;
                    // Keep the setup line visible — `lVar1 = rsp;` is
                    // informative ("lVar1 is the stack frame base").
                    // Dropping it triggered downstream dead-store
                    // elimination of unrelated lines.
                }
            }
            // Also register raw `rsp` as a base (offset 0) — per-web's
            // copy-prop sometimes inlines rsp directly where the alias
            // pseudo would have appeared, producing `*(uN*)(rsp - 0xX)`
            // expressions that should fold the same way.
            aliasOffset["rsp"] = 0;
            // The prolog-hide pass drops `mov reg, rsp` alias setups,
            // so per-web lazy-allocates an orphan `lVarN` on the first
            // READ of the alias reg. Detect orphan lVarN (only) names
            // whose ENTIRE usage pattern in the function is `*(uN*)
            // (<orphan> +/- 0x<Y>)` — i.e. used only as a mem-ref
            // base. Those are almost certainly entry-rsp aliases and
            // should be treated as stack bases (offset 0).
            {
                // Collect all `lVarN` tokens used in any mem-ref base
                // position AND check whether they ever appear outside
                // that position. lVarN-only-as-base → register alias.
                std::map<std::string, int> usesAsBase;     // count
                std::map<std::string, int> usesOther;      // count
                auto isTokC = [](char c) {
                    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
                        || (c >= 'A' && c <= 'Z') || c == '_';
                };
                auto looksLVar = [](const std::string& s) {
                    if (s.size() < 5 || s[0] != 'l') return false;
                    if (s.substr(1, 3) != "Var") return false;
                    for (size_t k = 4; k < s.size(); k++)
                        if (!std::isdigit((unsigned char) s[k])) return false;
                    return true;
                };
                for (size_t li = 0; li < lines.size(); li++) {
                    if (drop[li]) continue;
                    const std::string& l = lines[li];
                    // Skip comment lines.
                    size_t kk = 0;
                    while (kk < l.size() && (l[kk] == ' ' || l[kk] == '\t')) kk++;
                    if (kk + 1 < l.size() && l[kk] == '/' && l[kk+1] == '/') continue;
                    // First, mark all lVarN found in mem-ref bases.
                    size_t pos = 0;
                    std::set<size_t> baseStarts;
                    while (pos < l.size()) {
                        size_t at = l.find("*(u", pos);
                        if (at == std::string::npos) break;
                        size_t typeEnd = at + 3;
                        while (typeEnd < l.size() && std::isdigit((unsigned char) l[typeEnd])) typeEnd++;
                        if (typeEnd + 3 >= l.size()
                            || l[typeEnd] != '*' || l[typeEnd+1] != ')'
                            || l[typeEnd+2] != '(') { pos = at + 1; continue; }
                        size_t inner = typeEnd + 3;
                        int depth = 1; size_t close = std::string::npos;
                        for (size_t k2 = inner; k2 < l.size(); k2++) {
                            if (l[k2] == '(') depth++;
                            else if (l[k2] == ')') { depth--; if (depth == 0) { close = k2; break; } }
                        }
                        if (close == std::string::npos) { pos = at + 1; continue; }
                        // Find first lVarN-shaped token in [inner, close).
                        size_t p2 = inner;
                        while (p2 < close) {
                            if (l[p2] == 'l' && (p2 == 0 || !isTokC(l[p2-1]))) {
                                size_t e = p2;
                                while (e < close && isTokC(l[e])) e++;
                                std::string tok = l.substr(p2, e - p2);
                                if (looksLVar(tok)) {
                                    usesAsBase[tok]++;
                                    baseStarts.insert(p2);
                                    break;
                                }
                            }
                            p2++;
                        }
                        pos = close + 1;
                    }
                    // Now count all lVarN tokens in the line. Any
                    // outside `baseStarts` is a non-base use.
                    pos = 0;
                    while (pos < l.size()) {
                        if (l[pos] != 'l' || (pos > 0 && isTokC(l[pos-1]))) { pos++; continue; }
                        size_t e = pos;
                        while (e < l.size() && isTokC(l[e])) e++;
                        std::string tok = l.substr(pos, e - pos);
                        if (looksLVar(tok)) {
                            if (!baseStarts.count(pos)) usesOther[tok]++;
                        }
                        pos = e + 1;
                    }
                }
                for (auto& kv : usesAsBase) {
                    // Heuristic: an orphan lVar used as a mem-ref base
                    // at least once is overwhelmingly a stack alias
                    // (entry-rsp captured by an early `mov reg, rsp`
                    // that the prolog-hide pass dropped). Tolerate
                    // additional non-base uses (e.g. `lVar2 = (lVar1
                    // - 0x88)` derives lVar2 from the same base).
                    // False-positive risk is bounded: a non-rsp
                    // pointer base in MSVC output rarely uses
                    // negative offsets in the 0x10..0x200 range.
                    (void) usesOther;
                    if (!aliasOffset.count(kv.first))
                        aliasOffset[kv.first] = 0;
                }
            }
            if (!aliasOffset.empty()) {
                // Rewrite each visible line.
                for (size_t li = 0; li < lines.size(); li++) {
                    if (drop[li]) continue;
                    std::string& l = lines[li];
                    // Iterate over `*(uN*)(<pseudo> +/- 0x<Y>)` occurrences.
                    std::string out;
                    out.reserve(l.size() + 8);
                    size_t pos = 0;
                    while (pos < l.size()) {
                        size_t at = l.find("*(u", pos);
                        if (at == std::string::npos) {
                            out.append(l, pos, std::string::npos);
                            break;
                        }
                        // Match `*(u<digits>*)(<rest>)`.
                        size_t typeEnd = at + 3;
                        while (typeEnd < l.size()
                               && std::isdigit((unsigned char) l[typeEnd])) typeEnd++;
                        if (typeEnd + 3 >= l.size()
                            || l[typeEnd] != '*' || l[typeEnd+1] != ')'
                            || l[typeEnd+2] != '(') {
                            out.push_back(l[at]); pos = at + 1; continue;
                        }
                        size_t inner = typeEnd + 3;
                        // Find matching `)`.
                        int depth = 1;
                        size_t close = std::string::npos;
                        for (size_t kk = inner; kk < l.size(); kk++) {
                            if (l[kk] == '(') depth++;
                            else if (l[kk] == ')') {
                                depth--;
                                if (depth == 0) { close = kk; break; }
                            }
                        }
                        if (close == std::string::npos) {
                            out.push_back(l[at]); pos = at + 1; continue;
                        }
                        std::string inside = l.substr(inner, close - inner);
                        // Match `<pseudo>` alone OR `<pseudo> + 0xN` / `<pseudo> - 0xN`.
                        // (No spaces around `+`/`-` may also occur.)
                        std::string trimmed = trimSv32(inside);
                        std::string pseudo;
                        int64_t   offY = 0;
                        bool      matched = false;
                        // Try pure pseudo.
                        if (aliasOffset.count(trimmed)) {
                            pseudo = trimmed; offY = 0; matched = true;
                        } else {
                            // Find " + " or " - " at top level.
                            int    dp = 0;
                            size_t opPos = std::string::npos;
                            char   opCh = 0;
                            for (size_t kk = 0; kk < trimmed.size(); kk++) {
                                if (trimmed[kk] == '(') dp++;
                                else if (trimmed[kk] == ')') dp--;
                                else if (dp == 0 && kk + 2 < trimmed.size()
                                         && trimmed[kk] == ' '
                                         && (trimmed[kk+1] == '+' || trimmed[kk+1] == '-')
                                         && trimmed[kk+2] == ' ') {
                                    opPos = kk + 1; opCh = trimmed[kk+1]; break;
                                }
                            }
                            if (opPos != std::string::npos) {
                                std::string left = trimSv32(trimmed.substr(0, opPos));
                                std::string right = trimSv32(trimmed.substr(opPos + 2));
                                if (aliasOffset.count(left)
                                    && right.size() > 2 && right[0] == '0'
                                    && (right[1] == 'x' || right[1] == 'X')) {
                                    uint64_t v = 0;
                                    bool any = false;
                                    for (size_t k = 2; k < right.size(); k++) {
                                        char c = right[k];
                                        if (c >= '0' && c <= '9') v = v*16 + (c - '0');
                                        else if (c >= 'a' && c <= 'f') v = v*16 + 10 + (c - 'a');
                                        else if (c >= 'A' && c <= 'F') v = v*16 + 10 + (c - 'A');
                                        else { any = false; break; }
                                        any = true;
                                    }
                                    if (any) {
                                        pseudo = left;
                                        offY = (opCh == '+') ? (int64_t) v : -(int64_t) v;
                                        matched = true;
                                    }
                                }
                            }
                        }
                        // Only rewrite NEGATIVE offsets — locals live
                        // below entry-rsp. Positive offsets through an
                        // orphan lVar are usually vtable slots / struct
                        // fields and rewriting them as `local_<N>` is
                        // a false positive. The literal `rsp` itself
                        // is treated more leniently (negative offsets
                        // from current rsp ARE locals in a no-frame
                        // function).
                        int64_t base = matched ? aliasOffset[pseudo] : 0;
                        int64_t total = matched ? (base + offY) : 0;
                        bool acceptPositive = (pseudo == "rsp" && offY >= 0
                                               && offY < 0x28);
                        if (matched && (total < 0 || acceptPositive
                                        || (pseudo == "rsp" && offY < 0))) {
                            char buf[40];
                            uint64_t mag = (total < 0) ? (uint64_t)(-total) : (uint64_t) total;
                            std::snprintf(buf, sizeof(buf), "local_%llX",
                                           (unsigned long long) mag);
                            // Flush the prefix [pos..at) BEFORE the
                            // substitution — otherwise we'd silently
                            // eat leading text like `iVar7 = `.
                            out.append(l, pos, at - pos);
                            out += buf;
                            pos = close + 1;
                        } else {
                            // No match — flush prefix THROUGH this `*`
                            // and advance one char.
                            out.append(l, pos, at + 1 - pos);
                            pos = at + 1;
                        }
                    }
                    l = std::move(out);
                }
            }
        }

        // ---- arg_ → local_ reclassifier (complaint #24) ----
        //
        // FormatMemOp emits `arg_<disp>` for any `[rbp+disp]` with disp
        // >= 0x10 because the Win64 home-slots live at [rbp+0x10..+0x28]
        // and arg5+ comes in at [rbp+0x30..]. That heuristic is too
        // generous for functions that use rbp as a true frame pointer
        // with deep positive offsets — `arg_1D1` is really a local
        // computed in the function body.
        //
        // Fix: scan the rendered output once; for each `arg_<X>` token,
        // check whether its FIRST textual occurrence is on the LHS of
        // an assignment / compound-op. If so, it was written-before-read
        // and should be `local_<X>`. Rename ALL occurrences.
        if (pretty) {
            // Collect first-occurrence kind per arg-id.
            // kind: 0=unknown, 1=read-first (keep arg_), 2=write-first
            // (rename to local_).
            std::map<std::string, int> firstKind;
            auto isTokChar = [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z') || c == '_';
            };
            for (size_t li = 0; li < lines.size(); li++) {
                if (drop[li]) continue;
                const std::string& l = lines[li];
                // Skip comment lines.
                size_t k = 0;
                while (k < l.size() && (l[k] == ' ' || l[k] == '\t')) k++;
                if (k + 1 < l.size() && l[k] == '/' && l[k+1] == '/') continue;
                // Find each `arg_<HEX>` token in textual order.
                size_t pos = 0;
                while ((pos = l.find("arg_", pos)) != std::string::npos) {
                    // Boundary: must be at the start of a token.
                    if (pos > 0 && isTokChar(l[pos-1])) { pos += 4; continue; }
                    size_t end = pos + 4;
                    while (end < l.size() && isTokChar(l[end])) end++;
                    if (end == pos + 4) { pos = end; continue; }
                    std::string tok = l.substr(pos, end - pos);
                    // Skip if already seen.
                    if (firstKind.count(tok)) { pos = end; continue; }
                    // Determine if this occurrence is a write (LHS of `=`,
                    // `+=`, `-=`, etc.). Look right of `end` past
                    // whitespace and check for an assignment-op.
                    size_t r = end;
                    while (r < l.size() && (l[r] == ' ' || l[r] == '\t')) r++;
                    bool isWrite = false;
                    if (r < l.size()) {
                        if (l[r] == '=' && (r + 1 >= l.size() || l[r+1] != '=')) {
                            // bare `=` and not `==`
                            isWrite = true;
                        }
                        else if (r + 1 < l.size() && l[r+1] == '=') {
                            char c = l[r];
                            if (c == '+' || c == '-' || c == '*'
                                || c == '/' || c == '%' || c == '&'
                                || c == '|' || c == '^') {
                                isWrite = true;
                            }
                        }
                        else if (r + 2 < l.size() && l[r+2] == '='
                                 && ((l[r] == '<' && l[r+1] == '<')
                                  || (l[r] == '>' && l[r+1] == '>'))) {
                            isWrite = true;     // <<=, >>=
                        }
                        else if (l[r] == '+' && r + 1 < l.size() && l[r+1] == '+') {
                            isWrite = true;     // ++
                        }
                        else if (l[r] == '-' && r + 1 < l.size() && l[r+1] == '-') {
                            isWrite = true;     // --
                        }
                    }
                    firstKind[tok] = isWrite ? 2 : 1;
                    pos = end;
                }
            }
            // Build a rename map for tokens classified as write-first.
            std::map<std::string, std::string> rename;
            for (auto& kv : firstKind) {
                if (kv.second != 2) continue;
                std::string newName = "local_" + kv.first.substr(4);
                rename[kv.first] = newName;
            }
            // Apply renames token-bounded.
            if (!rename.empty()) {
                for (size_t li = 0; li < lines.size(); li++) {
                    if (drop[li]) continue;
                    std::string& l = lines[li];
                    std::string out;
                    out.reserve(l.size() + 16);
                    size_t pos = 0;
                    while (pos < l.size()) {
                        // Find next `arg_`.
                        size_t at = l.find("arg_", pos);
                        if (at == std::string::npos) { out.append(l, pos, std::string::npos); break; }
                        if (at > 0 && isTokChar(l[at-1])) {
                            out.append(l, pos, at - pos + 4);
                            pos = at + 4;
                            continue;
                        }
                        size_t end = at + 4;
                        while (end < l.size() && isTokChar(l[end])) end++;
                        if (end == at + 4) {
                            out.append(l, pos, end - pos);
                            pos = end;
                            continue;
                        }
                        std::string tok = l.substr(at, end - at);
                        auto rit = rename.find(tok);
                        out.append(l, pos, at - pos);
                        if (rit != rename.end()) out += rit->second;
                        else out += tok;
                        pos = end;
                    }
                    l = std::move(out);
                }
            }
        }

        // ---- Cosmetic: rewrite `(unsigned) <rhs>` predicate suffix ----
        //
        // JBE/JAE/JB/JA Jcc lifters tag their predicate with `(unsigned)`
        // to convey the comparison's signedness — produces output like
        // `if (X <= (unsigned) 0x3)` which reads as a C cast on the
        // literal (it isn't — literals are already implicitly typed).
        //
        // Rewrite to the C-idiomatic form `(unsigned)<lhs> <op> <rhs>`
        // so the cast applies to the variable instead, e.g.
        // `if ((unsigned)X <= 0x3)`. Bounded scan over each line, skips
        // comments / strings.
        if (pretty) {
            for (size_t li = 0; li < lines.size(); li++) {
                if (drop[li]) continue;
                std::string& l = lines[li];
                size_t pos = 0;
                while ((pos = l.find("(unsigned)", pos)) != std::string::npos) {
                    // Skip if not in code (inside // comment).
                    size_t cmt = l.find("//");
                    if (cmt != std::string::npos && cmt < pos) break;
                    // Skip if NOT immediately preceded by an op (we need
                    // pattern `<op> (unsigned) <rhs>` to rewrite to
                    // `(unsigned)<lhs> <op> <rhs>`). Walk back past
                    // whitespace to find an op.
                    size_t back = pos;
                    while (back > 0 && (l[back-1] == ' ' || l[back-1] == '\t')) back--;
                    if (back == 0) { pos += 10; continue; }
                    // Determine op length and start: 1 or 2 chars.
                    size_t opEnd = back;
                    int    opLen = 0;
                    if (back >= 2
                        && (l[back-2] == '<' || l[back-2] == '>' || l[back-2] == '!' || l[back-2] == '=')
                        && l[back-1] == '=') {
                        opLen = 2;
                    } else if (back >= 1
                               && (l[back-1] == '<' || l[back-1] == '>')) {
                        opLen = 1;
                    } else {
                        pos += 10;
                        continue;
                    }
                    size_t opStart = opEnd - opLen;
                    // Walk further back to find LHS start. We want the
                    // most recent `(`, `,`, `=`, `;`, `&&`, `||`, or
                    // line start.
                    size_t lhsEnd = opStart;
                    while (lhsEnd > 0 && (l[lhsEnd-1] == ' ' || l[lhsEnd-1] == '\t')) lhsEnd--;
                    size_t lhsStart = 0;
                    int depth = 0;
                    for (size_t k = lhsEnd; k > 0; k--) {
                        char c = l[k-1];
                        if (c == ')') depth++;
                        else if (c == '(') {
                            if (depth == 0) { lhsStart = k; break; }
                            depth--;
                        }
                        else if (depth == 0
                                 && (c == ',' || c == ';' || c == '=')) {
                            lhsStart = k;
                            break;
                        }
                        else if (depth == 0 && k >= 2
                                 && ((l[k-2] == '&' && l[k-1] == '&')
                                  || (l[k-2] == '|' && l[k-1] == '|'))) {
                            lhsStart = k;
                            break;
                        }
                    }
                    // Trim leading whitespace of LHS.
                    while (lhsStart < lhsEnd && (l[lhsStart] == ' ' || l[lhsStart] == '\t')) lhsStart++;
                    if (lhsEnd <= lhsStart) { pos += 10; continue; }
                    // Build replacement: "(unsigned)<lhs> <op>".
                    std::string lhs = l.substr(lhsStart, lhsEnd - lhsStart);
                    std::string op  = l.substr(opStart, opLen);
                    // RHS section starts at pos+10 (length of "(unsigned)").
                    size_t rhsStart = pos + 10;
                    while (rhsStart < l.size() && (l[rhsStart] == ' ' || l[rhsStart] == '\t')) rhsStart++;
                    // Find end of RHS section: up to `)`, `;`, `,`, `&&`,
                    // `||`, or end-of-line / comment.
                    // For our replacement we don't need to bound rhs;
                    // we only stitch text together.
                    std::string newSeg = "(unsigned)" + lhs + " " + op + " ";
                    l.replace(lhsStart, rhsStart - lhsStart, newSeg);
                    pos = lhsStart + newSeg.size();
                }
            }
        }

        // ---- Drop dead code after `return;` / `goto` ----
        //
        // After a `return;` or unconditional `goto X;` statement, any
        // subsequent lines INSIDE the same block (until the next `}`,
        // case label, `bb_X:` label, or `default:`) are unreachable and
        // confuse the reader. Drop them.
        //
        // Conservative: only fires when the return/goto is the ONLY
        // statement on its line and the trailing lines are pure code
        // (not labels, not braces). Preserves comments and blank lines.
        if (pretty) {
            auto trimR = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            auto isTerminator = [&](const std::string& l) {
                std::string t = trimR(l);
                if (t == "return;" || t.rfind("return ", 0) == 0
                    || t.rfind("goto ", 0) == 0
                    || t == "break;" || t == "continue;") return true;
                return false;
            };
            auto isBlockBoundary = [&](const std::string& l) {
                std::string t = trimR(l);
                if (t.empty()) return false;
                if (t == "}" || t == "{" || t == "} else {" || t == "} else") return true;
                if (t.rfind("case ", 0) == 0) return true;
                if (t.rfind("default:", 0) == 0) return true;
                // bb_X:  or  loc_X:  label
                if (t.size() > 1 && t.back() == ':'
                    && (t.rfind("bb_", 0) == 0 || t.rfind("loc_", 0) == 0
                        || t.rfind("LAB_", 0) == 0)) return true;
                // `} while (...)` closes a do-block — not a code start.
                if (t.rfind("} while", 0) == 0) return true;
                return false;
            };
            for (size_t li = 0; li < lines.size(); li++) {
                if (drop[li]) continue;
                if (!isTerminator(lines[li])) continue;
                // Collect candidate lines to drop until we hit a block
                // boundary OR a line that would unbalance braces. Stage
                // first, then commit only if all candidates are
                // brace-free (zero `{` and zero `}`) — dropping a brace
                // would orphan its partner and corrupt structure.
                std::vector<size_t> candidates;
                bool safe = true;
                for (size_t j = li + 1; j < lines.size(); j++) {
                    if (drop[j]) continue;
                    if (isBlockBoundary(lines[j])) break;
                    std::string t = trimR(lines[j]);
                    if (t.empty()) continue;
                    if (t.size() >= 2 && t[0] == '/' && t[1] == '/') continue;
                    // Refuse if the line contains any brace (preserves
                    // structural balance for surrounding if/do/while/
                    // for/switch blocks the dead body may sit inside).
                    if (t.find('{') != std::string::npos
                        || t.find('}') != std::string::npos) {
                        safe = false; break;
                    }
                    candidates.push_back(j);
                }
                if (safe) {
                    for (size_t j : candidates) drop[j] = true;
                }
            }
        }

        // ---- Constant folding (complaint #23) ----
        //
        // Lifted text often carries arithmetic between two literals that
        // the lifter never collapsed: `*(u32*)(0x10 - 0xC)` should read
        // `*(u32*)0x4`; `iVar7 += (0x10 - 0xF);` should read
        // `iVar7 += 0x1;`. The folder finds `(<lit> <op> <lit>)` or bare
        // `<lit> <op> <lit>` sub-expressions and evaluates in place.
        //
        // Conservative: only fires when BOTH operands parse as integer
        // literals (decimal or 0x-prefixed hex, optional unary minus),
        // and the operator is one of + - * / & | ^ << >>. Output uses
        // hex when either input was hex, decimal otherwise. We loop the
        // pass until no more rewrites — handles nested expressions like
        // `(0x10 - 0xC - 0x1)` in two passes.
        if (pretty) {
            auto parseLit = [](const std::string& s, size_t pos, size_t end,
                                uint64_t& val, bool& isHex, bool& neg) -> bool {
                while (pos < end && (s[pos] == ' ' || s[pos] == '\t')) pos++;
                if (pos >= end) return false;
                neg = false;
                if (s[pos] == '-') { neg = true; pos++; }
                else if (s[pos] == '+') { pos++; }
                while (pos < end && (s[pos] == ' ' || s[pos] == '\t')) pos++;
                if (pos >= end) return false;
                isHex = false;
                uint64_t v = 0;
                bool any = false;
                if (pos + 1 < end && s[pos] == '0'
                    && (s[pos+1] == 'x' || s[pos+1] == 'X')) {
                    pos += 2;
                    isHex = true;
                    while (pos < end) {
                        char c = s[pos];
                        if (c >= '0' && c <= '9') v = v*16 + (c - '0');
                        else if (c >= 'a' && c <= 'f') v = v*16 + 10 + (c - 'a');
                        else if (c >= 'A' && c <= 'F') v = v*16 + 10 + (c - 'A');
                        else break;
                        pos++;
                        any = true;
                    }
                } else if (s[pos] >= '0' && s[pos] <= '9') {
                    while (pos < end && s[pos] >= '0' && s[pos] <= '9') {
                        v = v*10 + (s[pos] - '0');
                        pos++;
                        any = true;
                    }
                } else {
                    return false;
                }
                if (!any) return false;
                while (pos < end && (s[pos] == ' ' || s[pos] == '\t')) pos++;
                // Must consume to end (we got the whole literal substring).
                if (pos != end) return false;
                val = v;
                return true;
            };
            auto fmtLit = [](uint64_t v, bool isHex, bool wantNeg) {
                std::string out;
                if (wantNeg) out += "-";
                if (isHex) {
                    char buf[32];
                    std::snprintf(buf, sizeof(buf), "0x%llX",
                                  (unsigned long long) v);
                    out += buf;
                } else {
                    char buf[32];
                    std::snprintf(buf, sizeof(buf), "%llu",
                                  (unsigned long long) v);
                    out += buf;
                }
                return out;
            };
            // Find a balanced "(..)" starting at openPos. Returns close pos
            // or npos if unmatched / contains stop chars (string, comment).
            auto findClose = [](const std::string& s, size_t openPos) {
                int d = 1;
                for (size_t i = openPos + 1; i < s.size(); i++) {
                    char c = s[i];
                    if (c == '"' || c == '\'') return std::string::npos;
                    if (c == '/' && i + 1 < s.size()
                        && (s[i+1] == '/' || s[i+1] == '*')) {
                        return std::string::npos;
                    }
                    if (c == '(') d++;
                    else if (c == ')') {
                        d--;
                        if (d == 0) return i;
                    }
                }
                return std::string::npos;
            };
            auto isIdentChar = [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z') || c == '_';
            };
            // Try to fold the contents of `s[lo..hi)` if it is exactly
            // `<lit> <op> <lit>`. Returns the folded text or empty
            // string on no-fold.
            auto tryFold = [&](const std::string& s, size_t lo, size_t hi)
                    -> std::string {
                // Find a top-level binary operator. We scan from position
                // 1 (skip a possible unary sign) and look for + - * / & |
                // ^ << >>. We don't fold modulo or compares.
                while (lo < hi && (s[lo] == ' ' || s[lo] == '\t')) lo++;
                while (hi > lo && (s[hi-1] == ' ' || s[hi-1] == '\t')) hi--;
                if (lo >= hi) return "";
                // Skip a leading sign so we don't confuse it for the op.
                size_t scanFrom = lo;
                if (s[scanFrom] == '+' || s[scanFrom] == '-') scanFrom++;
                size_t opPos = std::string::npos;
                int opLen = 1;
                char opC = 0;
                for (size_t i = scanFrom; i < hi; i++) {
                    char c = s[i];
                    if (c == ' ' || c == '\t') continue;
                    // Two-char operators first.
                    if (c == '<' && i + 1 < hi && s[i+1] == '<') {
                        opPos = i; opLen = 2; opC = 'L'; break;
                    }
                    if (c == '>' && i + 1 < hi && s[i+1] == '>') {
                        opPos = i; opLen = 2; opC = 'R'; break;
                    }
                    // Single-char ops. Skip '-'/'+' if preceded only by
                    // whitespace (it's a sign on the right operand).
                    if (c == '+' || c == '-' || c == '*' || c == '/'
                        || c == '&' || c == '|' || c == '^') {
                        // Detect address-of vs. multiply / bitwise-and:
                        // require previous non-ws to be a digit/letter/
                        // close-paren. Else it's a unary marker.
                        size_t pk = i;
                        while (pk > lo && (s[pk-1] == ' ' || s[pk-1] == '\t')) pk--;
                        if (pk == lo) continue;
                        char prev = s[pk-1];
                        if (!(isIdentChar(prev) || prev == ')')) continue;
                        // Don't fold &&, ||
                        if (c == '&' && i + 1 < hi && s[i+1] == '&') continue;
                        if (c == '|' && i + 1 < hi && s[i+1] == '|') continue;
                        opPos = i; opLen = 1; opC = c; break;
                    }
                }
                if (opPos == std::string::npos) return "";
                uint64_t lv = 0, rv = 0;
                bool lHex = false, rHex = false, lNeg = false, rNeg = false;
                if (!parseLit(s, lo, opPos, lv, lHex, lNeg)) return "";
                if (!parseLit(s, opPos + opLen, hi, rv, rHex, rNeg)) return "";
                int64_t a = (int64_t) (lNeg ? (uint64_t)(-(int64_t)lv) : lv);
                int64_t b = (int64_t) (rNeg ? (uint64_t)(-(int64_t)rv) : rv);
                int64_t r = 0;
                switch (opC) {
                    case '+': r = a + b; break;
                    case '-': r = a - b; break;
                    case '*': r = a * b; break;
                    case '/': if (b == 0) return ""; r = a / b; break;
                    case '&': r = a & b; break;
                    case '|': r = a | b; break;
                    case '^': r = a ^ b; break;
                    case 'L': if (b < 0 || b > 63) return ""; r = a << b; break;
                    case 'R': if (b < 0 || b > 63) return ""; r = a >> b; break;
                    default:  return "";
                }
                bool outHex = lHex || rHex;
                bool wantNeg = (r < 0);
                uint64_t outV = wantNeg ? (uint64_t)(-r) : (uint64_t) r;
                return fmtLit(outV, outHex, wantNeg);
            };
            // Apply over every line. Repeat until stable.
            for (int iter = 0; iter < 6; iter++) {
                bool changed = false;
                for (size_t li = 0; li < lines.size(); li++) {
                    if (drop[li]) continue;
                    std::string& l = lines[li];
                    // Strip everything past `//` to avoid touching comments.
                    size_t scanEnd = l.size();
                    {
                        size_t cmt = std::string::npos;
                        bool inStr = false;
                        for (size_t k = 0; k + 1 < l.size(); k++) {
                            char c = l[k];
                            if (c == '"') { inStr = !inStr; continue; }
                            if (inStr) continue;
                            if (c == '/' && (l[k+1] == '/' || l[k+1] == '*')) {
                                cmt = k; break;
                            }
                        }
                        if (cmt != std::string::npos) scanEnd = cmt;
                    }
                    // Walk `(`s and try to fold each balanced sub-expr.
                    bool inStr2 = false;
                    for (size_t k = 0; k < scanEnd; k++) {
                        char c = l[k];
                        if (c == '"') { inStr2 = !inStr2; continue; }
                        if (inStr2) continue;
                        if (c != '(') continue;
                        size_t cl = findClose(l, k);
                        if (cl == std::string::npos || cl >= scanEnd) continue;
                        std::string folded = tryFold(l, k + 1, cl);
                        if (folded.empty()) continue;
                        // Decide whether to keep the wrapping parens.
                        // If the immediately-preceding token suggests a
                        // type-cast (`u32*)`, `u64*)`, etc.) or a sizeof,
                        // we must keep them so the cast still parses.
                        // Otherwise strip the parens since the value is
                        // a single literal.
                        bool keepParens = false;
                        size_t pk = k;
                        while (pk > 0 && (l[pk-1] == ' ' || l[pk-1] == '\t')) pk--;
                        if (pk > 0 && l[pk-1] == ')') keepParens = false;
                        // Replace `(...)`. Strip the wrapping parens —
                        // adjacent operators (like `*(u32*)0x4` after
                        // dropping `(...)` becomes `*(u32*)0x4`).
                        std::string repl = folded;
                        if (keepParens) repl = std::string("(") + folded + ")";
                        l.replace(k, (cl + 1) - k, repl);
                        scanEnd = (scanEnd >= (cl + 1 - k))
                                ? scanEnd - (cl + 1 - k) + repl.size()
                                : repl.size();
                        // After substitution the new content is a single
                        // literal — skip past it.
                        k += repl.size();
                        if (k > 0) k--;     // for-loop bump
                        changed = true;
                    }
                }
                if (!changed) break;
            }
        }

        // ---- Dead code after return (Fix #2) ----
        //
        // After emitting `return;` or `return <expr>;`, any subsequent
        // line that is NOT a goto target (no `bb_N:`/`loc_N:` label) is
        // unreachable. Prefix such lines with `// unreachable: ` so the
        // reader knows they're dead.
        if (withContext) {
            auto trimDC = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            // Collect all goto-target label names so we know which lines
            // are reachable jump destinations.
            std::set<std::string> gotoTargets;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                const std::string& l = lines[i];
                size_t pos = 0;
                while ((pos = l.find("goto ", pos)) != std::string::npos) {
                    size_t s = pos + 5;
                    size_t e = s;
                    while (e < l.size()
                           && (std::isalnum((unsigned char)l[e]) || l[e] == '_'))
                        e++;
                    if (e > s) gotoTargets.insert(l.substr(s, e - s));
                    pos = e;
                }
            }
            bool afterReturn = false;
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trimDC(lines[i]);
                if (t.empty()) continue;
                // Check if this line is a goto-target label or a
                // switch-case jump-table target. Labels prefixed with
                // loc_/bb_/LAB_ always represent reachable code (they
                // wouldn't exist unless the lifter found an incoming
                // edge). Explicit goto targets and these generated
                // labels both reset the unreachable flag.
                if (t.back() == ':') {
                    std::string lbl = t.substr(0, t.size() - 1);
                    // Also handle `loc_XXX:   // +0x...` form.
                    size_t sp = lbl.find(' ');
                    if (sp != std::string::npos) lbl = lbl.substr(0, sp);
                    if (gotoTargets.count(lbl)
                        || lbl.rfind("loc_", 0) == 0
                        || lbl.rfind("bb_", 0) == 0
                        || lbl.rfind("LAB_", 0) == 0) {
                        afterReturn = false;
                        continue;
                    }
                }
                // Check for closing braces / structural lines — they
                // are always reachable (they close a live scope).
                if (t == "}" || t == "} else {" || t == "} else"
                    || t.rfind("} while", 0) == 0
                    || t.rfind("case ", 0) == 0
                    || t == "default:") {
                    afterReturn = false;
                    continue;
                }
                if (afterReturn) {
                    // Mark as unreachable.
                    size_t ws = 0;
                    while (ws < lines[i].size()
                           && (lines[i][ws] == ' ' || lines[i][ws] == '\t'))
                        ws++;
                    lines[i] = lines[i].substr(0, ws)
                               + "// unreachable: " + t;
                }
                // Detect return lines.
                if (t == "return;" || (t.rfind("return ", 0) == 0 && t.back() == ';')) {
                    afterReturn = true;
                } else {
                    afterReturn = false;
                }
            }
        }

        // ---- AND-zero / OR-zero cleanup (Fix #3) ----
        //
        // `<var> &= 0x0` or `<var> &= 0` → `<var> = 0`  (AND with zero clears)
        // `<var> |= 0x0` or `<var> |= 0`  → drop the line (OR with zero is a no-op)
        if (withContext) {
            auto trimAO = [](const std::string& s) {
                size_t a = 0, b = s.size();
                while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
                while (b > a && (s[b-1] == ' ' || s[b-1] == '\t')) b--;
                return s.substr(a, b - a);
            };
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string t = trimAO(lines[i]);
                // Match `<var> &= 0;` or `<var> &= 0x0;`
                {
                    size_t p = t.find(" &= ");
                    if (p != std::string::npos) {
                        std::string rhs = t.substr(p + 4);
                        // Strip trailing `;` and whitespace/comments.
                        size_t semi = rhs.find(';');
                        if (semi != std::string::npos) {
                            std::string val = rhs.substr(0, semi);
                            while (!val.empty() && val.back() == ' ') val.pop_back();
                            if (val == "0" || val == "0x0" || val == "0X0"
                                || val == "0x00" || val == "0x0000"
                                || val == "0x00000000") {
                                // Rewrite: `<var> &= 0` → `<var> = 0`
                                size_t ws = 0;
                                while (ws < lines[i].size()
                                       && (lines[i][ws] == ' ' || lines[i][ws] == '\t'))
                                    ws++;
                                std::string varName = t.substr(0, p);
                                std::string tail = rhs.substr(semi);
                                lines[i] = lines[i].substr(0, ws) + varName + " = 0" + tail;
                            }
                        }
                    }
                }
                // Match `<var> |= 0;` or `<var> |= 0x0;`
                {
                    std::string t2 = trimAO(lines[i]); // re-trim in case &= changed it
                    size_t p = t2.find(" |= ");
                    if (p != std::string::npos) {
                        std::string rhs = t2.substr(p + 4);
                        size_t semi = rhs.find(';');
                        if (semi != std::string::npos) {
                            std::string val = rhs.substr(0, semi);
                            while (!val.empty() && val.back() == ' ') val.pop_back();
                            if (val == "0" || val == "0x0" || val == "0X0"
                                || val == "0x00" || val == "0x0000"
                                || val == "0x00000000") {
                                // OR with zero is a no-op — drop the line.
                                drop[i] = true;
                            }
                        }
                    }
                }
            }
        }

        // ---- Factor-combine simplification (Fix #4) ----
        //
        // Simplify `(x + x * N)` → `x * (N+1)` and
        //          `(x * A + x * B)` → `x * (A+B)`.
        // Operates as a text-level rewrite on each line.
        if (withContext) {
            auto parseHex4 = [](const std::string& s) -> int64_t {
                if (s.empty()) return -1;
                size_t off = 0;
                if (off + 2 < s.size() && s[off] == '0'
                    && (s[off+1] == 'x' || s[off+1] == 'X')) off += 2;
                int64_t v = 0;
                bool any = false;
                for (size_t k = off; k < s.size(); k++) {
                    char c = s[k];
                    if (c >= '0' && c <= '9') v = v*16 + (c - '0');
                    else if (c >= 'a' && c <= 'f') v = v*16 + 10 + (c - 'a');
                    else if (c >= 'A' && c <= 'F') v = v*16 + 10 + (c - 'A');
                    else { if (!any) return -1; break; }
                    any = true;
                }
                return any ? v : -1;
            };
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];
                // Pattern: `(VAR + VAR * 0xN)` → `VAR * 0x(N+1)`
                // Scan for `(<ident> + <ident> * 0x`
                size_t pos = 0;
                while (pos < l.size()) {
                    size_t op = l.find(" + ", pos);
                    if (op == std::string::npos) break;
                    // Find the opening `(` before the first operand.
                    size_t lp = op;
                    while (lp > 0 && l[lp - 1] != '(' && l[lp - 1] != '\n') lp--;
                    if (lp == 0 || l[lp - 1] != '(') { pos = op + 3; continue; }
                    size_t parenOpen = lp - 1;
                    std::string lhs = l.substr(lp, op - lp);
                    // Trim lhs.
                    while (!lhs.empty() && lhs.back() == ' ') lhs.pop_back();
                    while (!lhs.empty() && lhs.front() == ' ') lhs.erase(0, 1);
                    if (lhs.empty()) { pos = op + 3; continue; }
                    // rhs starts after ` + `.
                    size_t rhsStart = op + 3;
                    // Find matching `)`.
                    int depth = 1;
                    size_t rp = std::string::npos;
                    for (size_t k = parenOpen + 1; k < l.size(); k++) {
                        if (l[k] == '(') depth++;
                        else if (l[k] == ')') { if (--depth == 0) { rp = k; break; } }
                    }
                    if (rp == std::string::npos) { pos = op + 3; continue; }
                    std::string rhs = l.substr(rhsStart, rp - rhsStart);
                    while (!rhs.empty() && rhs.back() == ' ') rhs.pop_back();
                    while (!rhs.empty() && rhs.front() == ' ') rhs.erase(0, 1);
                    // Check: rhs = `<lhs> * 0xN`
                    std::string mulPrefix = lhs + " * ";
                    if (rhs.rfind(mulPrefix, 0) == 0) {
                        std::string nStr = rhs.substr(mulPrefix.size());
                        int64_t n = parseHex4(nStr);
                        if (n > 0) {
                            char buf[32];
                            std::snprintf(buf, sizeof(buf), "0x%llX",
                                          (unsigned long long)(n + 1));
                            std::string repl = lhs + " * " + buf;
                            l = l.substr(0, parenOpen) + repl + l.substr(rp + 1);
                            // Don't advance pos — rescan in case of nesting.
                            continue;
                        }
                    }
                    // Check: lhs = `<var> * 0xA`, rhs = `<var> * 0xB`
                    size_t lMul = lhs.find(" * ");
                    size_t rMul = rhs.find(" * ");
                    if (lMul != std::string::npos && rMul != std::string::npos) {
                        std::string lVar = lhs.substr(0, lMul);
                        std::string rVar = rhs.substr(0, rMul);
                        if (lVar == rVar && !lVar.empty()) {
                            std::string aStr = lhs.substr(lMul + 3);
                            std::string bStr = rhs.substr(rMul + 3);
                            int64_t a = parseHex4(aStr);
                            int64_t b = parseHex4(bStr);
                            if (a > 0 && b > 0) {
                                char buf[32];
                                std::snprintf(buf, sizeof(buf), "0x%llX",
                                              (unsigned long long)(a + b));
                                std::string repl = lVar + " * " + buf;
                                l = l.substr(0, parenOpen) + repl + l.substr(rp + 1);
                                continue;
                            }
                        }
                    }
                    pos = op + 3;
                }
            }

            // ---- Shift-after-multiply: `VAR * 0xN << 0xM` → `VAR * 0x(N<<M)` ----
            //
            // Catches the common stride pattern where the compiler emits
            // `(x + x * 2) << 4` → `x * 3 << 4` (after the above fold)
            // and we want `x * 0x30`.
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];
                size_t pos2 = 0;
                while (pos2 < l.size()) {
                    // Find `* 0xN << ` or `* 0xN <<= `
                    size_t mulPos = l.find(" * 0x", pos2);
                    if (mulPos == std::string::npos) break;
                    size_t numStart = mulPos + 5;
                    size_t numEnd = numStart;
                    while (numEnd < l.size()) {
                        char c = l[numEnd];
                        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                            || (c >= 'A' && c <= 'F')) numEnd++;
                        else break;
                    }
                    if (numEnd == numStart) { pos2 = numEnd + 1; continue; }
                    // Check for ` << 0xM` or ` <<= 0xM`
                    std::string after = l.substr(numEnd);
                    size_t shiftOff = 0;
                    bool isCompound = false;
                    if (after.find(" << ") == 0) shiftOff = 4;
                    else if (after.find(" <<= ") == 0) { shiftOff = 5; isCompound = true; }
                    if (shiftOff == 0) { pos2 = numEnd; continue; }
                    size_t shStart = numEnd + shiftOff;
                    // Parse shift amount — could be 0xM or plain decimal.
                    size_t shEnd = shStart;
                    bool shHex = false;
                    if (shStart + 2 < l.size() && l[shStart] == '0'
                        && (l[shStart+1] == 'x' || l[shStart+1] == 'X')) {
                        shEnd = shStart + 2;
                        shHex = true;
                    }
                    while (shEnd < l.size()) {
                        char c = l[shEnd];
                        if (c >= '0' && c <= '9') shEnd++;
                        else if (shHex && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) shEnd++;
                        else break;
                    }
                    if (shEnd == shStart || (shHex && shEnd == shStart + 2)) {
                        pos2 = numEnd; continue;
                    }
                    int64_t n = parseHex4(l.substr(numStart, numEnd - numStart));
                    std::string shStr = l.substr(shHex ? shStart + 2 : shStart,
                                                 shEnd - (shHex ? shStart + 2 : shStart));
                    char* ep2 = nullptr;
                    int64_t m = std::strtoll(shStr.c_str(), &ep2, shHex ? 16 : 10);
                    if (n <= 0 || m <= 0 || m > 31) { pos2 = numEnd; continue; }
                    int64_t combined = n << m;
                    char buf[32];
                    std::snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long) combined);
                    // Replace: ` * 0xN << 0xM` → ` * 0xCOMBINED`
                    // or ` * 0xN <<= 0xM` → ` * 0xCOMBINED` (drop the shift)
                    if (isCompound) {
                        // `x *= 0xN <<= 0xM;` → this shouldn't really happen,
                        // but handle it conservatively by just replacing the
                        // multiplier and dropping the shift.
                        l = l.substr(0, mulPos + 3) + std::string(buf) + l.substr(shEnd);
                    } else {
                        l = l.substr(0, mulPos + 3) + std::string(buf) + l.substr(shEnd);
                    }
                    // Rescan from the replacement position.
                    continue;
                }
            }

            // ---- Doubled-multiply: `(VAR * 0xN + VAR * 0xN)` → `VAR * 0x(2*N)` ----
            //
            // This is already handled by the `(x*A + x*B)` fold above when A==B.
            // But also catch the explicit `(x + x * N) + (x + x * N)` shape that
            // appears BEFORE the factor-combine runs on it. After the first pass
            // folds `(x + x*N)` to `x * (N+1)`, a second rescan of the `x*A + x*B`
            // rule with A==B would catch it. Multi-pass handles this implicitly.
        }

        // ---- Indent normalization ----
        //
        // Walk lines tracking `{`/`}` depth. Force each line's leading
        // whitespace to match. This cleans up stray `+1` indent that
        // the CFG-decoration passes occasionally leave on lines that
        // weren't actually inside their if-then/do-while/switch block.
        // We preserve `case` / `default:` at depth-1-inside-switch and
        // bring all other lines into the brace-nesting alignment.
        if (withContext) {
            // Brace depth + per-level "in switch" flag. When we're
            // inside a switch, lines that are not `case`/`default:`/`}`
            // get an extra +1 indent so their bodies render under the
            // case label.
            int depth = 0;
            std::vector<bool> switchAtDepth;     // switchAtDepth[d] = true if depth d is inside a switch
            switchAtDepth.push_back(false);      // root level
            auto trim = [](std::string s) {
                size_t i = 0;
                while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
                while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back();
                return s.substr(i);
            };
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string l = lines[i];
                size_t lead = 0;
                while (lead < l.size() && (l[lead] == ' ' || l[lead] == '\t')) lead++;
                std::string body0 = l.substr(lead);
                // Closes BEFORE this line's indent (so `}` lands flush).
                {
                    size_t pos = 0;
                    while (pos < body0.size() && (body0[pos] == '}'
                            || body0[pos] == ' ' || body0[pos] == '\t')) {
                        if (body0[pos] == '}' && depth > 0) {
                            depth--;
                            if ((int) switchAtDepth.size() > depth + 1)
                                switchAtDepth.resize(depth + 1);
                        }
                        pos++;
                    }
                }
                // Compute the line's effective indent.
                // If we're inside a switch and this line is NOT a case
                // label / default: / close-brace, add one extra level
                // for the case body.
                std::string trimmed = trim(body0);
                bool inSwitch = depth >= 1 && (int) switchAtDepth.size() > depth
                                && switchAtDepth[depth];
                bool isCaseLabel = (trimmed.find("case ") == 0
                                    || trimmed.find("default:") == 0);
                bool isCloseOnly = (trimmed == "}");
                int useDepth = depth;
                // Inside a switch, every non-case line (including `}`
                // closing a nested if-block) gets +1 indent so it lines
                // up under the case body. The close needs the bump too —
                // it should match its matching open's indent, and the
                // open got the bump.
                if (inSwitch && !isCaseLabel) useDepth++;
                std::string newL;
                for (int k = 0; k < useDepth; k++) newL += "    ";
                newL += body0;
                lines[i] = newL;
                // Update depth from opens/closes within this line.
                bool sawSwitchKw = (trimmed.find("switch (") == 0);
                for (size_t k = 0; k < body0.size(); k++) {
                    if (body0[k] == '"') {
                        k++;
                        while (k < body0.size() && body0[k] != '"') {
                            if (body0[k] == '\\' && k + 1 < body0.size()) k++;
                            k++;
                        }
                        continue;
                    }
                    if (body0[k] == '/' && k + 1 < body0.size() && body0[k+1] == '/') break;
                    if (body0[k] == '/' && k + 1 < body0.size() && body0[k+1] == '*') {
                        size_t end = body0.find("*/", k + 2);
                        k = (end == std::string::npos) ? body0.size() : end + 1;
                        continue;
                    }
                    if (body0[k] == '{') {
                        depth++;
                        while ((int) switchAtDepth.size() <= depth) switchAtDepth.push_back(false);
                        // Inherit "in-switch" state from the parent
                        // depth when this open is NOT a fresh switch.
                        // Without this, an `if (cond) {` inside a case
                        // body would lose the +1 in-switch bump for
                        // its inner lines, breaking indent.
                        if (sawSwitchKw) {
                            switchAtDepth[depth] = true;
                        } else if (depth > 0
                                   && (int) switchAtDepth.size() > depth - 1) {
                            switchAtDepth[depth] = switchAtDepth[depth - 1];
                        } else {
                            switchAtDepth[depth] = false;
                        }
                        sawSwitchKw = false;
                    } else if (body0[k] == '}') {
                        if (k > 0 && depth > 0) {
                            depth--;
                            if ((int) switchAtDepth.size() > depth + 1)
                                switchAtDepth.resize(depth + 1);
                        }
                    }
                }
            }
        }

        // ---- Fix #1: Float literal recognition ----
        //
        // Scan for hex literals that are well-known IEEE 754 floats and
        // append a `/* N.Nf */` comment so the reader sees the value.
        // Only fires when the hex value is in the positive/negative
        // float range and reinterprets to a "nice" number.
        if (withContext || pretty) {   // widened from withContext: plain `func` is pretty=true, and a tag-group
                                       // compare printed as 0x6A707421 instead of 'jpt!' cost a real investigation
            auto isNiceFloat = [](float f) -> bool {
                if (!std::isfinite(f) && f != std::numeric_limits<float>::infinity()
                    && f != -std::numeric_limits<float>::infinity()) return false;
                // Integer or half-integer?
                float af = std::fabs(f);
                if (af == std::floor(af)) return true;           // integer
                if (af * 2.0f == std::floor(af * 2.0f)) return true; // half-integer
                // Power of two (0.125, 0.25, 0.5, 1, 2, ...)?
                if (af > 0.0f) {
                    float log2f_val = std::log2(af);
                    if (log2f_val == std::floor(log2f_val)) return true;
                }
                // Common constants.
                if (std::fabs(af - 3.14159265f) < 0.0001f) return true;  // PI
                if (std::fabs(af - 6.28318530f) < 0.0001f) return true;  // 2*PI
                if (std::fabs(af - 1.57079632f) < 0.0001f) return true;  // PI/2
                if (std::fabs(af - 0.31830988f) < 0.001f)  return true;  // 1/PI
                if (std::fabs(af - 0.01745329f) < 0.0001f) return true;  // DEG2RAD
                if (std::fabs(af - 57.2957795f) < 0.001f)  return true;  // RAD2DEG
                // Tenths (0.1, 0.2, ..., 0.9)?
                float tenths = af * 10.0f;
                if (tenths == std::floor(tenths) && tenths <= 90.0f) return true;
                return false;
            };
            auto formatNiceFloat = [](uint32_t hex, float f) -> std::string {
                if (hex == 0x7F7FFFFF) return "/* FLT_MAX */";
                if (hex == 0xFF7FFFFF) return "/* -FLT_MAX */";
                if (hex == 0x7F800000) return "/* INFINITY */";
                if (hex == 0xFF800000) return "/* -INFINITY */";
                char buf[32];
                // Clean format: if it's an integer, show without decimal noise.
                float af = std::fabs(f);
                if (af == std::floor(af) && af < 1e7f) {
                    std::snprintf(buf, sizeof(buf), "/* %.1ff */", (double)f);
                } else {
                    std::snprintf(buf, sizeof(buf), "/* %gf */", (double)f);
                }
                return std::string(buf);
            };

            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];
                // Per-value skip: we no longer skip the entire line if
                // ANY comment exists. Instead, each hex value is checked
                // individually and skipped only when it already has an
                // adjacent annotation (FourCC or float). This lets a
                // line with a FourCC on one constant still get a float
                // annotation on a second constant.
                size_t pos = 0;
                while (pos < l.size()) {
                    size_t hx = l.find("0x", pos);
                    if (hx == std::string::npos) break;
                    // Must not be inside a comment already.
                    size_t cmtSlash = l.rfind("//", hx);
                    if (cmtSlash != std::string::npos && cmtSlash < hx) break;
                    // Parse the hex digits.
                    size_t start = hx + 2;
                    size_t end = start;
                    while (end < l.size()) {
                        char c = l[end];
                        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                            || (c >= 'A' && c <= 'F')) end++;
                        else break;
                    }
                    size_t nDigits = end - start;
                    // Only 8-digit hex values (32-bit) are float candidates.
                    if (nDigits != 8) { pos = end; continue; }
                    // Don't annotate addresses (g_180xxxxxxx patterns).
                    if (hx >= 2 && l[hx-1] == '_' && l[hx-2] == 'g') { pos = end; continue; }
                    // Skip this specific hex value if it already has an
                    // adjacent block comment (e.g. from FourCC or a prior
                    // annotation). Look for `/* ` within a few chars after
                    // the hex literal's end.
                    {
                        size_t probe = end;
                        while (probe < l.size() && l[probe] == ' ') probe++;
                        if (probe + 2 < l.size() && l[probe] == '/'
                            && l[probe + 1] == '*' && l[probe + 2] == ' ') {
                            pos = end; continue;
                        }
                    }
                    std::string hexStr = l.substr(start, 8);
                    char* ep = nullptr;
                    uint32_t hex = (uint32_t) std::strtoul(hexStr.c_str(), &ep, 16);
                    if (ep != hexStr.c_str() + 8) { pos = end; continue; }
                    // ASCII magic constant detection: if all 4 bytes are
                    // printable ASCII (0x20..0x7E), annotate as a FourCC
                    // string tag instead of a float. Common in file formats
                    // and tag systems (e.g. 0x666C625F = '_blf').
                    {
                        uint8_t b0 = hex & 0xFF;
                        uint8_t b1 = (hex >> 8) & 0xFF;
                        uint8_t b2 = (hex >> 16) & 0xFF;
                        uint8_t b3 = (hex >> 24) & 0xFF;
                        bool allPrintable = (b0 >= 0x20 && b0 <= 0x7E)
                                         && (b1 >= 0x20 && b1 <= 0x7E)
                                         && (b2 >= 0x20 && b2 <= 0x7E)
                                         && (b3 >= 0x20 && b3 <= 0x7E);
                        if (allPrintable) {
                            // Big-endian char order for readability.
                            char tag[5] = { (char)b3, (char)b2, (char)b1, (char)b0, 0 };
                            std::string comment = std::string(" /* '")
                                                + tag + "' */";
                            size_t insertAt = end;
                            size_t semi = l.find(';', end);
                            size_t lineComment = l.find("//", end);
                            if (lineComment != std::string::npos) {
                                insertAt = lineComment;
                                while (insertAt > 0 && l[insertAt - 1] == ' ') insertAt--;
                                comment = std::string(" /* '") + tag + "' */ ";
                            } else if (semi != std::string::npos) {
                                insertAt = semi;
                            }
                            l.insert(insertAt, comment);
                            pos = insertAt + comment.size();
                            continue;
                        }
                    }
                    // Check range: positive floats 0x3E000000..0x7F800000,
                    // negative floats 0xBE000000..0xFF800000.
                    bool inRange = (hex >= 0x3E000000u && hex <= 0x7F800000u)
                                || (hex >= 0xBE000000u && hex <= 0xFF800000u);
                    if (!inRange) { pos = end; continue; }
                    float f;
                    std::memcpy(&f, &hex, 4);
                    if (!isNiceFloat(f)) { pos = end; continue; }
                    std::string comment = " " + formatNiceFloat(hex, f);
                    // Insert comment after the hex literal and before `;`
                    // or at end of meaningful content.
                    // Find where to insert: right after the hex literal's
                    // token boundary (before `;` or `)` or space).
                    size_t insertAt = end;
                    // If there's already a `;` on this line, insert before it.
                    size_t semi = l.find(';', end);
                    size_t lineComment = l.find("//", end);
                    if (lineComment != std::string::npos) {
                        // Insert before the existing comment.
                        insertAt = lineComment;
                        // Trim trailing space before comment.
                        while (insertAt > 0 && l[insertAt - 1] == ' ') insertAt--;
                        comment = " " + formatNiceFloat(hex, f) + " ";
                    } else if (semi != std::string::npos) {
                        insertAt = semi;
                    }
                    l.insert(insertAt, comment);
                    pos = insertAt + comment.size();
                }
            }
        }

        // ---- Fix #5: Image-base global cleanup ----
        //
        // Replace `g_180000000 + <expr> + 0xOFFSET` with `g_1800OFFSET + <expr>`
        // and `g_180000000 + 0xOFFSET` with `g_1800OFFSET`. This eliminates the
        // meaningless image-base symbol and shows the actual table RVA.
        if (withContext) {
            // Pattern: g_180000000 — matches the common 64-bit DLL image base.
            // We also handle g_140000000 for .exe targets.
            const char* basePats[] = { "g_180000000", "g_140000000" };
            for (const char* basePat : basePats) {
                size_t baseLen = std::strlen(basePat);
                uint64_t baseVal = 0;
                // Parse the base value from the pattern name.
                {
                    const char* p = basePat + 2; // skip "g_"
                    char* ep = nullptr;
                    baseVal = std::strtoull(p, &ep, 16);
                }
                for (size_t i = 0; i < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string& l = lines[i];
                    size_t pos = 0;
                    while (pos < l.size()) {
                        size_t found = l.find(basePat, pos);
                        if (found == std::string::npos) break;
                        // Make sure it's a standalone token (not part of a longer name).
                        size_t afterBase = found + baseLen;
                        if (afterBase < l.size() && ((l[afterBase] >= '0' && l[afterBase] <= '9')
                            || (l[afterBase] >= 'a' && l[afterBase] <= 'f')
                            || (l[afterBase] >= 'A' && l[afterBase] <= 'F')
                            || l[afterBase] == '_')) {
                            pos = afterBase;
                            continue;
                        }
                        // Look for ` + 0xOFFSET` after the base name.
                        // Could be `g_180000000 + expr + 0xOFFSET` or just
                        // `g_180000000 + 0xOFFSET`.
                        // Find the last ` + 0x...` in the surrounding expression.
                        // We look for the LAST ` + 0xHEX` before a `)` or end.
                        size_t exprEnd = l.find(')', afterBase);
                        if (exprEnd == std::string::npos) exprEnd = l.size();
                        // Find all ` + 0xHEX` segments between afterBase and exprEnd.
                        size_t lastPlus = std::string::npos;
                        size_t lastHexStart = 0, lastHexEnd = 0;
                        uint64_t lastOffset = 0;
                        {
                            size_t sp = afterBase;
                            while (sp < exprEnd) {
                                size_t plus = l.find(" + 0x", sp);
                                if (plus == std::string::npos || plus >= exprEnd) break;
                                size_t hs = plus + 5;  // after "0x"
                                size_t he = hs;
                                while (he < l.size()) {
                                    char c = l[he];
                                    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                                        || (c >= 'A' && c <= 'F')) he++;
                                    else break;
                                }
                                if (he > hs) {
                                    char* ep = nullptr;
                                    uint64_t val = std::strtoull(l.c_str() + hs, &ep, 16);
                                    if (ep == l.c_str() + he && val > 0) {
                                        lastPlus = plus;
                                        lastHexStart = plus + 3; // start of "0x..."
                                        lastHexEnd = he;
                                        lastOffset = val;
                                    }
                                }
                                sp = he;
                            }
                        }
                        if (lastPlus == std::string::npos) {
                            pos = afterBase;
                            continue;
                        }
                        // Build the new name: g_<baseVal + offset>
                        char newName[32];
                        std::snprintf(newName, sizeof(newName), "g_%llX",
                                      (unsigned long long)(baseVal + lastOffset));
                        // Check if there's a middle expression between the
                        // base name and the last offset.
                        std::string middle = l.substr(afterBase, lastPlus - afterBase);
                        // Replace: basePat + middle + " + 0xOFFSET" → newName + middle
                        std::string replacement = std::string(newName) + middle;
                        l = l.substr(0, found) + replacement + l.substr(lastHexEnd);
                        pos = found + replacement.size();
                    }
                }
            }
        }

        // ---- Fix: Magic-number division recognition ----
        //
        // MSVC compiles `x / N` as `IMUL reg, magic_constant` followed by
        // `>>= shift_amount` on the high half. The decompiler lifts this as
        // a raw multiply + shift pair. This pass detects the known magic
        // constants and collapses the two-line pattern into `var = expr / N`.
        //
        // The decompiler emits:
        //   lVar14:0xAAAAAAAB = 0xAAAAAAAB * iVar9;
        //   lVar14 >>= 0x1;
        // → lVar14 = iVar9 / 3;
        //
        // Both orderings of the multiply are handled:
        //   `0xMAGIC * expr`  (constant-left, most common)
        //   `expr * 0xMAGIC`  (constant-right)
        // The LHS may have a `:0xMAGIC` annotation suffix which is stripped.
        if (withContext) {
            struct MagicDiv {
                const char* hex;     // magic constant (uppercase hex, no 0x prefix)
                int shift;           // right-shift amount (as shown after >>= on the next line)
                int divisor;         // resulting divisor
            };
            static const MagicDiv magicTable[] = {
                // unsigned — shift is the RESIDUAL shift after the decompiler
                // extracts the 64-bit product (the >>32 for the high half is
                // implicit in the IMUL RDX:RAX form).
                { "AAAAAAAB",  1, 3  },
                { "AAAAAAAB", 33, 3  },  // some lifters show the full shift
                { "CCCCCCCD",  2, 5  },
                { "CCCCCCCD", 34, 5  },
                { "CCCCCCCD",  1, 10 },
                { "CCCCCCCD", 33, 10 },
                { "CCCCCCCD",  3, 20 },
                { "CCCCCCCD", 35, 20 },
                { "92492493",  2, 7  },
                { "92492493", 34, 7  },
                { "38E38E39",  1, 9  },
                { "38E38E39", 33, 9  },
                // signed
                { "66666667",  1, 5  },
                { "66666667", 33, 5  },
                { "2AAAAAAB",  0, 3  },
                { "2AAAAAAB", 32, 3  },
                { "55555556",  0, 3  },
                { "55555556", 32, 3  },
            };
            constexpr size_t magicCount = sizeof(magicTable) / sizeof(magicTable[0]);

            auto hexEqCI = [](const char* a, const char* b, size_t n) -> bool {
                for (size_t i = 0; i < n; i++) {
                    char ca = a[i], cb = b[i];
                    if (ca >= 'a' && ca <= 'f') ca -= 32;
                    if (cb >= 'a' && cb <= 'f') cb -= 32;
                    if (ca != cb) return false;
                }
                return true;
            };

            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];

                // Find a magic-constant hex literal on this line.
                // It can appear as `0xMAGIC * expr` or `expr * 0xMAGIC`.
                // We search for `0x` followed by 8 hex digits that match
                // a known magic constant.
                size_t pos = 0;
                while (pos < l.size()) {
                    size_t hx = l.find("0x", pos);
                    if (hx == std::string::npos) break;
                    size_t hexStart = hx + 2;
                    size_t hexEnd = hexStart;
                    while (hexEnd < l.size()) {
                        char c = l[hexEnd];
                        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                            || (c >= 'A' && c <= 'F')) hexEnd++;
                        else break;
                    }
                    if (hexEnd - hexStart != 8) { pos = hexEnd; continue; }

                    // Check if this hex literal is adjacent to a `*` operator
                    // (either `0xMAGIC * ` or ` * 0xMAGIC`).
                    bool constLeft = false;   // `0xMAGIC * expr`
                    bool constRight = false;  // `expr * 0xMAGIC`
                    size_t mulStar = std::string::npos;
                    // Check right: after the hex literal, skip space, expect `*`.
                    {
                        size_t r = hexEnd;
                        while (r < l.size() && l[r] == ' ') r++;
                        if (r < l.size() && l[r] == '*'
                            && (r + 1 >= l.size() || l[r + 1] != '=')) {
                            constLeft = true;
                            mulStar = r;
                        }
                    }
                    // Check left: before `0x`, skip space, expect `*`.
                    if (!constLeft) {
                        size_t lp = hx;
                        while (lp > 0 && l[lp - 1] == ' ') lp--;
                        if (lp > 0 && l[lp - 1] == '*'
                            && (lp < 2 || l[lp - 2] != '*')) {
                            constRight = true;
                            mulStar = lp - 1;
                        }
                    }
                    if (!constLeft && !constRight) { pos = hexEnd; continue; }

                    // Check if the hex matches a known magic constant.
                    const char* foundHex = l.c_str() + hexStart;
                    bool matched = false;
                    for (size_t m = 0; m < magicCount; m++) {
                        if (!hexEqCI(foundHex, magicTable[m].hex, 8)) continue;
                        int targetShift = magicTable[m].shift;
                        int divisor = magicTable[m].divisor;

                        // Extract LHS variable from `lhsVar = ...` or
                        // `lhsVar:0xANNOT = ...`.
                        size_t eqPos = l.find('=');
                        if (eqPos == std::string::npos) continue;
                        // Must be `=` not `==`, `>=`, `<=`, `!=`.
                        if (eqPos > 0 && (l[eqPos - 1] == '!' || l[eqPos - 1] == '>'
                            || l[eqPos - 1] == '<')) continue;
                        if (eqPos + 1 < l.size() && l[eqPos + 1] == '=') continue;

                        size_t lhsStart = 0;
                        while (lhsStart < eqPos && (l[lhsStart] == ' ' || l[lhsStart] == '\t'))
                            lhsStart++;
                        std::string lhsFull = l.substr(lhsStart, eqPos - lhsStart);
                        while (!lhsFull.empty() && (lhsFull.back() == ' ' || lhsFull.back() == '\t'))
                            lhsFull.pop_back();
                        // Strip `:0xANNOTATION` suffix if present.
                        size_t colonPos = lhsFull.find(':');
                        std::string lhsVar = (colonPos != std::string::npos)
                                           ? lhsFull.substr(0, colonPos)
                                           : lhsFull;
                        // Strip type prefix (e.g. "long long lVar1" → "lVar1").
                        {
                            size_t sp = lhsVar.rfind(' ');
                            if (sp != std::string::npos)
                                lhsVar = lhsVar.substr(sp + 1);
                        }
                        if (lhsVar.empty()) continue;

                        // Extract multiplicand (the non-constant operand).
                        std::string multiplicand;
                        if (constLeft) {
                            // `= 0xMAGIC * expr;` — multiplicand is after `* `.
                            size_t mStart = mulStar + 1;
                            while (mStart < l.size() && l[mStart] == ' ') mStart++;
                            size_t mEnd = l.find(';', mStart);
                            if (mEnd == std::string::npos) mEnd = l.size();
                            // Trim trailing `)` or whitespace from expression.
                            while (mEnd > mStart && (l[mEnd - 1] == ' ' || l[mEnd - 1] == ')'))
                                mEnd--;
                            multiplicand = l.substr(mStart, mEnd - mStart);
                        } else {
                            // `= expr * 0xMAGIC;` — multiplicand is between `= ` and ` *`.
                            size_t mStart = eqPos + 1;
                            while (mStart < mulStar && l[mStart] == ' ') mStart++;
                            size_t mEnd = mulStar;
                            while (mEnd > mStart && l[mEnd - 1] == ' ') mEnd--;
                            multiplicand = l.substr(mStart, mEnd - mStart);
                        }
                        // Strip outer cast like `(uint64_t)expr`.
                        if (!multiplicand.empty() && multiplicand[0] == '(') {
                            size_t cp = multiplicand.find(')');
                            if (cp != std::string::npos && cp + 1 < multiplicand.size()) {
                                std::string inner = multiplicand.substr(cp + 1);
                                while (!inner.empty() && inner[0] == ' ')
                                    inner.erase(inner.begin());
                                if (!inner.empty()) multiplicand = inner;
                            }
                        }
                        if (multiplicand.empty()) continue;

                        // If targetShift == 0, the multiply alone is the
                        // division — no shift line needed (signed /3 with
                        // 0x55555556 or 0x2AAAAAAB).
                        if (targetShift == 0) {
                            std::string indent = l.substr(0, lhsStart);
                            char divBuf[256];
                            std::snprintf(divBuf, sizeof(divBuf), "%s%s = %s / %d;",
                                          indent.c_str(), lhsVar.c_str(),
                                          multiplicand.c_str(), divisor);
                            l = divBuf;
                            matched = true;
                            break;
                        }

                        // Find next non-blank, non-dropped line.
                        size_t j = i + 1;
                        while (j < lines.size()
                               && (drop[j] || lines[j].find_first_not_of(" \t") == std::string::npos))
                            j++;
                        if (j >= lines.size()) continue;

                        std::string& nextLine = lines[j];
                        size_t shrPos = nextLine.find(">>=");
                        if (shrPos == std::string::npos) continue;
                        // Variable before >>= must match lhsVar.
                        size_t nlStart = 0;
                        while (nlStart < shrPos && (nextLine[nlStart] == ' ' || nextLine[nlStart] == '\t'))
                            nlStart++;
                        std::string shrVar = nextLine.substr(nlStart, shrPos - nlStart);
                        while (!shrVar.empty() && (shrVar.back() == ' ' || shrVar.back() == '\t'))
                            shrVar.pop_back();
                        if (shrVar != lhsVar) continue;

                        // Parse shift value.
                        size_t shValStart = shrPos + 3;
                        while (shValStart < nextLine.size() && nextLine[shValStart] == ' ')
                            shValStart++;
                        char* ep = nullptr;
                        long shiftVal = std::strtol(nextLine.c_str() + shValStart, &ep, 0);
                        if (ep == nextLine.c_str() + shValStart) continue;
                        if ((int)shiftVal != targetShift) continue;

                        // Match! Replace line i, drop line j.
                        std::string indent = l.substr(0, lhsStart);
                        char divBuf[256];
                        std::snprintf(divBuf, sizeof(divBuf), "%s%s = %s / %d;",
                                      indent.c_str(), lhsVar.c_str(),
                                      multiplicand.c_str(), divisor);
                        l = divBuf;
                        drop[j] = 1;
                        matched = true;
                        break;
                    }
                    if (matched) break;
                    pos = hexEnd;
                }
            }
        }

        // ---- Fix: _alloca_probe / __chkstk recognition ----
        //
        // MSVC emits `call __chkstk` (or `_alloca_probe`) followed by
        // `sub rsp, <size>` for large stack allocations. The decompiler
        // lifts this as two lines:
        //     sub_XXXXX();   /* __chkstk / _alloca_probe */
        //     rsp -= <expr>;
        // Merge them into a single `alloca(<expr>);` line.
        if (withContext) {
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                const std::string& l = lines[i];

                // Check if this line contains a call to __chkstk or _alloca_probe.
                bool isChkstk = false;
                if (l.find("__chkstk") != std::string::npos
                    || l.find("_alloca_probe") != std::string::npos
                    || l.find("_chkstk") != std::string::npos) {
                    isChkstk = true;
                }
                if (!isChkstk) continue;

                // Must look like a call (contains `(` and `)` and `;`).
                if (l.find('(') == std::string::npos || l.find(';') == std::string::npos)
                    continue;

                // Find next non-blank, non-dropped line.
                size_t j = i + 1;
                while (j < lines.size() && (drop[j] || lines[j].find_first_not_of(" \t") == std::string::npos))
                    j++;
                if (j >= lines.size()) continue;

                const std::string& nextLine = lines[j];
                // Check for `rsp -= <expr>;` pattern.
                size_t rspPos = nextLine.find("rsp -=");
                if (rspPos == std::string::npos) {
                    // Also try `rsp = rsp - <expr>;` form.
                    rspPos = nextLine.find("rsp = rsp -");
                    if (rspPos == std::string::npos) continue;
                    // Extract expr from `rsp = rsp - <expr>;`
                    size_t exprStart = rspPos + 11; // after "rsp = rsp -"
                    while (exprStart < nextLine.size() && nextLine[exprStart] == ' ') exprStart++;
                    size_t semi = nextLine.find(';', exprStart);
                    if (semi == std::string::npos) continue;
                    std::string expr = nextLine.substr(exprStart, semi - exprStart);
                    while (!expr.empty() && expr.back() == ' ') expr.pop_back();

                    // Determine indent from the original call line.
                    size_t indent = 0;
                    while (indent < l.size() && (l[indent] == ' ' || l[indent] == '\t')) indent++;
                    std::string indentStr = l.substr(0, indent);

                    lines[i] = indentStr + "alloca(" + expr + ");";
                    drop[j] = 1;
                    continue;
                }

                // Extract expr from `rsp -= <expr>;`
                size_t exprStart = rspPos + 6; // after "rsp -="
                while (exprStart < nextLine.size() && nextLine[exprStart] == ' ') exprStart++;
                size_t semi = nextLine.find(';', exprStart);
                if (semi == std::string::npos) continue;
                std::string expr = nextLine.substr(exprStart, semi - exprStart);
                while (!expr.empty() && expr.back() == ' ') expr.pop_back();

                // Determine indent from the original call line.
                size_t indent = 0;
                while (indent < l.size() && (l[indent] == ' ' || l[indent] == '\t')) indent++;
                std::string indentStr = l.substr(0, indent);

                lines[i] = indentStr + "alloca(" + expr + ");";
                drop[j] = 1;
            }
        }

        // ---- funcTypes field substitution ----
        //
        // When a parameter has a known pointer-to-struct type (ends
        // with '*'), resolve field accesses through that parameter.
        // Replace `pN->field_HEX` with `pN->fieldName /* +0xHEX */`
        // and `*(uW*)(pN + 0xHEX)` with `pN->fieldName /* +0xHEX */`
        // when the offset matches a structFields entry for that struct.
        // Runs BEFORE the generic struct-field annotation pass so that
        // replaced fields don't get a redundant `/* .fieldName */` tag.
        if (proj && !funcParamTypeMap.empty() && !proj->structFields.empty()) {
            // Build a per-param lookup: paramName -> structName -> offset->fieldName
            struct ParamStructInfo {
                std::string paramName;   // "p1", "p2", etc.
                std::string structName;  // base struct name (stripped *)
                // offset -> fieldName for this struct (filtered from structFields)
                std::map<uint32_t, std::string> fields;
            };
            std::vector<ParamStructInfo> paramInfos;
            for (auto& [paramIdx, typeName] : funcParamTypeMap) {
                // Only pointer-to-struct types get field substitution.
                if (typeName.empty() || typeName.back() != '*') continue;
                std::string sName = typeName.substr(0, typeName.size() - 1);
                // Trim trailing whitespace from struct name.
                while (!sName.empty() && (sName.back() == ' ' || sName.back() == '\t'))
                    sName.pop_back();
                if (sName.empty()) continue;
                ParamStructInfo info;
                info.paramName = "p" + std::to_string(paramIdx + 1);
                info.structName = sName;
                // Collect all fields belonging to this struct.
                for (auto& [off, sfVec] : proj->structFields) {
                    for (auto& sf : sfVec) {
                        if (sf.structName == sName) {
                            info.fields[off] = sf.fieldName;
                            break; // first match per offset per struct
                        }
                    }
                }
                if (!info.fields.empty())
                    paramInfos.push_back(std::move(info));
            }
            for (auto& pi : paramInfos) {
                // Pattern 1: `pN->field_HEX` -> `pN->fieldName /* +0xHEX */`
                std::string arrowField = pi.paramName + "->field_";
                // Pattern 2: `*(uW*)(pN + 0xHEX)` -> `pN->fieldName /* +0xHEX */`
                // (handled per width tag below)
                const char* widthTags[4] = { "u8", "u16", "u32", "u64" };
                for (size_t i = 0; i < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string& l = lines[i];
                    // --- Pattern 1: pN->field_HEX ---
                    {
                        size_t pos = 0;
                        while ((pos = l.find(arrowField, pos)) != std::string::npos) {
                            size_t hexStart = pos + arrowField.size();
                            size_t hexEnd = hexStart;
                            while (hexEnd < l.size()) {
                                char c = l[hexEnd];
                                if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                                    || (c >= 'A' && c <= 'F')) hexEnd++;
                                else break;
                            }
                            if (hexEnd == hexStart) { pos++; continue; }
                            char* ep = nullptr;
                            uint32_t off = (uint32_t)std::strtoul(
                                l.c_str() + hexStart, &ep, 16);
                            auto fit = pi.fields.find(off);
                            if (fit == pi.fields.end()) { pos = hexEnd; continue; }
                            // Build replacement: pN->fieldName /* +0xHEX */
                            char hexBuf[24];
                            std::snprintf(hexBuf, sizeof(hexBuf), "%X", off);
                            std::string rep = pi.paramName + "->" + fit->second
                                              + " /* +0x" + hexBuf + " */";
                            l.replace(pos, hexEnd - pos, rep);
                            pos += rep.size();
                        }
                    }
                    // --- Pattern 2: *(uW*)(pN + 0xHEX) ---
                    for (auto wt : widthTags) {
                        std::string pat = std::string("*(") + wt + "*)("
                                          + pi.paramName + " + 0x";
                        size_t pos = 0;
                        while ((pos = l.find(pat, pos)) != std::string::npos) {
                            size_t hexStart = pos + pat.size();
                            size_t hexEnd = hexStart;
                            while (hexEnd < l.size()) {
                                char c = l[hexEnd];
                                if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                                    || (c >= 'A' && c <= 'F')) hexEnd++;
                                else break;
                            }
                            if (hexEnd == hexStart
                                || hexEnd >= l.size()
                                || l[hexEnd] != ')') {
                                pos += pat.size(); continue;
                            }
                            char* ep = nullptr;
                            uint32_t off = (uint32_t)std::strtoul(
                                l.c_str() + hexStart, &ep, 16);
                            auto fit = pi.fields.find(off);
                            if (fit == pi.fields.end()) { pos = hexEnd; continue; }
                            char hexBuf[24];
                            std::snprintf(hexBuf, sizeof(hexBuf), "%X", off);
                            // Replace the whole `*(uW*)(pN + 0xHEX)` with
                            // `pN->fieldName /* +0xHEX */`
                            std::string rep = pi.paramName + "->" + fit->second
                                              + " /* +0x" + hexBuf + " */";
                            l.replace(pos, (hexEnd + 1) - pos, rep);
                            pos += rep.size();
                        }
                    }
                }
            }
        }

        // ---- Struct field name annotation ----
        //
        // When the project defines structFields= entries, scan for hex
        // offsets in pointer-dereference and field-access contexts and
        // append `/* .fieldName */` comments. Conservative: only annotates
        // offsets that appear in the struct-field map and avoids touching
        // lines that already carry a comment for the same offset.
        if (proj && !proj->structFields.empty()) {
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];
                size_t pos = 0;
                while (pos < l.size()) {
                    // Look for `field_<HEX>` (direct field access) or
                    // `+ 0x<HEX>)` (cast dereference with offset).
                    size_t fieldPos = l.find("field_", pos);
                    size_t plusPos  = l.find("+ 0x", pos);
                    size_t foundAt  = std::string::npos;
                    size_t hexStart = 0;
                    bool isFieldSyntax = false;
                    if (fieldPos != std::string::npos
                        && (plusPos == std::string::npos || fieldPos <= plusPos)) {
                        foundAt = fieldPos;
                        hexStart = fieldPos + 6;  // after "field_"
                        isFieldSyntax = true;
                    } else if (plusPos != std::string::npos) {
                        foundAt = plusPos;
                        hexStart = plusPos + 4;    // after "+ 0x"
                    }
                    if (foundAt == std::string::npos) break;
                    // Skip matches inside /* ... */ comments (e.g.
                    // funcTypes field substitution leaves `/* +0xHEX */`).
                    {
                        size_t lastOpen  = l.rfind("/*", foundAt);
                        if (lastOpen != std::string::npos) {
                            size_t lastClose = l.rfind("*/", foundAt);
                            if (lastClose == std::string::npos
                                || lastClose < lastOpen) {
                                // Inside a comment — skip past its end.
                                size_t cmEnd = l.find("*/", foundAt);
                                pos = (cmEnd != std::string::npos)
                                    ? cmEnd + 2 : l.size();
                                continue;
                            }
                        }
                    }
                    // Parse hex digits.
                    size_t hexEnd = hexStart;
                    while (hexEnd < l.size()) {
                        char c = l[hexEnd];
                        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                            || (c >= 'A' && c <= 'F')) hexEnd++;
                        else break;
                    }
                    if (hexEnd == hexStart) { pos = hexEnd + 1; continue; }
                    char* ep = nullptr;
                    uint32_t off = (uint32_t) std::strtoul(
                        l.c_str() + hexStart, &ep, 16);
                    if (ep != l.c_str() + hexEnd) { pos = hexEnd; continue; }
                    auto it = proj->structFields.find(off);
                    if (it == proj->structFields.end()) { pos = hexEnd; continue; }
                    // Check if this offset already has an adjacent comment.
                    {
                        size_t probe = hexEnd;
                        while (probe < l.size() && (l[probe] == ' '
                               || l[probe] == ')')) probe++;
                        if (probe + 2 < l.size() && l[probe] == '/'
                            && l[probe + 1] == '*') {
                            pos = hexEnd; continue;
                        }
                    }
                    // Build comment from all candidate fields.
                    std::string comment;
                    if (it->second.size() == 1) {
                        comment = " /* ." + it->second[0].fieldName + " */";
                    } else {
                        comment = " /* ";
                        for (size_t k = 0; k < it->second.size(); k++) {
                            if (k > 0) comment += " | ";
                            comment += "." + it->second[k].fieldName;
                        }
                        comment += " */";
                    }
                    // Insert after the closing `)` if in a deref pattern,
                    // or right after field_HEX.
                    size_t insertAt = hexEnd;
                    if (!isFieldSyntax) {
                        // Skip past the closing `)`.
                        size_t paren = l.find(')', hexEnd);
                        if (paren != std::string::npos) insertAt = paren + 1;
                    }
                    l.insert(insertAt, comment);
                    pos = insertAt + comment.size();
                }
            }
        }

        // ---- TLS slot name annotation ----
        //
        // When the project defines tlsSlots= entries, scan for hex
        // offsets in lines that involve TLS pointer dereferences and
        // append `/* TLS.name */` comments.
        if (proj && !proj->tlsSlots.empty()) {
            for (size_t i = 0; i < lines.size(); i++) {
                if (drop[i]) continue;
                std::string& l = lines[i];
                // Only annotate lines that look like TLS accesses: they
                // contain ThreadLocalStoragePointer, gs:0x58, or a TLS-
                // related variable pattern.
                bool hasTlsHint = (l.find("ThreadLocalStoragePointer") != std::string::npos
                                || l.find("gs:0x58") != std::string::npos
                                || l.find("TlsSlots") != std::string::npos);
                if (!hasTlsHint) continue;
                size_t pos = 0;
                while (pos < l.size()) {
                    size_t hx = l.find("0x", pos);
                    if (hx == std::string::npos) break;
                    size_t hexStart = hx + 2;
                    size_t hexEnd = hexStart;
                    while (hexEnd < l.size()) {
                        char c = l[hexEnd];
                        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                            || (c >= 'A' && c <= 'F')) hexEnd++;
                        else break;
                    }
                    if (hexEnd == hexStart) { pos = hexEnd + 1; continue; }
                    char* ep = nullptr;
                    uint32_t off = (uint32_t) std::strtoul(
                        l.c_str() + hexStart, &ep, 16);
                    if (ep != l.c_str() + hexEnd) { pos = hexEnd; continue; }
                    auto it = proj->tlsSlots.find(off);
                    if (it == proj->tlsSlots.end()) { pos = hexEnd; continue; }
                    // Check if already annotated.
                    {
                        size_t probe = hexEnd;
                        while (probe < l.size() && (l[probe] == ' '
                               || l[probe] == ')')) probe++;
                        if (probe + 2 < l.size() && l[probe] == '/'
                            && l[probe + 1] == '*') {
                            pos = hexEnd; continue;
                        }
                    }
                    std::string comment = " /* TLS." + it->second + " */";
                    // Insert after the closing `)` of the dereference.
                    size_t insertAt = hexEnd;
                    size_t paren = l.find(')', hexEnd);
                    if (paren != std::string::npos) insertAt = paren + 1;
                    l.insert(insertAt, comment);
                    pos = insertAt + comment.size();
                }
            }
        }

        // ---- Call-argument enum annotation ----
        //
        // When the project defines `callAnnotations=` entries, scan for
        // lines that call `sub_<VA>(...)` or a named function whose RVA
        // matches an annotation entry. For each matching callee, find
        // the Nth argument (by counting commas from the open paren) and,
        // if it's a hex literal, look it up in the enum catalog and
        // append `/* enumName.symbol */`.
        if (proj && !proj->callAnnotations.empty()) {
            auto enums = SnapshotProjectEnums();
            if (!enums.empty()) {
                for (size_t i = 0; i < lines.size(); i++) {
                    if (drop[i]) continue;
                    std::string& l = lines[i];
                    // Look for `sub_<HEX>(` pattern.
                    size_t searchPos = 0;
                    while (searchPos < l.size()) {
                        size_t subPos = l.find("sub_", searchPos);
                        if (subPos == std::string::npos) break;
                        // Also accept named function calls — but sub_ is
                        // the primary pattern. Named calls are handled by
                        // checking the funcLabels reverse map below.
                        size_t hexStart = subPos + 4;
                        size_t hexEnd = hexStart;
                        while (hexEnd < l.size()) {
                            char c = l[hexEnd];
                            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                                || (c >= 'A' && c <= 'F')) hexEnd++;
                            else break;
                        }
                        if (hexEnd == hexStart || hexEnd >= l.size()
                            || l[hexEnd] != '(') {
                            searchPos = hexEnd + 1; continue;
                        }
                        // Parse the callee VA from the hex digits.
                        char* ep = nullptr;
                        uint64_t calleeVA = std::strtoull(
                            l.c_str() + hexStart, &ep, 16);
                        if (ep != l.c_str() + hexEnd) {
                            searchPos = hexEnd + 1; continue;
                        }
                        uint32_t calleeRva = 0;
                        if (calleeVA >= imageBase)
                            calleeRva = (uint32_t)(calleeVA - imageBase);
                        else
                            calleeRva = (uint32_t)calleeVA;
                        // Check if any annotations exist for this callee.
                        auto range = proj->callAnnotations.equal_range(calleeRva);
                        if (range.first == range.second) {
                            searchPos = hexEnd + 1; continue;
                        }
                        // Parse the argument list. Start after the '('.
                        size_t openParen = hexEnd; // l[hexEnd] == '('
                        // Find args by counting commas, respecting nesting.
                        std::vector<std::pair<size_t, size_t>> argSpans;
                        int depth = 0;
                        size_t argStart = openParen + 1;
                        for (size_t j = openParen; j < l.size(); j++) {
                            char c = l[j];
                            if (c == '(' || c == '[') depth++;
                            else if (c == ')' || c == ']') {
                                depth--;
                                if (depth == 0) {
                                    argSpans.push_back({ argStart, j });
                                    break;
                                }
                            } else if (c == ',' && depth == 1) {
                                argSpans.push_back({ argStart, j });
                                argStart = j + 1;
                            }
                        }
                        // For each annotation on this callee, check the arg.
                        // Process in reverse argIdx order so insertions
                        // don't invalidate earlier positions.
                        struct PendingInsert { size_t pos; std::string text; };
                        std::vector<PendingInsert> inserts;
                        for (auto it = range.first; it != range.second; ++it) {
                            int ai = it->second.argIdx;
                            const std::string& eName = it->second.enumName;
                            if (ai < 0 || ai >= (int)argSpans.size()) continue;
                            size_t as = argSpans[ai].first;
                            size_t ae = argSpans[ai].second;
                            // Find a hex literal in this arg span.
                            std::string arg = l.substr(as, ae - as);
                            // Trim leading whitespace.
                            size_t trimL = 0;
                            while (trimL < arg.size() && arg[trimL] == ' ') trimL++;
                            // Look for 0x<HEX>.
                            size_t hx = arg.find("0x", trimL);
                            if (hx == std::string::npos) hx = arg.find("0X", trimL);
                            if (hx == std::string::npos) continue;
                            size_t hs = hx + 2, he = hs;
                            while (he < arg.size()) {
                                char c2 = arg[he];
                                if ((c2 >= '0' && c2 <= '9') || (c2 >= 'a' && c2 <= 'f')
                                    || (c2 >= 'A' && c2 <= 'F')) he++;
                                else break;
                            }
                            if (he == hs) continue;
                            // Check the arg is ONLY the hex literal (with optional
                            // cast/spaces). Accept patterns like `(uint)0xN` or
                            // plain `0xN`.
                            uint64_t val = std::strtoull(
                                arg.c_str() + hs, nullptr, 16);
                            // Look up in enum catalog, filtering to the
                            // requested enum name.
                            auto er = enums.equal_range(val);
                            std::string sym;
                            for (auto eit = er.first; eit != er.second; ++eit) {
                                if (eit->second.enumName == eName) {
                                    sym = eit->second.symbol; break;
                                }
                            }
                            if (sym.empty()) continue;
                            // Already annotated?
                            size_t hexEndInLine = as + hx + 2 + (he - hs);
                            if (hexEndInLine < l.size() && l[hexEndInLine] == ' '
                                && hexEndInLine + 2 < l.size()
                                && l[hexEndInLine + 1] == '/'
                                && l[hexEndInLine + 2] == '*') continue;
                            std::string comment = " /* " + eName + "." + sym + " */";
                            inserts.push_back({ hexEndInLine, comment });
                        }
                        // Apply inserts in reverse position order.
                        std::sort(inserts.begin(), inserts.end(),
                            [](const PendingInsert& a, const PendingInsert& b) {
                                return a.pos > b.pos;
                            });
                        for (auto& ins : inserts) {
                            l.insert(ins.pos, ins.text);
                        }
                        searchPos = hexEnd + 1;
                    }
                }
            }
        }

        // ---- Unrolled loop folding ----
        //
        // Detect runs of 4+ consecutive non-dropped lines that are
        // identical except for one numeric literal changing by a constant
        // stride. Collapse into the first line plus a summary comment.
        if (withContext) {
            // Build a template from a line by replacing all hex/decimal
            // number literals with a placeholder `\x01`. Returns the
            // template string and the list of extracted numeric values.
            auto extractTemplate = [](const std::string& s,
                                      std::vector<uint64_t>& nums)
                -> std::string {
                nums.clear();
                std::string tmpl;
                tmpl.reserve(s.size());
                size_t i = 0;
                while (i < s.size()) {
                    // Skip into `//` comments — don't templatise them.
                    if (s[i] == '/' && i + 1 < s.size() && s[i + 1] == '/') {
                        tmpl += s.substr(i);
                        break;
                    }
                    // Hex literal: 0x[0-9a-fA-F]+
                    if (s[i] == '0' && i + 1 < s.size()
                        && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
                        size_t hs = i + 2, he = hs;
                        while (he < s.size()) {
                            char c = s[he];
                            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                                || (c >= 'A' && c <= 'F')) he++;
                            else break;
                        }
                        if (he > hs) {
                            char* ep = nullptr;
                            uint64_t v = std::strtoull(
                                s.c_str() + hs, &ep, 16);
                            nums.push_back(v);
                            tmpl += '\x01';
                            i = he;
                            continue;
                        }
                    }
                    // Decimal literal (preceded by non-alnum to avoid
                    // matching variable names like `lVar14`).
                    if (s[i] >= '0' && s[i] <= '9'
                        && (i == 0 || (!std::isalnum((unsigned char)s[i-1])
                                       && s[i-1] != '_'))) {
                        size_t ds = i, de = ds;
                        while (de < s.size() && s[de] >= '0' && s[de] <= '9')
                            de++;
                        // Only treat as a standalone number if followed
                        // by a non-identifier char.
                        if (de < s.size() && (std::isalpha((unsigned char)s[de])
                                              || s[de] == '_')) {
                            tmpl += s[i];
                            i++;
                            continue;
                        }
                        char* ep = nullptr;
                        uint64_t v = std::strtoull(
                            s.c_str() + ds, &ep, 10);
                        nums.push_back(v);
                        tmpl += '\x01';
                        i = de;
                        continue;
                    }
                    tmpl += s[i];
                    i++;
                }
                return tmpl;
            };

            size_t i = 0;
            while (i < lines.size()) {
                if (drop[i] || lines[i].find_first_not_of(" \t") == std::string::npos) {
                    i++; continue;
                }
                std::vector<uint64_t> numsI;
                std::string tmplI = extractTemplate(lines[i], numsI);
                if (numsI.empty()) { i++; continue; }
                // Collect a run of lines with the same template.
                std::vector<size_t> runIdxs;
                runIdxs.push_back(i);
                std::vector<std::vector<uint64_t>> runNums;
                runNums.push_back(numsI);
                size_t j = i + 1;
                while (j < lines.size()) {
                    if (drop[j] || lines[j].find_first_not_of(" \t") == std::string::npos) {
                        j++; continue;
                    }
                    std::vector<uint64_t> numsJ;
                    std::string tmplJ = extractTemplate(lines[j], numsJ);
                    if (tmplJ != tmplI || numsJ.size() != numsI.size()) break;
                    runIdxs.push_back(j);
                    runNums.push_back(numsJ);
                    j++;
                }
                if (runIdxs.size() < 4) { i = j; continue; }
                // Find which numeric slot varies. Must be exactly ONE
                // slot changing by a constant stride.
                int varySlot = -1;
                int varyCount = 0;
                for (size_t s = 0; s < numsI.size(); s++) {
                    bool varies = false;
                    for (size_t r = 1; r < runNums.size(); r++) {
                        if (runNums[r][s] != runNums[0][s]) {
                            varies = true; break;
                        }
                    }
                    if (varies) { varySlot = (int)s; varyCount++; }
                }
                if (varyCount != 1 || varySlot < 0) { i = j; continue; }
                // Check constant stride.
                int64_t stride = (int64_t)(runNums[1][varySlot]
                                         - runNums[0][varySlot]);
                if (stride == 0) { i = j; continue; }
                bool constStride = true;
                for (size_t r = 2; r < runNums.size(); r++) {
                    if ((int64_t)(runNums[r][varySlot]
                                - runNums[r-1][varySlot]) != stride) {
                        constStride = false; break;
                    }
                }
                if (!constStride) { i = j; continue; }
                // Fold: keep the first line, replace lines[runIdxs[1]]
                // with a summary comment, drop the rest.
                uint64_t lastVal = runNums.back()[varySlot];
                size_t n = runIdxs.size();
                // Determine indent from the first line.
                std::string indent;
                {
                    const std::string& fl = lines[runIdxs[0]];
                    size_t ws = 0;
                    while (ws < fl.size()
                           && (fl[ws] == ' ' || fl[ws] == '\t')) ws++;
                    indent = fl.substr(0, ws);
                }
                char buf[128];
                std::snprintf(buf, sizeof(buf),
                    "%s// ... repeated %zu times (stride 0x%llX, last offset 0x%llX)",
                    indent.c_str(), (size_t)n,
                    (unsigned long long)(stride >= 0 ? stride : -stride),
                    (unsigned long long)lastVal);
                lines[runIdxs[1]] = buf;
                for (size_t r = 2; r < runIdxs.size(); r++) {
                    drop[runIdxs[r]] = 1;
                }
                i = j;
            }
        }

        // Reassemble.
        std::string out2;
        out2.reserve(body.size());
        for (size_t i = 0; i < lines.size(); i++) {
            if (drop[i]) continue;
            out2 += lines[i];
            out2 += "\n";
        }
        body = std::move(out2);
    }

    // ---- SEH __try/__except annotation (T2.3) ----
    //
    // If we parsed any SEH scope entries from the UNWIND_INFO, annotate the
    // decompile output with __try { ... } __except(...) { ... } wrappers.
    // Works on the textual line stream: for each scope entry we locate the
    // bb label whose VA matches the scope's tryBeginRva, tryEndRva, and
    // jumpTargetRva, then insert structural lines around them.
    //
    // Conservative: if any scope address doesn't correspond to a known bb
    // label, we skip that scope entry (rather than guessing).
    if (clean && !sehScopes.empty()) {
        // Build reverse label map: label name → VA.
        std::map<std::string, uint64_t> labelToVa;
        for (auto& [va, name] : labelOf) {
            labelToVa[name] = va;
        }

        // Split body into lines.
        std::vector<std::string> sehLines;
        {
            size_t s = 0;
            for (size_t i = 0; i <= body.size(); i++) {
                if (i == body.size() || body[i] == '\n') {
                    sehLines.push_back(body.substr(s, i - s));
                    s = i + 1;
                }
            }
            if (!sehLines.empty() && sehLines.back().empty())
                sehLines.pop_back();
        }

        // For each line, determine if it's a bb label and record the VA.
        // lineVa[i] = the VA of the bb label on line i, or 0 if not a label.
        std::vector<uint64_t> lineVa(sehLines.size(), 0);
        for (size_t i = 0; i < sehLines.size(); i++) {
            const std::string& ln = sehLines[i];
            // Trim leading whitespace.
            size_t ws = 0;
            while (ws < ln.size() && (ln[ws] == ' ' || ln[ws] == '\t')) ws++;
            std::string trimmed = ln.substr(ws);
            // Match `bb_N:` / `loc_X:` or with trailing `// ...` — extract the label name.
            if (trimmed.size() >= 4
                && (trimmed.rfind("bb_", 0) == 0 || trimmed.rfind("loc_", 0) == 0)) {
                size_t colon = trimmed.find(':');
                if (colon != std::string::npos && colon > 0) {
                    std::string label = trimmed.substr(0, colon);
                    auto it = labelToVa.find(label);
                    if (it != labelToVa.end()) {
                        lineVa[i] = it->second;
                    }
                }
            }
        }

        // Process each SEH scope. We insert annotation lines around the
        // try and except regions. To avoid index invalidation from
        // insertions, we collect all insertions first and apply them in
        // reverse order (highest line index first).
        struct SehInsert {
            size_t lineIdx;       // insert BEFORE this line
            std::string text;
        };
        std::vector<SehInsert> inserts;

        for (auto& sc : sehScopes) {
            uint64_t tryBeginVa = imageBase + sc.tryBeginRva;
            uint64_t tryEndVa   = imageBase + sc.tryEndRva;
            uint64_t exceptVa   = imageBase + sc.jumpTargetRva;

            // Find the line indices for try-begin, try-end, and except.
            int64_t tryBeginLine = -1;
            int64_t tryEndLine   = -1;
            int64_t exceptLine   = -1;
            for (size_t i = 0; i < sehLines.size(); i++) {
                if (lineVa[i] == tryBeginVa) tryBeginLine = (int64_t)i;
                if (lineVa[i] == tryEndVa)   tryEndLine   = (int64_t)i;
                if (lineVa[i] == exceptVa)   exceptLine   = (int64_t)i;
            }

            // If try-begin and except are not found, skip.
            if (tryBeginLine < 0 || exceptLine < 0) continue;

            // If tryEndLine is not found (the try-end address may not have
            // its own bb label — it could be the same as the except entry
            // or an address that wasn't a branch target), try the except
            // line as the boundary.
            if (tryEndLine < 0) tryEndLine = exceptLine;

            // Determine the filter text.
            std::string filterText;
            if (sc.handlerRva == 1) {
                filterText = "EXCEPTION_EXECUTE_HANDLER";
            } else {
                // The handler is a filter expression function. Try to
                // resolve its name from project labels, then fall back
                // to showing the RVA.
                bool filterNamed = false;
                if (proj) {
                    auto fi = proj->funcLabels.find(sc.handlerRva);
                    if (fi != proj->funcLabels.end() && !fi->second.empty()) {
                        filterText = fi->second + "()";
                        filterNamed = true;
                    }
                }
                if (!filterNamed) {
                    char buf[48];
                    std::snprintf(buf, sizeof(buf), "filter_0x%X",
                                  (unsigned)sc.handlerRva);
                    filterText = buf;
                }
            }

            // Determine indentation from the try-begin line.
            std::string indent;
            {
                const std::string& ref = sehLines[(size_t)tryBeginLine];
                size_t k = 0;
                while (k < ref.size() && (ref[k] == ' ' || ref[k] == '\t'))
                    k++;
                indent = ref.substr(0, k);
            }

            // Find where the __except body ends. Look for the next bb label
            // after exceptLine that is NOT within the except region, or the
            // end of the function. For simplicity, find the next label line
            // after exceptLine.
            int64_t exceptEndLine = -1;
            for (size_t i = (size_t)exceptLine + 1; i < sehLines.size(); i++) {
                if (lineVa[i] != 0) {
                    exceptEndLine = (int64_t)i;
                    break;
                }
            }

            // Insert: `__try {` before the try-begin label.
            inserts.push_back({ (size_t)tryBeginLine,
                                indent + "__try {" });

            // Insert: `} __except(filter) {` before the try-end label.
            inserts.push_back({ (size_t)tryEndLine,
                                indent + "} __except(" + filterText + ") {" });

            // Insert: `}` to close the __except block. If we found a label
            // after the except region, insert before it; otherwise append
            // at the end.
            if (exceptEndLine >= 0) {
                inserts.push_back({ (size_t)exceptEndLine,
                                    indent + "} // end __except" });
            }
        }

        if (!inserts.empty()) {
            // Sort by line index descending so insertions don't shift
            // earlier indices.
            std::sort(inserts.begin(), inserts.end(),
                      [](const SehInsert& a, const SehInsert& b) {
                          return a.lineIdx > b.lineIdx;
                      });
            for (auto& si : inserts) {
                if (si.lineIdx <= sehLines.size()) {
                    sehLines.insert(sehLines.begin() + (int64_t)si.lineIdx,
                                    si.text);
                }
            }

            // Reassemble.
            std::string sehOut;
            sehOut.reserve(body.size() + inserts.size() * 40);
            for (auto& l : sehLines) {
                sehOut += l;
                sehOut += '\n';
            }
            body = std::move(sehOut);
        }
    }

    // ---- Stray-brace rebalancer ----
    //
    // Closes complaint #7 / task #152. The line-based emitter occasionally
    // writes a function-closing `}` mid-body — typically after the first
    // `return` of a multi-tail function — leaving the remaining BBs at
    // file scope with depth 0 and zero indentation. The fix:
    //
    //   1. Scan top-level `}` lines (i.e. lines that are just whitespace
    //      followed by `}` with no other token).
    //   2. Track running depth: each `{`-only line increases depth, each
    //      `}`-only line decreases. Mixed lines are left alone.
    //   3. If a `}` would drop depth to 0 but there are still
    //      non-blank/non-comment code lines AFTER it, that `}` is the
    //      stray brace — drop it.
    //   4. After the scan, if final depth > 0 (unclosed function), append
    //      one closing `}` to restore balance.
    //
    // Conservative: never touches `}` that closes a do-while, an if-else
    // continuation, or a switch case. Only single-`}` lines.
    if (clean) {
        std::vector<std::string> lines;
        {
            size_t s = 0;
            for (size_t i = 0; i <= body.size(); i++) {
                if (i == body.size() || body[i] == '\n') {
                    lines.push_back(body.substr(s, i - s));
                    s = i + 1;
                }
            }
            if (!lines.empty() && lines.back().empty()) lines.pop_back();
        }

        auto isCloseOnly = [](const std::string& s) -> bool {
            size_t i = 0;
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
            if (i >= s.size() || s[i] != '}') return false;
            i++;
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
            return i == s.size();
        };
        auto isOpenAtEnd = [](const std::string& s) -> bool {
            // Lines ending with `{` (possibly followed by whitespace).
            int i = (int) s.size() - 1;
            while (i >= 0 && (s[i] == ' ' || s[i] == '\t')) i--;
            return i >= 0 && s[i] == '{';
        };
        auto isLabel = [](const std::string& s) -> bool {
            // Lines like `bb_5:` or `case 0x11:` — they aren't code that
            // requires a function scope to make sense at depth-0, but we
            // still consider them "content" for the purposes of detecting
            // a stray close.
            size_t i = 0;
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
            return i < s.size();
        };

        // Per-line delta to depth. Count `{` and `}` (excluding ones
        // inside `//` line comments). Mixed lines like `} else {` or
        // `} while(...);` contribute 0 (balanced); lone `}` lines
        // contribute -1, lone `{` (or trailing `{`) lines contribute +1.
        std::vector<int> delta(lines.size(), 0);
        auto countBraces = [](const std::string& s) -> int {
            int d = 0;
            for (size_t i = 0; i < s.size(); i++) {
                if (s[i] == '/' && i + 1 < s.size() && s[i+1] == '/') break;
                if (s[i] == '{') d++;
                else if (s[i] == '}') d--;
            }
            return d;
        };
        for (size_t i = 0; i < lines.size(); i++) {
            delta[i] = countBraces(lines[i]);
        }
        // Find function-open: first `{`-only-ish line at column 0.
        int depth = 0;
        int funcOpenIdx = -1;
        for (size_t i = 0; i < lines.size(); i++) {
            if (delta[i] == +1 && funcOpenIdx < 0) {
                funcOpenIdx = (int) i;
                depth = 1;
                continue;
            }
            if (funcOpenIdx < 0) continue;
            int d = depth + delta[i];
            // Stray-close detection: only act on lone `}` lines (the
            // structurer rarely emits balanced or open-close-mixed lines
            // that happen to land at depth-0 spuriously).
            if (isCloseOnly(lines[i]) && delta[i] == -1 && d == 0) {
                bool hasTail = false;
                for (size_t k = i + 1; k < lines.size(); k++) {
                    if (lines[k].empty()) continue;
                    if (isLabel(lines[k])) { hasTail = true; break; }
                }
                if (hasTail) {
                    // Stray — drop, depth stays at 1.
                    lines[i].clear();
                    delta[i] = 0;
                    continue;
                }
            }
            depth = d;
        }
        // If we never closed the function, append a final `}`.
        if (funcOpenIdx >= 0 && depth > 0) {
            for (int k = 0; k < depth; k++) lines.push_back("}");
        }
        // Reassemble.
        std::string out3;
        out3.reserve(body.size() + 4);
        for (auto& l : lines) {
            // Skip the all-blank lines we created when dropping strays
            // (and adjacent runs of three+ blanks).
            out3 += l;
            out3 += '\n';
        }
        body = std::move(out3);
    }

    // Free per-insn allocations. Don't close the Capstone handle —
    // it's shared via t_sharedCs and persists for the worker thread's
    // lifetime.
    for (auto& [addr, ins] : insnAt) cs_free(ins, 1);

    // Run plugin decompile-hooks in registration order. Each hook gets
    // the previous output and returns a (possibly mutated) version.
    // Misbehaving hooks are isolated by ApplyDecompileHooks.
    {
        ReverseMe::DecompileContext ctx;
        ctx.moduleName = moduleName;
        ctx.rva        = (uint32_t) rva;
        ctx.imageBase  = imageBase;
        ctx.dllPath    = diskPath;
        body = PluginHost::ApplyDecompileHooks(ctx, std::move(body));
    }
    out = std::move(body);
    return true;
}

void SetProjectPath(const std::string& projPath) {
    std::lock_guard<std::mutex> lk(g_projMu);
    g_projPath        = ResolveProjPath(projPath);
    g_projEnvChecked  = true;  // explicit set overrides env var
    g_projCache.clear();
}

std::map<uint32_t, std::string> GetProjectFuncLabels(
    const std::string& moduleName) {
    std::lock_guard<std::mutex> lk(g_projMu);
    // Auto-detect project path from REVERSEME_PROJECT / LOCALAPPDATA.
    if (!g_projEnvChecked) {
        g_projEnvChecked = true;
        char* env = rm_dupenv("REVERSEME_PROJECT");
        if (env && *env) {
            g_projPath = ResolveProjPath(env);
        }
        if (env) free(env);
        if (g_projPath.empty()) {
            // Newest *.proj in the project store. Windows walked the dir with
            // FindFirstFileA + CompareFileTime; the Linux port uses
            // opendir/readdir + fnmatch("*.proj") + stat().st_mtime.
            std::string projDir = CliProjectsDir();
            DIR* d = opendir(projDir.c_str());
            if (d) {
                time_t bestMtime = 0; std::string bestName;
                struct dirent* de;
                while ((de = readdir(d)) != nullptr) {
                    if (fnmatch("*.proj", de->d_name, 0) != 0) continue;
                    std::string full = projDir + "/" + de->d_name;
                    struct stat st{};
                    if (stat(full.c_str(), &st) != 0) continue;
                    if (bestName.empty() || st.st_mtime > bestMtime) {
                        bestMtime = st.st_mtime;
                        bestName  = de->d_name;
                    }
                }
                closedir(d);
                if (!bestName.empty())
                    g_projPath = projDir + "/" + bestName;
            }
        }
    }
    if (g_projPath.empty()) return {};
    std::string key = g_projPath + "|" + moduleName;
    auto it = g_projCache.find(key);
    if (it != g_projCache.end())
        return it->second.funcLabels;
    ProjectSymbols ps;
    LoadProjectFor(g_projPath, moduleName, ps);
    ps.loaded = true;
    g_projCache[key] = ps;
    return ps.funcLabels;
}

// Same resolution path as GetProjectFuncLabels, but returns the project's
// DATA labels (named globals). Used by `digest`/`explain` to surface globals
// a function references by the user's name instead of g_DAT_<rva>.
std::map<uint32_t, std::string> GetProjectDataLabels(
    const std::string& moduleName) {
    GetProjectFuncLabels(moduleName);   // resolve path + populate the cache
    std::lock_guard<std::mutex> lk(g_projMu);
    if (g_projPath.empty()) return {};
    auto it = g_projCache.find(g_projPath + "|" + moduleName);
    if (it != g_projCache.end()) return it->second.dataLabels;
    return {};
}

// ---------------------------------------------------------------
// Cross-module caller lookup from [xmod] blocks in the .proj file.
// ---------------------------------------------------------------

// Persistent cache: populated once per (projPath, module, rva) query.
struct XmodCacheEntry {
    std::string projPath;
    // target module (lowered, no ext) -> rva -> callers
    std::map<std::string, std::map<uint32_t, std::vector<CrossModuleCaller>>> byModule;
    bool loaded = false;
};
static XmodCacheEntry g_xmodCache;

static void LoadXmodCacheLocked() {
    if (g_xmodCache.loaded && g_xmodCache.projPath == g_projPath)
        return;
    g_xmodCache.loaded   = true;
    g_xmodCache.projPath = g_projPath;
    g_xmodCache.byModule.clear();
    if (g_projPath.empty()) return;
    std::ifstream f(g_projPath);
    if (!f) return;
    // Which binary block are we in? Track the module name.
    std::string curModule;
    bool inBinary = false;
    bool inXmod   = false;
    CrossModuleCaller cur;
    std::string curTarget;

    auto flushXmod = [&]() {
        if (!inXmod || curTarget.empty()) { inXmod = false; return; }
        std::string tKey = LowerNoExt(curTarget);
        g_xmodCache.byModule[tKey][cur.thunkRva]; // ensure entry (unused here)
        // We need the target RVA, not the thunk RVA.
        // Re-read: we store by targetRva (the RVA that matters for lookup).
        inXmod = false;
    };

    // Simpler two-pass approach: accumulate all xmod entries then index.
    struct RawXmod {
        std::string callerModule;
        uint32_t    thunkRva  = 0;
        std::string targetModule;
        uint32_t    targetRva = 0;
        std::string apiName;
    };
    std::vector<RawXmod> allXmod;
    RawXmod building;
    bool buildingXmod = false;

    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line == "[xmod]") {
            if (buildingXmod && !building.targetModule.empty()) {
                allXmod.push_back(building);
            }
            building = {};
            buildingXmod = true;
            continue;
        }
        if (!line.empty() && line.front() == '[') {
            if (buildingXmod && !building.targetModule.empty()) {
                allXmod.push_back(building);
            }
            buildingXmod = false;
            continue;
        }
        if (!buildingXmod) continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        if      (k == "cm") building.callerModule = v;
        else if (k == "tr") building.thunkRva  = (uint32_t)std::strtoul(v.c_str(), nullptr, 16);
        else if (k == "tm") building.targetModule = v;
        else if (k == "ta") building.targetRva = (uint32_t)std::strtoul(v.c_str(), nullptr, 16);
        else if (k == "an") building.apiName   = v;
    }
    if (buildingXmod && !building.targetModule.empty()) {
        allXmod.push_back(building);
    }
    // Index by target module + target RVA.
    for (auto& x : allXmod) {
        std::string tKey = LowerNoExt(x.targetModule);
        CrossModuleCaller c;
        c.callerModule = x.callerModule;
        c.thunkRva     = x.thunkRva;
        c.apiName      = x.apiName;
        g_xmodCache.byModule[tKey][x.targetRva].push_back(std::move(c));
    }
}

std::vector<CrossModuleCaller> GetCrossModuleCallers(
    const std::string& moduleName, uint32_t rva) {
    std::lock_guard<std::mutex> lk(g_projMu);
    // Ensure project path is resolved (env var fallback).
    if (!g_projEnvChecked) {
        char* env = rm_dupenv("REVERSEME_PROJECT");
        if (env && *env) {
            g_projPath = ResolveProjPath(env);
        }
        if (env) free(env);
        g_projEnvChecked = true;
    }
    LoadXmodCacheLocked();
    std::string key = LowerNoExt(moduleName);
    auto it = g_xmodCache.byModule.find(key);
    if (it == g_xmodCache.byModule.end()) return {};
    auto it2 = it->second.find(rva);
    if (it2 == it->second.end()) return {};
    return it2->second;
}

}  // namespace NativeDecompile
