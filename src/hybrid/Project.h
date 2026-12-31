#pragma once
// hybrid/Project.h -- persistent, multi-class takeover project. Functions are grouped into user-named CLASSES, one shared src.c per class,
// accumulated across runs. JSON via rm_json; the module facts come from self-exec'ing the reverseme binary
// (`funcs --all`, `decompile-all`, `emit` -- the binary, NOT python); the takeover reuses the native engine.
#include "Build.h"
#include "Chunker.h"
#include "Classify.h"
#include "EmitAsm.h"
#include "Image.h"
#include "Pe.h"
#include "PeWrite.h"
#include "Plan.h"
#include "Symbols.h"
#include "Toolchain.h"
#include "Unit.h"
#include "rm_json.h"
#include <cstdio>
#include <deque>
#include <filesystem>
#include <map>
#include <regex>
#include <stdexcept>
#include <string>
#include <vector>

namespace hybrid {

namespace hfs = std::filesystem;
struct ProjectError : std::runtime_error { using std::runtime_error::runtime_error; };

inline bool ReadJsonFile(const std::string& path, rmjson::Value& v) {
    std::string text; if (!ReadFileText(path, text)) return false;
    rmjson::Parser p(text); std::string err; return p.Parse(v, err);
}
inline bool WriteJsonFile(const std::string& path, const rmjson::Value& v) {
    return WriteFileText(path, rmjson::Dump(v) + "\n");
}

struct ClassGroup {
    std::string dir;
    std::string name;
    std::string metaPath() const { return dir + "/class.json"; }
    std::string srcPath() const { return dir + "/src.c"; }
    bool exists() const { std::error_code ec; return hfs::is_directory(dir, ec); }
    rmjson::Value load() const {
        rmjson::Value v;
        if (!ReadJsonFile(metaPath(), v)) { rmjson::Object o; o["name"] = name; o["description"] = std::string(); o["functions"] = rmjson::Array{}; return rmjson::Value(o); }
        return v;
    }
    void save(const rmjson::Value& meta) const { WriteJsonFile(metaPath(), meta); }
    std::vector<std::string> functions() const {
        std::vector<std::string> out; rmjson::Value v = load();
        for (auto& f : v["functions"].a) out.push_back(f.s);
        return out;
    }
};

class Project {
public:
    std::string dir;
    explicit Project(const std::string& d) { std::error_code ec; dir = hfs::absolute(d, ec).string(); }

    std::string metaPath() const { return dir + "/project.json"; }
    std::string rvasPath() const { return dir + "/rvas.txt"; }
    std::string decompDir() const { return dir + "/decomp"; }
    std::string classesDir() const { return dir + "/classes"; }
    bool exists() const { std::error_code ec; return hfs::exists(metaPath(), ec); }

    rmjson::Value load() const {
        rmjson::Value v;
        if (!ReadJsonFile(metaPath(), v)) throw ProjectError("no project at " + dir + " (run `init` first)");
        return v;
    }

    void init(const std::string& moduleName, const std::string& modulePath) {
        if (exists()) throw ProjectError("a project already exists at " + dir);
        std::error_code ec; hfs::create_directories(classesDir(), ec);
        rmjson::Object o; o["module"] = moduleName; o["module_path"] = hfs::absolute(modulePath, ec).string();
        WriteJsonFile(metaPath(), rmjson::Value(o));
        std::ofstream(rvasPath(), std::ios::app).close();
    }

    std::vector<std::string> classNames() const {
        std::vector<std::string> out; std::error_code ec;
        if (!hfs::is_directory(classesDir(), ec)) return out;
        for (auto& e : hfs::directory_iterator(classesDir(), ec)) if (e.is_directory(ec)) out.push_back(e.path().filename().string());
        std::sort(out.begin(), out.end());
        return out;
    }
    ClassGroup getClass(const std::string& name) const { return ClassGroup{ classesDir() + "/" + name, name }; }

    ClassGroup addClass(const std::string& name, const std::string& description) {
        if (!std::regex_match(name, std::regex(R"([A-Za-z_][A-Za-z0-9_]*)"))) throw ProjectError("class name '" + name + "' must look like a C identifier");
        ClassGroup c = getClass(name);
        if (c.exists()) throw ProjectError("class '" + name + "' already exists");
        std::error_code ec; hfs::create_directories(c.dir, ec);
        rmjson::Object o; o["name"] = name; o["description"] = description; o["functions"] = rmjson::Array{};
        c.save(rmjson::Value(o));
        std::string hdr = "/* " + name + "/src.c -- class \"" + name + "\"" + (description.empty() ? "" : (": " + description)) +
            ". Functions are appended here once, on first `add`; this\n"
            " * file is yours after that -- edit freely. Built with -I <project>/decomp, so externs.h,\n"
            " * prelude.h and types.h (if any) resolve as plain includes. */\n#include \"externs.h\"\n\n";
        WriteFileText(c.srcPath(), hdr);
        return c;
    }

    std::string findClassOf(const std::string& fn) const {
        for (auto& n : classNames()) { auto fs = getClass(n).functions(); if (std::find(fs.begin(), fs.end(), fn) != fs.end()) return n; }
        return "";
    }

    std::vector<std::string> allRvas() const {
        std::vector<std::string> out; std::string text;
        if (!ReadFileText(rvasPath(), text)) return out;
        size_t p = 0; while (p <= text.size()) { size_t nl = text.find('\n', p); std::string ln = text.substr(p, nl == std::string::npos ? std::string::npos : nl - p);
            size_t a = ln.find_first_not_of(" \t\r"); if (a != std::string::npos) ln = ln.substr(a); size_t b = ln.find_last_not_of(" \t\r"); if (b != std::string::npos) ln = ln.substr(0, b + 1);
            if (!ln.empty() && ln[0] != '#') out.push_back(ln);
            if (nl == std::string::npos) break; p = nl + 1; }
        return out;
    }

    // ---- self-exec of the reverseme binary ----
    std::vector<FuncRow> funcsAll(const std::string& self, const std::string& module, const std::string& modulePath) const {
        std::string out;
        int rc = RunCaptureOut({ self, "funcs", module, "--all", "--dll", modulePath }, out);
        if (rc != 0) throw ProjectError("funcs --all failed (code " + std::to_string(rc) + ")");
        WriteFileText(dir + "/funcs_all.txt", out);
        std::vector<uint8_t> raw; if (!ReadFileBytes(modulePath, raw)) throw ProjectError("cannot read " + modulePath);
        PE pe(raw);
        return ReadFuncsText(out, pe.base);
    }

    uint32_t resolveRva(const std::string& self, const std::string& module, const std::string& modulePath, const std::string& fn) const {
        for (auto& f : funcsAll(self, module, modulePath)) if (f.name == fn) return f.rva;
        throw ProjectError("'" + fn + "' is not a function name `funcs --all` knows for " + module);
    }

    void refreshDecomp(const std::string& self, const std::string& module, const std::string& /*modulePath*/) const {
        std::error_code ec; hfs::create_directories(decompDir(), ec);
        std::string out;
        int rc = RunCaptureOut({ self, "decompile-all", module, "--out", decompDir(), "--list", rvasPath(), "--jobs", "4" }, out);
        if (rc != 0) throw ProjectError("decompile-all failed (code " + std::to_string(rc) + ")");
        rc = RunCaptureOut({ self, "emit", module, "--out", decompDir() }, out);
        if (rc != 0) throw ProjectError("emit failed (code " + std::to_string(rc) + ")");
    }

    // pull one function's `/* 0x.. */\n<sig>\n{...}` block out of decomp/src/*.c by brace matching.
    std::string extractFunction(const std::string& fn) const {
        std::string srcDir = decompDir() + "/src"; std::error_code ec;
        if (!hfs::is_directory(srcDir, ec)) return "";
        std::regex sigRe("\\b" + std::string(fn) + "\\s*\\(");
        std::vector<std::string> files;
        for (auto& e : hfs::directory_iterator(srcDir, ec)) if (e.path().extension() == ".c") files.push_back(e.path().string());
        std::sort(files.begin(), files.end());
        for (auto& path : files) {
            std::string text; if (!ReadFileText(path, text)) continue;
            std::vector<std::string> lines; size_t p = 0;
            while (p <= text.size()) { size_t nl = text.find('\n', p); lines.push_back(text.substr(p, nl == std::string::npos ? std::string::npos : nl - p + 1)); if (nl == std::string::npos) break; p = nl + 1; }
            for (size_t i = 0; i + 1 < lines.size(); ++i) {
                std::string trimmed = lines[i]; size_t a = trimmed.find_first_not_of(" \t"); if (a != std::string::npos) trimmed = trimmed.substr(a);
                if (trimmed.rfind("/* 0x", 0) == 0 && std::regex_search(lines[i + 1], sigRe)) {
                    int depth = 0; bool opened = false;
                    for (size_t j = i + 1; j < lines.size(); ++j) {
                        for (char ch : lines[j]) { if (ch == '{') { ++depth; opened = true; } else if (ch == '}') --depth; }
                        if (opened && depth == 0) { std::string body; for (size_t k = i; k <= j; ++k) body += lines[k]; return body; }
                    }
                }
            }
        }
        return "";
    }

    // returns "added" | "already in this class"; throws ProjectError otherwise.
    std::string addFunction(const std::string& self, const std::string& className, const std::string& fn) {
        ClassGroup c = getClass(className);
        if (!c.exists()) throw ProjectError("no class '" + className + "' -- run `class-add " + className + "` first");
        std::string owner = findClassOf(fn);
        if (owner == className) return "already in this class";
        if (!owner.empty()) throw ProjectError("'" + fn + "' is already in class '" + owner + "'");
        rmjson::Value meta = load();
        std::string module = meta["module"].s, modulePath = meta["module_path"].s;
        uint32_t rva = resolveRva(self, module, modulePath, fn);
        std::vector<std::string> rvas = allRvas();
        char hx[32]; snprintf(hx, sizeof hx, "0x%X", rva); std::string rvaHex = hx;
        if (std::find(rvas.begin(), rvas.end(), rvaHex) == rvas.end()) {
            rvas.push_back(rvaHex); std::string body; for (auto& r : rvas) { body += r; body += "\n"; } WriteFileText(rvasPath(), body);
        }
        refreshDecomp(self, module, modulePath);
        std::string fbody = extractFunction(fn);
        if (fbody.empty()) throw ProjectError("'" + fn + "' was decompiled but its body wasn't found in decomp/src");
        { std::ofstream f(c.srcPath(), std::ios::app); while (!fbody.empty() && (fbody.back() == '\n' || fbody.back() == ' ' || fbody.back() == '\t')) fbody.pop_back(); f << fbody << "\n"; }
        rmjson::Value cmeta = c.load(); cmeta.o["functions"].a.push_back(rmjson::Value(fn)); c.save(cmeta);
        return "added";
    }

    std::vector<std::pair<std::string, std::string>> status() const {
        std::vector<std::pair<std::string, std::string>> out;
        for (auto& n : classNames()) for (auto& fn : getClass(n).functions()) out.push_back({ n, fn });
        return out;
    }
};

// REVERSEME_ROOT / REVERSEME_ANNOT_DIR under the project dir (never the user's real store), set in-process
// so self-exec'd children inherit them; append the module->path line to dllpaths.txt.
inline void ProvisionEnv(const Project& p, const std::string& module, const std::string& modulePath) {
    std::string root = p.dir + "/root", annot = p.dir + "/annot";
    std::error_code ec; hfs::create_directories(root + "/.reverseme", ec); hfs::create_directories(annot, ec);
    std::string dllpaths = root + "/.reverseme/dllpaths.txt";
    std::string line = module + "\t" + modulePath + "\n", existing;
    ReadFileText(dllpaths, existing);
    if (existing.find(line) == std::string::npos) { std::ofstream f(dllpaths, std::ios::app); f << line; }
#ifdef _WIN32
    _putenv_s("REVERSEME_ROOT", root.c_str()); _putenv_s("REVERSEME_ANNOT_DIR", annot.c_str());
#else
    setenv("REVERSEME_ROOT", root.c_str(), 1); setenv("REVERSEME_ANNOT_DIR", annot.c_str(), 1);
#endif
}

// ---- the `hybrid project <sub>` command handlers (port of project_cli.py) ----

inline int ProjectInit(const std::string& projectDir, const std::string& module, const std::string& dll) {
    Project p(projectDir);
    try { p.init(module, dll); } catch (const ProjectError& e) { fprintf(stderr, "init: %s\n", e.what()); return 2; }
    std::error_code ec;
    printf("initialised %s for %s (%s)\n", projectDir.c_str(), module.c_str(), hfs::absolute(dll, ec).string().c_str());
    return 0;
}

inline int ProjectClassAdd(const std::string& projectDir, const std::string& name, const std::string& desc) {
    Project p(projectDir);
    try { p.addClass(name, desc); } catch (const ProjectError& e) { fprintf(stderr, "class-add: %s\n", e.what()); return 2; }
    printf("class '%s' created: %s\n", name.c_str(), p.getClass(name).srcPath().c_str());
    return 0;
}

inline int ProjectAdd(const std::string& projectDir, const std::string& className, const std::vector<std::string>& functions, const std::string& self) {
    Project p(projectDir); rmjson::Value meta;
    try { meta = p.load(); } catch (const ProjectError& e) { fprintf(stderr, "add: %s\n", e.what()); return 2; }
    ProvisionEnv(p, meta["module"].s, meta["module_path"].s);
    bool ok = true;
    for (auto& fn : functions) {
        try { std::string r = p.addFunction(self, className, fn); printf("  %-28s %s\n", fn.c_str(), r.c_str()); }
        catch (const ProjectError& e) { fprintf(stderr, "  %-28s FAILED: %s\n", fn.c_str(), e.what()); ok = false; }
    }
    return ok ? 0 : 1;
}

// resolve + classify every requested name against the module.
struct ClassifyResult { bool found = false; uint32_t rva = 0, size = 0; std::vector<std::pair<std::string, std::string>> reasons; };
inline void ResolveAndClassify(const std::string& self, const std::string& module, const std::string& modulePath,
                               const std::vector<std::string>& names, PE& pe, std::vector<FuncRow>& funcsAll,
                               std::map<std::string, ClassifyResult>& results) {
    std::string out;
    int rc = RunCaptureOut({ self, "funcs", module, "--all", "--dll", modulePath }, out);
    if (rc != 0) throw ProjectError("funcs --all failed (code " + std::to_string(rc) + ")");
    funcsAll = ReadFuncsText(out, pe.base);
    std::map<std::string, std::pair<uint32_t, uint32_t>> byName;
    for (auto& f : funcsAll) byName[f.name] = { f.rva, f.size };
    std::vector<std::pair<uint32_t, uint32_t>> fnPairs; for (auto& f : funcsAll) fnPairs.push_back({ f.rva, f.size });
    ImageView view(pe, fnPairs);
    Facts facts;
    for (auto& n : names) {
        ClassifyResult cr;
        auto it = byName.find(n);
        if (it == byName.end()) { cr.found = false; cr.reasons.push_back({ "not-found", "no function named " + n }); }
        else { cr.found = true; cr.rva = it->second.first; cr.size = it->second.second; cr.reasons = Classify(view, facts, cr.rva); }
        results[n] = std::move(cr);
    }
}

} // namespace
std::map<uint32_t, size_t> RmInlinedCopies(const std::string& path);   // function -> places its body was likely pasted in (Cli.cpp)
namespace hybrid {
inline int ProjectStatus(const std::string& projectDir, const std::string& self) {
    Project p(projectDir); rmjson::Value meta;
    try { meta = p.load(); } catch (const ProjectError& e) { fprintf(stderr, "status: %s\n", e.what()); return 2; }
    ProvisionEnv(p, meta["module"].s, meta["module_path"].s);
    auto pairs = p.status();
    if (pairs.empty()) { printf("no classes / functions yet (`class-add` then `add`)\n"); return 0; }
    std::vector<uint8_t> raw; if (!ReadFileBytes(meta["module_path"].s, raw)) { fprintf(stderr, "status: cannot read module\n"); return 2; }
    PE pe(raw); std::vector<FuncRow> funcsAll; std::map<std::string, ClassifyResult> results;
    std::vector<std::string> names; for (auto& [c, fn] : pairs) names.push_back(fn);
    try { ResolveAndClassify(self, meta["module"].s, meta["module_path"].s, names, pe, funcsAll, results); }
    catch (const ProjectError& e) { fprintf(stderr, "status: %s\n", e.what()); return 2; }
    printf("== %s (%s) ==\n", meta["module"].s.c_str(), projectDir.c_str());
    std::map<std::string, std::vector<std::string>> byClass; std::vector<std::string> order;
    for (auto& [c, fn] : pairs) { if (!byClass.count(c)) order.push_back(c); byClass[c].push_back(fn); }
    std::sort(order.begin(), order.end());
    const auto copies = RmInlinedCopies(meta["module_path"].s); size_t keep = 0;   // those keep the original code
    int okCount = 0;
    for (auto& cls : order) {
        printf("class %s  (%s)\n", cls.c_str(), p.getClass(cls).srcPath().c_str());
        for (auto& fn : byClass[cls]) {
            auto& r = results[fn];
            if (!r.reasons.empty()) { std::string rs; for (size_t i = 0; i < r.reasons.size(); ++i) { if (i) rs += "; "; rs += r.reasons[i].first + " (" + r.reasons[i].second + ")"; } printf("  %-28s refused: %s\n", fn.c_str(), rs.c_str()); }
            else { auto c = copies.find(r.rva); const size_t n = c == copies.end() ? 0 : c->second; keep += n > 0;
                printf("  %-28s ok  rva=0x%X  size=%d%s\n", fn.c_str(), r.rva, r.size, n ? ("  (likely inlined in " + std::to_string(n) + " place(s))").c_str() : ""); ++okCount; }
        }
    }
    printf("%d of %d function(s) takeable; %zu class(es)\n", okCount, (int)pairs.size(), order.size());
    if (keep) printf("note: code that has a body pasted in keeps the original; `callers %s <function>` lists the places\n", meta["module"].s.c_str());
    return 0;
}

inline int ProjectBuild(const std::string& projectDir, const std::string& outPath, const std::string& self, bool json) {
    Project p(projectDir); rmjson::Value meta;
    try { meta = p.load(); } catch (const ProjectError& e) { fprintf(stderr, "build: %s\n", e.what()); return 2; }
    std::string module = meta["module"].s, modulePath = meta["module_path"].s;
    ProvisionEnv(p, module, modulePath);
    auto pairs = p.status();
    if (pairs.empty()) { fprintf(stderr, "build: no classes / functions yet\n"); return 2; }

    std::vector<uint8_t> raw; if (!ReadFileBytes(modulePath, raw)) { fprintf(stderr, "build: cannot read module\n"); return 2; }
    PE pe(raw);
    std::vector<FuncRow> funcsAll; std::map<std::string, ClassifyResult> results;
    std::vector<std::string> names; for (auto& [c, fn] : pairs) names.push_back(fn);
    std::string herr;
    try { ResolveAndClassify(self, module, modulePath, names, pe, funcsAll, results); }
    catch (const ProjectError& e) { fprintf(stderr, "build: %s\n", e.what()); return 2; }

    Syms syms(funcsAll);
    std::string symsTsv = p.decompDir() + "/syms.tsv"; { std::error_code ec; if (hfs::exists(symsTsv, ec)) syms.load_tsv(symsTsv); }

    std::string workdir = p.dir + "/build"; { std::error_code ec; hfs::create_directories(workdir, ec); }
    Area rmx("rmx");
    std::vector<std::pair<uint32_t, uint32_t>> fnPairs; for (auto& f : funcsAll) fnPairs.push_back({ f.rva, f.size });
    ImageView view(pe, fnPairs);

    std::map<std::string, std::vector<std::string>> byClass; std::vector<std::string> order;
    for (auto& [c, fn] : pairs) { if (!byClass.count(c)) order.push_back(c); byClass[c].push_back(fn); }
    std::sort(order.begin(), order.end());

    std::deque<std::vector<Func>> classFuncs;      // stable addresses: units point into these
    std::deque<std::vector<std::string>> classRest;
    std::deque<std::map<int, std::vector<long>>> classSizes;
    std::vector<Unit> units;

    for (auto& cls : order) {
        std::string src = p.getClass(cls).srcPath();
        std::string sPath = workdir + "/" + cls + ".s", asmText;
        if (!CToAsm(src, { p.decompDir() }, "-O0", sPath, asmText, herr)) { fprintf(stderr, "build: %s\n", herr.c_str()); return 2; }
        classFuncs.emplace_back(); classRest.emplace_back(); classSizes.emplace_back();
        std::vector<Func>& cf = classFuncs.back(); std::vector<std::string>& rst = classRest.back();
        parse_asm(asmText, cf, rst);
        std::map<std::string, int> nameToFi; for (size_t i = 0; i < cf.size(); ++i) nameToFi[cf[i].name] = (int)i;
        std::map<int, std::vector<long>>& sz = classSizes.back();
        if (!cf.empty() && !ProbeSizes(cf, rst, workdir, cls + "_probe", sz, herr)) { fprintf(stderr, "build: %s\n", herr.c_str()); return 2; }
        for (auto& fn : byClass[cls]) {
            auto& r = results[fn];
            Unit u(0, r.rva, fn, r.size); u.className = cls;
            if (!r.reasons.empty()) u.refuse(r.reasons);
            else if (!nameToFi.count(fn)) u.refuse({ {"not-compiled", "class " + cls + "'s src.c has no function named " + fn} });
            else { u.fi = nameToFi[fn]; auto [end, pad] = view.extent(r.rva); (void)end; u.original_span = (int64_t)pad - (int64_t)r.rva; }
            units.push_back(std::move(u));
            Unit& back = units.back();
            if (back.statusTag == status::CANDIDATE) {
                if (!PlanUnit(back, cf, rst, sz, rmx, workdir, cls + "_plan", herr)) { fprintf(stderr, "build: %s\n", herr.c_str()); return 2; }
            }
        }
    }

    PE pe2(raw);
    std::map<uint32_t, std::pair<std::vector<uint8_t>, std::vector<uint8_t>>> changes;
    bool anyPlanned = false; for (auto& u : units) if (u.statusTag == status::PLANNED) anyPlanned = true;
    if (anyPlanned && !ApplyUnits(pe2, units, syms, rmx, workdir, "build", changes, herr)) { fprintf(stderr, "build: %s\n", herr.c_str()); return 2; }

    int nbuilt = 0; for (auto& u : units) if (u.statusTag == status::BUILT) ++nbuilt;
    bool ok = true; std::vector<uint8_t> finalBytes;
    if (nbuilt) {
        finalBytes = PeFinalize(pe2); PE pe3(finalBytes);
        for (auto& [rva, ba] : changes) { auto got = pe3.read(rva, (uint32_t)ba.second.size()); if (got != ba.second || ba.first == ba.second) ok = false; }
        auto table = ReadTable(pe3); auto sorted = table; std::sort(sorted.begin(), sorted.end());
        if (table != sorted) ok = false;
        for (size_t i = 0; i + 1 < table.size(); ++i) if (std::get<1>(table[i]) > std::get<0>(table[i + 1])) ok = false;
        for (auto& [b, e, uw] : table) if (!(uw & 1)) { try { Unwind u(pe3, uw); (void)u; } catch (...) { ok = false; } }
    }

    if (nbuilt && ok) WriteFileBytes(outPath, finalBytes);

    if (json) {
        std::string o = "{\"module\": \"" + module + "\", \"out\": " + ((nbuilt && ok) ? ("\"" + outPath + "\"") : std::string("null")) + ", \"classes\": {";
        for (size_t ci = 0; ci < order.size(); ++ci) { if (ci) o += ", "; o += "\"" + order[ci] + "\": [";
            bool first = true;
            for (auto& u : units) if (u.className == order[ci]) { if (!first) o += ", "; first = false;
                o += "{\"name\": \"" + u.name + "\", \"status\": \"" + u.statusTag + "\", \"strategy\": " + (u.strategyTag.empty() ? "null" : ("\"" + u.strategyTag + "\""));
                o += ", \"bytes\": "; if (u.chunks.empty()) o += "null"; else { o += "["; for (size_t k = 0; k < u.chunks.size(); ++k) { if (k) o += ", "; o += std::to_string(u.chunks[k].size); } o += "]"; }
                o += "}"; }
            o += "]"; }
        o += "}}"; printf("%s\n", o.c_str());
    } else {
        for (auto& cls : order) { printf("class %s\n", cls.c_str()); for (auto& u : units) if (u.className == cls) printf("  %s\n", u.describe().c_str()); }
        if (!nbuilt) printf("nothing to write: every function was refused or failed to build\n");
        else if (!ok) printf("BUILT BUT REFUSED TO WRITE: a safety check failed -- see above\n");
        else printf("wrote %s (%d function(s) across %zu class(es))\n", outPath.c_str(), nbuilt, order.size());
    }
    return (nbuilt && ok) ? 0 : 1;
}

}  // namespace hybrid
