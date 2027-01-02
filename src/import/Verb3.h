#pragma once
// import/Verb3.h -- `import <module> ...`: parse the arguments, get the document, check the build, apply.

#include "IdbNative.h"
#include "il2cpp/Il2cpp.h"
#include "delphi/Delphi.h"
#include "dwarf/DwOpen.h"

namespace rmpdb { bool ParsePdbToDoc(const std::string& path, rmimport::Doc& d, std::string& err); }

namespace importverb {

// A .pdb source file (by extension).
inline bool IsPdbFile(const std::string& p){ size_t d = p.find_last_of('.'); if(d == std::string::npos) return false;
    std::string e = p.substr(d); for(auto& c : e) c = (char)std::tolower((unsigned char)c); return e == ".pdb"; }

inline int Run(int argc, char** argv) {
    std::string dll, from, only, report; rmimport::Opts o; bool json = false, noCopy = false;
    bool forceNative = false, forceIdalib = false;
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--from" && i + 1 < argc) from = argv[++i];
        else if (a == "--only" && i + 1 < argc) only = argv[++i];
        else if (a == "--by" && i + 1 < argc) o.by = argv[++i];
        else if ((a == "--confidence" || a == "--conf") && i + 1 < argc) o.conf = argv[++i];
        else if (a == "--report" && i + 1 < argc) o.reportPath = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--force") o.force = true;
        else if (a == "--dry-run" || a == "-n") o.dry = true;
        else if (a == "--no-copy") noCopy = true;
        else if (a == "--all-protos") o.allProtos = true;
        else if (a == "--keep-boilerplate") o.keepBoilerplate = true;
        else if (a == "--native") forceNative = true;      // require the no-dependency IDB reader
        else if (a == "--idalib") forceIdalib = true;      // force the idalib (Python) path
        else pos.push_back(a); }
    if (from.empty()) return Usage();
    if (from != "ida" && from != "ghidra" && from != "file" && from != "pdb" && from != "dwarf" && from != "il2cpp" && from != "delphi") { std::cerr << "[ERROR] import: unknown --from '" << from << "' (ida|ghidra|file|pdb|dwarf|il2cpp|delphi)\n"; return Usage(); }
    {   std::string w; for (char ch : only + ",") { if (ch == ',') { if (!w.empty()) o.only.insert(w); w.clear(); } else if (ch != ' ') w += ch; }
        static const std::set<std::string> ok = { "names", "types", "protos", "locals", "comments", "funcs", "bookmarks" };
        for (auto& w2 : o.only) if (!ok.count(w2)) { std::cerr << "[ERROR] import --only: '" << w2 << "' is not one of names,types,protos,locals,comments,funcs,bookmarks\n"; return 1; } }
    // Resolve the module token and the source positionals, tolerant of --dll and of arg order:
    //   import <module> --from ida <db>            (module positional, db positional)
    //   import --dll <module-path> --from ida <db> (module from --dll basename, db positional)
    //   import <module> --dll <path> --from ida <db>  (both; the redundant module positional is dropped)
    auto baseName = [](const std::string& p) { size_t s = p.find_last_of("/\\"); return s == std::string::npos ? p : p.substr(s + 1); };
    auto ieq = [](const std::string& a, const std::string& b) { if (a.size() != b.size()) return false; for (size_t i = 0; i < a.size(); ++i) if (std::tolower((unsigned char)a[i]) != std::tolower((unsigned char)b[i])) return false; return true; };
    std::string modTok;
    std::vector<std::string> src = pos;
    if (!dll.empty()) {
        modTok = baseName(dll);
        for (size_t i = 0; i < src.size(); ++i) if (ieq(baseName(src[i]), modTok)) { src.erase(src.begin() + i); break; }  // drop a positional that just repeats the module name
    } else {
        if (src.empty()) { std::cerr << "[ERROR] import: name the module to import into (import <module> --from ...), or point at it with --dll <path>\n"; return Usage(); }
        modTok = src.front(); src.erase(src.begin());
    }
    std::string modName, path, sha; uint64_t base = 0;
    if (!AnnotTarget(modTok, dll, modName, path, base, sha)) return 2;
    // For IDA, the database is the .i64 / .idb among the source args (so order and extra args don't matter).
    std::string dbPath;
    if (from == "ida") { for (auto& s : src) if (rmimport::IsIdbFile(s)) { dbPath = s; break; } if (dbPath.empty() && !src.empty()) dbPath = src[0]; }
    rmimport::Doc d; std::string text, srcDesc, tmp, err;
    auto cleanup = [&]() { if (!tmp.empty()) { std::error_code ec; std::filesystem::remove_all(tmp, ec); } };
    bool gotDoc = false;
    // Native IDB reader: no idalib / no Python. Default for `--from ida` when the database is a
    // format the native reader understands; --idalib forces the Python path, --native requires this one.
    if (from == "ida" && !forceIdalib) {
        if (!dbPath.empty() && rmimport::IsIdbFile(dbPath)) {
            std::string nerr;
            if (rmimport::ParseIdbNative(dbPath, d, nerr)) { gotDoc = true; srcDesc = "IDA database " + dbPath + " (native reader)"; }
            else if (forceNative) { std::cerr << "[ERROR] native IDB reader: " << nerr << "\n"; return 3; }
            else fprintf(stderr, "// native IDB reader: %s\n// falling back to idalib\n", nerr.c_str());
        } else if (forceNative) { std::cerr << "[ERROR] --native: " << (dbPath.empty() ? "no database given (import <module> --from ida <db.i64>)" : (dbPath + " is not an IDA database")) << "\n"; return 3; }
    }
    // Native PDB reader (no DIA/llvm): names, prototypes, typed globals, struct/enum/typedef layouts.
    if (from == "pdb") {
        std::string pdbPath; for (auto& s : src) if (IsPdbFile(s)) { pdbPath = s; break; }
        if (pdbPath.empty() && !src.empty()) pdbPath = src[0];
        if (pdbPath.empty()) { std::cerr << "[ERROR] import --from pdb <file.pdb>\n"; return 1; }
        std::string perr;
        if (rmpdb::ParsePdbToDoc(pdbPath, d, perr)) { gotDoc = true; srcDesc = "PDB " + pdbPath + " (native reader)"; }
        else { std::cerr << "[ERROR] native PDB reader: " << perr << "\n"; return 3; }
    }
    // Unity IL2CPP: the program and its global-metadata.dat (found next to it when not given).
    if (from == "il2cpp") {
        il2cpp::Program g; std::string ge; if (!g.load(path, src.empty() ? "" : src[0], ge)) { std::cerr << "[ERROR] il2cpp: " << ge << "\n"; return 3; }
        il2cpp::ToDoc(g, d); gotDoc = true; srcDesc = "Unity metadata " + g.metadataPath;
    }
    if (from == "dwarf") {      // in the program, or in the debug file given or found for it
        std::string derr; int rc = 3;
        if (!rmdwarf::ParseDwarfToDoc(path, src.empty() ? "" : src[0], o.force, d, srcDesc, derr, rc)) { std::cerr << "[ERROR] DWARF: " << derr << "\n"; return rc; }
        gotDoc = true;
    }
    // Delphi / Free Pascal: the program describes its own classes.
    if (from == "delphi") {
        delphi::Program g; std::string ge; if (!g.load(path, ge)) { std::cerr << "[ERROR] delphi: " << ge << "\n"; return 3; }
        delphi::ToDoc(g, d); gotDoc = true; srcDesc = "the program's own class records (" + g.family + ")";
    }
    if (!gotDoc) {
        if (from == "file") {
            if (src.empty()) { std::cerr << "[ERROR] import --from file <export.json>\n"; return 1; }
            text = namesverb::ReadFile(src[0]);
            if (text.empty()) { std::cerr << "[ERROR] empty or unreadable: " << src[0] << "\n"; return 2; }
            srcDesc = "file " + src[0];
        } else {
            // Export() expects the module at pos[0] and the source after it (ida: db at [1]; ghidra: project [1], program [2]).
            std::vector<std::string> p2; p2.push_back(modTok);
            if (from == "ida" && !dbPath.empty()) p2.push_back(dbPath);
            else for (auto& s : src) p2.push_back(s);
            int rc = Export(from, p2, noCopy, only, text, srcDesc, tmp);
            if (rc) { cleanup(); return rc; }
        }
        cleanup();
        if (!rmimport::ParseDoc(text, d, err)) { std::cerr << "[ERROR] " << srcDesc << ": " << err << "\n"; return 2; }
        text.clear(); text.shrink_to_fit();
    }
    // ---- build identity: another build's database would put every finding on the wrong code ----
    if (!d.sha.empty() && d.sha != sha) {
        std::cerr << "[ERROR] the " << d.tool << " database was made from a DIFFERENT file (input sha256 " << d.sha.substr(0, 16) << "...) than "
                  << path << " (" << sha.substr(0, 16) << "...).\n        RVAs drift between builds, so it would land on the wrong code. Re-run with --force only if you know the layout is identical.\n";
        if (!o.force) return 5;
    } else if (d.sha.empty()) fprintf(stderr, "// note: the source carries no input hash; applying to %s (sha %s...) as given\n", path.c_str(), sha.substr(0, 16).c_str());
    if (d.haveBase && d.imageBase != base) fprintf(stderr, "// note: the database image base is 0x%llX, this file's is 0x%llX; addresses are RVAs, so they still apply\n",
                                                  (unsigned long long)d.imageBase, (unsigned long long)base);
    // MSVC decorated names -> the display form `names import` stores
    {   std::vector<namesverb::Item> it; it.reserve(d.names.size());
        for (auto& n : d.names) { namesverb::Item x; x.name = n.name; it.push_back(x); }
        namesverb::DemangleAll(it);
        for (size_t k = 0; k < it.size(); ++k) if (!it[k].decorated.empty()) { d.names[k].decorated = it[k].decorated; d.names[k].name = it[k].name; } }
    rmimport::Env e; e.module = modName; e.path = path; e.sha = sha; e.base = base; e.srcDesc = srcDesc;
    e.userDir = annot::StoreRoot() + "/usertypes";
    e.isAutoName = [](const std::string& n) { return rmnames::IsAutoName(n); };
    {   std::vector<uint8_t> img; std::vector<ExSec> secs;
        if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] can't load " << path << "\n"; return 2; }
        for (auto& s : secs) e.secs.push_back({ s.va, std::max(s.vs, s.rs), (s.ch & 0x20000000u) != 0 }); }
    if (o.wants("funcs") && !d.funcs.empty()) {
        NativeAnalyze::Report rep; std::string ae;
        if (NativeAnalyze::Analyze(path, rep, ae)) { for (auto& fe : rep.functions) e.fnStarts.insert(fe.beginRva); e.haveFnStarts = true; }
        else fprintf(stderr, "// note: no function index for %s (%s); function-start hints skipped\n", modName.c_str(), ae.c_str());
    }
    rmimport::Report r;
    if (rmimport::Apply(d, o, e, r, err) != 0) { std::cerr << "[ERROR] import: " << err << "\n"; return 2; }
    rmnames::Invalidate();
    if (json) std::cout << rmimport::SummaryJson(d, e, o, r); else std::cout << rmimport::SummaryText(d, e, o, r);
    return 0;
}

} // namespace importverb

static int RunImport(int argc, char** argv) { return importverb::Run(argc, argv); }
static int RunImportScript(int argc, char** argv) { return importverb::RunScript(argc, argv); }
