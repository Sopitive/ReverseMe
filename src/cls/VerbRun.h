#pragma once
// cls/VerbRun.h -- run the structural inference (cached), and the merged database every read verb uses.
#include "cls/VerbCore.h"
#include "cls/Ensure.h"
#include "cls/Layout.h"   // ClassLayoutHeader: cross-method `this` field map (func --class-context)

namespace clsv {

// The type database's view: a function whose first argument the solver typed as a pointer to an RTTI class receives that class's `this`.
// (Facts are extracted once per tool build -- minutes on a large binary -- then cached; it also takes a free function that is handed the object.)
inline size_t TypeRecs(Tgt& t, std::vector<Rec>& out) {
    std::cerr << "[class] reading the type database (the first time per tool build this extracts type facts: minutes on a large binary)...\n";
    const types::Db* db = typescli::LoadDb(t.module, t.path, t.base); if (!db) return 0;
    size_t n = 0;
    for (const types::Signature& s : db->sigs_) {
        if (s.params.empty()) continue; const types::ValType& p = s.params[0];
        if (p.kind != types::K_PTR || p.pointee < 0 || p.delta != 0) continue;
        const types::Type* ty = db->type(p.pointee); if (!ty || ty->origin != "rtti" || ty->seed.empty()) continue;
        Rec r; r.kind = Rec::MemberSet; r.m.fn = s.rva; r.m.cls = ty->seed; r.m.role = Role::Method; r.m.src = "this-type"; r.m.conf = ty->bases.empty() ? "med" : "low"; r.m.by = "infer";   // a class with bases: an inherited method is typed with the derived class its callers pass
        r.m.evidence = "the type database types its first argument as " + ty->seed + " *"; out.push_back(r); ++n; }
    return n;
}

inline bool RunStructural(Tgt& t, bool methods, InferResult& res, std::string& err, bool quiet, bool withTypes = false) {
    (void)methods; Ranges(t);
    if (!quiet) std::cerr << "[class] scanning " << t.module << " for constructors, vtables and methods (cached afterwards)...\n";
    std::vector<Rec> seeds; if (withTypes) TypeRecs(t, seeds);
    if (!EnsureCache(t.path, t.sha, t.module, t.fns, *t.P, true, &res, err, withTypes ? &seeds : nullptr)) return false;
    if (!quiet) std::cerr << "[class] " << res.st.rttiClasses << " RTTI class(es), " << res.st.discovered << " found by constructor, " << res.st.ctors << " ctor(s), "
                          << res.st.dtors << " dtor(s), " << res.st.virtuals << " virtual(s), " << res.st.methods << " method(s) in " << (int)(res.st.secs * 10) / 10.0 << " s\n";
    return true;
}

// store + cache (+ name-derived records). allowInfer: run the structural pass first when no cache exists.
inline Db LiveDb(Tgt& t, bool allowInfer, bool names = true, bool quiet = false) {
    if (allowInfer && !CacheValid(t.sha)) { InferResult r; std::string err; if (!RunStructural(t, true, r, err, quiet)) std::cerr << "[WARN] class inference failed: " << err << "\n"; }
    if (!names) return LoadFullDb(t.sha);
    Db d0 = LoadFullDb(t.sha); std::set<std::string> known; for (auto& kv : d0.classes) known.insert(kv.first);
    std::vector<Rec> nr; InferNames(Names(t), known, nr); return LoadFullDb(t.sha, nr);
}

// classes also known to the RTTI model of the image (user entries for them keep fromRtti)
inline std::string Ts() { return annot::NowStamp(); }

}  // namespace clsv

// `func`: the class context header (cls/Header.h). mode 0: store only (deterministic, nothing is computed); 1: + analysis cache and names; 2: + sibling list.
static std::string ClassHeaderFor(const std::string& moduleName, const std::string& pe, uint64_t base, uint32_t rva, int mode) {
    static std::map<std::string, rmcls::Db> dbs; clsv::Tgt t; t.module = moduleName; t.path = pe; t.base = base; t.sha = annot::Sha256File(pe);
    if (t.sha.empty()) return std::string();
    t.P = &rmnames::For(moduleName, pe, base);
    std::string key = t.sha + (mode ? "F" : "S"); auto it = dbs.find(key);
    if (it == dbs.end()) it = dbs.emplace(key, mode ? clsv::LiveDb(t, true, true, true) : rmcls::LoadStoreDb(t.sha)).first;
    const rmnames::Provider* P = t.P;
    return rmcls::FuncHeader(it->second, base, rva, mode >= 2 ? 1 : 0, [P](uint32_t r) { auto e = P->find(r); return e ? rmnames::Shown(*e) : std::string(); });
}

// callers / explain: the owning class of a function as "c_foo (ctor)", from the inferred model (cached ctor/vtable scan + names), not store-only -- the store is empty until `class infer --apply`, so this would otherwise never show a class. "" when none.
static std::string ClassTagFor(const std::string& moduleName, const std::string& pe, uint64_t base, uint32_t rva) {
    static std::map<std::string, rmcls::Db> dbs;   // per-sha, per-process: LiveDb is quiet and the structural scan runs at most once per tool build (withTypes=false, never the minutes-long type-DB path)
    clsv::Tgt t; t.module = moduleName; t.path = pe; t.base = base; t.sha = annot::Sha256File(pe);
    if (t.sha.empty()) return std::string();
    t.P = &rmnames::For(moduleName, pe, base);
    auto it = dbs.find(t.sha); if (it == dbs.end()) it = dbs.emplace(t.sha, clsv::LiveDb(t, true, true, true)).first;
    const rmcls::Member* m = it->second.primary(rva); if (!m) return std::string();
    return m->cls + " (" + rmcls::RoleText(*m) + ")";
}

// Bare owning-class name of a function from the inferred model ("" when none). Same cached per-sha
// LiveDb as ClassTagFor; used to name the synthesised `this` struct in the default `func` output.
static std::string ClassNameFor(const std::string& moduleName, const std::string& pe, uint64_t base, uint32_t rva) {
    static std::map<std::string, rmcls::Db> dbs;
    clsv::Tgt t; t.module = moduleName; t.path = pe; t.base = base; t.sha = annot::Sha256File(pe);
    if (t.sha.empty()) return std::string();
    t.P = &rmnames::For(moduleName, pe, base);
    auto it = dbs.find(t.sha); if (it == dbs.end()) it = dbs.emplace(t.sha, clsv::LiveDb(t, true, true, true)).first;
    const rmcls::Member* m = it->second.primary(rva);
    return m ? m->cls : std::string();
}

// The recovered `this` field map of a class -- the union of [this+off] accesses across all its
// methods (rmcls::LayoutFns). One compact header block for `func --class-context`; "" when none.
// Cached per sha+class (LayoutFns scans every method body, so compute it at most once each). This
// is beyond IDA's default view: the whole struct layout inline, without opening Local Types.
static std::string ClassLayoutHeader(const std::string& moduleName, const std::string& pe, uint64_t base,
                                     const std::string& cls, size_t maxFields = 48) {
    if (cls.empty()) return std::string();
    static std::map<std::string, std::string> memo;
    static std::map<std::string, rmcls::Db> dbs;
    clsv::Tgt t; t.module = moduleName; t.path = pe; t.base = base; t.sha = annot::Sha256File(pe);
    if (t.sha.empty()) return std::string();
    std::string key = t.sha + "|" + cls; auto mi = memo.find(key); if (mi != memo.end()) return mi->second;
    t.P = &rmnames::For(moduleName, pe, base);
    auto di = dbs.find(t.sha); if (di == dbs.end()) di = dbs.emplace(t.sha, clsv::LiveDb(t, true, true, true)).first;
    std::vector<uint32_t> fns; for (const rmcls::Member* m : di->second.of(cls)) fns.push_back(m->fn);
    std::string out;
    if (!fns.empty()) {
        const auto& ranges = clsv::Ranges(t);
        std::vector<rmcls::FieldUse> fu; std::string err;
        if (rmcls::LayoutFns(t.path, ranges, fns, fu, err) && !fu.empty()) {
            std::sort(fu.begin(), fu.end(), [](const rmcls::FieldUse& a, const rmcls::FieldUse& b) { return a.off < b.off; });
            out = "// " + cls + " fields (recovered from " + std::to_string(fns.size()) + " method(s)):\n//  ";
            size_t n = 0;
            for (auto& f : fu) {
                if (n++ >= maxFields) { out += " ..."; break; }
                const char* w = f.size == 8 ? "q" : f.size == 4 ? "d" : f.size == 2 ? "w" : f.size == 1 ? "b" : "?";
                char b[96]; snprintf(b, sizeof b, " +0x%X %s%s(r%u w%u)", f.off, f.vptr ? "vptr:" : "", w, f.reads, f.writes);
                out += b;
            }
            out += "\n";
        }
    }
    memo[key] = out; return out;
}
