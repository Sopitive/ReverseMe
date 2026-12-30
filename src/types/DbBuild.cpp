// types/DbBuild.cpp — Db::Build: turn the solver's union-find result into types,
// signatures and globals (Db.h).
#include "types/Db.h"
#include "types/Solve.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>

namespace types {

namespace {
uint32_t WidestSize(uint8_t bits) { for (int i = 4; i >= 0; --i) if (bits & (1u << i)) return 1u << i; return 0; }

std::string Ident(const std::string& s) {
    std::string o;
    for (char c : s) o += (isalnum((unsigned char)c) || c == '_') ? c : '_';
    if (o.empty() || isdigit((unsigned char)o[0])) o = "t_" + o;
    static const char* kw[] = { "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum",
        "extern", "float", "for", "goto", "if", "inline", "int", "long", "register", "restrict", "return", "short", "signed",
        "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while", "bool", "class",
        "delete", "new", "this", "private", "public", "protected", "template", "typename", "virtual", "operator" };
    for (auto* k : kw) if (o == k) return o + "_";
    return o;
}
} // namespace

std::unique_ptr<Db> Db::Build(const Inputs& in, const FactSet& fs, std::string& err) {
    (void)err;
    auto t0 = std::chrono::steady_clock::now();
    Solver S(in);
    S.trace_ = getenv("REVERSEME_TYPES_TRACE") != nullptr;
    if (S.trace_) S.traceLabel_ = getenv("REVERSEME_TYPES_TRACE");
    if (const char* nr = getenv("REVERSEME_TYPES_NORULES")) S.rules_ &= ~(uint32_t)strtoul(nr, nullptr, 0);
    if (S.rules_ & Solver::R_ALLOCSIZE) {     // pass 1: class sizes from allocation sites
        auto S0 = std::make_unique<Solver>(in); S0->rules_ = S.rules_;
        S0->run(fs); S.classSize_ = S0->classSizes();
    }
    S.run(fs);
    if (S.trace_) fprintf(stderr, "[trace] %zu class size(s) from allocation sites\n", S.classSize_.size());
    if (S.trace_) {
        std::vector<std::pair<uint32_t, std::pair<std::string, uint32_t>>> v;
        for (auto& [k, n] : S.bigJoins_) v.push_back({ n, k });
        std::sort(v.rbegin(), v.rend());
        for (size_t i = 0; i < v.size() && i < 40; ++i) {
            std::string fn = in.fnName ? in.fnName(v[i].second.second) : "";
            fprintf(stderr, "[trace] %6u %s 0x%X %s\n", v[i].first, v[i].second.first.c_str(), v[i].second.second, fn.c_str());
        }
    }
    auto db = std::make_unique<Db>();
    // A table of one record type: registration code fills it entry after entry at constant offsets (a flat struct with a
    // field per entry: 50 x 0x40 bytes printed as one 0xC80-byte struct of 449 fields) while the code that uses it indexes
    // it (`a1 + i * 0x40`: the stride). When every field sits inside one stride-sized entry and the fields at the same
    // entry offset agree on their width, the type becomes that ONE entry and pointers to it index (`a1[i].field_10`).
    // Anything irregular (a field across an entry boundary, two widths at one entry offset, embedded bases) keeps it flat.
    auto foldTable = [](Type& T) {
        const uint32_t P = T.stride;
        // a record table: entries of >= 8 bytes with >= 2 fields, each field seen in >= 2 entries. A byte / dword / qword
        // stride alone is a buffer or an object some loop walks (haloreach: 579 "tables" of 1-byte entries before this),
        // and folding one of those would erase its real layout
        if (!P || P < 8 || T.size <= P || T.fields.empty()) return;
        // per entry offset, the widths seen (MSVC merges two adjacent constant stores into one wider one -- entry 47 of
        // Reach's variant-command table writes +0x10/+0x14 as one qword -- so the dominant width decides, by a margin)
        std::map<int32_t, std::map<std::pair<uint32_t, uint32_t>, std::vector<const Field*>>> by;
        uint32_t hi = 0;
        for (const Field& f : T.fields) {
            if (f.off < 0 || f.embedded >= 0 || (f.flags & F_BASE)) return;
            by[f.off % (int32_t)P][{ f.size, f.count }].push_back(&f);
            hi = std::max<uint32_t>(hi, (uint32_t)f.off / P);
        }
        if (hi < 1) return;   // nothing past the first entry: a struct with an array use elsewhere, not a table
        std::map<int32_t, Field> el; size_t kept = 0; const size_t all = T.fields.size();
        for (auto& [r, ws] : by) {
            const std::vector<const Field*>* best = nullptr; size_t tot = 0;
            for (auto& [w, fs] : ws) { tot += fs.size(); if (!best || fs.size() > best->size()) best = &fs; }
            if (best->size() * 5 < tot * 4 || best->size() < 2) continue;   // no dominant width at this offset, or one entry only: not part of the entry
            Field g = *(*best)[0]; g.off = r; g.reads = g.writes = 0;
            for (const Field* f : *best) {
                g.kind |= f->kind; g.reads += f->reads; g.writes += f->writes; g.flags |= f->flags & (F_CONFLICT | F_SEED);
                if (g.pointee != f->pointee || g.pointeeDelta != f->pointeeDelta) { g.pointee = -1; g.pointeeDelta = 0; if (g.ptKind != f->ptKind || g.ptSize != f->ptSize) g.ptKind = g.ptSize = 0; }
                if (g.name.empty()) g.name = f->name;
            }
            if ((g.kind & K_FLOAT) && (g.kind & K_PTR)) { g.flags |= F_CONFLICT; if (g.note.empty()) g.note = "float and pointer uses"; }
            if ((uint64_t)r + (uint64_t)g.size * std::max<uint32_t>(1, g.count) > P) return;   // across an entry boundary
            el.emplace(r, g); kept += best->size();
        }
        if (kept * 10 < all * 9 || el.size() < 2) return;   // the layout repeats only roughly, or a one-field entry: keep the flat struct
        int32_t at = 0;                    // the entry's own fields must not overlap (they become one struct)
        for (auto& [r, g] : el) { if (r < at) return; at = r + (int32_t)(g.size * std::max<uint32_t>(1, g.count)); }
        T.fields.clear(); for (auto& [r, g] : el) T.fields.push_back(g);
        T.tableCount = hi + 1;
        T.size = P; T.sizeExact = true;
    };

    // 1. one type per root node that something names: a signature, a global struct, a seed,
    // or a pointer field of another kept type. A root whose only evidence is one unlabelled
    // scalar at +0 is not a struct: pointers to it print as `int *` / `float *`.
    std::vector<uint8_t> keep(S.n_.size(), 0);
    S.scalarOf_.assign(S.n_.size(), 0);
    const bool prune = (S.rules_ & Solver::R_SCALAR) != 0;
    std::vector<int> work;
    auto want = [&](int node) {
        if (node < 0) return;
        int r = S.find(node).first;
        if (keep[r] || !S.hasEvidence(r)) return;
        const Node& N = S.n_[r];
        if (prune && N.label.empty() && !N.seedSize && N.stride.empty() && N.f.size() == 1 && N.f.begin()->first == 0) {
            const FInfo& fi = N.f.begin()->second;
            if (fi.ptr < 0 || !S.hasEvidence(S.find(fi.ptr).first)) {
                uint8_t k = fi.kinds | (fi.ptr >= 0 ? K_PTR : 0); uint32_t sz = WidestSize(fi.sizes);
                S.scalarOf_[r] = (uint16_t)((k ? k : K_INT) << 8 | (sz ? sz : 8)); keep[r] = 2; return;
            }
        }
        keep[r] = 1; work.push_back(r);
    };
    for (auto& [k, n] : S.paramNode_) want(n);
    for (auto& [k, n] : S.retNode_) want(n);
    for (size_t i = 0; i < S.n_.size(); ++i) {
        const Node& N = S.n_[i];
        if (N.parent >= 0) continue;
        if (!prune || !N.label.empty() || N.seedSize) want((int)i);
    }
    for (auto& [rva, n] : S.globalNode_) { int r = S.find(n).first; if (S.n_[r].f.size() >= 2) want(r); }
    while (!work.empty()) { int r = work.back(); work.pop_back(); for (auto& [o, fi] : S.n_[r].f) want(fi.ptr); }
    std::vector<int> typeOf(S.n_.size(), -1);
    for (size_t i = 0; i < S.n_.size(); ++i) {
        if (S.n_[i].parent >= 0 || keep[i] != 1) continue;
        typeOf[i] = (int)db->types_.size();
        db->types_.emplace_back();
        db->types_.back().id = typeOf[i];
    }
    auto rootType = [&](int node, int32_t* delta) -> int {
        if (node < 0) return -1;
        auto [r, off] = S.find(node);
        if (delta) *delta = (int32_t)off;
        return typeOf[r];
    };

    // 2. fill each type from its root node
    for (size_t i = 0; i < S.n_.size(); ++i) {
        int id = typeOf[i]; if (id < 0) continue;
        const Node& N = S.n_[i]; Type& T = db->types_[id];
        auto lab = N.label.find(0);
        if (lab != N.label.end()) {
            const Label& L = S.labels_[lab->second];
            T.origin = L.kind == 2 ? (L.tagStruct >= 0 && !in.tagStructs[L.tagStruct].exact ? "tag-partial" : "tag") : "rtti"; T.seed = L.name;
        } else T.origin = "inferred";
        T.nfns = N.nfns;
        T.size = N.seedSize; T.sizeExact = N.seedSize != 0;
        for (auto& [off, st] : N.stride) if (off == 0 && st) { T.stride = st; T.size = std::max(T.size, st); T.sizeExact = true; }
        for (auto& [off, fi] : N.f) {
            if (off < 0 || off > 0x100000) { T.conflicts.push_back("field at " + std::to_string(off) + " outside the type"); continue; }
            Field F; F.off = (int32_t)off; F.size = WidestSize(fi.sizes); if (!F.size) F.size = 8;
            F.kind = fi.kinds; if (fi.ptr >= 0) F.kind |= K_PTR;
            F.reads = fi.r; F.writes = fi.w; F.count = fi.count;
            if (fi.seed) F.flags |= F_SEED;
            if (fi.count > 1) F.flags |= F_ARRAY;
            if ((fi.kinds & K_FLOAT) && (fi.kinds & K_PTR)) { F.flags |= F_CONFLICT; F.note = "float and pointer uses"; }
            if (fi.sizes & (fi.sizes - 1)) { F.flags |= F_CONFLICT; if (F.note.empty()) F.note = "several access widths"; }
            if (fi.ptr >= 0) { F.pointee = rootType(fi.ptr, &F.pointeeDelta); F.pointeeDelta += (int32_t)fi.pdelta;
                if (F.pointee < 0) { uint16_t sc = S.scalarOf_[S.find(fi.ptr).first]; F.ptKind = sc >> 8; F.ptSize = sc & 0xFF; F.pointeeDelta = 0; } }
            if (fi.name >= 0 && fi.name < (int)S.names_.size()) F.name = Ident(S.names_[fi.name]);
            T.size = std::max<uint32_t>(T.size, (uint32_t)off + F.size * std::max<uint32_t>(1, F.count));
            T.fields.push_back(F);
        }
        for (auto& o : N.origins) {
            std::string fn = in.fnName ? in.fnName(o.a) : "";
            if (fn.empty()) { char h[24]; snprintf(h, sizeof h, "sub_%X", o.a); fn = h; }
            char b[160];
            if (o.kind == O_PARAM) snprintf(b, sizeof b, "param %lld of %s", (long long)o.b + 1, fn.c_str());
            else if (o.kind == O_RET) snprintf(b, sizeof b, "return of %s", fn.c_str());
            else if (o.kind == O_GLOBAL) snprintf(b, sizeof b, "global +0x%X", o.a);
            else continue;
            T.evidence.push_back(b);
        }
    }
    for (auto& T : db->types_) if (T.origin == "inferred") foldTable(T);
    db->st_.rejected = S.nRejected_;
    // (continued in DbBuild2.cpp: names, signatures, globals, stats)
    BuildRest(*db, in, fs, S, typeOf);
    if (S.tlsNode_ >= 0) { auto [r, off] = S.find(S.tlsNode_); if (off == 0 && typeOf[r] >= 0) db->tlsType_ = typeOf[r]; }
    db->buildDecl();
    db->st_.solveSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    db->st_.factSeconds = fs.seconds;
    return db;
}

} // namespace types
