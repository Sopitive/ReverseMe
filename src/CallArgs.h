#pragma once
// CallArgs.h -- `callargs <module> <callee> [--arg N] [--variable|--const] [--limit N] [--json]`.
//
// Phase-1 of the symbolic-execution work (docs: abstract values over the dc SSA IR). For every call site
// of <callee>, classify each argument expression into an abstract value -- CONST(k), PARAM(n[+off]),
// GLOBAL(rva), MEM(load), or VARIABLE -- so a query like "every memset whose length is NOT a constant"
// (a variable-length write: the usual overflow-hunting shape) answers directly. Built on the dc IR the
// decompiler already produces (its own constant-folding/propagation has run), so a fixed-size memset shows
// its length as CONST and a computed one shows PARAM/MEM/VARIABLE with provenance.
//
// Included INTO Cli.cpp (reuses ResolveModuleName/FindModulePath/ResolveFnArg/IndexCallersOf/ImageIsPowerPc
// and dc::ForPath/analyze). x64 for now: caller enumeration uses the call-graph index (empty for PPC call
// edges); a PPC image is detected and reported rather than silently returning nothing.
#include "dc/Dc.h"
#include "dc/Ir.h"
#include "ppc/PpcAnalysis.h"   // PowerPC caller enumeration (the index has no PPC call edges)
#include <cstdint>
#include <set>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

namespace callargs {

struct AbsVal {
    enum K { CONST, PARAM, AFFINE, GLOBAL, MEM, VARIABLE } kind = VARIABLE;
    uint64_t c = 0;       // CONST value / GLOBAL rva
    int param = -1;       // PARAM/AFFINE slot
    int64_t off = 0;      // AFFINE offset
    bool isConst() const { return kind == CONST; }
};

// strip width conversions that don't change the value's identity for classification.
inline dc::EP StripConv(dc::EP e) {
    while (e && (e->op == dc::Op::ZExt || e->op == dc::Op::SExt || e->op == dc::Op::Low) && !e->a.empty()) e = e->a[0];
    return e;
}

// classify one argument expression. `varParam` maps an SSA var index (and its web rep) to a param slot.
inline AbsVal Classify(const dc::EP& e0, const dc::Function& fn, const std::map<int, int>& varParam) {
    AbsVal v;
    dc::EP e = StripConv(e0);
    if (!e) return v;
    auto paramOf = [&](const dc::EP& x) -> int {
        if (x->op != dc::Op::Var) return -1;
        int var = (int)x->k;
        auto it = varParam.find(var);
        if (it != varParam.end()) return it->second;
        if (var >= 0 && var < (int)fn.vars.size()) { int w = fn.vars[var].web >= 0 ? fn.vars[var].web : var; auto jt = varParam.find(w); if (jt != varParam.end()) return jt->second; }
        return -1;
    };
    switch (e->op) {
        case dc::Op::Const: v.kind = AbsVal::CONST; v.c = e->k; return v;
        case dc::Op::Global: v.kind = AbsVal::GLOBAL; v.c = e->k; return v;
        case dc::Op::Load: v.kind = AbsVal::MEM; return v;
        case dc::Op::Var: { int p = paramOf(e); if (p >= 0) { v.kind = AbsVal::PARAM; v.param = p; } else v.kind = AbsVal::VARIABLE; return v; }
        case dc::Op::Add: case dc::Op::Sub: {
            if (e->a.size() == 2) {
                dc::EP a = StripConv(e->a[0]), b = StripConv(e->a[1]);
                bool sub = e->op == dc::Op::Sub;
                // base (param/const) + const offset
                if (b->op == dc::Op::Const) {
                    int p = paramOf(a);
                    int64_t k = (int64_t)dc::SignExt(b->k, b->size); if (sub) k = -k;
                    if (p >= 0) { v.kind = AbsVal::AFFINE; v.param = p; v.off = k; return v; }
                    if (a->op == dc::Op::Const) { v.kind = AbsVal::CONST; v.c = (uint64_t)((int64_t)a->k + k); return v; }
                }
                if (!sub && a->op == dc::Op::Const) { int p = paramOf(b); if (p >= 0) { v.kind = AbsVal::AFFINE; v.param = p; v.off = (int64_t)a->k; return v; } }
            }
            v.kind = AbsVal::VARIABLE; return v;
        }
        default: v.kind = AbsVal::VARIABLE; return v;
    }
}

inline std::string Render(const AbsVal& v) {
    char b[48];
    switch (v.kind) {
        case AbsVal::CONST: snprintf(b, sizeof b, "0x%llx", (unsigned long long)v.c); return b;
        case AbsVal::PARAM: snprintf(b, sizeof b, "a%d", v.param + 1); return b;
        case AbsVal::AFFINE: snprintf(b, sizeof b, "a%d%c0x%llx", v.param + 1, v.off < 0 ? '-' : '+', (unsigned long long)(v.off < 0 ? -v.off : v.off)); return b;
        case AbsVal::GLOBAL: snprintf(b, sizeof b, "g_%llx", (unsigned long long)v.c); return b;
        case AbsVal::MEM: return "[mem]";
        default: return "var";
    }
}

}  // namespace callargs
