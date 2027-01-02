// dc/Emit.cpp — function-level C emission: out-of-SSA, structuring, then
// signature + declarations + statements in Hex-Rays layout.
#include "dc/EmitC.h"
#include "dc/Printed.h"
#include "dc/VarLoc.h"
#include "dc/RetUse.h"   // CallersEndWithInt3 (the __declspec(noreturn) evidence)
#include "dc/Prof.h"
#include "types/Db.h"
#include <algorithm>
#include <cstdio>
#include <functional>
#include <set>
#include <sstream>

namespace dc {

// a user-applied scalar type for a parameter / return of dc's width and kind ("" = none / mismatch)
std::string UserScalarText(const types::Db& db, const types::UTy* t, uint8_t size, bool fl) {
    if (!t || t->isPtr() || t->sid >= 0 || t->bsize != size || t->bfloat != fl) return "";
    return db.userSpell(*t);
}

namespace {

// A store, an assignment or a return into an N-byte C object converts its right side to that type by itself:
// the truncating cast (`*(_BYTE *)p = (char)(x >> 2)`) is not printed.
static EP DropNarrowing(CPrinter& P, EP v, uint8_t n) {
    while (v && v->op == Op::Low && v->size == n && v->a[0]->size > n && !P.floatish(v->a[0]) && !P.isPtr(v->a[0])) v = v->a[0];
    return v;
}

// a bitmask constant for `x &=/|=/^= c` prints as unsigned hex (`|= 0x80`), not signed decimal (`|= -128`);
// "" = not this case (the caller falls back to intExpr). Mirrors the binary-op rule in EmitExpr.cpp.
static std::string BitMaskConst(Op op, const EP& y) {
    if (op != Op::And && op != Op::Or && op != Op::Xor) return "";
    uint64_t c; if (!IsConst(y, &c)) return "";
    int64_t sv = SignExt(c, y->size);
    if (sv >= 0 || sv < -0x10000) return "";
    char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)(c & MaskOf(y->size))); return b;
}

struct Out {
    CPrinter& P;
    std::ostringstream body;
    std::map<int, int> labelNo;
    std::set<int> labelPrinted;
    std::set<std::pair<int, int>> runSkips;   // printed as part of a memcpy / memset, in the copy of the block being printed (a block can be printed twice)
    std::set<std::pair<int, int>> skipStmt;   // (block, stmt) printed in a `for` header instead
    void collectSkips(const Node& n) {
        if (n.k == NK::For) { skipStmt.insert({ n.aux[0], n.aux[1] }); skipStmt.insert({ n.aux[2], n.aux[3] }); }
        for (auto& k : n.kids) collectSkips(k);
    }
    bool siteMarks = false;
    explicit Out(CPrinter& p) : P(p) {}
    // `v = N; do { body; --v; } while ( v != 0 );` with N a nonzero constant and v used NOWHERE else (not in the body, not
    // after the loop): the source's `while ( v-- ) { body }`. The same machine loop, but MSVC allocates its registers from
    // the source shape (measured, 19.16 /O2: `while (n--)` puts the pointer in rdi and the count in rbx, as the original;
    // the do-while form swaps them -- the play build's biggest register-only class). The count ends at -1 instead of 0:
    // nothing reads it.
    int webOf(int v) const { return v >= 0 && v < (int)P.fn.vars.size() ? P.fn.vars[v].web : -1; }
    void countWeb(const EP& e, int w, int& n) const {
        if (!e) return;
        if (e->op == Op::Var && webOf((int)e->k) == w) ++n;
        for (auto& k : e->a) countWeb(k, w, n);
    }
    bool countedWhile(const Node& n, std::pair<int, int>& dec, std::string& nm) const {
        if (!n.cond || n.kids.empty()) return false;
        EP c = n.cond, vx;
        if (c->op == Op::Ne && c->a.size() == 2 && c->a[1]->op == Op::Const && c->a[1]->k == 0 && c->a[0]->op == Op::Var) vx = c->a[0];
        else if (c->op == Op::Var) vx = c;
        if (!vx) return false;
        const int w = webOf((int)vx->k);
        if (w < 0) return false;
        const Node* b = &n.kids[0];   // the body's last block
        while (b->k == NK::Seq && !b->kids.empty()) b = &b->kids.back();
        if (b->k != NK::Block || b->block < 0) return false;
        const auto& st = P.fn.b[b->block].st;
        int li = (int)st.size() - 1;
        while (li >= 0 && st[li].k == SK::Nop) --li;
        if (li < 0) return false;
        const Stmt& d = st[li];
        if (d.k != SK::Assign || webOf(d.dst) != w || !d.val || d.val->a.size() != 2) return false;
        const EP& x = d.val->a[0]; const EP& y = d.val->a[1];
        if (x->op != Op::Var || webOf((int)x->k) != w || y->op != Op::Const) return false;
        const uint64_t m = MaskOf(d.val->size);
        if (!((d.val->op == Op::Add && (y->k & m) == m) || (d.val->op == Op::Sub && y->k == 1))) return false;
        int defs = 0, uses = 0; bool initOk = false;
        for (size_t bi = 0; bi < P.fn.b.size(); ++bi) {
            const Block& B = P.fn.b[bi];
            if (B.dead) continue;
            for (auto& s : B.st) {
                if (s.k == SK::Nop) continue;
                if ((s.k == SK::Assign || s.k == SK::Call || s.k == SK::Phi) && s.dst >= 0 && webOf(s.dst) == w) {
                    ++defs;
                    if (&s != &d) initOk = s.k == SK::Assign && s.val && s.val->op == Op::Const && (s.val->k & MaskOf(s.val->size)) != 0;
                }
                for (int x2 : s.defs) if (webOf(x2) == w) return false;
                countWeb(s.val, w, uses); countWeb(s.addr, w, uses);
                for (int pv : s.phi) if (webOf(pv) == w) ++uses;
            }
            countWeb(B.t.cond, w, uses); countWeb(B.t.retVal, w, uses); countWeb(B.t.retXmm, w, uses);
            countWeb(B.t.idx, w, uses); for (auto& rr : B.t.retRows) countWeb(rr, w, uses);
        }
        if (defs != 2 || !initOk || uses != 2) return false;   // the decrement's operand + the loop test
        // ... and only when the ORIGINAL kept the count in rbx (its decrement is `sub rbx, 1` / `dec rbx`, or the ebx forms):
        // `while (n--)` allocates the count first, so it takes the first callee-saved register; a `for (i = 0; i < n; ++i)`
        // or do-while source puts the POINTER there (measured on the play build: count in rbx 140 better / 7 worse, any
        // other register 69 / 268)
        {
            const Image& im = P.dec.image();
            uint64_t ip = d.ip;
            if (ip >= im.base) ip -= im.base;
            if (ip == 0 || !im.valid((uint32_t)ip, 4)) return false;
            const uint8_t* c0 = im.ptr((uint32_t)ip);
            const uint8_t* q = c0[0] == 0x48 ? c0 + 1 : c0;   // REX.W (no REX.B: rbx, not r11)
            const bool subRbx = q[0] == 0x83 && q[1] == 0xEB && q[2] == 0x01;
            const bool decRbx = q[0] == 0xFF && q[1] == 0xCB;
            if (!subRbx && !decRbx) return false;
        }
        const WebInfo* wi = P.web((int)vx->k);
        if (!wi || wi->name.empty()) return false;
        dec = { b->block, li }; nm = wi->name;
        return true;
    }
    // provenance (DecompileOptions::lineMap): one entry per body line, filled by line() / raw() from `pend`
    bool rec = false;
    std::vector<LineMapLine> ents;
    LineMapLine pend; bool pendSyn = false;   // pendSyn: the statement has no instruction of its own (a copy anchored at a neighbour)
    void addSrc(uint64_t ip, const Prov& src) {
        if (!rec) return;
        auto add = [&](uint64_t a) { if (a && std::find(pend.insns.begin(), pend.insns.end(), a) == pend.insns.end()) pend.insns.push_back(a); };
        add(ip); for (uint64_t a : src) add(a);
        if (!pend.primary) pend.primary = ip ? ip : (src.empty() ? 0 : src[0]);
    }
    std::vector<PrintedLine> refs; PrintedLine ref;   // which node / statements each line came from (DecompileOptions::printed)
    void flushPend(int nl) {
        if (!rec) return;
        refs.insert(refs.end(), nl, ref);
        std::sort(pend.insns.begin(), pend.insns.end());
        pend.kind = pend.insns.empty() ? 0 : pendSyn ? 's' : pend.insns.size() == 1 ? 'e' : 'm';
        ents.push_back(pend); pend = LineMapLine(); pendSyn = false;
        for (int i = 1; i < nl; ++i) ents.push_back(LineMapLine());
    }
    void raw(const std::string& t) { body << t << "\n"; roots.clear(); flushPend(1); }
    // the expressions of the statement about to be printed (line-map mode): their sub-expressions are found in the line
    std::vector<EP> roots;
    uint64_t rootIp = 0;   // the statement's own instruction: running it completes the statement, so it gets the whole line
    void root(const EP& e) { if (rec && e) roots.push_back(e); }
    void spansFor(const std::string& text) {
        if (!rec || roots.empty() || text.find('\n') != std::string::npos) { roots.clear(); rootIp = 0; return; }
        std::map<uint64_t, LineSpan> best;   // ip -> its outermost span
        std::function<void(const EP&, size_t, size_t, int)> walk = [&](const EP& e, size_t lo, size_t hi, int depth) {
            if (!e || depth > 40) return;
            size_t nlo = lo, nhi = hi;
            if (e->ip && e->op != Op::Undef) {
                std::string t = P.expr(e, 0);
                size_t at = t.size() >= 1 ? text.find(t, lo) : std::string::npos;
                if (at != std::string::npos && at + t.size() <= hi) {
                    nlo = at; nhi = at + t.size();
                    auto it = best.find(e->ip);
                    if (it == best.end() || (nhi - nlo) > (it->second.c1 - it->second.c0)) best[e->ip] = LineSpan{ (uint32_t)nlo, (uint32_t)nhi, e->ip };
                }
            }
            for (auto& x : e->a) walk(x, nlo, nhi, depth + 1);
        };
        for (auto& r : roots) walk(r, 0, text.size(), 0);
        roots.clear();
        if (rootIp) {
            size_t a = text.find_first_not_of(' '), b = text.size();
            while (b > a && (text[b - 1] == ';' || text[b - 1] == ' ')) --b;
            if (a != std::string::npos && b > a) best[rootIp] = LineSpan{ (uint32_t)a, (uint32_t)b, rootIp };
            rootIp = 0;
        }
        for (auto& [ip, sp] : best) pend.spans.push_back(sp);
    }
    // inlined bodies (Inline.h): a comment above the first statement lifted from the region; the sites no statement carries
    // (their instructions folded into other expressions) are listed at the top of the body
    const std::vector<InlineSite>* inl = nullptr;
    std::set<size_t> inlDone;
    std::string inlText(const InlineSite& s) {
        char b[96];
        std::string t = s.kind == 'c' ? "repeated code (no function of its own): same as " + P.fnName(s.tmpl) + "+0x" : std::string("inlined: ") + P.fnName(s.tmpl);
        if (s.kind == 'c') { snprintf(b, sizeof b, "%X", s.tstart); t += b; }
        snprintf(b, sizeof b, " (%d of %d insns", s.matched, s.tmplLen); t += b;
        if (!s.bindings.empty()) t += "; " + s.bindings;
        return "// " + t + ")";
    }
    void inlineNote(const Stmt& s, int ind) {
        if (!inl || !s.ip || s.ip < P.fn.base) return;
        uint32_t r = (uint32_t)(s.ip - P.fn.base);
        for (size_t k = 0; k < inl->size(); ++k)
            if (!inlDone.count(k) && r >= (*inl)[k].start && r < (*inl)[k].end) { inlDone.insert(k); std::string pf; pf.swap(prefix); line(ind, inlText((*inl)[k])); prefix = pf; }
    }
    bool inlMarks = false;   // DecompileOptions::inlineMarks
    std::string markText(const InlineSite& s, bool loose) {
        char b[80]; snprintf(b, sizeof b, " /*@inl %X %d %d %d %c*/", s.tmpl, s.conf(), s.matched, s.tmplLen, loose ? '?' : '.'); return b;
    }
    std::string inlineMark(const Stmt& s) {
        std::string t;
        if (!inl || !s.ip || s.ip < P.fn.base) return t;
        const uint32_t r = (uint32_t)(s.ip - P.fn.base);
        for (size_t k = 0; k < inl->size(); ++k) if (!inlDone.count(k) && r >= (*inl)[k].start && r < (*inl)[k].end) { inlDone.insert(k); t += markText((*inl)[k], false); }
        return t;
    }
    std::string inlineRest() {
        std::string t;
        if (inl) for (size_t k = 0; k < inl->size(); ++k) if (!inlDone.count(k)) t += "  " + inlText((*inl)[k]) + "\n";
        return t;
    }

    std::string label(int b) {
        auto it = labelNo.find(b);
        if (it == labelNo.end()) it = labelNo.emplace(b, (int)labelNo.size() + 1).first;
        return "LABEL_" + std::to_string(it->second);
    }
    std::string prefix;   // `else ` glued onto the next line
    int scopeInd = 0;                                 // braced scopes of C++ frame objects open around the current line
    std::function<std::string(int)> scopeDecl;        // EmitC: the declaration of scoped object `id` (EhObjects.cpp)
    void line(int ind, const std::string& s) {
        std::string full = std::string((ind + scopeInd) * 2, ' ') + prefix + s;
        if (rec) spansFor(full);
        body << full << "\n"; prefix.clear();
        if (rec) flushPend(1 + (int)std::count(s.begin(), s.end(), '\n'));
    }

    // a frame object's explicit destructor call that the MSVC text leaves to the object's C++ destructor (EhObjects.cpp):
    // `__RM_EH_END(D(&obj));` is the call in C (rm_prelude.h), nothing in C++ (rm_prelude_msvc.h)
    std::string stmt(const Stmt& s) {
        std::string t = stmtRaw(s);
        if (!s.ehDtor || t.empty() || t.back() != ';' || t.find('\n') != std::string::npos) return t;
        return "__RM_EH_END(" + t.substr(0, t.size() - 1) + ");";
    }
    std::string stmtRaw(const Stmt& s) {
        const Function& fn = P.fn;
        switch (s.k) {
        case SK::Assign: {
            if (s.dst >= 0 && P.isDevirtDead(s.dst)) return "";   // only fed a devirtualized call's dropped target/args
            auto w = P.web(s.dst);
            { std::string ct = P.webCType(s.dst);
              if (w && !ct.empty()) {
                  std::string v = P.convTo(ct, s.val, 2);
                  if (P.tdb && P.tdb->hasUser()) {   // user-typed pointers step in elements: ++p, p += n
                      if (v == w->name + " + 1") return "++" + w->name + ";";
                      if (v == w->name + " - 1") return "--" + w->name + ";";
                      if (v.rfind(w->name + " + ", 0) == 0 && v.find_first_of("+-", w->name.size() + 3) == std::string::npos) return w->name + " += " + v.substr(w->name.size() + 3) + ";";
                  }
                  return w->name + " = " + v + ";";
              } }
            // x = x op y  ->  ++x / --x / x op= y
            // (only at the variable's own width: `shr ecx, 1` on a 64-bit web is a 32-bit shift that clears the upper half --
            //  `a1 >>= 1` shifted all 64 bits and the loop tested bits the original had cleared; Halo Wars iLog2 0x180009070)
            if (w && s.val && s.val->a.size() == 2 && s.val->a[0]->op == Op::Var && P.web((int)s.val->a[0]->k) == w && !w->isFloat &&
                s.val->size >= w->width && s.val->a[0]->size >= w->width) {
                const EP& y = s.val->a[1]; uint64_t c = 0;
                bool isC = IsConst(y, &c);
                if (s.val->op == Op::Add && isC && c == 1) return "++" + w->name + ";";
                if (s.val->op == Op::Add && isC && SignExt(c, y->size) == -1) return "--" + w->name + ";";
                const char* op = nullptr;
                switch (s.val->op) { case Op::Add: op = "+="; break; case Op::Sub: op = "-="; break; case Op::And: op = "&="; break;
                                     case Op::Or: op = "|="; break; case Op::Xor: op = "^="; break; case Op::Shl: op = "<<="; break;
                                     case Op::Shr: case Op::Sar: op = ">>="; break; case Op::Mul: op = "*="; break; default: break; }
                // `v >>= n` shifts in v's C type: only when its signedness is the instruction's (shr / sar)
                if ((s.val->op == Op::Shr || s.val->op == Op::Sar) && w->isBool) op = nullptr;
                if ((s.val->op == Op::Shr || s.val->op == Op::Sar) && (s.val->op == Op::Shr) != (w->type.find("unsigned") != std::string::npos)) op = nullptr;
                if (op) {
                    if (s.val->op == Op::Add && isC && SignExt(c, y->size) < 0 && SignExt(c, y->size) > -0x100000000ll)
                        return w->name + " -= " + P.constant((uint64_t)-SignExt(c, y->size), y->size) + ";";
                    uint64_t mk = s.val->size == 8 ? 0x3F : 0x1F, mc = 0;   // the hardware's count mask (EmitExpr: __RM_SHC64/32)
                    if (P.castArgs && !isC && (s.val->op == Op::Shl || s.val->op == Op::Shr || s.val->op == Op::Sar) &&
                        !(y->op == Op::And && IsConst(y->a[1], &mc) && mc <= mk))
                        return w->name + " " + op + " " + (mk == 0x3F ? "__RM_SHC64(" : "__RM_SHC32(") + P.intExpr(y, 2) + ");";
                    std::string bm = BitMaskConst(s.val->op, y);
                    return w->name + " " + op + " " + (bm.empty() ? P.intExpr(y, 2) : bm) + ";";
                }
            }
            if (w && (w->laneOnly || (w->isFloat && (w->width == 4 || w->width == 8))) && (s.val->size == 16 || P.isWideVar(s.val))) { int pr = 16; return w->name + " = " + P.laneExpr(s.val, w->width, pr) + ";"; }
            if (w && w->isFloat && w->width == 16) return w->name + " = " + P.vecExpr(s.val, w->vdom) + ";";
            if (w && w->isFloat) return w->name + " = " + P.expr(s.val, 2, true) + ";";
            // a float value into an integer variable is its BITS (the register moved, nothing converted): plain `v = f`
            // would be C's float-to-int conversion (`v36 = COERCE_FLOAT(v36) + v46` truncated the sum to an integer)
            if (w && !w->isFloat && s.val && s.val->size <= 8 && P.floatish(s.val) && !P.isWideVar(s.val))
                return w->name + " = " + P.bitsExpr(s.val) + ";";
            return (w ? w->name : "v?") + " = " + P.intExpr(w && !w->isFloat && w->width < 8 ? DropNarrowing(P, s.val, w->width) : s.val, 2) + ";";
        }
        case SK::Store: {
            // the entry's store of a parameter into its own home slot, printed as the parameter (EmitVars homedParam): nothing
            if (s.addr && s.addr->op == Op::StackAddr && s.val) {
                auto hp = P.homedParam.find((int64_t)s.addr->k);
                EP v = s.val; if (v->op == Op::Low && v->a.size() == 1) v = v->a[0];
                if (hp != P.homedParam.end() && v->op == Op::Var && (int)v->k == hp->second) return "";
            }
            bool fl = s.val && (s.val->ty == Ty::Float || IsFloatOp(s.val->op) ||
                                (s.val->op == Op::Var && P.web((int)s.val->k) && P.web((int)s.val->k)->isFloat) ||
                                (s.val->op == Op::Low && s.val->a[0]->op == Op::Var && P.web((int)s.val->a[0]->k) && P.web((int)s.val->a[0]->k)->isFloat));
            EP sc = s.val && s.val->op == Op::ZExt && s.val->size == 16 ? s.val->a[0] : s.val;   // (the IR's `movss`: ZExt(f, 16))
            if (s.size == 16 && sc && sc->size <= 8 && P.floatish(sc) && !P.isWideVar(sc)) {
                // a scalar float stored as 16 bytes (`movss xmm0, [m]` zeroed the other lanes; `movups [rcx], xmm0`): the float's
                // bits zero-extended, never `*(_UOWORD *)p = f` (C's float-to-int128 conversion: __fixunssfti, sub_180165A3C)
                std::string a = s.addr->op == Op::Global && !P.dec.image().isExec((uint32_t)s.addr->k)
                              ? "&" + P.dataName((uint32_t)s.addr->k, 16) : P.addrExpr(s.addr, 14);
                bool dbl = sc->size == 8;
                return std::string(dbl ? "_mm_storeu_pd((double *)" : "_mm_storeu_ps((float *)") + a + ", " +
                       (dbl ? "_mm_set_sd(" : "_mm_set_ss(") + P.expr(sc, 2, true) + "));";
            }
            const bool unal16 = s.size == 16 && s.text.find('u') != std::string::npos;   // Lift.cpp store(): "u" unaligned, "i" integer domain
            // a zeroed xmm register stored whole (`xorps xmm0, xmm0; movups [rdx], xmm0`): the intrinsic store of a zero vector --
            // `*(_UOWORD *)p = __RM_O0` went through a stack temporary (sub_14108D190)
            if (s.size == 16 && s.val && s.val->op == Op::Const && s.val->k == 0 && P.castArgs && s.addr->op != Op::StackAddr) {
                std::string a = s.addr->op == Op::Global && !P.dec.image().isExec((uint32_t)s.addr->k) ? "&" + P.dataName((uint32_t)s.addr->k, 16) : P.addrExpr(s.addr, 14);
                if (s.text.find('i') != std::string::npos) return "_mm_storeu_si128((__m128i *)" + a + ", _mm_setzero_si128());";
                if (s.text.find('d') != std::string::npos) return "_mm_storeu_pd((double *)" + a + ", _mm_setzero_pd());";
                return std::string(unal16 ? "_mm_storeu_ps" : "_mm_store_ps") + "((float *)" + a + ", _mm_setzero_ps());";
            }
            if (s.size == 16) {   // a vector store: *(__m128 *)p = v (a plain 16-byte copy stays _OWORD)
                char d = P.vecDom(s.val);
                if (!d && P.floatish(s.val)) d = 'p';   // a float in an xmm register stored whole
                // stored by movdqu / movdqa: an integer-vector store of the value (MSVC: movups load + movdqu store), not _mm_storeu_ps
                if (d == 'p' && s.text.find('i') != std::string::npos) d = 'i';
                // a plain 16-byte copy (no vector op: vecDom says nothing) stored by movups / movaps: an __m128 copy (`_OWORD`
                // would be a struct copy, which MSVC stores with movdqu / movdqa); by movupd / movapd: __m128d
                if ((!d || d == 'x') && s.val && s.val->op == Op::Load && s.val->size == 16) {
                    if (s.text.find('p') != std::string::npos) d = 'p';
                    else if (s.text.find('d') != std::string::npos) d = 'd';
                }
                if (d && d != 'x') {
                    std::string t = d == 'd' ? "__m128d" : d == 'i' ? "__m128i" : "__m128";
                    std::string a = s.addr->op == Op::Global && !P.dec.image().isExec((uint32_t)s.addr->k)
                                  ? "&" + P.dataName((uint32_t)s.addr->k, 16) : P.addrExpr(s.addr, 14);
                    // movups/movdqu (s.text=="u"), OR a store to a fixed global whose RVA is not 16-aligned:
                    // `*(__m128 *)p = v` makes clang emit movaps, which #GPs on a misaligned address (section
                    // layout is preserved, so a non-16-aligned original RVA stays non-16-aligned). Use movups.
                    if (unal16 || (s.addr->op == Op::Global && !P.dec.image().isExec((uint32_t)s.addr->k) && ((uint32_t)s.addr->k & 15)))
                        return std::string(d == 'd' ? "_mm_storeu_pd((double *)" : d == 'i' ? "_mm_storeu_si128((__m128i *)" : "_mm_storeu_ps((float *)") +
                               a + ", " + P.vecExpr(s.val, d) + ");";
                    return "*(" + t + " *)" + a + " = " + P.vecExpr(s.val, d) + ";";
                }
            }
            if (!fl && s.val && s.val->op == Op::Low && (s.size == 4 || s.size == 8) && P.floatish(s.val->a[0])) fl = true;
            // a plain 4 / 8-byte copy the original made with movss / movsd (Lift store() "f"): a float / double copy, BOTH sides
            // typed (`*(double *)d = *(double *)s` -- the bits move unchanged, no conversion); as _QWORD MSVC copies through rax
            if (!fl && (s.size == 4 || s.size == 8) && s.text.find('f') != std::string::npos && s.val && s.val->op == Op::Load && s.val->size == s.size) {
                auto v = std::make_shared<Expr>(*s.val); v->ty = Ty::Float;
                EP ldf = Mk(Op::Load, s.size, { s.addr }); std::const_pointer_cast<Expr>(ldf)->ty = Ty::Float;
                return P.expr(ldf, 2) + " = " + P.expr(v, 2, true) + ";";
            }
            // a constant stored to a float-typed field as its raw bits (`mov dword [float_field], 0x3F800000`):
            // render the float value and the plain field (`field = 1.0`), not `*(_DWORD *)&field = 0x3F800000`.
            EP valExpr = s.val;
            // ... or by movss / movsd (Lift store() "f": `xorps xmm0, xmm0; movss [rcx+98h], xmm0`): a float constant too --
            // as `*(_DWORD *)p = 0` MSVC stores an integer and the rebuilt function differs (sub_1408C2B60)
            if (!fl && s.val && s.val->op == Op::Const && (s.size == 4 || s.size == 8) &&
                (s.text.find('f') != std::string::npos || !P.fieldLvType(s.addr, s.size, true).empty())) {
                double d;
                if (s.size == 4) { uint32_t u = (uint32_t)s.val->k; float f; memcpy(&f, &u, 4); d = f; }
                else { uint64_t u = s.val->k; memcpy(&d, &u, 8); }
                valExpr = FCst(d, s.size); fl = true;
            }
            EP ld = Mk(Op::Load, s.size, { s.addr });
            if (fl) { auto m = std::const_pointer_cast<Expr>(ld); m->ty = Ty::Float; }
            if (unal16) { auto m = std::const_pointer_cast<Expr>(ld); m->name = "u"; }   // an unaligned 16-byte store
            std::string lv = fl ? "" : P.fieldLvType(s.addr, s.size, false);
            if (!lv.empty() && lv.back() == '*') return P.expr(ld, 2) + " = " + P.convTo(lv, s.val, 2) + ";";   // a pointer field
            if (!fl && P.tdb && P.tdb->hasUser() && !P.castArgs && s.val) {   // p->field = p->field + 4  ->  p->field += 4 / ++p->field (user members only)
                EP v = DropNarrowing(P, s.val, s.size); uint64_t c = 0;
                if (v->a.size() == 2 && v->a[0]->op == Op::Load && v->a[0]->size == s.size && v->a[0]->ty != Ty::Float && ExprEq(v->a[0]->a[0], s.addr)) {
                    std::string l = P.expr(ld, 2);
                    if (l.find("->") != std::string::npos || l.find('.') != std::string::npos) {
                        const EP& y = v->a[1]; bool isC = IsConst(y, &c);
                        if (v->op == Op::Add && isC && c == 1) return "++" + l + ";";
                        if (v->op == Op::Add && isC && SignExt(c, y->size) == -1) return "--" + l + ";";
                        const char* op = nullptr;
                        switch (v->op) { case Op::Add: op = "+="; break; case Op::Sub: op = "-="; break; case Op::And: op = "&="; break;
                                         case Op::Or: op = "|="; break; case Op::Xor: op = "^="; break; case Op::Shl: op = "<<="; break; default: break; }
                        if (op) {
                            if (v->op == Op::Add && isC && SignExt(c, y->size) < 0 && SignExt(c, y->size) > -0x100000000ll) return l + " -= " + P.constant((uint64_t)-SignExt(c, y->size), y->size) + ";";
                            std::string bm = BitMaskConst(v->op, y);
                            return l + " " + op + " " + (bm.empty() ? P.intExpr(y, 2) : bm) + ";";
                        }
                    }
                }
            }
            return P.expr(ld, 2) + " = " + (fl ? P.expr(valExpr, 2, true) : P.intExpr(DropNarrowing(P, s.val, s.size), 2)) + ";";
        }
        case SK::Call: {
            if (!s.val) return "__call_unresolved();";
            if (s.hvaRows >= 2) {   // a __vectorcall HVA result: the aggregate, then each row into its register's variable
                char tn[32]; snprintf(tn, sizeof tn, "hv_%llX", (unsigned long long)s.ip);
                EP cv = s.val; while ((cv->op == Op::Low || cv->op == Op::ZExt) && cv->a[0]->op == Op::Call) cv = cv->a[0];
                P.hvaWhole = cv.get(); P.voidCall = true; std::string c = P.expr(cv, 0); P.voidCall = false; P.hvaWhole = nullptr;
                std::string r = "{ __rm_hva" + std::to_string(s.hvaRows) + " " + tn + " = " + c + ";";
                auto row = [&](int v, int k) {
                    if (v < 0) return;
                    auto w = P.web(v); if (!w || !w->used) return;
                    r += " " + w->name + " = " + (w->isFloat && w->width == 16 ? std::string(tn) + ".r[" + std::to_string(k) + "]"
                         : w->isFloat && w->width == 8 ? "_mm_cvtsd_f64(_mm_castps_pd(" + std::string(tn) + ".r[" + std::to_string(k) + "]))"   // (its bits, not a conversion)
                                                                               : "_mm_cvtss_f32(" + std::string(tn) + ".r[" + std::to_string(k) + "])") + ";";
                };
                row(s.dst, 0);
                for (int k = 1; k < s.hvaRows; ++k) row(s.rowDst[k - 1], k);
                return r + " }";
            }
            if (s.dst >= 0) {
                auto w = P.web(s.dst);
                if (w && w->isFloat && w->width == 16) return w->name + " = " + P.vecExpr(s.val, w->vdom) + ";";
                // A shared XMM destination receives the result bits even when its other
                // definitions use a different scalar precision.
                if (w && w->isFloat && (w->width == 4 || w->width == 8) && s.val->size != w->width &&
                    (s.val->size == 16 || (s.val->op == Op::Call && s.val->ty == Ty::Float))) {
                    int pr = 16;
                    return w->name + " = " + P.laneExpr(s.val, w->width, pr) + ";";
                }
                // a 4-byte result in an 8-byte variable: the callee's `mov eax, ...` zero-extended it; C's int
                // would sign-extend (also through a pointer cast), so the value is widened as unsigned int
                EP v = s.val;
                if (w && !w->isFloat && w->width == 8 && v->size == 4 && v->ty != Ty::Float && !P.floatish(v)) v = Mk(Op::ZExt, 8, { v });
                { std::string ct = P.webCType(s.dst); if (w && !ct.empty()) return w->name + " = " + P.convTo(ct, v, 2) + ";"; }
                return (w ? w->name : "v?") + " = " + (w && w->isFloat ? P.expr(v, 2) : P.intExpr(v, 2)) + ";";
            }
            P.voidCall = true;
            EP cv = s.val;   // a discarded result: no width cast around the call (a void callee can't take one)
            while ((cv->op == Op::Low || cv->op == Op::ZExt || cv->op == Op::SExt) && cv->a[0]->op == Op::Call) cv = cv->a[0];
            std::string r = P.expr(cv, 0) + ";";
            P.voidCall = false;
            return r;
        }
        case SK::Asm:
            if (s.val) return P.expr(s.val, 0) + ";";
            return "__asm { " + s.text + " }";
        default: (void)fn; return "";
        }
    }

    bool endsInJump(const Node& n) {
        switch (n.k) {
        case NK::Return: case NK::Break: case NK::Continue: case NK::Goto: case NK::Unreachable: return true;
        case NK::Seq: return !n.kids.empty() && endsInJump(n.kids.back());
        case NK::If: return n.kids.size() == 2 && !n.kids[1].kids.empty() && endsInJump(n.kids[0]) && endsInJump(n.kids[1]);
        default: return false;
        }
    }
    // number of printed statements a node produces (for brace decisions)
    int weight(const Node& n) {
        switch (n.k) {
        case NK::Seq: { int w = 0; for (auto& k : n.kids) w += weight(k); return w; }
        case NK::Block: {
            int w = 0; for (auto& s : P.fn.b[n.block].st) if (s.k != SK::Nop && s.k != SK::Phi) ++w;
            if (P.gotoT[n.block] && !labelPrinted.count(n.block)) w += 2;
            return w;
        }
        case NK::Unreachable: return 0;
        case NK::Return: case NK::Break: case NK::Continue: case NK::Goto: return 1;
        default: return 2;
        }
    }

    void nested(const Node& n, int ind) {
        if (weight(n) == 1 && n.k != NK::If) { node(n, ind + 1); return; }
        line(ind, "{"); node(n, ind + 1); line(ind, "}");
    }

    // the loop's header statement `v = e` evaluated inside its condition: the first use of `v` in the text
    std::string foldPre(const Node& pre, const std::string& cond) {
        const Stmt* only = nullptr;
        for (auto& s : P.fn.b[pre.block].st) if (s.k != SK::Nop) only = &s;
        if (!only) return cond;
        std::string t = stmt(*only);
        while (!t.empty() && (t.back() == ';' || t.back() == ' ')) t.pop_back();
        auto w = P.web(only->dst);
        std::string nm = w ? w->name : std::string();
        auto word = [](char ch) { return isalnum((unsigned char)ch) || ch == '_'; };
        for (size_t pos = cond.find(nm); !nm.empty() && pos != std::string::npos; pos = cond.find(nm, pos + 1)) {
            if ((pos > 0 && word(cond[pos - 1])) || (pos + nm.size() < cond.size() && word(cond[pos + nm.size()]))) continue;
            return cond.substr(0, pos) + "(" + t + ")" + cond.substr(pos + nm.size());
        }
        return "(" + t + ", " + cond + ")";
    }

    // A run of adjacent copies `[d+o] = [s+o]` (16 / 8 / 4 bytes, contiguous) with an 8-byte one made by movsd: a struct copy.
    // MSVC copies a 12-byte struct as `movsd; movsd; mov eax; mov` and a 24-byte one as `movups; movsd` -- but a lone
    // `*(double *)d = *(double *)s` through rax, so the pieces printed one by one never rebuild the movsd (sub_14070C890).
    // `memcpy(d, s, n)` with a constant n compiles to exactly the struct copy. Returns the text and skips the run's other stores.
    std::string copyRun(int b, size_t si) {
        const auto& st = P.fn.b[b].st;
        auto split = [](const EP& e, EP& base, int64_t& off) {
            uint64_t k;
            if (e->op == Op::Add && e->a.size() == 2 && IsConst(e->a[1], &k)) { base = e->a[0]; off = SignExt(k, e->a[1]->size); }
            else { base = e; off = 0; }
        };
        auto isCopy = [](const Stmt& s) {
            return s.k == SK::Store && (s.size == 4 || s.size == 8 || s.size == 16) && s.addr && s.val && s.val->op == Op::Load &&
                   s.val->size == s.size && s.val->a.size() == 1;
        };
        if (!isCopy(st[si]) || skipStmt.count({ b, (int)si })) return "";
        EP db, sb; int64_t d0, s0; split(st[si].addr, db, d0); split(st[si].val->a[0], sb, s0);
        if (ExprEq(db, sb) && d0 == s0) return "";
        int64_t len = 0; bool movsd = false; std::vector<size_t> run;
        for (size_t j = si; j < st.size(); ++j) {
            const Stmt& s = st[j];
            if (s.k == SK::Nop) continue;
            if (!isCopy(s) || skipStmt.count({ b, (int)j }) || s.ehOpen || s.ehClose || s.ehDtor) break;
            EP xb, yb; int64_t xo, yo; split(s.addr, xb, xo); split(s.val->a[0], yb, yo);
            if (!ExprEq(xb, db) || !ExprEq(yb, sb) || xo != d0 + len || yo != s0 + len) break;
            if (s.size == 8 && s.text.find('f') != std::string::npos) movsd = true;
            run.push_back(j); len += s.size;
        }
        if (!movsd || len < 12 || run.size() < 2) return "";
        // the source: a run whose loads read what an earlier store of the run wrote is no copy (overlap)
        if (ExprEq(db, sb) && !(s0 + len <= d0 || d0 + len <= s0)) return "";
        for (size_t k = 1; k < run.size(); ++k) runSkips.insert({ b, (int)run[k] });
        auto at = [&](const EP& base, int64_t off) {
            EP a = off ? Mk(Op::Add, 8, { base, Cst((uint64_t)off, 8) }) : base;
            if (a->op == Op::Global && !P.dec.image().isExec((uint32_t)a->k)) return "&" + P.dataName((uint32_t)a->k, (int)len);
            return "(void *)(" + P.addrExpr(a, 2) + ")";   // (addrExpr: a float-typed pointer is its bits)
        };
        return "memcpy(" + at(db, d0) + ", " + at(sb, s0) + ", " + std::to_string(len) + ");";
    }

    // The `memset` variant: a run of contiguous zero stores from a register (`xor eax, eax; mov [rcx], al`, Lift store() "r")
    // printed as memset(p, 0, n) -- a single small memset compiles to exactly that register form.
    std::string zeroRun(int b, size_t si) {
        if (!P.castArgs) return "";
        const auto& st = P.fn.b[b].st;
        auto isZero = [](const Stmt& s) {
            uint64_t c;
            return s.k == SK::Store && s.size >= 1 && s.size <= 8 && s.addr && s.val && s.text.find('r') != std::string::npos &&
                   s.text.find('f') == std::string::npos && IsConst(s.val, &c) && c == 0;
        };
        if (!isZero(st[si]) || skipStmt.count({ b, (int)si })) return "";
        auto split = [](const EP& e, EP& base, int64_t& off) {
            uint64_t k;
            if (e->op == Op::Add && e->a.size() == 2 && IsConst(e->a[1], &k)) { base = e->a[0]; off = SignExt(k, e->a[1]->size); }
            else { base = e; off = 0; }
        };
        EP db; int64_t d0; split(st[si].addr, db, d0);
        if (db->op == Op::StackAddr || db->op == Op::Global) return "";   // (frame slots and globals: their own variables)
        int64_t len = 0; std::vector<size_t> run;
        for (size_t j = si; j < st.size(); ++j) {
            const Stmt& s = st[j];
            if (s.k == SK::Nop) continue;
            if (!isZero(s) || skipStmt.count({ b, (int)j }) || s.ehOpen || s.ehClose || s.ehDtor) break;
            EP xb; int64_t xo; split(s.addr, xb, xo);
            if (!ExprEq(xb, db) || xo != d0 + len) break;
            run.push_back(j); len += s.size;
        }
        if (run.empty()) return "";
        for (size_t k = 1; k < run.size(); ++k) runSkips.insert({ b, (int)run[k] });
        EP a = d0 ? Mk(Op::Add, 8, { db, Cst((uint64_t)d0, 8) }) : db;
        return "memset((void *)(" + P.addrExpr(a, 2) + "), 0, " + std::to_string(len) + ");";
    }

    void node(const Node& n, int ind, bool last = false) {
        const Function& fn = P.fn;
        struct Up { PrintedLine& r; PrintedLine old; ~Up() { r = old; } } up{ ref, ref }; ref = PrintedLine{ &n, nullptr, {} };
        switch (n.k) {
        case NK::Seq:
            for (size_t i = 0; i < n.kids.size(); ++i) node(n.kids[i], ind, last && i + 1 == n.kids.size());
            return;
        case NK::Block:
            if (P.gotoT[n.block] && !labelPrinted.count(n.block)) { labelPrinted.insert(n.block); addSrc(fn.b[n.block].start, Prov()); raw(label(n.block) + ":"); }
            runSkips.clear();
            for (size_t si = 0; si < fn.b[n.block].st.size(); ++si) {
                const Stmt& s = fn.b[n.block].st[si];
                // a scoped C++ frame object: `{` and its declaration before its constructor, `}` after its destructor
                if (s.ehOpen && scopeDecl) { line(ind, "{"); ++scopeInd; line(ind, scopeDecl(s.ehOpen - 1)); }
                bool close = s.ehClose && scopeDecl;
                if (skipStmt.count({ n.block, (int)si }) || runSkips.count({ n.block, (int)si })) { if (close) { --scopeInd; line(ind, "}"); } continue; }
                std::string t = DcVariant("no-copyrun") ? std::string() : copyRun(n.block, si);
                // (zeroRun -- register-stored zeros as memset -- measured -1,151 on reach as a general rule: the `memset` variant only)
                if (t.empty() && DcVariant("memset")) t = zeroRun(n.block, si);
                ref.st = { (int)si }; if (!t.empty()) for (auto& r : runSkips) if (r.second > (int)si) ref.st.push_back(r.second);
                if (t.empty()) t = stmt(s);
                if (t.empty()) { if (close) { --scopeInd; line(ind, "}"); } continue; }
                if (inlMarks) t += inlineMark(s); else inlineNote(s, ind);
                addSrc(s.ip, s.src); if (rec && !s.ip) pendSyn = true;
                root(s.val); root(s.addr); if (rec) rootIp = s.ip;
                if (siteMarks && s.ip) { char m[32]; snprintf(m, sizeof m, " /*@%llX*/", (unsigned long long)s.ip); t += m; }
                line(ind, t);
                if (close) { --scopeInd; line(ind, "}"); } }
            return;
        case NK::Return: {
            const Term& t = fn.b[n.block].t;
            addSrc(t.ip, t.src); if (fn.retSize || fn.retFloat) { addSrc(t.raxIp, Prov()); addSrc(t.xmm0Ip, Prov()); }
            root(t.retVal);
            if (fn.retHva >= 2 && t.retXmm) {   // a __vectorcall HVA result: the rows in xmm0..xmm(n-1)
                std::string r = "return RM_HVA_LIT(__rm_hva" + std::to_string(fn.retHva) + "){ { " + P.vecExpr(t.retXmm, 'p');   // (a compound literal is C only: the prelude makes it `T{...}` in C++)
                for (int k = 1; k < fn.retHva; ++k) r += ", " + (t.retRows[k - 1] ? P.vecExpr(t.retRows[k - 1], 'p') : std::string("_mm_setzero_ps()"));
                line(ind, r + " } };");
            }
            else if (fn.retFloat && t.retXmm) {   // an integer computed into xmm0 returns its bits as a float
                int pr = 16;
                line(ind, "return " + (fn.retSize == 4 || fn.retSize == 8 ? P.laneExpr(t.retXmm, fn.retSize, pr) : fn.retSize == 16 ? P.vecExpr(t.retXmm, 'p') : P.expr(t.retXmm, 0, true)) + ";");
            }
            else if (fn.retSize && t.retVal && !P.retC.empty()) line(ind, "return " + P.convTo(P.retC, t.retVal, 0) + ";");
            else if (fn.retSize && t.retVal && fn.retSize <= 8 && P.floatish(t.retVal)) line(ind, "return " + P.bitsExpr(t.retVal) + ";");   // a float computed and returned as integer bits
            else if (fn.retSize && t.retVal) line(ind, "return " + P.intExpr(fn.retSize < 8 ? DropNarrowing(P, t.retVal, fn.retSize) : t.retVal, 0) + ";");
            else if (!last) line(ind, "return;");
            return;
        }
        case NK::Unreachable: return;
        case NK::Try:
            line(ind, "try"); line(ind, "{"); node(n.kids[0], ind + 1); line(ind, "}");
            for (size_t k = 1; k < n.kids.size(); ++k) { line(ind, "catch (" + fn.tries[n.block].catches[k - 1].decl + ")"); line(ind, "{"); node(n.kids[k], ind + 1); line(ind, "}"); }
            return;
        case NK::Break: addSrc(n.ip, Prov()); line(ind, "break;"); return;
        case NK::Continue: addSrc(n.ip, Prov()); line(ind, "continue;"); return;
        case NK::Goto: addSrc(n.ip, Prov()); line(ind, "goto " + label(n.block) + ";"); return;
        case NK::If: {
            addSrc(n.ip, n.src);
            root(n.cond);
            line(ind, "if ( " + P.expr(n.cond, 0) + " )");
            nested(n.kids[0], ind);
            const Node* e = &n.kids[1];
            while (e->k == NK::Seq) {
                const Node* one = nullptr; int cnt = 0;
                for (auto& k : e->kids) if (weight(k) > 0 || k.k != NK::Block) { one = &k; ++cnt; }
                if (cnt != 1) break;
                e = one;
            }
            if (e->k == NK::If) { prefix = "else "; node(*e, ind); }
            else if (weight(n.kids[1]) > 0) { line(ind, "else"); nested(n.kids[1], ind); }
            return;
        }
        case NK::While:
            if (n.block >= 0 && P.gotoT[n.block] && !labelPrinted.count(n.block)) { labelPrinted.insert(n.block); addSrc(fn.b[n.block].start, Prov()); raw(label(n.block) + ":"); }
            {
                std::string c = n.cond ? P.expr(n.cond, 0) : std::string("1");
                if (n.kids.size() == 2 && n.cond) { c = foldPre(n.kids[1], c); for (auto& s : P.fn.b[n.kids[1].block].st) if (s.k != SK::Nop) addSrc(s.ip, s.src); }   // `while ( (v = e) != 0 )`
                addSrc(n.ip, n.src); if (!n.cond) addSrc(n.hdr, Prov());
                line(ind, "while ( " + c + " )");
            }
            line(ind, "{"); node(n.kids[0], ind + 1); addSrc(0, n.back); line(ind, "}");
            return;
        case NK::For: {
            auto hdr = [&](int b, int i) { std::string t = stmt(P.fn.b[b].st[i]); while (!t.empty() && (t.back() == ';' || t.back() == ' ')) t.pop_back(); return t; };
            { const Stmt& a = P.fn.b[n.aux[0]].st[n.aux[1]]; const Stmt& z = P.fn.b[n.aux[2]].st[n.aux[3]]; addSrc(n.ip, n.src); addSrc(a.ip, a.src); addSrc(z.ip, z.src); }
            line(ind, "for ( " + hdr(n.aux[0], n.aux[1]) + "; " + (n.cond ? P.expr(n.cond, 0) : std::string()) + "; " + hdr(n.aux[2], n.aux[3]) + " )");
            line(ind, "{"); node(n.kids[0], ind + 1); addSrc(0, n.back); line(ind, "}");
            return;
        }
        case NK::DoWhile:
            if (P.castArgs) {   // compilable: a pure down-counter loop is `while ( v-- )` (countedWhile)
                std::pair<int, int> dec; std::string nm;
                if (countedWhile(n, dec, nm)) {
                    addSrc(n.hdr, Prov()); addSrc(n.ip, n.src);
                    line(ind, "while ( " + nm + "-- )");
                    skipStmt.insert(dec);
                    line(ind, "{"); node(n.kids[0], ind + 1); addSrc(0, n.back); line(ind, "}");
                    skipStmt.erase(dec);
                    return;
                }
            }
            // `do` is a purely structural keyword: don't attribute n.hdr (the loop's first body instruction) to it,
            // or it steals the primary line from the first body statement (a breakpoint on that PC would highlight
            // `do` instead of the call/statement that actually runs at n.hdr). The first body statement owns n.hdr.
            line(ind, "do"); line(ind, "{"); node(n.kids[0], ind + 1); addSrc(0, n.back); line(ind, "}");
            addSrc(n.ip, n.src);
            line(ind, "while ( " + P.expr(n.cond, 0) + " );");
            return;
        case NK::Switch: {
            addSrc(n.ip, n.src);
            // a switch on a float value's bits (halo4_tag_test.exe 0x141148990: `movss [rsp+30h], xmm0; mov ecx, [rsp+30h]`, then the
            // INF / NaN patterns as cases): C switches on no float, the case labels are the bits
            line(ind, "switch ( " + (P.floatish(n.cond) && (n.cond->size == 4 || n.cond->size == 8) && !P.isWideVar(n.cond) ? std::string(n.cond->size == 4 ? "(unsigned int)" : "(unsigned __int64)") + P.bitsExpr(n.cond) : P.expr(n.cond, 0)) + " )");   // (unsigned: the cases print as 0xFF800000)
            line(ind, "{");
            std::vector<const Node*> cs; for (auto& k : n.kids) cs.push_back(&k);
            std::stable_sort(cs.begin(), cs.end(), [](const Node* a, const Node* b) {
                if (a->isDefault != b->isDefault) return !a->isDefault;
                int64_t x = a->vals.empty() ? 0 : a->vals[0], y = b->vals.empty() ? 0 : b->vals[0]; return x < y; });
            for (const Node* c : cs) {
                ref.kase = c;
                // a byte / word index of unsigned type: the case values are its unsigned values (`case 0x80`, not -128)
                const bool uns = n.cond && n.cond->size < 4 && (P.isUnsignedExpr(n.cond) || n.cond->op == Op::Load);
                for (auto v : c->vals) {
                    addSrc(c->hdr, Prov()); addSrc(c->ip, c->src);
                    line(ind + 1, "case " + (uns ? P.constant((uint64_t)v & MaskOf(n.cond->size), 4) : P.constant((uint64_t)v, n.cond ? n.cond->size : 4)) + ":"); }
                if (c->isDefault) { addSrc(c->hdr, Prov()); line(ind + 1, "default:"); }
                node(c->kids[0], ind + 2);
                if (!endsInJump(c->kids[0])) line(ind + 2, "break;");
            }
            ref.kase = nullptr;
            line(ind, "}");
            return;
        }
        default: return;
        }
    }
};

} // namespace

// REVERSEME_DC_UNINIT_NOTES=1: why a variable may be read before any statement sets it, per web:
// the machine location whose entry value it holds (`live-in r9`), or the call whose clobber
// defines it (`clobber r11 by sub_X`). Read by tools/emit/uninit_worklist.py.
static std::map<int, std::string> UninitNotes(CPrinter& P) {
    const Function& fn = P.fn;
    std::map<int, std::string> out;
    auto locName = [&](int loc) {
        const Loc& l = fn.locs[loc];
        char nb[48];
        switch (l.kind) {
        case LocKind::Reg: snprintf(nb, sizeof nb, "%s", GprName((int)l.idx)); break;
        case LocKind::Xmm: snprintf(nb, sizeof nb, "xmm%d", (int)l.idx); break;
        case LocKind::Stack: snprintf(nb, sizeof nb, "stack%s0x%llX", l.idx < 0 ? "-" : "+", (unsigned long long)(l.idx < 0 ? -l.idx : l.idx)); break;
        case LocKind::Tmp: snprintf(nb, sizeof nb, "tmp"); break;
        case LocKind::PGpr: snprintf(nb, sizeof nb, "r%d", (int)l.idx); break;
        case LocKind::PFpr: snprintf(nb, sizeof nb, "f%d", (int)l.idx); break;
        case LocKind::PVr: snprintf(nb, sizeof nb, "v%d", (int)l.idx); break;
        case LocKind::PCr: snprintf(nb, sizeof nb, "cr%d.%d", (int)l.idx / 4, (int)l.idx & 3); break;
        case LocKind::PSpr: snprintf(nb, sizeof nb, "spr%d", (int)l.idx); break;
        default: snprintf(nb, sizeof nb, "flags"); break;
        }
        return std::string(nb);
    };
    auto add = [&](int v, const std::string& what) {
        int w = fn.vars[v].web >= 0 ? fn.vars[v].web : v;
        std::string& n = out[w];
        if (n.find(what) == std::string::npos) n += (n.empty() ? "" : "; ") + what;
    };
    for (size_t v = 0; v < fn.vars.size(); ++v)
        if (fn.vars[v].version == 0 && fn.vars[v].loc >= 0) add((int)v, "live-in " + locName(fn.vars[v].loc));
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k != SK::Call || s.defs.empty()) continue;
            std::string callee = "indirect";
            if (s.val && s.val->op == Op::Call && s.val->a[0]->op == Op::Global) callee = P.fnName((uint32_t)s.val->a[0]->k);
            if (s.val && s.val->op == Op::Call && !s.val->name.empty()) callee = s.val->name;
            for (int d : s.defs) if (d >= 0 && fn.vars[d].loc >= 0) add(d, "clobber " + locName(fn.vars[d].loc) + " by " + callee);
        }
    }
    return out;
}

struct SehScope { uint32_t b, e, hnd, tgt; };

// ---- SEH __try / __except in compilable C ---------------------------------------------------------------------------------------
// A __C_specific_handler scope table row: [b, e) is guarded, hnd the filter (0/1: a constant) or the __finally funclet, tgt the
// __except target (0: __finally). x64 puts the filter and the handler outside the function's flow, so the printed C had lost
// the __try: an exception the original catches right there escaped to the next frame up (reach_tag_test.exe's thread namer
// RaiseException(0x406D1388) reached the game's top-level crash filter and the process exited at startup).
// The guarded lines are the body lines whose instructions all lie in [b, e) (the line map, recorded while printing); a scope
// is wrapped when those lines are one brace-balanced run and the handler is empty -- the __except target is where the
// guarded code continues anyway (e == tgt, or `jmp tgt` right after it). The filter funclet takes (EXCEPTION_POINTERS *,
// establisher frame); one that reads only the first is called as a function from the __except expression. Anything else
// stays as it was (the comment above the body says so). The macros are the preludes': __try / __except under MSVC, a
// plain block elsewhere.
static void WrapSehScopes(CPrinter& P, const Function& fn, const std::vector<SehScope>& scopes, std::string& body,
                          std::vector<LineMapLine>& ents) {
    const dc::Image& im = P.dec.image();
    std::vector<std::string> lines;
    for (size_t a = 0; a < body.size();) {
        size_t e = body.find('\n', a);
        lines.push_back(body.substr(a, e == std::string::npos ? std::string::npos : e - a));
        a = e == std::string::npos ? body.size() : e + 1;
    }
    if (ents.size() < lines.size()) ents.resize(lines.size());
    auto braces = [](const std::string& l, int& depth) {   // net braces of a line, outside string / char literals
        char q = 0;
        for (size_t i = 0; i < l.size(); ++i) {
            char c = l[i];
            if (q) { if (c == '\\') ++i; else if (c == q) q = 0; continue; }
            if (c == '"' || c == '\'') q = c;
            else if (c == '/' && i + 1 < l.size() && l[i + 1] == '/') break;
            else if (c == '{') ++depth;
            else if (c == '}') { if (--depth < 0) return false; }
        }
        return true;
    };
    bool changed = false;
    for (const SehScope& sc : scopes) {
        if (sc.tgt == 0) continue;   // __finally: its normal-path copy is inline already; the unwind path is not printed
        // the handler is empty: control after the guarded code goes to the target anyway
        uint32_t after = sc.e, jt = 0;
        while (im.valid(after, 1) && im.u8(after) == 0x90 && after < sc.tgt) ++after;
        if (after == sc.tgt) jt = sc.tgt;
        else if (im.valid(after, 2) && im.u8(after) == 0xEB) jt = after + 2 + (int8_t)im.u8(after + 1);
        else if (im.valid(after, 5) && im.u8(after) == 0xE9) jt = after + 5 + (int32_t)im.u32(after + 1);
        if (jt != sc.tgt) continue;
        std::string filter;
        if (sc.hnd <= 1) filter = std::to_string(sc.hnd);
        else {
            const Summary* fs = P.dec.summary(sc.hnd, 1);
            if (!fs || !fs->known || fs->params.size() > 1) continue;   // reads the establisher frame: not callable from C
            filter = "((int (__fastcall *)(__int64))" + P.fnName(sc.hnd) + ")((__int64)__RM_EXC_INFO)";   // (an integer: the MSVC pass rewrites `void *`)
        }
        auto in = [&](uint64_t va) { uint32_t r = (uint32_t)(va - fn.base); return r >= sc.b && r < sc.e; };
        int lo = -1, hi = -1;
        bool outside = false;
        // a line is where its statement's own instruction (the line map's primary) runs; operands folded into it from
        // before the scope (`xor eax, eax` giving RaiseException its 0) do not move the statement
        for (size_t i = 0; i < lines.size(); ++i)
            if (ents[i].primary && in(ents[i].primary)) { if (lo < 0) lo = (int)i; hi = (int)i; }
        if (lo < 0 || outside) continue;
        for (int i = lo; i <= hi; ++i) if (ents[i].primary && !in(ents[i].primary)) outside = true;
        int depth = 0; bool ok = !outside;
        for (int i = lo; ok && i <= hi; ++i) ok = braces(lines[i], depth);
        if (!ok || depth != 0) continue;
        std::string ind = lines[lo].substr(0, lines[lo].find_first_not_of(' '));
        for (int i = lo; i <= hi; ++i) lines[i] = "  " + lines[i];
        lines.insert(lines.begin() + hi + 1, { ind + "}", ind + "__RM_EXCEPT(" + filter + ")", ind + "{", ind + "}" });
        lines.insert(lines.begin() + lo, { ind + "__RM_TRY", ind + "{" });
        ents.insert(ents.begin() + hi + 1, 4, LineMapLine());
        ents.insert(ents.begin() + lo, 2, LineMapLine());
        changed = true;
    }
    if (!changed) return;
    body.clear();
    for (auto& l : lines) { body += l; body += '\n'; }
}

// A loop may start its cursor inside a stack array. Include the bytes accessed
// before that initial address, e.g. the first column of an IDCT workspace.
static void IncludeFrameCursorPrefixes(Function& fn) {
    if (fn.escapedRanges.empty()) return;
    std::set<std::pair<int64_t, int64_t>> prefixes;
    std::map<int, int64_t> starts;
    for (const auto& b : fn.b) if (!b.dead)
        for (const auto& st : b.st)
            if (st.k == SK::Assign && st.val && st.val->op == Op::StackAddr)
                starts[st.dst] = (int64_t)st.val->k;
    for (auto& b : fn.b) {
        if (b.dead) continue;
        std::map<int, int64_t> cursors;
        for (const auto& st : b.st) {
            if (st.k != SK::Phi || st.phi.size() != 2) continue;
            for (int incoming : st.phi) {
                auto origin = starts.find(incoming);
                if (origin != starts.end() && origin->second < 0)
                    cursors[st.dst] = origin->second;
            }
        }
        if (cursors.empty()) continue;
        auto includePrefix = [&](const EP& addr) {
            if (!addr || addr->op != Op::Add || addr->a[0]->op != Op::Var || addr->a[1]->op != Op::Const) return;
            auto it = cursors.find((int)addr->a[0]->k);
            if (it == cursors.end()) return;
            int64_t base = it->second, disp = (int64_t)addr->a[1]->k;
            if (disp >= 0) return;
            for (auto [lo, hi] : fn.escapedRanges)
                if (lo <= base && base < hi && disp >= -0x1000000 && base + disp < lo)
                    prefixes.emplace(base + disp, base + 1);
        };
        std::function<void(const EP&)> reads = [&](const EP& e) {
            if (!e) return;
            if (e->op == Op::Load) includePrefix(e->a[0]);
            for (const auto& arg : e->a) reads(arg);
        };
        for (auto& st : b.st) {
            if (st.k == SK::Store) includePrefix(st.addr);
            ForEachExpr(st, [&](EP& e) { reads(e); });
        }
        ForEachExpr(b.t, [&](EP& e) { reads(e); });
    }
    fn.escapedRanges.insert(fn.escapedRanges.end(), prefixes.begin(), prefixes.end());
}

std::string EmitC(Decompiler& d, Function& fn, const DecompileOptions& o) {
    prof::Mark pm;
    pm("emit:switch+dupret");
    SwitchFromCompareTrees(fn);
    DuplicateReturns(fn, o.compilable);
    UnrotateLoops(fn);
    pm("optimize");
    Optimize(fn);
    pm("emit:outofssa+cfg");
    if (o.compilable) IncludeFrameCursorPrefixes(fn);
    OutOfSSA(fn);
    // Readable output: re-fold variables OutOfSSA re-materialised as `v = 0; ... (T)v` back to the constant 0
    // (ZeroFold.cpp). Off for compilable text (REVERSEME_DC_NO_ZEROFOLD forces it off for A/B checks).
    if (!o.compilable && !getenv("REVERSEME_DC_NO_ZEROFOLD")) FoldZeroWebs(fn);
    if (!o.compilable) UserVoidFix(d, fn);
    PrepareCfg(fn);
    std::vector<char> gotoT;
    if (o.compilable) MarkEhObjects(fn, d);
    pm("emit:structure");
    Node root = Structure(fn, gotoT);
    pm("emit:refine");
    auto dumpAst = [&](const char* tag) {   // REVERSEME_DC_AST=1: the structured tree (node kinds, blocks) before / after refinement
        if (!getenv("REVERSEME_DC_AST")) return;
        static const char* kn[] = { "Seq", "Block", "If", "While", "DoWhile", "For", "Switch", "Case", "Break", "Continue", "Goto", "Try", "Return", "Unreachable" };
        std::function<void(const Node&, int)> go = [&](const Node& n, int d) {
            unsigned k = (unsigned)n.k;
            fprintf(stderr, "%*s%s b%d%s\n", d * 2, "", k < sizeof kn / sizeof *kn ? kn[k] : "?", n.block, n.block >= 0 && n.block < (int)fn.b.size() ? (" @" + std::to_string(fn.b[n.block].start)).c_str() : "");
            for (auto& c : n.kids) go(c, d + 1);
        };
        fprintf(stderr, "== AST %s\n", tag); go(root, 0);
    };
    // REVERSEME_DC_CLOBBER_LOG=<file>: an address in the final IR built on an undefined value (a register a call clobbered
    // and its summary does not return -- Matrix_MultiplyPoint3D's pointer typed float, its caller reading rax as 0): the C
    // dereferences null. One line per site: <fn rva> <statement ip>.
    if (static const char* clog = getenv("REVERSEME_DC_CLOBBER_LOG"); clog && o.compilable) {
        std::vector<char> undefVar(fn.vars.size(), 0);
        for (auto& B : fn.b) { if (B.dead) continue; for (auto& st : B.st) if (st.k == SK::Assign && st.dst >= 0 && st.val && st.val->op == Op::Undef && st.val->size == 8) undefVar[st.dst] = 1; }
        auto bad = [&](const EP& a) { bool b = false; std::function<void(const EP&)> g = [&](const EP& x) { if (!x || b || x->op == Op::Call) return; if (x->op == Op::Undef || (x->op == Op::Var && x->k < undefVar.size() && undefVar[x->k])) b = true; for (auto& k : x->a) g(k); }; g(a); return b; };
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& st : B.st) {
                bool hit = st.k == SK::Store && st.addr && bad(st.addr);
                std::function<void(const EP&)> g = [&](const EP& x) { if (!x || hit) return; if (x->op == Op::Load && bad(x->a[0])) hit = true; for (auto& k : x->a) g(k); };
                ForEachExpr(st, [&](EP& e) { g(e); });
                if (hit) if (FILE* lf = fopen(clog, "a")) { fprintf(lf, "%X %llX\n", fn.rva, (unsigned long long)st.ip); fclose(lf); }
            }
        }
    }
    dumpAst("structured");
    if (!getenv("REVERSEME_DC_NOREFINE")) RefineAst(fn, root, gotoT);
    dumpAst("refined");
    if (!CheckTries(fn, root, fn.tryWhy)) return std::string();   // (Decompiler::decompileImpl: again without them)
    pm("emit:vars");
    CPrinter P(d, fn);
    SetEmitAddr32(d.image().ppc());   // PPC: addresses are 32-bit; let the field/array recognizers see through the masking
    P.gotoT = gotoT;
    P.castArgs = o.compilable;
    P.annotateRecords = o.comments && d.dataName != nullptr;   // `func` output (the compare scorer runs with auto names)
    P.analyzeVars();
    P.planFrameRecords();
    // C++ frame objects (EhObjects.cpp) print through the __RM_EH_* macros only as the start of an escaped frame region wider
    // than a scalar (an array or a struct of fields); a SCOPED one only where the AST lets `{ T obj; .. }` wrap exactly its
    // life (constructor and destructor in one statement sequence, no label / jump in between, the region used nowhere else).
    // Every object dropped here keeps its explicit destructor call.
    std::set<int64_t> scopedRegions;
    if (!fn.ehObjs.empty()) {
        auto svAt = [&](int64_t off) -> const StackVar* { for (auto& sv : P.stackVars) if (sv.lo == off && !sv.isParam && !sv.isVa && sv.hi - sv.lo > 8) return &sv; return nullptr; };
        const size_t nObj = fn.ehObjs.size();
        std::vector<char> keepF(nObj, 0);
        for (size_t k = 0; k < nObj; ++k) {
            auto& e = fn.ehObjs[k];
            if (e.scoped || !svAt(e.off)) continue;
            bool dup = false; for (size_t j2 = 0; j2 < k; ++j2) if (keepF[j2] && !fn.ehObjs[j2].scoped && fn.ehObjs[j2].off == e.off) dup = true;
            if (!dup) keepF[k] = 1;
        }
        // where a statement sits in the AST: its block node's parent and index
        struct At { const Node* par = nullptr; size_t idx = 0; int block = -1; };
        auto locate = [&](uint64_t ip) {
            At r;
            std::function<void(const Node&)> go = [&](const Node& n) {
                for (size_t k = 0; k < n.kids.size() && !r.par; ++k) {
                    const Node& c = n.kids[k];
                    if (c.k == NK::Block && c.block >= 0) for (auto& st : fn.b[c.block].st) if (st.ip == ip && (st.ehOpen || st.ehDtor)) { r.par = &n; r.idx = k; r.block = c.block; }
                    if (!r.par) go(c);
                }
            };
            go(root);
            return r;
        };
        std::function<bool(const Node&)> clean = [&](const Node& n) {   // no jump out of / label into a scope
            if (n.k == NK::Goto || n.k == NK::Break || n.k == NK::Continue || n.k == NK::Return) return false;
            if ((n.k == NK::Block || n.k == NK::While) && n.block >= 0 && n.block < (int)P.gotoT.size() && P.gotoT[n.block]) return false;
            for (auto& c : n.kids) if (!clean(c)) return false;
            return true;
        };
        for (size_t k = 0; k < nObj; ++k) {
            auto& e = fn.ehObjs[k];
            if (!e.scoped || !svAt(e.off)) continue;
            bool fnScope = false; for (size_t j2 = 0; j2 < nObj; ++j2) if (keepF[j2] && !fn.ehObjs[j2].scoped && fn.ehObjs[j2].off == e.off) fnScope = true;
            if (fnScope) continue;
            At c = locate(e.ctorIp), d2 = locate(e.dtorIp);
            if (!c.par || c.par != d2.par || c.idx > d2.idx) continue;
            bool ok = true;
            for (size_t m = c.idx + 1; m < d2.idx && ok; ++m) ok = clean(c.par->kids[m]);
            if (ok && d2.idx != c.idx && P.gotoT[d2.block]) ok = false;   // a label at the destructor's block: inside the scope
            if (ok) keepF[k] = 1;
        }
        // the region of a scoped object: used only while one of its scopes is open (print order)
        std::set<int64_t> bad;
        {
            std::vector<int> open;
            auto regionOf = [&](int64_t off) { const StackVar* sv = svAt(off); return sv ? std::make_pair(sv->lo, sv->hi) : std::make_pair(off, off + 1); };
            auto refs = [&](const EP& e, int64_t lo, int64_t hi) {
                bool t = false;
                std::function<void(const EP&)> g = [&](const EP& x) { if (!x || t) return; if (x->op == Op::StackAddr && (int64_t)x->k >= lo && (int64_t)x->k < hi) t = true; for (auto& a : x->a) g(a); };
                g(e); return t;
            };
            auto check = [&](const std::function<void(const std::function<void(EP&)>&)>& each) {
                for (size_t k = 0; k < nObj; ++k) {
                    if (!keepF[k] || !fn.ehObjs[k].scoped) continue;
                    auto [lo, hi] = regionOf(fn.ehObjs[k].off);
                    bool r = false; each([&](EP& e) { if (refs(e, lo, hi)) r = true; });
                    if (!r) continue;
                    bool in = false; for (int o2 : open) if (fn.ehObjs[o2].off == fn.ehObjs[k].off) in = true;
                    if (!in) bad.insert(fn.ehObjs[k].off);
                }
            };
            std::function<void(const Node&)> go = [&](const Node& n) {
                if (n.k == NK::Block && n.block >= 0) {
                    for (auto& st : fn.b[n.block].st) {
                        if (st.ehOpen && keepF[st.ehOpen - 1]) open.push_back(st.ehOpen - 1);
                        check([&](const std::function<void(EP&)>& f) { ForEachExpr(const_cast<Stmt&>(st), f); });
                        if (st.ehClose && keepF[st.ehClose - 1] && !open.empty() && open.back() == st.ehClose - 1) open.pop_back();
                    }
                }
                if ((n.k == NK::Return || n.k == NK::Block) && n.block >= 0) check([&](const std::function<void(EP&)>& f) { ForEachExpr(const_cast<Term&>(fn.b[n.block].t), f); });
                if (n.cond) { EP c2 = n.cond; check([&](const std::function<void(EP&)>& f) { f(c2); }); }
                for (auto& c : n.kids) go(c);
            };
            go(root);
        }
        for (size_t k = 0; k < nObj; ++k) if (keepF[k] && fn.ehObjs[k].scoped && bad.count(fn.ehObjs[k].off)) keepF[k] = 0;
        // keep / renumber; unmark the statements of the dropped ones
        std::vector<Function::EhObj> keep; std::vector<int> newId(nObj, -1);
        std::set<uint64_t> sites;
        for (size_t k = 0; k < nObj; ++k) if (keepF[k]) { newId[k] = (int)keep.size(); keep.push_back(fn.ehObjs[k]); for (uint64_t ip : fn.ehObjs[k].siteIps) sites.insert(ip);
                                                          if (fn.ehObjs[k].scoped) scopedRegions.insert(fn.ehObjs[k].off); }
        for (auto& B : fn.b) for (auto& st : B.st) {
            if (st.ehDtor && !sites.count(st.ip)) st.ehDtor = false;
            if (st.ehOpen) st.ehOpen = newId[st.ehOpen - 1] + 1;
            if (st.ehClose) { st.ehClose = newId[st.ehClose - 1] + 1; if (!st.ehClose) st.ehDtor = sites.count(st.ip) != 0 && st.ehDtor; }
        }
        fn.ehObjs = keep;
        // the original's own unwind-help store (`v7.m10 = -2`): MSVC writes its own for the C++ objects
        if (!keep.empty() && fn.ehUnwindHelp != INT64_MIN)
            for (auto& B : fn.b) for (auto& st : B.st) {
                uint64_t c = 0;
                if (st.k == SK::Store && st.addr && st.addr->op == Op::StackAddr && (int64_t)st.addr->k == fn.ehUnwindHelp && st.size == 8 &&
                    st.val && IsConst(st.val, &c) && c == 0xFFFFFFFFFFFFFFFEull) st.ehDtor = true;
            }
    }
    P.typeVars();
    P.applyUserNames(o.nameLocals);
    if (o.flowObs) P.observeFlow(*o.flowObs);
    pm("emit:print");
    Out out(P);
    out.siteMarks = o.siteMarks;
    out.rec = o.lineMap != nullptr || o.compilable;   // compilable: the SEH __try wrap below needs each line's instructions
    std::vector<InlineSite> shown;   // readable `func` output only; conf 2 (conf 1 stays in `inlines` / SQL: about half of those are twin functions)
    if (P.annotateRecords && !o.compilable && !o.ir)
        if (const std::vector<InlineSite>* v = d.inlineSites(fn.rva)) { for (auto& s : *v) if (s.conf() >= 2) shown.push_back(s); if (!shown.empty()) out.inl = &shown; }
    if (o.inlineMarks)
        if (const std::vector<InlineSite>* v = d.inlineSites(fn.rva)) { for (auto& s : *v) if (s.conf() >= 1 && s.kind != 'c') shown.push_back(s); out.inlMarks = true; if (!shown.empty()) out.inl = &shown; }
    // scoped C++ frame objects: their declaration, printed where their scope opens
    auto ehDeclText = [&](const Function::EhObj& eo) -> std::string {
        const StackVar* sv = nullptr; for (auto& x : P.stackVars) if (x.lo == eo.off && !x.isParam && !x.isVa) sv = &x;
        if (!sv) return "";
        int64_t n = sv->hi - sv->lo;
        if (!sv->rec.empty()) {
            std::string dd = "struct __RM_EH_TAG(" + sv->name + ") { ";
            for (auto& f : sv->rec) {
                if (f.arr) dd += "_BYTE " + f.name + "[" + std::to_string(f.size) + "]; ";
                else dd += (f.fl ? P.memType((uint8_t)f.size, true) : P.memType((uint8_t)f.size, false)) + " " + f.name + "; ";
            }
            return dd + (eo.body.empty() ? "__RM_EH_DTOR(" + sv->name + ", " + P.fnName(eo.dtor) + ")" : "__RM_EH_DTORB(" + sv->name + ", (" + eo.body + "))") + " } " + sv->name + ";";
        }
        std::string el = sv->el ? P.memType(sv->el, sv->elFl) : "_BYTE";
        int64_t cnt = sv->el ? n / sv->el : n;
        return (eo.body.empty() ? "__RM_EH_ARR(" + el + ", " + sv->name + ", " + std::to_string(cnt) + ", " + P.fnName(eo.dtor) + ")"
                                : "__RM_EH_ARRB(" + el + ", " + sv->name + ", " + std::to_string(cnt) + ", (" + eo.body + "))") + ";";
    };
    if (!scopedRegions.empty()) out.scopeDecl = [&](int id) { return id >= 0 && id < (int)fn.ehObjs.size() ? ehDeclText(fn.ehObjs[id]) : std::string(); };
    out.collectSkips(root);
    out.node(root, 1, true);
    // self-check: every live block with code is in the AST, every goto has its label
    {
        std::vector<char> seen(fn.b.size(), 0);
        std::function<void(const Node&)> walk = [&](const Node& n) { if (n.k == NK::Block || n.k == NK::Return) seen[n.block] = 1; for (auto& k : n.kids) walk(k); };
        walk(root);
        for (size_t b = 0; b < fn.b.size(); ++b) {
            if (fn.b[b].dead || seen[b] || fn.foldedBlocks.count((int)b)) continue;
            bool code = fn.b[b].t.k == TK::Ret; for (auto& s : fn.b[b].st) if (s.k != SK::Nop) code = true;
            if (!code) continue;
            // reachable at all? (the structurer only drops what no path reaches)
            if (fn.b[b].pred.empty() && (int)b != fn.entry) continue;
            char m[96]; snprintf(m, sizeof m, "  // [dc] block at 0x%llX was not structured (decompiler bug)\n", (unsigned long long)fn.b[b].start);
            out.body << m;
        }
        for (auto& [b, no] : out.labelNo)
            if (!out.labelPrinted.count(b)) out.body << "  // [dc] LABEL_" << no << " target lost (decompiler bug)\n";
    }
    std::ostringstream o2;
    std::string vecParams;   // `__m128 a1 = _mm_castpd_ps(_mm_set_sd(a1_x));` (see the signature below)
    std::string usig = P.userSignature();
    if (!usig.empty()) o2 << usig << "\n{\n";
    else {
      std::string ret = fn.retSize ? P.typeName(fn.retSize, fn.retFloat) : "void";
      if (!P.retC.empty()) ret = P.retC;
      if (fn.retHva >= 2) ret = "__rm_hva" + std::to_string(fn.retHva);   // a __vectorcall HVA result (rows in xmm0..)
      if (P.tdb && P.tdb->hasUser() && fn.retSize) { std::string ut = UserScalarText(*P.tdb, P.tdb->userRet(fn.rva), fn.retSize, fn.retFloat); if (!ut.empty()) ret = ut; }
      // A whole xmm register as a parameter or the result: under the default x64 convention a by-value __m128 goes BY
      // REFERENCE (a pointer in the register), but the original passes it in the register itself -- so a rebuilt
      // `f(__m128 a3)` dereferenced the caller's float (sub_1800C4950: `movaps xmm7, [r9]`) -- and hands a vector
      // back in xmm0 (sub_180251B00, a colour transform). __vectorcall is that convention: a vector in position k is
      // xmm_k by value -- the register a scalar float in position k uses -- so it is exact for vector and scalar
      // alike, all 128 bits. (emit pins the symbol name: vectorcall decorates `name@@N`.)
      bool vc = fn.retHva >= 2 || fn.hvaParam >= 0;   // an HVA travels in xmm registers only under __vectorcall
      if (P.castArgs && !P.dec.image().be && !vc) {
          if (ret == "__m128" || ret == "__m128d" || ret == "__m128i") vc = true;
          for (size_t i = 0; i < fn.params.size() && !vc; ++i) {
              const ParamInfo& p = fn.params[i];
              std::string t = p.var >= 0 && P.web(p.var) ? P.web(p.var)->type : P.typeName(p.size ? p.cw() : 8, p.isFloat);
              if (t == "__m128" || t == "__m128d" || t == "__m128i") vc = true;
          }
          // ...but only positions 1-4 are the same registers: a float / vector in position 5 or 6 is xmm4 / xmm5 under
          // __vectorcall and a stack slot under the default convention (0x892250 -> sub_1808A37B0's 5th argument)
          for (size_t i = 4; i < fn.params.size() && vc; ++i) if (fn.params[i].isFloat) vc = false;
      }
      const char* cc = vc ? "__vectorcall" : "__fastcall";
      // A function that cannot return (BAssert::failNoReturn: every path ends in `while (1) Sleep(1000)`) is declared
      // so: MSVC then ends each call with `int3` and drops the code behind it, as the original's callers do (Halo Wars
      // round trip: 21 functions). Only when nothing leaves the function at all -- no return, no tail call, no
      // unresolved indirect jump: the summary's noReturn alone also holds for a function that ends in `jmp f`, and a
      // wrong noreturn would make the compiler delete live code after the call.
      if (P.castArgs && fn.noReturn && !P.dec.image().be) {
          bool leaves = false;
          for (auto& B : fn.b) if (!B.dead && (B.t.k == TK::Ret || B.t.k == TK::TailCall || B.t.k == TK::IndirJmp)) leaves = true;
          // ...and only where the original's callers show the source declared it (int3 after the call): Lua's luaL_error
          // never returns either, but its callers were compiled as for a normal call (truthbench: 15 functions lost)
          if (!leaves && CallersEndWithInt3(P.dec.image(), fn.rva)) o2 << "__declspec(noreturn) ";
      }
      o2 << ret << (P.dec.image().be ? (ret.back() == '*' ? "" : " ") : (ret.back() == '*' ? std::string(cc) + " " : " " + std::string(cc) + " ")) << P.fnName(fn.rva) << "(";
      for (size_t i = 0; i < fn.params.size(); ++i) {
          const ParamInfo& p = fn.params[i];
          std::string t = p.var >= 0 && P.web(p.var) ? P.web(p.var)->type : P.typeName(p.size ? p.cw() : 8, p.isFloat);
          if (p.hva >= 2) { o2 << (i ? ", " : "") << "__rm_hva" << (int)p.hva << " a" << (i + 1); continue; }
          if (P.tdb && !p.isFloat) { std::string pc = d.ptrTypeName(d.typedParam(fn.rva, i, fn.params)); if (!pc.empty()) t = pc; }
          if (P.tdb && P.tdb->hasUser()) { std::string ut = UserScalarText(*P.tdb, P.tdb->userArg(fn.rva, (int)i), p.size ? p.cw() : 8, p.isFloat); if (!ut.empty()) t = ut; }
          // a whole-register parameter of a function that cannot be __vectorcall (a float past position 4): the
          // register's low 64 bits as a double -- a by-value __m128 would go by reference -- and the vector rebuilt
          // from them in the body (the upper lanes of an incoming xmm are undefined under this convention)
          if (P.castArgs && !vc && (t == "__m128" || t == "__m128d" || t == "__m128i")) {
              std::string nm = "a" + std::to_string(i + 1), v = "_mm_set_sd(" + nm + "_x)";
              vecParams += "  " + t + " " + nm + " = " + (t == "__m128" ? "_mm_castpd_ps(" + v + ")" : t == "__m128i" ? "_mm_castpd_si128(" + v + ")" : v) + ";\n";
              o2 << (i ? ", " : "") << "double " << nm << "_x";
              continue;
          }
          o2 << (i ? ", " : "") << t << (t.back() == '*' ? "a" : " a") << (i + 1);
      }
    // the prototype callers are checked against is the summary's: an import thunk takes the import's
    // parameters (unused in its body), or is unprototyped when the import's arity is unknown
    const Summary* own = P.dec.summary(fn.rva, 1);
    bool unproto = own && !own->known;
    if (own && own->known && !fn.variadic)
        for (size_t i = fn.params.size(); i < own->params.size(); ++i)
            o2 << (i ? ", " : "") << P.typeName(own->params[i].size ? own->params[i].cw() : 8, own->params[i].isFloat) << " a" << (i + 1);
    size_t np = own && own->known && !fn.variadic ? std::max(fn.params.size(), own->params.size()) : fn.params.size();
    if (fn.variadic) o2 << (fn.params.empty() ? "..." : ", ...");
    else if (np == 0 && !unproto) o2 << "void";   // a prototype: zero-argument calls are checked
    o2 << ")\n{\n";
    }

    std::vector<SehScope> sehScopes;   // __C_specific_handler scope table rows (rva): [b, e) guarded, filter / __finally hnd, target
    // Surface C++ catch handlers: on x64 the catch blocks are out-of-line EH funclets reached through
    // __CxxFrameHandler (FuncInfo -> TryBlockMap -> HandlerType, ehdata.h, image-relative), NOT in this
    // function's own control flow -- so a try/catch would otherwise look like "throws but never catches".
    {
        const dc::Image& im = P.dec.image();
        auto readable = [](std::string dec) -> std::string {            // RTTI TypeDescriptor name -> readable type
            if (dec.empty()) return "?";
            if (dec.size() == 2 && dec[0] == '.') switch (dec[1]) {
                case 'C': return "signed char"; case 'D': return "char"; case 'E': return "unsigned char";
                case 'F': return "short"; case 'G': return "unsigned short"; case 'H': return "int";
                case 'I': return "unsigned int"; case 'J': return "long"; case 'K': return "unsigned long";
                case 'M': return "float"; case 'N': return "double"; case 'O': return "long double";
                case '_': return "__int64"; case 'X': return "void"; }
            size_t p = dec.find("?A");
            if (p != std::string::npos && p + 3 < dec.size()) {
                std::string b = dec.substr(p + 3); size_t a = b.rfind("@@"); if (a != std::string::npos) b = b.substr(0, a);
                std::vector<std::string> parts; std::string cur;
                for (char c : b) { if (c == '@') { parts.push_back(cur); cur.clear(); } else cur += c; }
                if (!cur.empty()) parts.push_back(cur);
                std::string o; for (auto it = parts.rbegin(); it != parts.rend(); ++it) { if (!o.empty()) o += "::"; o += *it; }
                if (!o.empty()) return o;
            }
            return dec;
        };
        uint32_t uiRva = 0;
        if (const dc::RuntimeFn* rf = im.pdataAt(fn.rva)) {
            const dc::RuntimeFn* root = im.pdataAt(rf->root);
            uiRva = root ? root->unwind : rf->unwind;
        }
        std::vector<std::string> handlers, seh;
        for (int guard = 0; uiRva && !(uiRva & 1) && guard < 8; ++guard) {
            uint32_t hdr = im.u32(uiRva); uint8_t flags = (hdr >> 3) & 0x1F, codes = (hdr >> 16) & 0xFF;
            uint32_t off = 4 + (uint32_t)codes * 2 + ((codes & 1) ? 2 : 0);
            if (flags & 0x4) { uiRva = im.u32(uiRva + off + 8); continue; }   // CHAININFO: chained RUNTIME_FUNCTION's UnwindData
            if (!(flags & 0x3)) break;
            uint32_t fi = im.u32(uiRva + off + 4);
            if (im.u32(fi) >= 0x19930520 && im.u32(fi) <= 0x19930522) {       // C++ __CxxFrameHandler FuncInfo
                uint32_t nTry = im.u32(fi + 0x0C), tryMap = im.u32(fi + 0x10);
                if (nTry == 0 || nTry > 256 || !tryMap) break;
                for (uint32_t t = 0; t < nTry; ++t) {
                    uint32_t nCatch = im.u32(tryMap + t * 20 + 0x0C), hArr = im.u32(tryMap + t * 20 + 0x10);
                    if (nCatch == 0 || nCatch > 256 || !hArr) continue;
                    for (uint32_t c = 0; c < nCatch; ++c) {
                        uint32_t pType = im.u32(hArr + c * 20 + 0x04), funclet = im.u32(hArr + c * 20 + 0x0C);
                        std::string tn = "...";
                        if (pType) { std::string nm; for (uint32_t k = 0; k < 256 && im.valid(pType + 0x10 + k, 1); ++k) { char ch = (char)*im.ptr(pType + 0x10 + k); if (!ch) break; nm += ch; } tn = readable(nm); }
                        handlers.push_back("catch (" + tn + ")  -> " + P.fnName(funclet));
                    }
                }
            } else {   // maybe an __C_specific_handler SEH SCOPE_TABLE: [Count][Count x {Begin,End,Handler(filter),Target}]
                uint32_t sc = fi;                                            // the dword after the handler RVA = scope count (inline)
                const dc::RuntimeFn* r0 = im.pdataAt(fn.rva); uint32_t fnEnd = r0 ? r0->end : 0;
                if (sc >= 1 && sc <= 64 && fnEnd > fn.rva) {
                    bool okScope = true; std::vector<std::string> tmp; std::vector<SehScope> rows;
                    for (uint32_t k = 0; k < sc; ++k) {
                        uint32_t bse = uiRva + off + 8 + k * 16;
                        uint32_t b = im.u32(bse), e = im.u32(bse + 4), hnd = im.u32(bse + 8), tgt = im.u32(bse + 12);
                        if (!(b >= fn.rva && b < e && e <= fnEnd)) { okScope = false; break; }   // structural check: real scopes lie inside the fn
                        rows.push_back({ b, e, hnd, tgt });
                        if (tgt == 0) tmp.push_back("__finally -> " + P.fnName(hnd));            // __finally: no jump target
                        else if (hnd <= 1) tmp.push_back("__except -> " + P.fnName(tgt));         // constant filter (EXECUTE_HANDLER/CONTINUE)
                        else tmp.push_back("__except (filter " + P.fnName(hnd) + ") -> " + P.fnName(tgt));
                    }
                    if (okScope) { seh = tmp; sehScopes = rows; }
                }
            }
            break;
        }
        if (!handlers.empty() && fn.tries.empty()) {
            if (P.castArgs && fn.tryWhy.empty() && HasTries(im, fn.rva)) o2 << "  // it had a try/catch, but nothing in the try block can throw: the original never runs the catch block either\n";
            if (!fn.tryWhy.empty()) o2 << "  // its try/catch is not in this C (" << fn.tryWhy << "): it behaves the same only while nothing throws\n";
            o2 << "  // C++ try/catch: " << handlers.size() << " catch handler(s) (out-of-line EH funclets reached via __CxxFrameHandler, not in this function's control flow):\n";
            for (auto& h : handlers) o2 << "  //   " << h << "\n";
        } else if (handlers.empty() && !seh.empty()) {
            o2 << "  // SEH __try: " << seh.size() << " handler(s) (out-of-line funclets via __C_specific_handler, not in this function's control flow):\n";
            for (auto& h : seh) o2 << "  //   " << h << "\n";
        }
    }

    std::vector<std::pair<int, std::string>> decls;
    std::vector<std::pair<std::string, std::string>> phased;   // frame arrays kept at the original's 16-byte phase: name -> (storage + pad)
    // REVERSEME_DC_UNINIT_NOTES=1: a variable that holds a machine location's value at entry (no
    // statement sets it on that path) names the location, for tools/emit/uninit_worklist.py
    std::map<int, std::string> liveInNote;
    if (getenv("REVERSEME_DC_UNINIT_NOTES")) liveInNote = UninitNotes(P);
    for (auto& [w, wi] : P.webs) {
        if (wi.isParam || !wi.used || wi.name.empty() || P.isDevirtDead(w)) continue;
        std::string ty = P.userDisplay(wi.type);
        std::string d = ty + (ty.back() == '*' ? "" : " ") + wi.name + ";";
        auto ln = liveInNote.find(w);
        if (ln != liveInNote.end()) d += " // [dc] uninit: " + ln->second;
        decls.push_back({ wi.seq ? wi.seq : atoi(wi.name.c_str() + 1), d });
    }
    // `p = (char *)&buf & ~0x1F`: the original's frame put that slot on an N-byte boundary (MSVC's realigned frame), so the
    // mask cleared nothing. A plain array here sits wherever the compiler puts it, and the mask then moved the pointer DOWN
    // into the neighbouring locals (sub_18021E510's 32-aligned work area: the rebuilt map load wrote over its loop counter).
    // The object is declared with that alignment, so the mask is a no-op again.
    std::map<int64_t, unsigned> alignAt;   // frame offset -> alignment
    {
        std::map<int, EP> copies;   // var -> its single StackAddr-based definition
        for (auto& B : fn.b) { if (B.dead) continue; for (auto& st : B.st) if (st.k == SK::Assign && st.dst >= 0 && st.val) copies[st.dst] = st.val; }
        std::function<bool(EP, int64_t&, int)> frameOf = [&](EP x, int64_t& off, int d) -> bool {
            if (d > 6) return false;
            if (x->op == Op::StackAddr) { off += (int64_t)x->k; return true; }
            if (x->op == Op::Add && x->a[1]->op == Op::Const) { off += (int64_t)x->a[1]->k; return frameOf(x->a[0], off, d + 1); }
            if (x->op == Op::Var) { auto it = copies.find((int)x->k); return it != copies.end() && frameOf(it->second, off, d + 1); }
            return false;
        };
        auto scan = [&](EP& e) {
            std::function<void(const EP&, bool)> walk = [&](const EP& x, bool inOr) {
                if (!x) return;
                // (`x & ~0xFF | b` merges a byte into a register that last held an address: no alignment)
                if (!inOr && x->op == Op::And && x->a.size() == 2 && x->a[1]->op == Op::Const) {
                    uint64_t m = x->a[1]->k | ~MaskOf(x->size), lowz = ~m;
                    if (lowz >= 15 && lowz <= 4095 && lowz != 0xFF && (lowz & (lowz + 1)) == 0) {   // (0xFF: half of a byte merge)
                        int64_t off = 0;
                        if (frameOf(x->a[0], off, 0)) { unsigned& a = alignAt[off]; a = std::max<unsigned>(a, (unsigned)(lowz + 1)); }
                    }
                }
                for (auto& c : x->a) walk(c, x->op == Op::Or);
            };
            walk(e, false);
        };
        for (auto& B : fn.b) { if (B.dead) continue; for (auto& st : B.st) ForEachExpr(st, scan); ForEachExpr(B.t, scan); }
    }
    auto alignAttr = [&](const StackVar& s) -> std::string {
        unsigned a = 0;
        for (auto& [off, al] : alignAt) if (off >= s.lo && off < s.hi) a = std::max(a, al);
        // MSVC keeps rsp 16-aligned: a frame object of 16+ bytes at a 16-aligned slot (entry rsp is 16k+8, so an entry-relative
        // offset = 8 mod 16) may be read with movaps -- by this function or by a callee it is passed to (the MOPP VM,
        // sub_1808F19D0, copies its 2nd argument with movaps [rdi]; the rebuilt caller's struct landed 8 bytes off and #GP'd).
        // Keep that alignment; over-aligning only pads the frame.
        if (s.hi - s.lo >= 16 && (((s.lo % 16) + 16) % 16) == 8) a = std::max(a, 16u);
        return a > 8 ? " __attribute__((aligned(" + std::to_string(a) + ")))" : "";
    };
    std::string vaStart;
    for (auto& s : P.stackVars) {
        if (!s.used || s.isParam) continue;
        if (scopedRegions.count(s.lo)) continue;   // declared where each of its scopes opens
        if (s.isVa) {
            decls.push_back({ atoi(s.name.c_str() + 1), "va_list " + s.name + ";" });
            vaStart = "  va_start(" + s.name + ", a" + std::to_string(fn.params.size()) + ");\n";
            continue;
        }
        int64_t n = s.hi - s.lo;
        const Function::EhObj* eo = nullptr;   // a C++ frame object (EhObjects.cpp): its type gets the destructor
        for (auto& e : fn.ehObjs) if (e.off == s.lo) eo = &e;
        if (eo && !s.rec.empty()) {
            std::string d = "struct __RM_EH_TAG(" + s.name + ") { ";
            for (auto& f : s.rec) {
                if (f.arr) d += "_BYTE " + f.name + "[" + std::to_string(f.size) + "]; ";
                else d += (f.fl ? P.memType((uint8_t)f.size, true) : P.memType((uint8_t)f.size, false)) + " " + f.name + "; ";
            }
            decls.push_back({ atoi(s.name.c_str() + 1), d + (eo->body.empty() ? "__RM_EH_DTOR(" + s.name + ", " + P.fnName(eo->dtor) + ")" : "__RM_EH_DTORB(" + s.name + ", (" + eo->body + "))") + " } " + s.name + alignAttr(s) + ";" });
            continue;
        }
        if (eo) {
            std::string el = s.el ? P.memType(s.el, s.elFl) : "_BYTE";
            int64_t cnt = s.el ? n / s.el : n;
            decls.push_back({ atoi(s.name.c_str() + 1), (eo->body.empty() ? "__RM_EH_ARR(" + el + ", " + s.name + ", " + std::to_string(cnt) + ", " + P.fnName(eo->dtor) + ")"
                                                                 : "__RM_EH_ARRB(" + el + ", " + s.name + ", " + std::to_string(cnt) + ", (" + eo->body + "))") + alignAttr(s) + ";" });
            continue;
        }
        if (!s.rec.empty()) {   // a frame region printed as a struct of its fields
            std::string d = "struct { ";
            for (auto& f : s.rec) {
                if (f.arr) d += "_BYTE " + f.name + "[" + std::to_string(f.size) + "]; ";
                else d += (f.fl ? P.memType((uint8_t)f.size, true) : P.memType((uint8_t)f.size, false)) + " " + f.name + "; ";
            }
            decls.push_back({ atoi(s.name.c_str() + 1), d + "} " + s.name + alignAttr(s) + ";" });
            continue;
        }
        // a 4-byte frame object read only zero-extended (`mov eax, [rsp+48h]` into a 64-bit index) is unsigned: as `int` the
        // rebuild sign-extended it (`movsxd`) -- Halo Wars BNameValueMap::set (a home-slot uint, Slots.cpp sizes it 4 bytes)
        bool zx = false, sx = false;
        if (n == 4) {
            std::function<void(const EP&)> ext = [&](const EP& e) {
                if (!e) return;
                if ((e->op == Op::ZExt || e->op == Op::SExt) && !e->a.empty() && e->a[0]->op == Op::Load && !e->a[0]->a.empty() &&
                    e->a[0]->a[0]->op == Op::StackAddr && (int64_t)e->a[0]->a[0]->k == s.lo && e->a[0]->size == 4)
                    (e->op == Op::ZExt ? zx : sx) = true;
                for (auto& k : e->a) ext(k);
            };
            for (auto& B : fn.b) { if (B.dead) continue; for (auto& st : B.st) ForEachExpr(const_cast<Stmt&>(st), [&](EP& e) { ext(e); }); ForEachExpr(const_cast<Term&>(B.t), [&](EP& e) { ext(e); }); }
        }
        // An array that starts off a 16-byte boundary in the original frame (entry-relative offset != 8 mod 16) but holds an
        // aligned 16-byte slot inside: a callee given &v[k] at that slot reads it with an aligned SSE operand (`subps xmm,
        // [rsi+30h]`). Compilable C keeps the original's phase: 16-aligned storage with a leading pad, the array named as
        // (storage + pad). (Reach sub_18009A06C passed &v43[40] to sub_1808AA080: the rebuild #GP'd at the end of a map load.)
        const int64_t pad = (((s.lo - 8) % 16) + 16) % 16;
        const unsigned el = s.el ? s.el : 1;
        if (P.castArgs && pad && n > 8 && n - (16 - pad) >= 16 && pad % el == 0 && !(n <= 8 && (n == 1 || n == 2 || n == 4 || n == 8))) {
            std::string store = s.name + "_al";
            std::string et = s.el ? P.memType(s.el, s.elFl) : std::string("_BYTE");
            decls.push_back({ atoi(s.name.c_str() + 1), et + " " + store + "[" + std::to_string((n + pad) / el) + "] __attribute__((aligned(16)));" });
            phased.push_back({ s.name, "(" + store + " + " + std::to_string(pad / el) + ")" });
            continue;
        }
        std::string decl = n == 4 && zx && !sx ? "unsigned int " + s.name + ";"
                         : n <= 8 && (n == 1 || n == 2 || n == 4 || n == 8) ? P.typeName((uint8_t)n, false) + " " + s.name + ";"
                         : s.el ? P.memType(s.el, s.elFl) + " " + s.name + "[" + std::to_string(n / s.el) + "]" + alignAttr(s) + ";"
                                : "_BYTE " + s.name + "[" + std::to_string(n) + "]" + alignAttr(s) + ";";
        if (!liveInNote.empty() || getenv("REVERSEME_DC_UNINIT_NOTES")) { char nb[64]; snprintf(nb, sizeof nb, " // [dc] uninit: frame 0x%llX", (unsigned long long)s.lo); decl += nb; }
        decls.push_back({ atoi(s.name.c_str() + 1), decl });
    }
    for (auto& [t, n] : P.undefVars) decls.push_back({ atoi(n.c_str() + 1), t + " " + n + ";" + (getenv("REVERSEME_DC_UNINIT_NOTES") ? " // [dc] uninit: undef" : "") });
    std::sort(decls.begin(), decls.end());
    for (auto& dl : decls) o2 << "  " << dl.second << "\n";
    if (!decls.empty()) o2 << "\n";
    for (auto& w : fn.patches) o2 << "  // " << w << "\n";
    if (getenv("REVERSEME_DC_UNINIT_NOTES")) for (auto& w : fn.warnings) o2 << "  // [dc] warning: " << w << "\n";
    o2 << vecParams << vaStart << (out.inlMarks ? std::string() : out.inlineRest());
    std::string head = o2.str(), bodyText = out.body.str();
    for (auto& [nm, repl] : phased)   // every use of a phased array names it through its storage (no new lines: the line map holds)
        for (std::string* t : { &head, &bodyText })
            for (size_t p = 0; (p = t->find(nm, p)) != std::string::npos;) {
                bool l = p == 0 || !(isalnum((unsigned char)(*t)[p - 1]) || (*t)[p - 1] == '_');
                size_t e = p + nm.size();
                bool r = e >= t->size() || !(isalnum((unsigned char)(*t)[e]) || (*t)[e] == '_');
                if (l && r) { t->replace(p, nm.size(), repl); p += repl.size(); } else p = e;
            }
    if (o.compilable && !sehScopes.empty() && !o.lineMap) WrapSehScopes(P, fn, sehScopes, bodyText, out.ents);
    if (o.lineMap) {
        LineMap& lm = *o.lineMap;
        const std::shared_ptr<VarTrack> track = lm.track;
        lm = LineMap();
        if (track) ResolveVars(*track, fn, P, lm);
        lm.entry = fn.base + fn.rva; lm.ranges = fn.liftRanges;
        size_t nh = std::count(head.begin(), head.end(), '\n'), nb = std::count(bodyText.begin(), bodyText.end(), '\n');
        lm.lines.assign(nh, LineMapLine());
        if (nh) { lm.lines[0].kind = 's'; lm.lines[0].primary = lm.entry; lm.lines[0].insns = { lm.entry }; }   // the signature stands for the entry
        out.ents.resize(nb);
        for (auto& e : out.ents) lm.lines.push_back(e);
        lm.lines.push_back(LineMapLine());   // the closing brace
    }
    std::string rest;
    if (out.inlMarks && out.inl) for (size_t k = 0; k < out.inl->size(); ++k) if (!out.inlDone.count(k)) rest += out.markText((*out.inl)[k], true);
    std::string text = head + bodyText + "}" + rest + "\n";
    if (o.printed && o.lineMap) {
        out.refs.resize(std::count(bodyText.begin(), bodyText.end(), '\n'));
        PrintedFn p{ d, fn, root, gotoT, text, (size_t)std::count(head.begin(), head.end(), '\n'), out.refs, {} };
        for (auto& [w, wi] : P.webs) if (!wi.name.empty()) p.vars.push_back({ wi.name, w, 0, 0, wi.isParam });
        for (auto& s : P.stackVars) if (!s.name.empty()) p.vars.push_back({ s.name, -1, s.lo, s.hi, s.isParam });
        (*o.printed)(p);
    }
    return text;
}

} // namespace dc
