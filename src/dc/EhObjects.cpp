// dc/EhObjects.cpp — C++ frame objects with destructors, recovered from the x64 C++ EH tables (__CxxFrameHandler3 FuncInfo).
//
// MSVC compiles a function that keeps an object with a destructor alive across calls with exception-handling state: the
// unwind-help slot (`mov [rsp+X], -2`), a `nop` after calls at state changes, cleanup funclets, and a frame laid out around
// them. dc prints the destructor as a plain call, so the rebuilt C had no such object, and MSVC laid those functions out
// differently (Halo Wars round trip: 134 functions, 22% of the code, 41% of all shape-mismatched bytes).
//
// The tables say which frame object each state destroys: the state's cleanup funclet is `lea rcx, [rdx+X]; jmp D` (rdx = the
// establisher frame, the rsp after the prologue). An object whose life in the IR is simple -- its constructor dominates
// every return, every path from there to a return passes exactly one `D(&obj)`, and nothing touches the object or makes
// another call after that -- prints as an object of a type whose destructor is D (prelude macros __RM_EH_*: a plain C object
// for the clang tree, a C++ destructor for MSVC), and the explicit call disappears from the MSVC text. Probed with MSVC 14.16
// /EHs: the original's unwind-help store, frame and EH tables come back.
#include "dc/Passes.h"
#include "dc/Image.h"
#include "dc/Dc.h"
#include <regex>
#include <capstone/capstone.h>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <functional>
#include <map>
#include <set>

namespace dc {

namespace {

struct EhState { int toState = -1; uint32_t action = 0; int64_t objX = 0; bool simple = false; uint32_t dtor = 0; };

} // namespace

// The runtime looks a call up by its return address. cl, and clang from 2025 on, start a state at an instruction and put a `nop`
// where a call would otherwise return into the next state. Older clang has no such `nop` and writes every address but a
// function's or funclet's first one byte further on, inside the instruction: taken back here, so a call's own address will do.
std::vector<std::pair<uint32_t, int>> ReadIpStates(const Image& im, uint32_t ipMap, uint32_t nIp) {
    std::vector<std::pair<uint32_t, int>> ips;
    for (uint32_t k = 0; k < nIp; ++k) ips.push_back({ im.u32(ipMap + 8 * k), (int)im.u32(ipMap + 8 * k + 4) });
    std::stable_sort(ips.begin(), ips.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    std::vector<size_t> back; bool inside = false;   // entries one byte behind the start of an instruction; one of them in the middle of it
    csh cs = 0;
    if (ips.empty() || cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return ips;
    cs_insn* in = cs_malloc(cs);
    for (size_t k = 0; k < ips.size();) {
        const RuntimeFn* rf = im.pdataAt(ips[k].first);
        if (!rf || rf->end <= rf->begin || !im.valid(rf->begin, rf->end - rf->begin)) { ++k; continue; }
        const uint8_t* p = im.ptr(rf->begin); size_t left = rf->end - rf->begin; uint64_t at = rf->begin;
        while (k < ips.size() && ips[k].first < rf->end) {
            const uint32_t want = ips[k].first;
            if (want == rf->begin) { ++k; continue; }
            bool ok = true;
            while (at < want && (ok = cs_disasm_iter(cs, &p, &left, &at, in))) {}
            if (!ok) { while (k < ips.size() && ips[k].first < rf->end) ++k; break; }   // not code from here on
            if (at >= want && in->size && in->address + 1 == want) { back.push_back(k); inside |= in->size > 1; }
            ++k;
        }
    }
    cs_free(in, 1); cs_close(&cs);
    if (inside) for (size_t k : back) --ips[k].first;
    return ips;
}

// The FuncInfo of a function's own (primary) unwind info, and the rsp the prologue sets up relative to the entry rsp.
bool ReadFuncInfo(const Image& im, uint32_t rva, uint32_t& fi, int64_t& alloc, bool frameReg) {
    const RuntimeFn* rf = im.pdataAt(rva);
    if (!rf || rf->begin != rva) return false;
    uint32_t u = rf->unwind;
    if (!im.valid(u, 4)) return false;
    uint8_t vf = im.u8(u), flags = vf >> 3, nc = im.u8(u + 2), frame = im.u8(u + 3);
    if ((vf & 7) != 1 || !(flags & 3) || (flags & 4)) return false;   // a language handler, not chained
    if ((frame & 0x0F) && !frameReg) return false;                                    // a frame register: the establisher is not rsp (not handled yet)
    alloc = 0;
    for (int i = 0; i < nc;) {
        uint8_t op = im.u8(u + 4 + 2 * i + 1) & 0x0F, info = im.u8(u + 4 + 2 * i + 1) >> 4;
        switch (op) {
        case 0: alloc += 8; i += 1; break;                                                     // PUSH_NONVOL
        case 1: if (info == 0) { alloc += 8ll * im.u16(u + 4 + 2 * (i + 1)); i += 2; } else { alloc += im.u32(u + 4 + 2 * (i + 1)); i += 3; } break;   // ALLOC_LARGE
        case 2: alloc += 8ll * info + 8; i += 1; break;                                        // ALLOC_SMALL
        case 3: alloc = 0; i += 1; break;                                                      // SET_FPREG: the establisher is rsp as it was here (the codes run backwards)
        case 4: case 8: i += 2; break;                                                         // SAVE_NONVOL, SAVE_XMM128
        case 5: case 9: i += 3; break;                                                         // ..._FAR
        default: return false;                                                                 // PUSH_MACHFRAME etc.
        }
    }
    uint32_t h = u + 4 + ((nc + 1u) & ~1u) * 2;
    if (!im.valid(h, 8)) return false;
    fi = im.u32(h + 4);
    if (!im.valid(fi, 40)) return false;
    uint32_t m = im.u32(fi) & 0x1FFFFFFF;
    return m >= 0x19930520 && m <= 0x19930522;
}

namespace {

// `lea rcx, [rdx+X]; jmp/call D` (or the framed form `push rbp; sub rsp, 20h; mov rbp, rdx; lea rcx, [rbp+X]; call D; ..`)
bool DecodeFunclet(const Image& im, uint32_t a, int64_t& x, uint32_t& d) {
    csh h;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return false;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    bool ok = false, haveLea = false, extra = false; unsigned frameReg = X86_REG_RDX;
    cs_insn* ins = nullptr;
    if (im.valid(a, 48)) {
        size_t n = cs_disasm(h, &im.img[a], 48, im.base + a, 0, &ins);
        for (size_t i = 0; i < n && !ok; ++i) {
            cs_x86& xi = ins[i].detail->x86;
            if (ins[i].id == X86_INS_MOV && xi.op_count == 2 && xi.operands[0].type == X86_OP_REG && xi.operands[0].reg == X86_REG_RBP &&
                xi.operands[1].type == X86_OP_REG && xi.operands[1].reg == X86_REG_RDX) { frameReg = X86_REG_RBP; continue; }
            // more arguments than the object (`lea r9, dtor; lea r8d, [n]; lea edx, [size]; jmp eh_vector_destructor_iterator`): no
            // destructor a C++ object can name with `this` alone -- the explicit call stays (as ~T() it ran with edx/r8/r9 unset)
            if ((ins[i].id == X86_INS_LEA || ins[i].id == X86_INS_MOV) && xi.op_count == 2 && xi.operands[0].type == X86_OP_REG)
                switch (xi.operands[0].reg) { case X86_REG_R8: case X86_REG_R8D: case X86_REG_R9: case X86_REG_R9D: extra = true; break; default: break; }
            if (ins[i].id == X86_INS_LEA && xi.operands[0].reg == X86_REG_RCX && xi.operands[1].mem.base == frameReg &&
                xi.operands[1].mem.index == X86_REG_INVALID) { x = xi.operands[1].mem.disp; haveLea = true; continue; }
            if ((ins[i].id == X86_INS_JMP || ins[i].id == X86_INS_CALL) && xi.op_count == 1 && xi.operands[0].type == X86_OP_IMM) {
                if (haveLea && !extra) { d = (uint32_t)(xi.operands[0].imm - im.base); ok = true; }
                break;
            }
            if (ins[i].id == X86_INS_RET || (ins[i].id != X86_INS_PUSH && ins[i].id != X86_INS_SUB && ins[i].id != X86_INS_MOV && ins[i].id != X86_INS_LEA)) break;
        }
        if (ins) cs_free(ins, n);
    }
    cs_close(&h);
    return ok;
}

// The frame bytes one cleanup funclet reads (establisher-relative): `mov rcx, [rdx+X]` reads [X, X+8); `lea rcx, [rdx+X]` hands
// an object to its destructor, which may read anything from X up. The framed form (`push rbp; ...; mov rbp, rdx`) reads
// through rbp. false: the funclet does something this does not follow.
bool FuncletReads(const Image& im, uint32_t a, std::vector<std::pair<int64_t, int64_t>>& out) {
    csh h;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return false;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    bool ok = false; unsigned frameReg = X86_REG_RDX; uint64_t pending = 0;
    cs_insn* ins = nullptr;
    size_t n = im.valid(a, 96) ? cs_disasm(h, &im.img[a], 96, im.base + a, 0, &ins) : 0;
    for (size_t i = 0; i < n; ++i) {
        cs_x86& xi = ins[i].detail->x86;
        if (ins[i].id == X86_INS_MOV && xi.op_count == 2 && xi.operands[0].type == X86_OP_REG && xi.operands[0].reg == X86_REG_RBP &&
            xi.operands[1].type == X86_OP_REG && xi.operands[1].reg == X86_REG_RDX) { frameReg = X86_REG_RBP; continue; }
        bool bad = false;
        for (int k = 0; k < xi.op_count; ++k) {
            const cs_x86_op& o = xi.operands[k];
            if (o.type == X86_OP_REG && o.reg == frameReg && !(ins[i].id == X86_INS_PUSH || ins[i].id == X86_INS_POP)) {
                // the establisher itself copied or passed on: anything may be read
                if (!(ins[i].id == X86_INS_MOV && k == 1 && xi.operands[0].type == X86_OP_REG && xi.operands[0].reg == X86_REG_RBP)) bad = true;
            }
            if (o.type != X86_OP_MEM || o.mem.base != frameReg) continue;
            if (o.mem.index != X86_REG_INVALID) { bad = true; break; }
            int64_t x = o.mem.disp;
            if (ins[i].id == X86_INS_LEA) out.push_back({ x, INT64_MAX });
            else out.push_back({ x, x + (o.size ? o.size : 8) });
        }
        if (bad) break;
        // a conditional branch forward: its target is more of the funclet (decoded on, past an earlier exit)
        if (xi.op_count == 1 && xi.operands[0].type == X86_OP_IMM && ins[i].id != X86_INS_JMP && ins[i].id != X86_INS_CALL &&
            ins[i].id >= X86_INS_JAE && ins[i].id <= X86_INS_JS && (uint64_t)xi.operands[0].imm > ins[i].address)
            pending = std::max<uint64_t>(pending, (uint64_t)xi.operands[0].imm);
        if (ins[i].id == X86_INS_RET || ins[i].id == X86_INS_JMP || ins[i].id == X86_INS_INT3) {
            if (pending > ins[i].address) continue;
            ok = true; break;
        }
    }
    if (ins) cs_free(ins, n);
    cs_close(&h);
    return ok;
}

bool ArgIsFrame(const EP& call, int64_t off) {   // a call's first argument is &frame[off]
    return call && call->op == Op::Call && call->a.size() >= 2 && call->a[1]->op == Op::StackAddr && (int64_t)call->a[1]->k == off;
}
bool Touches(const EP& e, int64_t lo, int64_t hi) {
    if (!e) return false;
    if (e->op == Op::StackAddr) { int64_t k = (int64_t)e->k; return k >= lo && k < hi; }
    for (auto& a : e->a) if (Touches(a, lo, hi)) return true;
    return false;
}

} // namespace

// A destructor whose body is one call and nothing else (`heap_free(&g_heap, this->p, -1)`): that call with the parameter
// replaced by `&frame[objOff]` -- how /Ob1 inlined it into the caller's normal path -- and its C statement with `this`.
static bool InlineDtorPattern(Decompiler& d, uint32_t dtor, int64_t objOff, EP& pat, std::string& body) {
    Function fd; std::string err;
    if (!d.analyze(dtor, fd, err, d.maxDepth) || fd.params.empty() || fd.params[0].var < 0) return false;
    EP call; int n = 0;
    for (auto& B : fd.b) {
        if (B.dead) continue;
        for (auto& q : B.st) {
            if (q.k == SK::Nop || q.k == SK::Phi) continue;
            if ((q.k == SK::Call || q.k == SK::Assign) && q.val && q.val->op == Op::Call) { call = q.val; ++n; continue; }
            if (q.k == SK::Assign && q.val && !HasSideEffects(q.val) && !HasLoad(q.val)) continue;   // (a register copy)
            return false;   // a store, a load kept apart: not a single call
        }
        if (B.t.k == TK::Ret && B.t.retVal) {
            EP rv = B.t.retVal; while ((rv->op == Op::Low || rv->op == Op::ZExt) && rv->a.size() == 1) rv = rv->a[0];
            if (rv->op == Op::Call) { call = rv; ++n; }
        }
        if (B.t.k == TK::Br || B.t.k == TK::Switch || B.t.k == TK::TailCall || B.t.k == TK::IndirJmp) return false;
    }
    if (n != 1 || !call || call->a.empty() || call->a[0]->op != Op::Global) return false;
    int pv = fd.params[0].var;
    pat = Simplify(Subst(call, [&](const EP& x) -> EP { return x->op == Op::Var && (int)x->k == pv ? StackAddrE(objOff) : nullptr; }));
    bool vars = false; ForEachVar(pat, [&](int) { vars = true; });
    if (vars) return false;   // (it reads another parameter / register: not a pure function of `this`)
    // its C statement, `a1` -> `((T *)this)`
    std::string txt; DecompileOptions o; o.compilable = true;
    if (!d.decompile(dtor, txt, err, o)) return false;
    std::smatch m;
    if (!std::regex_search(txt, m, std::regex(R"re(\(([^(),]*\*) ?a1\))re"))) return false;
    std::string ty = m[1].str();
    size_t b0 = txt.find("\n{\n"), b1 = txt.rfind("\n}");
    if (b0 == std::string::npos || b1 == std::string::npos || b1 <= b0) return false;
    std::string inner = txt.substr(b0 + 3, b1 - b0 - 3), stmtLine;
    int lines = 0;
    for (size_t p = 0; p < inner.size();) {
        size_t e = inner.find('\n', p); if (e == std::string::npos) e = inner.size();
        std::string l = inner.substr(p, e - p); p = e + 1;
        size_t f = l.find_first_not_of(' '); if (f == std::string::npos) continue;
        l = l.substr(f); ++lines; stmtLine = l;
    }
    if (lines != 1) return false;
    if (stmtLine.rfind("return ", 0) == 0) stmtLine = stmtLine.substr(7);
    if (stmtLine.empty() || stmtLine.back() != ';') return false;
    body = std::regex_replace(stmtLine.substr(0, stmtLine.size() - 1), std::regex(R"re(\ba1\b)re"), "((" + ty + ")this)");
    return true;
}

void MarkEhObjects(Function& fn, Decompiler& d) {
    const Image& im = d.image();
    fn.ehObjs.clear(); fn.ehUnwindHelp = INT64_MIN;
    static const bool off = getenv("REVERSEME_DC_NO_EH_OBJECTS") != nullptr;   // (ablation)
    uint32_t fi = 0; int64_t alloc = 0;
    if (off || !ReadFuncInfo(im, fn.rva, fi, alloc)) return;
    const bool trace = getenv("REVERSEME_DC_TRACE") != nullptr;
    int maxState = (int)im.u32(fi + 4);
    fn.ehUnwindHelp = (int64_t)(int32_t)im.u32(fi + 28) - alloc;
    uint32_t unw = im.u32(fi + 8), nTry = im.u32(fi + 12), nIp = im.u32(fi + 20), ipMap = im.u32(fi + 24);
    if (nTry != 0 || maxState <= 0 || maxState > 64 || !im.valid(unw, 8 * maxState) || !im.valid(ipMap, 8 * nIp)) return;   // try/catch: not handled
    const std::vector<std::pair<uint32_t, int>> ips = ReadIpStates(im, ipMap, nIp);
    DomInfo D = ComputeDom(fn);
    struct Try { int64_t off; uint32_t dtor; EP pat; std::string body; };
    std::vector<Try> scopedTry;   // objects whose life is not the function's: candidates for a braced scope (below)
    for (int s = 0; s < maxState; ++s) {
        uint32_t act = im.u32(unw + 8 * s + 4);
        int64_t x = 0; uint32_t dtor = 0;
        if (!act || !DecodeFunclet(im, act, x, dtor)) continue;
        int64_t objOff = x - alloc;   // entry-relative frame offset (dc's StackAddr)
        // the object's constructor: the earliest call (by address) taking &obj first that is not the destructor. (The IP-to-state
        // map does not mark it: MSVC 14.16 records a state at the first call INSIDE the lifetime, the constructor is in the parent
        // state.) The walk below checks that it dominates the object's whole life.
        int cb = -1, ci = -1; uint64_t best = ~0ull;
        for (size_t b = 0; b < fn.b.size(); ++b) {
            if (fn.b[b].dead) continue;
            for (size_t i = 0; i < fn.b[b].st.size(); ++i) {
                const Stmt& q = fn.b[b].st[i];
                if ((q.k != SK::Call && q.k != SK::Assign) || !q.val || !ArgIsFrame(q.val, objOff)) continue;   // (a call with a result is an Assign)
                if (q.val->a[0]->op == Op::Global && (uint32_t)q.val->a[0]->k == dtor) continue;
                if (q.ip < best) { best = q.ip; cb = (int)b; ci = (int)i; }
            }
        }
        (void)ips;
        if (cb < 0) { if (trace) fprintf(stderr, "[dc] eh 0x%X state %d obj 0x%llX: no constructor call\n", fn.rva, s, (long long)objOff); continue; }
        // the destructor's normal-path form: a call D(&obj), or -- D inlined (/Ob1) -- D's own single call over &obj
        int direct = 0;
        for (auto& B : fn.b) { if (B.dead) continue; for (auto& q : B.st)
            if ((q.k == SK::Call || q.k == SK::Assign) && q.val && q.val->op == Op::Call && q.val->a.size() >= 1 && q.val->a[0]->op == Op::Global &&
                (uint32_t)q.val->a[0]->k == dtor && ArgIsFrame(q.val, objOff)) ++direct; }
        EP pat; std::string body;
        if (!direct && !InlineDtorPattern(d, dtor, objOff, pat, body)) {
            if (trace) fprintf(stderr, "[dc] eh 0x%X state %d obj 0x%llX dtor 0x%X: destructor inlined, not a single call\n", fn.rva, s, (long long)objOff, dtor);
            continue;
        }
        auto isDtorStmt = [&](const Stmt& q) {
            if ((q.k != SK::Call && q.k != SK::Assign) || !q.val || q.val->op != Op::Call) return false;
            if (pat) return ExprEq(Simplify(q.val), pat);
            return q.val->a.size() >= 1 && q.val->a[0]->op == Op::Global && (uint32_t)q.val->a[0]->k == dtor && ArgIsFrame(q.val, objOff);
        };
        // every return dominated by the constructor
        bool ok = true; const char* why = "";
        for (size_t b = 0; b < fn.b.size() && ok; ++b)
            if (!fn.b[b].dead && (fn.b[b].t.k == TK::Ret || fn.b[b].t.k == TK::TailCall) && !D.dominates(cb, (int)b)) { ok = false; why = "a return not after the constructor (inner scope)"; }
        // walk every path from just after the constructor: exactly one D(&obj) before each return, then no call, no touch
        std::set<std::pair<int, int>> seen;   // (block, passed)
        std::vector<std::pair<uint64_t, std::pair<int, int>>> sites;   // dtor statements (ip, block/index)
        std::function<void(int, size_t, bool)> walk = [&](int b, size_t i0, bool passed) {
            if (!ok) return;
            if (i0 == 0 && !seen.insert({ b, passed }).second) return;
            const Block& B = fn.b[b];
            for (size_t i = i0; i < B.st.size() && ok; ++i) {
                const Stmt& q = B.st[i];
                if ((int)b == cb && (int)i == ci && i0 == 0) { ok = false; why = "constructor in a loop"; return; }   // the constructor again: a loop around it
                bool isDtor = isDtorStmt(q);
                if (isDtor) {
                    if (passed) { ok = false; why = "destroyed twice on a path (re-constructed temporary)"; return; }
                    passed = true; sites.push_back({ q.ip, { b, (int)i } });
                    continue;
                }
                if (passed) {
                    if (q.k == SK::Call || q.k == SK::Asm || (q.k == SK::Assign && q.val && q.val->op == Op::Call)) { ok = false; why = "a call after the destructor (inner scope)"; return; }   // a call after the destructor: RAII would reorder them
                    bool t = false; ForEachExpr(const_cast<Stmt&>(q), [&](EP& e) { if (Touches(e, objOff, objOff + 1)) t = true; });
                    if (t) { ok = false; why = "object used after the destructor"; return; }
                }
            }
            if (B.t.k == TK::Ret) {
                bool retDtor = false; EP rv = B.t.retVal; while (rv && (rv->op == Op::Low || rv->op == Op::ZExt) && rv->a.size() == 1) rv = rv->a[0];
                if (rv && rv->op == Op::Call && rv->a.size() >= 1 && rv->a[0]->op == Op::Global && (uint32_t)rv->a[0]->k == dtor && ArgIsFrame(rv, objOff)) retDtor = true;
                if (!passed) { ok = false; why = retDtor ? "destructor folded into the return value" : "a return without the destructor"; }
                return;
            }
            if (B.t.k == TK::TailCall || B.t.k == TK::IndirJmp || B.t.k == TK::Unreachable) { ok = false; why = "tail call / unreachable exit"; return; }
            for (int sc : B.succ) walk(sc, 0, passed);
        };
        walk(cb, (size_t)ci + 1, false);
        if (trace && !ok) {   // (survey) the destructor calls of a rejected object: how many, and in the constructor's block?
            int n = 0, same = 0;
            for (size_t b = 0; b < fn.b.size(); ++b) { if (fn.b[b].dead) continue; for (auto& q : fn.b[b].st)
                if ((q.k == SK::Call || q.k == SK::Assign) && q.val && q.val->op == Op::Call && q.val->a.size() >= 1 && q.val->a[0]->op == Op::Global &&
                    (uint32_t)q.val->a[0]->k == dtor && ArgIsFrame(q.val, objOff)) { ++n; if ((int)b == cb) ++same; } }
            fprintf(stderr, "[dc] eh-shape 0x%X state %d: dtor sites %d, in ctor block %d\n", fn.rva, s, n, same);
        }
        if (!ok || sites.empty()) {
            if (trace) fprintf(stderr, "[dc] eh 0x%X state %d obj 0x%llX dtor 0x%X: lifetime not simple: %s\n", fn.rva, s, (long long)objOff, dtor, ok ? "no destructor call" : why);
            scopedTry.push_back({ objOff, dtor, pat, body });
            continue;
        }
        // the destructor's result must be unused (a statement): the C++ text drops the call
        for (auto& [ip, bi] : sites) {
            const Stmt& q = fn.b[bi.first].st[bi.second];
            if (q.dst >= 0) {
                bool used = false;
                for (auto& B2 : fn.b) {
                    if (B2.dead) continue;
                    for (auto& s2 : B2.st) {
                        if (s2.k == SK::Phi) { for (int a : s2.phi) if (a == q.dst) used = true; continue; }
                        ForEachExpr(const_cast<Stmt&>(s2), [&](EP& e) { ForEachVar(e, [&](int v) { if (v == q.dst) used = true; }); });
                    }
                    ForEachExpr(const_cast<Term&>(B2.t), [&](EP& e) { ForEachVar(e, [&](int v) { if (v == q.dst) used = true; }); });
                }
                if (used) { ok = false; break; }
            }
        }
        if (!ok) { if (trace) fprintf(stderr, "[dc] eh 0x%X state %d obj 0x%llX: destructor result used\n", fn.rva, s, (long long)objOff); continue; }
        for (auto& [ip, bi] : sites) fn.b[bi.first].st[bi.second].ehDtor = true;
        { Function::EhObj eo; eo.off = objOff; eo.dtor = dtor; eo.body = body; for (auto& st2 : sites) eo.siteIps.push_back(st2.first); fn.ehObjs.push_back(eo); }
        if (trace) fprintf(stderr, "[dc] eh 0x%X state %d: object 0x%llX dtor 0x%X (%zu site(s))\n", fn.rva, s, (long long)objOff, dtor, sites.size());
    }
    // ---- braced scopes: a block-local object or a temporary lives from its constructor to ONE destructor site, and every path
    // from the one reaches the other (the printer then wraps exactly that range in `{ T obj; .. }`, EmitC checks the AST)
    std::set<std::pair<int64_t, uint32_t>> done;
    for (auto& e : fn.ehObjs) done.insert({ e.off, e.dtor });
    for (auto& t : scopedTry) {
        if (!done.insert({ t.off, t.dtor }).second) continue;
        auto isD = [&](const Stmt& q) {
            if ((q.k != SK::Call && q.k != SK::Assign) || !q.val || q.val->op != Op::Call) return false;
            if (t.pat) return ExprEq(Simplify(q.val), t.pat);
            return q.val->a.size() >= 1 && q.val->a[0]->op == Op::Global && (uint32_t)q.val->a[0]->k == t.dtor && ArgIsFrame(q.val, t.off);
        };
        struct Ev { uint64_t ip; bool dtor; int b, i; };
        std::vector<Ev> ev;
        for (size_t b = 0; b < fn.b.size(); ++b) {
            if (fn.b[b].dead) continue;
            for (size_t i = 0; i < fn.b[b].st.size(); ++i) {
                const Stmt& q = fn.b[b].st[i];
                if (isD(q)) ev.push_back({ q.ip, true, (int)b, (int)i });
                else if ((q.k == SK::Call || q.k == SK::Assign || q.k == SK::Store) && q.val) {
                    // a call taking &obj first anywhere in the statement: a temporary is often constructed inside another call's
                    // arguments (`f(T(x), y)` prints as `f(ctor(&t, x), y)`)
                    bool hit = false;
                    std::function<void(const EP&)> g = [&](const EP& x) { if (!x || hit) return; if (x->op == Op::Call && ArgIsFrame(x, t.off)) hit = true; for (auto& a : x->a) g(a); };
                    g(q.val);
                    if (hit) ev.push_back({ q.ip, false, (int)b, (int)i });
                }
            }
        }
        std::sort(ev.begin(), ev.end(), [](const Ev& a, const Ev& b) { return a.ip < b.ip; });
        for (size_t k = 0; k < ev.size(); ++k) {
            if (ev[k].dtor || (k > 0 && !ev[k - 1].dtor)) continue;   // a constructor: the object's first use, or the first after a destructor
            size_t j = k + 1; while (j < ev.size() && !ev[j].dtor) ++j;
            if (j == ev.size()) break;
            const Ev C = ev[k], S = ev[j];
            bool ok = true;
            std::set<int> seen;
            std::function<void(int, size_t)> walk = [&](int b, size_t i0) {
                if (!ok) return;
                if (i0 == 0 && !seen.insert(b).second) return;
                const Block& B = fn.b[b];
                for (size_t i = i0; i < B.st.size(); ++i) {
                    if (b == S.b && (int)i == S.i) return;                       // reached the destructor: this path is done
                    if (b == C.b && (int)i == C.i) { ok = false; return; }       // the constructor again first
                    if (isD(B.st[i])) { ok = false; return; }                    // another destructor site first
                }
                if (B.t.k != TK::Jmp && B.t.k != TK::Br && B.t.k != TK::Switch) { ok = false; return; }   // an exit before the destructor
                for (int sc : B.succ) walk(sc, 0);
            };
            walk(C.b, (size_t)C.i + 1);
            const Stmt& sq = fn.b[S.b].st[S.i];
            if (ok && sq.dst >= 0) {   // the destructor's result unused
                bool used = false;
                for (auto& B2 : fn.b) { if (B2.dead) continue;
                    for (auto& s2 : B2.st) { if (s2.k == SK::Phi) { for (int a : s2.phi) if (a == sq.dst) used = true; continue; }
                        ForEachExpr(const_cast<Stmt&>(s2), [&](EP& e) { ForEachVar(e, [&](int v) { if (v == sq.dst) used = true; }); }); }
                    ForEachExpr(const_cast<Term&>(B2.t), [&](EP& e) { ForEachVar(e, [&](int v) { if (v == sq.dst) used = true; }); }); }
                if (used) ok = false;
            }
            if (trace) fprintf(stderr, "[dc] eh 0x%X scoped obj 0x%llX dtor 0x%X ctor@%llX dtor@%llX: %s\n", fn.rva, (long long)t.off, t.dtor,
                               (unsigned long long)C.ip, (unsigned long long)S.ip, ok ? "ok" : "rejected");
            if (!ok) continue;
            int id = (int)fn.ehObjs.size();
            { Function::EhObj eo; eo.off = t.off; eo.dtor = t.dtor; eo.body = t.body; eo.scoped = true; eo.ctorIp = C.ip; eo.dtorIp = S.ip; eo.siteIps = { S.ip }; fn.ehObjs.push_back(eo); }
            fn.b[C.b].st[C.i].ehOpen = id + 1;
            fn.b[S.b].st[S.i].ehDtor = true; fn.b[S.b].st[S.i].ehClose = id + 1;
        }
    }
}


bool EhFrameReads(const Image& im, uint32_t rva, EhFrame& out) {
    out = EhFrame();
    const RuntimeFn* rf = im.pdataAt(rva);
    if (!rf || rf->begin != rva) return true;   // (no unwind data of its own: a leaf, no handler)
    uint32_t u = rf->unwind;
    if (!im.valid(u, 4)) return false;
    uint8_t vf = im.u8(u), flags = vf >> 3, nc = im.u8(u + 2);
    if (flags & 4) return false;            // chained: the handler is the parent's
    if (!(flags & 3)) return true;          // no language handler: nothing reads the frame after an exception
    uint32_t hd = u + 4 + ((nc + 1u) & ~1u) * 2 + 4;   // the handler's data
    if (!im.valid(hd, 4)) return false;
    uint32_t fi = 0; int64_t alloc = 0;
    if (ReadFuncInfo(im, rva, fi, alloc)) {   // C++ (__CxxFrameHandler3, __GSHandlerCheck_EH)
        int maxState = (int)im.u32(fi + 4);
        uint32_t unw = im.u32(fi + 8), nTry = im.u32(fi + 12), nIp = im.u32(fi + 20), ipMap = im.u32(fi + 24);
        if (nTry != 0 || maxState < 0 || maxState > 256 || !im.valid(unw, 8 * maxState) || nIp > 4096 || !im.valid(ipMap, 8 * nIp)) return false;   // (catch funclets: not followed)
        std::vector<std::vector<std::pair<int64_t, int64_t>>> own(maxState);
        std::vector<int> to(maxState, -1);
        for (int s = 0; s < maxState; ++s) {
            to[s] = (int)im.u32(unw + 8 * s);
            uint32_t act = im.u32(unw + 8 * s + 4);
            if (!act) continue;
            std::vector<std::pair<int64_t, int64_t>> r;
            if (!FuncletReads(im, act, r)) return false;
            for (auto& q : r) own[s].push_back({ q.first - alloc, q.second == INT64_MAX ? INT64_MAX : q.second - alloc });
        }
        out.chain.resize(maxState);
        for (int s = 0; s < maxState; ++s)   // the funclets an exception in state s runs: s, to[s], to[to[s]], ...
            for (int k = s, hop = 0; k >= 0 && k < maxState && hop <= maxState; k = to[k], ++hop) out.chain[s].insert(out.chain[s].end(), own[k].begin(), own[k].end());
        out.ips = ReadIpStates(im, ipMap, nIp);
        out.base = im.base;
        return true;
    }
    uint32_t m = im.valid(im.u32(hd), 4) ? im.u32(im.u32(hd)) & 0x1FFFFFFF : 0;
    if (m >= 0x19930520 && m <= 0x19930522) return false;   // C++ with a frame register / unreadable: not followed
    // an SEH scope table (__C_specific_handler, __GSHandlerCheck_SEH): filters and handlers read the frame
    uint32_t cnt = im.u32(hd);
    if (cnt >= 1 && cnt <= 64 && im.valid(hd + 4, 16 * cnt)) {
        bool scope = true;
        for (uint32_t k = 0; k < cnt && scope; ++k) {
            uint32_t b = im.u32(hd + 4 + 16 * k), e = im.u32(hd + 8 + 16 * k);
            if (b < rf->begin || e > rf->end || b >= e) scope = false;
        }
        if (scope) return false;
    }
    // __GSHandlerCheck: its data is the cookie's frame offset (with flags in the low bits), and it reads only the cookie. Data that
    // is an address inside the image instead (a __CxxFrameHandler4 FuncInfo4, any other handler's table) is not followed.
    if (im.sectionOf(cnt)) return false;
    return true;
}

// The state a call at `va` unwinds from: the one its return address is in (MSVC puts a `nop` after a call that ends a state,
// so the return address lands in the call's own state). The call's length from its bytes.
bool EhFrame::readsAtCall(const Image& im, uint64_t va, int64_t x, int64_t w) const {
    if (chain.empty()) return false;
    uint32_t r = (uint32_t)(va - base), ret = r + 1;
    {   csh h; cs_insn* ins = nullptr; size_t n = 0;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) == CS_ERR_OK) {
            if (im.valid(r, 16)) n = cs_disasm(h, &im.img[r], 16, va, 1, &ins);
            if (n) ret = r + ins[0].size;
            if (ins) cs_free(ins, n);
            cs_close(&h);
        }
        if (!n) return true;   // (undecodable: assume read)
    }
    int st = -1;
    for (auto& p : ips) { if (p.first > ret) break; st = p.second; }
    if (st < 0 || st >= (int)chain.size()) return false;
    for (auto& q : chain[st]) if (x < q.second && q.first < x + w) return true;
    return false;
}

} // namespace dc
