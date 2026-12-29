#pragma once
#include "platform_compat.h"   // F1 shim: fixed-width ints + <cstdint>/<cstdio>/<cstring>/<cstdlib> (LLP64/wchar landmines)
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
// ---------------------------------------------------------------------------
// PathAnalysis.h  --  `whyreached` and `callsites`.
//
// Two measured tool gaps, both of which previously ended an investigation with
// "this cannot be determined statically; set a breakpoint".
//
//   whyreached <module> <rva>
//       `guards` answers "what must hold to reach this FUNCTION". The question
//       that actually stalls people is narrower and harder: "PeerTable_SetEntryState
//       is called with state 1 from six places -- which one FIRES?". That is a
//       question about one INSTRUCTION, not one function. whyreached takes an
//       arbitrary RVA, resolves its owner, and prints every conditional branch on
//       the path entry -> that instruction:
//         MUST-hold  the branch DOMINATES the target: required on EVERY path.
//         MAY-hold   the branch lies on SOME path only. If control passes it, it
//                    must go the stated way -- but a path exists that never
//                    reaches it at all. Never conflated with MUST.
//       Unresolved computed jumps are disclosed with the same wording `guards`
//       uses, because they mean the path set printed is a SUBSET of the real one.
//
//   callsites <module> <fn> [--arg N=V]
//       "who calls F, and with what value in argument N?". Three separate agents
//       asked for this; one hand-decompiled seven sites, another wrote ~60 lines
//       of Python. Each direct call site is enumerated (identically to `reach`,
//       so the two verbs can never disagree) and each Win64 integer argument
//       register is traced BACKWARDS to its definition. The result is classified:
//         immediate   a constant, printed with its value -- the only kind --arg matches
//         global/field/stack/retval/register   a real load whose VALUE is not a
//                     constant. Reported with WHERE it came from, never guessed.
//         computed    a known definition we decline to render as an expression.
//         unresolved  no single-path definition (incoming arg, or a merge).
//       `--arg 3=1` filters, and ALWAYS reports how many sites could NOT be
//       resolved for that argument, because "3 sites pass 1" is a lie if 9 more
//       sites were silently dropped for being unreadable.
//
// Included from Cli.cpp AFTER GuardAnalysis.h (it reuses guardpp's raw-byte
// recursive-descent decoder, dominator sets and predicate builder, and reachpp's
// call-site index).
// ---------------------------------------------------------------------------

namespace pathpp {

// ---------------------------------------------------------------------------
// Shared: which function owns this address, and how we know.
// ---------------------------------------------------------------------------
struct OwnerInfo { uint32_t fnRva = 0; std::string how; std::string name; };

static OwnerInfo OwnerOf(const PeGeom& g, const reachpp::Ctx& rc, uint32_t rva) {
    OwnerInfo o;
    auto f = rc.containing(rva);
    if (f.first) { o.fnRva = f.first; o.how = "analyzer function index"; o.name = rc.nameOf(f.first); return o; }
    std::vector<decpp::Sec> ds; for (auto& s : g.secs) ds.push_back({ s.va, s.vs, s.rp, s.rs, s.ch });
    uint32_t lo = 0, hi = 0;
    if (decpp::pdataBounds(g.img, ds, rva, lo, hi) && hi > lo) {
        o.fnRva = lo; o.how = ".pdata unwind record"; o.name = rc.nameOf(lo); return o;
    }
    o.how = "NOT FOUND (no analyzer range, no .pdata entry)";
    return o;
}

// ===========================================================================
// 1. whyreached — path conditions to an arbitrary instruction.
// ===========================================================================

struct WhyReport {
    uint32_t rva = 0;
    uint32_t fnRva = 0;
    std::string fnName, ownerHow;
    uint32_t fnLo = 0, fnHi = 0;
    bool ok = false;
    std::string error;

    std::string insText, insBytes;      // the target instruction itself
    bool  isCallSite = false;
    uint64_t callTarget = 0;
    std::string callTargetName;

    std::vector<guardpp::Predicate> must;
    std::vector<guardpp::Predicate> may;
    // Dominating conditionals whose BOTH edges reach the target: passed through,
    // not constraining. Never promoted to MUST.
    std::vector<uint64_t> nonConstraining;
    // Conditionals that lie on a path to the target but whose BOTH edges still get
    // there: they constrain nothing either.
    size_t joinBranches = 0;
    // Conditionals in the function from which the target is NOT reachable at all.
    size_t unrelatedBranches = 0;
    size_t mayTotal = 0;                // before --max truncation
    size_t blocksThatReach = 0, blocksTotal = 0;

    guardpp::Audit audit;
    bool unreachableInCfg = false;
    bool pathSetIncomplete = false;     // an unresolved computed jump exists
};

// Blocks from which `B` is reachable (backward BFS over the CFG's predecessor edges).
static void BlocksReaching(const guardpp::FnCfg& fn, int B, std::vector<char>& out) {
    out.assign(fn.blocks.size(), 0);
    std::vector<int> st; st.push_back(B); out[B] = 1;
    while (!st.empty()) {
        int b = st.back(); st.pop_back();
        for (int p : fn.preds[b]) if (!out[p]) { out[p] = 1; st.push_back(p); }
    }
}

static WhyReport WhyReached(csh h, const PeGeom& g, const reachpp::Ctx& rc, uint32_t rva, size_t mayMax) {
    WhyReport R;
    R.rva = rva;
    OwnerInfo ow = OwnerOf(g, rc, rva);
    R.fnRva = ow.fnRva; R.fnName = ow.name; R.ownerHow = ow.how;
    if (!R.fnRva) {
        R.error = "address is not inside any known function: " + ow.how +
                  ". Without an owning function there is no entry point to compute paths FROM.";
        return R;
    }

    guardpp::FnCfg fn;
    guardpp::DecodeFn(g, R.fnRva, fn);
    R.audit = fn.audit;
    R.fnLo = fn.lo; R.fnHi = fn.hi;
    if (!fn.ok) { R.error = fn.error.empty() ? "CFG build failed" : fn.error; return R; }

    uint64_t va = g.base + rva;
    auto ia = fn.byAddr.find(va);
    if (ia == fn.byAddr.end()) {
        // Two very different failures, and telling them apart matters.
        bool insideSomeInsn = false; uint64_t host = 0;
        for (const guardpp::Ins& I : fn.ins)
            if (va > I.addr && va < I.addr + I.size) { insideSomeInsn = true; host = I.addr; break; }
        if (insideSomeInsn) {
            char b[192];
            std::snprintf(b, sizeof b, "0x%llX is not an instruction boundary -- it is byte %llu of the instruction "
                                       "at 0x%llX. Re-run against that address.",
                          (unsigned long long)va, (unsigned long long)(va - host), (unsigned long long)host);
            R.error = b;
        } else {
            R.error = "the target was NOT reached by recursive-descent decode of " + R.fnName +
                      " -- it is only reachable through a computed/indirect branch whose targets could not be "
                      "recovered, so the conditions to reach it are UNKNOWN, not empty.";
            R.unreachableInCfg = true;
        }
        return R;
    }
    const guardpp::Ins& TI = fn.ins[ia->second];
    R.insText = TI.text(); R.insBytes = TI.rawHex();
    if (TI.isCall) {
        R.isCallSite = true;
        if (TI.hasTarget) {
            R.callTarget = TI.target;
            R.callTargetName = rc.nameOf((uint32_t)(TI.target - g.base));
        }
    }

    int B = fn.blockContaining(va);
    if (B < 0) { R.error = "internal: no basic block contains the target instruction"; return R; }

    R.blocksTotal = fn.blocks.size();
    std::vector<char> canReach;
    BlocksReaching(fn, B, canReach);
    for (char c : canReach) if (c) R.blocksThatReach++;

    // ---- MUST: dominating conditionals, shallow (outermost) first ----
    // Dominance of a successor is the primary test, but it is not the only way an edge
    // can be required: if D dominates the target, every path passes D, so if only ONE of
    // D's successors can reach the target at all, that edge is mandatory too. Testing
    // dominance alone would file such a branch under "constrains nothing", which is a
    // wrong label rather than a missing one -- exactly the failure mode to avoid.
    std::vector<std::pair<int, int>> doms;
    for (size_t d = 0; d < fn.blocks.size(); ++d) {
        if ((int)d == B) continue;
        if (!fn.dom[B].test(d)) continue;
        if (!fn.blocks[d].condTerm) continue;
        doms.push_back({ fn.domDepth[d], (int)d });
    }
    std::sort(doms.begin(), doms.end());
    std::set<int> handled;
    for (auto& pr : doms) {
        int d = pr.second; handled.insert(d);
        const guardpp::Block& D = fn.blocks[d];
        int T = D.takenSucc, F = D.fallSucc;
        if (T >= 0 && T == F) continue;                        // jcc to the next instruction
        bool tDom = (T >= 0) && fn.dom[B].test(T);
        bool fDom = (F >= 0) && fn.dom[B].test(F);
        if (tDom && fDom) continue;
        if (!tDom && !fDom) {
            bool tOk = (T >= 0) && canReach[T];
            bool fOk = (F >= 0) && canReach[F];
            if (tOk != fOk) { R.must.push_back(guardpp::BuildPredicate(h, g, fn, d, tOk)); continue; }
            R.nonConstraining.push_back(fn.ins[D.last].addr);
            continue;
        }
        R.must.push_back(guardpp::BuildPredicate(h, g, fn, d, tDom));
    }

    // ---- MAY: on SOME path only ----
    // A conditional D that is not a dominator but from which the target IS reachable.
    // If exactly one of D's edges can still reach the target, then "should control pass
    // through D at all, it must go that way" -- a real, checkable condition, but one a
    // different path may bypass entirely. That distinction is the whole point.
    std::vector<std::pair<uint64_t, guardpp::Predicate>> mays;
    for (size_t d = 0; d < fn.blocks.size(); ++d) {
        if ((int)d == B) continue;
        if (!fn.blocks[d].condTerm) continue;
        if (handled.count((int)d)) continue;
        if (!canReach[d]) { R.unrelatedBranches++; continue; }
        const guardpp::Block& D = fn.blocks[d];
        int T = D.takenSucc, F = D.fallSucc;
        if (T >= 0 && T == F) continue;
        bool tOk = (T >= 0) && canReach[T];
        bool fOk = (F >= 0) && canReach[F];
        if (tOk && fOk) { R.joinBranches++; continue; }        // both ways still get there
        if (!tOk && !fOk) { R.joinBranches++; continue; }      // can only be the block itself; be safe
        mays.push_back({ fn.ins[D.last].addr, guardpp::BuildPredicate(h, g, fn, (int)d, tOk) });
    }
    std::sort(mays.begin(), mays.end(),
              [](const std::pair<uint64_t, guardpp::Predicate>& a, const std::pair<uint64_t, guardpp::Predicate>& b) {
                  return a.first < b.first; });
    R.mayTotal = mays.size();
    for (auto& m : mays) { if (mayMax && R.may.size() >= mayMax) break; R.may.push_back(m.second); }

    R.pathSetIncomplete = !fn.audit.indirectAddrs.empty() || fn.audit.decodeFailures != 0 || fn.audit.hitInsnCap;
    R.ok = true;
    return R;
}

// ===========================================================================
// 2. callsites — direct callers with recovered ARGUMENT VALUES.
// ===========================================================================

struct ArgVal {
    int slot = 0;                  // 1-based Win64 integer argument number
    std::string loc;               // "rcx" | "rdx" | "r8" | "r9" | "[rsp+0x20]"
    std::string kind;              // see header comment
    bool  haveImm = false;
    int64_t imm = 0;
    std::string text;              // rendered expression / value
    std::string why;               // why it is not a constant (always set unless kind=="immediate")
    uint64_t defAt = 0;
    std::string defText, defBytes;
};

struct CallSiteInfo {
    uint32_t siteRva = 0, fnRva = 0;
    std::string fnName, ownerHow;
    std::string kind;              // "call" | "jmp" (tail call)
    std::string text, bytes;
    bool ok = false;
    std::string error;
    std::vector<ArgVal> args;
    guardpp::Audit audit;
    // filter bookkeeping
    bool matched = false;
    bool undecidable = false;      // the filtered argument could not be resolved here
};

// Trace GP register `gp` backwards from instruction `idx` in block `blk`.
static ArgVal TraceGp(csh h, const PeGeom& g, const guardpp::FnCfg& fn, int blk, size_t idx, int gp, int depth) {
    ArgVal a;
    a.loc = guardpp::GpName64(gp);
    size_t dIdx; int dBlk;
    if (depth <= 0) {
        a.kind = "unresolved"; a.text = a.loc;
        a.why = "backward trace depth exhausted (chained register moves)";
        return a;
    }
    if (!guardpp::FindDef(fn, blk, idx, gp, 3, dIdx, dBlk)) {
        a.kind = "unresolved"; a.text = a.loc;
        a.why = "no single-path definition of " + std::string(guardpp::GpName64(gp)) +
                " before the call: it is an incoming argument of the caller, or the value merges from "
                "several predecessor blocks (guessing at a merge is exactly the error this refuses to make)";
        return a;
    }
    const guardpp::Ins& D = fn.ins[dIdx];
    a.defAt = D.addr; a.defText = D.text(); a.defBytes = D.rawHex();

    switch (D.id) {
        case X86_INS_MOV: case X86_INS_MOVABS: case X86_INS_MOVZX: case X86_INS_MOVSX: case X86_INS_MOVSXD: {
            if (D.ops.size() < 2) break;
            const guardpp::Op& src = D.ops[1];
            if (src.type == X86_OP_IMM) {
                a.kind = "immediate"; a.haveImm = true;
                // movzx/mov r32 zero-extend; movsx sign-extends. Both already reflected in imm
                // for the widths capstone reports, so take it verbatim rather than re-deriving.
                a.imm = src.imm;
                a.text = guardpp::HexS(src.imm);
                return a;
            }
            if (src.type == X86_OP_REG) {
                int sgp = guardpp::GpIndex(src.reg);
                if (sgp < 0) { a.kind = "computed"; a.text = guardpp::RegName(h, src.reg);
                               a.why = "source is not a plain GP register"; return a; }
                ArgVal inner = TraceGp(h, g, fn, dBlk, dIdx, sgp, depth - 1);
                inner.loc = a.loc;
                if (inner.defAt == 0) { inner.defAt = a.defAt; inner.defText = a.defText; inner.defBytes = a.defBytes; }
                return inner;
            }
            if (src.type == X86_OP_MEM) {
                guardpp::ExprRes m = guardpp::RenderMem(h, g, D, src);
                a.text = m.text;
                if (src.mbase == X86_REG_RIP) {
                    a.kind = "global";
                    a.why = "loaded from a global; its value at run time is not a compile-time constant "
                            "(cross-check with `readstatic` for the initialiser, `fieldwrite`/`dataxref` for writers)";
                } else if (guardpp::IsStackReg(src.mbase)) {
                    a.kind = "stack";
                    a.why = "loaded from a frame local; trace what wrote that slot in the caller";
                } else {
                    a.kind = "field";
                    a.why = "loaded from a struct field; the value is whatever that field holds at run time";
                }
                return a;
            }
            break;
        }
        case X86_INS_LEA: {
            if (D.ops.size() < 2 || D.ops[1].type != X86_OP_MEM) break;
            const guardpp::Op& m = D.ops[1];
            if (m.mbase == X86_REG_RIP) {
                uint64_t tva = D.addr + D.size + (uint64_t)m.mdisp;
                char b[64]; std::snprintf(b, sizeof b, "&[base+0x%X]", (uint32_t)(tva - g.base));
                a.kind = "immediate"; a.haveImm = true; a.imm = (int64_t)tva; a.text = b;
                return a;
            }
            guardpp::ExprRes e = guardpp::RenderMem(h, g, D, m);
            a.kind = "computed"; a.text = "&" + e.text;
            a.why = "an address computed from a register base; not a constant";
            return a;
        }
        case X86_INS_XOR: {
            if (D.ops.size() >= 2 && D.ops[0].type == X86_OP_REG && D.ops[1].type == X86_OP_REG &&
                guardpp::GpIndex(D.ops[0].reg) == guardpp::GpIndex(D.ops[1].reg)) {
                a.kind = "immediate"; a.haveImm = true; a.imm = 0; a.text = "0x0";
                return a;
            }
            break;
        }
        case X86_INS_CALL: {
            char b[128];
            if (D.hasTarget) std::snprintf(b, sizeof b, "<retval of sub_%llX>", (unsigned long long)D.target);
            else             std::snprintf(b, sizeof b, "<retval of indirect call @0x%llX>", (unsigned long long)D.addr);
            a.kind = "retval"; a.text = b;
            a.why = "the value is a function return; inspect that callee to bound it";
            return a;
        }
        default: break;
    }
    a.kind = "computed"; a.text = guardpp::GpName64(gp);
    char b[224];
    std::snprintf(b, sizeof b, "defined at 0x%llX by `%s`, which is not a form this tool renders as a value; "
                               "the operand is shown so it can be read by hand rather than guessed",
                  (unsigned long long)D.addr, D.text().c_str());
    a.why = b;
    return a;
}

// Home/stack arguments 5.. live at [rsp+0x20], [rsp+0x28], ... at the moment of the call.
// Look backwards for the store; report nothing (rather than a guess) when none is found.
static bool TraceStackArg(csh h, const PeGeom& g, const guardpp::FnCfg& fn, int blk, size_t idx,
                          int slot, ArgVal& out) {
    int64_t want = 0x20 + 8 * (int64_t)(slot - 5);
    char lb[32]; std::snprintf(lb, sizeof lb, "[rsp+0x%llX]", (unsigned long long)want);
    const guardpp::Block& B = fn.blocks[blk];
    size_t i = idx;
    int scanned = 0;
    while (i > B.first && scanned < 48) {
        --i; ++scanned;
        const guardpp::Ins& I = fn.ins[i];
        if (I.isCall) return false;                    // a call in between resets the shadow space
        if (I.ops.size() < 2) continue;
        const guardpp::Op& d = I.ops[0];
        if (d.type != X86_OP_MEM) continue;
        if (d.mbase != X86_REG_RSP || d.midx != X86_REG_INVALID) continue;
        if (d.mdisp != want) continue;
        if (I.id != X86_INS_MOV && I.id != X86_INS_MOVABS) continue;
        out = ArgVal{};
        out.slot = slot; out.loc = lb;
        out.defAt = I.addr; out.defText = I.text(); out.defBytes = I.rawHex();
        const guardpp::Op& s = I.ops[1];
        if (s.type == X86_OP_IMM) { out.kind = "immediate"; out.haveImm = true; out.imm = s.imm; out.text = guardpp::HexS(s.imm); return true; }
        if (s.type == X86_OP_REG) {
            int sgp = guardpp::GpIndex(s.reg);
            if (sgp >= 0) { ArgVal v = TraceGp(h, g, fn, blk, i, sgp, 4); v.slot = slot; v.loc = lb;
                            if (!v.defAt) { v.defAt = I.addr; v.defText = I.text(); v.defBytes = I.rawHex(); }
                            out = v; return true; }
        }
        if (s.type == X86_OP_MEM) {
            guardpp::ExprRes m = guardpp::RenderMem(h, g, I, s);
            out.kind = (s.mbase == X86_REG_RIP) ? "global" : (guardpp::IsStackReg(s.mbase) ? "stack" : "field");
            out.text = m.text; out.why = "stored to the outgoing slot from memory; not a constant";
            return true;
        }
        return false;
    }
    return false;
}

static CallSiteInfo AnalyseCallSite(csh h, const PeGeom& g, const reachpp::Ctx& rc,
                                    uint32_t siteRva, const char* kind, int maxArgs) {
    CallSiteInfo S;
    S.siteRva = siteRva; S.kind = kind ? kind : "call";
    OwnerInfo ow = OwnerOf(g, rc, siteRva);
    S.fnRva = ow.fnRva; S.fnName = ow.name; S.ownerHow = ow.how;
    if (!S.fnRva) { S.error = "call site is not inside any known function (" + ow.how + ")"; return S; }

    guardpp::FnCfg fn;
    guardpp::DecodeFn(g, S.fnRva, fn);
    S.audit = fn.audit;
    if (!fn.ok) { S.error = fn.error.empty() ? "CFG build failed" : fn.error; return S; }

    uint64_t va = g.base + siteRva;
    auto it = fn.byAddr.find(va);
    if (it == fn.byAddr.end()) {
        S.error = "the call site was NOT reached by recursive-descent decode of " + S.fnName +
                  " -- reachable only through an unrecovered computed branch, so its arguments are UNKNOWN";
        return S;
    }
    S.text = fn.ins[it->second].text(); S.bytes = fn.ins[it->second].rawHex();
    int B = fn.blockContaining(va);
    if (B < 0) { S.error = "internal: no basic block contains the call site"; return S; }

    static const int kArgGp[4] = { 1 /*rcx*/, 2 /*rdx*/, 8 /*r8*/, 9 /*r9*/ };
    int want = maxArgs > 0 ? maxArgs : 4;
    for (int n = 1; n <= want && n <= 4; ++n) {
        ArgVal a = TraceGp(h, g, fn, B, it->second, kArgGp[n - 1], 4);
        a.slot = n; a.loc = guardpp::GpName64(kArgGp[n - 1]);
        S.args.push_back(a);
    }
    for (int n = 5; n <= want && n <= 12; ++n) {
        ArgVal a;
        if (TraceStackArg(h, g, fn, B, it->second, n, a)) S.args.push_back(a);
    }
    S.ok = true;
    return S;
}

// ---------------------------------------------------------------------------
// printers
// ---------------------------------------------------------------------------

static const char* ArgKindNote(const std::string& k) {
    if (k == "immediate")  return "";
    if (k == "unresolved") return "  <- UNRESOLVED";
    return "  <- not a constant";
}

static void PrintArg(const ArgVal& a, const char* indent) {
    printf("%sarg %d (%-9s) %-10s %s%s\n", indent, a.slot, a.loc.c_str(), a.kind.c_str(),
           a.text.empty() ? "?" : a.text.c_str(), ArgKindNote(a.kind));
    if (a.defAt)
        printf("%s                          from 0x%llX  `%s`   raw: %s\n", indent,
               (unsigned long long)a.defAt, a.defText.c_str(), a.defBytes.c_str());
    if (!a.why.empty())
        printf("%s                          why not a constant: %s\n", indent, a.why.c_str());
}

static std::string JsonArg(const ArgVal& a) {
    std::ostringstream o;
    char d[32]; std::snprintf(d, sizeof d, "0x%llX", (unsigned long long)a.defAt);
    o << "{\"slot\":" << a.slot << ",\"loc\":\"" << JsonEsc(a.loc) << "\",\"kind\":\"" << a.kind << "\""
      << ",\"value\":" << (a.haveImm ? "\"" + guardpp::HexS(a.imm) + "\"" : "null")
      << ",\"expr\":\"" << JsonEsc(a.text) << "\""
      << ",\"why_not_constant\":" << (a.why.empty() ? "null" : "\"" + JsonEsc(a.why) + "\"")
      << ",\"defined_at\":" << (a.defAt ? "\"" + std::string(d) + "\"" : "null")
      << ",\"defined_by\":\"" << JsonEsc(a.defText) << "\",\"defined_raw\":\"" << a.defBytes << "\"}";
    return o.str();
}

static std::string JsonCallSite(const CallSiteInfo& s) {
    std::ostringstream o;
    char sb[32]; std::snprintf(sb, sizeof sb, "0x%X", s.siteRva);
    char fb[32]; std::snprintf(fb, sizeof fb, "0x%X", s.fnRva);
    o << "{\"site\":\"" << sb << "\",\"kind\":\"" << s.kind << "\",\"in\":\"" << JsonEsc(s.fnName)
      << "\",\"in_rva\":\"" << fb << "\",\"owner_resolved_by\":\"" << JsonEsc(s.ownerHow) << "\""
      << ",\"text\":\"" << JsonEsc(s.text) << "\",\"raw\":\"" << s.bytes << "\""
      << ",\"ok\":" << (s.ok ? "true" : "false");
    if (!s.ok) o << ",\"error\":\"" << JsonEsc(s.error) << "\"";
    o << ",\"args\":[";
    for (size_t i = 0; i < s.args.size(); ++i) o << (i ? "," : "") << JsonArg(s.args[i]);
    o << "],\"audit\":" << guardpp::JsonAudit(s.audit) << "}";
    return o.str();
}

}   // namespace pathpp

// ---------------------------------------------------------------------------
// whyreached <module> <rva|fn+off> [--max-may N] [--no-may] [--dll <path>] [--json]
// ---------------------------------------------------------------------------
static int RunWhyReached(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos;
    bool json = false, noMay = false; int mayMax = 24;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--no-may") noMay = true;
        else if ((a == "--max-may" || a == "--max") && i + 1 < argc) mayMax = atoi(argv[++i]);
        else pos.push_back(a);
    }
    SplitCombinedModuleAddr(pos);   // accept `module+0xRVA` (the form `func` takes)
    if (pos.size() < 2) {
        std::cerr <<
            "usage: reverseme whyreached <module> <rva|va> [--max-may N] [--no-may] [--dll <path>] [--json]\n"
            "\n"
            "\"why would control reach THIS instruction?\" -- the per-INSTRUCTION dual of `guards`.\n"
            "Resolves the owning function, rebuilds its CFG from raw bytes, and prints:\n"
            "  MUST-hold  branches that DOMINATE the address: required on EVERY path from the entry.\n"
            "  MAY-hold   branches on SOME path only: if control passes them it must go the stated way,\n"
            "             but a path to the address exists that never reaches them. Never conflated.\n"
            "Each predicate shows the compare + branch RAW BYTES and the polarity, so it is checkable.\n"
            "An unresolved computed jump is reported: the path set is then a SUBSET of the real one.\n"
            "aliases: whyhere, reachedwhen\n"
            "exit codes: 0 ok, 1 error, 3 address resolved but unreachable in the decoded CFG\n";
        return rmhelp::UsageHint("whyreached");
    }

    reachpp::Ctx c;
    if (!LoadPeGeom(pos[0], dllOverride, c.g)) return 1;
    std::string err;
    if (!reachpp::BuildCtx(c, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }
    uint32_t rva = 0;
    if (!reachpp::ResolveTarget(c, pos[1], rva, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }

    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init failed\n"; return 1; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);

    pathpp::WhyReport R = pathpp::WhyReached(h, c.g, c, rva, noMay ? 0 : (size_t)(mayMax > 0 ? mayMax : 0));
    const uint64_t base = c.g.base;

    if (json) {
        std::ostringstream o;
        char rb[32]; std::snprintf(rb, sizeof rb, "0x%X", R.rva);
        char vb[32]; std::snprintf(vb, sizeof vb, "0x%llX", (unsigned long long)(base + R.rva));
        char fb[32]; std::snprintf(fb, sizeof fb, "0x%X", R.fnRva);
        o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"target\":\"" << rb << "\",\"target_va\":\"" << vb
          << "\",\"image_base\":\"0x" << std::hex << base << std::dec << "\""
          << ",\"in\":\"" << JsonEsc(R.fnName) << "\",\"in_rva\":\"" << fb
          << "\",\"owner_resolved_by\":\"" << JsonEsc(R.ownerHow) << "\""
          << ",\"instruction\":\"" << JsonEsc(R.insText) << "\",\"instruction_raw\":\"" << R.insBytes << "\""
          << ",\"is_call_site\":" << (R.isCallSite ? "true" : "false");
        if (R.isCallSite && R.callTarget) {
            char cb[32]; std::snprintf(cb, sizeof cb, "0x%llX", (unsigned long long)R.callTarget);
            o << ",\"calls\":\"" << cb << "\",\"calls_name\":\"" << JsonEsc(R.callTargetName) << "\"";
        }
        o << ",\"ok\":" << (R.ok ? "true" : "false");
        if (!R.ok) o << ",\"error\":\"" << JsonEsc(R.error) << "\"";
        o << ",\"must_hold\":[";
        for (size_t i = 0; i < R.must.size(); ++i) o << (i ? "," : "") << guardpp::JsonPredicate(R.must[i]);
        o << "],\"may_hold\":[";
        for (size_t i = 0; i < R.may.size(); ++i) o << (i ? "," : "") << guardpp::JsonPredicate(R.may[i]);
        o << "],\"may_hold_total\":" << R.mayTotal << ",\"may_hold_shown\":" << R.may.size()
          << ",\"may_truncated\":" << (R.mayTotal > R.may.size() ? "true" : "false")
          << ",\"non_constraining_dominating_branches\":[";
        for (size_t i = 0; i < R.nonConstraining.size(); ++i) { char b[32]; std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)R.nonConstraining[i]); o << (i ? "," : "") << "\"" << b << "\""; }
        o << "],\"non_constraining_on_path_branches\":" << R.joinBranches
          << ",\"branches_that_cannot_reach_target\":" << R.unrelatedBranches
          << ",\"blocks_that_can_reach_target\":" << R.blocksThatReach
          << ",\"blocks_total\":" << R.blocksTotal
          << ",\"path_set_incomplete\":" << (R.pathSetIncomplete ? "true" : "false")
          << ",\"audit\":" << guardpp::JsonAudit(R.audit) << "}";
        printf("%s\n", o.str().c_str());
        cs_close(&h);
        return R.ok ? 0 : (R.unreachableInCfg ? 3 : 1);
    }

    printf("// whyreached %s  +0x%X (VA 0x%llX)\n", c.g.moduleName.c_str(), R.rva, (unsigned long long)(base + R.rva));
    printf("// image base 0x%llX; addresses below are VAs unless prefixed with '+'\n", (unsigned long long)base);
    if (!R.fnRva) { printf("UNKNOWN: %s\n", R.error.c_str()); cs_close(&h); return 1; }
    printf("// owner: %s  +0x%X..+0x%X   (owner resolved by: %s)\n",
           R.fnName.c_str(), R.fnLo, R.fnHi, R.ownerHow.c_str());
    if (!R.ok) {
        printf("UNKNOWN: %s\n", R.error.c_str());
        guardpp::PrintAudit(R.audit, R.fnName.c_str(), "  ");
        cs_close(&h);
        return R.unreachableInCfg ? 3 : 1;
    }
    printf("// target instruction: %s   raw: %s\n", R.insText.c_str(), R.insBytes.c_str());
    if (R.isCallSite && R.callTarget)
        printf("// it is a CALL to %s (0x%llX)\n", R.callTargetName.c_str(), (unsigned long long)R.callTarget);
    printf("\n");

    printf("MUST-hold  (%zu) -- these branches DOMINATE +0x%X: every path from %s's entry passes them,\n"
           "           so each predicate is REQUIRED. Outermost first.\n",
           R.must.size(), R.rva, R.fnName.c_str());
    if (R.must.empty())
        printf("  (nothing) -- no dominating conditional branch: once %s is entered, +0x%X is reached\n"
               "  UNCONDITIONALLY (subject to the audit below).\n", R.fnName.c_str(), R.rva);
    for (auto& p : R.must) guardpp::PrintPredicate(p, "  ", true);

    if (!R.nonConstraining.empty()) {
        printf("\n  dominating branches that constrain NOTHING (both edges reach the target): %zu",
               R.nonConstraining.size());
        for (size_t i = 0; i < R.nonConstraining.size() && i < 12; ++i) printf(" 0x%llX", (unsigned long long)R.nonConstraining[i]);
        printf("%s\n", R.nonConstraining.size() > 12 ? " ..." : "");
    }

    if (!noMay) {
        printf("\nMAY-hold  (%zu total, %zu shown) -- these lie on SOME path to +0x%X but do NOT dominate it.\n"
               "          Read each as: \"IF control passes this branch, it must go the stated way\" --\n"
               "          a different path reaches the target without ever evaluating it. NOT preconditions.\n",
               R.mayTotal, R.may.size(), R.rva);
        for (auto& p : R.may) guardpp::PrintPredicate(p, "  ", false);
        if (R.mayTotal > R.may.size())
            printf("  ... %zu more MAY-hold branch(es) not shown (raise with --max-may N; the total above is the TRUE count).\n",
                   R.mayTotal - R.may.size());
        if (R.joinBranches)
            printf("  plus %zu conditional(s) on a path to the target whose BOTH edges still reach it: they\n"
                   "  constrain nothing and are deliberately not listed as conditions.\n", R.joinBranches);
    }
    printf("\n// %zu of %zu basic block(s) in %s can reach +0x%X; %zu conditional(s) in the function cannot\n"
           "// reach it at all and are irrelevant to this question.\n",
           R.blocksThatReach, R.blocksTotal, R.fnName.c_str(), R.rva, R.unrelatedBranches);
    if (R.pathSetIncomplete)
        printf("// !! PATH SET INCOMPLETE: see the audit below. Paths through an unrecovered computed jump\n"
               "// !! (or past a decode failure) are NOT modelled, so a real path may exist that avoids a\n"
               "// !! branch listed above as MUST. Treat MUST as \"must, on every path we can see\".\n");
    guardpp::PrintAudit(R.audit, R.fnName.c_str(), "");
    cs_close(&h);
    return 0;
}

// ---------------------------------------------------------------------------
// callsites <module> <fn|rva> [--arg N=V] [--args N] [--max N] [--unresolved-only]
//           [--dll <path>] [--json]
// ---------------------------------------------------------------------------
static int RunCallSites(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos;
    bool json = false, unresolvedOnly = false, showAll = false, histogram = false, argsGiven = false;
    int maxN = 0, nArgs = 4, limit = 40;     // limit = sites PRINTED (all are still analysed and counted)
    int filtSlot = 0; long long filtVal = 0; bool haveFilter = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--unresolved-only") unresolvedOnly = true;
        else if ((a == "--args" || a == "--nargs") && i + 1 < argc) { nArgs = atoi(argv[++i]); argsGiven = true; }
        else if (a == "--max" && i + 1 < argc) maxN = atoi(argv[++i]);
        else if (a == "--all") showAll = true;
        else if (a == "--limit" && i + 1 < argc) limit = atoi(argv[++i]);
        else if (a == "--histogram" || a == "--hist") histogram = true;
        else if (a == "--arg" && i + 1 < argc) {
            std::string spec = argv[++i];
            size_t eq = spec.find('=');
            if (eq == std::string::npos) { std::cerr << "[ERROR] --arg expects N=V, got '" << spec << "'\n"; return 1; }
            filtSlot = atoi(spec.substr(0, eq).c_str());
            std::string vs = TrimCopy(spec.substr(eq + 1));
            uint64_t v = 0;
            if (ParseHex64(NormaliseHex(vs), v) && (vs.size() > 1 && (vs[1] == 'x' || vs[1] == 'X'))) filtVal = (long long)v;
            else filtVal = strtoll(vs.c_str(), nullptr, 0);
            if (filtSlot < 1) { std::cerr << "[ERROR] --arg slot must be >= 1\n"; return 1; }
            haveFilter = true;
            if (filtSlot > nArgs) nArgs = filtSlot;
            argsGiven = true;
        }
        else pos.push_back(a);
    }
    SplitCombinedModuleAddr(pos);   // accept `module+0xRVA` (the form `func` takes)
    if (pos.size() < 2) {
        std::cerr <<
            "usage: reverseme callsites <module> <fn|rva> [--arg N=V] [--args N] [--max N]\n"
            "                               [--limit N=40 | --all] [--histogram]\n"
            "                               [--unresolved-only] [--dll <path>] [--json]\n"
            "\n"
            "\"who calls F, and with WHAT VALUE in argument N?\"\n"
            "Enumerates every DIRECT call/tail-jmp to <fn> (same index `reach` uses, so the two can\n"
            "never disagree) and traces each Win64 integer argument backwards to its definition:\n"
            "  rcx=1 rdx=2 r8=3 r9=4, then [rsp+0x20], [rsp+0x28], ... for 5+.\n"
            "Each argument is reported as one of:\n"
            "  immediate   a constant, with its value  -- the ONLY kind --arg can match\n"
            "  global / field / stack / retval         a real load; WHERE it came from is printed,\n"
            "                                          its run-time value is NOT guessed\n"
            "  computed / unresolved                   honest gaps, reported with the reason\n"
            "--arg N=V keeps only sites whose argument N is the constant V, and ALWAYS prints how many\n"
            "sites could not be decided -- \"3 sites pass 1\" is a lie if 9 unreadable sites were dropped.\n"
            "aliases: callswith, argsites\n"
            "exit codes: 0 ok, 1 error, 3 target resolved but no direct call sites\n";
        return rmhelp::UsageHint("callsites");
    }

    reachpp::Ctx c;
    if (!LoadPeGeom(pos[0], dllOverride, c.g)) return 1;
    std::string err;
    if (!reachpp::BuildCtx(c, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }
    uint32_t target = 0;
    if (!reachpp::ResolveTarget(c, pos[1], target, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }

    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init failed\n"; return 1; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);

    const uint64_t base = c.g.base;
    std::string tname = c.nameOf(target);
    auto direct = reachpp::DirectTo(c, target);
    // Trace only the arguments the CALLEE reads (CalleeArity.h). Tracing all four registers
    // for a 2-argument function doubled the output with "not a constant" noise (R12).
    std::string arityNote;
    if (!argsGiven) {
        std::vector<decpp::Sec> ds; for (auto& sc : c.g.secs) ds.push_back({ sc.va, 0u, sc.rp, sc.rs, sc.ch });
        ArityImage ai; ai.Init(c.g.img, ds, base);
        rmarity::Summary sm = rmarity::Analyze(ai.view, base + target);
        if (sm.ok && !sm.variadic && !sm.partial && sm.nargs >= 0 && sm.nargs <= 16) {
            nArgs = sm.nargs < 1 ? 1 : sm.nargs;
            char b[96]; snprintf(b, sizeof b, "%d argument(s) from the callee's own code (--args N to override)", sm.nargs);
            arityNote = b;
        }
    }

    std::vector<pathpp::CallSiteInfo> sites;
    for (auto& d : direct) {
        if (maxN > 0 && (int)sites.size() >= maxN) break;
        sites.push_back(pathpp::AnalyseCallSite(h, c.g, c, d.site, d.isJmp ? "jmp" : "call", nArgs));
    }

    // Filter bookkeeping: matched / different / undecidable are three DIFFERENT answers.
    size_t nMatch = 0, nDiffer = 0, nUndecided = 0;
    for (auto& s : sites) {
        if (!haveFilter) { s.matched = true; continue; }
        const pathpp::ArgVal* a = nullptr;
        for (auto& v : s.args) if (v.slot == filtSlot) { a = &v; break; }
        if (!s.ok || !a) { s.undecidable = true; ++nUndecided; continue; }
        if (a->kind == "immediate") {
            if (a->imm == filtVal) { s.matched = true; ++nMatch; }
            else ++nDiffer;
        } else { s.undecidable = true; ++nUndecided; }
    }

    if (json) {
        std::ostringstream o;
        char tb[32]; std::snprintf(tb, sizeof tb, "0x%X", target);
        char vb[32]; std::snprintf(vb, sizeof vb, "0x%llX", (unsigned long long)(base + target));
        o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"target\":\"" << tb << "\",\"target_va\":\"" << vb
          << "\",\"target_name\":\"" << JsonEsc(tname) << "\",\"image_base\":\"0x" << std::hex << base << std::dec << "\""
          << ",\"direct_sites_total\":" << direct.size() << ",\"sites_analysed\":" << sites.size()
          << ",\"truncated\":" << (direct.size() > sites.size() ? "true" : "false");
        if (haveFilter)
            o << ",\"filter\":{\"arg\":" << filtSlot << ",\"value\":" << filtVal
              << ",\"matched\":" << nMatch << ",\"different_constant\":" << nDiffer
              << ",\"undecidable\":" << nUndecided << "}";
        o << ",\"sites\":[";
        bool first = true;
        for (auto& s : sites) {
            if (haveFilter && !s.matched && !(unresolvedOnly && s.undecidable)) continue;
            if (unresolvedOnly && !s.undecidable) continue;
            o << (first ? "" : ",") << pathpp::JsonCallSite(s); first = false;
        }
        o << "]}";
        printf("%s\n", o.str().c_str());
        cs_close(&h);
        return direct.empty() ? 3 : 0;
    }

    printf("// callsites %s  target %s  +0x%X (VA 0x%llX)\n", c.g.moduleName.c_str(), tname.c_str(), target,
           (unsigned long long)(base + target));
    printf("// %zu direct call/jmp site(s); %zu analysed%s\n", direct.size(), sites.size(),
           direct.size() > sites.size() ? "  (raise with --max N)" : "");
    printf("// argument registers: 1=rcx 2=rdx 3=r8 4=r9, 5+ = [rsp+0x20], [rsp+0x28], ...\n");
    if (!arityNote.empty()) printf("// tracing %s\n", arityNote.c_str());
    printf("// a value is a CONSTANT only when it says `immediate`. Everything else is a real load whose\n"
           "// run-time value this tool refuses to invent.\n");
    if (haveFilter)
        printf("// filter: arg %d == %lld  ->  %zu match, %zu carry a DIFFERENT constant, %zu UNDECIDABLE\n",
               filtSlot, filtVal, nMatch, nDiffer, nUndecided);
    if (direct.empty()) {
        printf("\nno direct call sites. The function may still be reached indirectly -- run `reach %s` for the\n"
               "address-taken / vtable evidence.\n", pos[1].c_str());
        cs_close(&h);
        return 3;
    }

    if (histogram) {
        // per argument slot: how often each constant appears, plus the non-constant kinds
        std::map<int, std::map<std::string, size_t>> hist;
        for (auto& s : sites) { if (!s.ok) { ++hist[0]["(site not decodable)"]; continue; }
            for (auto& a : s.args) {
                std::string k = a.kind == "immediate" ? a.text : "<" + a.kind + ">";
                if (a.kind == "immediate" && a.haveImm && a.imm > 0xFFFFFF && a.imm <= 0x7E7E7E7E) {   // a tag group / FourCC
                    char fc[5]; bool pr = true; for (int q = 0; q < 4; ++q) { char ch = (char)((a.imm >> (8 * (3 - q))) & 0xFF); fc[q] = ch; if (ch < 0x20 || ch > 0x7E) pr = false; }
                    fc[4] = 0; if (pr) k += std::string("  '") + fc + "'"; }
                ++hist[a.slot][k]; } }
        for (auto& sl : hist) {
            if (sl.first == 0) { printf("\n  %zu site(s) not decodable\n", sl.second.begin()->second); continue; }
            std::vector<std::pair<size_t, std::string>> v; for (auto& kv : sl.second) v.push_back({ kv.second, kv.first });
            std::sort(v.rbegin(), v.rend());
            printf("\narg %d: %zu distinct value(s)\n", sl.first, v.size());
            size_t n = 0;
            for (auto& x : v) { if (!showAll && n++ >= 25) { printf("    ... %zu more value(s) (--all)\n", v.size() - 25); break; }
                printf("    %6zu x  %s\n", x.first, x.second.c_str()); }
        }
        printf("\n// histogram over %zu analysed site(s); drop --histogram for per-site detail\n", sites.size());
        cs_close(&h);
        return 0;
    }

    size_t shown = 0, eligible = 0;
    std::set<std::string> whySeen;      // each "why not a constant" explanation is printed once
    for (auto& s : sites) {
        if (haveFilter && !s.matched && !(unresolvedOnly && s.undecidable)) continue;
        if (unresolvedOnly && !s.undecidable) continue;
        ++eligible;
        if (!showAll && limit > 0 && (int)shown >= limit) continue;
        ++shown;
        printf("\n%s site +0x%X in %s+0x%X   %s\n", s.kind.c_str(), s.siteRva, s.fnName.c_str(),
               s.fnRva ? s.siteRva - s.fnRva : 0, s.text.c_str());
        if (!s.ok) { printf("  UNKNOWN: %s\n", s.error.c_str()); continue; }
        for (auto a : s.args) { if (!a.why.empty() && !whySeen.insert(a.kind + "\x1f" + a.why).second) a.why.clear();
            pathpp::PrintArg(a, "  "); }
        if (s.audit.midFunction)
            printf("  // note: the owner is a .pdata continuation starting at +0x%X; only the tail was decoded.\n",
                   s.audit.ownerFn);
    }
    printf("\n// %zu site(s) printed.\n", shown);
    if (eligible > shown)
        printf("// ... %zu more site(s) not printed (--limit N, --all, or --histogram for a per-value count)\n", eligible - shown);
    if (haveFilter && nUndecided)
        printf("// !! %zu site(s) could NOT be decided for arg %d and are therefore NOT in the list above.\n"
               "// !! They are not evidence of absence. Re-run with --unresolved-only to see them.\n",
               nUndecided, filtSlot);
    cs_close(&h);
    return 0;
}
