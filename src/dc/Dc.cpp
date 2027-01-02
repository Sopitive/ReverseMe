// dc/Dc.cpp — pipeline driver, callee summary cache, lifter self-check.
#include "dc/Dc.h"
#include "dc/VarLoc.h"
#include "types/Db.h"   // typeDb->tlsType()/userTls() for the readable TLS-block-collapse gate
#include "dc/Lift.h"
#include "dc/RetUse.h"
#include "dc/Prof.h"
#include "dc/VtFacts.h"
#include "dc/GoAbi.h"
#include "dc/SysvAbi.h"
#include "../ReAnalysis.h"
#include "capstone/capstone.h"
#include <chrono>
#include <charconv>
#include <cstdlib>
#include <cstdio>
#include <map>
#include <set>
#include <algorithm>
#include <pthread.h>
#include <atomic>
#include <new>
#include "dc/Par.h"
#include "NativeAnalyze.h"
#ifndef _WIN32
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include <mutex>

#include "ppc/PpcAnalysis.h"

namespace dc {

std::string EmitC(Decompiler& d, Function& fn, const DecompileOptions& o);   // Emit.cpp

// Registers the lifted (pre-SSA) function writes, including through its calls.
static uint32_t ClobberMask(const Function& fn) {
    uint32_t m = 0;
    auto note = [&](int v) {
        if (v < 0) return;
        const Loc& l = fn.locs[fn.vars[v].loc];
        if (l.kind == LocKind::Reg && l.idx < 16) m |= 1u << l.idx;
        else if (l.kind == LocKind::Xmm && l.idx < 16) m |= 1u << (16 + l.idx);
    };
    auto isReg = [&](int v, LocKind k, int idx) { if (v < 0) return false; const Loc& l = fn.locs[fn.vars[v].loc]; return l.kind == k && l.idx == idx; };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            // a call to a callee that keeps rax / xmm0 (the lifter copies the old value back after it, tagged "keep"): the
            // function does not change that register there. Counting the call's result slot made every function with a call
            // "clobber xmm0"; MSVC /GL keeps a value in xmm0 across such calls (sub_180042DD8: a {1.0f, 0.41f} default kept
            // across two calls became undefined -> 0.0)
            if (s.k == SK::Assign && s.text == "keep") continue;
            const CallInfo* ci = s.call.get();
            note(s.dst);
            for (int d : s.defs) {
                if (ci && ci->keptRax && isReg(d, LocKind::Reg, RAX)) continue;
                if (ci && ci->keptXmm0 && isReg(d, LocKind::Xmm, 0)) continue;
                note(d);
            }
        }
    }
    return m;   // rax / xmm0 included only when written (a call writes both, unless the callee keeps them): callers keep them otherwise
}

// The import table says parameter `c` is a pointer ('p' void *, 's' char *, 'w' wchar_t *) or an integer: printing only.
static void LibParamPtr(ParamInfo& p, char c) {
    if (p.isFloat || p.size != 8 || p.var < 0) return;
    if (c == 'p') p.ptr = 7; else if (c == 's') p.ptr = 1; else if (c == 'w') p.ptr = 2;
    else if (p.ptr && c != 'z' && c != 'l') p.ptr = 0;
}

bool AnalyzePpc(Decompiler& d, const Image& im, uint32_t rva, Function& fn, std::string& err, int depth);
static std::string ImportThunkTarget(const Function& fn);   // below: the import a pure `jmp [__imp_X]` thunk forwards to   // src/ppc/lift/PpcDcHook.cpp

Decompiler::Decompiler(std::shared_ptr<Image> im) : im_(std::move(im)) { if (im_) { go = GoModule::Open(*im_); if (!go) sysv = SysvModule::Open(*im_); } }

bool Decompiler::analyze(uint32_t rva, Function& fn, std::string& err, int depth, bool top, const Inspection* inspect, std::string* snapshot, LineMap* map) {
    if (im_->be) return AnalyzePpc(*this, *im_, rva, fn, err, depth);   // Xbox 360 (PowerPC) image
    fn.wantSp = map != nullptr;
    const std::function<void(const char*)> stages = [&](const char* name) {
        if (map && std::string(name) == "ssa") map->track = CaptureVars(fn);
        if (!inspect) return;
        for (const auto& activity : inspect->workflow) if (activity.stage == name) activity.visit(fn);
        if (snapshot && inspect->stage == name && inspect->stage != "final") *snapshot = FormatIr(fn, map);
    };
    if (go) return AnalyzeGo(*this, *im_, *go, rva, fn, err, stages);
    if (sysv) return AnalyzeSysv(*this, *im_, *sysv, rva, fn, err, stages);
    LiftEnv env;
    env.im = im_.get();
    SetSimplifyImage(im_.get());
    env.noReturn = [&](uint32_t t) { const Summary* s = summary(t, depth - 1); return s && s->noReturn; };
    env.clobbers = [&](uint32_t t) { const Summary* s = summary(t, depth - 1); return s ? s->clobbers : 0xFFFFFFFFu; };
    env.stackArgs = [&](uint32_t t) { const Summary* s = summary(t, depth - 1); return s && s->known && !s->variadic ? (int)s->params.size() - 4 : -1; };
    std::unordered_map<uint64_t, InlineSite> collapseMap;
    if (CollapseInlines()) {   // opt-in: inlined regions lifted as calls of their templates (Inline.h)
        if (const std::vector<InlineSite>* v = inlineSites(rva))
            for (const InlineSite& s : *v) if (s.col.ok) collapseMap.emplace(im_->base + s.start, s);
        if (!collapseMap.empty()) {
            env.collapse = &collapseMap;
            env.retKind = [&](uint32_t t) {
                const Summary* s = summary(t, depth - 1);
                if (!s || !s->known || s->noReturn || s->variadic) return -1;
                for (auto& p : s->params) if (p.slot >= 4) return -1;
                return s->retSize == 0 ? 0 : s->retFloat ? 2 : 1;
            };
        }
    }
    prof::Mark pm;
    pm("lift");
    // a __vectorcall HVA result: the rows callers read (RetUse; the same module scan the void rule uses)
    { static bool off = getenv("REVERSEME_DC_NO_RETUSE") != nullptr; if (!off) env.retRows = HvaRowsRead(*im_, rva);
      env.retPair = fn.retPair = !off && !VoidUnreadReturns() && ReturnsPair(*im_, rva); }   // (C has no way to say it)
    env.keepCookie = showCookie_ && top;      // keep /GS visible only for the top (displayed) function
    static const bool noTry = getenv("REVERSEME_DC_NO_TRY") != nullptr;   // (ablation)
    env.tries = VoidUnreadReturns() && !noTry && !withoutTries_.count(rva);
    if (!Lift(env, rva, fn, err)) return false;
    // REVERSEME_DC_DUMP=<rva hex>: print the IR after every stage of that function
    static const uint32_t dumpRva = getenv("REVERSEME_DC_DUMP") ? (uint32_t)strtoul(getenv("REVERSEME_DC_DUMP"), nullptr, 16) : 0;
    auto stage = [&](const char* name) {
        if (inspect) {
            for (const auto& activity : inspect->workflow)
                if (activity.stage == name) activity.visit(fn);
            if (snapshot && inspect->stage == name && inspect->stage != "final")
                *snapshot = FormatIr(fn, map);
        }
        if (dumpRva && fn.rva == dumpRva) fprintf(stderr, "==== after %s\n%s", name, FormatIr(fn).c_str()); };
    pm("threadflags+slots");
    fn.clobberMask = ClobberMask(fn);
    ThreadFlagBranches(fn);
    ConvertStackSlots(fn, [&](uint32_t t) { return summary(t, depth - 1); }, true);   // (callee extents size the frame objects passed to them)
    pm("ssa");
    BuildSSA(fn); if (map) map->track = CaptureVars(fn);
    UndefLiveInMerges(fn); stage("ssa");
    pm("classifycalls+devirt");
    ClassifyCallArgs(fn);
    { DevirtEnv denv; denv.facts = facts_.get(); denv.obs = obsSink_; denv.rewrite = top;
      Devirtualize(fn, *im_, [&](uint32_t t) { return summary(t, depth - 1); }, &denv); }
    pm("resolvecalls");
    ResolveCalls(fn, [&](uint32_t t) { return summary(t, depth - 1); }); stage("calls");
    pm("optimize");
    Optimize(fn); stage("opt1");
    pm("cookie+undef+narrow");
    if (!(showCookie_ && top)) RemoveCookie(fn);   // --gs-cookie keeps the /GS set-up + check on the top function
    UndefGarbageLiveIns(fn);
    UndefCallClobbers(fn);
    pm("optimize");
    Optimize(fn); stage("cookie");
    pm("cookie+undef+narrow");
    NarrowSignMasks(fn);     // again inside InferSignature, once the returns are narrowed
    NarrowVars(fn);          // before the signature: `sete r9b` must not read the incoming r9
    pm("optimize");
    Optimize(fn); stage("narrow1");
    pm("retuse");
    {   // compilable output: no caller reads the result, the signature returns void (RetUse.h)
        static bool off = getenv("REVERSEME_DC_NO_RETUSE") != nullptr;
        // readable output: only the strongest evidence -- every direct caller ignores the result (RetUse.h, callersIgnoreResult)
        RetUseInfo ru = off || !VoidUnreadReturns() ? RetUseInfo() : ReturnUse(*im_, rva);
        if (!off && !VoidUnreadReturns() && ReadableVoidCallersIgnore() && callersIgnoreResult(rva)) ru.intRead = false;
        // NOTE: an experiment to RESTORE returns for indirectly-dispatched functions (why 'x'/'u', keeping void
        // only on the why=='a' proof) was reverted: it broke LoadLibrary (error 998) by making CRT _initterm
        // initializers compute a return value during load, faulting before globals exist. The right fix is to
        // find and correct dc's faulting return-expr for those initializers; until then, keep the original rule.
        fn.retIntUnread = !ru.intRead; fn.retFltUnread = !ru.fltRead;
        fn.retDirectRead = !off && ReturnUse(*im_, rva).directRead;
        fn.retIntByCallers = !off && ReturnUse(*im_, rva).onlyIntAtOnce;
        fn.retFltAtOnce = !off && ReturnUse(*im_, rva).fltAtOnce;
        fn.retIntNarrow = ru.intRead && !ru.intWide;
        // Int-vs-float return disambiguation, independent of the void-gating above: when callers read
        // xmm0 but never rax, the result is a float even in readable mode (where RetUse is otherwise
        // off). Cheap -- ReturnUse is a once-per-module cached scan. Only ever flips int->float in
        // InferSignature (Calls.cpp); never turns an unread int return into void.
        RetUseInfo rr = off ? RetUseInfo() : (VoidUnreadReturns() ? ru : ReturnUse(*im_, rva));
        // A caller reads xmm0 as the result (flow-precise fltRead) and NO caller really reads rax:
        // the return is the float. Requiring !intReallyRead keeps mixed-return functions that truly
        // hand back rax as int. (intReallyRead can be a false positive where a big caller's liveness
        // walk counts an incidental later rax touch; that only costs a missed promotion, never a wrong
        // one -- the safe direction.) Used only to flip int->float in InferSignature, guarded by fltRet.
        if (!off) fn.retFloatByCallers = rr.fltRead && !rr.intReallyRead;
        if (!off) fn.retHvaRows = HvaRowsRead(*im_, rva);
        if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] retuse 0x%X int %d flt %d why %c | rr int %d reallyInt %d flt %d why %c fltByCallers %d\n",
                                                 rva, (int)ru.intRead, (int)ru.fltRead, ru.why, (int)rr.intRead, (int)rr.intReallyRead, (int)rr.fltRead, rr.why, (int)fn.retFloatByCallers);
    }
    pm("signature");
    { std::string imp = ImportThunkTarget(fn); fn.importSig = imp.empty() ? nullptr : ImportSummary(imp);
      // an import thunk returns what its import returns, whatever its callers were seen to do with it (`call pow; call [llround]`: the
      // result goes from call to call in xmm0 and no instruction reads it; as void, the C rounded 0.0)
      if (fn.importSig && fn.importSig->retSize) (fn.importSig->retFloat ? fn.retFltUnread : fn.retIntUnread) = false;
      if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] thunk 0x%X -> '%s' sig %d\n", rva, imp.c_str(), fn.importSig ? (int)fn.importSig->params.size() : -1); }
    InferSignature(fn); stage("signature");
    {   // a pure `jmp [__imp_X]` thunk to an import whose prototype is known (ImportSummary: the CRT math functions): its own
        // definition -- the prototype C callers compile against -- takes that prototype's parameter kinds and widths, the same
        // ones FromFn already gives its callers' analysis. Inferred from a caller's `movss xmm0`, `cos` was declared
        // `double cos_18091A144(float)`, and every rebuilt call narrowed its double argument to float (sub_18029B5E8).
        std::string imp = ImportThunkTarget(fn);
        if (!imp.empty())
            if (const Summary* is = ImportSummary(imp)) {
                for (size_t i = 0; i < fn.params.size() && i < is->params.size(); ++i) {
                    fn.params[i].isFloat = is->params[i].isFloat; fn.params[i].size = is->params[i].size; fn.params[i].ty = is->params[i].ty;
                }
                if (is->retSize) { fn.retSize = is->retSize; fn.retFloat = is->retFloat; }
            }
    }
    pm("cookie+undef+narrow");
    UndefGarbageLiveIns(fn, true);
    pm("optimize");
    Optimize(fn);
    pm("cookie+undef+narrow");
    NarrowVars(fn);
    pm("optimize");
    Optimize(fn);
    if (NarrowExtVars(fn)) Optimize(fn);
    {   // (a function whose exception handler is not followed keeps every store: its funclets may read any slot)
        static bool off = getenv("REVERSEME_DC_NO_DEAD_FRAME_STORES") != nullptr;
        // (readable output only for now: the compilable text keeps every store until the rebuilds are checked with it)
        EhFrame eh;
        if (!off && !VoidUnreadReturns() && EhFrameReads(*im_, rva, eh) && DropDeadFrameStores(fn, *im_, eh)) Optimize(fn);
    }
    if (!VoidUnreadReturns() && HasRust(*im_)) NameSizedStrings(fn, *im_);
    // Pruning unused returns and simplifying scalar merges can remove the last
    // whole-register use of an XMM parameter. Summarize its surviving reads.
    for (auto& p : fn.params) RefineLaneParam(fn, p);
    stage("final");
    pm("ptrparams");
    InferPointerParams(fn, [&](uint32_t t) { return summary(t, depth - 1); });
    InferParamExtents(fn, [&](uint32_t t) { return summary(t, depth - 1); });
    if (VoidUnreadReturns() && !getenv("REVERSEME_DC_NO_RETUSE"))   // callers that pass an address: the parameter is a pointer
        for (auto& p : fn.params)
            if (!p.isFloat && p.size == 8 && !p.ptr && p.var >= 0 && p.slot >= 0 && p.slot < 4 && ArgPtrEvidence(*im_, rva, p.slot)) p.ptr = 7;
    return true;
}

// A pure thunk to an import (`jmp [__imp_X]`) says nothing about its parameters by itself: it is the
// import's summary when one is known, else unknown, so callers take the arguments their code sets up
// (a 0-parameter summary dropped every argument of `__stdio_common_vsscanf` calls through a thunk).
static std::string ImportThunkTarget(const Function& fn) {
    std::string name; int n = 0;
    // a pure thunk forwards its own incoming registers: any argument it computes (`mov ecx, [g]; jmp [TlsGetValue]`)
    // makes it a function of its own
    // (a float argument is the low lane of an incoming xmm register: `Low8(xmm0)` passed to cos is still passed straight through)
    auto liveIn = [&](const EP& a0) { EP a = a0; while (a->op == Op::Low && a->a.size() == 1) a = a->a[0]; return a->op == Op::Var && fn.vars[(int)a->k].version == 0; };
    // ... and forwards each one in its OWN slot: argument j is incoming argument j (rcx/xmm0 for 0, rdx/xmm1 for 1, ...; the
    // caller's stack slot for 4+). A wrapper that shifts them (`mov rcx, rdx; mov edx, r8d; jmp [SetFileAttributesA]`: a
    // method dropping `this`) is no thunk -- taking the import's prototype by position, its own `this` became lpFileName's
    // slot and the real file-name pointer was typed `unsigned int`, truncating it at every rebuilt call (Halo Wars
    // BWin32LowLevelFileIO: CreateFileA / SetFileAttributesA / ReadFile ... equiv call-arg-*-upper)
    static const int kArgReg[4] = { RCX, RDX, R8, R9 };
    auto sameSlot = [&](const EP& a0, size_t j) {
        EP a = a0; while (a->op == Op::Low && a->a.size() == 1) a = a->a[0];
        if (a->op != Op::Var) return false;
        int li = fn.vars[(int)a->k].loc;
        if (li < 0 || li >= (int)fn.locs.size()) return false;
        const Loc& l = fn.locs[li];
        if (j < 4) return (l.kind == LocKind::Reg && l.idx == kArgReg[j]) || (l.kind == LocKind::Xmm && l.idx == (int64_t)j);
        return l.kind == LocKind::Stack && l.idx == 0x28 + 8 * (int64_t)(j - 4);
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Nop) continue;
            if (s.k != SK::Call || !s.call || !s.call->tail || s.call->importName.empty()) return "";
            for (size_t j = 0; j < s.call->args.size(); ++j) if (!liveIn(s.call->args[j]) || !sameSlot(s.call->args[j], j)) return "";
            name = s.call->importName; ++n;
        }
        if (B.t.k == TK::Ret) {   // `return call [__imp_X]()`: the tail call folded into the return -- rax, or xmm0 for a float import (cos)
            for (const EP* rv : { &B.t.retVal, &B.t.retXmm }) {
                if (!*rv) continue;
                EP v = *rv;
                while (v->op == Op::Low || v->op == Op::ZExt) v = v->a[0];
                if (v->op != Op::Call) continue;
                if (v->name.empty()) return "";
                for (size_t i = 1; i < v->a.size(); ++i) if (!liveIn(v->a[i]) || !sameSlot(v->a[i], i - 1)) return "";
                name = v->name; ++n;
                break;
            }
        }
    }
    if (n != 1) return "";
    if (name.rfind("__imp_", 0) == 0) name = name.substr(6);
    return name;
}
// memcpy & co. behind a short function of their own (Passes.h wrapName): one call, nothing else, every argument in its own place.
static void NoteMemWrapper(const Function& fn, const std::function<const Summary*(uint32_t)>& sumOf, Summary& s) {
    if (!s.thunkName.empty() || fn.params.size() != 3 || fn.sysv) return;
    static const int kArgReg[3] = { RCX, RDX, R8 };
    std::string name; int ext = 0, n = 0;
    auto take = [&](const std::string& imp, const EP* target, const EP* args, size_t na) {
        std::string nm = imp; int inner = 0;
        if (nm.empty()) {
            if (!target || !*target || (*target)->op != Op::Global) return false;
            const Summary* t = sumOf((uint32_t)(*target)->k);
            if (!t) return false;
            nm = t->thunkName.empty() ? t->wrapName : t->thunkName; inner = t->thunkName.empty() ? t->wrapExt : 0;
        }
        if (nm.rfind("__imp_", 0) == 0) nm = nm.substr(6);
        if (nm != "memcpy" && nm != "memmove" && nm != "memset" && nm != "memcmp") return false;
        if (na != 3) return false;
        for (size_t j = 0; j < 3; ++j) {
            EP a = args[j]; int w = 0;
            for (;;) {
                if (a->op == Op::Low && a->a.size() == 1 && a->size >= 4) a = a->a[0];
                else if ((a->op == Op::ZExt || a->op == Op::SExt) && a->a.size() == 1 && a->a[0]->size == 4 && j == 2) { if (!w) w = a->op == Op::ZExt ? 1 : 2; a = a->a[0]; }
                else break;
            }
            // memset's fill value is an int: how the function hands on its upper half does not matter
            if (a->op != Op::Var || fn.vars[(int)a->k].version != 0) return false;
            int li = fn.vars[(int)a->k].loc;
            if (li < 0 || li >= (int)fn.locs.size() || fn.locs[li].kind != LocKind::Reg || fn.locs[li].idx != kArgReg[j]) return false;
            if (j == 2) { if (!w && args[j]->size == 4) w = 1; ext = w ? w : inner; if (w && inner && w != inner) return false; }
        }
        name = nm; ++n; return true;
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        if (B.t.k != TK::Ret && B.t.k != TK::Jmp && B.t.k != TK::TailCall && B.t.k != TK::None) return;
        for (auto& st : B.st) {
            if (st.k == SK::Nop) continue;
            if (st.k != SK::Call || !st.call || !st.call->tail || !take(st.call->importName, &st.call->target, st.call->args.data(), st.call->args.size())) return;
        }
        if (B.t.k == TK::Ret && B.t.retVal) {
            EP v = B.t.retVal; while ((v->op == Op::Low || v->op == Op::ZExt) && v->a.size() == 1) v = v->a[0];
            if (v->op == Op::Call) { if (v->a.empty() || !take(v->name, &v->a[0], v->a.data() + 1, v->a.size() - 1)) return; }
            else if (n == 0) return;
        }
    }
    if (n == 1) { s.wrapName = name; s.wrapExt = (uint8_t)ext; }
}
static Summary FromFn(const Function& fn) {
    Summary s; s.known = true; s.params = fn.params; s.retSize = fn.retSize; s.retFloat = fn.retFloat; s.retHva = fn.retHva; s.retPair = fn.retPair;
    s.noReturn = fn.noReturn; s.retPtr = fn.retPtr; s.clobbers = fn.clobberMask; s.variadic = fn.variadic;
    s.ctorVt = fn.ctorVt; s.retVt = fn.retVt;
    std::string imp = ImportThunkTarget(fn);
    if (!imp.empty()) {
        if (const Summary* is = ImportSummary(imp)) {
            s = *is; s.clobbers = 0xFFFFFFFFu;
            // the thunk's own prototype (what its definition prints) decides which parameters callers print as pointers
            for (size_t i = 0; i < s.params.size(); ++i) s.params[i].ptr = i < fn.params.size() ? fn.params[i].ptr : 0;
        }
        else if (int ia = ImportArity(imp); ia >= 0) {
            s.params.clear();
            for (int i = 0; i < ia; ++i) { ParamInfo p; p.slot = i; p.size = 8; p.ty = Ty::Int; s.params.push_back(p); }
            s.clobbers = 0xFFFFFFFFu;
        } else if (fn.params.empty()) { s.known = false; s.clobbers = 0xFFFFFFFFu; }
        s.thunkName = imp;   // callers print the forwarded import (memset/memcpy/...) in place of the thunk's sub_ name
    }
    return s;
}
// Everything a caller's analysis reads from a summary: arity and kinds, return, noreturn, clobbers.
static bool SameSummary(const Summary& a, const Summary& b) {
    if (a.known != b.known || a.params.size() != b.params.size() || a.retSize != b.retSize || a.retFloat != b.retFloat ||
        a.variadic != b.variadic || a.noReturn != b.noReturn || a.retPtr != b.retPtr || a.retPair != b.retPair || a.clobbers != b.clobbers ||
        a.ctorVt != b.ctorVt || a.retVt != b.retVt) return false;
    for (size_t i = 0; i < a.params.size(); ++i)
        if (a.params[i].isFloat != b.params[i].isFloat || a.params[i].size != b.params[i].size || a.params[i].unread != b.params[i].unread ||
            a.params[i].ptr != b.params[i].ptr) return false;
    return true;
}

// Clobbers start empty: a recursive cycle's masks grow to the least fixpoint (registers some member
// really writes). Starting from "everything" kept r10/r11 clobbered across a self-recursive callee
// that never touches them, and its LTCG caller's reads of them after the call came out uninitialised.
static Summary Provisional() { Summary p; p.known = true; p.retSize = 8; p.clobbers = 0; return p; }

// Summaries are computed depth-first along the call graph (Tarjan's SCC algorithm on the
// on-demand recursion). A function whose callees are all settled is settled by one analysis.
// A recursive cycle (an SCC, or a self-recursive function) is only known when its root
// finishes; its members are then reset to the provisional summary and re-analysed in address
// order to a fixpoint (a member is redone when a member it calls changed). The result depends
// only on the SCC, not on which function the search entered it from, so a cold and a warm
// cache, and any decompile order, give the same summaries.
// A function the name provider calls `strlen`, `atexit`, ...: callers see the import table's pointer classes. Kept apart from
// sums_ (and the on-disk cache), which do not depend on names.
const Summary* Decompiler::libAdjust(uint32_t rva, const Summary* s) {
    if (!s || !fnName || !s->known) return s;
    auto it = libAdj_.find(rva);
    if (it != libAdj_.end()) return it->second ? it->second.get() : s;
    std::string nm = fnName(rva);
    const ImportProto* ip = nm.empty() ? nullptr : LookupImportProto(nm);
    if (!ip || ip->params.size() != s->params.size()) { libAdj_[rva] = nullptr; return s; }
    auto c = std::make_unique<Summary>(*s);
    for (size_t i = 0; i < c->params.size(); ++i) LibParamPtr(c->params[i], ip->params[i]);
    if (c->retSize == 8 && !c->retFloat) c->retPtr = ip->ret == 'p' || ip->ret == 's' || ip->ret == 'w';
    return (libAdj_[rva] = std::move(c)).get();
}

const Summary* Decompiler::summary(uint32_t rva, int depth) {
    return libAdjust(rva, summaryRaw(rva, depth));
}

const Summary* Decompiler::summaryRaw(uint32_t rva, int depth) {
    if (go) { auto g = sums_.find(rva); if (g == sums_.end()) g = sums_.emplace(rva, GoSummary(go->sig(rva))).first; return &g->second; }
    if (sysv) { auto g = sums_.find(rva); if (g == sums_.end()) g = sums_.emplace(rva, SysvSummary(sysv->sig(rva))).first; return &g->second; }
    if (dfs_.empty() && open_.empty()) syncMode();   // top level only: never under an analysis in progress
    auto it = sums_.find(rva);
    if (it != sums_.end()) {
        if (deps_) deps_->insert(rva);
        auto o = open_.find(rva);
        if (o != open_.end() && !dfs_.empty()) {   // a call back into an unfinished cycle
            Frame& f = dfs_.back();
            f.low = std::min(f.low, o->second);
            if (f.rva == rva) f.self = true;
        }
        if (volatile_.count(rva)) markVolatile();
        return &it->second;
    }
    if (depth <= 0) { markVolatile(); return nullptr; }   // depth-bounded: order dependent
    if (quickDepth_) {   // whatever depth was asked for: a first version looks at the nearest callees only, and not at endless many
        static int looked = 0;
        if ((int)dfs_.size() >= quickDepth_ || ++looked > 300) { markVolatile(); return nullptr; }
    }
    if (!im_->isExec(rva)) return nullptr;
    // only real function starts (.pdata primaries or leaf code without unwind data)
    if (im_->ownerOf(rva) != rva) return nullptr;
    if (deps_) deps_->insert(rva);
    const int idx = nextIdx_++;
    open_[rva] = idx;
    tstack_.push_back(rva);
    dfs_.push_back({ rva, idx, idx, false });
    sums_[rva] = Provisional();
    volStack_.push_back(0);
    auto* savedDeps = deps_; deps_ = nullptr;
    {
        Function fn; std::string err; Summary s;
        if (analyze(rva, fn, err, depth)) { s = FromFn(fn); NoteMemWrapper(fn, settled(), s); }
        sums_[rva] = s;
    }
    deps_ = savedDeps;
    Frame f = dfs_.back(); dfs_.pop_back();
    if (!dfs_.empty()) dfs_.back().low = std::min(dfs_.back().low, f.low);
    bool vol = volStack_.back() != 0;
    volStack_.pop_back();
    if (f.low == f.index) {   // root of an SCC: everything above it on the stack is its cycle
        std::vector<uint32_t> members;
        while (true) { uint32_t m = tstack_.back(); tstack_.pop_back(); open_.erase(m); members.push_back(m); if (m == rva) break; }
        if (members.size() > 1 || f.self) vol |= settleCycle(members, depth);
        if (vol) for (uint32_t m : members) volatile_.insert(m);
        cacheDirty_ += members.size();
    }
    if (vol) markVolatile();
    static bool trace = getenv("REVERSEME_DC_TRACE") != nullptr;
    const Summary& s = sums_[rva];
    if (trace) fprintf(stderr, "[dc] summary 0x%X depth=%d known=%d params=%zu ret=%d clob=%08X open=%d pid=%d\n", rva, depth, s.known, s.params.size(), s.retSize, s.clobbers, (int)open_.count(rva), (int)getpid());
    return &s;
}

// Fixpoint over one recursive cycle (members already closed, i.e. no longer open_).
// Returns true when something depth-bounded (order dependent) was used.
bool Decompiler::settleCycle(std::vector<uint32_t> members, int depth) {
    static bool trace = getenv("REVERSEME_DC_TRACE") != nullptr;
    std::sort(members.begin(), members.end());
    for (uint32_t m : members) sums_[m] = Provisional();
    std::map<uint32_t, std::unordered_set<uint32_t>> deps;   // member -> summaries its analysis read
    std::set<uint32_t> work(members.begin(), members.end());
    size_t budget = members.size() * 8 + 8, runs = 0;
    volStack_.push_back(0);
    while (!work.empty() && budget-- > 0) {
        uint32_t m = *work.begin(); work.erase(work.begin());
        std::unordered_set<uint32_t> d;
        auto* saved = deps_; deps_ = &d;
        Function fn; std::string err; Summary s;
        if (analyze(m, fn, err, depth)) { s = FromFn(fn); NoteMemWrapper(fn, settled(), s); }
        deps_ = saved;
        ++runs;
        deps[m] = std::move(d);
        if (SameSummary(s, sums_[m])) continue;
        sums_[m] = s;
        for (auto& [c, ds] : deps) if (ds.count(m)) work.insert(c);
    }
    bool vol = volStack_.back() != 0;
    volStack_.pop_back();
    static const bool say = getenv("REVERSEME_DEVIRT_PROGRESS") && getenv("REVERSEME_DEVIRT_PROGRESS")[0] == '3';
    if (trace || (say && runs > 200)) fprintf(stderr, "[dc] cycle of %zu settled in %zu analyses%s\n", members.size(), runs, work.empty() ? "" : " (budget hit)");
    return vol;
}

// Deep call chains recurse once per level; run the work on a thread with a 1 GiB stack.
static thread_local bool t_bigStack = false;
void OnBigStack(const std::function<void()>& f) {
    if (t_bigStack) { f(); return; }
    struct Arg { const std::function<void()>* f; } a{ &f };
    pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, (size_t)1 << 30);
    pthread_t th;
    auto body = [](void* p) -> void* { t_bigStack = true; (*static_cast<Arg*>(p)->f)(); return nullptr; };
    if (pthread_create(&th, &at, body, &a) != 0) { pthread_attr_destroy(&at); f(); return; }
    pthread_join(th, nullptr);
    pthread_attr_destroy(&at);
}

bool Decompiler::decompile(uint32_t rva, std::string& out, std::string& err, const DecompileOptions& o) {
    syncMode();
    // Readable output with no recovered/user TLS struct type: collapse the repeated gs:[58h]+index*8 TLS block
    // idiom to one shared local (RematTlsBlock). Compilable output, or a configured TLS type, keeps the
    // rematerialised whole-access form (the MSVC-TLS rebuild / typed `tls->field` rendering need it).
    SetTlsKeepBlockLocal(!o.compilable && (!typeDb || (typeDb->tlsType() < 0 && typeDb->userTls() < 0)));
    libAdj_.clear();   // the names may have changed since the last request
    bool ok = false;
    OnBigStack([&] { ok = decompileImpl(rva, out, err, o); });
    flushSummaryCache();
    return ok;
}

bool Decompiler::virtualSites(uint32_t rva, std::vector<VSite>& out, std::string& err) {
    bool ok = false; out.clear();
    OnBigStack([&] {
        Function fn; volStack_.push_back(0);
        ok = analyze(rva, fn, err, maxDepth, true);
        volStack_.pop_back();
        if (ok) out = fn.vsites;
    });
    return ok;
}

// Settle the summaries a call-graph level at a time (WarmPlan.cpp), the wide levels across forked workers: each worker settles tasks
// pulled from a shared counter, then sends back what it settled, and the next level's workers (forked after the merge) inherit it.
// The narrow levels (few tasks: not worth a fork) run here. isolate: every level runs in workers, so a function that crashes or hangs
// the analysis costs its worker, not this process; what a lost worker did not settle is left to whoever needs it next.
static bool g_warmProgress = false;
void SetWarmProgress(bool on) { g_warmProgress = on; }

// The functions below `rva` whose summaries are not settled yet: what an ordinary decompile has to do first.
size_t Decompiler::openBelow(uint32_t rva) {
    syncMode();
    if (go || sysv || sums_.count(rva)) return 0;
    if (im_->ppc()) { std::string e; ppc::GetAnalysis(im_->path, e); }   // (kept by this process, for every quick version after this)
    std::vector<std::pair<uint32_t, uint32_t>> ext; NativeAnalyze::Report rep; std::string e;
    if (!NativeAnalyze::Analyze(im_->path, rep, e)) return 0;
    for (auto& f : rep.functions) ext.push_back({ (uint32_t)f.beginRva, (uint32_t)f.endRva });
    size_t open = 0;
    const auto levels = PlanWarmLevels(*im_, { rva }, ext, nullptr);
    for (auto& level : levels) for (uint32_t r : level) open += !sums_.count(r);
    return im_->pdataAt(rva) && im_->ownerOf(rva) != rva ? std::max<size_t>(open, 1000) : open;   // (inside a function: nothing is known about what it needs)
}

void Decompiler::warmSummaries(const std::vector<uint32_t>& rvas, int jobs, bool isolate, size_t minTasks) {
#ifdef _WIN32
    (void)jobs; (void)minTasks; if (!isolate && !minTasks) warmSummaries(rvas);   // no fork: the caller's own (serial, isolated) pass does the work
#else
    static const bool say = getenv("REVERSEME_DEVIRT_PROGRESS") != nullptr;
    if (jobs <= 1 || rvas.empty() || maxDepth < 100000 || cacheFile_.empty()) { if (!isolate && !minTasks) warmSummaries(rvas); return; }
    jobs = std::min(jobs, 12);
    auto t0 = std::chrono::steady_clock::now();
    std::vector<std::pair<uint32_t, uint32_t>> ext;   // the shared function model's extents (also the functions without unwind data)
    { NativeAnalyze::Report rep; std::string e;
      if (NativeAnalyze::Analyze(im_->path, rep, e)) for (auto& f : rep.functions) ext.push_back({ (uint32_t)f.beginRva, (uint32_t)f.endRva });
      else for (auto& p : im_->pdata) if (p.root == p.begin) ext.push_back({ p.begin, p.end }); }
    std::vector<std::vector<uint32_t>> weights;
    const auto levels = PlanWarmLevels(*im_, rvas, ext, &weights);
    if (say) fprintf(stderr, "[warm] %zu level(s) planned in %.1f s\n", levels.size(), std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    if (minTasks) {   // a closure that is small is settled faster on demand than planned
        size_t open = 0;
        for (size_t l = 0; l < levels.size() && open < minTasks; ++l) for (uint32_t r : levels[l]) if (!sums_.count(r)) ++open;
        if (open < minTasks) return;
    }
    size_t settled = 0, forks = 0;
    // progress for front ends (SetWarmProgress): functions settled so far of all this plan has to settle
    size_t planTotal = 0;
    for (auto& level : levels) for (uint32_t r : level) if (!sums_.count(r)) ++planTotal;
    auto tLast = std::chrono::steady_clock::now();
    auto progress = [&](bool force) {
        if (!g_warmProgress || planTotal == 0) return;
        auto now = std::chrono::steady_clock::now();
        if (!force && now - tLast < std::chrono::milliseconds(900)) return;
        tLast = now;
        fprintf(stderr, "[warm] settled %zu/%zu\n", std::min(settled, planTotal), planTotal); fflush(stderr);
    };
    progress(true);
    // Run `tasks` in `nw` forked workers (tasks taken in order from a shared counter) and merge what they settled.
    auto runForked = [&](const std::vector<uint32_t>& tasks, int nw) -> bool {
        std::unordered_set<uint32_t> before; before.reserve(sums_.size() * 2);
        for (auto& kv : sums_) before.insert(kv.first);
        auto* next = (std::atomic<uint32_t>*)mmap(nullptr, sizeof(std::atomic<uint32_t>), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (next == MAP_FAILED) return false;
        new (next) std::atomic<uint32_t>(0);
        struct W { pid_t pid; int fd; std::vector<uint8_t> buf; };
        std::vector<W> ws; fflush(stdout); fflush(stderr);
        for (int j = 0; j < nw; ++j) {
            int p[2]; if (pipe(p) != 0) break;
            pid_t pid = fork();
            if (pid < 0) { close(p[0]); close(p[1]); break; }
            if (pid == 0) {
                close(p[0]);
                setpriority(PRIO_PROCESS, 0, 10);   // many at once: never in the way of the desktop, also when the parent runs at normal priority
                if (isolate) alarm(1800);   // a function that never finishes: this worker dies, the others go on
                OnBigStack([&] {
                    for (uint32_t i; (i = next->fetch_add(1)) < tasks.size();) { 
                        const size_t had = sums_.size(); volStack_.push_back(0); summary(tasks[i], maxDepth); volStack_.pop_back();
                        if (say && getenv("REVERSEME_DEVIRT_PROGRESS")[0] == '3' && sums_.size() > had + 200) fprintf(stderr, "[warm] 0x%X needed %zu functions the plan did not put before it\n", tasks[i], sums_.size() - had - 1);
                    }
                });
                std::vector<uint8_t> out = exportSummaries(before);
                for (size_t off = 0; off < out.size();) { ssize_t n = write(p[1], out.data() + off, out.size() - off); if (n <= 0) break; off += (size_t)n; }
                close(p[1]); _exit(0);
            }
            close(p[1]); ws.push_back({ pid, p[0], {} }); ++forks;
        }
        for (auto& w : ws) {
            uint8_t buf[65536]; ssize_t n;
            while ((n = read(w.fd, buf, sizeof buf)) > 0) w.buf.insert(w.buf.end(), buf, buf + n);
            close(w.fd); int st = 0; waitpid(w.pid, &st, 0);
            absorbSummaries(w.buf);
        }
        munmap(next, sizeof(std::atomic<uint32_t>));
        return !ws.empty();
    };
    auto runHere = [&](const std::vector<uint32_t>& tasks) {
        OnBigStack([&] { for (uint32_t r : tasks) { volStack_.push_back(0); summary(r, maxDepth); volStack_.pop_back(); } });
    };
    // what is found out once per file on first use (an Xbox program's functions: 2.5 s) is found out here: every worker would do it again
    if (planTotal && im_->ppc()) { auto tp = std::chrono::steady_clock::now(); std::string e; ppc::GetAnalysis(im_->path, e);
        if (say) fprintf(stderr, "[warm] program scan %.2f s\n", std::chrono::duration<double>(std::chrono::steady_clock::now() - tp).count()); }
    // Narrow levels (not worth a fork each) are batched in order and run together: here, or (isolate) in one worker.
    std::vector<uint32_t> narrow;
    auto flushNarrow = [&] {
        if (narrow.empty()) return;
        auto tn = std::chrono::steady_clock::now(); size_t nn = narrow.size();
        if (!isolate) runHere(narrow); else runForked(narrow, 1);
        narrow.clear();
        if (say && getenv("REVERSEME_DEVIRT_PROGRESS")[0] == '3') fprintf(stderr, "[warm] narrow batch: %zu task(s) %.2f s\n", nn, std::chrono::duration<double>(std::chrono::steady_clock::now() - tn).count());
    };
    size_t lvIdx = 0;
    for (size_t lv = 0; lv < levels.size(); ++lv) {
        const auto& level = levels[lv];
        auto tl0 = std::chrono::steady_clock::now(); struct Rep { bool say; size_t i, n; std::chrono::steady_clock::time_point t; ~Rep() { if (say) fprintf(stderr, "[warm] level %zu: %zu task(s) %.2f s\n", i, n, std::chrono::duration<double>(std::chrono::steady_clock::now() - t).count()); } } rep{ say && getenv("REVERSEME_DEVIRT_PROGRESS")[0] == '3', lvIdx++, level.size(), tl0 };
        std::vector<std::pair<uint32_t, uint32_t>> todo;   // (code bytes, rva)
        uint64_t bytes = 0;
        for (size_t i = 0; i < level.size(); ++i) if (!sums_.count(level[i])) { uint32_t w = std::max<uint32_t>(weights[lv][i], 1024); todo.push_back({ w, level[i] }); bytes += w; }
        if (todo.empty()) continue;
        settled += todo.size();
        // a fork costs about as much as 30 KB of code takes to analyse (measured: 64 tasks / 32 KB beat 320 / 256 KB by 15%): below that the level joins the batch of narrow ones
        if (todo.size() < 64 && bytes < (32u << 10)) { for (auto& t : todo) narrow.push_back(t.second); progress(false); continue; }
        flushNarrow();
        std::sort(todo.begin(), todo.end(), [](const auto& a, const auto& b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });   // heaviest first
        std::vector<uint32_t> tasks; for (auto& t : todo) tasks.push_back(t.second);
        const int nw = (int)std::min<size_t>((size_t)jobs, std::min<size_t>(tasks.size(), tasks.size() / 64 + 1 + (size_t)(bytes >> 18)));
        if (!runForked(tasks, nw) && !isolate) runHere(tasks);   // could not fork: settle them here
        progress(false);
    }
    flushNarrow();
    progress(true);
    if (say) fprintf(stderr, "[warm] %zu task(s), %zu worker(s) forked, %.1f s\n", settled, forks, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    if (say) { size_t miss = 0; for (uint32_t r : rvas) if (!sums_.count(r)) ++miss; fprintf(stderr, "[warm] %zu of %zu requested function(s) still unsettled\n", miss, rvas.size()); }
    if (!isolate) warmSummaries(rvas);   // whatever the plan missed (calls it did not see, functions without unwind data): on demand, as before
    else flushSummaryCache();
#endif
}

void Decompiler::warmSummaries(const std::vector<uint32_t>& rvas) {
    static const bool say = getenv("REVERSEME_DEVIRT_PROGRESS") != nullptr;
    auto t0 = std::chrono::steady_clock::now();
    OnBigStack([&] {
        size_t i = 0;
        for (uint32_t r : rvas) {
            if (say && getenv("REVERSEME_DEVIRT_PROGRESS")[0] == '2') fprintf(stderr, "[devirt] warm fn 0x%X\n", r);
            volStack_.push_back(0); summary(r, maxDepth); volStack_.pop_back();
            if (say && ++i % 5000 == 0) fprintf(stderr, "[devirt] warm %zu/%zu  %.0f s  (%zu summaries)\n", i, rvas.size(),
                                                std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(), sums_.size());
        }
    });
    flushSummaryCache();
    if (say) fprintf(stderr, "[devirt] warm done in %.0f s\n", std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
}

void PruneUnreachable(Function& fn);

// Specialize only the display copy, after caching the ordinary signature.
static bool Specialize(Function& fn, const std::string& spec, std::string& err) {
    std::map<int, uint64_t> values;
    const char *p = spec.data(), *end = p + spec.size();
    err = "expected a1=42,a2=0xff (distinct integer parameters, unsigned values within width)";
    while (p < end) {
        if (*p++ != 'a') return false;
        unsigned n = 0;
        auto arg = std::from_chars(p, end, n);
        if (arg.ec != std::errc{} || !n || n > fn.params.size() || arg.ptr == end || *arg.ptr != '=') return false;
        p = arg.ptr + 1;
        const auto& param = fn.params[n - 1];
        if (param.isFloat || param.var < 0 || !param.size || param.size > 8) return false;
        bool hex = end - p >= 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X');
        uint64_t value;
        auto v = std::from_chars(p + (hex ? 2 : 0), end, value, hex ? 16 : 10);
        if (v.ec != std::errc{} || value > MaskOf(param.size) || !values.emplace(param.var, value).second) return false;
        p = v.ptr;
        if (p != end && (*p++ != ',' || p == end)) return false;
    }
    err.clear();
    auto rewrite = [&](EP& e) {
        e = Subst(e, [&](const EP& x) -> EP {
            if (x->op != Op::Var) return nullptr;
            auto it = values.find((int)x->k);
            return it == values.end() ? nullptr : Cst(it->second, x->size);
        });
    };
    std::map<int, int> phiInputs;
    for (auto& b : fn.b) if (!b.dead) {
        for (auto& s : b.st) {
            ForEachExpr(s, rewrite);
            if (s.k == SK::Phi) for (int& id : s.phi) if (values.count(id)) {
                if (!phiInputs.count(id)) {
                    auto vi = fn.vars[id];
                    phiInputs[id] = fn.newVar(vi.loc, (int)fn.vars.size(), vi.size);
                }
                id = phiInputs.at(id);
            }
        }
        ForEachExpr(b.t, rewrite);
    }
    auto& entry = fn.b[fn.entry].st;
    for (auto [id, dst] : phiInputs) {
        Stmt c; c.k = SK::Assign; c.dst = dst; c.val = Cst(values.at(id), fn.vars[dst].size);
        entry.insert(std::find_if(entry.begin(), entry.end(), [](const Stmt& s){ return s.k != SK::Phi; }), c);
    }
    for (;;) {
        Optimize(fn);
        bool changed = false;
        for (int i = 0; i < (int)fn.b.size(); ++i) {
            auto& b = fn.b[i];
            if (b.dead) continue;
            uint64_t v;
            int take = -1;
            if (b.t.k == TK::Br && IsConst(b.t.cond, &v)) take = v ? 0 : 1;
            if (b.t.k == TK::Switch && IsConst(b.t.idx, &v)) {
                take = b.t.defaultSucc;
                for (auto& c : b.t.cases) for (auto k : c.first)
                    if (((uint64_t)k & MaskOf(b.t.idx->size)) == v) take = c.second;
            }
            if (take < 0 || take >= (int)b.succ.size()) continue;
            int keep = b.succ[take];
            for (int other : b.succ) if (other != keep) {
                auto& dest = fn.b[other];
                for (int k = (int)dest.pred.size() - 1; k >= 0; --k) if (dest.pred[k] == i) {
                    dest.pred.erase(dest.pred.begin() + k);
                    for (auto& s : dest.st) if (s.k == SK::Phi && k < (int)s.phi.size())
                        s.phi.erase(s.phi.begin() + k);
                }
            }
            b.succ = {keep};
            b.t.k = TK::Jmp; b.t.cond.reset(); b.t.idx.reset(); b.t.cases.clear(); b.t.defaultSucc = -1;
            changed = true;
        }
        if (!changed) break;
        PruneUnreachable(fn);
    }
    return true;
}

bool Decompiler::decompileImpl(uint32_t rva, std::string& out, std::string& err, const DecompileOptions& o) {
    Function fn;
    const Inspection* inspect = o.inspect;
    // Legacy --ir also works on PPC. Only intermediate stages and specialization need x64.
    if (inspect && im_->be && (inspect->stage != "final" || !inspect->assumptions.empty() || !inspect->workflow.empty())) {
        err = "inspection requires x64"; return false;
    }
    if (inspect && !inspect->stage.empty() && (!ValidStage(inspect->stage) ||
        (inspect->stage != "final" && !inspect->assumptions.empty()))) {
        err = "invalid IR stage or assumptions before final analysis"; return false;
    }
    if (inspect) for (const auto& a : inspect->workflow)
        if (!ValidStage(a.stage) || !a.visit) { err = "invalid analysis activity"; return false; }
    static const int setDepth = getenv("REVERSEME_DC_DEPTH") ? atoi(getenv("REVERSEME_DC_DEPTH")) : 0;
    const int envDepth = quickDepth_ ? quickDepth_ : setDepth;
    volStack_.push_back(0);
    // settle the function's own summary (and its cycle) first, so the text agrees with what callers see
    // (always the clean, cookie-removed summary -- so the cache stays coherent for other callers)
    if (envDepth <= 0) summary(rva, maxDepth);
    showCookie_ = o.showCookie;                 // only the top function below keeps /GS; callees stay clean
    bool ok = analyze(rva, fn, err, envDepth > 0 ? envDepth : maxDepth, true, inspect, &out, o.lineMap);
    showCookie_ = false;
    bool vol = volStack_.back() != 0;
    volStack_.pop_back();
    if (!ok) return false;
    // keep the cache coherent with what we print
    if (!sums_.count(fn.rva)) {
        Summary s = FromFn(fn); NoteMemWrapper(fn, settled(), s);
        sums_[fn.rva] = s;
        if (vol || envDepth > 0) volatile_.insert(fn.rva);
        if (envDepth <= 0) ++cacheDirty_;
    }
    if (inspect && !inspect->stage.empty() && inspect->stage != "final") return true;
    if (inspect && !inspect->assumptions.empty() && !Specialize(fn, inspect->assumptions, err)) return false;
    if (o.ir || (inspect && !inspect->stage.empty())) { out = FormatIr(fn, o.lineMap); return true; }
    // a function the name provider calls `strlen`, `atexit`, ...: its own prototype is the import table's too (its callers get
    // the same from summary(); the cached summary does not depend on names)
    if (fnName) {
        std::string nm = fnName(rva);
        const ImportProto* ip = nm.empty() ? nullptr : LookupImportProto(nm);
        if (ip && ip->params.size() == fn.params.size()) {
            for (size_t i = 0; i < fn.params.size(); ++i) LibParamPtr(fn.params[i], ip->params[i]);
            if (fn.retSize == 8 && !fn.retFloat) fn.retPtr = ip->ret == 'p' || ip->ret == 's' || ip->ret == 'w';
        }
    }
    out = EmitC(*this, fn, o);
    if (out.empty() && !fn.tries.empty()) {   // the text would not say what its exception tables say: without its try blocks
        std::string why = fn.tryWhy;
        withoutTries_.insert(rva);
        fn = Function();
        if (!analyze(rva, fn, err, envDepth > 0 ? envDepth : maxDepth, true, inspect, &out, o.lineMap)) return false;
        fn.tryWhy = why;
        out = EmitC(*this, fn, o);
    }
    prof::Flush();
    if (IsChkstk(image(), rva)) {   // the stack probe: its input is rax, which no C prototype can say
        char va[32];
        snprintf(va, sizeof va, "0x%llX", (unsigned long long)(image().base + rva));
        size_t b = out.find('{');
        std::string proto = b == std::string::npos ? std::string() : out.substr(0, b);
        while (!proto.empty() && isspace((unsigned char)proto.back())) proto.pop_back();
        out = std::string("/* ") + va + " -- stack probe, not a C function. " + kChkstkWhy + ".\n"
              "   Callers run `mov eax, N; call __chkstk; sub rsp, rax` (frames over a page, every frame under /Gs0):\n"
              "   it touches each 4 KiB page from rsp down to rsp - rax. dc drops the call (no effect in C); emit\n"
              "   leaves the function out. */\n" + (proto.empty() ? out : proto + ";\n");
    }
    return true;
}

bool Decompiler::verify(uint32_t rva, VerifyReport& rep, std::string& err) {
    bool ok = false;
    OnBigStack([&] { ok = verifyImpl(rva, rep, err); });
    return ok;
}

bool Decompiler::verifyImpl(uint32_t rva, VerifyReport& rep, std::string& err) {
    Function fn;
    LiftEnv env; env.im = im_.get();
    env.noReturn = [&](uint32_t t) { const Summary* s = summary(t, maxDepth); return s && s->noReturn; };
    if (!Lift(env, rva, fn, err)) return false;
    csh cs;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) { err = "capstone"; return false; }
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    char b[160];
    for (size_t i = 0; i < fn.b.size(); ++i) {
        const Block& B = fn.b[i];
        if (B.dead || B.end <= B.start) continue;
        rep.blocks++;
        ranges.push_back({ B.start, B.end });
        uint64_t va = B.start;
        while (va < B.end) {
            uint32_t r = im_->vaToRva(va);
            cs_insn* ci = nullptr;
            size_t n = im_->valid(r, 1) ? cs_disasm(cs, im_->ptr(r), std::min<size_t>(16, im_->img.size() - r), va, 1, &ci) : 0;
            if (n != 1) { snprintf(b, sizeof b, "B%zu: undecodable at 0x%llX", i, (unsigned long long)va); rep.problems.push_back(b); break; }
            va += ci->size; rep.insns++; rep.bytes += ci->size;
            cs_free(ci, n);
        }
        if (va != B.end) { snprintf(b, sizeof b, "B%zu: instructions overrun the block end 0x%llX", i, (unsigned long long)B.end); rep.problems.push_back(b); }
        for (auto& s : B.st) if (s.k == SK::Asm && !s.val) rep.unsupported++;
    }
    cs_close(&cs);
    std::sort(ranges.begin(), ranges.end());
    for (size_t i = 1; i < ranges.size(); ++i)
        if (ranges[i].first < ranges[i - 1].second) {
            snprintf(b, sizeof b, "blocks overlap at 0x%llX", (unsigned long long)ranges[i].first); rep.problems.push_back(b); }
    rep.lifted = fn.ninsns;
    if (rep.insns != fn.ninsns) { snprintf(b, sizeof b, "tiling: %zu insns in blocks vs %zu lifted", rep.insns, fn.ninsns); rep.problems.push_back(b); }
    if (fn.ndecoded != fn.ninsns) { snprintf(b, sizeof b, "%zu decoded instructions not in any live block", fn.ndecoded - std::min(fn.ndecoded, fn.ninsns)); rep.problems.push_back(b); }
    for (auto& w : fn.warnings) rep.problems.push_back("warning: " + w);
    return true;
}

Decompiler* ForPath(const std::string& path, std::string& err) {
    static std::mutex mu;
    static std::map<std::string, std::unique_ptr<Decompiler>> cache;
    std::lock_guard<std::mutex> lk(mu);
    auto it = cache.find(path);
    if (it != cache.end()) return it->second.get();
    auto im = LoadImageCached(path, err);
    if (!im) return nullptr;
    {   // the shared function model's chunks (every verb sees the same functions)
        static std::set<const Image*> done;
        std::vector<NativeAnalyze::ChunkEntry> ch; std::string e2;
        if (done.insert(im.get()).second && NativeAnalyze::FunctionChunks(path, ch, e2)) {
            std::vector<std::array<uint32_t, 3>> v;
            for (auto& c : ch) v.push_back({ c.beginRva, c.endRva, c.ownerRva });
            const_cast<Image&>(*im).addChunks(v);
        }
    }
    auto d = std::make_unique<Decompiler>(im);
    Decompiler* p = d.get();
    cache[path] = std::move(d);
    return p;
}

} // namespace dc
