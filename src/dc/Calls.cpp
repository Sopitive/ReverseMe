// dc/Calls.cpp — MS x64 calling convention: call arity, argument expressions,
// return values, and the function's own signature.
//
// Positional slots: slot i < 4 is rcx/rdx/r8/r9 or xmm0..3; slot i >= 4 lives at
// [rsp_at_call + 0x20 + 8*(i-4)] (above the 32-byte shadow space). Volatile
// registers (rax rcx rdx r8-r11, xmm0-5, flags) are clobbered by every call;
// the lifter already records those as call definitions.
#include "dc/Passes.h"
#include "dc/Lift.h"
#include "dc/RetUse.h"
#include <algorithm>
#include <functional>
#include <mutex>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace dc {

int ImportArity(const std::string& n) {
    static const std::unordered_map<std::string, int> t = {
        { "memset", 3 }, { "memcpy", 3 }, { "memmove", 3 }, { "memcmp", 3 }, { "strlen", 1 }, { "wcslen", 1 },
        { "strcmp", 2 }, { "_stricmp", 2 }, { "strncmp", 3 }, { "_strnicmp", 3 }, { "strcpy", 2 }, { "strncpy", 3 },
        { "strcat", 2 }, { "strchr", 2 }, { "strrchr", 2 }, { "strstr", 2 }, { "strcpy_s", 3 }, { "strcat_s", 3 },
        { "strncpy_s", 4 }, { "wcscpy_s", 3 },
        { "wcschr", 2 }, { "wcsrchr", 2 }, { "wcsstr", 2 }, { "wcscpy", 2 }, { "wcsncpy", 3 }, { "wcscat", 2 },
        { "wcscmp", 2 }, { "wcsncmp", 3 }, { "_wcsicmp", 2 }, { "_wcsnicmp", 3 }, { "malloc", 1 }, { "free", 1 }, { "calloc", 2 }, { "realloc", 2 },
        { "_aligned_malloc", 2 }, { "_aligned_free", 1 }, { "atexit", 1 }, { "atoi", 1 }, { "atof", 1 }, { "strtol", 3 },
        { "strtoul", 3 }, { "tolower", 1 }, { "toupper", 1 }, { "abs", 1 }, { "fabs", 1 }, { "sqrt", 1 }, { "sin", 1 },
        { "cos", 1 }, { "tan", 1 }, { "atan2", 2 }, { "atan2f", 2 }, { "pow", 2 }, { "powf", 2 }, { "fmod", 2 }, { "fmodf", 2 },
        { "floor", 1 }, { "ceil", 1 }, { "floorf", 1 }, { "ceilf", 1 }, { "exp", 1 }, { "log", 1 }, { "acos", 1 }, { "asin", 1 },
        { "acosf", 1 }, { "asinf", 1 }, { "sinf", 1 }, { "cosf", 1 }, { "sqrtf", 1 }, { "expf", 1 }, { "logf", 1 }, { "log10", 1 },
        { "EnterCriticalSection", 1 }, { "LeaveCriticalSection", 1 }, { "InitializeCriticalSection", 1 },
        { "DeleteCriticalSection", 1 }, { "InitializeCriticalSectionAndSpinCount", 2 }, { "TryEnterCriticalSection", 1 },
        { "Sleep", 1 }, { "SleepEx", 2 }, { "GetTickCount", 0 }, { "GetTickCount64", 0 }, { "QueryPerformanceCounter", 1 },
        { "QueryPerformanceFrequency", 1 }, { "GetLastError", 0 }, { "SetLastError", 1 }, { "CloseHandle", 1 },
        { "SetEvent", 1 }, { "ResetEvent", 1 }, { "WaitForSingleObject", 2 }, { "WaitForMultipleObjects", 4 },
        { "GetCurrentThreadId", 0 }, { "GetCurrentProcessId", 0 }, { "GetCurrentThread", 0 }, { "GetCurrentProcess", 0 },
        { "TlsGetValue", 1 }, { "TlsSetValue", 2 }, { "TlsAlloc", 0 }, { "TlsFree", 1 }, { "OutputDebugStringA", 1 },
        { "OutputDebugStringW", 1 }, { "IsDebuggerPresent", 0 }, { "DebugBreak", 0 }, { "ReleaseSemaphore", 3 },
        { "CreateEventA", 4 }, { "CreateEventW", 4 }, { "CreateThread", 6 }, { "CreateFileA", 7 }, { "CreateFileW", 7 },
        { "ReadFile", 5 }, { "WriteFile", 5 }, { "SetFilePointer", 4 }, { "SetFilePointerEx", 4 }, { "GetFileSize", 2 },
        { "GetFileSizeEx", 2 }, { "VirtualAlloc", 4 }, { "VirtualFree", 3 }, { "VirtualProtect", 4 }, { "HeapAlloc", 3 },
        { "HeapFree", 3 }, { "GetProcessHeap", 0 }, { "GetModuleHandleA", 1 }, { "GetModuleHandleW", 1 },
        { "GetProcAddress", 2 }, { "LoadLibraryA", 1 }, { "LoadLibraryW", 1 }, { "FreeLibrary", 1 },
        { "InterlockedIncrement", 1 }, { "InterlockedDecrement", 1 }, { "SwitchToThread", 0 }, { "_purecall", 0 },
        { "_CxxThrowException", 2 }, { "__std_terminate", 0 }, { "_invalid_parameter_noinfo_noreturn", 0 },
        { "_invalid_parameter_noinfo", 0 }, { "terminate", 0 }, { "abort", 0 }, { "exit", 1 }, { "_errno", 0 },
        { "GetSystemTimeAsFileTime", 1 }, { "GetLocalTime", 1 }, { "GetSystemTime", 1 }, { "RaiseException", 4 },
        { "MultiByteToWideChar", 6 }, { "WideCharToMultiByte", 8 }, { "lstrlenA", 1 }, { "lstrlenW", 1 },
        { "SetThreadPriority", 2 }, { "ResumeThread", 1 }, { "SuspendThread", 1 }, { "TerminateThread", 2 },
        { "CreateSemaphoreA", 4 }, { "CreateSemaphoreW", 4 }, { "CreateMutexA", 3 }, { "CreateMutexW", 3 }, { "ReleaseMutex", 1 },
    };
    auto it = t.find(n);
    if (it != t.end()) return it->second;
    const ImportProto* ip = LookupImportProto(n);   // ImportProtos.cpp: a variadic function's arity is the call's own
    return ip && !ip->variadic ? (int)ip->params.size() : -1;
}

// CRT math imports take and return floats in xmm registers. Without this an
// import (or the `jmp [IAT]` thunk to it) reads as `int sqrtf(int)`: the caller
// passes rcx and the xmm0 result is never assigned.
const Summary* ImportSummary(const std::string& n) {
    static const std::unordered_map<std::string, Summary> t = [] {
        std::unordered_map<std::string, Summary> m;
        auto add = [&](const char* name, int np, uint8_t w) {
            Summary s; s.known = true; s.retSize = w; s.retFloat = true;
            s.clobbers = 0xFFFFFFFFu;
            for (int i = 0; i < np; ++i) { ParamInfo p; p.slot = i; p.isFloat = true; p.size = w; p.ty = Ty::Float; s.params.push_back(p); }
            m[name] = s;
        };
        for (const char* f : { "sqrtf", "sinf", "cosf", "tanf", "asinf", "acosf", "atanf", "expf", "logf", "log10f", "floorf", "ceilf", "fabsf", "roundf", "truncf", "sinhf", "coshf", "tanhf" }) add(f, 1, 4);
        for (const char* f : { "atan2f", "powf", "fmodf", "fminf", "fmaxf", "hypotf" }) add(f, 2, 4);
        for (const char* f : { "sqrt", "sin", "cos", "tan", "asin", "acos", "atan", "exp", "log", "log10", "floor", "ceil", "fabs", "round", "trunc", "sinh", "cosh", "tanh" }) add(f, 1, 8);
        for (const char* f : { "atan2", "pow", "fmod", "fmin", "fmax", "hypot" }) add(f, 2, 8);
        // mixed float / integer libm signatures: ldexp(double, int), frexp(double, int *), modf(double, double *)
        auto mixed = [&](const char* name, uint8_t w, std::initializer_list<int> intSizes) {
            Summary s; s.known = true; s.retSize = w; s.retFloat = true; s.clobbers = 0xFFFFFFFFu;
            ParamInfo f; f.slot = 0; f.isFloat = true; f.size = w; f.ty = Ty::Float; s.params.push_back(f);
            int k = 1;
            for (int sz : intSizes) { ParamInfo p; p.slot = k++; p.size = (uint8_t)sz; p.ty = Ty::Int; s.params.push_back(p); }
            m[name] = s;
        };
        mixed("ldexp", 8, { 4 }); mixed("ldexpf", 4, { 4 }); mixed("frexp", 8, { 8 }); mixed("frexpf", 4, { 8 });
        mixed("modf", 8, { 8 }); mixed("modff", 4, { 8 }); mixed("_hypot", 8, {}); mixed("_copysign", 8, {});
        { Summary s = m["_hypot"]; ParamInfo p; p.slot = 1; p.isFloat = true; p.size = 8; p.ty = Ty::Float; s.params.push_back(p);
          m["_hypot"] = s; m["_copysign"] = s; m["copysign"] = s; m["_chgsign"] = m["sqrt"]; }
        // int setjmp(jmp_buf, frame): the import thunk must pass both on
        for (const char* f : { "__intrinsic_setjmp", "_setjmp", "setjmp", "_setjmpex", "__intrinsic_setjmpex" }) {
            Summary s; s.known = true; s.retSize = 4; s.clobbers = 0xFFFFFFFFu;
            for (int i = 0; i < 2; ++i) { ParamInfo p; p.slot = i; p.size = 8; p.ty = Ty::Int; s.params.push_back(p); }
            m[f] = s;
        }
        // void CRT functions: a tail call to them returns nothing (`return free(p);` is not C)
        for (const char* f : { "free", "_aligned_free" }) {
            Summary s; s.known = true; s.retSize = 0; s.clobbers = 0xFFFFFFFFu;
            ParamInfo p; p.slot = 0; p.size = 8; s.params.push_back(p);
            m[f] = s;
        }
        return m;
    }();
    auto it = t.find(n);
    if (it != t.end()) return &it->second;
    // everything else the prototype table knows (ImportProtos.cpp): kept in a node-stable map, built on demand
    static std::mutex mu; static std::unordered_map<std::string, Summary> extra;
    const ImportProto* ip = LookupImportProto(n);
    if (!ip) return nullptr;
    std::lock_guard<std::mutex> lk(mu);
    auto j = extra.find(n);
    if (j == extra.end()) j = extra.emplace(n, ImportProtoSummary(*ip)).first;
    return &j->second;
}

namespace {
struct DefSite { int b = -1, i = -1; };
// (ValueSize through phis, below)
uint8_t PhiValueSize(const Function& fn, const std::vector<DefSite>& defs, const EP& e, std::vector<char>& seen);
std::vector<DefSite> DefSites(const Function& fn) {
    std::vector<DefSite> w(fn.vars.size());
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        if (fn.b[b].dead) continue;
        for (int i = 0; i < (int)fn.b[b].st.size(); ++i) for (int d : StmtDefs(fn.b[b].st[i])) w[d] = { b, i };
    }
    return w;
}
} // namespace

// `slot = rbx/rsi/.../xmm6..15` holding the register's incoming value (a prologue save).
static bool IsCalleeSavedSpill(const Function& fn, const Stmt& s) {
    if (s.k != SK::Assign || !s.val) return false;
    EP v = s.val;
    while (v->op == Op::Low || v->op == Op::ZExt) v = v->a[0];
    if (v->op != Op::Var || fn.vars[(int)v->k].version != 0) return false;
    const Loc& l = fn.locs[fn.vars[(int)v->k].loc];
    return (l.kind == LocKind::Reg && (l.idx == RBX || l.idx == RBP || l.idx == RSI || l.idx == RDI || l.idx >= R12)) ||
           (l.kind == LocKind::Xmm && l.idx >= 6 && l.idx < 16);
}

// A store at (db, di) reaches the call in block b with no call in between: b's single-predecessor chain leads up to db,
// none of the blocks on the way calls, and nothing after the store in db does.
static bool IsUnwindHelpStore(const Stmt& st) {
    uint64_t c;
    // (a store, or -- the slot promoted to a frame variable -- its assignment)
    return (st.k == SK::Store || st.k == SK::Assign) && st.val && st.val->size == 8 && IsConst(st.val, &c) && c == 0xFFFFFFFFFFFFFFFEull;
}
static bool StoreReachesCall(const Function& fn, int db, int di, int b) {
    for (size_t j = di + 1; j < fn.b[db].st.size(); ++j) if (fn.b[db].st[j].k == SK::Call) return false;
    int cur = b;
    for (int hop = 0; hop < 8; ++hop) {
        if (fn.b[cur].pred.size() != 1) return false;
        int p = fn.b[cur].pred[0];
        if (p == db) return true;
        if (p == cur) return false;
        for (auto& st : fn.b[p].st) if (st.k == SK::Call) return false;
        cur = p;
    }
    return false;
}

void ClassifyCallArgs(Function& fn) {
    std::unordered_set<int> clobber;
    for (auto& B : fn.b) for (auto& s : B.st) if (s.k == SK::Call) for (int d : s.defs) clobber.insert(d);
    auto defs = DefSites(fn);
    // value kind through phis: 2 if some path sets it here (and none reaches the call with it stale), 1 if every path is
    // the live-in, else 0
    // A phi with a stale input is stale: an argument is set on every path to its call. webrtc CreatePeerConnection staged
    // `mov r8, [r15+10h]` for a constructor on one path only (the other came from operator new, which clobbers r8), and the
    // deleter vcall after the merge (`mov edx, 1; call [rax]`) was guessed 3-ary with that r8.
    // (A value kept in a volatile register across a call is NOT stale by itself: LTCG gives in-module callees custom
    // conventions, and MSVC relies on one preserving r9 -- haloreach 0x180065CE0 `mov r9d, ecx; call sub_180058EEC;
    // movzx ecx, r9w` -- so the callee's clobber summary, which defines the call's clobbers here, decides.)
    std::vector<signed char> memo(fn.vars.size(), -1);
    std::function<int(int)> kind = [&](int v) -> int {
        if (memo[v] >= 0) return memo[v];
        if (memo[v] == -2) return 3;   // in progress (a loop-carried phi input): neutral
        memo[v] = -2;
        int r;
        if (fn.vars[v].version == 0) r = 1;
        else if (clobber.count(v)) r = 0;
        else {
            DefSite d = defs[v];
            const Stmt* s = d.b >= 0 ? &fn.b[d.b].st[d.i] : nullptr;
            if (s && s->k == SK::Phi) {
                bool any2 = false, all1 = true, any0 = false;
                for (int a : s->phi) {
                    if (a == v) continue;
                    int k = kind(a);
                    if (k == 3) { all1 = false; continue; }   // (a loop-carried input: no evidence either way, as before)
                    any2 |= k == 2; all1 &= k == 1; any0 |= k == 0;
                }
                // (readable output only: compilable output keeps the wider guess -- an argument the callee ignores costs
                //  nothing on x64, a missing one is a crash, and the stricter rule is not verified against the rebuilds yet)
                if (VoidUnreadReturns()) any0 = false;
                r = any0 ? 0 : any2 ? 2 : all1 ? 1 : 0;
            } else r = 2;
        }
        memo[v] = (signed char)r;
        return r;
    };
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        auto& B = fn.b[b];
        if (B.dead) continue;
        int lastCall = -1;
        for (int i = 0; i < (int)B.st.size(); ++i) {
            auto& s = B.st[i];
            if (s.k != SK::Call || !s.call) continue;
            auto& ci = *s.call;
            ci.candFresh.assign(ci.candArgs.size(), 0);
            for (size_t k = 0; k < ci.candArgs.size(); ++k) {
                const EP& e = ci.candArgs[k];
                char f = 2;
                if (e->op == Op::Var) {
                    int v = (int)e->k;
                    if (k < 8) {
                        f = (char)kind(v);
                        if (f == 3) f = 0;
                    }
                    else if (fn.vars[v].version == 0 || clobber.count(v)) f = 0;
                    else {   // stack slot: must be written after the previous call in this block
                        DefSite d = defs[v];
                        f = (d.b == b && d.i > lastCall && d.i < i) ? 2 : 0;
                        // ...or above it, in a block that alone leads here with no call on the way: MSVC hoists the store
                        // two calls share (`mov [rsp+20h], rdi; test rax, rax; je` then TIFFErrorExt(.., fmt, x, method) on
                        // both sides) -- missed, the variadic call lost its fifth argument and TIFFNoDecode its parameter
                        // (never MSVC's C++ EH unwind-help store `mov qword [rsp+20h], -2` in the prologue: it sits in the fifth
                        //  argument's slot, and counted it made sprintf-like calls 5-ary -- r9 an argument, a4 a parameter of
                        //  assert_handle_slim_constant and of everything that forwards to it)
                        if (!f && d.b >= 0 && d.b != b && lastCall < 0 && StoreReachesCall(fn, d.b, d.i, b) && !IsUnwindHelpStore(fn.b[d.b].st[d.i])) f = 2;
                        // ... and not be a callee-saved register spill (`movaps [rsp+20h], xmm7`
                        // in the prologue reuses an outgoing-argument slot)
                        if (f && IsCalleeSavedSpill(fn, fn.b[d.b].st[d.i])) f = 0;
                    }
                } else if (e->op == Op::Load) {
                    f = 0;
                    // An outgoing stack slot left in memory (not promoted to a variable): stored to in this block after
                    // the previous call, it is an argument all the same -- `mov [rsp+20h], rax` (".bin") before
                    // sprintf(buf, "%s_x%d%s", ...) was dropped, and the last %s read a stale register (Forge load
                    // crashed in ucrtbase). The argument is the value stored there.
                    if (k >= 8 && e->a[0]->op == Op::StackAddr) {
                        // (searched up the same single-predecessor chain as above when this block has no call before it)
                        int cb = b, from = i - 1, stop = lastCall;
                        for (int hop = 0; hop < 8 && f == 0; ++hop) {
                        bool hitCall = false;
                        for (int j = from; j > stop; --j) {
                            const Stmt& st = fn.b[cb].st[j];
                            if (st.k == SK::Call) { hitCall = true; break; }
                            if (st.k == SK::Store && st.addr && st.addr->op == Op::StackAddr && st.addr->k == e->a[0]->k && st.val &&
                                (st.size == 8 || st.size == 4 || st.size == 2 || st.size == 1) && (cb == b || !IsUnwindHelpStore(st))) {
                                // a narrower store (`mov dword [rsp+20h], r8d` for a %c) is the argument's own part
                                f = 2; ci.candArgs[k] = st.size == 8 ? st.val : Mk(Op::ZExt, 8, { st.val->size == st.size ? st.val : Mk(Op::Low, st.size, { st.val }) }); break;
                            }
                        }
                        if (f || hitCall || stop >= 0 || fn.b[cb].pred.size() != 1) break;
                        int pb = fn.b[cb].pred[0];
                        if (pb == cb || fn.b[pb].succ.empty()) break;
                        cb = pb; from = (int)fn.b[cb].st.size() - 1; stop = -1;
                        }
                    }
                }
                ci.candFresh[k] = f;
            }
            lastCall = i;
        }
    }
}

// `mov rdx, [__guard_dispatch_icall_fptr]; call rdx`: the indirect target is the CFG dispatch stub (`jmp rax`),
// so the function called is the one in rax (the 4th argument of the `eh vector constructor iterator`).
static bool IsGuardTarget(const Function& fn, const std::vector<DefSite>& defs, EP t) {
    const Image* im = SimplifyImage();
    if (!im) return false;
    for (int hop = 0; hop < 8 && t; ++hop) {
        if (t->op == Op::Global) return IsGuardDispatch(*im, (uint32_t)t->k);
        if (t->op == Op::Load && t->size == 8 && t->a[0]->op == Op::Global) return IsGuardDispatchSlot(*im, (uint32_t)t->a[0]->k);
        if (t->op == Op::Const) { uint32_t r = im->vaToRva(t->k); return r != 0xFFFFFFFFu && IsGuardDispatch(*im, r); }
        if (t->op != Op::Var) return false;
        DefSite d = defs[(int)t->k];
        if (d.b < 0) return false;
        const Stmt& s = fn.b[d.b].st[d.i];
        if (s.k != SK::Assign || s.dst != (int)t->k) return false;
        t = s.val;
    }
    return false;
}


namespace {
// An indirect call whose target is loaded from a STATIC function-pointer table (`movzx eax, [rcx]; imul rdx, rax, 58h;
// lea r9, [tbl]; mov r9, [rdx+r9+38h]; call r9`): every entry of the table is a function with a summary. When they agree
// on each argument slot's register class, that is the call's prototype. Without it the slots were guessed from what was
// written before the call: sub_180219584 forwards its own rcx (the object) and loads xmm3 (a float), but xmm0 had just
// been loaded to stage a stack argument and r9 held the target, so the guess passed (float, .., target) and the callee
// sub_18021878C dereferenced a float as its object (rebuilt Forge crashed spawning a weapon).
// Addresses: through copies and phis, each a Load of `table + idx*stride + k` with table a constant image address.
bool TableSummary(const Function& fn, const std::vector<DefSite>& defs, const EP& target, const SummaryFn& sum, Summary& out, bool& writable) {
    writable = false;
    const Image* im = SimplifyImage();
    if (!im || !sum) return false;
    std::vector<EP> loads; std::set<int> seen;
    std::function<bool(EP, int)> collect = [&](EP x, int depth) -> bool {
        if (depth > 8) return false;
        if (x->op == Op::Load) { loads.push_back(x); return true; }
        if (x->op != Op::Var) return false;
        int v = (int)x->k;
        if (!seen.insert(v).second) return true;
        DefSite d = defs[v];
        if (d.b < 0) return false;
        const Stmt& ds = fn.b[d.b].st[d.i];
        if (ds.dst != v) return false;
        if (ds.k == SK::Phi) { for (int a : ds.phi) if (a >= 0 && !collect(Mk(Op::Var, 8, {}, (uint64_t)a), depth + 1)) return false; return true; }
        if (ds.k == SK::Assign && ds.val) return collect(ds.val, depth + 1);
        return false;
    };
    if (!collect(target, 0) || loads.empty() || loads.size() > 4) return false;
    auto resolve = [&](EP x) {   // copies before propagation
        for (int hop = 0; hop < 6 && x->op == Op::Var; ++hop) {
            DefSite d = defs[(int)x->k];
            if (d.b < 0) break;
            const Stmt& ds = fn.b[d.b].st[d.i];
            if (ds.k != SK::Assign || ds.dst != (int)x->k || !ds.val) break;
            x = ds.val;
        }
        return x;
    };
    std::vector<uint32_t> ents;
    for (auto& L : loads) {
        if (L->size != 8) return false;
        uint64_t cst = 0; uint32_t tbl = 0; int ntbl = 0; uint64_t stride = 0; int nidx = 0;
        std::function<bool(EP)> terms = [&](EP x) -> bool {
            x = resolve(x);
            if (x->op == Op::Add) return terms(x->a[0]) && terms(x->a[1]);
            if (x->op == Op::Const) { cst += x->k; return true; }
            if (x->op == Op::Global) { tbl = (uint32_t)x->k; ++ntbl; return true; }
            if (x->op == Op::Mul && x->a[1]->op == Op::Const) { stride = x->a[1]->k; ++nidx; return true; }
            if (x->op == Op::Shl && x->a[1]->op == Op::Const && x->a[1]->k < 16) { stride = 1ull << x->a[1]->k; ++nidx; return true; }
            return false;
        };
        if (!terms(L->a[0]) || ntbl != 1 || nidx > 1) return false;
        if (nidx == 0) stride = 0;
        if (stride && (stride < 8 || stride > 0x1000)) return false;
        uint32_t at = tbl + (uint32_t)cst;
        const Section* sec = im->sectionOf(at);
        if (!sec || sec->exec()) return false;
        if (sec->write()) writable = true;   // (filled at run time too: its static entries are not every target)
        for (int j = 0; j < (stride ? 256 : 1); ++j) {
            uint32_t r = at + (uint32_t)(j * stride);
            if (!im->valid(r, 8) || im->sectionOf(r) != sec) break;
            uint64_t e = im->u64(r);
            if (!e) continue;   // an empty slot (the code tests for null)
            uint32_t fr = im->vaToRva(e);
            // (a function the decompiler knows counts too: a .pdata fragment root is not always the entry -- sub_1802455C8)
            if (fr == 0xFFFFFFFFu || !im->isExec(fr)) break;   // the record's next field
            if (!im->isFunctionStart(fr)) { const Summary* k = sum(fr); if (!k || !k->known) break; }
            ents.push_back(fr);
        }
    }
    std::sort(ents.begin(), ents.end()); ents.erase(std::unique(ents.begin(), ents.end()), ents.end());
    if (ents.empty()) return false;
    bool first = true, retClash = false;
    for (uint32_t r : ents) {
        const Summary* S = sum(r);
        if (!S || !S->known || S->variadic) return false;
        if (first) { out = *S; out.thunkName.clear(); out.ctorVt = out.retVt = 0; first = false; continue; }
        size_t nc = std::min(out.params.size(), S->params.size());
        // a slot one callee never reads says nothing about its class: the ones that read it decide
        for (size_t i = 0; i < nc; ++i) {
            ParamInfo& o = out.params[i]; const ParamInfo& q = S->params[i];
            if (o.unread && !q.unread) { o = q; continue; }
            if (q.unread) continue;
            if (i < 4 && o.isFloat != q.isFloat) return false;   // (a stack slot holds the same bits either way)
            o.size = std::max(o.size, q.size);
            if (o.ty != q.ty) o.ty = o.isFloat ? Ty::Float : Ty::Int;
            if (o.ptr != q.ptr) o.ptr = 0;
        }
        for (size_t i = nc; i < S->params.size(); ++i) out.params.push_back(S->params[i]);
        // entries that disagree on the return (int / float / char) still agree on their parameters, which is what the
        // call needs: the result's class is unknown, not the call (giving up re-opened the staged-xmm0-as-`this` guess)
        if (S->retSize && out.retSize && S->retFloat != out.retFloat) { retClash = true; }
        out.retSize = std::max(out.retSize, S->retSize); out.retFloat = out.retFloat || S->retFloat;
        out.noReturn = out.noReturn && S->noReturn; out.retPtr = out.retPtr && S->retPtr;
        out.clobbers |= S->clobbers;
    }
    if (retClash) { out.retFloat = false; if (out.retSize < 8) out.retSize = 8; }   // (mixed int/float results: rax, whole -- never void: a caller that uses it would read undefined)
    for (auto& p : out.params) p.var = -1;   // (the callee's own variables, not this function's)
    out.known = true;
    return true;
}
}
namespace {
bool MergeWidth(const Function& fn, const std::vector<DefSite>& defs, const EP& e, uint8_t& m, std::vector<char>& seen, uint8_t lowRaxWrite = 0);
}
// Rust: rdx after a call is the second word of its result, not a clobbered register, where something here needs it.
static void AddSecondResults(Function& fn, const std::set<int>& seconds) {
    const std::vector<char> live = RealUses(fn);
    for (auto& B : fn.b) for (size_t i = 0; !B.dead && i < B.st.size(); ++i) {
        auto& ds = B.st[i].defs; auto it = std::find_if(ds.begin(), ds.end(), [&](int d) { return seconds.count(d) && live[d]; });
        if (it == ds.end() || !B.st[i].val || B.st[i].val->op != Op::Call) continue;
        Stmt a; a.k = SK::Assign; a.dst = *it; a.ip = B.st[i].ip; a.val = IntrinE("!__result", 8, { Cst(2, 4) }); ds.erase(it);
        B.st.insert(B.st.begin() + ++i, a);
    }
}

void ResolveCalls(Function& fn, const SummaryFn& sum) {
    const bool rust = SimplifyImage() && !VoidUnreadReturns() && HasRust(*SimplifyImage()); std::set<int> seconds;
    auto defs = DefSites(fn);
    std::vector<char> ownUse;   // vars this function reads itself (not as a call candidate), computed on demand
    std::vector<char> resUse;   // like ownUse, but the return registers at `ret` are no read (an unknown callee's result flows there whatever it is)
    std::vector<int> useCnt;    // reads of each var (call targets counted, call candidates not), computed on demand
    auto countUses = [&] {
        if (!useCnt.empty()) return;
        useCnt.assign(fn.vars.size(), 0);
        for (auto& B2 : fn.b) {
            if (B2.dead) continue;
            for (auto& s2 : B2.st) {
                if (s2.k == SK::Phi) { for (int a : s2.phi) if (a >= 0) ++useCnt[a]; continue; }
                if (s2.call) { if (s2.call->target) ForEachVar(s2.call->target, [&](int v) { ++useCnt[v]; }); continue; }
                ForEachExpr(s2, [&](EP& e) { ForEachVar(e, [&](int v) { ++useCnt[v]; }); });
            }
            ForEachExpr(B2.t, [&](EP& e) { ForEachVar(e, [&](int v) { ++useCnt[v]; }); });
        }
    };
    // is there a call on some path from the definition d to statement `at` of block b?
    auto callSince = [&](const DefSite& d, int b, int at) {
        std::vector<char> seen(fn.b.size(), 0);
        std::vector<std::pair<int, int>> work{ { b, at } };
        while (!work.empty()) {
            auto [q, i] = work.back(); work.pop_back();
            bool found = false;
            for (--i; i >= 0 && !found; --i) {
                if (q == d.b && i == d.i) { found = true; break; }
                const Stmt& t = fn.b[q].st[i];
                if (t.k == SK::Call || (t.val && t.val->op == Op::Call)) return true;
            }
            if (found) continue;
            for (int pr : fn.b[q].pred) if (!fn.b[pr].dead && !seen[pr]) { seen[pr] = 1; work.push_back({ pr, (int)fn.b[pr].st.size() }); }
        }
        return false;
    };
    // the variables an expression reads -- not the register whose low bytes `mov al, dil` replaces (Lift.cpp: `(rax & ~0xFF) | zext(dil)`):
    // it says nothing about a result left there (sub_180476580: `call [rax+168h]; movaps xmm2, xmm0; ..; mov al, dil; ret`)
    std::function<void(const EP&, const std::function<void(int)>&)> readVars = [&](const EP& e, const std::function<void(int)>& f) {
        if (!e) return;
        if (e->op == Op::Var) { f((int)e->k); return; }
        for (auto& k : e->a) {
            uint64_t m;
            if (e->op == Op::Or && k->op == Op::And && k->a.size() == 2 && k->a[0]->op == Op::Var && IsConst(k->a[1], &m) && (m == ~0xFFull || m == ~0xFFFFull || m == ~0xFF00ull)) continue;
            readVars(k, f);
        }
    };
    auto computeOwnUse = [&](std::vector<char>& ownUse, bool ret) {
        ownUse.assign(fn.vars.size(), 0);
        std::vector<const Stmt*> copies;   // phis and synthetic save/restore copies count only when read
        for (auto& B2 : fn.b) {
            if (B2.dead) continue;
            for (auto& s2 : B2.st) {
                bool saved = !ret && s2.k == SK::Assign && s2.dst >= 0 && s2.val && s2.val->op == Op::Var &&
                             (s2.text == "keep" || fn.locs[fn.vars[s2.dst].loc].kind == LocKind::Tmp);
                if (s2.k == SK::Phi || saved) {
                    copies.push_back(&s2);
                    continue;
                }
                if (s2.call) {
                    const CallInfo& c = *s2.call;
                    auto mark = [&](int v) { ownUse[v] = 1; };
                    if (c.target) ForEachVar(c.target, mark);
                    // A known consumer can read a callback result directly from its return
                    // register. No copy instruction need appear between the two calls.
                    if (!ret && sum && c.targetRva) {
                        const Summary* consumer = sum(c.targetRva);
                        if (consumer && consumer->known) for (const ParamInfo& p : consumer->params) {
                            if (p.unread || p.hva || p.slot < 0 || p.slot >= 4 || (p.isFloat && p.size > 8)) continue;
                            size_t k = (p.isFloat ? 4 : 0) + p.slot;
                            if (k < c.candArgs.size()) ForEachVar(c.candArgs[k], mark);
                        }
                    }
                    continue;
                }
                ForEachExpr(s2, [&](EP& e) { if (ret) ForEachVar(e, [&](int v) { ownUse[v] = 1; }); else readVars(e, [&](int v) { ownUse[v] = 1; }); });
            }
            if (ret) ForEachExpr(B2.t, [&](EP& e) { ForEachVar(e, [&](int v) { ownUse[v] = 1; }); });
            else {
                Term t2 = B2.t; t2.retVal = nullptr; t2.retXmm = nullptr;
                ForEachExpr(t2, [&](EP& e) { ForEachVar(e, [&](int v) { ownUse[v] = 1; }); });
            }
        }
        for (bool ch = true; ch;) {
            ch = false;
            auto markSource = [&](int v) {
                if (v >= 0 && !ownUse[v]) { ownUse[v] = 1; ch = true; }
            };
            for (const Stmt* p : copies) {
                if (p->dst < 0 || !ownUse[p->dst]) continue;
                if (p->k == SK::Phi) for (int v : p->phi) markSource(v);
                else markSource((int)p->val->k);
            }
        }
    };
    auto defSize = [&](const EP& e) -> uint8_t {
        if (e->op != Op::Var) return e->size;
        DefSite d = defs[(int)e->k];
        if (d.b < 0) return e->size;
        const Stmt& s = fn.b[d.b].st[d.i];
        return (s.dst == (int)e->k && s.val) ? s.val->size : e->size;
    };
    // the width of a float argument: 4 for a scalar float (a movss load, a mulss result, a merge of them), else 8. Taken as 8, a
    // float went through a `double` parameter, which C converts instead of passing its bits (sub_180622450 sent 1.0 as 0)
    auto floatSize = [&](const EP& e) -> uint8_t {
        const EP* x = &e; if ((*x)->op == Op::Low) x = &(*x)->a[0];
        std::vector<char> seen(fn.vars.size(), 0);
        return PhiValueSize(fn, defs, *x, seen) == 4 ? 4 : std::min<uint8_t>(8, defSize(e));
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k != SK::Call || !s.call) continue;
            auto ci = s.call;
            if (ci->raxAtCall && IsGuardTarget(fn, defs, ci->target)) {
                // the register that held the stub's address is not an argument
                if (ci->target->op == Op::Var) {
                    const Loc& l = fn.locs[fn.vars[(int)ci->target->k].loc];
                    static const int argRegs[4] = { RCX, RDX, R8, R9 };
                    for (int k = 0; k < 4; ++k) if (l.kind == LocKind::Reg && l.idx == argRegs[k] && k < (int)ci->candFresh.size()) ci->candFresh[k] = 0;
                }
                ci->target = ci->raxAtCall; ci->targetRva = 0;
            }
            ci->raxAtCall = nullptr;
            const Summary* S = (ci->targetRva && sum) ? sum(ci->targetRva) : nullptr;
            if (S && !S->known) S = nullptr;
            if (!S && !ci->importName.empty()) S = ImportSummary(ci->importName);
            Summary tblSum; bool tblWritable = false;
            if (!S && !ci->targetRva && ci->importName.empty() && ci->target && TableSummary(fn, defs, ci->target, sum, tblSum, tblWritable)) S = &tblSum;
            if (S == &tblSum) {   // REVERSEME_DC_TABLE_LOG=<file>: each table-typed call, and the register slots the local guess got wrong
                static const char* tlog = getenv("REVERSEME_DC_TABLE_LOG");
                if (tlog) if (FILE* lf = fopen(tlog, "a")) {
                    std::string bad;
                    for (int i = 0; i < 4 && i < (int)tblSum.params.size(); ++i) {
                        bool g = i < (int)ci->candFresh.size() && 4 + i < (int)ci->candFresh.size() && ci->candFresh[4 + i] == 2 && ci->candFresh[i] != 2;
                        if (!tblSum.params[i].unread && g != tblSum.params[i].isFloat) bad += std::to_string(i);
                    }
                    fprintf(lf, "%X %zu %s\n", fn.rva, tblSum.params.size(), bad.empty() ? "-" : bad.c_str()); fclose(lf);
                }
            }
            int n = 0; std::vector<char> isF; std::vector<uint8_t> sz;
            auto fresh = [&](size_t k) { return k < ci->candFresh.size() ? ci->candFresh[k] : 0; };
            if (S && !S->variadic) {
                n = (int)S->params.size();
                for (auto& p : S->params) { isF.push_back(p.isFloat); sz.push_back(p.cw()); }
                // a table in writable data is filled at run time as well: its static entries' prototype is a LOWER bound. The
                // argument registers this call site sets itself are passed all the same (sub_180145418 `mov r8, rdx; ...;
                // call rax` reaches sub_1802252BC, installed by sub_18000514C: as the one static entry's 2-ary call, its
                // third parameter was garbage and the rebuilt game crashed spawning the player)
                // (a read-only table as well: an entry's summary can miss a parameter it only passes on; an extra argument costs nothing)
                if (S == &tblSum)
                    for (int i = n; i < 4 && (fresh(i) == 2 || fresh(4 + i) == 2); ++i) {
                        bool f = fresh(4 + i) == 2 && fresh(i) != 2;
                        isF.push_back(f); sz.push_back(f ? floatSize(ci->candArgs[4 + i]) : 8); n = i + 1;
                    }
            } else {
                int ia = ci->importName.empty() ? -1 : ImportArity(ci->importName);
                bool thisCall = false;   // `mov rax, [rcx]; call [rax+k]`: slot 0 is that object
                // a register set only to reach the target is no argument: `mov r8, [rcx]; mov edx, 1; call [r8]` (the
                // scoped deleter in webrtc CreatePeerConnection) is (rcx, 1), not (rcx, 1, vtable)
                // (readable output only, as above -- and compilable output where an xmm candidate of the same slot is fresh: the
                //  register only reaching the target took the float argument's place, sub_140139B50's clamped value in xmm2)
                bool fltRival = false;
                for (int q = 1; q < 4; ++q) if (fresh(4 + q) == 2 && fresh(q) == 2) fltRival = true;
                if (!ci->targetRva && ci->importName.empty() && ci->target && (!VoidUnreadReturns() || fltRival)) {
                    countUses();
                    int inTgt[4] = {};
                    ForEachVar(ci->target, [&](int v) {
                        const Loc& l = fn.locs[fn.vars[v].loc];
                        static const int argRegs[4] = { RCX, RDX, R8, R9 };
                        for (int q = 1; q < 4; ++q) if (l.kind == LocKind::Reg && l.idx == argRegs[q]) ++inTgt[q];
                    });
                    for (int q = 1; q < 4 && q < (int)ci->candArgs.size(); ++q)
                        if (inTgt[q] && fresh(q) == 2 && ci->candArgs[q]->op == Op::Var) {
                            int v = (int)ci->candArgs[q]->k;
                            int here = 0; ForEachVar(ci->target, [&](int u) { here += u == v; });
                            if (here && useCnt[v] == here) ci->candFresh[q] = 0;
                        }
                }
                for (int i = 0; i < 4; ++i) if (fresh(i) == 2 || fresh(4 + i) == 2) n = i + 1;
                // stack arguments are contiguous: a guessed callee (no summary) never skips one, so a later
                // fresh slot past a gap is a local in the outgoing area (`mov byte [rsp+20h], 0` as a flag)
                for (int j = 0; fresh(8 + j) == 2; ++j) n = std::max(n, 5 + j);
                if (!ci->targetRva && ci->importName.empty() && ia < 0) {
                    // a virtual call through the object in rcx (`mov rax, [rcx]; call [rax+78h]`) passes that
                    // object even when rcx is our own incoming value
                    auto through = [&](EP x) {   // copies before propagation: `mov rax, [rcx]`
                        for (int hop = 0; hop < 4 && x->op == Op::Var; ++hop) {
                            DefSite d = defs[(int)x->k];
                            if (d.b < 0) break;
                            const Stmt& ds = fn.b[d.b].st[d.i];
                            if (ds.k != SK::Assign || ds.dst != (int)x->k || !ds.val) break;
                            x = ds.val;
                        }
                        return x;
                    };
                    EP t = through(ci->target);
                    if (t->op == Op::Load) t = through(t->a[0]);
                    if (t->op == Op::Add && t->a[1]->op == Op::Const) t = through(t->a[0]);
                    if (t->op == Op::Load && !ci->candArgs.empty() && ExprEq(through(t->a[0]), through(ci->candArgs[0]))) { n = std::max(n, 1); thisCall = true; }
                    // an indirect tail jump forwards every register it leaves alone: a thunk
                    // (`mov r10, [rcx]; jmp [r10+180h]`) passes its own incoming rcx..r9 on
                    // an indirect tail jump forwards the registers it leaves alone: a thunk that also reads one
                    // of its incoming argument registers itself (`test r9, r9; ...; mov r10, [rcx]; jmp [r10+180h]`)
                    // passes it on (registers it never reads stay out: `removeReference(this)` is not 4-ary)
                    if (ci->tail) {
                        if (ownUse.empty()) computeOwnUse(ownUse, true);
                        for (int i = 0; i < 4; ++i)
                            if (fresh(i) == 1 && ci->candArgs[i]->op == Op::Var && ownUse[(int)ci->candArgs[i]->k]) n = std::max(n, i + 1);
                    }
                }
                // An argument register this function never touches is still its caller's argument at an indirect call:
                // sub_180289AA0 forwards its 4th parameter (r9 = ppBuffer) to ID3D11Device::CreateBuffer unchanged; counted
                // as 3 arguments, the rebuild called it with r9 = whatever was there and D3D wrote the buffer to 0x1. Only a
                // register our callers really set (CallerSetsArg), and only contiguously after the arguments set here.
                if (!ci->tail && !ci->targetRva && ci->importName.empty() && ia < 0 && SimplifyImage())
                    for (int i = n; i < 4 && fresh(i) == 1 && fresh(4 + i) != 2 && CallerSetsArg(*SimplifyImage(), fn.rva, i); ++i) n = i + 1;
                // ... and one this function READS itself (a real parameter of ours) still in its register at the call: a virtual
                // method delegating to a member (`if (m && m->slot25(a2, a3))`, sub_1802D1DAC -> slot 0xC8) passes its own a2/a3
                // without touching rdx/r8. Its callers are unknown (it is a vtable slot), so CallerSetsArg cannot see them; counted
                // 1-ary, the rebuilt call left junk in rdx and the callee (sub_1803865BC) faulted reading it (the Forge-menu crash).
                // Compilable output only: an argument the callee ignores costs nothing on x64, a missing one is a crash.
                // (as well for one of ours taken as `(a, b, c, ...)`: a fourth parameter only read through its home slot looks the same)
                const bool maybeFour = S && S->variadic && ci->targetRva && S->params.size() == 3;
                if (!ci->tail && ((!ci->targetRva && ci->importName.empty() && ia < 0) || maybeFour) && VoidUnreadReturns()) {
                    if (ownUse.empty()) computeOwnUse(ownUse, true);
                    if (maybeFour) n = std::max(n, 3);
                    for (int i = n; i < 4 && fresh(i) == 1 && fresh(4 + i) != 2 && ci->candArgs[i]->op == Op::Var && ownUse[(int)ci->candArgs[i]->k]; ++i)
                        n = i + 1;
                }
                if (ia >= 0) n = ia;
                if (S) n = std::max(n, (int)S->params.size());
                for (int i = 0; i < n; ++i) {
                    // The named prefix of a variadic signature has the same ABI as
                    // fixed arguments. Only the following slots need call-site inference.
                    if (S && i < (int)S->params.size()) {
                        isF.push_back(S->params[i].isFloat);
                        sz.push_back(S->params[i].cw());
                        continue;
                    }
                    // Set since the previous call and read by nothing else: the compiler keeps no dead load, so it is this call's argument.
                    // A merge of two paths counts when one of them set it so (FMOD's setters clamp their time in xmm2 on one path and
                    // pass the incoming one on the other).
                    std::function<bool(int, int, int, int)> onlySet = [&](int v, int b, int at, int depth) {   // (read at statement `at` of block b)
                        const DefSite d = defs[v];
                        if (d.b < 0 || depth > 6 || callSince(d, b, at)) return false;
                        countUses();
                        if (useCnt[v] != (depth ? 1 : 0)) return false;
                        const Stmt& ds = fn.b[d.b].st[d.i];
                        if (ds.k == SK::Phi) {
                            const auto& pr = fn.b[d.b].pred;
                            for (size_t k = 0; k < ds.phi.size() && k < pr.size(); ++k)
                                if (ds.phi[k] >= 0 && ds.phi[k] != v && onlySet(ds.phi[k], pr[k], (int)fn.b[pr[k]].st.size(), depth + 1)) return true;
                            return false;
                        }
                        return ds.k == SK::Assign && ds.val && ds.val->op != Op::Undef && ds.val->op != Op::Call;
                    };
                    auto onlyForCall = [&](const EP& e) {
                        const EP* x = &e; if ((*x)->op == Op::Low) x = &(*x)->a[0];
                        return (*x)->op == Op::Var && onlySet((int)(*x)->k, (int)(&B - &fn.b[0]), (int)(&s - &B.st[0]), 0);
                    };
                    // a known integer import (no float summary): never guess an xmm argument
                    // ...never the float a staging load left in xmm0 (sub_1808B2150 `movaps xmm0, xmm1; ...; mov rax, [rcx];
                    // jmp [rax+20h]` forwards its own this: passed xmm0 instead, the setter it reached wrote through 0x7F800000)
                    bool f = ia < 0 && i < 4 && fresh(4 + i) == 2 && fresh(i) != 2 && !(i == 0 && thisCall);
                    // ... but not over a GPR that still holds OUR incoming argument which our callers set (CallerSetsArg): a forwarded
                    // parameter, unless the xmm is clearly STAGED for the call (an xmm-to-xmm copy). sub_1808AC200 passes its own
                    // a2/a3 (a one-element pointer array + count from UI_RenderWorldMarkers) to a Havok slot-7 call untouched, and
                    // xmm1 held a scratch float of a local struct: taken as the argument, the rebuilt rdx was a stale stack address
                    // and the callee walked floats as pointers (the Mongoose-spawn crash, 0x1808C01F0)
                    if (f && !ci->targetRva && ci->importName.empty() && fresh(i) == 1 && SimplifyImage() && CallerSetsArg(*SimplifyImage(), fn.rva, i) &&
                        (size_t)(4 + i) < ci->candArgs.size()) {
                        const EP* x = &ci->candArgs[4 + i]; if ((*x)->op == Op::Low) x = &(*x)->a[0];
                        bool staged = false;
                        if ((*x)->op == Op::Var) {
                            DefSite d = defs[(int)(*x)->k];
                            if (d.b >= 0) {
                                const Stmt& ds = fn.b[d.b].st[d.i];
                                if (ds.k == SK::Assign && ds.val) {
                                    const EP* v = &ds.val; if ((*v)->op == Op::Low) v = &(*v)->a[0];
                                    staged = (*v)->op == Op::Var && fn.locs[fn.vars[(int)(*v)->k].loc].kind == LocKind::Xmm;
                                }
                            }
                        }
                        if (!staged && !onlyForCall(ci->candArgs[4 + i])) f = false;
                    }
                    // (slots 1-3 only: slot 0 of an indirect call is the object, never a leftover xmm0)
                    // both the GPR and the xmm register of the slot set in this function: the one written in the call's own
                    // block after the previous call is the argument (MSVC loads arguments right before the call; the other is an
                    // older value -- a shape's getAabb got r8 (a count set long before) instead of `movaps xmm2, xmm9`, the
                    // tolerance; the callee read stale xmm2, every body's AABB became the whole world, overlapped the boundary
                    // phantoms, and the rebuilt game deleted the player each frame)
                    if (!f && ia < 0 && i >= 1 && i < 4 && fresh(4 + i) == 2 && fresh(i) == 2 && (size_t)(4 + i) < ci->candArgs.size()) {
                        long callIdx = (long)(&s - &B.st[0]), lastCall = -1;
                        for (long j = callIdx - 1; j >= 0; --j) if (B.st[j].k == SK::Call) { lastCall = j; break; }
                        auto setHere = [&](const EP& e) {
                            const EP* x = &e; if ((*x)->op == Op::Low) x = &(*x)->a[0];
                            if ((*x)->op == Op::Undef) return false;
                            if ((*x)->op != Op::Var) return true;   // (computed into the register at the call: `lea rcx, [rsp+20h]`)
                            DefSite d = defs[(int)(*x)->k];
                            if (d.b < 0 || &fn.b[d.b] != &B || d.i <= lastCall || d.i >= callIdx) return false;
                            const Stmt& ds = fn.b[d.b].st[d.i];
                            return !(ds.k == SK::Assign && ds.val && ds.val->op == Op::Undef);   // (a clobber placeholder is no set)
                        };
                        // (only an xmm STAGED for the call -- a register copy or a load, `movaps xmm2, xmm9` / `movss xmm1, [m]`; a bare
                        // zero or a computation left in xmm0 is usually staging for a stack argument or an unrelated value, and taking
                        // it hung the rebuilt game at the end of a match)
                        auto staged = [&](const EP& e) {
                            const EP* x = &e; if ((*x)->op == Op::Low) x = &(*x)->a[0];
                            if ((*x)->op != Op::Var) return false;
                            DefSite d = defs[(int)(*x)->k];
                            if (d.b < 0) return false;
                            const Stmt& ds = fn.b[d.b].st[d.i];
                            if (!(ds.k == SK::Assign && ds.val)) return false;
                            const EP* v = &ds.val; if ((*v)->op == Op::Low) v = &(*v)->a[0];
                            // (an xmm-to-xmm register copy only -- `movaps xmm2, xmm9`, a value carried in a callee-saved register
                            // and staged for the call; loads into xmm stayed ambiguous and taking them hung the game at match end)
                            return (*v)->op == Op::Var && fn.locs[fn.vars[(int)(*v)->k].loc].kind == LocKind::Xmm;
                        };
                        // (a load is no longer ambiguous when nothing else reads it: hkpBvTreeAgent's `movss xmm2, [input+0Ch]` before
                        // getAabb, with r8 left over from the call before, grew every box by junk and hung the respawn search)
                        if ((setHere(ci->candArgs[4 + i]) && !setHere(ci->candArgs[i]) && staged(ci->candArgs[4 + i])) ||
                            (onlyForCall(ci->candArgs[4 + i]) && !onlyForCall(ci->candArgs[i]))) {
                            f = true;
                            static const char* tl = getenv("REVERSEME_DC_TIE_LOG");
                            if (tl) if (FILE* lf = fopen(tl, "a")) {
                                const EP* x = &ci->candArgs[4 + i]; if ((*x)->op == Op::Low) x = &(*x)->a[0];
                                int op = -1; if ((*x)->op == Op::Var) { DefSite d = defs[(int)(*x)->k]; if (d.b >= 0) { const Stmt& ds = fn.b[d.b].st[d.i]; if (ds.val) op = (int)ds.val->op; } }
                                fprintf(lf, "%X %llX slot%d xmmdef-op=%d\n", fn.rva, (unsigned long long)s.ip, i, op); fclose(lf);
                            }
                        }
                    }
                    isF.push_back(f);
                    sz.push_back(f ? floatSize(ci->candArgs[4 + i]) : 8);
                }
            }
            if (!ci->targetRva && ci->importName.empty() && !ci->tail) {   // REVERSEME_DC_ARITY_LOG=<file>: an indirect call passing fewer
                // arguments than the registers its own call site sets right before it (`mov r8, rdx; call rax` as a 2-ary call)
                static const char* alog = getenv("REVERSEME_DC_ARITY_LOG");
                if (alog) {
                    int k = n; while (k < 4 && (fresh(k) == 2 || fresh(4 + k) == 2)) ++k;
                    if (k > n) if (FILE* lf = fopen(alog, "a")) { fprintf(lf, "%X %llX %d %d %s\n", fn.rva, (unsigned long long)s.ip, n, k, S == &tblSum ? "table" : S ? "summary" : "guess"); fclose(lf); }
                }
            }
            n = std::min(n, (int)ci->candArgs.size() - 4);   // 4 register slots + the stack candidates
            std::vector<EP> args;
            for (int i = 0; i < n; ++i) {
                EP a;
                // a __vectorcall HVA argument: the callee's rows are the caller's xmm i.. (whole registers), one aggregate
                if (S && i < (int)S->params.size() && S->params[i].hva >= 2 && S->params[i].hvaReg + S->params[i].hva <= 4) {
                    std::vector<EP> rows;
                    for (int k = 0; k < S->params[i].hva; ++k) rows.push_back(ci->candArgs[4 + S->params[i].hvaReg + k]);
                    EP h = Mk(Op::Intrin, 16, rows); { auto m = std::const_pointer_cast<Expr>(h); m->name = "__rm_hva" + std::to_string(S->params[i].hva); m->ty = Ty::Float; }
                    args.push_back(h);
                    continue;
                }
                if (i < 4) a = isF[i] ? ci->candArgs[4 + i] : ci->candArgs[i];
                else a = ci->candArgs[8 + (i - 4)];
                uint8_t w = sz[i] ? sz[i] : 8;
                // `mov dword [rsp+28h], x` into an 8-byte slot: the argument is the stored part
                if (!S && a->op == Op::Var) {
                    DefSite d = defs[(int)a->k];
                    if (d.b >= 0) {
                        const Stmt& ds = fn.b[d.b].st[d.i];
                        const EP& v = ds.val;
                        if (ds.dst == (int)a->k && v && v->op == Op::Or && v->a[0]->op == Op::And && v->a[1]->op == Op::ZExt &&
                            v->a[0]->a[1]->op == Op::Const && v->a[0]->a[1]->k == (~MaskOf(v->a[1]->a[0]->size) & MaskOf(v->size)))
                            w = std::min<uint8_t>(w, v->a[1]->a[0]->size);
                    }
                }
                if (isF[i] && w > 8) w = 16;
                // a byte/word merged into a register the caller never set (`sete r8b`): that part is all it defines,
                // the callee's int parameter gets it zero-extended (not the old register bits around it)
                if (S && !isF[i] && w >= 4 && a->size > 1) {
                    uint8_t m = 0; std::vector<char> seen(fn.vars.size(), 0);
                    if (MergeWidth(fn, defs, a, m, seen) && m && m < w) w = m;   // (m 0: only constants -- no merged part)
                }
                if (isF[i] && w <= 8) {   // a stack slot moved into a float argument register is a float
                    const EP* x = &a; if ((*x)->op == Op::Low) x = &(*x)->a[0];
                    if ((*x)->op == Op::Var) {
                        int xv = (int)(*x)->k;
                        DefSite d0 = defs[xv];
                        if (d0.b >= 0) {
                            const Stmt& ds = fn.b[d0.b].st[d0.i];
                            if (ds.dst == xv && ds.val) { const EP* y = &ds.val; if ((*y)->op == Op::Low) y = &(*y)->a[0]; if ((*y)->op == Op::Var) xv = (int)(*y)->k; }
                        }
                        if (fn.locs[fn.vars[xv].loc].kind == LocKind::Stack) fn.floatHints.insert(xv);
                    }
                }
                if (a->size > w) {
                    static const char* nl = getenv("REVERSEME_DC_ARGNARROW_LOG");   // REVERSEME_DC_ARGNARROW_LOG=<file>: each argument narrowed here
                    if (nl) if (FILE* lf = fopen(nl, "a")) { fprintf(lf, "%X %llX arg%d %u->%u sz%u\n", fn.rva, (unsigned long long)s.ip, i, a->size, w, sz[i]); fclose(lf); }
                    a = Mk(Op::Low, w, { a });
                }
                // a parameter the callee never reads, left unset here (LTCG does not load dead arguments):
                // its value is undefined, not this function's stale register or stack slot. An incoming value
                // passed straight through (fresh 1) stays: it is defined, and costs the rebuilt code nothing.
                if (S && !S->variadic && i < (int)S->params.size() && S->params[i].unread) {
                    if (i < 32) ci->unreadMask |= 1u << i;
                    size_t k = i < 4 ? (size_t)(isF[i] ? 4 + i : i) : (size_t)(8 + (i - 4));
                    if (fresh(k) == 0) {
                        a = UndefE(a->size);
                        // REVERSEME_DC_UNREAD_LOG=<file>: one line per argument passed as 0 for an unread parameter
                        static const char* logPath = getenv("REVERSEME_DC_UNREAD_LOG");
                        if (logPath) if (FILE* lf = fopen(logPath, "a")) { fprintf(lf, "%X %X %d\n", fn.rva, ci->targetRva, i); fclose(lf); }
                    }
                }
                args.push_back(a);
            }
            ci->args = args; ci->arityKnown = n; ci->arityGuessed = !S;
            // return value
            int raxDef = s.defs.size() > 0 ? s.defs[0] : -1, xmmDef = s.defs.size() > 1 ? s.defs[1] : -1;
            uint8_t rsz = S ? S->retSize : 8; bool rf = S ? S->retFloat : false;
            if (ci->importName.size() && !S) rsz = 8;
            if (!S && ci->importName.empty() && raxDef >= 0 && xmmDef >= 0) {   // a callee nothing is known about: the register its caller reads after it
                if (resUse.empty()) computeOwnUse(resUse, false);
                if (resUse[xmmDef] && !resUse[raxDef]) {   // (`call rsi; movaps xmm7, xmm0; addsd xmm7, ..`: it returns a float, not void)
                    std::set<int> al{ xmmDef }; uint8_t w = 0;
                    for (int pass = 0; pass < 4; ++pass)
                        for (auto& B3 : fn.b) {
                            if (B3.dead) continue;
                            for (auto& s3 : B3.st) {
                                if (s3.k == SK::Assign && s3.dst >= 0 && s3.val && s3.val->op == Op::Var && al.count((int)s3.val->k)) al.insert(s3.dst);
                                // (and through the phis of a join: the result kept in xmm6 meets the other paths' xmm6 before the
                                // shared `movaps xmm1, xmm6; jmp Replication_EvaluateCurve` exit -- sub_1802626E8)
                                if (s3.k == SK::Phi && s3.dst >= 0) for (int pa : s3.phi) if (pa >= 0 && al.count(pa)) { al.insert(s3.dst); break; }
                            }
                        }
                    std::function<void(const EP&)> lw = [&](const EP& e) {
                        if (e->op == Op::Low && e->a[0]->op == Op::Var && al.count((int)e->a[0]->k) && (e->size == 4 || e->size == 8)) w = std::max(w, e->size);
                        for (auto& k : e->a) lw(k);
                    };
                    for (auto& B3 : fn.b) { if (B3.dead) continue; for (auto& s3 : B3.st) if (!s3.call) ForEachExpr(s3, [&](EP& e) { lw(e); }); ForEachExpr(B3.t, [&](EP& e) { lw(e); }); }
                    // the result passed (through copies) in an xmm argument of a call not resolved yet: that callee's parameter width.
                    // sub_1802626E8 hands two vcall float results to Replication_EvaluateCurve(float, float); with no Low read of
                    // them in sight the result defaulted to double, and the float in its low lane was converted as one (-600.8 for 501.3)
                    if (!w && sum)
                        for (auto& B3 : fn.b) {
                            if (B3.dead) continue;
                            for (auto& s3 : B3.st) {
                                const CallInfo* c3 = s3.call.get();
                                if (!c3 || !c3->targetRva || c3 == ci.get()) continue;
                                const Summary* S3 = sum(c3->targetRva);
                                if (!S3 || !S3->known) continue;
                                for (int k = 0; k < 4 && 4 + k < (int)c3->candArgs.size(); ++k) {
                                    const EP* x = &c3->candArgs[4 + k]; if ((*x)->op == Op::Low) x = &(*x)->a[0];
                                    if ((*x)->op != Op::Var || !al.count((int)(*x)->k)) continue;
                                    if (k < (int)S3->params.size() && S3->params[k].isFloat && (S3->params[k].size == 4 || S3->params[k].size == 8))
                                        w = std::max(w, S3->params[k].size);
                                }
                            }
                        }
                    rf = true; rsz = w ? w : 8;
                }
            }
            if (getenv("REVERSEME_DC_TRACE") && !ci->targetRva)
                fprintf(stderr, "[dc] indirect 0x%llX summary %d table %d ret %d flt %d raxDef %d read %d xmmDef %d read %d\n", (unsigned long long)s.ip, S != nullptr, S == &tblSum, rsz, rf, raxDef,
                        raxDef >= 0 && !resUse.empty() ? resUse[raxDef] : -1, xmmDef, xmmDef >= 0 && !resUse.empty() ? resUse[xmmDef] : -1);
            int dst = -1;
            // a call through a pointer in data whose known functions return nothing, and this code reads the result: the pointer's type
            // returns it (OpenSSL's `malloc_ex_func`: its default was printed void -- nothing calls it directly -- and the realloc
            // around it tested `if ( 0 != 0 )`)
            if (S == &tblSum && !rsz && raxDef >= 0) {
                if (resUse.empty()) computeOwnUse(resUse, false);
                if (resUse[raxDef]) rsz = 8;
            }
            if (rsz) dst = rf ? xmmDef : raxDef;
            std::vector<EP> ops; ops.push_back(ci->target); for (auto& a : args) ops.push_back(a);
            EP call = Mk(Op::Call, rsz ? rsz : 8, ops, ci->targetRva);
            { auto m = std::const_pointer_cast<Expr>(call); m->name = ci->importName; m->ip = s.ip; m->inl = ci->collapsed; m->ty = rf ? Ty::Float : S ? Ty::Int : Ty::Unk; m->guessed = !S; m->unread = (uint8_t)(ci->unreadMask & 0xFF);
              for (int i = 0; i < 4 && i < (int)args.size() && i < (int)isF.size(); ++i) if (isF[i]) m->fregs |= (uint8_t)(1u << i); }
            if (dst >= 0) s.defs.erase(std::find(s.defs.begin(), s.defs.end(), dst));
            s.dst = dst; s.val = call;
            // a __vectorcall HVA result: the callee's xmm1.. are rows of the result, not clobbers (UndefCallClobbers skips them)
            if (S && S->retHva >= 2 && rf && dst == xmmDef) {
                s.hvaRows = S->retHva;
                for (int d : s.defs) {
                    if (d < 0 || fn.vars[d].loc < 0) continue;
                    const Loc& l = fn.locs[fn.vars[d].loc];
                    if (l.kind == LocKind::Xmm && l.idx >= 1 && (int)l.idx < S->retHva) s.rowDst[l.idx - 1] = d;
                }
            }
            ci->retSize = rsz; ci->retFloat = rf;
            if (rust && (!S || S->retPair)) for (int d : s.defs) if (d >= 0 && fn.vars[d].loc >= 0 && fn.locs[fn.vars[d].loc].kind == LocKind::Reg && fn.locs[fn.vars[d].loc].idx == RDX) seconds.insert(d);
            s.call = nullptr;
        }
    }
    if (!seconds.empty()) AddSecondResults(fn, seconds);
}

} // namespace dc

namespace dc {

namespace {
// Does `v` carry a value produced in this function (not live-in, not a call clobber)?
// v is one of the further rows of a matrix a call returns (xmm1.. of a __vectorcall HVA result): a value, not a register it clobbers
static bool IsResultRow(const Stmt& s, int v) {
    for (int k = 1; k < s.hvaRows && k <= 3; ++k) if (s.rowDst[k - 1] == v) return true;
    return false;
}
bool Meaningful(const Function& fn, const std::vector<DefSite>& defs, int v, std::vector<char>& seen) {
    if (v < 0 || seen[v]) return false;
    seen[v] = 1;
    if (fn.vars[v].version == 0) {   // an incoming argument returned as is (`return a1;`) carries a value
        const Loc& l = fn.locs[fn.vars[v].loc];
        return (l.kind == LocKind::Reg && (l.idx == RCX || l.idx == RDX || l.idx == R8 || l.idx == R9)) ||
               (l.kind == LocKind::Xmm && l.idx >= 1 && l.idx <= 3) || (l.kind == LocKind::Stack && l.idx >= 0x28);
    }
    DefSite d = defs[v];
    if (d.b < 0) return false;
    const Stmt& s = fn.b[d.b].st[d.i];
    if (s.k == SK::Phi) { for (int a : s.phi) if (Meaningful(fn, defs, a, seen)) return true; return false; }
    if (IsResultRow(s, v)) return true;
    if (s.dst != v) return false;   // clobber
    if (s.val && s.val->op == Op::Undef) return false;   // e.g. the /GS cookie left in rax
    if (s.val && s.val->op == Op::Var) return Meaningful(fn, defs, (int)s.val->k, seen);
    return true;
}
// Some value reaching v (through phis and copies) is the undefined register (`rax = undef` at the entry): on that path the
// function returns nothing, which compiled C never does for a non-void function (every return path sets rax)
static bool ReachesUndef(const Function& fn, const std::vector<DefSite>& defs, int v, std::vector<char>& seen) {
    if (v < 0 || seen[v]) return false;
    seen[v] = 1;
    DefSite d = defs[v];
    if (d.b < 0) return false;
    const Stmt& s = fn.b[d.b].st[d.i];
    if (s.k == SK::Phi) { for (int a : s.phi) if (ReachesUndef(fn, defs, a, seen)) return true; return false; }
    // rax clobbered by a call that returns nothing in it (a void callee): as undefined -- `return f();` of a void f is no C,
    // the caller returned nothing on that path either (sub_1401C8290 tail-jumps the void netdebug_upload_file)
    if (IsResultRow(s, v)) return false;
    if (s.dst != v) return s.k == SK::Assign && s.val && s.val->op == Op::Call;
    if (!s.val) return false;
    if (s.val->op == Op::Undef) return true;
    if (s.val->op == Op::Var) return ReachesUndef(fn, defs, (int)s.val->k, seen);
    return false;
}
// A path returns xmm0 as it came in, and nothing else reads that incoming xmm0: the function neither takes a float there nor
// returns one on that path. (sub_1803AFE48(void) calls a helper only when a session exists; typed by the helper's leftover
// xmm0 it became `double f(float a1) { if (..) return helper(..); return a1; }`.)
static bool ReturnsUntouchedXmm0(const Function& fn, const std::vector<DefSite>& defs) {
    std::set<int> web;   // the returned values, back through phis and copies
    std::vector<int> st;
    // (a plain register only: `return sqrt(xmm0)` computes with it)
    for (auto& B : fn.b) if (!B.dead && B.t.k == TK::Ret && B.t.retXmm && B.t.retXmm->op == Op::Var) st.push_back((int)B.t.retXmm->k);
    int entry = -1;
    while (!st.empty()) {
        int v = st.back(); st.pop_back();
        if (v < 0 || !web.insert(v).second) continue;
        const VarInfo& vi = fn.vars[v];
        if (vi.version == 0 && vi.loc >= 0 && fn.locs[vi.loc].kind == LocKind::Xmm && fn.locs[vi.loc].idx == 0) { entry = v; continue; }
        DefSite d = defs[v];
        if (d.b < 0) continue;
        const Stmt& s = fn.b[d.b].st[d.i];
        if (s.k == SK::Phi && s.dst == v) for (int a : s.phi) st.push_back(a);
        else if (s.k == SK::Assign && s.dst == v && s.val && s.val->op == Op::Var) st.push_back((int)s.val->k);
    }
    if (entry < 0) return false;
    bool read = false;
    auto use = [&](const EP& e) { if (e) ForEachVar(e, [&](int v) { if (v == entry) read = true; }); };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Phi || (s.k == SK::Assign && web.count(s.dst) && s.val && s.val->op == Op::Var)) continue;
            ForEachExpr(const_cast<Stmt&>(s), [&](EP& e) { use(e); });
        }
        if (B.t.k != TK::Ret) { Term t = B.t; ForEachExpr(t, [&](EP& e) { use(e); }); }
        else if (B.t.retXmm && B.t.retXmm->op != Op::Var) use(B.t.retXmm);
    }
    return !read;
}
// Every value reaching v (through phis) carries something of ours: no path leaves it undefined or clobbered.
bool AllMeaningful(const Function& fn, const std::vector<DefSite>& defs, int v, std::vector<char>& seen) {
    if (v < 0) return false;
    if (seen[v]) return true;
    seen[v] = 1;
    DefSite d = defs[v];
    if (fn.vars[v].version == 0 || d.b < 0) { std::vector<char> s2(fn.vars.size(), 0); return Meaningful(fn, defs, v, s2); }
    const Stmt& s = fn.b[d.b].st[d.i];
    if (s.k == SK::Phi) { for (int a : s.phi) if (!AllMeaningful(fn, defs, a, seen)) return false; return true; }
    if (IsResultRow(s, v)) return true;
    if (s.dst != v) return false;
    if (s.val && s.val->op == Op::Undef) return false;
    if (s.val && s.val->op == Op::Var) return AllMeaningful(fn, defs, (int)s.val->k, seen);
    return true;
}
// The address of the latest instruction defining v, looking through phis (0: live-in).
uint64_t LatestDefIp(const Function& fn, const std::vector<DefSite>& defs, int v, std::vector<char>& seen) {
    if (v < 0 || seen[v]) return 0;
    seen[v] = 1;
    DefSite d = defs[v];
    if (d.b < 0) return 0;
    const Stmt& s = fn.b[d.b].st[d.i];
    if (s.k == SK::Phi) { uint64_t m = 0; for (int a : s.phi) m = std::max(m, LatestDefIp(fn, defs, a, seen)); return m; }
    return s.ip;
}
uint8_t ValueSize(const Function& fn, const std::vector<DefSite>& defs, const EP& e) {
    if (!e) return 0;
    if (e->op == Op::Call && e->ty == Ty::Unk) return 0;   // callee without a summary: no width evidence
    if (e->op == Op::ZExt || e->op == Op::SExt) return e->a[0]->size;
    if (e->op == Op::Intrin && e->size == 16 && (e->name == "_mm_movss" || e->name == "_mm_movsd")) return e->name == "_mm_movss" ? 4 : 8;   // a lane-0 merge: the scalar's width
    if (e->op == Op::Var) {
        DefSite d = defs[(int)e->k];
        if (d.b >= 0) { const Stmt& s = fn.b[d.b].st[d.i]; if (s.dst == (int)e->k && s.val) return ValueSize(fn, defs, s.val); }
    }
    return e->size;
}
// ValueSize through phis: the widest value any merging path writes (a double loaded on one path and
// stored on another is a double return; the phi variable itself only has the register's size)
uint8_t PhiValueSize(const Function& fn, const std::vector<DefSite>& defs, const EP& e, std::vector<char>& seen) {
    if (e && e->op == Op::Var) {
        int v = (int)e->k;
        DefSite d = defs[v];
        if (d.b >= 0) {
            const Stmt& s = fn.b[d.b].st[d.i];
            if (s.k == SK::Phi) {
                if (seen[v]) return 0;
                seen[v] = 1;
                uint8_t m = 0;
                for (int a : s.phi) { uint8_t z = PhiValueSize(fn, defs, VarE(a, fn.vars[a].size), seen); if (z <= 8) m = std::max(m, z); }   // (a 16-byte incoming register says nothing)
                return m;
            }
            if (s.k == SK::Assign && s.dst == v && s.val && s.val->op == Op::Var) return PhiValueSize(fn, defs, s.val, seen);
        }
    }
    return ValueSize(fn, defs, e);
}
// The width a return writes: like ValueSize, but `movzx/movsx eax, ax` writes all of eax (and zeroes the
// upper half of rax): the function returns a 4-byte value, `(unsigned __int16)x` / `(__int16)x` widened.
// Narrowing it to the inner width made callers re-extend it by the C type's signedness (`__int16` for a
// zero-extended value read 0x8000.. as negative) and dropped the upper bytes the machine code defines.
uint8_t RetWidth(const Function& fn, const std::vector<DefSite>& defs, const EP& e) {
    if (!e) return 0;
    if ((e->op == Op::ZExt || e->op == Op::SExt) && e->size >= 4) {
        // a narrow callee's result passed on (`jmp f` / `call f; ret` with f returning al): its width, not a
        // movzx of ours -- the function returns what f returns, so `return f();` stays a tail call
        EP in = e->a[0];
        if (in->op == Op::Var) { DefSite d = defs[(int)in->k]; if (d.b >= 0) { const Stmt& s = fn.b[d.b].st[d.i]; if (s.dst == (int)in->k && s.val) in = s.val; } }
        // (a SIGN extension of it is the original's own `cdqe` / `movsxd rax, eax`: a 32-bit write zero-extends, so dc never
        //  makes one up -- the function returns 64 bits: `call f; cdqe; ret`, not `jmp f` (sub_14073D220))
        if (e->op == Op::SExt && e->size == 8 && in->size == 4) return 8;   // (any value: `movsxd rax, dword ptr [rcx+0Ch]; ret` too)
        if (in->op == Op::Call) return ValueSize(fn, defs, e);
        return std::max<uint8_t>(e->a[0]->size, 4);
    }
    // `return 0` / `mov eax, -1` is a 32-bit write: it does not make a function that otherwise returns an
    // int return 8 bytes (`return (unsigned int)f(...)` then can't be the tail jump the machine code has)
    // (only non-negative int constants: `mov eax, 0FFFFFFFFh` of an otherwise-constant function reads back best
    // as a 64-bit 0xFFFFFFFF -- MSVC turns an int -1 into `or eax, -1`)
    if (e->op == Op::Const && e->size == 8 && e->k <= 0x7FFFFFFFull) return 4;
    if (e->op == Op::Call && e->ty == Ty::Unk) return 8;   // an unknown callee's rax, returned whole
    if (e->op == Op::Var) {
        DefSite d = defs[(int)e->k];
        if (d.b >= 0) {
            const Stmt& s = fn.b[d.b].st[d.i];
            if (s.dst == (int)e->k && s.val) return RetWidth(fn, defs, s.val);
            // the paths merged before the return: each one's width, a `mov eax, 0FFFFFFFFh` path neutral beside a real one (as
            // when the paths return separately, InferSignature hiConst) -- sub_140096F10 returns `mov eax, edi` or -1 and was
            // __int64, so its callers compared it 64-bit (`movsxd rdi, ecx`)
            if (s.k == SK::Phi && s.dst == (int)e->k) {
                static thread_local int depth = 0;
                if (depth > 8) return ValueSize(fn, defs, e);
                ++depth;
                uint8_t w = 0; bool hi = false, other = false;
                for (int a : s.phi) {
                    if (a < 0 || a == (int)e->k) continue;
                    DefSite da = defs[a];
                    if (da.b >= 0) {
                        const Stmt& sa = fn.b[da.b].st[da.i];
                        if (sa.dst == a && sa.val && sa.val->op == Op::Const && sa.val->size == 8 && sa.val->k >= 0x80000000ull && sa.val->k <= 0xFFFFFFFFull) { hi = true; continue; }
                    }
                    other = true;
                    w = std::max(w, RetWidth(fn, defs, VarE(a, fn.vars[a].size)));
                }
                --depth;
                if (other && w) return w;
                if (hi && !other) return 8;
            }
        }
    }
    return ValueSize(fn, defs, e);
}
// (x & ~mask_n) | ZExt(v_n) with x carrying no value of ours (setcc al; ret) -> ZExt(v)
// (x & ~mask_m) | low  /  x & ~mask_m  ->  m and the low part
bool MergeLow(const EP& e, uint8_t& m, EP& low) {
    auto maskW = [&](const EP& c) -> uint8_t { if (c->op != Op::Const) return 0; for (uint8_t n : { 1, 2, 4 }) if (c->k == (~MaskOf(n) & MaskOf(e->size))) return n; return 0; };
    if (e->op == Op::And && (m = maskW(e->a[1]))) { low = Cst(0, m); return true; }
    if (e->op == Op::Or && e->a[0]->op == Op::And && (m = maskW(e->a[0]->a[1]))) {
        const EP& k = e->a[1];
        if (k->op == Op::ZExt && k->a[0]->size <= m) { low = k->a[0]; return true; }
        if (k->op == Op::Const && k->k <= MaskOf(m)) { low = Cst(k->k, m); return true; }
    }
    return false;
}

// SETcc into a call-clobbered register followed by CMOV r32 and a return. Only
// the low part of the selected register is defined. The other arm must fit it.
static EP NarrowSelect(const EP& value) {
    EP sel = value;
    if (sel->op == Op::ZExt && sel->size == 8 && sel->a[0]->size == 4) sel = sel->a[0];
    if (sel->op != Op::Ite) return nullptr;
    for (int i : { 1, 2 }) {
        const EP& arm = sel->a[i];
        const EP& other = sel->a[3 - i];
        uint8_t width; EP low;
        if (arm->op != Op::Or || !MergeLow(arm, width, low) || width > 2 ||
            other->op != Op::Const || other->k > MaskOf(width)) continue;
        EP high = arm->a[0]->a[0];
        while (high->op == Op::Low || high->op == Op::ZExt) high = high->a[0];
        if (high->op != Op::Undef) continue;
        if (low->size < width) low = Mk(Op::ZExt, width, { low });
        EP c = Cst(other->k, width);
        return Mk(Op::Ite, width, { sel->a[0], i == 1 ? low : c, i == 1 ? c : low });
    }
    return nullptr;
}

// A merge rewrite discards the high part x of `(x & ~m) | low`. If x performs a
// call, the call must survive as its own statement before the return.
bool KeepEffects(Block& B, const EP& x) {
    if (!x || !HasSideEffects(x)) return true;
    EP c = x;
    while (c->op == Op::Low || c->op == Op::ZExt || c->op == Op::SExt) c = c->a[0];
    Stmt s; s.k = SK::Call; s.val = c; s.ip = c->op == Op::Call ? c->ip : B.t.ip; s.dst = -1;   // an expression statement
    B.st.push_back(s);
    return true;
}
EP HighPart(const EP& e) {   // x of (x & ~m) | low  /  x & ~m
    if (e->op == Op::And) return e->a[0];
    if (e->op == Op::Or && e->a[0]->op == Op::And) return e->a[0]->a[0];
    return nullptr;
}

// MergeLow through copies and phis: every value reaching e is a low-part merge
// (`xor al,al` / `mov al,1` on an rax nobody set) of at most m bytes.
// set while InferSignature re-checks the return paths of a function whose other paths write only al / ax (`mov al, 1`):
// then `xor al, al` over a value it computed is the same narrow write, not arithmetic
static thread_local bool g_mergeLenient = false;
bool MergeWidth(const Function& fn, const std::vector<DefSite>& defs, const EP& e, uint8_t& m, std::vector<char>& seen, uint8_t lowRaxWrite) {
    EP low; uint8_t w;
    if (MergeLow(e, w, low)) {
        // `xor eax, eax; ...; setne al`: the part kept around al is a known ZERO -- the whole register is defined (MSVC's int
        // idiom; a bool/char return writes `xor al, al`). Not a narrow write (VariantCommand_CanProcess is int)
        EP hi = e->a[0]->op == Op::And ? e->a[0]->a[0] : nullptr;
        for (int hop = 0; hop < 6 && hi && hi->op == Op::Var; ++hop) {
            DefSite d = defs[(int)hi->k];
            if (d.b < 0) break;
            const Stmt& ds = fn.b[d.b].st[d.i];
            if (ds.k != SK::Assign || ds.dst != (int)hi->k || !ds.val) break;
            hi = ds.val;
        }
        if (hi && hi->op == Op::Const && (hi->k & MaskOf(hi->size)) == 0) return false;
        // a plain `x & ~0xFF / ~0xFFFF` (no written low part) is a merge only over a LEFTOVER x (a register this function never
        // set, as StripMerge requires); over a value it computed it is arithmetic -- the data array's 64K page rounding
        // `(p + 0xFFFF) & ~0xFFFF` passed to memory_set_protection narrowed to (unsigned __int16), every page stayed read-only
        if (e->op == Op::And) {
            const EP& x = e->a[0];
            // `xor al, al` over a register nothing set: the leftover itself (sub_140A75880's return false)
            if (x->op == Op::Undef) { m = std::max(m, w); return true; }
            // A saved entry RSP left in RAX by the prologue is incidental on
            // the false path. A full-width AND used for alignment stays wide.
            if (g_mergeLenient && lowRaxWrite == w && x->op == Op::StackAddr && x->k == 0) {
                m = std::max(m, w); return true;
            }
            if (x->op != Op::Var) return false;
            std::vector<char> s2(fn.vars.size(), 0);
            if (Meaningful(fn, defs, (int)x->k, s2) && !g_mergeLenient) {
                // ... or over a value that is itself narrow (sub_140A4FF20: `v1 & ~0xFF` over a bool callee's result).
                // The caller's `seen` is shared: a loop phi feeding `v & ~0xFF` back into itself recursed forever with a
                // fresh one (decompile-all workers died of stack overflow, signal 11, on thousands of functions); a cycle
                // that never reaches a narrow write leaves m2 0 -- arithmetic, not a merge
                uint8_t m2 = 0;
                if (!MergeWidth(fn, defs, x, m2, seen) || !m2) return false;
            }
        }
        m = std::max(m, w); return true;
    }
    // a small constant path (`xor eax, eax` = return false beside `mov al, 1`) is COMPATIBLE with a merged width but never
    // sets one: it adds no width (m stays), so only functions where some path really writes just al/ax narrow -- an
    // all-constant `mov eax, 1` / `xor eax, eax` function stays int (OpenSSL's 0/1 returns: 461 regressed when it set 1)
    if (e->op == Op::Const && e->size <= 8) return (e->k & MaskOf(e->size)) <= 0xFF;
    // `xor al, al` over whatever rax held: the merge with a ZERO low part simplifies to `x & ~0xFF` (no `| low` left). The
    // low byte is written (0) and the rest is the leftover -- a narrow write like any other (sub_140A4FF20's `return false`
    // beside a bool callee's result returned __int64 `v1 & ~0xFF`)
    if (e->op == Op::And && e->a.size() == 2 && e->a[1]->op == Op::Const && e->size >= 4) {
        for (uint8_t n : { 1, 2 })
            if ((e->a[1]->k & MaskOf(e->size)) == (~MaskOf(n) & MaskOf(e->size))) {
                EP hi = e->a[0];   // (a known-zero upper part is a full-width 0, MSVC's int idiom -- as for MergeLow above)
                if (hi->op == Op::Const && (hi->k & MaskOf(hi->size)) == 0) return false;
                // (unreachable for a computed hi: MergeLow above matches every `x & ~0xFF / ~0xFFFF` first)
                m = std::max(m, n); return true;
            }
    }
    // a call whose result is a char / short (its callee's summary sized it): that width, written by the callee
    if (e->op == Op::Call && (e->size == 1 || e->size == 2)) { m = std::max(m, e->size); return true; }
    if ((e->op == Op::ZExt || e->op == Op::SExt) && e->a[0]->op == Op::Call && e->a[0]->size <= 2) { m = std::max(m, e->a[0]->size); return true; }
    if (e->op != Op::Var) return false;
    int v = (int)e->k;
    if (seen[v]) return true;
    seen[v] = 1;
    DefSite d = defs[v];
    if (d.b < 0) return false;
    const Stmt& s = fn.b[d.b].st[d.i];
    if (s.k == SK::Phi) { for (int a : s.phi) if (!MergeWidth(fn, defs, VarE(a, fn.vars[a].size), m, seen)) return false; return true; }
    if ((s.k == SK::Assign || s.k == SK::Call) && s.dst == v && s.val) return MergeWidth(fn, defs, s.val, m, seen, s.lowRaxWrite);   // (a call keeping its clobbers stays SK::Call)
    return false;
}

EP StripMerge(const Function& fn, const std::vector<DefSite>& defs, const EP& e) {
    if (e->op == Op::And && e->a[1]->op == Op::Const && e->a[0]->op == Op::Var) {   // (x & ~0xFF): al = 0
        for (uint8_t n : { 1, 2, 4 }) if (e->a[1]->k == (~MaskOf(n) & MaskOf(e->size))) {
            std::vector<char> seen(fn.vars.size(), 0);
            if (!Meaningful(fn, defs, (int)e->a[0]->k, seen)) return Mk(Op::ZExt, e->size, { Cst(0, n) });
        }
    }
    if (e->op != Op::Or || e->a[0]->op != Op::And || e->a[1]->op != Op::ZExt || e->a[0]->a[1]->op != Op::Const) return e;
    const EP& x = e->a[0]->a[0]; uint8_t n = e->a[1]->a[0]->size;
    if (e->a[0]->a[1]->k != (~MaskOf(n) & MaskOf(e->size))) return e;
    std::vector<char> seen(fn.vars.size(), 0);
    if (x->op == Op::Var && Meaningful(fn, defs, (int)x->k, seen)) return e;
    return e->a[1];
}
} // namespace

bool IsLane0Broadcast(const EP& e) {
    return e->op == Op::Intrin && e->name == "_mm_shufps" && e->a.size() == 3 && e->a[2]->op == Op::Const &&
           (e->a[2]->k & 0xFF) == 0 && ExprEq(e->a[0], e->a[1]);
}

int LowLaneRead(const EP& e, int v, const std::function<int(int)>& web) {
    int r = 0;
    auto join = [&](int x) { if (x == 0) return; r = (r == 0 || r == x) ? x : -1; };
    std::function<void(const EP&, int)> go = [&](const EP& x, int ctx) {
        if (r < 0) return;
        if (x->op == Op::Var) { if ((web ? web((int)x->k) : (int)x->k) == v) join(ctx ? ctx : -1); return; }
        if (x->op == Op::Low && (x->size == 4 || x->size == 8)) { go(x->a[0], x->size); return; }
        if (IsLane0Broadcast(x)) { go(x->a[0], 4); return; }
        for (auto& k : x->a) go(k, 0);
    };
    go(e, 0);
    return r;
}

void RefineLaneParam(Function& fn, ParamInfo& p) {
    if (!p.isFloat || p.size != 16 || p.var < 0 || p.hva || p.slot == fn.hvaParam || fn.importSig) return;
    int lane = 0;
    auto see = [&](EP& e) {
        int width = LowLaneRead(e, p.var);
        if (width && lane != -1) lane = !lane || lane == width ? width : -1;
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Phi && std::find(s.phi.begin(), s.phi.end(), p.var) != s.phi.end()) return;
            ForEachExpr(s, see);
            if (lane < 0) return;
        }
        ForEachExpr(B.t, see);
        if (lane < 0) return;
    }
    if (lane == 4 || lane == 8) p.size = (uint8_t)lane;
}

// The returned xmm0 is BUILT from more than one lane: `unpcklps xmm0, xmm1` (__libm_sse2_sincosf_ hands back sin in lane
// 0 and cos in lane 1), movlhps, insertps, a two-source shuffle. Declared `float`, the C return keeps lane 0 and the
// caller's lane-1 read becomes `_mm_shuffle_ps(_mm_set_ss(v), ...)` -- 0: every rebuilt sincos returned cos = 0.
// A scalar op's upper lanes are leftovers, not a result; only a lane combiner says the whole register is the value.
static bool LaneBuiltReturn(const Function& fn, const std::vector<DefSite>& defs, const EP& e, std::vector<char>& seen, int d = 0) {
    if (!e || d > 8) return false;
    if (e->op == Op::Var) {
        int v = (int)e->k;
        if (v < 0 || (size_t)v >= seen.size() || seen[v]) return false;
        seen[v] = 1;
        DefSite ds = defs[v];
        if (ds.b < 0) return false;
        const Stmt& st = fn.b[ds.b].st[ds.i];
        if (st.k == SK::Phi) { for (int a : st.phi) if (LaneBuiltReturn(fn, defs, VarE(a, fn.vars[a].size), seen, d + 1)) return true; return false; }
        return st.k == SK::Assign && st.dst == v && LaneBuiltReturn(fn, defs, st.val, seen, d + 1);
    }
    // a whole 16-byte load (movaps/movups xmm0, [mem]) is a vector: MSVC loads a scalar result with movss/movsd.
    // __sse2_sinf4 (0x917F50) fills four lanes in a stack array and returns `movaps xmm0, [rsp+0x100]`; typed float,
    // __libm_sse2_sincosf_'s large-angle tail lost cos (lane 1) -- every rebuilt sincosf(|x| >= 2^-13) gave cos = 0.
    if (e->op == Op::Load && e->size == 16) return true;
    if (e->op == Op::Call && e->size == 16 && e->ty == Ty::Float) return true;   // a vector function's result handed on
    if (e->op != Op::Intrin || e->size != 16) return false;
    const std::string& n = e->name;
    // a logical op is a scalar negate / abs on its own (xorps with a sign mask), but over a vector it is one:
    // sinf4's small-angle path returns `pxor xmm0, xmm3` over a packed polynomial (mulps/addps)
    static const char* const kLogic[] = { "_mm_pxor", "_mm_xor_ps", "_mm_xorps", "_mm_xor_si128", "_mm_pand", "_mm_and_ps",
                                          "_mm_andps", "_mm_and_si128", "_mm_por", "_mm_or_ps", "_mm_orps", "_mm_or_si128",
                                          "_mm_pandn", "_mm_andnot_ps", "_mm_andnps", "_mm_andnot_si128" };
    for (const char* k : kLogic)
        if (n == k) {
            // (not through a 16-byte load operand: `xorps xmm0, [sign mask]` negates a scalar -- 0x3460)
            for (auto& a : e->a) if (a->op != Op::Load && LaneBuiltReturn(fn, defs, a, seen, d + 1)) return true;
            return false;
        }
    if (n == "_mm_unpacklo_ps" || n == "_mm_unpackhi_ps" || n == "_mm_unpacklo_pd" || n == "_mm_unpackhi_pd" ||
        n == "_mm_movelh_ps" || n == "_mm_insert_ps" ||   // (the lifter's generic form is "_mm_" + the mnemonic)
        n == "_mm_unpcklps" || n == "_mm_unpckhps" || n == "_mm_unpcklpd" || n == "_mm_unpckhpd" || n == "_mm_movlhps" || n == "_mm_insertps") return true;
    if ((n == "_mm_shuffle_ps" || n == "_mm_shuffle_pd" || n == "_mm_shufps" || n == "_mm_shufpd") && e->a.size() == 3 && !ExprEq(e->a[0], e->a[1])) return true;
    // packed ARITHMETIC (sub_180251B00, a matrix x vector: addps/mulps over broadcast lanes): MSVC computes scalars with
    // the ss/sd forms, so a packed result is a vector (the logical ops are not: xorps/andps negate a scalar float)
    static const char* const kPacked[] = { "add_ps", "sub_ps", "mul_ps", "div_ps", "min_ps", "max_ps", "sqrt_ps",
                                           "add_pd", "sub_pd", "mul_pd", "div_pd", "min_pd", "max_pd", "sqrt_pd",
                                           "addps", "subps", "mulps", "divps", "minps", "maxps", "sqrtps",
                                           "addpd", "subpd", "mulpd", "divpd", "minpd", "maxpd", "sqrtpd" };
    if (n.size() > 4 && n.compare(0, 4, "_mm_") == 0)
        for (const char* k : kPacked) if (n.compare(4, std::string::npos, k) == 0) return true;
    return false;
}

// Is an incoming xmm register, its copies or the values it merges with, ever used as a double: arithmetic, a comparison or a
// conversion on 8 bytes, a `movsd` load or store, an argument a resolved callee takes as a double?
static bool DoubleEvidence(const Function& fn, const std::vector<DefSite>& defs, int param) {
    std::set<int> web{ param };
    for (bool grew = true; grew;) {
        grew = false;
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& st : B.st) {
                if (st.dst < 0 || web.count(st.dst)) continue;
                bool in = false;
                if (st.k == SK::Phi) { for (int a : st.phi) if (web.count(a)) in = true; }
                else if (st.k == SK::Assign && st.val) { const Expr* x = st.val.get(); while ((x->op == Op::Low || x->op == Op::ZExt) && !x->a.empty()) x = x->a[0].get(); in = x->op == Op::Var && web.count((int)x->k); }
                if (in) { web.insert(st.dst); grew = true; }
            }
        }
    }
    auto member = [&](const EP& e) { const Expr* x = e.get(); while (x && x->op == Op::Low && !x->a.empty()) x = x->a[0].get(); return x && x->op == Op::Var && web.count((int)x->k) != 0; };
    bool dbl = false;
    std::function<void(const EP&)> go = [&](const EP& e) {
        if (!e || dbl) return;
        const bool cmp = e->op >= Op::FEq && e->op <= Op::FOrd, conv = e->op == Op::FConv || e->op == Op::FToI || e->op == Op::FToIRound;
        if (IsFloatOp(e->op) || cmp || conv || (e->op == Op::Flags && (FK)e->k == FK::FCmp))
            for (auto& k : e->a) if (k && k->size == 8 && member(k)) dbl = true;
        if (e->op == Op::Intrin && (e->name.find("sd") != std::string::npos || e->name.find("pd") != std::string::npos))
            for (auto& k : e->a) if (k && member(k)) dbl = true;
        if (e->op == Op::Call && !e->guessed)   // (its arguments have the widths of the callee's parameters)
            for (size_t k = 1; k < e->a.size(); ++k) if (e->a[k] && e->a[k]->size == 8 && member(e->a[k])) dbl = true;
        for (auto& k : e->a) go(k);
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& st : B.st) {
            if (st.k == SK::Store && st.val && st.val->size == 8 && member(st.val)) return true;
            ForEachExpr(const_cast<Stmt&>(st), [&](EP& e) { go(e); });
            if (st.k == SK::Phi && st.dst >= 0 && web.count(st.dst))   // what it merges with
                for (int a : st.phi) {
                    if (a < 0 || web.count(a) || defs[a].b < 0) continue;
                    const Stmt& d = fn.b[defs[a].b].st[defs[a].i];
                    const Expr* x = d.dst == a ? d.val.get() : nullptr;
                    while (x && x->op == Op::ZExt && !x->a.empty()) x = x->a[0].get();
                    if (x && x->size == 8 && (x->op == Op::Load || x->op == Op::FConst || x->op == Op::FConv || x->op == Op::IToF || x->op == Op::UToF || IsFloatOp(x->op))) return true;
                }
            if (dbl) return true;
        }
        ForEachExpr(const_cast<Block&>(B).t, [&](EP& e) { go(e); });
    }
    return dbl;
}

// Rust: the return hands back rax and rdx. The pair a call just returned is handed on as that call; a path that leaves rdx as some
// callee left it (`None`) returns one word.
static void JoinPairResults(Function& fn) {
    const auto defs = DefSites(fn);
    for (auto& B : fn.b) {
        if (B.dead || B.t.k != TK::Ret || !B.t.retRows[0]) continue;
        EP second = B.t.retRows[0], first = B.t.retVal; B.t.retRows[0] = nullptr; if (!first) continue;
        if (second->op == Op::Undef) continue;
        if (second->op == Op::Var) {
            std::vector<char> seen(fn.vars.size(), 0); if (!Meaningful(fn, defs, (int)second->k, seen)) continue;
            const DefSite d = defs[(int)second->k]; const Stmt* s = d.b >= 0 ? &fn.b[d.b].st[d.i] : nullptr;
            if (s && d.i > 0 && s->val && s->val->op == Op::Intrin && s->val->name == "!__result" && s->dst == (int)second->k) {
                EP f = first; while (f->op == Op::Low || f->op == Op::ZExt) f = f->a[0];
                const Stmt& c = fn.b[d.b].st[d.i - 1]; if (f->op == Op::Var && c.val && c.val->op == Op::Call && c.dst == (int)f->k) { fn.b[d.b].st[d.i].k = SK::Nop; fn.b[d.b].st[d.i].val = nullptr; fn.b[d.b].st[d.i].dst = -1; continue; }
            }
        }
        B.t.retVal = IntrinE("__results", 8, { first, second });
    }
}

Summary InferSignature(Function& fn) {
    Summary S; S.known = true;
    // return kind
    bool undefIntPath = false;   // some return path's rax is the undefined entry value (ReachesUndef)
    bool anyRet = false, intRet = false, fltRet = false; uint8_t isz = 0, fsz = 0; bool vecRet = false; int intVotes = 0, fltVotes = 0, ambInt = 0, ambFlt = 0;
    bool hiConst = false;   // a path returns a 32-bit write of 0x80000000..0xFFFFFFFF
    auto defs = DefSites(fn);
    uint8_t mergedWidth = 0;
    {   // `setz al; ret` style returns: when every path's value fits the merged width, only that width is returned
        uint8_t mw = 0; bool fits = true;
        for (auto& B : fn.b) {
            if (B.dead || B.t.k != TK::Ret || !B.t.retVal) continue;
            uint8_t m = 0; EP low;
            if (EP sel = NarrowSelect(B.t.retVal)) { mw = std::max(mw, sel->size); continue; }
            { std::vector<char> sn(fn.vars.size(), 0); if (MergeWidth(fn, defs, B.t.retVal, m, sn)) { mw = std::max(mw, m); continue; } }
            // A shared "return false" block may clear AL after merging a loop counter
            // with an uninitialized RAX from the entry path. The upper bits then
            // cannot be part of the result. A mask of a fully defined value still
            // counts at full width (e.g. alignment arithmetic).
            if (B.t.retVal->op == Op::And && MergeLow(B.t.retVal, m, low) && m <= 2) {
                const EP& high = B.t.retVal->a[0];
                if (high->op == Op::Var) {
                    DefSite d = defs[(int)high->k];
                    if (d.b >= 0 && fn.b[d.b].st[d.i].k == SK::Phi) {
                        std::vector<char> sn(fn.vars.size(), 0);
                        if (ReachesUndef(fn, defs, (int)high->k, sn)) { mw = std::max(mw, m); continue; }
                    }
                }
            }
            std::vector<char> seen(fn.vars.size(), 0);
            bool mi = B.t.retVal->op == Op::Var ? Meaningful(fn, defs, (int)B.t.retVal->k, seen) : true;
            uint8_t vs = ValueSize(fn, defs, B.t.retVal);
            if (mi && vs > 0 && vs > 1) {
                fits = false;
                if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] mergewidth 0x%X path op %d size %d vs %d (a0 op %d)\n", fn.rva, (int)B.t.retVal->op, (int)B.t.retVal->size, (int)vs, B.t.retVal->a.empty() ? -1 : (int)B.t.retVal->a[0]->op);
            }
        }
        // some path writes only the low part with a value (`mov al, 1`: an Or-merge with a written low part, or a narrow
        // write over the undefined rax): the function returns that width, and a path that is `xor al, al` over a value it
        // computed (sub_14025D7E0 / sync_action_can_be_initiated_by: the high part is a call's leftover result) is the
        // same narrow write. Re-check every path leniently (the page-rounding `(p + 0xFFFF) & ~0xFFFF` case has no such path)
        if (!fits || !mw) {
            bool written = false;
            std::vector<char> wseen(fn.vars.size(), 0);
            std::function<bool(const EP&)> writes = [&](const EP& r) -> bool {   // through copies and phis
                if (!r) return false;
                uint8_t mm; EP lo;
                if (r->op == Op::Or && r->a.size() == 2 && r->a[0]->op == Op::And && MergeLow(r, mm, lo)) return true;
                if (r->op == Op::And && r->a.size() == 2 && r->a[0]->op == Op::Undef && MergeLow(r, mm, lo)) return true;
                if (r->op != Op::Var || wseen[(int)r->k]) return false;
                wseen[(int)r->k] = 1;
                DefSite d = defs[(int)r->k];
                if (d.b < 0) return false;
                const Stmt& t = fn.b[d.b].st[d.i];
                if (t.k == SK::Phi) { for (int a : t.phi) if (a >= 0 && writes(VarE(a, fn.vars[a].size))) return true; return false; }
                return t.k == SK::Assign && t.dst == (int)r->k && writes(t.val);
            };
            for (auto& B : fn.b)
                if (!B.dead && B.t.k == TK::Ret && B.t.retVal && writes(B.t.retVal)) written = true;
            if (written) {
                g_mergeLenient = true; bool all = true; uint8_t m2 = 0;
                for (auto& B : fn.b) {
                    if (B.dead || B.t.k != TK::Ret || !B.t.retVal) continue;
                    std::vector<char> sn(fn.vars.size(), 0);
                    if (!MergeWidth(fn, defs, B.t.retVal, m2, sn)) { all = false; break; }
                }
                g_mergeLenient = false;
                if (all && m2) { fits = true; mw = std::max(mw, m2); }
            }
        }
        if (mw && fits) mergedWidth = mw;
        if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] mergewidth 0x%X mw %d fits %d\n", fn.rva, mw, (int)fits);
        if (mw && fits)
            for (auto& B : fn.b) {
                if (B.dead || B.t.k != TK::Ret || !B.t.retVal) continue;
                uint8_t m; EP low;
                if (EP sel = NarrowSelect(B.t.retVal)) {
                    B.t.retVal = Mk(Op::ZExt, B.t.retVal->size, { sel });
                    continue;
                }
                if (MergeLow(B.t.retVal, m, low) && KeepEffects(B, HighPart(B.t.retVal)))
                    B.t.retVal = Mk(Op::ZExt, B.t.retVal->size, { low->size < mw ? Mk(Op::ZExt, mw, { low }) : low });
            }
    }
    for (auto& B : fn.b) {
        if (B.dead || B.t.k != TK::Ret) continue;
        anyRet = true;
        if (B.t.retVal) {
            EP stripped = StripMerge(fn, defs, B.t.retVal);
            if (stripped != B.t.retVal) {
                EP hi = HighPart(B.t.retVal);
                if (!hi || KeepEffects(B, hi)) B.t.retVal = stripped;
            }
        }
        std::vector<char> seen(fn.vars.size(), 0);
        bool mi = false, mf = false;
        if (B.t.retVal) mi = B.t.retVal->op == Op::Var ? Meaningful(fn, defs, (int)B.t.retVal->k, seen) : B.t.retVal->op != Op::Undef;
        std::fill(seen.begin(), seen.end(), 0);
        if (B.t.retXmm) mf = B.t.retXmm->op == Op::Var ? Meaningful(fn, defs, (int)B.t.retXmm->k, seen) : B.t.retXmm->op != Op::Undef;
        // rax undefined on a path into this return (`if (c) assert(...);` then the merge returns the assert's leftover rax):
        // the source returned nothing -- void, not `v = 0; if (c) v = assert(...); return v;` (sub_14084E550)
        if (B.t.retVal && B.t.retVal->op == Op::Undef) undefIntPath = true;
        if (mi && B.t.retVal->op == Op::Var) { std::vector<char> su(fn.vars.size(), 0); if (ReachesUndef(fn, defs, (int)B.t.retVal->k, su)) undefIntPath = true; }   // (the vote itself unchanged: decided after it)
        if (mi && IsTlsBlockPointer(fn, B.t.retVal)) mi = false;   // rax left holding the TLS block pointer: a leftover, never a C result
        // both carry something: the later write in the returning block is the return value
        bool allI = true, allF = true;
        if (mi && mf && B.t.retVal->op == Op::Var && B.t.retXmm->op == Op::Var) {
            std::vector<char> s1(fn.vars.size(), 0), s2(fn.vars.size(), 0);
            allI = AllMeaningful(fn, defs, (int)B.t.retVal->k, s1); allF = AllMeaningful(fn, defs, (int)B.t.retXmm->k, s2);
        }
        // rax used as a scratch pointer right before the return (`mov rax, [rsp+50h]; or dword [rax], -1; ret`
        // after `movaps xmm0, xmm3`): xmm0 is the value
        // (not `return this;` through a register parameter: `mov rax, rcx; mov [rax], ...; ret` is common)
        bool raxScratch = false;
        bool regParam = B.t.retVal && B.t.retVal->op == Op::Var && fn.vars[(int)B.t.retVal->k].version == 0 &&
                        fn.locs[fn.vars[(int)B.t.retVal->k].loc].kind == LocKind::Reg;
        if (mi && mf && B.t.retVal && !regParam)
            for (auto& st : B.st) if (st.k == SK::Store && st.addr && ExprEq(st.addr, B.t.retVal)) raxScratch = true;
        // xmm0 last held a block of memory being copied (`movups xmm0, [rbx+20h]; movups [rdi+60h], xmm0`) while rax was
        // set to the object (`mov rax, rdi`): a copy temporary, not a result. sub_180882C50 (a constructor) was typed
        // `float`, its callers dropped the `this` it returns, and the rebuilt UI walked a null node out of a Forge game.
        bool xmmCopyTemp = false;
        if (mf && B.t.retXmm->op == Op::Var) {
            // the values reaching the return (through phis): each leaf a 16-byte load (or a zero, or xmm0 as it came in),
            // and every use of any of them (the phis' too) a store of that very value, at least one somewhere
            std::vector<int> work{ (int)B.t.retXmm->k }; std::set<int> clo; bool ok = true, any = false;
            std::vector<EP> scalarLeaves;   // the scalar values copied (a propagated constant is stored as itself, not as the var)
            while (!work.empty() && ok) {
                int xv = work.back(); work.pop_back();
                if (!clo.insert(xv).second) continue;
                DefSite d = defs[xv];
                if (d.b < 0) continue;   // xmm0 as it came in (a path that leaves it alone): neutral
                const Stmt& ds = fn.b[d.b].st[d.i];
                if (ds.k == SK::Phi && ds.dst == xv) { for (int q : ds.phi) if (q >= 0) work.push_back(q); continue; }
                // (or the zero a `xorps xmm0, xmm0` clears memory with: `movups [rcx], xmm0`)
                bool zero16 = ds.val && ds.val->size == 16 && ((ds.val->op == Op::Const && ds.val->k == 0) || ds.val->op == Op::Undef || (ds.val->op == Op::Intrin && ds.val->name == "_mm_setzero_ps"));
                bool load16 = ds.val && ds.val->op == Op::Load && ds.val->size == 16;
                // ...or any whole-register vector result (`cvttps2dq xmm0, xmm1; movdqa [rsp+50h], xmm0`): sub_180911DB0, the
                // broadphase AABB quantizer, was typed `float`; its xmm0 phi merged the vector into the scalar parameter and
                // the stored max corner kept 8 bytes (max.z = 0: every body overlapped the floor boundary phantom and was deleted)
                bool vec16 = ds.val && ds.val->size == 16 && !zero16 && ds.val->op != Op::Var;
                // ...or a scalar loaded only to be stored (`movsd xmm0, [rip+k]; movsd [rcx+54h], xmm0`, a constant the lifter
                // folds): sub_1807125E4, a struct initializer, became `double` once its callers' `or eax, -1` stopped counting as
                // a rax read, and the float it "returned" grew float parameters up its tail-jump chain (sub_180717F50 HVA3)
                const EP* sv = ds.val ? &ds.val : nullptr; while (sv && ((*sv)->op == Op::Low || (*sv)->op == Op::ZExt) && !(*sv)->a.empty()) sv = &(*sv)->a[0];   // (movsd zero-extends to the register)
                bool scalarCopy = sv && (*sv)->size <= 8 && ((*sv)->op == Op::Load || (*sv)->op == Op::FConst || (*sv)->op == Op::Const);
                if (!(ds.k == SK::Assign && ds.dst == xv && (load16 || zero16 || vec16 || scalarCopy))) ok = false;
                if (load16 || vec16 || scalarCopy) any = true;
                if (scalarCopy) scalarLeaves.push_back(*sv);
            }
            bool stored = false;
            for (auto& B2 : fn.b) {
                if (B2.dead || !ok) continue;
                for (auto& st : B2.st) {
                    if (st.k == SK::Phi) continue;   // (merges inside the closure)
                    if (st.k == SK::Store && st.val && !scalarLeaves.empty()) {   // the copied scalar stored as itself
                        const EP* x = &st.val; while (((*x)->op == Op::Low || (*x)->op == Op::ZExt) && !(*x)->a.empty()) x = &(*x)->a[0];
                        for (auto& lv : scalarLeaves) if (ExprEq(*x, lv) || ((*x)->op == lv->op && (lv->op == Op::FConst || lv->op == Op::Const) && (*x)->k == lv->k && (*x)->f == lv->f)) stored = true;
                    }
                    if (st.k == SK::Assign && st.dst >= 0 && clo.count(st.dst)) continue;   // (a leaf's own definition)
                    bool here = false; ForEachExpr(const_cast<Stmt&>(st), [&](EP& e) { ForEachVar(e, [&](int v) { if (clo.count(v)) here = true; }); });
                    if (!here) continue;
                    bool inAddr = false; if (st.addr) ForEachVar(st.addr, [&](int v) { if (clo.count(v)) inAddr = true; });
                    if (st.k == SK::Store && st.val && st.val->op == Op::Var && clo.count((int)st.val->k) && !inAddr) stored = true;
                    else { ok = false; break; }
                }
                if (ok && B2.t.k != TK::Ret) { bool here = false; ForEachExpr(B2.t, [&](EP& e) { ForEachVar(e, [&](int v) { if (clo.count(v)) here = true; }); }); if (here) ok = false; }
            }
            xmmCopyTemp = ok && any && stored;
        }
        if (!xmmCopyTemp && mf && B.t.retXmm && B.t.retXmm->op != Op::Var) {   // the copied scalar propagated into the return itself
            const EP* rv = &B.t.retXmm; while (((*rv)->op == Op::Low || (*rv)->op == Op::ZExt) && !(*rv)->a.empty()) rv = &(*rv)->a[0];
            if ((*rv)->size <= 8 && ((*rv)->op == Op::FConst || (*rv)->op == Op::Const || (*rv)->op == Op::Load))
                for (auto& B2 : fn.b) {
                    if (B2.dead) continue;
                    for (auto& st : B2.st) {
                        if (st.k != SK::Store || !st.val) continue;
                        const EP* x = &st.val; while (((*x)->op == Op::Low || (*x)->op == Op::ZExt) && !(*x)->a.empty()) x = &(*x)->a[0];
                        if (ExprEq(*x, *rv) || ((*x)->op == (*rv)->op && ((*rv)->op == Op::FConst || (*rv)->op == Op::Const) && (*x)->k == (*rv)->k && (*x)->f == (*rv)->f && (*x)->size == (*rv)->size))
                            xmmCopyTemp = true;
                    }
                }
        }
        // (not when a caller takes xmm0 right after the call: sub_180546138 returns its first parameter's home slot, which its entry
        //  had stored the parameter into; the four-lane pow sub_180917F40 stores the vector it returns)
        if (fn.retFltAtOnce) xmmCopyTemp = false;
        if (xmmCopyTemp) mf = false;   // (never a float result, whatever rax holds: then rax or void decides)
        // `mov rax, r8` (an incoming argument register copied into rax, nothing else done with it) is the return-the-pointer
        // idiom (`return out;` / `return this;`): MSVC has no other reason to copy a parameter into rax. It beats a float
        // temporary still in xmm0 (Matrix_MultiplyPoint3D's last `mulss xmm0, [rcx+8]` was typed the result; 103 callers
        // read rax, the rebuilt one got 0 and the player spawn read through it)
        bool retArgPtr = false;
        if (mi && mf && regParam && !raxScratch) {
            const Loc& l = fn.locs[fn.vars[(int)B.t.retVal->k].loc];
            retArgPtr = l.idx == RCX || l.idx == RDX || l.idx == R8 || l.idx == R9;
        }
        // `mov al, 1` beside a float still in xmm0 is a bool result: MSVC writes al with a constant only to return it. The
        // property getters of the UI data sources (sub_1802D5F90: store the value through the out-parameter, `mov al, 1`,
        // ret) were typed `float` because the float was computed after al; their callers read al = 0 (lookup failed)
        bool boolConst = false;
        if (mi && mf) {
            EP c = B.t.retVal;
            if (c->op == Op::Var) { DefSite d = defs[(int)c->k]; if (d.b >= 0) { const Stmt& s = fn.b[d.b].st[d.i]; if (s.dst == (int)c->k && s.val) c = s.val; } }
            uint8_t m = 0; EP low;
            // (`mov al, 1` over whatever rax held: (rax & ~0xFF) | 1, or the constant byte itself)
            boolConst = (MergeLow(c, m, low) && m == 1 && low && low->op == Op::Const) ||
                        (c->op == Op::Const && c->k <= 0xFF && c->size == 1) ||
                        ((c->op == Op::ZExt || c->op == Op::Low) && c->a[0]->op == Op::Const && c->a[0]->size == 1);   // (after StripMerge)
        }
        // one register is set on every path, the other only on some (an assert call's rax): the first is the value
        if (mi && mf && (retArgPtr || boolConst)) ++intVotes;
        else if (mi && mf && raxScratch) ++fltVotes;
        else if (mi && mf && allI != allF) { if (allF) ++fltVotes; else ++intVotes; }
        else if (mi && mf) {
            uint64_t xi = B.t.xmm0Ip, ri = B.t.raxIp;
            if (xi == ri) {   // neither written in the returning block: the later definition (through phis) wins
                std::vector<char> s1(fn.vars.size(), 0), s2(fn.vars.size(), 0);
                xi = B.t.retXmm->op == Op::Var ? LatestDefIp(fn, defs, (int)B.t.retXmm->k, s1) : 0;
                ri = B.t.retVal->op == Op::Var ? LatestDefIp(fn, defs, (int)B.t.retVal->k, s2) : 0;
            }
            if (xi > ri) ++ambFlt; else ++ambInt;   // (both set on this path: the later write is only a hint)
        }
        else if (mi) ++intVotes; else if (mf) ++fltVotes;
        if (mi) {
            intRet = true;
            // `mov eax, 0FFFFFFFFh` (a 32-bit write, upper half zero) beside int-valued paths is an int -1, not
            // a reason to return 8 bytes (0x8724D0: `return -1` / `return (int)v` / `jmp f` returning int)
            EP c = B.t.retVal;
            if (c->op == Op::Var) { DefSite d = defs[(int)c->k]; if (d.b >= 0) { const Stmt& s = fn.b[d.b].st[d.i]; if (s.dst == (int)c->k && s.val) c = s.val; } }
            if (c->op == Op::Const && c->size == 8 && c->k >= 0x80000000ull && c->k <= 0xFFFFFFFFull) hiConst = true;
            else isz = std::max(isz, RetWidth(fn, defs, B.t.retVal));
        }
        if (mf) { fltRet = true; std::vector<char> sf(fn.vars.size(), 0); uint8_t z = PhiValueSize(fn, defs, B.t.retXmm, sf); if (z <= 8) fsz = std::max(fsz, z); }   // (a 16-byte value is a whole register: no width)
        if (mf && VoidUnreadReturns()) { std::vector<char> sv(fn.vars.size(), 0); if (LaneBuiltReturn(fn, defs, B.t.retXmm, sv)) vecRet = true; }
    }
    if (hiConst && isz != 4) isz = 8;   // only constants, or wider paths: 0xFFFFFFFF reads best as 64-bit
    // callers read rax but never xmm0: rax is the result (a struct copy through xmm0 then `jmp f` returning
    // f's rax is an int return, not a float one -- 0x1A3CC). Not the other way: an xmm0 read after the call
    // is as often the caller's own float as a result (0x60EA60)
    if (intVotes == fltVotes) { intVotes += ambInt; fltVotes += ambFlt; }   // paths where only one register carries a value decide first
    if (fn.retFltUnread && !fn.retIntUnread) fltVotes = -1;
    if (fn.retIntUnread && !fn.retFltUnread && fltRet) {   // callers read no rax (a leftover cursor): a float accumulated in a loop is the result
        bool acc = false;
        // vars a value is computed from, through phis and the operands of its definition
        auto reach = [&](int v0) {
            std::set<int> seen; std::vector<int> st{ v0 };
            std::function<void(const EP&)> ops = [&](const EP& e) { if (e->op == Op::Var) st.push_back((int)e->k); for (auto& k : e->a) ops(k); };
            while (!st.empty()) {
                int v = st.back(); st.pop_back();
                if (v < 0 || !seen.insert(v).second) continue;
                DefSite d = defs[v];
                if (d.b < 0) continue;
                const Stmt& t = fn.b[d.b].st[d.i];
                if (t.k == SK::Phi && t.dst == v) for (int a : t.phi) st.push_back(a);
                else if (t.k == SK::Assign && t.dst == v && t.val) ops(t.val);
            }
            return seen;
        };
        for (auto& B : fn.b) {
            if (B.dead || B.t.k != TK::Ret || !B.t.retXmm || B.t.retXmm->op != Op::Var) continue;
            std::set<int> S = reach((int)B.t.retXmm->k);
            for (int p : S) {   // a phi of the result whose value feeds an FP operation that feeds it back (`addsd xmm0, xmm1` in a loop)
                DefSite dp = defs[p];
                if (dp.b < 0 || fn.b[dp.b].st[dp.i].k != SK::Phi) continue;
                std::set<int> R = reach(p);
                for (int w : R) {
                    DefSite dw = defs[w];
                    if (dw.b < 0) continue;
                    const Stmt& t = fn.b[dw.b].st[dw.i];
                    if (t.k != SK::Assign || t.dst != w || !t.val) continue;
                    Op o = t.val->op;
                    if (o != Op::FAdd && o != Op::FSub && o != Op::FMul && o != Op::FDiv) continue;
                    std::function<bool(const EP&)> uses = [&](const EP& e) { if (e->op == Op::Var && (int)e->k == p) return true; for (auto& k : e->a) if (uses(k)) return true; return false; };
                    if (uses(t.val)) acc = true;
                }
            }
        }
        if (acc) intVotes = -1;
    }
    // Callers read xmm0 as the result and none really reads rax (RetUse): the return is the float,
    // even when the body's int candidate out-votes it (a deliberate `mov eax` nobody reads, or a value
    // meaningful on more paths than the float). Guarded by fltRet, so it only promotes a float the body
    // actually returns; never invents or voids one. Conservative on purpose (requires !intReallyRead),
    // so mixed-return functions that truly hand back rax stay int.
    // A result computed only to be returned (every use of it, and of what it is computed from, flows into the return and
    // nowhere else: no store, no call argument, no branch) is the source's: MSVC deletes such a computation in a void
    // function. The callers' evidence (no rax read; xmm0 read) is weak where they are virtual calls -- the checksum of
    // c_game_state_consumer_datum_array::vf5 (sub_1405AB790) was voided and its hash loop vanished with it.
    bool computedRet = false;
    {
        const size_t nv = fn.vars.size();
        std::vector<char> inD(nv, 1);                     // still "only used toward the return"
        std::vector<std::vector<int>> usedBy(nv);         // var -> the vars whose definitions read it (-1: an escaping use)
        auto addUses = [&](const EP& e, int ctx) { if (e) ForEachVar(e, [&](int v) { if (v >= 0 && (size_t)v < nv) usedBy[v].push_back(ctx); }); };
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& st : B.st) {
                if (st.k == SK::Phi) { for (int a : st.phi) if (a >= 0 && (size_t)a < nv) usedBy[a].push_back(st.dst); continue; }
                if (st.k == SK::Assign && st.dst >= 0 && st.val && !HasSideEffects(st.val)) { addUses(st.val, st.dst); continue; }
                ForEachExpr(const_cast<Stmt&>(st), [&](EP& e) { addUses(e, -1); });
            }
            if (B.t.k == TK::Ret) { addUses(B.t.retVal, -2); addUses(B.t.retXmm, -1); }
            else { Term t2 = B.t; ForEachExpr(t2, [&](EP& e) { addUses(e, -1); }); }
        }
        for (bool ch = true; ch;) {
            ch = false;
            for (size_t v = 0; v < nv; ++v) {
                if (!inD[v]) continue;
                for (int u : usedBy[v]) if (u == -1 || (u >= 0 && !inD[u])) { inD[v] = 0; ch = true; break; }
            }
        }
        auto defs2 = DefSites(fn);
        for (auto& B : fn.b) {
            if (B.dead || B.t.k != TK::Ret || !B.t.retVal || B.t.retVal->op != Op::Var) continue;
            int v = (int)B.t.retVal->k;
            if (v < 0 || (size_t)v >= nv || !inD[v]) continue;
            // the value itself, through phis, is an arithmetic result of this function (not a call's, a constant, a parameter)
            std::vector<int> st{ v }; std::set<int> seen;
            while (!st.empty() && !computedRet) {
                int x = st.back(); st.pop_back();
                if (!seen.insert(x).second) continue;
                if (x < 0 || (size_t)x >= nv || !inD[x]) continue;   // (each value on the way only toward the return too: a counter
                                                                     //  that is also stored / tested is a leftover, sub_140934250)
                DefSite d = defs2[x];
                if (d.b < 0) continue;
                const Stmt& ds = fn.b[d.b].st[d.i];
                if (ds.k == SK::Phi) { for (int a : ds.phi) if (a >= 0) st.push_back(a); continue; }
                if (ds.k == SK::Assign && ds.dst == x && ds.val) {
                    EP e = ds.val;
                    while ((e->op == Op::ZExt || e->op == Op::SExt || e->op == Op::Low) && e->a.size() == 1) e = e->a[0];
                    if (e->op == Op::Var) { st.push_back((int)e->k); continue; }
                    // a computation of ours: not a call's result (a passed-on value), a constant, an undefined register or the frame's
                    // address (`mov rax, rsp` of the prologue, still there on the short path)
                    if (e->op != Op::StackAddr && e->op != Op::Call && e->op != Op::Const && e->op != Op::Undef && e->op != Op::Load) computedRet = true;
                }
            }
            if (computedRet) break;
        }
    }
    fn.computedRet = computedRet;
    if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] computedret 0x%X %d intRet %d fltRet %d unread %d\n", fn.rva, (int)computedRet, (int)intRet, (int)fltRet, (int)fn.retIntUnread);
    if (fn.retFloatByCallers && fltRet && !computedRet) { intRet = false; intVotes = -1; }
    // no caller reads rax: the int candidate is out BEFORE the vote, or a float the callers do read lost to it and then the int
    // went too -- void (the CRT's _atof_l: xmm0 set on both paths, rax a call's leftover; every caller stored 0.0)
    if (fn.retIntUnread && fltRet && !fn.retFltUnread && !computedRet) intRet = false;
    if (fn.retFltAtOnce && fltRet && fn.retIntUnread) intRet = false;
    const bool fltCand = fltRet;   // (before the vote: a float the int out-voted)
    // direct callers read rax right after the call and none xmm0: rax is the result, whatever scratch the body left in xmm0. (Havok's
    // closest-point helper sub_180903270 returns its clamp flags in eax; typed float, all three callers tested 0 instead and the
    // distance search never ended)
    if (intRet && fn.retIntByCallers) fltVotes = -1;
    if (fltVotes > intVotes) intRet = false; else if (intRet) fltRet = false;
    if (fn.retIntUnread && !computedRet) intRet = false;   // no caller reads rax (RetUse.h): void -- unless computed only to be returned
    // a path returns the undefined rax: the source returned nothing on it, so nothing anywhere -- unless a float was a candidate
    // (the int then only out-voted it; voiding the int let a copy temporary in xmm0 become a `double` result: sub_14020ACD0)
    // (but not when a direct caller's code reads rax after calling it: the result exists, and the "undefined" path is one
    //  dc cannot see through -- FMOD's MemPool::alloc sub_140F067A0 went void, and its callers' `p = alloc(..); if (!p)`
    //  read an undefined rax, printed 0: `*a1 = 0; if (0 == 0) return 0x1199;`)
    if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] retvoid 0x%X undefIntPath %d fltCand %d intRet %d directRead %d\n", fn.rva, (int)undefIntPath, (int)fltCand, (int)intRet, (int)fn.retDirectRead);
    if (undefIntPath && !fltCand && !fn.retDirectRead) intRet = false;
    if (intRet) {   // a result that can be the address of a frame slot is a leftover register (a returned local's address dangles): void
        bool any = false, allFrame = false;  // (a result that is the frame address on any path)
        for (auto& B : fn.b) {
            if (B.dead || B.t.k != TK::Ret) continue;
            any = true;
            std::set<int> seenV;
            std::function<bool(const EP&)> frameVal;
            std::function<bool(int)> frameVar = [&](int v) -> bool {
                if (!seenV.insert(v).second) return false;
                DefSite d = defs[v];
                if (d.b < 0) return false;
                const Stmt& t = fn.b[d.b].st[d.i];
                if (t.k == SK::Phi && t.dst == v) { for (int a : t.phi) if (frameVar(a)) return true; return false; }
                return t.k == SK::Assign && t.dst == v && frameVal(t.val);
            };
            frameVal = [&](const EP& v) -> bool {
                if (!v) return false;
                if (v->op == Op::StackAddr) return true;
                return v->op == Op::Var && frameVar((int)v->k);
            };
            if (frameVal(B.t.retVal)) { allFrame = true; break; }
        }
        if (any && allFrame) intRet = false;
    }
    if (fn.retFltUnread) fltRet = false;
    if (fltRet && !intRet && fn.retIntUnread && !fn.retFltAtOnce && VoidUnreadReturns() && ReturnsUntouchedXmm0(fn, defs)) fltRet = false;
    if (fn.retPair && anyRet) { intRet = true; fltRet = false; }   // (rax too, whatever became of it: `(a, b)` of which callers read only b)
    S.noReturn = !anyRet;
    if (intRet) { S.retSize = isz ? std::min<uint8_t>(isz, 8) : 8; if (mergedWidth) S.retSize = std::min(S.retSize, mergedWidth); }
    // no caller reads more than eax: an int result. Only for a computed value: a returned pointer, load or call result
    // keeps its width (a rebuilt function must hand back the same 64 bits whatever its callers read)
    if (intRet && fn.retIntNarrow && S.retSize > 4 && !fn.retPair) {
        std::vector<char> seen(fn.vars.size(), 0);
        std::function<bool(const EP&)> computed = [&](const EP& e) -> bool {
            switch (e->op) {
            case Op::Const: return true;
            case Op::ZExt: case Op::SExt: case Op::Low: return computed(e->a[0]);
            case Op::Add: case Op::Sub: case Op::Mul: case Op::Shl: case Op::Shr: case Op::Sar: case Op::And: case Op::Or:
            case Op::Xor: case Op::Neg: case Op::Not: case Op::SDiv: case Op::UDiv: case Op::SRem: case Op::URem: return true;
            case Op::Ite: return computed(e->a[1]) && computed(e->a[2]);
            case Op::Var: {
                int v = (int)e->k;
                if (seen[v]) return true;
                seen[v] = 1;
                DefSite d = defs[v];
                if (d.b < 0) return false;
                const Stmt& st = fn.b[d.b].st[d.i];
                if (st.k == SK::Phi) { for (int a : st.phi) if (!computed(VarE(a, fn.vars[a].size))) return false; return true; }
                return st.dst == v && st.val && computed(st.val);
            }
            default: return false;
            }
        };
        bool ok = true;
        for (auto& B : fn.b) if (!B.dead && B.t.k == TK::Ret && B.t.retVal && !computed(B.t.retVal)) ok = false;
        if (ok) S.retSize = 4;
    }
    else if (fltRet) {
        if (fsz == 0) {   // the result is a whole-register copy (`movaps xmm0, xmm1`): the width its source is used with (a double parameter handed back)
            for (auto& B : fn.b) {
                if (B.dead || B.t.k != TK::Ret || !B.t.retXmm || B.t.retXmm->op != Op::Var) continue;
                EP v = B.t.retXmm;
                for (int hop = 0; hop < 8 && v->op == Op::Var; ++hop) {
                    DefSite d = defs[(int)v->k];
                    if (d.b < 0) break;
                    const Stmt& st = fn.b[d.b].st[d.i];
                    if (st.k != SK::Assign || st.dst != (int)v->k || !st.val || st.val->op != Op::Var) break;
                    v = st.val;
                }
                if (v->op != Op::Var) continue;
                int root = (int)v->k; uint8_t w = 0;
                std::function<void(const EP&)> scanw = [&](const EP& e) {
                    if (e->op == Op::Low && e->a[0]->op == Op::Var && (int)e->a[0]->k == root && (e->size == 4 || e->size == 8)) w = std::max(w, e->size);
                    for (auto& k : e->a) scanw(k);
                };
                for (auto& B2 : fn.b) { if (B2.dead) continue; for (auto& st2 : B2.st) ForEachExpr(st2, [&](EP& e) { scanw(e); }); ForEachExpr(B2.t, [&](EP& e) { scanw(e); }); }
                fsz = std::max(fsz, w);
            }
        }
        S.retSize = vecRet ? 16 : (fsz == 4 || fsz == 8) ? fsz : 4; S.retFloat = true;
        if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] fltret 0x%X fsz %d vec %d void %d\n", fn.rva, fsz, (int)vecRet, (int)VoidUnreadReturns());
    }
    // no ret in the body: whatever a caller that goes on after the call returns is the callee's rax -- C's
    // `int f()` (`return lua_error(L);`); declared void, that return would not compile
    else if (S.noReturn && !fn.retIntUnread) S.retSize = 4;   // (no caller reads rax at all: it stays void)
    // a __vectorcall HVA result (XMMatrixMultiply: four rows in xmm0-xmm3): callers read the rows (RetUse HvaRowsRead) and every
    // return hands back a value of this function's in each of them -- a float return, then, of retHva whole registers
    uint8_t hvaRows = 0;
    if (S.retFloat && fn.retHvaRows >= 2) {
        int n = std::min(fn.retHvaRows, 4); bool ok = true, anyRet2 = false;
        for (auto& B : fn.b) {
            if (B.dead || B.t.k != TK::Ret) continue;
            anyRet2 = true;
            for (int k = 1; k < n && ok; ++k) {
                const EP& r = B.t.retRows[k - 1];
                std::vector<char> sr(fn.vars.size(), 0);
                if (!r || !(r->op == Op::Var ? Meaningful(fn, defs, (int)r->k, sr) : r->op != Op::Undef)) ok = false;
            }
        }
        if (ok && anyRet2) { hvaRows = (uint8_t)n; S.retSize = 16; }
    }
    S.retHva = hvaRows;
    if (getenv("REVERSEME_DC_TRACE") && fn.retHvaRows) fprintf(stderr, "[dc] hva-ret 0x%X callers-read %d rows -> %d\n", fn.rva, fn.retHvaRows, (int)hvaRows);
    for (auto& B : fn.b) {
        if (B.dead || B.t.k != TK::Ret) continue;
        for (int k = 1; k <= 3; ++k) {   // rows that are not the result: dropped like an unreturned xmm0 (their calls kept)
            EP& r = B.t.retRows[k - 1];
            if (r && k >= hvaRows && !(k == 1 && fn.retPair && intRet)) { KeepEffects(B, r); r = nullptr; }
        }
        // a return register that carries no value may still hold a propagated call: keep the call
        if (!intRet) { KeepEffects(B, B.t.retVal); B.t.retVal = nullptr; }
        else if (B.t.retVal && B.t.retVal->size > S.retSize) B.t.retVal = Simplify(Mk(Op::Low, S.retSize, { B.t.retVal }));
        if (!S.retFloat) { KeepEffects(B, B.t.retXmm); B.t.retXmm = nullptr; }
        else B.t.retXmm = Simplify(Mk(Op::Low, S.retSize, { B.t.retXmm }));
    }
    fn.retPair = S.retPair = fn.retPair && intRet;
    if (S.retPair) { JoinPairResults(fn); S.retSize = 8; }
    NarrowSignMasks(fn);   // a returned float's `-x` reads only lane 0 of x now that the return is narrowed
    DeadCodeElim(fn);
    UseInfo U = ComputeUses(fn);
    // parameter use widths: Low(n, v) -> n, bare v -> its size
    std::vector<uint8_t> width(fn.vars.size(), 0);
    auto scan = [&](const EP& root) {
        std::function<void(const EP&)> go = [&](const EP& e) {
            // `(v & ~0xFF) | b` (mov r9b, dil / neg r9b) rebuilds the register around a new low byte: the upper bytes of v pass
            // through, nobody reads them. Counted as an 8-byte read, the phi of such a merge widened its parameter to __int64
            // through the phi propagation below -- sub_1801921E0's `char` flag in r9 became `__int64 a4`, and 900+ callers'
            // leftover upper r9 bytes counted as arguments (equiv call-arg-r9, 2026-11-13)
            if (e->op == Op::And && e->a.size() == 2 && e->a[0]->op == Op::Var && e->a[1]->op == Op::Const) {
                uint64_t m = e->a[1]->k, full = e->size >= 8 ? ~0ull : ((1ull << (8 * e->size)) - 1);
                for (uint64_t keep : { 0xFFull, 0xFFFFull, 0xFFFFFFFFull })
                    if ((m & full) == (full & ~keep) && (m & keep) == 0) return;
            }
            // ...nor does handing the bare register on to a call whose arguments were only GUESSED (an indirect call): the
            // callee is unknown and the callers set only what this function itself reads -- sub_1801921E0 tests r9b and passes
            // r9 on to a vtable+0x128 call; that forward made the `char` flag `__int64 a4`
            if (e->op == Op::Call && e->guessed) {
                for (size_t k = 0; k < e->a.size(); ++k) {
                    const EP& x = e->a[k];
                    // (but a float loaded from our own stack parameter has the load's width: as the default 8 it was declared double,
                    //  and passing it on converted the bits the caller had stored -- sub_1808C4A90's a5)
                    if (k == 0 || x->op != Op::Var || (x->size == 4 && fn.floatHints.count((int)x->k) && fn.locs[fn.vars[(int)x->k].loc].kind == LocKind::Stack)) go(x);
                }
                return;
            }
            if (e->op == Op::Low && e->a[0]->op == Op::Var) { int v = (int)e->a[0]->k; width[v] = std::max(width[v], e->size); return; }
            if (e->op == Op::Var) { int v = (int)e->k; width[v] = std::max(width[v], e->size); return; }
            for (auto& k : e->a) go(k);
        };
        go(root);
    };
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { scan(e); }); ForEachExpr(B.t, [&](EP& e) { scan(e); }); }
    // a value that only feeds phis (a parameter that is a loop variable's start: `mov ebp, edx` then `add ebp, edi` each round) is
    // as wide as what the phi's own uses read -- not 0, which became 8 below: the 32-bit offset of 0x180004A08 was declared
    // __int64 and added to the pointer with whatever upper half the caller left in rdx (the ABI leaves it undefined)
    for (int it = 0; it < 16; ++it) {
        bool ch = false;
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& s : B.st) {
                if (s.k != SK::Phi || s.dst < 0 || !width[s.dst]) continue;
                // (integer registers only: an xmm phi merges whole 16-byte registers -- its lane widths have their own rules below,
                //  and 16 here made a double parameter `__m128 __vectorcall`; CRT 0x1800D7EDC)
                if (fn.locs[fn.vars[s.dst].loc].kind != LocKind::Reg) continue;
                for (int a : s.phi) if (a >= 0 && a < (int)width.size() && width[a] < width[s.dst]) { width[a] = width[s.dst]; ch = true; }
            }
        }
        if (!ch) break;
    }
    // values used as float operands (`movss xmm0, [rsp+28h]; comiss xmm0, ...` reads a float stack parameter)
    std::vector<char> floatUse(fn.vars.size(), 0);
    for (int v : fn.floatHints) if (v >= 0 && v < (int)floatUse.size()) floatUse[v] = 1;
    {
        std::function<void(const EP&)> go = [&](const EP& e) {
            bool fop = IsFloatOp(e->op) || (e->op >= Op::FEq && e->op <= Op::FOrd) || e->op == Op::FToI || e->op == Op::FToIRound;
            if (e->op == Op::FConv || e->op == Op::IToF || e->op == Op::UToF) fop = e->op == Op::FConv;
            if (e->op == Op::Flags && (FK)e->k == FK::FCmp) fop = true;   // comiss operands (flags not yet folded)
            if (fop) for (auto& k : e->a) { const EP* x = &k; if ((*x)->op == Op::Low) x = &(*x)->a[0]; if ((*x)->op == Op::Var) floatUse[(*x)->k] = 1; }
            for (auto& k : e->a) go(k);
        };
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& s : B.st) {
                ForEachExpr(s, [&](EP& e) { go(e); });
                // a scalar moved into an xmm register (movss xmm0, [rsp+28h]) is a float
                if (s.k == SK::Assign && s.dst >= 0 && s.val && fn.locs[fn.vars[s.dst].loc].kind == LocKind::Xmm && s.val->size <= 8) {
                    const EP* x = &s.val; if ((*x)->op == Op::Low) x = &(*x)->a[0];
                    if ((*x)->op == Op::Var && fn.locs[fn.vars[(*x)->k].loc].kind == LocKind::Stack) floatUse[(*x)->k] = 1;
                }
            }
            ForEachExpr(B.t, [&](EP& e) { go(e); });
        }
    }
    static const int argRegs[4] = { RCX, RDX, R8, R9 };
    constexpr int kSlots = 4 + kMaxStackParams;
    int slotVar[kSlots], slotF[kSlots]; for (int i = 0; i < kSlots; ++i) { slotVar[i] = -1; slotF[i] = 0; }
    for (size_t v = 0; v < fn.vars.size(); ++v) {
        const VarInfo& vi = fn.vars[v];
        if (vi.version != 0 || U.uses[v] == 0) continue;
        const Loc& l = fn.locs[vi.loc];
        int slot = -1; bool f = false;
        if (l.kind == LocKind::Reg) { for (int i = 0; i < 4; ++i) if (argRegs[i] == l.idx) slot = i; }
        else if (l.kind == LocKind::Xmm && l.idx < 4) { slot = (int)l.idx; f = true; }
        else if (l.kind == LocKind::Stack && l.idx >= 0x28 && (l.idx - 0x28) % 8 == 0 && (l.idx - 0x28) / 8 < kMaxStackParams) { slot = 4 + (int)((l.idx - 0x28) / 8); f = floatUse[v] != 0; }
        if (slot < 0 || slot >= kSlots) continue;
        if (slotVar[slot] >= 0 && slotF[slot] == 0) continue;   // integer wins over float on the same slot
        slotVar[slot] = (int)v; slotF[slot] = f;
    }
    int forwardedUnread[4] = { -1, -1, -1, -1 };
    // ...unless the integer register's value only ever reaches the argument list of a call whose arity was GUESSED
    // (through copies and phis): that is this function's guess forwarding a register it never set, not a read.
    // sub_1808B1130 takes a float in xmm3 (`movaps xmm6, xmm3`, later the xmm1 of a virtual call); r9 is a jump-table
    // temporary on one path and left alone on the others, so the live-in r9 "reached" a guessed 4th argument of
    // another virtual call, the integer won, and the float parameter vanished (the vcall got 0, the rebuild crashed).
    {
        std::vector<std::vector<std::pair<const Stmt*, int>>> users(fn.vars.size());   // var -> (stmt, -1 own use | k = arg k of a guessed call)
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& st : B.st) {
                if (st.k == SK::Phi) { for (int a : st.phi) if (a >= 0) users[a].push_back({ &st, -2 }); continue; }
                if (st.k == SK::Assign && st.val && st.val->op == Op::Var && st.dst >= 0) { users[(int)st.val->k].push_back({ &st, -2 }); continue; }
                const EP* cv = st.val && st.val->op == Op::Call ? &st.val : nullptr;
                const CallInfo* ci = st.call.get();
                if (cv && (*cv)->guessed) {
                    ForEachVar((*cv)->a[0], [&](int x) { users[x].push_back({ &st, -1 }); });
                    for (size_t k = 1; k < (*cv)->a.size(); ++k) {
                        const EP& a = (*cv)->a[k];
                        const EP* x = &a; if ((*x)->op == Op::Low) x = &(*x)->a[0];
                        if ((*x)->op == Op::Var) users[(int)(*x)->k].push_back({ &st, (int)k - 1 });
                        else ForEachVar(a, [&](int y) { users[y].push_back({ &st, -1 }); });
                    }
                    continue;
                }
                // not resolved yet: an indirect call nothing is known about only MIGHT take its candidates
                if (st.k == SK::Call && ci && !cv && !ci->targetRva && ci->importName.empty()) {
                    if (ci->target) ForEachVar(ci->target, [&](int x) { users[x].push_back({ &st, -1 }); });
                    for (size_t k = 0; k < ci->candArgs.size(); ++k) {
                        const EP* x = &ci->candArgs[k]; if ((*x)->op == Op::Low) x = &(*x)->a[0];
                        if ((*x)->op == Op::Var) users[(int)(*x)->k].push_back({ &st, (int)k });
                        else ForEachVar(ci->candArgs[k], [&](int y) { users[y].push_back({ &st, -1 }); });
                    }
                    for (auto& u : st.uses) if (u) ForEachVar(u, [&](int y) { bool cand = false; for (auto& c : ci->candArgs) if (c && c->op == Op::Var && (int)c->k == y) cand = true; if (!cand) users[y].push_back({ &st, -1 }); });
                    continue;
                }
                ForEachExpr(st, [&](EP& e) { ForEachVar(e, [&](int x) { users[x].push_back({ &st, -1 }); }); });
            }
            ForEachExpr(B.t, [&](EP& e) { ForEachVar(e, [&](int x) { users[x].push_back({ nullptr, -1 }); }); });
        }
        // 0: no use, 1: only ever a guessed call's candidate in its OWN register position (left alone, not passed),
        // 2: a real use, or moved into another argument position (`movaps xmm6, xmm3` ... `movaps xmm1, xmm6`: deliberate)
        // ... and an argument a RESOLVED callee never reads (its summary's unread gap) at the same position is not a use
        // either: sub_180189EA8 takes a float in xmm0 (`movaps xmm9, xmm0`, compared and multiplied) while rcx, a leftover
        // `lea rcx, [rbp-40h]` of its caller, only reaches sub_18018A138's unread first slot. Typed `__int64 a1`, every
        // read of the float became 0.0 (`if (0.0 == 0.0)`): the update it computes lost its input.
        auto unreadForward = [&](const Stmt* st, int v, int own) {
            if (!st || (st->k != SK::Assign && st->k != SK::Call) || own >= 8 ||
                !st->val || st->val->op != Op::Call || !(st->val->unread >> own & 1)) return false;
            const Expr& c = *st->val;
            if ((size_t)own + 1 >= c.a.size()) return false;
            auto isV = [&](const EP& a) { const EP* x = &a; if (*x && (*x)->op == Op::Low) x = &(*x)->a[0]; return *x && (*x)->op == Op::Var && (int)(*x)->k == v; };
            if (!isV(c.a[own + 1])) return false;
            bool other = false;
            for (size_t j = 0; j < c.a.size(); ++j) if ((int)j != own + 1 && c.a[j]) ForEachVar(c.a[j], [&](int y) { if (y == v) other = true; });
            return !other;
        };
        auto strength = [&](int v0, int own) {
            std::vector<int> work{ v0 }; std::set<int> seen{ v0 }; int r = 0;
            while (!work.empty()) {
                int v = work.back(); work.pop_back();
                for (auto& [st, k] : users[v]) {
                    if (k == -1 && own < 4 && unreadForward(st, v, own)) { r = 1; continue; }
                    if (k == -1) return 2;
                    if (k >= 0) { if (k != own && !(own >= 4 && k == own)) return 2; r = 1; continue; }
                    if (st->dst >= 0 && seen.insert(st->dst).second) work.push_back(st->dst);
                }
            }
            return r;
        };
        for (int i = 0; i < 4; ++i) {
            if (slotVar[i] < 0 || slotF[i]) continue;
            // Passing a live-in through a proven unread slot is its only
            // apparent use in many wrappers. Keep the ABI position, but carry
            // the callee's evidence back to callers of this wrapper.
            int v = slotVar[i];
            if (!users[v].empty() && std::all_of(users[v].begin(), users[v].end(), [&](const auto& use) {
                    return use.second == -1 && unreadForward(use.first, v, i);
                }))
                forwardedUnread[i] = v;
            int xv = -1;
            for (size_t v = 0; v < fn.vars.size(); ++v) {
                const VarInfo& vi = fn.vars[v]; const Loc& l = fn.locs[vi.loc];
                if (vi.version == 0 && U.uses[v] && l.kind == LocKind::Xmm && l.idx == (uint32_t)i) xv = (int)v;
            }
            // (candidate positions: rcx rdx r8 r9 = 0..3, xmm0..3 = 4..7)
            if (xv >= 0 && strength(slotVar[i], i) < 2 && strength(xv, 4 + i) == 2) { slotVar[i] = xv; slotF[i] = 1; }
        }
    }
    // a __vectorcall HVA parameter (XMMatrixMultiply(FXMMATRIX M1, CXMMATRIX M2): M1 in xmm0-xmm3, &M2 in rdx): a run of live-in
    // xmm registers j..e where some later position of the run ALSO reads its integer register -- positional passing never
    // fills both rdx and xmm1 -- is one parameter at slot j whose rows are those registers (they are not float parameters of
    // their own: sub_180251B00 was `(__m128 a1, __int64 a2, float a3, float a4)` and its callers passed garbage rows)
    fn.hvaParam = -1; fn.hvaRowVar.clear();
    {
        int gIn[4] = { -1, -1, -1, -1 }, xIn[6] = { -1, -1, -1, -1, -1, -1 };
        for (size_t v = 0; v < fn.vars.size(); ++v) {
            const VarInfo& vi = fn.vars[v];
            if (vi.version != 0 || U.uses[v] == 0) continue;
            const Loc& l = fn.locs[vi.loc];
            if (l.kind == LocKind::Reg) { for (int i = 0; i < 4; ++i) if (argRegs[i] == l.idx) gIn[i] = (int)v; }
            else if (l.kind == LocKind::Xmm && l.idx < 6) xIn[l.idx] = (int)v;
        }
        // vectorcall: positional floats take xmm<position>; an HVA takes the FIRST unused xmm registers after them, its own
        // position's integer register stays free. So: a run of live-in xmm j..e (2-4 rows) where some register of the run is
        // also read as its position's integer register (positional passing never fills both), the HVA at the first position p
        // whose integer register is unread, every position before p an integer or a positional float, and j the first xmm
        // those positional floats leave free.
        for (int j = 0; j < 3 && fn.hvaParam < 0; ++j) {
            if (xIn[j] < 0) continue;
            int e = j; while (e + 1 < 4 && e - j + 1 < 4 && xIn[e + 1] >= 0) ++e;
            if (e == j) continue;
            bool clash = false; for (int k = j; k <= e; ++k) if (gIn[k] >= 0) clash = true;
            if (!clash) continue;
            // the rows are vectors -- each read as a whole register somewhere (a scalar float left in xmm0 beside rcx is a
            // leftover, not a row: FMOD's sub_180618370) -- and the function is vectorcall: no float read from a stack
            // position (vectorcall's 5th/6th float travels in xmm4/xmm5)
            bool whole = true; for (int k = j; k <= e; ++k) if (width[xIn[k]] != 16) whole = false;
            bool stackFloat = false; for (int k = 4; k < kSlots; ++k) if (slotVar[k] >= 0 && slotF[k]) stackFloat = true;
            if (!whole || stackFloat) continue;
            int p = -1, freeX = 0;
            for (int k = 0; k < 4; ++k) {
                if (gIn[k] >= 0) continue;                                  // an integer parameter
                if (k < j && xIn[k] >= 0) { freeX = k + 1; continue; }      // a positional float before the rows
                p = k; break;                                               // the HVA's own position
            }
            if (p < 0 || freeX != j) continue;
            fn.hvaParam = p; fn.hvaReg = j;
            for (int k = j; k <= e; ++k) fn.hvaRowVar[xIn[k]] = k - j;
            for (int k = j; k <= e; ++k) if (slotVar[k] == xIn[k]) { slotVar[k] = gIn[k]; slotF[k] = 0; }
            slotVar[p] = xIn[j]; slotF[p] = 1;
        }
    }
    int n = 0; for (int i = 0; i < kSlots; ++i) if (slotVar[i] >= 0) n = i + 1;
    // a register argument the function never reads but its callers make for it (CallersSetArgFresh): the source's parameter,
    // ignored (sized delete). An unread parameter changes nothing the function does; it keeps the callers' argument setup.
    if (SimplifyImage() && !fn.importSig)
        for (int i = n; i < 4; ++i) if (slotVar[i] < 0 && CallersSetArgFresh(*SimplifyImage(), fn.rva, i)) n = i + 1;
    // a stack parameter whose address escapes stays frame memory (no slot variable), e.g. `mov r15, [rsp+1C0h]`
    // next to `lea rdx, [rsp+1C0h]` passed to a call: it is still a parameter (callers pass it)
    for (auto& r : fn.escapedRanges)
        if (r.first >= 0x28 && (r.first - 0x28) / 8 < kMaxStackParams) n = std::max(n, 4 + (int)((r.first - 0x28) / 8) + 1);
    // variadic: va_start takes the address of the home slot after the last named parameter
    // (and every later register argument is spilled to its home slot)
    for (int64_t off : fn.escapedSlots) {
        if (!(off >= 0x10 && off <= 0x20 && off % 8 == 0)) continue;
        bool spilled = true;
        for (int64_t o = off; o <= 0x20 && spilled; o += 8) {
            bool found = false;
            for (auto& B : fn.b) for (auto& s : B.st)
                if (s.k == SK::Store && s.addr && s.addr->op == Op::StackAddr && (int64_t)s.addr->k == o && s.val && s.val->op == Op::Var) {
                    const VarInfo& vi = fn.vars[(int)s.val->k]; const Loc& l = fn.locs[vi.loc];
                    if (vi.version == 0 && l.kind == LocKind::Reg && l.idx == argRegs[(o - 8) / 8]) found = true;
                }
            spilled = found;
        }
        // a variadic function reads its stack arguments through the va pointer only: a direct read of a stack
        // parameter slot means the spilled home slot is a local (`mov [rsp+20h], r9d` reused as an out value)
        for (int i = 4; i < kSlots && spilled; ++i) if (slotVar[i] >= 0) spilled = false;
        // ... and its variadic register arguments only through the spills (`cmp [g], rdx` reads a parameter)
        // (one still in its register at a call, listed as that call's argument in the same position, is not read here: pn_data_scan's
        //  r9 at its `call pn_data_vscan(data, fmt, ap)` -- as four fixed parameters, every caller lost its fifth argument and up)
        // (after another call it is there only because the function put it back: sub_180269570, a sort's partition step, hands its
        //  predicate to four calls in a row -- as `...`, each of them got a variable nothing sets)
        std::vector<char> called(fn.b.size(), 0);   // a call may have run before the block starts
        auto isCall = [](const Stmt& s) { return s.call || (s.val && s.val->op == Op::Call); };
        for (bool ch = true; ch;) {
            ch = false;
            for (size_t b = 0; b < fn.b.size(); ++b) {
                if (fn.b[b].dead) continue;
                if (!called[b] && std::none_of(fn.b[b].st.begin(), fn.b[b].st.end(), isCall)) continue;
                for (int t : fn.b[b].succ) if (t >= 0 && !called[t]) { called[t] = 1; ch = true; }
            }
        }
        auto leftover = [&](int v, int i) {
            int n = 0; bool after = false;
            std::function<void(const EP&)> go = [&](const EP& e) {
                if (!e) return;
                if (e->op == Op::Call && (int)e->a.size() > i + 1 && !after) { EP x = e->a[i + 1]; while (x->op == Op::Low) x = x->a[0]; if (x->op == Op::Var && (int)x->k == v) ++n; }
                for (auto& k : e->a) go(k);
            };
            for (size_t b = 0; b < fn.b.size(); ++b) {
                auto& B = fn.b[b];
                if (B.dead) continue;
                after = called[b] != 0;
                for (auto& s : B.st) { go(s.val); go(s.addr); if (isCall(s)) after = true; }
                go(B.t.cond); go(B.t.retVal); go(B.t.retXmm); go(B.t.idx);
            }
            return n;
        };
        for (int i = (int)(off - 8) / 8; i < 4 && spilled; ++i) if (slotVar[i] >= 0 && (int)U.uses[slotVar[i]] - leftover(slotVar[i], i) > 1) spilled = false;
        if (spilled) {
            S.variadic = true; n = std::min(n, (int)(off - 8) / 8);
            // the spills of the variadic register arguments into their home slots are va_start's work in C
            fn.vaHome = off;
            for (auto& B : fn.b) for (auto& s : B.st)
                if (s.k == SK::Store && s.addr && s.addr->op == Op::StackAddr && (int64_t)s.addr->k >= off && (int64_t)s.addr->k <= 0x20 &&
                    s.val && s.val->op == Op::Var && fn.vars[(int)s.val->k].version == 0) {
                    const Loc& l = fn.locs[fn.vars[(int)s.val->k].loc];
                    if (l.kind == LocKind::Reg && l.idx == argRegs[((int64_t)s.addr->k - 8) / 8]) { s.k = SK::Nop; s.addr = s.val = nullptr; }
                }
        }
        break;
    }
    // ... with four named parameters it is the first stack argument whose address is taken and which nothing reads itself:
    // taken for a fifth parameter, every caller lost its sixth argument and up (pn_post_frame, sub_180102920). Only where a
    // caller passes a sixth: an ordinary parameter passed on by address looks the same.
    if (!S.variadic && n == 5 && slotVar[4] < 0 && SimplifyImage() && !fn.importSig && fn.escapedSlots.count(0x28) && CallersPassSixArgs(*SimplifyImage(), fn.rva)) {
        S.variadic = true; n = 4; fn.vaHome = 0x28;
    }
    for (int i = 0; i < n; ++i) {
        ParamInfo p; p.slot = i; p.var = slotVar[i]; p.isFloat = slotF[i];
        if (i < 4 && p.var >= 0 && p.var == forwardedUnread[i]) p.unread = true;
        if (p.var < 0) {   // a gap: unread unless it is an escaped stack parameter (read through memory)
            p.unread = true;
            int64_t off = 0x28 + 8 * (int64_t)(i - 4);
            if (i >= 4) for (auto& r : fn.escapedRanges) if (off >= r.first && off < r.second) p.unread = false;
            if (i >= 4) for (int64_t es : fn.escapedSlots) if (es >= off && es < off + 8) p.unread = false;
        }
        p.size = p.var >= 0 ? width[p.var] : 8;
        if (!p.size) p.size = 8;
        // an unread register parameter is as wide as the callers make it (`mov dl, 1` for a bool the callee ignores): 8 bytes
        // made every caller pass `mov edx, 1` (effect_destroy and its one-line wrappers)
        if (p.var < 0 && p.unread && i < 4 && !p.isFloat && SimplifyImage()) {
            int cw = CallersArgWidth(*SimplifyImage(), fn.rva, i);
            if (cw) p.size = (uint8_t)cw;
        }
        if (p.isFloat && p.size != 4 && p.size != 8) p.size = 16;
        if (i == fn.hvaParam) {   // the HVA: whole rows, never narrowed to a lane
            int rows = 0; for (auto& [v, r] : fn.hvaRowVar) rows = std::max(rows, r + 1);
            p.hva = (uint8_t)rows; p.hvaReg = (uint8_t)fn.hvaReg; p.size = 16; p.ty = Ty::Float; S.params.push_back(p); continue;
        }
        // an xmm parameter only ever read through its low lane is that float / double: callers pass a scalar
        RefineLaneParam(fn, p);
        // an xmm parameter merged (a phi) with values that are all single floats -- `movaps xmm6, xmm2` on one path, `movss xmm6,
        // [rdx+18h]` on the others, xmm6 passed on as a float -- is a float: read whole, it fell back to double, the float loads were
        // printed as conversions to it and every rebuilt caller passed a double (sub_18027FEF4's a3; sub_180280020 the caller)
        if (p.isFloat && p.size != 4 && p.var >= 0) {
            std::function<int(const EP&)> fw = [&](const EP& e) -> int {   // 4 / 8: the scalar float width a value carries, 0 unknown
                if (!e) return 0;
                if (e->op == Op::ZExt && e->size == 16) return fw(e->a[0]);
                if (e->op == Op::Intrin && (e->name == "_mm_movss" || e->name == "_mm_movsd") && e->a.size() == 2) return e->name == "_mm_movss" ? 4 : 8;
                if ((e->size == 4 || e->size == 8) && (e->ty == Ty::Float || e->op == Op::FConst || IsFloatOp(e->op))) return e->size;
                // (a 4 / 8-byte load into an xmm register is movss / movsd; a call's xmm0 result has its return width)
                if ((e->op == Op::Load || e->op == Op::Call) && (e->size == 4 || e->size == 8)) return e->size;
                return 0;
            };
            int other = 0; bool merged = false, bad = false;
            std::set<int> seen{ p.var }; std::vector<int> work;
            std::set<int> fwd{ p.var };   // the parameter and its plain copies (`movaps xmm6, xmm2`)
            for (int pass = 0; pass < 4; ++pass)
                for (auto& B : fn.b) { if (B.dead) continue; for (auto& st : B.st) if (st.k == SK::Assign && st.dst >= 0 && st.val && st.val->op == Op::Var && fwd.count((int)st.val->k)) fwd.insert(st.dst); }
            for (int c : fwd) seen.insert(c);
            for (auto& B : fn.b) {
                if (B.dead) continue;
                for (auto& st : B.st) {
                    if (st.k != SK::Phi) continue;
                    bool has = false; for (int a : st.phi) if (a >= 0 && fwd.count(a)) has = true;
                    if (has) { merged = true; if (st.dst >= 0) work.push_back(st.dst); }
                }
            }
            while (!work.empty() && !bad) {   // the phi web the parameter flows into: every other incoming value
                int v = work.back(); work.pop_back();
                if (!seen.insert(v).second) continue;
                DefSite d = defs[v];
                if (d.b < 0) continue;
                const Stmt* dp = &fn.b[d.b].st[d.i];
                if (dp->dst != v)   // (the def index is stale once a statement before it was rewritten: find the definition)
                    for (auto& q : fn.b[d.b].st) if ((q.k == SK::Assign || q.k == SK::Phi || q.k == SK::Call) && q.dst == v) { dp = &q; break; }
                const Stmt& ds = *dp;
                if (ds.k == SK::Phi) { for (int a : ds.phi) if (a >= 0 && !seen.count(a)) work.push_back(a); continue; }
                if (ds.dst != v || !ds.val) { bad = true; break; }   // (an Assign, or a resolved call statement whose result this is)
                if (ds.val->op == Op::Var) { work.push_back((int)ds.val->k); continue; }
                int w = fw(ds.val);
                if (!w || (other && other != w)) bad = true; else other = w;
            }
            if (merged && !bad && other == 4) p.size = 4;
            if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] xmm param web 0x%X a%d: merged %d bad %d other %d -> size %d\n", fn.rva, i + 1, (int)merged, (int)bad, other, (int)p.size);
        }
        // an xmm parameter this function only moves (`movaps xmm6, xmm3` ... `movaps xmm1, xmm6`: passed on) has no width of
        // its own: every direct caller loading a float into it (`movss xmm3, [rdi+0A0h]`) makes it a float. As a double the
        // C callers CONVERTED their float to it (other bits than the callee passed on: sub_1808B1130's a4)
        if (p.isFloat && p.size != 4 && i < 4 && p.var >= 0 && SimplifyImage() && CallerXmmArgWidth(*SimplifyImage(), fn.rva, i) == 4) {
            bool dbl = false;
            std::function<void(const EP&)> go = [&](const EP& e) {
                if (!e || dbl) return;
                if ((IsFloatOp(e->op) || (e->op >= Op::FEq && e->op <= Op::FOrd)) && e->size == 8)
                    for (auto& k : e->a) { const EP* x = &k; if ((*x)->op == Op::Low) x = &(*x)->a[0]; if ((*x)->op == Op::Var && (int)(*x)->k == p.var) dbl = true; }
                for (auto& k : e->a) go(k);
            };
            for (auto& B : fn.b) { if (B.dead) continue; for (auto& st : B.st) ForEachExpr(st, [&](EP& e) { go(e); }); ForEachExpr(B.t, [&](EP& e) { go(e); }); }
            if (!dbl) p.size = 4;
        }
        // ... and with no word from the callers either (they pass a call's result on: `movaps xmm2, xmm0`) it is a double only where
        // something says so. Declared double by default, C converted every float handed to it or merged into it: vehicle physics'
        // sub_1802329C0 got its stop fraction as a double's low half
        if (p.isFloat && p.size == 8 && i < 4 && p.var >= 0 && !DoubleEvidence(fn, defs, p.var) &&
            !(SimplifyImage() && CallerXmmArgWidth(*SimplifyImage(), fn.rva, i) == 8)) p.size = 4;
        // an import thunk takes its import's declared parameters (cos(double)): a caller's `movss xmm0` must not make it `cos(float)`
        if (fn.importSig && (size_t)i < fn.importSig->params.size()) { p.isFloat = fn.importSig->params[i].isFloat; p.size = fn.importSig->params[i].size; }
        if (!p.isFloat && (p.size == 1 || p.size == 2) && i < 16 && SimplifyImage() && CallersSetArgNarrow(*SimplifyImage(), fn.rva, i, p.size)) p.cNarrow = true;   // (i >= 4: stack arguments, by the callers' stores)
        // reached only through pointers (script / vtable callbacks): no rebuilt caller writes `(char)x` for it, so a
        // parameter the entry copies at its narrow width (`mov r9b, r8b`: a char; an int is `mov r9d, r8d`) stays narrow
        if (!p.isFloat && (p.size == 1 || p.size == 2) && i < 4 && SimplifyImage() && !HasDirectCallers(*SimplifyImage(), fn.rva) &&
            EntryCopiesArgNarrow(*SimplifyImage(), fn.rva, i, p.size)) p.cNarrow = true;
        // the entry itself widens the incoming register from that width (`movzx ebp, r8w`): the source's parameter was that
        // narrow -- declared int, the rebuilt callee used r8d as is and its callers widened a short argument first
        // (2-byte only: a 1-byte widening is also how an int parameter used as a byte is read -- memset's `movzx edx, dl` for its
        // `int c`, and its callers pass `mov edx, 0FFh`)
        int ext = !p.isFloat && p.size == 2 && i < 4 && SimplifyImage() ? EntryExtendsArgNarrow(*SimplifyImage(), fn.rva, i, p.size) : 0;
        // ... a 1-byte widening only where the callers widen a byte into that register too (`movzx r8d, byte ptr [r15+2]`
        // then the entry's `movzx ebx, r8b`): an int parameter is never widened again in the callee, and memset's callers
        // pass `mov edx, 0FFh` (sub_140B68900's flags byte, declared int, moved the rebuilt register allocation)
        if (!ext && !p.isFloat && p.size == 1 && i < 4 && SimplifyImage() && CallersExtendArgNarrow(*SimplifyImage(), fn.rva, i, 1))
            ext = EntryExtendsArgNarrow(*SimplifyImage(), fn.rva, i, 1);
        if (ext) p.cNarrow = true;
        p.ty = p.isFloat ? Ty::Float : ext == 1 ? Ty::UInt : ext == 2 ? Ty::SInt : Ty::Int;   // (the extension's signedness: the prototype and the definition both print it)
        S.params.push_back(p);
    }
    fn.variadic = S.variadic;
    fn.params = S.params; fn.retSize = S.retSize; fn.retFloat = S.retFloat; fn.retHva = S.retHva; fn.noReturn = S.noReturn;
    return S;
}

} // namespace dc
