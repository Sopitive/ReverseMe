// dc/EmitTypes.cpp — the whole-program type DB in the C printer (`--types`, docs/DECOMPILER.md).
//
// dc's values are integers; with a types::Db the printer gives some 8-byte variables a struct
// pointer type and names fields:
//   * parameters / returns: the DB signature (Decompiler::typedParam/typedRet — one rule for the
//     prototype and for every caller's argument conversion);
//   * locals: a fixpoint over each web's definitions (copies, loads of pointer fields, calls,
//     the TLS block); one disagreeing definition leaves the variable an integer;
//   * *(T *)(p + k) -> p->field when types.h DECLARES a field at k of exactly that width and kind
//     (float/double, pointer, _BYTE.._QWORD); anything else keeps the cast form, through
//     `(char *)p + k` since p is now a C pointer;
//   * p + k -> &p->field.
// Only printing changes: the IR (and the semantic gate) never sees the DB.
#include "dc/EmitC.h"
#include "types/Db.h"
#include <functional>
#include <set>
#include <cstdlib>

namespace dc {

enum { P_TERN = 3, P_ADD = 12, P_UNARY = 14, P_POST = 15 };   // EmitExpr.cpp precedences

// A DB value type as dc prints it: a struct pointer (type id), any other pointer `void *`
// (kVoidPtr: opaque / scalar / interior pointers), -1 = an integer.
static int PtrCode(const types::ValType& v) {
    if (v.kind != types::K_PTR || v.size != 8) return -1;
    // Non-struct pointers stay integers at function boundaries: as `void *` they cost more casts
    // than they save on haloreach.dll (91.6k vs 98.3k casts compilable; the DB also marks counts
    // as pointers there), so kVoidPtr is reserved.
    if (!(v.pointee >= 0 && v.delta == 0)) return -1;
    return v.pointee >= 0 && v.delta == 0 ? v.pointee : Decompiler::kVoidPtr;
}

int Decompiler::typedParam(uint32_t rva, size_t idx, const std::vector<ParamInfo>& ps) const {
    // Pointers are the width of an address: 8 bytes on x64, 4 on a 32-bit-address image (Xbox 360 PPC),
    // where a pointer parameter occupies a 4-byte slot. userCode/PtrCode decide whether it is actually a
    // pointer, so accepting the 4-byte slot here only matters for real pointer args.
    bool addr32 = image().ppc();
    if (!typeDb || idx >= ps.size() || ps[idx].isFloat || (ps[idx].size != 8 && !(addr32 && ps[idx].size == 4))) return -1;
    if (typeDb->hasUser()) if (const types::UTy* u = typeDb->userArg(rva, (int)idx)) return typeDb->userCode(*u);   // user types win
    if (flowOn && typeDb->hasUser()) if (const types::UTy* u = typeDb->flowArg(rva, (int)idx)) return typeDb->userCode(*u);   // derived from the callers (--propagate-types)
    const types::Signature* s = typeDb->signature(rva);
    if (!s || s->params.size() != ps.size()) return -1;
    return PtrCode(s->params[idx]);
}

int Decompiler::typedRet(uint32_t rva) const {
    if (!typeDb) return -1;
    if (typeDb->hasUser()) if (const types::UTy* u = typeDb->userRet(rva)) return typeDb->userCode(*u);
    const types::Signature* s = typeDb->signature(rva);
    if (!s) return -1;
    return PtrCode(s->ret);
}

std::string Decompiler::ptrTypeName(int code) const {
    if (code >= 0 && typeDb) return typeDb->cName(code) + " *";
    if (code <= types::Db::kUserCt && typeDb) return typeDb->userCType(code);
    return code == kVoidPtr ? "void *" : "";
}

// On a 32-bit-address image (Xbox 360 PowerPC: 64-bit GPRs, 32-bit addressing) the lift forms every
// effective address by masking the register to 32 bits, so a pointer base appears as ZExt8(Low4(p)) (=
// `(unsigned int)p`, size-preserving) or bare Low4(p). That is identity on a real address there, but it
// hid the pointer from the field/array recognizers (structOf saw a ZExt/Low, not the Var) -- every member
// access printed `*(_QWORD *)((unsigned int)p + 0x10)` instead of `p->field`. Set per emit from
// Decompiler::image().ppc(); never on x64, where truncating a 64-bit pointer is NOT identity.
static thread_local bool g_addr32 = false;
void SetEmitAddr32(bool v) { g_addr32 = v; }   // set per emit from Decompiler::image().ppc()
bool EmitAddr32() { return g_addr32; }          // a 32-bit-address target: pointers are 4 bytes, not 8

// strip the 32-bit-address normalization off an address operand (external: the Db path in this file AND
// the user-types resolver in EmitUser*.cpp both funnel address bases through it). No-op unless g_addr32.
EP UnwrapAddr32(const EP& e) {
    if (!g_addr32 || !e) return e;
    EP x = e;
    // PPC forms a 32-bit effective address by narrowing a 64-bit register (Low4) and, where a 4-byte
    // pointer value is used in 64-bit arithmetic, widening it back (ZExt8/SExt8). Both are identity on an
    // address here; strip them to reach the pointer. Only used to IDENTIFY a struct base (Split) -- a
    // non-pointer base finds no field and the original expression is emitted unchanged.
    for (int i = 0; i < 4; ++i) {
        if ((x->op == Op::ZExt || x->op == Op::SExt) && x->size == 8 && x->a[0]->size == 4) x = x->a[0];   // a 4-byte value widened to 8
        else if (x->op == Op::Low && x->size == 4 && x->a[0]->size == 8) x = x->a[0];                      // a 64-bit reg narrowed to a 32-bit address
        else break;
    }
    return x;
}

namespace {
// The declared field of t an access of `size` bytes at +k reads whole (one element of an array).
const types::Field* Hit(const types::Db& db, int t, int64_t k, uint8_t size, bool fl, int* elem, std::string* ct) {
    if (t < 0 || k < 0 || k >= (int64_t)db.declSize(t)) return nullptr;
    const types::Field* f = db.declFieldAt(t, (int32_t)k);
    if (!f || f->size != size) return nullptr;
    int64_t d = k - f->off;
    if (d % f->size || (d && f->count <= 1)) return nullptr;
    std::string c = db.fieldCType(*f);
    if (c.empty()) return nullptr;
    bool isF = c == "float" || c == "double", isP = c.back() == '*';
    if (fl != isF || (isP && !IsPtrSize(size))) return nullptr;
    if (elem) *elem = (int)(d / f->size);
    if (ct) *ct = c;
    return f;
}
// an access at +k through a pointer to a folded table entry type reads entry k / S at k mod S (`v1[1].field_8` for +0x48)
int64_t TableOff(const types::Db& db, int t, int64_t k) {
    const int64_t S = (int64_t)db.tableStride(t);
    if (S <= 0 || (k >= 0 && k < S)) return k;
    int64_t r = k % S; return r < 0 ? r + S : r;
}
// address = base + k
void Split(const EP& a0, EP& base, int64_t& k) {
    EP a = UnwrapAddr32(a0);   // ZExt8(Low4(p + c)) on PPC: see through the outer 32-bit mask first
    uint64_t c = 0;
    if (a->op == Op::Add && IsConst(a->a[1], &c)) { base = UnwrapAddr32(a->a[0]); k = SignExt(c, a->a[1]->size); return; }
    if (a->op == Op::Add && IsConst(a->a[0], &c)) { base = UnwrapAddr32(a->a[1]); k = SignExt(c, a->a[0]->size); return; }
    if (a->op == Op::Sub && IsConst(a->a[1], &c)) { base = UnwrapAddr32(a->a[0]); k = -SignExt(c, a->a[1]->size); return; }
    base = a; k = 0;
}
// a read-only C string literal (printed `"..."`: an array, converts to any pointer)
bool StrLit(const Image& im, const EP& v) {
    std::string s;
    return v->op == Op::Global && im.isReadOnlyData((uint32_t)v->k) && !im.isExec((uint32_t)v->k) && (im.asciiAt((uint32_t)v->k, s) || im.wideAt((uint32_t)v->k, s));
}
// a read-only 8-bit string literal (not L"...")
bool NarrowStr(const Image& im, const EP& v) {
    std::string s;
    return v->op == Op::Global && im.isReadOnlyData((uint32_t)v->k) && !im.isExec((uint32_t)v->k) && im.asciiAt((uint32_t)v->k, s);
}
// *(_QWORD *)(__readgsqword(0x58) + i * 8): the module's TLS block pointer
bool IsTlsLoad(const EP& e) {
    if (e->op != Op::Load || e->size != 8 || e->a[0]->op != Op::Add) return false;
    for (auto& p : e->a[0]->a)
        if (p->op == Op::Intrin && p->name == "__readgsqword" && p->a.size() == 1 && IsConst(p->a[0]) && p->a[0]->k == 0x58) return true;
    return false;
}
std::string Elem(int i) { return "[" + std::to_string(i) + "]"; }
} // namespace

int CPrinter::webStruct(int var) const {
    if (!tdb || var < 0 || var >= (int)fn.vars.size()) return -1;
    int w = fn.vars[var].web >= 0 ? fn.vars[var].web : var;
    auto it = webTy.find(w); return it == webTy.end() ? -1 : it->second;
}

std::string CPrinter::webCType(int var) const {
    if (!tdb || var < 0 || var >= (int)fn.vars.size()) return "";
    int w = fn.vars[var].web >= 0 ? fn.vars[var].web : var;
    auto it = webCT.find(w); return it == webCT.end() ? "" : it->second;
}

static bool BytePtrType(const std::string& ct) { return ct == "_BYTE *" || ct == "char *" || ct == "void *"; }

// Pointers to integers of one size convert without a cast whatever their signedness (clang: -Wpointer-sign, a warning):
// `_DWORD *` and `int *`, `_QWORD *` and `__int64 *`. A different size is an error without the cast.
static char IntPtrClass(const std::string& t) {
    static const std::pair<const char*, char> k[] = {
        { "_BYTE *", 'B' }, { "char *", 'B' }, { "unsigned __int8 *", 'B' }, { "_WORD *", 'W' }, { "__int16 *", 'W' }, { "unsigned __int16 *", 'W' },
        { "_DWORD *", 'D' }, { "int *", 'D' }, { "unsigned int *", 'D' }, { "_QWORD *", 'Q' }, { "__int64 *", 'Q' }, { "unsigned __int64 *", 'Q' } };
    for (auto& [n, c] : k) if (t == n) return c;
    return 0;
}
// a value of pointer type `from` goes where `to` is expected without a cast (void * converts both ways)
static bool SameCT(const std::string& to, const std::string& from) {
    if (to == from || to == "void *" || from == "void *") return true;
    char c = IntPtrClass(to);
    return c && c == IntPtrClass(from);
}

// A scalar element type ("_QWORD", "double", ...) of a DB-less pointer type "E *"; size 0 = not one.
static int ElemOf(const std::string& ct, std::string* e = nullptr) {
    static const std::pair<const char*, int> k[] = { { "_BYTE *", 1 }, { "_WORD *", 2 }, { "_DWORD *", 4 }, { "_QWORD *", 8 }, { "float *", 4 }, { "double *", 8 } };
    for (auto& [n, sz] : k) if (ct == n) { if (e) *e = ct.substr(0, ct.size() - 2); return sz; }
    return 0;
}

// p + k, p - k with p a pointer to scalars wider than a byte and k a constant multiple of the element size: the number of
// elements (negative for p - k; 0 = not this shape), p and the count in `p`, `n`. C scales: `p + 3` is the address p + 3 * size.
int64_t CPrinter::elemStep(const EP& e, EP& p, EP& n, bool typeOnly) const {
    if (!lite || (calleeAddr && !typeOnly) || (e->op != Op::Add && e->op != Op::Sub) || e->a.size() != 2) return 0;
    for (int j = 0; j < 2; ++j) {
        uint64_t c = 0;
        if (j == 1 && e->op == Op::Sub) break;
        if (!IsConst(e->a[1 - j], &c)) continue;
        std::string ct = ptrCType(e->a[j]); int s = ElemOf(ct);
        if (s <= 1) continue;
        int64_t k = SignExt(c, e->a[1 - j]->size); if (e->op == Op::Sub) k = -k;
        if (k == 0 || k % s) continue;
        p = e->a[j]; n = e->a[1 - j];
        return k / s;
    }
    return 0;
}

bool CPrinter::tableIndex(const EP& e, EP& base, EP& idx, int64_t& k, int& bt) const {
    if (!tdb || !e || (e->op != Op::Add && e->op != Op::Sub) || tableDepth_ >= 3) return false;
    struct Depth { int& d; explicit Depth(int& x) : d(x) { ++d; } ~Depth() { --d; } } depthGuard(tableDepth_);
    std::vector<EP> parts; k = 0;
    std::function<bool(const EP&, int)> flat = [&](const EP& x, int d) -> bool {
        uint64_t c = 0;
        if (d > 8) return false;
        if (IsConst(x, &c)) { k += SignExt(c, x->size); return true; }
        if (x->op == Op::Add && x->a.size() == 2) return flat(x->a[0], d + 1) && flat(x->a[1], d + 1);
        if (x->op == Op::Sub && x->a.size() == 2 && IsConst(x->a[1], &c)) { k -= SignExt(c, x->a[1]->size); return flat(x->a[0], d + 1); }
        parts.push_back(x); return true;
    };
    if (!flat(e, 0) || parts.empty() || parts.size() > 2) return false;
    base = nullptr; idx = nullptr; bt = -1;
    for (auto& x : parts) {
        int t = IsPtrSize(x->size) ? structOf(x) : -1;
        if (t >= 0 && tdb->tableStride(t) && !base) { base = x; bt = t; }
    }
    if (!base) return false;
    const uint64_t S = tdb->tableStride(bt);
    for (auto& x : parts) {
        if (x == base) continue;
        uint64_t c = 0;
        if (x->op == Op::Mul && x->a.size() == 2 && IsConst(x->a[1], &c) && c == S) idx = x->a[0];
        else if (x->op == Op::Mul && x->a.size() == 2 && IsConst(x->a[0], &c) && c == S) idx = x->a[1];
        else if (x->op == Op::Shl && x->a.size() == 2 && IsConst(x->a[1], &c) && c < 32 && (1ull << c) == S) idx = x->a[0];
        else return false;
    }
    return idx || k < 0 || k >= (int64_t)S;   // a plain p->field (k inside the first entry) stays the ordinary path
}

int CPrinter::structOf(const EP& e) const {
    if (!tdb || !e) return -1;
    if (tdb->hasUser()) { types::UTy t; if (uPtr(e, t)) return t.ptr == 1 && t.isStructVal() == false && t.sid >= 0 ? tdb->userTid(t.sid) : -1; }
    switch (e->op) {
    case Op::Var: return IsPtrSize(e->size) ? webStruct((int)e->k) : -1;
    case Op::Call:
        if (IsPtrSize(e->size) && e->ty != Ty::Float && e->name.empty() && e->a[0]->op == Op::Global) return std::max(-1, dec.typedRet((uint32_t)e->a[0]->k));
        return -1;
    case Op::Add: case Op::Sub: {   // &table[i], &table[3]: an entry of a folded table is the entry type
        EP b, i; int64_t k = 0; int bt = -1;
        if (tableIndex(e, b, i, k, bt) && k % (int64_t)tdb->tableStride(bt) == 0) return bt;
        return -1;
    }
    case Op::Load: {
        if (!IsPtrSize(e->size) || e->ty == Ty::Float) return -1;
        if (IsTlsLoad(e)) return tdb->tlsType();
        EP b; int64_t k; Split(e->a[0], b, k);
        const int sb = structOf(b); const types::Field* f = Hit(*tdb, sb, TableOff(*tdb, sb, k), e->size, false, nullptr, nullptr);   // read the pointer field at its own width
        return f && (f->kind & types::K_PTR) && f->pointee >= 0 && f->pointeeDelta == 0 ? f->pointee : -1;
    }
    default: return -1;
    }
}

// A variable's single defining assignment value, chased through spill temporaries (`v13 = *(v12 + 0xC)`,
// `v12 = *this`): dc keeps these as separate statements when the value is read more than once, so an
// indirect call's target is a Var, not the Load chain. Returns e unchanged when it is not a cleanly
// single-assigned variable. The map is built once per function and holds only vars with exactly one def.
void CPrinter::buildVarDef() const {
    if (varDefBuilt_) return;
    varDefBuilt_ = true;
    std::map<int, int> defCount;
    for (auto& b : fn.b) { if (b.dead) continue;
        for (auto& s : b.st) {
            if (s.k == SK::Assign && s.dst >= 0 && s.val) { varDef_[s.dst] = s.val; defCount[s.dst]++; }
            else if (s.dst >= 0) defCount[s.dst]++;              // a Call/Phi destination: not a plain-assign value
            for (int d : s.defs) if (d >= 0) defCount[d]++;      // a clobber/extra def elsewhere: not a clean single def
        }
    }
    for (auto it = varDef_.begin(); it != varDef_.end(); )
        if (defCount[it->first] != 1) it = varDef_.erase(it); else ++it;
}

EP CPrinter::chaseVarDef(const EP& e) const {
    buildVarDef();
    EP cur = e;
    for (int n = 0; n < 16 && cur && cur->op == Op::Var; ++n) {
        auto it = varDef_.find((int)cur->k);
        if (it == varDef_.end() || !it->second) break;
        cur = it->second;   // width may differ (PPC widens a 4-byte load into an 8-byte var); callers unwrap casts
    }
    return cur ? cur : e;
}

// Devirtualize an indirect vtable call for display. The target computes `*(*(this) + slot)`: chase the
// (possibly spilled) fn-pointer and vtable-pointer loads, resolve the receiver's static class from the
// type DB, and look the slot up in that class's PDB virtual-method map. On a hit, outName is
// `Class::method` and outNargs is the method's real argument count (this + explicit params).
bool CPrinter::devirtVCall(const EP& target, std::string& outName, int& outNargs) const {
    if (!tdb || !tdb->hasUser() || !tdb->userHasVMethods() || !target) return false;
    // peel the width casts PPC puts around a 32-bit load/pointer (ZExt8(Load4(...)), ZExt8(Low4(this)))
    auto strip = [](EP e) { while (e && (e->op == Op::ZExt || e->op == Op::SExt || e->op == Op::Low) && !e->a.empty()) e = e->a[0]; return e; };
    EP fptr = strip(chaseVarDef(target));                // the function pointer: *(vtbl + slot)
    if (!fptr || fptr->op != Op::Load) return false;
    EP vtAddr; int64_t slot = 0; Split(fptr->a[0], vtAddr, slot);
    EP vptr = strip(chaseVarDef(vtAddr));                 // the vtable pointer: *(this)
    if (!vptr || vptr->op != Op::Load) return false;
    EP thisExpr; int64_t voff = 0; Split(vptr->a[0], thisExpr, voff);
    if (voff != 0 || !thisExpr) return false;             // multiple-inheritance sub-vtable: not handled
    int sid = structOf(strip(chaseVarDef(thisExpr)));
    if (sid < 0) return false;
    std::string cn = tdb->cName(sid);
    const types::UserTypes::UVMethod* vm = tdb->userVMethod(cn, slot);
    if (!vm) return false;
    outName = cn + "::" + vm->name; outNargs = vm->nargs;
    return true;
}

// Print-time dead-code elimination for devirtualization: when a vtable call becomes `Class::method(...)`,
// its indirect target and the spurious trailing args stop being printed, so the loads that only computed
// them (`v12 = *this; v13 = *(v12 + 0xC)`) are now dead. dc's own DCE ran before this, so remove them here:
// a single-assigned, side-effect-free var every occurrence of which is dropped (directly, or inside the
// def of another removed var) is marked, and its assignment and declaration are suppressed.
void CPrinter::buildDevirtDead() const {
    if (devirtDeadBuilt_) return;
    devirtDeadBuilt_ = true;
    if (!tdb || !tdb->hasUser() || !tdb->userHasVMethods()) return;
    buildVarDef();
    std::function<void(const EP&, std::map<int, int>&)> occ = [&](const EP& e, std::map<int, int>& m) {
        if (!e) return;
        if (e->op == Op::Var) m[(int)e->k]++;
        for (auto& k : e->a) occ(k, m);
    };
    std::map<int, int> total, dropped;
    auto scanTerm = [&](const Term& t, std::map<int, int>& m) {
        occ(t.cond, m); occ(t.retVal, m); occ(t.retXmm, m); occ(t.idx, m);
    };
    for (auto& b : fn.b) { if (b.dead) continue;
        for (auto& s : b.st) {
            occ(s.val, total); occ(s.addr, total); for (auto& u : s.uses) occ(u, total);
            if (s.k == SK::Phi) for (int v : s.phi) if (v >= 0) total[v]++;
        }
        scanTerm(b.t, total);
    }
    // the target + trailing args of every devirtualizable call are the occurrences that stop printing
    std::function<void(const EP&)> findCalls = [&](const EP& e) {
        if (!e) return;
        if (e->op == Op::Call && e->name.empty() && !e->a.empty()) {
            std::string dn; int da = -1;
            if (devirtVCall(e->a[0], dn, da)) {
                occ(e->a[0], dropped);                                             // the indirect target
                size_t keep = da >= 0 ? std::min(e->a.size(), (size_t)(1 + da)) : e->a.size();
                for (size_t j = keep; j < e->a.size(); ++j) occ(e->a[j], dropped); // the spurious tail args
            }
        }
        for (auto& k : e->a) findCalls(k);
    };
    for (auto& b : fn.b) { if (b.dead) continue;
        for (auto& s : b.st) { findCalls(s.val); findCalls(s.addr); for (auto& u : s.uses) findCalls(u); }
        findCalls(b.t.cond); findCalls(b.t.retVal); findCalls(b.t.retXmm); findCalls(b.t.idx);
    }
    std::map<int, int> live;
    for (auto& [v, c] : total) live[v] = c - (dropped.count(v) ? dropped[v] : 0);
    auto pureDef = [&](int v) -> EP { auto it = varDef_.find(v); return (it != varDef_.end() && it->second && !HasSideEffects(it->second)) ? it->second : EP(); };
    std::vector<int> work;
    for (auto& [v, l] : live) if (l <= 0 && pureDef(v)) work.push_back(v);
    while (!work.empty()) {
        int v = work.back(); work.pop_back();
        if (devirtDead_.count(v)) continue;
        if (live[v] > 0) continue;
        EP d = pureDef(v); if (!d) continue;
        devirtDead_.insert(v);
        std::map<int, int> inDef; occ(d, inDef);     // v's assign goes away, so its def's reads go away too
        for (auto& [u, c] : inDef) { live[u] -= c; if (live[u] <= 0 && !devirtDead_.count(u) && pureDef(u)) work.push_back(u); }
    }
}

// The C type of a printed expression when it is one of the typed pointers (a typed variable or
// call, a pointer field, &p->field, arithmetic on those); "" for integers AND for dc's own
// pointer atoms (&g, frame arrays): emit turns those into integers.
std::string CPrinter::ptrCType(const EP& e) const {
    if (!tdb || !e) return "";
    if (e->op == Op::Add || e->op == Op::Sub) {   // memo: isPtr/ptrCType recurse through Add chains
        auto it = ctMemo.find(e.get()); if (it != ctMemo.end()) return it->second.second;
        std::string r = ptrCTypeImpl(e); ctMemo[e.get()] = { e, r }; return r;
    }
    return ptrCTypeImpl(e);
}

std::string CPrinter::ptrCTypeImpl(const EP& e) const {
    if (tdb->hasUser()) { std::string u = userPtrCType(e); if (!u.empty()) return u; }   // user types (EmitUser.cpp)
    int t = structOf(e);
    if (t >= 0) return tdb->cName(t) + " *";
    switch (e->op) {
    case Op::Var: return IsPtrSize(e->size) ? webCType((int)e->k) : "";
    case Op::StackAddr: {   // the address of a frame variable: a pointer to what it was declared as (no cast where the callee agrees)
        if (!lite) return "";
        const StackVar* r = nullptr; int64_t off = (int64_t)e->k;
        for (auto& s : stackVars) if (off >= s.lo && off < s.hi) { r = &s; break; }
        if (!r || r->isVa || r->isParam) return "";
        auto bySize = [](int64_t n, bool fl) -> std::string {
            if (fl) return n == 4 ? "float *" : n == 8 ? "double *" : "";
            return n == 1 ? "_BYTE *" : n == 2 ? "_WORD *" : n == 4 ? "_DWORD *" : n == 8 ? "_QWORD *" : "";
        };
        if (!r->rec.empty()) {
            const RecField* f = recField(*r, off);
            if (!f) return "";
            return f->arr ? "_BYTE *" : bySize(f->size, f->fl);
        }
        if (r->hi - r->lo <= 8) return off == r->lo ? bySize(r->hi - r->lo, false) : "";
        if (r->el) return (off - r->lo) % r->el ? "char *" : bySize(r->el, r->elFl);   // an unaligned address is byte arithmetic off the array
        return "_BYTE *";   // a byte array
    }
    case Op::Call:
        if (IsPtrSize(e->size) && e->ty != Ty::Float && e->name.empty() && e->a[0]->op == Op::Global) {
            std::string r = dec.ptrTypeName(dec.typedRet((uint32_t)e->a[0]->k));
            if (r.empty() && lite) { const Summary* sm = dec.summary((uint32_t)e->a[0]->k, 1); if (sm && sm->retPtr && IsPtrSize(sm->retSize) && !userScalarRet((uint32_t)e->a[0]->k)) r = "void *"; }
            return r;
        }
        return "";
    case Op::Load: {
        if (!IsPtrSize(e->size) || e->ty == Ty::Float || IsTlsLoad(e)) return "";
        EP b; int64_t k; Split(e->a[0], b, k); std::string ct;
        const int sb = structOf(b); if (Hit(*tdb, sb, TableOff(*tdb, sb, k), e->size, false, nullptr, &ct) && ct.back() == '*') return ct;
        return "";
    }
    case Op::Add: case Op::Sub: {
        EP b; int64_t k; Split(e, b, k);
        int bt = k > 0 ? structOf(b) : -1;
        if (bt >= 0 && k < (int64_t)tdb->declSize(bt)) {
            if (const types::Field* f = tdb->declFieldAt(bt, (int32_t)k)) {   // &p->field
                std::string ct = tdb->fieldCType(*f);
                if (ct.empty()) return "_BYTE *";
                int64_t d = k - f->off;
                if (!(d % f->size) && (!d || f->count > 1)) return ct + " *";
            }
        }
        { EP tb, ti; int64_t tk = 0; int tt = -1;   // &table[i]: the entry type
          if (tableIndex(e, tb, ti, tk, tt) && tk % (int64_t)tdb->tableStride(tt) == 0) return tdb->cName(tt) + " *"; }
        // pointer arithmetic: prints through the pointer itself when byte-granular, else (char *)
        const EP& x = e->a[0]; const EP& y = e->a[1];
        if (lite) { EP p, n; int64_t es = elemStep(e, p, n, true); if (es) return ptrCType(p); }
        std::string cx = ptrCType(x), cy = e->op == Op::Add ? ptrCType(y) : "";
        if (!cx.empty() && !isPtr(y)) return BytePtrType(cx) ? cx : "char *";
        if (!cy.empty() && !isPtr(x)) return BytePtrType(cy) ? cy : "char *";
        return "";
    }
    default: return "";
    }
}

// The base of `base->field` when the type DB gives it struct bt: a CALL keeps its prototype's return type (`__int64`), which C
// cannot dereference -- cast it (`((T *)f(..))->field`; `sub_180211F34(..)->field_30` did not compile, 0x18050AE24)
static std::string FieldBase(CPrinter& P, const EP& b, int bt) {
    if (b && b->op == Op::Call) return "((" + P.tdb->cName(bt) + " *)" + P.expr(b, P_UNARY) + ")";
    return P.expr(b, P_POST);
}

bool CPrinter::tableEntry(const EP& base, const EP& idx, int64_t k, int bt, std::string& entry, int64_t& in) {
    const int64_t S = (int64_t)tdb->tableStride(bt);
    if (S <= 0) return false;
    int64_t n = k / S; in = k % S; if (in < 0) { in += S; --n; }
    std::string ix;
    if (idx) { ix = expr(idx, 0); if (n > 0) ix += " + " + std::to_string(n); else if (n < 0) ix += " - " + std::to_string(-n); }
    else ix = std::to_string(n);
    entry = FieldBase(*this, base, bt) + "[" + ix + "]";
    return true;
}

bool CPrinter::fieldAddr(const EP& e, std::string* out, int* prec) {
    if (!tdb || (e->op != Op::Add && e->op != Op::Sub)) return false;
    if (tdb->hasUser() && userAddr(e, out, prec)) return true;   // &p->member, &base[i] (user types)
    {   // &table[i], &table[i].field (a folded table type)
        EP tb, ti; int64_t tk = 0; int tt = -1;
        if (tableIndex(e, tb, ti, tk, tt)) {
            std::string r; int64_t in = 0;
            if (!tableEntry(tb, ti, tk, tt, r, in)) return false;
            if (in) {
                const types::Field* f = tdb->declFieldAt(tt, (int32_t)in);
                if (!f || f->off != in || tdb->fieldCType(*f).empty()) return false;
                r += "." + tdb->fieldName(*f);
            }
            if (out) { *out = "&" + r; *prec = P_UNARY; }
            return true;
        }
    }
    EP b; int64_t k; Split(e, b, k);
    int bt = k > 0 ? structOf(b) : -1;
    if (bt < 0 || k >= (int64_t)tdb->declSize(bt)) return false;
    const types::Field* f = tdb->declFieldAt(bt, (int32_t)k);
    if (!f) return false;
    int64_t d = k - f->off;
    if (!tdb->fieldCType(*f).empty() && (d % f->size || (d && f->count <= 1))) return false;
    if (!out) return true;
    std::string s = "&" + FieldBase(*this, b, bt) + "->" + tdb->fieldName(*f);
    if (tdb->fieldCType(*f).empty() && k == f->off) s = s.substr(1);   // a byte blob decays to _BYTE *
    else if (tdb->fieldCType(*f).empty()) s += Elem((int)(k - f->off));
    else if (f->count > 1) s += Elem((int)((k - f->off) / f->size));
    *out = s; *prec = s[0] == '&' ? P_UNARY : P_POST;
    return true;
}

bool CPrinter::fieldMem(const EP& addr, uint8_t size, bool fl, bool sgn, std::string& out, int& prec, std::string* lvType) {
    if (!tdb) return false;
    if (size == 8 && !fl && tdb->tlsType() >= 0) {
        EP ld = Mk(Op::Load, 8, { addr });
        if (IsTlsLoad(ld)) {
            out = "*(" + tdb->cName(tdb->tlsType()) + " **)" + expr(addr, P_UNARY); prec = P_UNARY;
            if (sgn) { out = "(__int64)" + out; }
            if (lvType) *lvType = tdb->cName(tdb->tlsType()) + " *";
            return true;
        }
    }
    {   // table[i].field (a folded table type)
        EP tb, ti; int64_t tk = 0; int tt = -1;
        if (tableIndex(addr, tb, ti, tk, tt)) {
            std::string r; int64_t in = 0; int el = 0; std::string ct;
            if (!tableEntry(tb, ti, tk, tt, r, in)) return false;
            const types::Field* f = Hit(*tdb, tt, in, size, fl, &el, &ct);
            if (!f) return false;
            out = r + "." + tdb->fieldName(*f);
            if (f->count > 1) out += Elem(el);
            prec = P_POST;
            if (sgn && !fl) { out = std::string(size == 1 ? "(char)" : size == 2 ? "(__int16)" : size == 4 ? "(int)" : "(__int64)") + out; prec = P_UNARY; }
            if (lvType) *lvType = ct;
            return true;
        }
    }
    EP b; int64_t k; Split(addr, b, k);
    int bt = structOf(b);
    if (bt < 0) return false;
    int el = 0; std::string ct;
    const types::Field* f = Hit(*tdb, bt, k, size, fl, &el, &ct);
    if (!f) return false;
    out = FieldBase(*this, b, bt) + "->" + tdb->fieldName(*f);
    if (f->count > 1) out += Elem(el);
    prec = P_POST;
    if (sgn && !fl) {
        out = std::string(size == 1 ? "(char)" : size == 2 ? "(__int16)" : size == 4 ? "(int)" : "(__int64)") + out;
        prec = P_UNARY;
    }
    if (lvType) *lvType = ct;
    return true;
}

// the access (size bytes at +off, scale 0 = no index) prints as `p[n]` / `*p` on a pointer of scalar type ct
static bool ElemMatch(const std::string& ct, int64_t off, uint8_t size, bool fl, int scale) {
    std::string et; int s = ElemOf(ct, &et);
    return s && size == s && fl == (et == "float" || et == "double") && off % s == 0 && (scale == 0 || scale == s);
}

// *(T *)(p + k) / *(T *)(p + i * s + k) with p a pointer to scalars: `p[n]`, `*p`, `*((T *)p + n)`.
int CPrinter::ptrElemBytes(const EP& p) const { return ElemOf(ptrCType(p)); }

bool CPrinter::elemMem(const EP& addr, uint8_t size, bool fl, bool sgn, std::string& out, int& prec, bool matchOnly) {
    if (!lite || size > 8) return false;
    EP b; int64_t k; Split(addr, b, k);
    std::string et, base; EP idx; int scale = 0;
    if (b->op == Op::Var) base = expr(b, P_POST);
    else if (EP p, i; IndexedBase(b, p, i)) { base = expr(p, P_POST); idx = i; scale = IndexScale(b); b = p; }
    else return false;
    int s = ElemOf(ptrCType(b), &et);
    if (!s) return false;
    bool match = (fl ? (size == s && (et == "float" || et == "double") && et == memType(size, true)) : (size == s && et == memType(size, false))) && k % s == 0;
    if (idx) {
        if (!match || scale != s) return false;
        int64_t n = k / s;
        std::string ix = intExpr(idx, n ? P_ADD : 0);
        if (n) {
            // The displacement is added by the 64-bit address calculation, even
            // when the index is a zero-extended 32-bit parameter.
            std::string disp = std::to_string(n);
            ix += n < 0 ? " - " + disp.substr(1) : " + " + disp;
            ix += "LL";
        }
        out = base + "[" + ix + "]"; prec = P_POST;
    } else if (match) {
        if (k == 0) {
            out = "*" + base; prec = P_UNARY;
            if (base.find_first_of("+-*/ ") != std::string::npos) out = "*(" + base + ")";
        } else if (!castArgs) {   // readable: the byte offset from the base, not a disguised element index
            out = "*(" + memType(size, fl) + " *)((char *)" + base + ByteOffTail(k) + ")";
            prec = P_UNARY;
        } else {                  // compilable/emit: keep the compact element-index form
            out = base + "[" + std::to_string(k / s) + "]"; prec = P_POST;
        }
    } else {
        if (s == 1 || k % size || matchOnly) return false;
        std::string t = memType(size, fl);
        if (sgn && !fl) t = size == 1 ? "char" : size == 2 ? "__int16" : size == 4 ? "int" : "__int64";
        out = k == 0 ? "*(" + t + " *)" + base
            : !castArgs ? "*(" + t + " *)((char *)" + base + ByteOffTail(k) + ")"
                        : "*((" + t + " *)" + base + (k < 0 ? " - " : " + ") + std::to_string((k < 0 ? -k : k) / size) + ")";
        prec = P_UNARY;
        return true;
    }
    if (sgn && !fl) { out = std::string(size == 1 ? "(char)" : size == 2 ? "(__int16)" : size == 4 ? "(int)" : "(__int64)") + out; prec = P_UNARY; }
    return true;
}

std::string CPrinter::fieldLvType(const EP& addr, uint8_t size, bool fl) const {
    if (!tdb) return "";
    if (tdb->hasUser()) { UAcc a; if (uResolve(addr, size, fl, false, a)) return a.exact ? tdb->userSpell(a.leaf) : ""; }
    if (size == 8 && !fl && tdb->tlsType() >= 0 && IsTlsLoad(Mk(Op::Load, 8, { addr }))) return tdb->cName(tdb->tlsType()) + " *";
    EP b; int64_t k; Split(addr, b, k); std::string ct;
    const int sb = structOf(b); return Hit(*tdb, sb, TableOff(*tdb, sb, k), size, fl, nullptr, &ct) ? ct : "";
}

std::string CPrinter::convTo(const std::string& ct, const EP& v, int minPrec) {
    uint64_t c = 1;
    if (IsConst(v, &c) && c == 0) return "0";
    // Keep the non-null arm pointer-typed. MSVC otherwise selects registers for an
    // integer ternary before converting the result back to a pointer.
    if (v && !ct.empty() && ct.back() == '*' && v->op == Op::Ite && v->a[0]->op == Op::Eq &&
        IsConst(v->a[0]->a[1], &c) && c == 0 && IsConst(v->a[1], &c) && c == 0 &&
        v->a[2]->op == Op::Add && isPtr(v->a[2])) {
        const EP nonzero = Mk(Op::Ne, v->a[0]->size, v->a[0]->a);
        std::string select = expr(nonzero, P_TERN + 1) + " ? " +
                             convTo(ct, v->a[2], P_TERN + 1) + " : 0";
        return minPrec > P_TERN ? "(" + select + ")" : select;
    }
    std::string vt = ptrCType(v);
    if (vt == ct || (!vt.empty() && SameCT(ct, vt))) return expr(v, minPrec);   // void * converts both ways
    if (lite && ct == "void *" && vt.empty() && (v->op == Op::StackAddr || StrLit(dec.image(), v))) return expr(v, minPrec);   // "s", &v1 decay to void *
    if (lite && (ct == "_BYTE *" || ct == "char *") && vt.empty() && v->op == Op::Global && NarrowStr(dec.image(), v)) return expr(v, minPrec);   // "s" to a byte pointer: a sign warning only
    if (lite && (ct == "void *" || ElemOf(ct)) && vt.empty() && v->op == Op::Load && v->size == 8 && v->ty != Ty::Float && !floatish(v)) {
        ptrLoad = true; ptrLoadT = ct;
        std::string s = expr(v, P_UNARY);
        ptrLoad = false;
        if (s.compare(0, 2, "*(") != 0 || s.compare(2, ct.size() - 1, ct.substr(0, ct.size() - 1)) != 0) s = "(" + ct + ")" + s;
        return minPrec > P_UNARY ? "(" + s + ")" : s;
    }
    if (tdb && tdb->hasUser() && !vt.empty()) {   // a derived user struct to its base: &p->base(.base...)
        const types::UTy *from = tdb->userParse(vt), *to = tdb->userParse(ct);
        if (from && to && from->ptr == 1 && to->ptr == 1 && from->sid >= 0 && to->sid >= 0) {
            const auto& U = tdb->user()->t; std::string path; int sid = from->sid;
            for (int d = 0; d < 8 && sid != to->sid && !U.structs[sid].base.empty(); ++d) { path += path.empty() ? "base" : ".base"; sid = U.find(U.structs[sid].base); if (sid < 0) break; }
            if (sid == to->sid && !path.empty()) { std::string r = "&" + expr(v, P_POST) + "->" + path; return minPrec > P_UNARY ? "(" + r + ")" : r; }
        }
    }
    std::string s = "(" + ct + ")" + (floatish(v) && v->size <= 8 ? bitsExpr(v) : expr(v, P_UNARY));
    return minPrec > P_UNARY ? "(" + s + ")" : s;
}

// ---- variable typing -----------------------------------------------------------------------
// Parameters take the signature's type (fixed: callers convert to it). Every other 8-byte integer
// web chooses between __int64 and the pointer type its definitions mostly have, by counting the
// casts each choice prints: a pointer value assigned to an integer needs (__int64), an integer use
// of a pointer variable (arithmetic, an integer parameter, an integer store) needs one too, a
// struct pointer used as a load base gains `p->field`. A few rounds settle copies and chains.
namespace {
// a value of pointer type `from` goes where `to` is expected without a cast
bool Compat(const std::string& to, const std::string& from) { return SameCT(to, from); }
struct VarUse {
    char k;               // I indexed mem base (idx = scale), M mem base, A arithmetic, Z ==0 / !, C call arg, P copy, S stored, R returned, L low bits, O other
    int64_t off = 0;      // M/A: constant offset
    bool konst = false;   // A: p + off with a constant off
    uint8_t size = 0;     // M: access width / S: store width
    bool fl = false;      // M: float access
    uint32_t callee = 0;  // C
    size_t idx = 0;       // C
    int dst = -1;         // P: destination web
    EP addr;              // S: store address
};
} // namespace

// No `--types`: an empty DB, so the same machinery types pointer parameters (ParamInfo::ptr) and the
// locals copied from them with scalar pointers (`_QWORD *`, `_BYTE *`) and no structs.
static const types::Db& LiteDb() { static const types::Db db; return db; }

void CPrinter::typeVars() {
    static const bool noPtr = getenv("REVERSEME_DC_NOPTR") != nullptr;
    tdb = dec.typeDb;
    lite = !noPtr;
    if (!tdb) {
        if (!lite) return;
        tdb = &LiteDb();
    }
    if (fn.retSize == 8 && !fn.retFloat) {
        retC = dec.ptrTypeName(dec.typedRet(fn.rva));
        if (retC.empty() && lite && fn.retPtr && !userScalarRet(fn.rva)) retC = "void *";
    }
    auto W = [&](int v) { return fn.vars[v].web >= 0 ? fn.vars[v].web : v; };
    std::set<int> fixed, opaque;
    for (size_t i = 0; i < fn.params.size(); ++i) {
        const ParamInfo& p = fn.params[i];
        if (p.var < 0) continue;
        int w = W(p.var); fixed.insert(w);
        int code = dec.typedParam(fn.rva, i, fn.params);
        if (code >= 0) webTy[w] = code;
        std::string ct = dec.ptrTypeName(code);
        if (!ct.empty()) webCT[w] = ct;
        else if (lite && p.ptr && !p.isFloat && IsPtrSize(p.size) && !userScalarArg(fn.rva, i)) webCT[w] = PtrElemName(p.ptr) + " *";
    }
    if (tdb->hasUser()) { typeParamsFromCalls(); typeUserVars(fixed); nameUserVars(); }
    // definitions and uses of every candidate web
    std::map<int, std::vector<EP>> defs;
    std::map<int, std::vector<VarUse>> uses;
    auto var8 = [&](const EP& e) { return e && e->op == Op::Var && IsPtrSize(e->size); };
    auto use = [&](const EP& v, VarUse u) { uses[W((int)v->k)].push_back(std::move(u)); };
    std::function<void(const EP&, char)> walk;
    auto memBase = [&](const EP& addr, uint8_t size, bool fl) {
        EP b; int64_t k; Split(addr, b, k);
        if (var8(b)) { VarUse u{ 'M' }; u.off = k; u.size = size; u.fl = fl; use(b, u); }
        else if (EP p, i; lite && IndexedBase(b, p, i)) { VarUse u{ 'I' }; u.off = k; u.size = size; u.fl = fl; u.idx = IndexScale(b); use(p, u); walk(i, 'O'); }
        else walk(b, 'A');
    };
    walk = [&](const EP& e, char ctx) {
        if (!e) return;
        if (e->op == Op::Var) { if (IsPtrSize(e->size)) use(e, VarUse{ ctx }); else use(e, VarUse{ 'L' }); return; }
        switch (e->op) {
        case Op::Load: memBase(e->a[0], e->size, e->ty == Ty::Float); return;
        case Op::Add: case Op::Sub: {
            EP b; int64_t k; Split(e, b, k);
            if (var8(b) && b != e) { VarUse u{ 'A' }; u.off = k; u.konst = true; use(b, u); return; }
            for (auto& x : e->a) walk(x, 'A');
            return;
        }
        case Op::Eq: case Op::Ne: {
            uint64_t z = 1;
            for (int i = 0; i < 2; ++i) walk(e->a[i], IsConst(e->a[1 - i], &z) && z == 0 ? 'Z' : 'O');
            return;
        }
        case Op::LNot: walk(e->a[0], 'Z'); return;
        case Op::Low: walk(e->a[0], 'L'); return;
        case Op::Call: {
            uint32_t callee = e->name.empty() && e->a[0]->op == Op::Global ? (uint32_t)e->a[0]->k : 0;
            if (!callee) walk(e->a[0], 'O');
            for (size_t i = 1; i < e->a.size(); ++i) {
                if (var8(e->a[i])) { VarUse u{ 'C' }; u.callee = callee; u.idx = i - 1; use(e->a[i], u); }
                else walk(e->a[i], 'O');
            }
            return;
        }
        default: for (auto& x : e->a) walk(x, 'O'); return;
        }
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& st : B.st) {
            if (st.k == SK::Nop) continue;
            for (int d : st.defs) opaque.insert(W(d));
            if ((st.k == SK::Assign || st.k == SK::Call) && st.dst >= 0) {
                defs[W(st.dst)].push_back(st.val);
                if (var8(st.val)) { VarUse u{ 'P' }; u.dst = W(st.dst); use(st.val, u); continue; }
            }
            if (st.k == SK::Store) {
                memBase(st.addr, st.size, false);
                if (var8(st.val)) { VarUse u{ 'S' }; u.size = st.size; u.addr = st.addr; use(st.val, u); }
                else walk(st.val, 'O');
                continue;
            }
            if (st.k == SK::Asm) { for (auto& x : st.uses) walk(x, 'O'); if (st.val) walk(st.val, 'O'); continue; }
            walk(st.val, 'O');
        }
        const Term& t = B.t;
        if (t.k == TK::Ret && var8(t.retVal)) use(t.retVal, VarUse{ 'R' }); else walk(t.retVal, 'O');
        walk(t.cond, 'O'); walk(t.idx, 'O'); walk(t.retXmm, 'O');
    }
    // casts printed with the web an integer (ci) / a pointer of type ct (cp)
    auto cost = [&](int w, const std::string& ct, int& ci, int& cp) {
        ci = cp = 0;
        int st = ct.back() == '*' && ct.compare(0, ct.size() - 2, "void") != 0 && !BytePtrType(ct) ? 1 : 0;   // needs (char *) for arithmetic
        int sid = -1; 
        if (const types::Type* T = tdb->typeByName(ct.substr(0, ct.size() - 2))) sid = T->id;
        for (auto& v : defs[w]) {
            uint64_t z = 1;
            if (IsConst(v, &z) && z == 0) continue;
            std::string vt = ptrCType(v);
            if (lite && (ct == "void *" || ElemOf(ct)) && vt.empty()) {
                // an 8-byte load prints as `*(void **)addr` and an address atom (&g, "s", &v1) decays: no cast
                // as a pointer, `(__int64)` as an integer
                if (isPtr(v)) { ++ci; if (ct == "void *" && (v->op == Op::StackAddr || StrLit(dec.image(), v))) continue; if (ct == "_BYTE *" && NarrowStr(dec.image(), v)) continue; ++cp; continue; }
                if (v->op == Op::Load && v->size == 8 && v->ty != Ty::Float && !floatish(v)) {
                    // `*(void **)addr` costs the cast `*(_QWORD *)addr` did; a typed-element load `a1[3]` gains one
                    EP lb; int64_t lk; Split(v->a[0], lb, lk);
                    EP lp, li; int ls = ElemOf(lb->op == Op::Var ? ptrCType(lb) : IndexedBase(lb, lp, li) ? ptrCType(lp) : std::string());
                    if (ls == 8 && lk % 8 == 0) ++cp;
                    continue;
                }
            }
            if (!vt.empty()) ++ci;
            if (!(vt == ct || (!vt.empty() && SameCT(ct, vt)))) ++cp;
        }
        for (auto& u : uses[w]) {
            switch (u.k) {
            case 'M': if (sid >= 0 && Hit(*tdb, sid, TableOff(*tdb, sid, u.off), u.size, u.fl, nullptr, nullptr)) cp -= 1;
                      else if (lite && ElemMatch(ct, u.off, u.size, u.fl, 0)) cp -= 1;
                      else cp += st;
                      break;
            case 'A': {
                bool fa = sid >= 0 && u.off > 0 && u.off < (int64_t)tdb->declSize(sid) && tdb->declFieldAt(sid, (int32_t)u.off);
                if (!fa && !(lite && u.konst && ElemOf(ct) > 1 && u.off % ElemOf(ct) == 0)) cp += st;
                break;
            }
            case 'I': if (lite && ElemMatch(ct, u.off, u.size, u.fl, (int)u.idx)) cp -= 1; else cp += st; break;
            case 'Z': case 'L': break;
            case 'C': {
                const Summary* sm = u.callee ? dec.summary(u.callee, 1) : nullptr;
                std::string pc = sm ? dec.ptrTypeName(dec.typedParam(u.callee, u.idx, sm->params)) : "";
                if (pc.empty() && lite && sm && u.idx < sm->params.size() && sm->params[u.idx].ptr && !sm->params[u.idx].isFloat && sm->params[u.idx].size == 8 && !userScalarArg(u.callee, u.idx))
                    pc = PtrElemName(sm->params[u.idx].ptr) + " *";
                if (!pc.empty()) { ++ci; if (!Compat(pc, ct)) ++cp; } else ++cp;
                break;
            }
            case 'P': { auto it = webCT.find(u.dst); std::string d = it == webCT.end() ? "" : it->second;
                        if (!d.empty()) { ++ci; if (!Compat(d, ct)) ++cp; } else ++cp; break; }
            case 'S': { std::string lv = fieldLvType(u.addr, u.size, false);
                        if (!lv.empty() && lv.back() == '*') { ++ci; if (!Compat(lv, ct)) ++cp; } else ++cp; break; }
            case 'R': if (!retC.empty()) { ++ci; if (!Compat(retC, ct)) ++cp; } else ++cp; break;
            default: ++cp; break;
            }
        }
    };
    std::vector<int> cand;
    for (auto& [w, d] : defs) {
        auto it = webs.find(w);
        if (fixed.count(w) || opaque.count(w) || it == webs.end() || it->second.isFloat || !IsPtrSize(it->second.width)) continue;
        cand.push_back(w);
    }
    // a scalar element type only when every access through the web reads that scalar: one pointer read at several widths
    // (a byte flag at +0x10, a function pointer at +0x20) is a struct, and `_BYTE *` printed v1[16] next to (v1 + 0x20) --
    // as `void *` each access prints at its byte offset (PtrParams.cpp: the same rule for parameters)
    auto mixedFor = [&](int w, const char* e) {
        for (auto& u : uses[w])
            if ((u.k == 'M' || u.k == 'I') && !ElemMatch(e, u.off, u.size, u.fl, u.k == 'I' ? (int)u.idx : 0)) return true;
        return false;
    };
    for (int round = 0, changed = 1; changed && round < 8; ++round) {
        changed = 0;
        for (int w : cand) {
            ctMemo.clear();
            std::map<std::string, int> votes;
            for (auto& v : defs[w]) { std::string vt = ptrCType(v); if (!vt.empty()) votes[vt]++; }
            std::string best; int bn = 0;
            for (auto& [t, n] : votes) if (n > bn) { bn = n; best = t; }
            std::string now = webCT.count(w) ? webCT[w] : "";
            std::string pick;
            if (!best.empty()) {
                // the definitions' own type, else `void *` (converts to and from any pointer
                // without a cast; GNU C byte arithmetic), else __int64
                int ci, cp; cost(w, best, ci, cp);
                bool isStruct = tdb->typeByName(best.substr(0, best.size() - 2)) != nullptr;
                if (cp < ci || (isStruct && cp <= ci && cp < 0)) pick = best;
                int vi, vp; cost(w, "void *", vi, vp);
                if (vp < (pick.empty() ? ci : cp)) pick = "void *";
                if (lite && best == "void *") {   // a `void *` definition converts to any pointer: the scalar its accesses use may print fewer casts
                    int cur = pick == "void *" ? vp : pick.empty() ? ci : cp;
                    for (const char* e : { "_BYTE *", "_WORD *", "_DWORD *", "_QWORD *", "float *", "double *" }) {
                        if (mixedFor(w, e)) continue;
                        int ei, ep; cost(w, e, ei, ep);
                        if (ep < cur) { pick = e; cur = ep; }
                    }
                }
            } else if (lite) {   // no typed definition (loads, atoms): a pointer when that prints fewer casts
                int vi, vp; cost(w, "void *", vi, vp);
                if (vp < vi) { pick = "void *"; vi = vp; }
                // ... to scalars when their accesses outnumber the casts they cost
                for (const char* e : { "_BYTE *", "_WORD *", "_DWORD *", "_QWORD *", "float *", "double *" }) {
                    if (mixedFor(w, e)) continue;
                    int ei, ep; cost(w, e, ei, ep);
                    if (ep < vi) { pick = e; vi = ep; }
                }
                // ... to the struct the function returns it as (a table loaded from a global, filled, returned:
                // `v1 = qword_X; ... return v1;` under a typed return reads v1[1].field_8 = "pong")
                if (!retC.empty() && retC.back() == '*' && tdb->typeByName(retC.substr(0, retC.size() - 2)))
                    for (auto& u : uses[w]) if (u.k == 'R') { int si, sp; cost(w, retC, si, sp); if (sp < vi) { pick = retC; vi = sp; } break; }
            }
            // user types win (a user-typed definition or use decides) unless a definition is integer
            // arithmetic: then the web is not one pointer and the cast count above decides
            bool arith = false;
            if (tdb->hasUser())
                for (auto& v : defs[w]) {
                    uint64_t z = 1;
                    if (v->op == Op::Var || v->op == Op::Load || v->op == Op::Call || v->op == Op::Global || (IsConst(v, &z) && z == 0)) continue;
                    if ((v->op == Op::Add || v->op == Op::Sub) && (!ptrCType(v).empty() || IsConst(v->a[1]) || IsConst(v->a[0]))) continue;   // stepping
                    arith = true;
                }
            if (tdb->hasUser() && !arith) {
                // a user-typed definition next to a foreign one (an untyped call or load) is a reused
                // register, not one pointer: then only the cast count decides
                std::map<std::string, int> uv; int userDefs = 0, foreign = 0;
                for (auto& v : defs[w]) {
                    types::UTy t; uint64_t z = 1;
                    if (uPtr(v, t) && (t.sid >= 0 || v->op == Op::Load || v->op == Op::Call)) { uv[tdb->userSpell(t)] += 2; ++userDefs; }
                    else if ((v->op == Op::Call || v->op == Op::Load) && !(IsConst(v, &z) && z == 0)) ++foreign;
                }
                if (userDefs && foreign) uv.clear();
                for (auto& u : uses[w]) {
                    const types::UTy* t = nullptr; std::string lv;
                    if (u.k == 'C' && u.callee) t = tdb->userArg(u.callee, (int)u.idx);
                    else if (u.k == 'S') { lv = fieldLvType(u.addr, u.size, false); t = tdb->userParse(lv); }
                    else if (u.k == 'R') t = tdb->userRet(fn.rva);
                    if (t && t->isPtr() && !(userDefs && foreign)) uv[tdb->userSpell(*t)]++;
                }
                int bu = 0; for (auto& [t, n] : uv) if (n > bu) { bu = n; pick = t; }
            }
            if (pick == now) continue;
            changed = 1;
            if (pick.empty()) { webCT.erase(w); webTy.erase(w); continue; }
            webCT[w] = pick;
            if (const types::Type* T = tdb->typeByName(pick.substr(0, pick.size() - 2))) webTy[w] = T->id; else webTy.erase(w);
        }
    }
    ctMemo.clear();
    for (auto& [w, ct] : webCT) { auto it = webs.find(w); if (it != webs.end()) it->second.type = ct; }
}

} // namespace dc
