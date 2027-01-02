// dc/EmitVars.cpp — variable naming and typing for C emission.
//
// Variables are out-of-SSA webs. Parameters are a1..aN by slot; locals are
// v1..vN in order of first appearance. A web's type comes from its value
// width, its register class (xmm = float/double), boolean definitions, and a
// signedness vote over the comparisons/shifts/extensions that read it.
// Escaped frame regions become locals too (scalars, or _BYTE arrays).
#include "dc/EmitC.h"
#include "dc/GoAbi.h"
#include "types/Db.h"
#include <algorithm>
#include <cctype>
#include <functional>
#include <map>
#include <set>

namespace dc {

// May parameter `pv` and its home slot at `off` print as ONE C variable? Only while no reader can see them differ: the code keeps
// two copies of the value (the register and the slot), and either may change alone. sub_18024BE50 zeroes the slot and passes it as an
// output while the register still holds the bytes left; as one variable `a3 = 0; n = f(&a3); a3 -= n;` ended its loop after one round.
// A forward walk over the paths: the slot changed since the two agreed (a read of the register's variable would now be wrong), the
// variable changed (a read of the slot would), the slot's address was taken (a call or a store elsewhere may read and write it).
static bool HomeSlotIsParam(Function& fn, int pv, int64_t off) {
    enum : uint8_t { kSlotNew = 1, kVarNew = 2, kTaken = 4 };
    const int web = fn.vars[pv].web;
    auto ours = [&](int v) { return v >= 0 && v < (int)fn.vars.size() && fn.vars[v].web == web; };
    auto inSlot = [&](const EP& a) { return a && a->op == Op::StackAddr && (int64_t)a->k >= off && (int64_t)a->k < off + 8; };
    struct Seen { bool var = false, slot = false, taken = false, calls = false; };
    std::function<void(const EP&, Seen&)> look = [&](const EP& e, Seen& r) {
        if (!e) return;
        if (e->op == Op::Var) { r.var |= ours((int)e->k); return; }
        if (e->op == Op::Load && e->a.size() == 1 && inSlot(e->a[0])) { r.slot = true; return; }
        if (inSlot(e)) { r.taken = true; return; }
        r.calls |= e->op == Op::Call;
        for (auto& x : e->a) look(x, r);
    };
    bool ok = true;
    auto reads = [&](const Seen& r, uint8_t& st) {
        if ((r.var && (st & kSlotNew)) || ((r.slot || r.taken) && (st & kVarNew))) ok = false;
        if (r.taken) st |= kTaken;
    };
    auto elsewhere = [&](uint8_t& st) { if (st & kTaken) { if (st & kVarNew) ok = false; st |= kSlotNew; } };
    auto walk = [&](Block& B, uint8_t st) {
        for (auto& s : B.st) {
            if (s.k == SK::Nop) continue;
            const bool toSlot = s.k == SK::Store && inSlot(s.addr);
            Seen r; ForEachExpr(s, [&](EP& e) { if (!(toSlot && e == s.addr)) look(e, r); });
            reads(r, st);
            if (s.k == SK::Call || s.k == SK::Asm || r.calls || (s.k == SK::Store && s.addr && s.addr->op != Op::StackAddr)) elsewhere(st);
            if (toSlot) {
                EP v = s.val; if (v && v->op == Op::Low && v->a.size() == 1) v = v->a[0];
                if (v && v->op == Op::Var && ours((int)v->k)) st &= ~(kSlotNew | kVarNew);
                else st |= kSlotNew;
            }
            const bool fromSlot = s.k == SK::Assign && s.val && s.val->op == Op::Load && s.val->a.size() == 1 && inSlot(s.val->a[0]);
            for (int d : StmtDefs(s))
                if (ours(d)) { st &= ~kSlotNew; if (fromSlot) st &= ~kVarNew; else st |= kVarNew; }
        }
        Seen r; ForEachExpr(B.t, [&](EP& e) { look(e, r); });
        reads(r, st);
        if (B.t.k == TK::TailCall || B.t.k == TK::IndirJmp) elsewhere(st);
        return st;
    };
    // each block once per state it is entered in (at most 8): the flags of different paths are not mixed
    std::vector<uint8_t> done(fn.b.size(), 0);
    std::vector<std::pair<int, uint8_t>> todo{ { fn.entry, 0 } };
    while (ok && !todo.empty()) {
        auto [b, st] = todo.back(); todo.pop_back();
        if (b < 0 || fn.b[b].dead || (done[b] >> st & 1)) continue;
        done[b] |= (uint8_t)(1u << st);
        const uint8_t out = walk(fn.b[b], st);
        for (int n : fn.b[b].succ) todo.push_back({ n, out });
    }
    return ok;
}

std::string QuoteC(const std::string& s, bool wide) {
    std::string o = wide ? "L\"" : "\"";
    for (unsigned char c : s) {
        switch (c) {
        case '\n': o += "\\n"; break; case '\r': o += "\\r"; break; case '\t': o += "\\t"; break;
        case '"': o += "\\\""; break; case '\\': o += "\\\\"; break;
        default:
            if (c < 0x20 || c == 0x7F) { char b[8]; snprintf(b, sizeof b, "\\x%02X", c); o += b; }
            else o += (char)c;
        }
    }
    return o + "\"";
}

// A symbol name as a C identifier: C++ scopes `a::b` -> `a__b`, quotes/backticks and the name
// provider's `?` (uncertain) marks dropped, any other non-identifier character -> `_`.
std::string CIdent(const std::string& n) {
    std::string o;
    for (size_t i = 0; i < n.size(); ++i) {
        char c = n[i];
        if (isalnum((unsigned char)c) || c == '_') o += c;
        else if (c == '`' || c == '\'' || c == '?') continue;
        else if (c == ':' && i + 1 < n.size() && n[i + 1] == ':') { o += "__"; ++i; }
        else if (!o.empty() && o.back() != '_') o += '_';
    }
    while (o.size() > 1 && o.back() == '_' && n.back() != '_') o.pop_back();
    if (o.empty() || isdigit((unsigned char)o[0])) o = "_" + o;
    return o;
}

std::string CPrinter::typeName(uint8_t size, bool isFloat, bool isUnsigned, bool isBool) const {
    if (isFloat) return size == 4 ? "float" : size == 8 ? "double" : "__m128";
    if (isBool && size == 1) return "bool";
    std::string u = isUnsigned ? "unsigned " : "";
    switch (size) {
    case 1: return isUnsigned ? "unsigned __int8" : "char";
    case 2: return u + "__int16";
    case 4: return isUnsigned ? "unsigned int" : "int";
    case 16: return "__int128";
    default: return u + "__int64";
    }
}

std::string CPrinter::memType(uint8_t size, bool isFloat) const {
    if (isFloat) return size == 4 ? "float" : size == 8 ? "double" : "__m128";
    switch (size) { case 1: return "_BYTE"; case 2: return "_WORD"; case 4: return "_DWORD"; case 16: return "_OWORD"; default: return "_QWORD"; }
}

// A C++ name (`a::b`, `std::x<int>::y`) printed as written, not as a C identifier: only for readable output of a
// build with user types (IDA prints these names the same way). The name provider's `?` marks and quotes are dropped.
std::string ReadableName(const std::string& n) {
    if (n.find("::") == std::string::npos) return std::string();
    std::string o;
    for (char c : n) if (c != '`' && c != '\'' && c != '?') o += c;
    return o;
}

std::string CPrinter::fnName(uint32_t rva) const {
    if (dec.fnName) {
        std::string n = dec.fnName(rva);
        if (!n.empty()) {
            if (!castArgs && dec.typeDb && dec.typeDb->hasUser()) {
                // Hex-Rays prints a __cdecl function without the underscore the C decoration added (`_onexit` -> `onexit`)
                if (n.size() > 1 && n[0] == '_') if (const types::UProto* up = dec.typeDb->userProto(rva)) if (up->cc == "__cdecl") n = n.substr(1);
                std::string r = ReadableName(n); if (!r.empty()) return r;
                return CIdent(n);
            }
            return CIdent(n);
        }
    }
    if (dec.go) { std::string n = dec.go->name(rva); if (!n.empty()) return CIdent(n); }
    auto it = dec.image().exports.find(rva);
    if (!dec.fnName && it != dec.image().exports.end()) return CIdent(it->second);
    char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(dec.image().base + rva)); return b;
}

// The summary of an unnamed function that only hands its arguments on to memcpy & co. (readable output only).
const Summary* CPrinter::memWrapper(uint32_t rva) const {
    if (castArgs) return nullptr;
    const Summary* s = dec.summary(rva, 1);
    return s && !s->wrapName.empty() && !(dec.fnName && !dec.fnName(rva).empty()) ? s : nullptr;
}

// A call to a pure `jmp [__imp_X]` thunk prints as `X(...)` (memset/memcpy/...) rather than the thunk's
// own sub_ name -- unless the thunk has a real user/export name, which the user chose and wins.
std::string CPrinter::calleeName(uint32_t rva) const {
    if (const Summary* s = dec.summary(rva, 1); s && !s->thunkName.empty()) {
        bool named = dec.fnName && !dec.fnName(rva).empty();
        if (!named) return CIdent(s->thunkName);
    }
    if (const Summary* s = memWrapper(rva)) return s->wrapName;
    return fnName(rva);
}

std::string CPrinter::vNote(uint64_t ip, bool named) const {
    if (!annotateRecords) return "";
    for (const VSite& v : fn.vsites) {
        if (v.ip != ip) continue;
        if (v.how != VH_CHA_THIS || v.cands.empty()) return "";
        if (v.status == VS_SOLE) {
            if (v.rewritten) return " /* devirt: " + v.cls + "::vf" + std::to_string(v.slot) + ", sole implementation, closed world */";
            return " /* devirt: sole implementation " + fnName(v.target) + " of " + v.cls + "::vf" + std::to_string(v.slot) + " (closed world; --devirt=cha rewrites) */";
        }
        if (v.status == VS_CANDS) {
            std::string t = " /* may be:";
            for (size_t i = 0; i < v.cands.size(); ++i) t += (i ? " |" : "") + std::string(" ") + fnName(v.cands[i]);
            return t + " (" + v.cls + "::vf" + std::to_string(v.slot) + ", closed world) */";
        }
    }
    return "";
}

std::string CPrinter::dataName(uint32_t rva, uint8_t size, bool isFloat) const {
    if (dec.dataName) {
        std::string n = dec.dataName(rva);
        if (!n.empty()) {
            if (!castArgs && dec.typeDb && dec.typeDb->hasUser()) {
                // Hex-Rays prints a __cdecl function without the underscore the C decoration added (`_onexit` -> `onexit`)
                if (n.size() > 1 && n[0] == '_') if (const types::UProto* up = dec.typeDb->userProto(rva)) if (up->cc == "__cdecl") n = n.substr(1);
                std::string r = ReadableName(n); if (!r.empty()) return r;
                return CIdent(n);
            }
            return CIdent(n);
        }
    }
    if (dec.go) { std::string n = dec.go->dataName(rva); if (!n.empty()) return CIdent(n); }
    const char* p = size == 1 ? "byte_" : size == 2 ? "word_" : size == 4 ? "dword_" : size == 8 ? "qword_" : size == 16 ? "xmmword_" : "unk_";
    if (isFloat && size == 4) p = "flt_";
    if (isFloat && size == 8) p = "dbl_";
    char b[48]; snprintf(b, sizeof b, "%s%llX", p, (unsigned long long)(dec.image().base + rva)); return b;
}

std::string CPrinter::constant(uint64_t v, uint8_t size) const {
    v &= MaskOf(size);
    int64_t s = SignExt(v, size);
    char b[40];
    if (s < 0 && s >= -0x10000) { snprintf(b, sizeof b, "-%lld", (long long)-s); return b; }
    if (v < 10) { snprintf(b, sizeof b, "%llu", (unsigned long long)v); return b; }
    snprintf(b, sizeof b, "0x%llX", (unsigned long long)v);
    return b;
}

const WebInfo* CPrinter::web(int var) const {
    if (var < 0 || var >= (int)fn.vars.size()) return nullptr;
    int w = fn.vars[var].web >= 0 ? fn.vars[var].web : var;
    auto it = webs.find(w); return it == webs.end() ? nullptr : &it->second;
}

void CPrinter::analyzeVars() {
    auto W = [&](int v) { return fn.vars[v].web >= 0 ? fn.vars[v].web : v; };
    int order = 0;
    auto touch = [&](int v) {
        WebInfo& wi = webs[W(v)];
        wi.used = true;
        if (wi.order > order) wi.order = order;
        ++order;
        const Loc& l = fn.locs[fn.vars[v].loc];
        if (l.kind == LocKind::Xmm || (l.kind == LocKind::Tmp && l.size == 16)) wi.isFloat = true;   // Tmp 16: xmm0 kept across a call
    };
    // votes + float widths from uses
    std::function<void(const EP&)> scan = [&](const EP& e) {
        if (IsCmpOp(e->op) || e->op == Op::Shr || e->op == Op::Sar || e->op == Op::UDiv || e->op == Op::SDiv) {
            bool uns = e->op == Op::Ult || e->op == Op::Ule || e->op == Op::Ugt || e->op == Op::Uge || e->op == Op::Shr || e->op == Op::UDiv;
            bool sgn = e->op == Op::Slt || e->op == Op::Sle || e->op == Op::Sgt || e->op == Op::Sge || e->op == Op::Sar || e->op == Op::SDiv;
            for (auto& k : e->a) {
                const EP* x = &k; if ((*x)->op == Op::Low) x = &(*x)->a[0];
                if ((*x)->op == Op::Var) { WebInfo& wi = webs[W((int)(*x)->k)]; if (uns) wi.unsignedVotes++; if (sgn) wi.signedVotes++; }
            }
        }
        if ((e->op == Op::ZExt || e->op == Op::SExt) && e->a[0]->op == Op::Var) {
            WebInfo& wi = webs[W((int)e->a[0]->k)]; if (e->op == Op::ZExt) wi.unsignedVotes++; else wi.signedVotes++;
        }
        if (e->op == Op::Var) touch((int)e->k);
        for (auto& k : e->a) scan(k);
    };
    for (size_t i = 0; i < fn.params.size(); ++i) {
        const ParamInfo& p = fn.params[i];
        if (p.var < 0) continue;
        WebInfo& wi = webs[W(p.var)];
        wi.isParam = true; wi.name = "a" + std::to_string(i + 1); wi.isFloat = p.isFloat; wi.width = p.cw(); wi.used = true;
        if (p.ty == Ty::UInt) wi.unsignedVotes += 1000; else if (p.ty == Ty::SInt) wi.signedVotes += 1000;   // Calls.cpp: the entry's movzx / movsx
    }
    // the rows of a __vectorcall HVA parameter (Calls.cpp: live-in xmm vars of slot hvaParam): members of the struct parameter,
    // `a1.r[2]` -- a by-value copy, so the body may also write them
    if (fn.hvaParam >= 0)
        for (auto& [v, row] : fn.hvaRowVar) {
            WebInfo& wi = webs[W(v)];
            wi.isParam = true; wi.name = "a" + std::to_string(fn.hvaParam + 1) + ".r[" + std::to_string(row) + "]";
            wi.isFloat = true; wi.width = 16; wi.used = true;
        }
    std::vector<int> blocks;
    for (size_t b = 0; b < fn.b.size(); ++b) if (!fn.b[b].dead) blocks.push_back((int)b);
    std::stable_sort(blocks.begin(), blocks.end(), [&](int x, int y) { return fn.b[x].start < fn.b[y].start; });
    std::set<int> wholeVectorDefs, incompatibleVectorDefs;
    std::map<int, std::vector<uint8_t>> defW; std::map<int, int> nonBoolDefs, boolDefs;
    for (int b : blocks) {
        for (auto& s : fn.b[b].st) {
            if (s.k == SK::Nop) continue;
            ForEachExpr(s, [&](EP& e) { scan(e); });
            if (s.dst >= 0) {
                touch(s.dst);
                int w = W(s.dst);
                if (s.val) {
                    defW[w].push_back(s.val->size);
                    if (fn.vars[w].size == 16) {
                        if (s.val->size == 16 && (s.val->op == Op::Load || s.val->op == Op::Const || s.val->op == Op::Undef))
                            wholeVectorDefs.insert(w);
                        else if (!(s.val->size == 16 && s.val->op == Op::ZExt && s.val->a[0]->size >= 4 && (s.val->a[0]->op == Op::Load || s.val->a[0]->ty == Ty::Float)))   // (`movss xmm0, [m]`, spilled whole)
                            incompatibleVectorDefs.insert(w);
                        else
                            wholeVectorDefs.insert(w);
                    }
                    if (s.val->ty == Ty::Bool || IsCmpOp(s.val->op)) boolDefs[w]++; else nonBoolDefs[w]++;
                }
            }
            for (int d : s.defs) touch(d);
            // a __vectorcall HVA call's result rows: whole registers (a row stored with movaps keeps all four lanes)
            if (s.hvaRows >= 2) for (int k = 0; k < s.hvaRows; ++k) {
                int v = k == 0 ? s.dst : s.rowDst[k - 1];
                if (v < 0) continue;
                touch(v); WebInfo& wr = webs[W(v)]; wr.isFloat = true; defW[W(v)].push_back(16); nonBoolDefs[W(v)]++;
            }
        }
        ForEachExpr(fn.b[b].t, [&](EP& e) { scan(e); });
    }
    // a 16-byte web (a spilled xmm register, a phi of one) that is assigned a vector is a vector
    for (int pass = 0; pass < 3; ++pass)
        for (int b : blocks) for (auto& s : fn.b[b].st) {
            if (s.k != SK::Assign || s.dst < 0 || !s.val || s.val->size != 16) continue;
            WebInfo& wi = webs[W(s.dst)];
            if (wi.isFloat) continue;
            const EP& v = s.val;
            bool vec = v->ty == Ty::Vec || (v->op == Op::Intrin && v->name.rfind("_mm_", 0) == 0) ||
                       (v->op == Op::Var && webs[W((int)v->k)].isFloat);
            if (vec) wi.isFloat = true;
        }
    // xmm webs only ever read through their low float/double lane are that scalar type
    std::map<int, int> lowRead; std::set<int> fullRead, vectorRead, otherRead;
    std::function<void(const EP&, uint8_t, bool)> reads = [&](const EP& e, uint8_t low, bool vectorOperand) {
        if (e->op == Op::Var) {
            int w = W((int)e->k);
            if (fn.vars[w].size == 16 && (vectorOperand || !low)) (vectorOperand ? vectorRead : otherRead).insert(w);   // (its low lane alone, `movd eax, xmm2`, is there either way)
            if (low) { int& r = lowRead[w]; r = (r == 0 || r == low) ? low : -1; } else fullRead.insert(w);
            return;
        }
        if (IsLane0Broadcast(e)) { reads(e->a[0], 4, true); return; }   // shufps(v, v, 0): prints _mm_set1_ps(v) for a float v
        uint8_t l = e->op == Op::Low && (e->size == 4 || e->size == 8) ? e->size : 0;
        const char* domains = sseArgDomains(e);
        for (size_t i = 0; i < e->a.size(); ++i) reads(e->a[i], l, domains && domains[i] != 'n');
    };
    for (int b : blocks) {
        for (auto& s : fn.b[b].st) {
            if (s.k == SK::Nop) continue;
            bool vectorCopy = s.k == SK::Assign && s.dst >= 0 && s.val && s.val->size == 16 && webs[W(s.dst)].isFloat;
            ForEachExpr(s, [&](EP& e) { reads(e, 0, vectorCopy && e == s.val); });
        }
        ForEachExpr(fn.b[b].t, [&](EP& e) { reads(e, 0, false); });
    }
    // A stack temporary can carry a vector even when its load or zero initializer
    // has integer IR type. Packed users need every lane of that temporary.
    for (int w : vectorRead) {
        if (!webs[w].isParam && !otherRead.count(w) && wholeVectorDefs.count(w) && !incompatibleVectorDefs.count(w))
            webs[w].isFloat = true;
    }
    // a frame slot or temporary every definition of which is a float value (a `movss` load or float arithmetic that the
    // optimiser kept in a spill slot) is a float: `v6 * v11` of an `int v6` converts the bits' integer value
    for (int pass = 0; pass < 3; ++pass) {
        std::map<int, int> fdef, odef;
        for (int b : blocks) for (auto& s : fn.b[b].st) {
            if (s.k != SK::Assign || s.dst < 0 || !s.val) continue;
            int w = W(s.dst);
            const WebInfo& wi = webs[w];
            if (wi.isParam || wi.isFloat || fn.vars[w].size < 4 || fn.vars[w].size > 8) continue;
            if (s.val->op == Op::Undef || s.val->op == Op::Const) continue;
            if (floatish(s.val) && s.val->size == fn.vars[w].size) ++fdef[w]; else ++odef[w];
        }
        // or only loaded and then used as operands of float operations (a spill slot reloaded: `mulss xmm0, [rsp+8]`)
        std::map<int, int> luse, ouse, ldef;
        for (int b : blocks) for (auto& s : fn.b[b].st) {
            if (s.k == SK::Nop) continue;
            if (s.k == SK::Assign && s.dst >= 0 && s.val && !webs[W(s.dst)].isParam && s.val->op == Op::Load) ++ldef[W(s.dst)];
            std::function<void(const EP&, bool)> walkU = [&](const EP& e, bool fop) {
                if (!e) return;
                if (e->op == Op::Var) { if (fop) ++luse[W((int)e->k)]; else ++ouse[W((int)e->k)]; return; }
                bool f = (IsFloatOp(e->op) && e->op != Op::IToF && e->op != Op::UToF) || e->op == Op::FToI || e->op == Op::FToIRound ||
                          (e->op >= Op::FEq && e->op <= Op::FOrd && IsCmpOp(e->op));
                for (auto& k : e->a) walkU(k, f);
            };
            ForEachExpr(s, [&](EP& e) { walkU(e, false); });
        }
        for (int b : blocks) ForEachExpr(fn.b[b].t, [&](EP& e) { std::function<void(const EP&)> g = [&](const EP& x) { if (!x) return; if (x->op == Op::Var) ++ouse[W((int)x->k)]; for (auto& k : x->a) g(k); }; g(e); });
        bool changed = false;
        for (auto& [w, n] : fdef) if (n > 0 && !odef.count(w)) { webs[w].isFloat = true; changed = true; }
        for (auto& [w, n] : luse) {
            const WebInfo& wi = webs[w];
            if (wi.isParam || wi.isFloat || ouse.count(w) || fn.vars[w].size < 4 || fn.vars[w].size > 8 || !ldef.count(w) || fdef.count(w)) continue;
            if (odef.count(w) && odef[w] != ldef[w]) continue;   // every other definition is a load too
            webs[w].isFloat = true; changed = true;
        }
        if (!changed) break;
    }
    // vector domain of 16-byte float webs: what their definitions produce (__m128 / __m128d / __m128i)
    std::map<int, std::map<char, int>> domVotes;
    for (int b : blocks) for (auto& s : fn.b[b].st)
        if ((s.k == SK::Assign) && s.dst >= 0 && s.val) { char d = vecDom(s.val); if (d == 'p' || d == 'd' || d == 'i') domVotes[W(s.dst)][d]++; }
    // widths / types / names
    std::vector<std::pair<int, int>> locals;
    for (auto& [w, wi] : webs) {
        if (!wi.isParam) {
            if (wi.isFloat) {
                uint8_t m = 0; for (auto x : defW[w]) m = std::max(m, x);
                wi.width = (m == 4 || m == 8) ? m : (m ? 16 : 4);
                if (wi.width == 16 && !fullRead.count(w) && (lowRead[w] == 4 || lowRead[w] == 8)) { wi.width = (uint8_t)lowRead[w]; wi.laneOnly = true; }
            } else wi.width = std::max<uint8_t>(1, fn.vars[w].size);
            wi.isBool = boolDefs[w] > 0 && nonBoolDefs[w] == 0 && wi.width == 1;
            locals.push_back({ wi.order, w });
        }
        bool uns = wi.unsignedVotes > wi.signedVotes;
        wi.type = typeName(wi.width, wi.isFloat, uns, wi.isBool);
        if (wi.isFloat && wi.width == 16) {
            auto& v = domVotes[w]; int best = 0;
            for (auto& [d, n] : v) if (n > best) { best = n; wi.vdom = d; }
            wi.type = wi.vdom == 'd' ? "__m128d" : wi.vdom == 'i' ? "__m128i" : "__m128";
        }
    }
    std::sort(locals.begin(), locals.end());
    int k = 1;
    for (auto& [o, w] : locals) webs[w].name = "v" + std::to_string(k++);
    // escaped frame regions
    std::vector<std::pair<int64_t, int64_t>> rs = fn.escapedRanges;
    // A bulk fill / copy of a constant size from a frame address spans ONE object: `memset(&v5, 0, 0xFC04)` over a
    // context struct whose later fields escaped on their own and so began regions of their own. Printed as separate
    // locals the call writes past its first one -- undefined, and clang put a trap after it (sub_1802D6744:
    // `memset(v4, 0, 0x478)` on `_BYTE v4[24]`; sub_180042FAC). The span joins the regions it covers (merge below).
    {
        std::map<int, int64_t> at;   // web -> the frame offset it holds (`v = &frame[k]`, `v = &frame[k] + c`)
        auto off = [&](const EP& e, int64_t& o) -> bool {
            if (!e) return false;
            if (e->op == Op::StackAddr) { o = (int64_t)e->k; return true; }
            if (e->op == Op::Add && e->a.size() == 2 && e->a[0]->op == Op::StackAddr && e->a[1]->op == Op::Const) { o = (int64_t)e->a[0]->k + (int64_t)e->a[1]->k; return true; }
            if (e->op == Op::Var) { auto it = at.find(W((int)e->k)); if (it != at.end()) { o = it->second; return true; } }
            return false;
        };
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& st : B.st) { int64_t o; if (st.k == SK::Assign && st.dst >= 0 && off(st.val, o)) at[W(st.dst)] = o; }
        }
        auto bulk = [&](const EP& e) {
            if (!e || (e->op != Op::Call && e->op != Op::Intrin)) return;
            std::string n = e->name;
            if (n.rfind("__imp_", 0) == 0) n = n.substr(6);
            if (!n.empty() && n[0] == '!') n = n.substr(1);
            size_t a0 = e->op == Op::Call ? 1 : 0;   // a call's operand 0 is its target
            if (e->op == Op::Call && n.empty() && !e->a.empty() && e->a[0]->op == Op::Global) n = calleeName((uint32_t)e->a[0]->k);
            int scale = n == "__stosw" || n == "__movsw" ? 2 : n == "__stosd" || n == "__movsd" ? 4 : n == "__stosq" || n == "__movsq" ? 8 : 1;
            bool copy = n == "memcpy" || n == "memmove" || n.rfind("__movs", 0) == 0, fill = n == "memset" || n.rfind("__stos", 0) == 0;
            if ((!copy && !fill) || e->a.size() < a0 + 3 || e->a[a0 + 2]->op != Op::Const) return;
            int64_t len = (int64_t)e->a[a0 + 2]->k * scale;
            if (len <= 0 || len > 0x1000000) return;
            int64_t o;
            if (off(e->a[a0], o)) rs.push_back({ o, o + len });
            if (copy && off(e->a[a0 + 1], o)) rs.push_back({ o, o + len });
        };
        std::function<void(const EP&)> walk = [&](const EP& e) { if (!e) return; bulk(e); for (auto& k : e->a) walk(k); };
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& st : B.st) ForEachExpr(st, [&](EP& e) { walk(e); });
        }
    }
    std::sort(rs.begin(), rs.end());
    // Regions whose ADDRESSES are related by arithmetic or a comparison are one object in the original frame: a
    // buffer walked by a cursor up to its one-past-the-end address (`end - cur`, `cur < end`), where the end address
    // escaped on its own and so began a region of its own. Printed as two locals, the compiler lays them out
    // independently and the bound is garbage (sub_1803C61F4: `v15 - &v14[12]` overran the frame and faulted in the
    // rebuilt DLL). Keep such regions -- and everything between them -- one variable.
    if (rs.size() > 1) {
        auto touching = [&](int64_t off, std::set<int>& out) {   // an end address touches the region it ends too
            for (size_t i = 0; i < rs.size(); ++i) if (off >= rs[i].first && off <= rs[i].second) out.insert((int)i);
        };
        std::map<int, std::set<int>> pts;   // web -> frame regions its value points into
        std::function<void(const EP&, std::set<int>&)> ptsOf = [&](const EP& e, std::set<int>& out) {
            if (!e) return;
            switch (e->op) {
            case Op::StackAddr: touching((int64_t)e->k, out); break;
            case Op::Var: { auto it = pts.find(W((int)e->k)); if (it != pts.end()) out.insert(it->second.begin(), it->second.end()); break; }
            case Op::Add: for (auto& k : e->a) ptsOf(k, out); break;
            case Op::Sub: case Op::ZExt: case Op::SExt: case Op::Low: if (!e->a.empty()) ptsOf(e->a[0], out); break;
            case Op::Ite: if (e->a.size() == 3) { ptsOf(e->a[1], out); ptsOf(e->a[2], out); } break;
            default: break;
            }
        };
        for (int it = 0; it < 8; ++it) {   // pointer copies and cursor updates (`p = p + n`) to a fixpoint
            bool ch = false;
            for (auto& B : fn.b) {
                if (B.dead) continue;
                for (auto& s : B.st) {
                    if (s.k != SK::Assign || s.dst < 0 || !s.val) continue;
                    std::set<int> p; ptsOf(s.val, p);
                    if (p.empty()) continue;
                    auto& cur = pts[W(s.dst)];
                    size_t n = cur.size(); cur.insert(p.begin(), p.end());
                    if (cur.size() != n) ch = true;
                }
            }
            if (!ch) break;
        }
        std::vector<int> uf(rs.size());
        for (size_t i = 0; i < uf.size(); ++i) uf[i] = (int)i;
        std::function<int(int)> find = [&](int x) { return uf[x] == x ? x : uf[x] = find(uf[x]); };
        bool any = false;
        std::function<void(const EP&)> rel = [&](const EP& e) {
            if (!e) return;
            bool r = e->op == Op::Sub || (e->op >= Op::Eq && e->op <= Op::Sge) || e->op == Op::Flags;
            if (r && e->a.size() >= 2) {
                std::set<int> a, b; ptsOf(e->a[0], a); ptsOf(e->a[1], b);
                if (!a.empty() && !b.empty()) {
                    a.insert(b.begin(), b.end());
                    if (a.size() > 1) { int root = find(*a.begin()); for (int x : a) uf[find(x)] = root; any = true; }
                }
            }
            for (auto& k : e->a) rel(k);
        };
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { rel(e); });
            ForEachExpr(B.t, [&](EP& e) { rel(e); });
        }
        if (any) {
            std::map<int, std::pair<int64_t, int64_t>> span;
            for (size_t i = 0; i < rs.size(); ++i) {
                auto [p, fresh] = span.emplace(find((int)i), rs[i]);
                if (!fresh) { p->second.first = std::min(p->second.first, rs[i].first); p->second.second = std::max(p->second.second, rs[i].second); }
            }
            rs.clear();
            for (auto& [g, r] : span) rs.push_back(r);
            std::sort(rs.begin(), rs.end());
        }
    }
    std::vector<std::pair<int64_t, int64_t>> merged;
    for (auto& r : rs) {
        // Compilable output also joins regions that TOUCH (one ends where the next begins): an object whose address a
        // callee writes past what this function itself touches looks like two regions -- the RAII lock guard of
        // sub_1800CBDC4 (vtable at rbp-28h, `locked` flag at rbp-20h) printed as `__int64 v10` + `v11`, so the
        // constructor set the flag past v10, the destructor read v11's (0) and never unlocked: the render and game
        // threads deadlocked. One contiguous object is the original's layout; readable output keeps them apart.
        // (locals only: at and above the entry rsp are the return address and the caller's stack arguments, each its
        // own parameter -- joined, a10/a11 became a local struct read uninitialised, and clang trapped)
        // (... except where the C++ EH tables say an object with a destructor starts: it is its own object -- EhObjects.cpp)
        bool ehStart = false; for (auto& eo : fn.ehObjs) if (eo.off == r.first) ehStart = true;
        if (!merged.empty() && (r.first < merged.back().second || (castArgs && !ehStart && r.first == merged.back().second && r.second <= 0)))
            merged.back().second = std::max(merged.back().second, r.second);
        else merged.push_back(r);
    }
    // the var the entry block stores into home slot `off` (its first store there), -1 when none / not a plain variable
    auto HomeStoreOf = [&](int64_t off) -> int {
        if (fn.b.empty() || fn.b[0].dead) return -1;
        for (auto& st : fn.b[0].st) {
            if (st.k != SK::Store || !st.addr || st.addr->op != Op::StackAddr || (int64_t)st.addr->k != off) continue;
            EP v = st.val;
            if (v && v->op == Op::Low && v->a.size() == 1) v = v->a[0];   // (`mov [rsp+8], ecx`: the low part of rcx)
            if (!v || v->op != Op::Var) return -1;
            return (int)v->k;
        }
        return -1;
    };
    for (auto& r : merged) {
        StackVar sv; sv.lo = r.first; sv.hi = r.second;
        // an escaped stack parameter slot is the parameter itself (its incoming value lives there)
        int64_t ps = r.first >= 0x28 ? 4 + (r.first - 0x28) / 8 : -1;
        // ...and so is a REGISTER parameter's home slot the entry fills with the incoming register (`mov [rsp+8], ecx` before
        // the pushes: MSVC homes a parameter whose address the source takes, `f(&a1)`). Printed as a copy, `v1 = a1; f(&v1)`,
        // MSVC stored v1 after the prologue (sub_140B167E0; ~1,800 reach functions home a parameter, 1% matched)
        int64_t rp = r.first >= 0x8 && r.first <= 0x20 && (r.first & 7) == 0 ? (r.first - 8) / 8 : -1;
        if (ps >= 4 && ps < (int64_t)fn.params.size() && fn.params[ps].var < 0 && r.second <= 0x28 + (ps - 4) * 8 + 8) {
            sv.lo = 0x28 + (ps - 4) * 8; sv.hi = sv.lo + 8; sv.isParam = true; sv.name = "a" + std::to_string(ps + 1);
        // (integer parameters only: a pointer one's slot is also read as an integer (`v8 = a1;` into an __int64), which C++ rejects)
        } else if (castArgs && !DcVariant("no-homed") && rp >= 0 && rp < (int64_t)fn.params.size() && r.second <= r.first + 8 && !fn.params[rp].isFloat && !fn.params[rp].ptr &&
                   fn.params[rp].var >= 0 && HomeStoreOf(r.first) == fn.params[rp].var && HomeSlotIsParam(fn, fn.params[rp].var, r.first)) {
            sv.lo = r.first; sv.hi = r.first + 8; sv.isParam = true; sv.name = "a" + std::to_string(rp + 1);
            homedParam[r.first] = fn.params[rp].var;
        } else sv.name = "v" + std::to_string(k++);
        // a variadic function's home slots from the first variadic one up (and the caller's stack arguments
        // beyond): what va_start points at
        if (fn.variadic && fn.vaHome && r.first == fn.vaHome && !fn.params.empty()) { sv.isVa = true; sv.hi = std::max<int64_t>(sv.hi, 0x10000); }
        stackVars.push_back(sv);
    }
}


const RecField* CPrinter::recField(const StackVar& sv, int64_t off) const {
    for (auto& f : sv.rec) if (f.off == off) return &f;
    return nullptr;
}

// An escaped frame region (a blob that a call receives by address, `_BYTE v[32]`) whose direct accesses are whole,
// aligned, non-overlapping fields prints as a struct of those fields, so `*(_DWORD *)&v[28]` is `v.m1C`. The
// region keeps its layout (members at their offsets, `_BYTE` arrays between them), so what a callee does through
// the address is unchanged. Any use of the address in arithmetic, a field that overlaps another or is not
// aligned to its size, or an address taken inside a field leaves the region a byte array.
void CPrinter::planFrameRecords() {
    if (tdb || stackVars.empty()) return;
    struct Acc { int64_t off, size; bool fl; };
    std::vector<Acc> acc; std::set<int64_t> taken, bad;
    std::map<int64_t, int> vote;   // frame offset -> the scalar kind (ParamInfo::ptr) of the pointer parameter it is passed to (-1: several)
    std::function<void(const EP&, Op, bool)> walk = [&](const EP& e, Op parent, bool root) {
        if (!e) return;
        if (e->op == Op::StackAddr) { ((root || parent == Op::Call) ? taken : bad).insert((int64_t)e->k); return; }
        if (e->op == Op::Load && e->a.size() == 1 && e->a[0]->op == Op::StackAddr) {
            acc.push_back({ (int64_t)e->a[0]->k, e->size, e->ty == Ty::Float }); return;
        }
        if (e->op == Op::Call && e->name.empty() && e->a[0]->op == Op::Global) {
            const Summary* sm = dec.summary((uint32_t)e->a[0]->k, 1);
            for (size_t i = 1; i < e->a.size() && sm && i - 1 < sm->params.size(); ++i)
                if (e->a[i]->op == Op::StackAddr && sm->params[i - 1].ptr && !sm->params[i - 1].isFloat) {
                    int& v = vote.emplace((int64_t)e->a[i]->k, sm->params[i - 1].ptr).first->second;
                    if (v != sm->params[i - 1].ptr) v = -1;
                }
        }
        for (auto& k : e->a) walk(k, e->op, false);
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& st : B.st) {
            if (st.k == SK::Nop) continue;
            if (st.k == SK::Store && st.addr && st.addr->op == Op::StackAddr) {
                acc.push_back({ (int64_t)st.addr->k, st.size, st.val && floatish(st.val) });
                if (st.val) walk(st.val, Op::Const, true);
                for (auto& u : st.uses) walk(u, Op::Const, true);
                continue;
            }
            ForEachExpr(st, [&](EP& e) { walk(e, Op::Const, true); });
        }
        ForEachExpr(B.t, [&](EP& e) { walk(e, Op::Const, true); });
    }
    for (auto& sv : stackVars) {
        if (sv.isVa || sv.isParam || sv.hi - sv.lo <= 8) continue;
        std::vector<Acc> mine; bool ok = true;
        for (auto& a : acc) if (a.off < sv.hi && a.off + a.size > sv.lo) {
            if (a.off < sv.lo || a.off + a.size > sv.hi) ok = false;
            mine.push_back(a);
        }
        for (int64_t o : bad) if (o >= sv.lo && o < sv.hi) ok = false;
        if (!ok || mine.empty()) continue;
        std::sort(mine.begin(), mine.end(), [](const Acc& a, const Acc& b) { return a.off != b.off ? a.off < b.off : a.size > b.size; });
        std::vector<RecField> fields;
        for (size_t i = 0; i < mine.size() && ok;) {
            int64_t lo = mine[i].off, hi = lo + mine[i].size, mx = mine[i].size; size_t j = i + 1;
            bool allFl = true;
            while (j < mine.size() && mine[j].off < hi) { if (mine[j].off != lo) ok = false; ++j; }
            for (size_t k = i; k < j; ++k) if (mine[k].size == mx && !mine[k].fl) allFl = false;
            if (!(mx == 1 || mx == 2 || mx == 4 || mx == 8) || (lo - sv.lo) % mx != 0) ok = false;
            RecField f; f.off = lo; f.size = mx; f.fl = allFl && (mx == 4 || mx == 8);
            fields.push_back(f);
            i = j;
        }
        if (!ok) continue;
        for (int64_t t : taken) if (t >= sv.lo && t < sv.hi) for (auto& f : fields) if (t > f.off && t < f.off + f.size) ok = false;
        if (!ok) continue;
        // members in offset order; the bytes between fields are _BYTE arrays, split where an address is taken
        char nb[32];
        std::vector<RecField> mem;
        auto gap = [&](int64_t a, int64_t b) {
            while (a < b) {
                int64_t e = b;
                auto t = taken.upper_bound(a); if (t != taken.end() && *t < e) e = *t;
                RecField g; g.off = a; g.size = e - a; g.arr = true;
                snprintf(nb, sizeof nb, "b%llX", (unsigned long long)(a - sv.lo)); g.name = nb;
                mem.push_back(g); a = e;
            }
        };
        int64_t cur = sv.lo;
        for (auto& f : fields) {
            gap(cur, f.off);
            RecField m = f; snprintf(nb, sizeof nb, "m%llX", (unsigned long long)(f.off - sv.lo)); m.name = nb;
            mem.push_back(m); cur = f.off + f.size;
        }
        gap(cur, sv.hi);
        sv.rec = mem;
    }
    // a region that stays an array: of the element its accesses and the pointer parameters it is passed to agree on
    static const int kKind[7][2] = { { 0, 0 }, { 1, 0 }, { 2, 0 }, { 4, 0 }, { 8, 0 }, { 4, 1 }, { 8, 1 } };
    static const bool off = getenv("REVERSEME_DC_NOFRAMEARR") != nullptr;
    for (auto& sv : stackVars) {
        const int64_t n = sv.hi - sv.lo;
        if (off || !sv.rec.empty() || sv.isVa || sv.isParam || n <= 8) continue;
        bool ok = true;
        for (int64_t o : bad) if (o >= sv.lo && o < sv.hi) ok = false;
        if (!ok) continue;
        auto cost = [&](int s, bool fl) {
            int c = 0;
            for (auto& a : acc) if (a.off >= sv.lo && a.off + a.size <= sv.hi && !(a.size == s && a.fl == fl && (a.off - sv.lo) % s == 0)) ++c;
            for (int64_t t : taken) if (t >= sv.lo && t < sv.hi) {
                if ((t - sv.lo) % s) { ++c; continue; }
                auto v = vote.find(t);
                if (v != vote.end() && v->second >= 1 && v->second <= 6 && !(kKind[v->second][0] == s && (kKind[v->second][1] != 0) == fl)) ++c;
                if (v != vote.end() && v->second == -1) ++c;
            }
            return c;
        };
        int best = cost(1, false), bs = 1; bool bf = false;
        for (int s : { 8, 4, 2 })
            for (int fl = 0; fl < 2; ++fl) {
                if (fl && s == 2) continue;
                if (n % s) continue;
                int c = cost(s, fl != 0);
                if (c < best) { best = c; bs = s; bf = fl != 0; }
            }
        if (bs > 1) { sv.el = (uint8_t)bs; sv.elFl = bf; }
    }
}

} // namespace dc
