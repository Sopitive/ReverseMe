// dc/Slots.cpp — statement visitors + stack memory -> slot variables.
//
// A frame access `Load/Store [StackAddr(off)]` becomes a Stack location (and so
// an SSA variable) when no address inside its region escapes. An address
// escapes when a StackAddr appears anywhere other than as the direct address
// of a load/store (passed to a call, indexed, stored, compared...). The
// escaped region runs from the taken offset up to the next taken offset, the
// callee-saved push area, or the return address, whichever comes first; home
// slots (off >= 8) escape one qword at a time.
#include <cstdio>
#include <cstdlib>
#include "dc/Passes.h"
#include <algorithm>
#include <climits>

namespace dc {

void ForEachExpr(Stmt& s, const std::function<void(EP&)>& f) {
    if (s.val) f(s.val);
    if (s.addr) f(s.addr);
    for (auto& u : s.uses) f(u);
    if (s.call) {
        if (s.call->target) f(s.call->target);
        if (s.call->raxAtCall) f(s.call->raxAtCall);
        for (auto& a : s.call->candArgs) f(a);
        for (auto& a : s.call->args) f(a);
    }
}
void ForEachExpr(Term& t, const std::function<void(EP&)>& f) {
    if (t.cond) f(t.cond);
    if (t.retVal) f(t.retVal);
    if (t.retXmm) f(t.retXmm);
    for (auto& r : t.retRows) if (r) f(r);
    if (t.idx) f(t.idx);
}
std::vector<int> StmtDefs(const Stmt& s) {
    std::vector<int> v;
    if (s.dst >= 0) v.push_back(s.dst);
    for (int d : s.defs) v.push_back(d);
    return v;
}

namespace {
struct Access { int64_t off; uint8_t size; bool weak = false; bool store = false; };   // weak: a candidate read of a stack argument, not the code's own access

void Scan(const EP& e, bool directAddr, std::vector<Access>& acc, std::set<int64_t>& taken) {
    if (!e) return;
    if (e->op == Op::StackAddr) { if (!directAddr) taken.insert((int64_t)e->k); return; }
    if (e->op == Op::Load && e->a.size() == 1 && e->a[0]->op == Op::StackAddr) {
        acc.push_back({ (int64_t)e->a[0]->k, e->size }); return;
    }
    for (auto& k : e->a) Scan(k, false, acc, taken);
}
} // namespace

void ConvertStackSlots(Function& fn) { ConvertStackSlots(fn, SummaryFn()); }

void ConvertStackSlots(Function& fn, const SummaryFn& sum, bool preserveHome) {
    std::vector<Access> acc, weak; std::set<int64_t> taken, callTaken;   // weak: the loads of a call's stack-argument candidates
    std::set<int64_t> ownTaken;                       // addresses taken other than as a call's candidate argument
    std::map<int64_t, std::vector<uint16_t>> argExt;  // frame offset -> the extents of the callee parameters it is passed as (0 unknown)
    int64_t pushLow = 0, cookieOff = INT64_MIN;
    std::set<int64_t> saveOffs;   // callee-saved register spills in the prologue bound buffers too
    {   // (a store of a callee-saved register no earlier instruction wrote; shrink-wrapped prologues included)
        std::map<int, uint64_t> firstWrite;
        for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st)
            for (int d : StmtDefs(s)) { int l = fn.vars[d].loc; auto it = firstWrite.find(l); if (it == firstWrite.end() || s.ip < it->second) firstWrite[l] = s.ip; }
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& s : B.st) {
                if (s.k != SK::Store || !s.addr || s.addr->op != Op::StackAddr || !s.val || s.val->op != Op::Var) continue;
                int v = (int)s.val->k; if (fn.vars[v].version != -1) continue;
                const Loc& l = fn.locs[fn.vars[v].loc];
                bool cs = fn.noSaves ? l.kind == LocKind::Reg && l.idx == RBP : fn.sysv ? l.kind == LocKind::Reg && (l.idx == RBX || l.idx == RBP || l.idx >= R12) : (l.kind == LocKind::Reg && (l.idx == RBX || l.idx == RBP || l.idx == RSI || l.idx == RDI || l.idx >= R12)) ||
                          (l.kind == LocKind::Xmm && l.idx >= 6 && l.idx < 16);
                auto fw = firstWrite.find(fn.vars[v].loc);
                if (cs && (fw == firstWrite.end() || fw->second > s.ip)) saveOffs.insert((int64_t)s.addr->k);
            }
        }
    }
    {   // the /GS cookie slot bounds every buffer below it
        std::set<int64_t> cookieRegs;   // placeholder vars currently holding the cookie
        for (auto& s : fn.b[fn.entry].st) {
            if (s.k == SK::Assign && s.dst >= 0) {
                if (s.val && s.val->op == Op::Intrin && s.val->name == "__cookie") cookieRegs.insert(s.dst); else cookieRegs.erase(s.dst);
            } else if (s.k == SK::Store && s.addr && s.addr->op == Op::StackAddr && s.val && s.val->op == Op::Var && cookieRegs.count((int64_t)s.val->k)) {
                cookieOff = (int64_t)s.addr->k; break;
            }
        }
    }
    // A frame address put in a register that is never read as a register (`lea rbp, [rsp+X]`: the lifter
    // tracks rbp as a frame address and every use reads StackAddr directly) does not escape. Counting it
    // as taken cut a buffer passed to a call at the frame pointer's offset, so a flag the callee writes
    // past that point became a separate C object (`v41[4] = 0; f(v40); if (!v41[4]) return`).
    auto readsLoc = [&](const Stmt& s, int loc) {
        bool r = false;
        std::function<void(const EP&)> rd = [&](const EP& e) { if (!e || r) return; if (e->op == Op::Var && fn.vars[(int)e->k].loc == loc) r = true; for (auto& k : e->a) rd(k); };
        ForEachExpr(const_cast<Stmt&>(s), rd);
        return r;
    };
    auto defsLoc = [&](const Stmt& s, int loc) { for (int d : StmtDefs(s)) if (fn.vars[d].loc == loc) return true; return false; };
    // is the value assigned at B.st[i] read (as a register) on some path before the location is redefined?
    auto copyRead = [&](int b0, size_t i0, int loc) {
        std::vector<char> seen(fn.b.size(), 0);
        std::vector<std::pair<int, size_t>> work{ { b0, i0 + 1 } };
        while (!work.empty()) {
            auto [b, i] = work.back(); work.pop_back();
            Block& B = fn.b[b];
            bool killed = false;
            for (; i < B.st.size(); ++i) {
                if (readsLoc(B.st[i], loc)) return true;
                if (defsLoc(B.st[i], loc)) { killed = true; break; }
            }
            if (killed) continue;
            {   bool r = false;
                std::function<void(const EP&)> rd = [&](const EP& e) { if (!e || r) return; if (e->op == Op::Var && fn.vars[(int)e->k].loc == loc) r = true; for (auto& k : e->a) rd(k); };
                ForEachExpr(B.t, rd); if (r) return true; }
            for (int sb : B.succ) if (!seen[sb] && !fn.b[sb].dead) { seen[sb] = 1; work.push_back({ sb, 0 }); }
        }
        return false;
    };
    auto isFrameExpr = [](const EP& v) {
        if (v->op == Op::StackAddr) return true;
        return (v->op == Op::Add || v->op == Op::Sub) && v->a.size() == 2 && v->a[0]->op == Op::StackAddr && v->a[1]->op == Op::Const;
    };
    std::set<const Stmt*> deadCopies;
    for (size_t bi = 0; bi < fn.b.size(); ++bi) {
        if (fn.b[bi].dead) continue;
        for (size_t i = 0; i < fn.b[bi].st.size(); ++i) {
            const Stmt& s = fn.b[bi].st[i];
            if (s.k == SK::Assign && s.dst >= 0 && s.val && isFrameExpr(s.val) && !copyRead((int)bi, i, fn.vars[s.dst].loc))
                deadCopies.insert(&s);
        }
    }
    auto deadFrameCopy = [&](const Stmt& s) { return deadCopies.count(&s) != 0; };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (deadFrameCopy(s)) continue;
            if (s.k == SK::Store && s.addr && s.addr->op == Op::StackAddr) {
                acc.push_back({ (int64_t)s.addr->k, s.size, false, true });
                if (s.text == "push" && &B == &fn.b[fn.entry]) pushLow = std::min(pushLow, (int64_t)s.addr->k);
            } else if (s.addr) Scan(s.addr, false, acc, ownTaken);
            if (s.val) Scan(s.val, false, acc, ownTaken);
            for (auto& u : s.uses) Scan(u, false, acc, ownTaken);
            if (s.call) {
                Scan(s.call->target, false, acc, ownTaken);
                const Summary* cs = nullptr;
                if (sum && s.call->target && s.call->target->op == Op::Global) cs = sum((uint32_t)s.call->target->k);
                for (size_t k = 0; k < s.call->candArgs.size(); ++k) {
                    const EP& a = s.call->candArgs[k];
                    std::set<int64_t> t1; Scan(a, false, weak, t1); callTaken.insert(t1.begin(), t1.end()); taken.insert(t1.begin(), t1.end());
                    if (a && a->op == Op::StackAddr) {   // exactly &frame[x] in candidate k: rcx..r9, xmm0..3, then the stack slots
                        int slot = k < 4 ? (int)k : k >= 8 ? 4 + (int)(k - 8) : -1;
                        if (slot < 0) continue;
                        if (!cs || !cs->known) { argExt[(int64_t)a->k].push_back(0); continue; }
                        if ((size_t)slot >= cs->params.size()) continue;   // not an argument of this callee: the register just holds it
                        argExt[(int64_t)a->k].push_back(cs->params[slot].isFloat ? 0 : cs->params[slot].extent);
                    } else for (int64_t t : t1) argExt[t].push_back(0);   // &frame[x] + c, or inside an expression
                }
            }
        }
        for (EP* e : { &B.t.cond, &B.t.retVal, &B.t.retXmm, &B.t.idx }) Scan(*e, false, acc, ownTaken);
    }
    taken.insert(ownTaken.begin(), ownTaken.end());
    // the object's size by its callees: passed only to parameters whose extent is known (0 = no such evidence)
    static const bool noExt = getenv("REVERSEME_DC_NO_CALLEE_EXTENT") != nullptr;   // (ablation)
    auto calleeExtent = [&](int64_t x) -> int64_t {
        if (noExt || ownTaken.count(x)) return 0;
        auto it = argExt.find(x);
        if (it == argExt.end() || it->second.empty()) return 0;
        int64_t e = 0;
        for (uint16_t v : it->second) { if (!v) return 0; e = std::max<int64_t>(e, v); }
        return e;
    };
    // A candidate load (an 8-byte read of [rsp+20h+8k], whatever the callee takes) is no object of the frame: where it
    // overlaps a real access that starts elsewhere (an int local at +4 of it) it is dropped and stays a plain memory
    // read, instead of fusing the locals into one blob (`*(_DWORD *)((char *)&v19 + 4)`).
    std::sort(weak.begin(), weak.end(), [](const Access& a, const Access& b) { return a.off != b.off ? a.off < b.off : a.size < b.size; });
    weak.erase(std::unique(weak.begin(), weak.end(), [](const Access& a, const Access& b) { return a.off == b.off && a.size == b.size; }), weak.end());
    const size_t realAcc = acc.size();   // (accesses of the code itself; the candidate reads follow)
    for (Access& w : weak) w.weak = true;
    for (const Access& w : weak) {
        bool clash = false;
        for (const Access& a : acc) if (a.off != w.off && a.off < w.off + w.size && w.off < a.off + a.size) { clash = true; break; }
        if (!clash) acc.push_back(w);
    }
    // A frame address indexed by a register that counts down (`mov [rsp+rax+23h], cl; sub rax, r12`): the array lies below it too.
    // The bytes there that the code only ever loads are its elements (sub_1802AEE44 tested three of four flags as never-written locals).
    std::set<int64_t> countedDown;
    {
        std::set<int> down;   // registers stepped down somewhere
        for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) {
            if (s.k != SK::Assign || s.dst < 0 || !s.val || s.val->a.size() != 2 || s.val->a[0]->op != Op::Var) continue;
            const int l = fn.vars[(int)s.val->a[0]->k].loc, dl = fn.vars[s.dst].loc;
            if (dl != l && fn.locs[dl].kind != LocKind::Tmp) continue;   // (`sub rax, r12` is lifted through a temporary)
            if (s.val->op == Op::Sub || (s.val->op == Op::Add && s.val->a[1]->op == Op::Const && (int64_t)s.val->a[1]->k < 0)) down.insert(l);
        }
        std::function<void(const EP&, std::vector<int64_t>&, bool&)> terms = [&](const EP& e, std::vector<int64_t>& bases, bool& dn) {
            if (e->op == Op::StackAddr) bases.push_back((int64_t)e->k);
            else if (e->op == Op::Var) dn = dn || down.count(fn.vars[(int)e->k].loc);
            else if (e->op == Op::Add) for (auto& k : e->a) terms(k, bases, dn);
        };
        auto addr = [&](const EP& a) { if (!a || a->op != Op::Add) return; std::vector<int64_t> bases; bool dn = false; terms(a, bases, dn); if (dn) countedDown.insert(bases.begin(), bases.end()); };
        std::function<void(const EP&)> loads = [&](const EP& e) { if (!e) return; if (e->op == Op::Load && !e->a.empty()) addr(e->a[0]); for (auto& k : e->a) loads(k); };
        for (auto& B : fn.b) if (!B.dead) { for (auto& s : B.st) { if (s.k == SK::Store) addr(s.addr); ForEachExpr(s, [&](EP& e) { loads(e); }); } ForEachExpr(B.t, [&](EP& e) { loads(e); }); }
    }
    auto belowOf = [&](int64_t x) {
        for (bool grew = true; grew;) {
            grew = false;
            for (size_t ai = 0; ai < realAcc && !grew; ++ai) {
                const Access& a = acc[ai];
                if (a.store || a.off + a.size != x) continue;
                bool stored = false;
                for (size_t k = 0; k < realAcc; ++k) if (acc[k].store && acc[k].off < x && acc[k].off + acc[k].size > a.off) stored = true;
                if (!stored) { x = a.off; grew = true; }
            }
        }
        return x;
    };
    // escaped intervals
    std::vector<std::pair<int64_t, int64_t>> esc;
    std::vector<int64_t> tv(taken.begin(), taken.end());
    for (size_t i = 0; i < tv.size(); ++i) {
        int64_t x = tv[i], end;
        if (x == cookieOff) continue;   // (`lea rsi, [cookie slot]; sub rsi, n`: the end of the buffer below it, no object of its own)
        if (x >= 0) {
            // va_start walks the rest of the home area -- in a variadic function, which spills every argument register
            // above x into its home slot. A home slot reused as a plain local (MSVC parks a dead parameter's slot's worth
            // of scratch there: `mov [rsp+58h], ebx` + `lea rax, [rsp+58h]` as an out argument) is that one slot: stretched
            // to 0x28 it printed as a 24-byte struct, which no longer fits a home slot, and the rebuild grew its frame
            // (Halo Wars round trip: 286 functions with a bigger frame, 102 with such a padded struct).
            // (the spill itself: an 8-byte STORE of the incoming argument register into home slot y -- not any access
            //  the scan saw there, which includes the 8-byte candidate reads of stack arguments)
            auto spillOf = [&](int64_t y) {
                for (auto& B : fn.b) {
                    if (B.dead) continue;
                    for (auto& q : B.st) {
                        if (q.k != SK::Store || q.size != 8 || !q.addr || q.addr->op != Op::StackAddr || (int64_t)q.addr->k != y || !q.val) continue;
                        EP v = q.val;
                        if (v->op != Op::Var || v->k >= fn.vars.size()) continue;
                        int li = fn.vars[v->k].loc;
                        if (li < 0 || li >= (int)fn.locs.size() || fn.locs[li].kind != LocKind::Reg) continue;
                        int64_t r = fn.locs[li].idx;
                        if ((y == 0x10 && r == RDX) || (y == 0x18 && r == R8) || (y == 0x20 && r == R9)) return true;
                    }
                }
                return false;
            };
            // (x itself too: the first variadic slot is spilled like the rest -- for x = 0x20 there are no higher slots, and
            //  an int kept in r9's home slot passed the test vacuously)
            bool spilled = x >= 0x10 && x <= 0x20 && spillOf(x);
            for (int64_t y = x + 8; spilled && y <= 0x20; y += 8) if (!spillOf(y)) spilled = false;
            end = spilled ? 0x28 : x + 8;
            // an address INSIDE a parameter slot (`lea rbx, [rsp+2Fh]`: the cursor of a byte-reversing loop over a stack
            // argument) stays in that slot: each one is its own 8-byte parameter (a by-value aggregate wider than 8 is
            // passed by reference; va_start is the spilled case above). Reaching into the next slot, a5 and a6 joined
            // into one region, printed as a LOCAL array read uninitialised -- the incoming pointer lost and the rebuilt
            // hash wrote through garbage (Halo Wars 0x18006CCBC / 0x18006E568: equiv fault-rebuilt every seed)
            if (!spilled && x >= 0x8) end = std::min<int64_t>(end, (x & ~7ll) + 8);
            // ...and as wide as its accesses: an int kept in a home slot (`*(_DWORD *)&v2` everywhere) prints as `int`,
            // not an __int64 -- an 8-byte address-taken local no longer reads as the 4-byte parameter whose slot the original
            // reused, and MSVC gave it new frame space (Halo Wars BInflate::decompressAll: frame 0x48 -> 0x58, 167 functions +16)
            if (!spilled) {
                int64_t w = 0; bool odd = false;
                for (size_t ai = 0; ai < realAcc; ++ai) { const Access& a = acc[ai]; if (a.off < x + 8 && a.off + a.size > x) { if (a.off != x) odd = true; w = std::max<int64_t>(w, a.size); } }
                // (4 bytes only: a char / short kept there is read zero- OR sign-extended, and its C type -- chosen from the
                //  declaration here -- would pick one; an __int64 read through the access's own cast keeps the original's)
                if (!odd && w == 4) end = x + w;
                // ...and, never touched by the code itself, as big as the callees it is passed to say (`uint got;
                // alloc(n, &got)`: a 4-byte out-parameter MSVC kept in a dead parameter's home slot -- as an __int64 it got
                // other frame space; Halo Wars skip-list node allocators)
                int64_t ce = calleeExtent(x);
                if (!odd && w == 0 && ce > 0 && ce <= 8) end = x + (ce <= 1 ? 1 : ce <= 2 ? 2 : ce <= 4 ? 4 : 8);
            }
        }
        else {
            // a buffer passed to a call ends where the next object passed to a call starts: addresses taken
            // only inside the function (`p = &buf[0x40]` walking an array member) are members of it, and a
            // callee filling the buffer writes across them (`f(&s); if (!s.valid)` became two C objects)
            auto nb = callTaken.upper_bound(x);
            end = nb != callTaken.end() ? std::min<int64_t>(*nb, 0) : 0;
            if (x < pushLow) end = std::min(end, pushLow);
            if (x < cookieOff) end = std::min(end, cookieOff);
            auto so = saveOffs.upper_bound(x); if (so != saveOffs.end()) end = std::min(end, *so);
            if (end <= x) end = x + 8;
            // passed only to callees whose reach is known: the object is that big (plus the code's own accesses that start
            // inside it), not stretched to the next escaped address -- a TValue a callee reads 9 bytes of is 16 bytes, not
            // the 24 to the frame's top (Lua luaH_getstr: frame 0x38 -> 0x48)
            if (int64_t ce = calleeExtent(x)) {
                int64_t hi = x + ce;
                for (bool grew = true; grew;) {
                    grew = false;
                    for (size_t ai = 0; ai < realAcc; ++ai) { const Access& a = acc[ai]; if (a.off >= x && a.off < hi && a.off + a.size > hi) { hi = a.off + a.size; grew = true; } }
                }
                int64_t sz = hi - x; sz = sz > 8 ? (sz + 7) & ~7ll : sz > 4 ? 8 : sz > 2 ? 4 : sz;
                bool inner = false; for (int64_t t : taken) if (t > x && t < x + sz) inner = true;
                // (measured: cutting also where other escaped objects follow -- they print as their own C objects, which
                //  MSVC may order differently than the original's one region (0x1800868F0 -245 B), yet over both round
                //  trips it is the best rule for EXACT bytes: Halo Wars own 54.84 -> 55.17%, truthbench 69.33 -> 69.48%;
                //  restricting it to padding-only cuts lost the gains with the losses)
                // nothing else may reach the cut part: an escaped address BELOW x whose reach is unknown (or ends past the
                // kept part) can write there -- the CRT's _LocaleUpdate at +0x10 (its callee returns the pointer: unknown)
                // sets its flag at +0x28, past the member at +0x18 passed on its own; cut at that member's extent, the flag
                // read became a never-written local (`if (0 != 0)`, 17 CRT --check mismatches)
                bool reach = false;
                for (int64_t t : taken) { if (t >= x) break; int64_t et = calleeExtent(t); if (!et || t + et > x + sz) { reach = true; break; } }
                // ...but never down to 8 bytes or less where the original kept more than that: MSVC puts an address-taken local
                // that fits in a free home slot (`int v5; f(&v5)` -> [rsp+40h]), the original's was frame space (a bigger
                // object, of which the callee sees the first dword) -- sub_140118050's frame shrank 0x40 -> 0x30. 16 bytes
                // keep it in the frame where the original had it.
                if (!inner && !reach && x + sz < end) end = sz <= 8 && end - x > 8 ? std::min<int64_t>(end, x + 16) : x + sz;
            }
        }
        // below `and rsp, -32` (or an alloca) offsets are 16 MiB lower (Lift.cpp): nothing reaches across that gap, which is no memory
        if (x < -0x1000000) end = std::min(end, std::max(x + 8, -(-x / 0x1000000) * 0x1000000));
        const int64_t lo = x < 0 && countedDown.count(x) ? belowOf(x) : x;
        esc.push_back({ lo, end });
        if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] escaped frame 0x%llX..0x%llX (fn 0x%X)\n", (long long)x, (long long)end, fn.rva);
    }
    for (auto& r : fn.trySlots) esc.push_back(r);   // shared by a try block and its catch block (TryCatch.cpp)
    fn.escapedSlots = taken;
    auto escaped = [&](int64_t off, int64_t sz) {
        for (auto& r : esc) if (off < r.second && off + sz > r.first) return true;
        return false;
    };
    // group overlapping accesses; a group with one start offset becomes a slot
    std::sort(acc.begin(), acc.end(), [](const Access& a, const Access& b) { return a.off != b.off ? a.off < b.off : a.size > b.size; });
    std::map<int64_t, uint8_t> slot;   // off -> size
    std::set<int64_t> incomingHome;
    for (size_t i = 0; i < acc.size();) {
        int64_t lo = acc[i].off, hi = acc[i].off + acc[i].size; bool multi = false; size_t j = i + 1;
        while (j < acc.size() && acc[j].off < hi) { if (acc[j].off != lo) multi = true; hi = std::max<int64_t>(hi, acc[j].off + acc[j].size); ++j; }
        uint8_t sz = 0; for (size_t k = i; k < j; ++k) sz = std::max(sz, acc[k].size);
        bool mixedWide = false; for (size_t k = i; k < j; ++k) if (sz > 8 && acc[k].size != sz) mixedWide = true;
        // the return address, only read (`mov rdx, [rsp+68h]` at entry rsp: MSVC's _ReturnAddress(), handed to the debug containers'
        // lock constructors): it stays that read. As a slot it printed as an uninitialised local
        if (lo == 0 && hi == 8 && !escaped(0, 8) && std::none_of(acc.begin() + i, acc.begin() + j, [](const Access& a) { return a.store; })) { i = j; continue; }
        // A load from untouched Win64 shadow space reads bytes supplied by the caller.
        // Keep its entry-RSP offset instead of promoting the read to an undefined local.
        if (preserveHome && lo >= 8 && hi <= 0x28 && !escaped(lo, hi - lo) &&
            std::none_of(acc.begin() + i, acc.begin() + j, [](const Access& a) { return a.store; })) {
            for (size_t k = i; k < j; ++k) if (!acc[k].weak) incomingHome.insert(acc[k].off);
        }
        if (!multi && !mixedWide && !escaped(lo, hi - lo) && (sz == 1 || sz == 2 || sz == 4 || sz == 8 || sz == 16)) slot[lo] = sz;
        else {
            // (a candidate read beside the code's own accesses does not widen the object: an int in a home slot stays 4 bytes)
            bool real = false; for (size_t k = i; k < j; ++k) if (!acc[k].weak) real = true;
            for (size_t k = i; k < j; ++k) if (!real || !acc[k].weak) fn.escapedRanges.push_back({ acc[k].off, acc[k].off + acc[k].size });
        }
        i = j;
    }
    for (auto& r : esc) fn.escapedRanges.push_back(r);
    if (slot.empty() && incomingHome.empty()) return;
    std::map<int64_t, int> ph;
    auto phOf = [&](int64_t off) {
        auto it = ph.find(off); if (it != ph.end()) return it->second;
        Loc l; l.kind = LocKind::Stack; l.idx = off; l.size = slot[off];
        int v = fn.newVar(fn.locOf(l), -1, l.size); ph[off] = v; return v;
    };
    // For a leaf with register spills, MSVC can reuse the incoming slot for a
    // different save. Capture only reads reached before any possible aliasing write.
    std::vector<char> writtenAtEntry(fn.b.size(), false);
    bool captureLeaf = !incomingHome.empty() && !saveOffs.empty();
    auto mayWrite = [](const Stmt& s) {
        return s.k == SK::Call || s.k == SK::Asm || (s.k == SK::Store && s.addr->op != Op::StackAddr) ||
               (s.val && HasSideEffects(s.val));
    };
    if (captureLeaf) {
        std::vector<int> pending;
        for (size_t i = 0; i < fn.b.size(); ++i) {
            const Block& b = fn.b[i];
            if (b.dead) continue;
            if (b.t.k == TK::TailCall || b.t.k == TK::IndirJmp) captureLeaf = false;
            for (const Stmt& s : b.st) if (s.k == SK::Call || s.k == SK::Asm) captureLeaf = false;
            if (std::any_of(b.st.begin(), b.st.end(), mayWrite)) pending.push_back((int)i);
        }
        while (!pending.empty()) {
            int b = pending.back(); pending.pop_back();
            for (int next : fn.b[b].succ) if (!writtenAtEntry[next]) {
                writtenAtEntry[next] = true;
                pending.push_back(next);
            }
        }
    }
    bool captureHere = false;
    auto rw = [&](const EP& e) -> EP {
        if (e->op != Op::Load || e->a.size() != 1 || e->a[0]->op != Op::StackAddr) return nullptr;
        int64_t off = (int64_t)e->a[0]->k;
        if (incomingHome.count(off)) {
            auto load = std::make_shared<Expr>(*e);
            load->a = { IntrinE(captureHere ? "__capture_home_addr" : "__entry_home_addr", 8, { Cst(off, 8) }) };
            return load;
        }
        auto it = slot.find(off);
        if (it == slot.end() || e->size > it->second) return nullptr;   // (a dropped candidate load stays a memory read)
        EP v = VarE(phOf(off), it->second);
        return e->size == it->second ? v : Mk(Op::Low, e->size, { v });
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        captureHere = captureLeaf && !writtenAtEntry[&B - fn.b.data()];
        for (auto& s : B.st) {
            ForEachExpr(s, [&](EP& e) { e = Subst(e, rw); });
            if (captureHere && mayWrite(s)) captureHere = false;
            if (s.k == SK::Store && s.addr && s.addr->op == Op::StackAddr) {
                int64_t off = (int64_t)s.addr->k; auto it = slot.find(off);
                if (it == slot.end()) continue;
                int v = phOf(off); uint8_t ss = it->second;
                EP val = s.val;
                if (s.size != ss) {
                    EP old = VarE(v, ss);
                    if (ss <= 8) val = Mk(Op::Or, ss, { Mk(Op::And, ss, { old, Cst(~MaskOf(s.size), ss) }), Mk(Op::ZExt, ss, { val }) });
                    else val = IntrinE("__merge_low", ss, { old, val });
                }
                s.k = SK::Assign; s.dst = v; s.val = val; s.addr = nullptr;
            }
        }
        ForEachExpr(B.t, [&](EP& e) { e = Subst(e, rw); });
    }
}

} // namespace dc
