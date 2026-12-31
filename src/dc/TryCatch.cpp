// dc/TryCatch.cpp — C++ try / catch, recovered from the x64 C++ EH tables (__CxxFrameHandler3 FuncInfo, TryBlockMap).
//
// MSVC compiles a catch block to a separate function (a funclet) the EH runtime calls with the parent's frame in rdx; it
// returns the address in the parent to go on at, or does not return (`throw;`). The lifter (Lift.cpp) takes the funclets in
// as blocks of the parent: rdx is the parent's frame, the returned address a jump. What is left is the edge an exception
// takes. MSVC keeps every local a catch block shares with its try block in memory, so ONE edge says it all: an opaque branch
// at the start of the try block (`if (__rm_catch(t, k)) goto handler`), as long as the frame slots written in the try block
// and read outside it stay memory (Function::trySlots). The structurer turns the branch into NK::Try.
//
// The IP-to-state map says which calls are inside the try block. CheckTries compares that with the tree about to be printed,
// call by call; a function where they disagree is decompiled again without its try blocks (and says so).
#include "dc/Passes.h"
#include "dc/Image.h"
#include "dc/Lift.h"
#include "dc/Struct.h"
#include <algorithm>
#include <capstone/capstone.h>
#include <functional>
#include <map>
#include <set>

namespace dc {

bool CatchBranch(const Term& t, int* tryId, int* which) {
    if (t.k != TK::Br || !t.cond || t.cond->op != Op::Intrin || t.cond->name != "!__rm_catch" || t.cond->a.size() != 2) return false;
    if (tryId) *tryId = (int)t.cond->a[0]->k;
    if (which) *which = (int)t.cond->a[1]->k;
    return true;
}

bool TryRegion::has(uint32_t rva) const {
    for (auto& r : ranges) if (rva >= r.first && rva < r.second) return true;
    return false;
}

// `.?AVtask_canceled@Concurrency@@` -> `class Concurrency::task_canceled &`. The runtime matches a catch by this name, so a
// class of the same name (emit declares it) catches what the original's did. "": not a plain class name.
static std::string CatchType(const Image& im, uint32_t td, uint32_t adj) {
    std::string n;
    for (uint32_t k = 0; k < 512 && im.valid(td + 16 + k, 1); ++k) { char c = (char)im.u8(td + 16 + k); if (!c) break; n += c; }
    // a thrown number or pointer (`throw "text";`), caught by value
    static const std::map<std::string, std::string> plain = { { ".H", "int " }, { ".I", "unsigned int " }, { ".J", "long " }, { ".K", "unsigned long " }, { ".D", "char " }, { ".E", "unsigned char " }, { "._N", "bool " },
        { "._J", "__int64 " }, { "._K", "unsigned __int64 " }, { ".PEAD", "char *" }, { ".PEBD", "const char *" }, { ".PEAE", "unsigned char *" }, { ".PEBE", "const unsigned char *" }, { ".PEA_W", "wchar_t *" },
        { ".PEB_W", "const wchar_t *" }, { ".PEAX", "void *" }, { ".PEBX", "const void *" } };
    if (auto p = plain.find(n); p != plain.end()) return (adj & 8) ? "" : p->second;
    if (n.size() < 8 || n.compare(0, 3, ".?A") || (n[3] != 'V' && n[3] != 'U') || n.compare(n.size() - 2, 2, "@@")) return "";
    std::string out = n[3] == 'V' ? "class " : "struct ", q;
    std::vector<std::string> parts(1);
    for (char c : n.substr(4, n.size() - 6)) { if (c == '@') parts.emplace_back(); else if (isalnum((unsigned char)c) || c == '_') parts.back() += c; else return ""; }
    for (size_t i = parts.size(); i-- > 0;) { if (parts[i].empty() || isdigit((unsigned char)parts[i][0])) return ""; q += (q.empty() ? "" : "::") + parts[i]; }
    return (adj & 1 ? "const " : "") + out + q + ((adj & 8) ? " &" : "");
}

bool HasTries(const Image& im, uint32_t rva) {
    const RuntimeFn* rf = im.pdataAt(rva);
    if (!rf || rf->begin != rva || !im.valid(rf->unwind, 4)) return false;
    uint32_t u = rf->unwind; uint8_t flags = im.u8(u) >> 3, nc = im.u8(u + 2);
    if (!(flags & 3) || (flags & 4)) return false;
    uint32_t fi = im.u32(u + 4 + ((nc + 1u) & ~1u) * 2 + 4);
    if (!im.valid(fi, 40)) return false;
    uint32_t m = im.u32(fi) & 0x1FFFFFFF;
    if (m < 0x19930520 || m > 0x19930522 || !im.u32(fi + 12)) return false;
    // (a catch block's own unwind info names the parent's tables)
    uint32_t nTry = im.u32(fi + 12), tm = im.u32(fi + 16), un = im.u32(fi + 8);
    for (uint32_t t = 0; t < nTry && t < 64; ++t)
        for (uint32_t c = 0, n = im.u32(tm + 20 * t + 12), ha = im.u32(tm + 20 * t + 16); c < n && c < 64; ++c) if (im.u32(ha + 20 * c + 12) == rva) return false;
    for (uint32_t s = 0, n = im.u32(fi + 4); s < n && s < 65536; ++s) if (im.u32(un + 8 * s + 4) == rva) return false;
    return true;
}

std::vector<uint32_t> CatchFunclets(const Image& im, uint32_t rva) {
    std::vector<uint32_t> out;
    if (!HasTries(im, rva)) return out;
    uint32_t u = im.pdataAt(rva)->unwind, fi = im.u32(u + 4 + ((im.u8(u + 2) + 1u) & ~1u) * 2 + 4);
    for (uint32_t t = 0, n = im.u32(fi + 12), tm = im.u32(fi + 16); t < n && t < 64; ++t)
        for (uint32_t c = 0, k = im.u32(tm + 20 * t + 12), ha = im.u32(tm + 20 * t + 16); c < k && c < 64; ++c) out.push_back(im.u32(ha + 20 * c + 12));
    return out;
}

bool ReadTries(const Image& im, uint32_t rva, std::vector<TryRegion>& out, int64_t& est, std::string& why) {
    out.clear();
    uint32_t fi = 0; int64_t alloc = 0;
    if (!ReadFuncInfo(im, rva, fi, alloc, true)) { why = "the frame is not followed"; return false; }
    est = -alloc;
    uint32_t nTry = im.u32(fi + 12), tm = im.u32(fi + 16), nIp = im.u32(fi + 20), ipMap = im.u32(fi + 24);
    if (!nTry) return true;
    if (nTry > 64 || !im.valid(tm, 20 * nTry) || nIp > 65536 || !im.valid(ipMap, 8 * nIp)) { why = "unreadable tables"; return false; }
    std::vector<std::pair<uint32_t, int>> ips;
    for (uint32_t k = 0; k < nIp; ++k) ips.push_back({ im.u32(ipMap + 8 * k), (int)im.u32(ipMap + 8 * k + 4) });
    std::stable_sort(ips.begin(), ips.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    for (uint32_t t = 0; t < nTry; ++t) {
        uint32_t e = tm + 20 * t;
        TryRegion T; T.lo = (int)im.u32(e); T.hi = (int)im.u32(e + 4);
        uint32_t nc = im.u32(e + 12), ha = im.u32(e + 16);
        if (!nc || nc > 64 || !im.valid(ha, 20 * nc)) { why = "unreadable tables"; return false; }
        for (uint32_t c = 0; c < nc; ++c) {
            TryRegion::Catch C;
            C.adj = im.u32(ha + 20 * c); C.type = im.u32(ha + 20 * c + 4); C.obj = (int32_t)im.u32(ha + 20 * c + 8); C.funclet = im.u32(ha + 20 * c + 12);
            const RuntimeFn* rf = im.pdataAt(C.funclet);
            if (!rf || rf->begin != C.funclet) { why = "a catch block without unwind data"; return false; }
            C.end = rf->end;
            if (C.type) {
                C.decl = CatchType(im, C.type, C.adj);
                C.byValue = !(C.adj & 8);
                if (C.obj && C.byValue && C.decl.find("class ") + C.decl.find("struct ") != 2 * std::string::npos) { why = "a catch block with a copy of the exception object"; return false; }
                if (C.obj && !C.decl.empty()) C.decl += "__rm_exc";
                if (C.decl.empty()) { why = "a catch of a type not spelled out"; return false; }
            }
            T.catches.push_back(C);
        }
        for (size_t k = 0; k < ips.size(); ++k) {
            if (ips[k].second < T.lo || ips[k].second > T.hi) continue;
            const RuntimeFn* rf = im.pdataAt(ips[k].first);
            uint32_t end = rf ? rf->end : ips[k].first;
            if (k + 1 < ips.size()) end = std::min(end, std::max(ips[k + 1].first, ips[k].first));
            if (end <= ips[k].first) continue;
            if (!T.ranges.empty() && T.ranges.back().second == ips[k].first) T.ranges.back().second = end;
            else T.ranges.push_back({ ips[k].first, end });
        }
        if (T.ranges.empty()) continue;   // no call runs in its states: nothing in it can throw, cl left only the dead catch block
        out.push_back(T);
    }
    // one funclet for two catches (identical ones folded by the linker): its blocks would have two parents' states
    std::set<uint32_t> seen;
    for (auto& T : out) for (auto& C : T.catches) if (!seen.insert(C.funclet).second) { why = "a catch block shared by two tries"; return false; }
    return true;
}

bool SyncEh(const Image& im, uint32_t rva) {
    uint32_t fi = 0; int64_t alloc = 0;
    return ReadFuncInfo(im, rva, fi, alloc, true) && im.valid(fi, 40) && (im.u32(fi) & 0x1FFFFFFF) >= 0x19930522 && (im.u32(fi + 36) & 1);
}

// C functions of Windows and the C runtime that never raise a C++ exception.
static bool QuietImport(const Image& im, uint32_t slot) {
    auto n = im.iat.find(slot);
    if (n == im.iat.end()) return false;
    static const std::set<std::string> crt = { "memmove", "memcpy", "memset", "memcmp", "memchr", "strlen", "wcslen", "strcmp", "strncmp", "strchr", "free", "malloc",
        "_aligned_free", "??3@YAXPEAX@Z", "??_V@YAXPEAX@Z" };
    static const std::set<std::string> win = { "EnterCriticalSection", "LeaveCriticalSection", "InitializeCriticalSection", "DeleteCriticalSection", "TryEnterCriticalSection",
        "AcquireSRWLockExclusive", "ReleaseSRWLockExclusive", "AcquireSRWLockShared", "ReleaseSRWLockShared", "GetLastError", "SetLastError", "CloseHandle", "SetEvent", "ResetEvent",
        "GetCurrentThreadId", "GetCurrentProcessId", "QueryPerformanceCounter", "QueryPerformanceFrequency", "GetTickCount", "GetTickCount64", "GetProcessHeap", "HeapFree", "LocalFree" };
    return crt.count(n->second) || win.count(n->second);
}

static bool FnMayThrow(csh cs, const Image& im, uint32_t rva, int depth);
static bool SiteMayThrow(csh cs, const Image& im, uint32_t site, int depth) {
    if (!im.valid(site, 7)) return true;
    uint32_t p = im.u8(site) == 0x48 ? site + 1 : site;
    if (im.u8(p) == 0xFF && (im.u8(p + 1) == 0x15 || im.u8(p + 1) == 0x25)) return !QuietImport(im, p + 6 + im.u32(p + 2));
    if (im.u8(p) == 0xE8 || im.u8(p) == 0xE9) return FnMayThrow(cs, im, p + 5 + im.u32(p + 1), depth);
    return true;
}
// Straight through the code: every call, and every jump that leaves it, must itself be shown not to throw.
static bool FnMayThrow(csh cs, const Image& im, uint32_t rva, int depth) {
    if (depth <= 0 || !im.isExec(rva)) return true;
    if (IsCookieCheck(im, rva) || IsChkstk(im, rva)) return false;
    const RuntimeFn* rf = im.pdataAt(rva);
    if (rf && rf->begin != rva) return true;
    uint32_t end = rf ? rf->end : std::min<uint32_t>(rva + 512, im.nextPdataBegin(rva) ? im.nextPdataBegin(rva) : rva + 512), far = rva;
    if (end <= rva || end - rva > 2048 || !im.valid(rva, end - rva)) return true;
    cs_insn* in = nullptr; bool may = false, ended = false;
    size_t n = cs_disasm(cs, im.ptr(rva), end - rva, rva, 0, &in);
    for (size_t i = 0; i < n && !may; ++i) {
        const cs_insn& x = in[i]; uint32_t a = (uint32_t)x.address;
        ended = i + 1 == n && a + x.size == end;
        if (x.id == X86_INS_CALL) { may = SiteMayThrow(cs, im, a, depth - 1); continue; }
        const bool ret = x.id == X86_INS_RET || x.id == X86_INS_INT3;
        if (ret) { if (!rf && a >= far) { ended = true; break; } continue; }
        if (!cs_insn_group(cs, &x, X86_GRP_JUMP)) continue;
        const cs_x86_op& o = x.detail->x86.operands[0];
        if (o.type == X86_OP_IMM && (uint32_t)o.imm >= rva && (uint32_t)o.imm < end) { far = std::max(far, (uint32_t)o.imm); continue; }
        if (x.id != X86_INS_JMP) { may = true; continue; }
        may = SiteMayThrow(cs, im, a, depth - 1);
        if (!rf && a >= far) { ended = true; break; }
    }
    if (n) cs_free(in, n);
    return may || !ended;
}
bool CallMayThrow(const Image& im, uint32_t site) {
    csh cs = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return true;
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    bool r = SiteMayThrow(cs, im, site, 5);
    cs_close(&cs);
    return r;
}

static void Repred(Function& fn) {
    for (auto& B : fn.b) B.pred.clear();
    for (size_t i = 0; i < fn.b.size(); ++i) if (!fn.b[i].dead) for (int s : fn.b[i].succ) fn.b[s].pred.push_back((int)i);
}
static bool Loud(const Function& fn, const Stmt& s) { return s.k == SK::Asm || (s.k == SK::Call && !fn.quiet.count(s.ip)); }
static bool HasCallStmt(const Function& fn, const Block& B) {   // ... one that can throw
    for (auto& s : B.st) if (Loud(fn, s)) return true;
    return false;
}

// The lifted function with its catch funclets as unconnected blocks -> the exception edges.
bool InsertTries(Function& fn, std::string& why) {
    auto rvaOf = [&](int b) { return (uint32_t)(fn.b[b].start - fn.base); };
    std::set<int> cold;
    for (size_t t = 0; t < fn.tries.size(); ++t) {
        TryRegion& T = fn.tries[t];
        Repred(fn);
        // reachable from the entry or from a catch block already connected: a funclet not connected yet has no predecessor
        std::vector<char> in(fn.b.size(), 0);
        for (size_t b = 0; b < fn.b.size(); ++b) if (!fn.b[b].dead && fn.b[b].start && T.has(rvaOf((int)b))) in[b] = 1;
        for (int b : cold) in[b] = 0;
        // The other way round: cold code of the try block behind the function's last `ret` (a guarded static's initialisation) that
        // starts with a call cl knows not to throw has the state of the code before it there, none. It is entered from the try block
        // only and goes back to where its own way in leads: not a loop around the try block, which comes back to its start.
        {
            uint32_t ret = 0xFFFFFFFFu;
            for (size_t b = 0; b < fn.b.size(); ++b) if (!fn.b[b].dead && fn.b[b].start && fn.b[b].t.k == TK::Ret) ret = std::min(ret, rvaOf((int)b));
            std::vector<char> x(fn.b.size(), 0);
            for (size_t b = 0; b < x.size(); ++b) {
                if (in[b] || cold.count((int)b) || fn.b[b].dead || !fn.b[b].start || (int)b == fn.entry || rvaOf((int)b) <= ret || fn.b[b].succ.empty() || fn.b[b].pred.empty()) continue;
                bool funclet = false; for (auto& T2 : fn.tries) for (auto& C : T2.catches) if (rvaOf((int)b) >= C.funclet && rvaOf((int)b) < C.end) funclet = true;
                x[b] = !funclet;
            }
            if (std::find(x.begin(), x.end(), 1) != x.end()) {
                DomInfo D = ComputeDom(fn);
                for (bool ch = true; ch;) {
                    ch = false;
                    for (size_t b = 0; b < x.size(); ++b) {
                        if (!x[b]) continue;
                        bool ok = D.order[b] >= 0;
                        for (int p : fn.b[b].pred) if (!in[p] && !x[p]) ok = false;
                        for (int s : fn.b[b].succ) if ((!in[s] && !x[s]) || (ok && in[s] && D.dominates(s, (int)b))) ok = false;
                        if (!ok) { x[b] = 0; ch = true; }
                    }
                }
                for (size_t b = 0; b < x.size(); ++b) if (x[b]) { in[b] = 1; for (auto& s : fn.b[b].st) if (s.k == SK::Call) fn.quiet.insert(s.ip); }
            }
        }
        // The map marks states at calls: a range runs on into whatever code follows the last one (the shared epilogue). The try
        // block is what leads to a call in it.
        {
            std::vector<char> core(fn.b.size(), 0); std::vector<int> work;
            for (size_t b = 0; b < in.size(); ++b) if (in[b] && HasCallStmt(fn, fn.b[b])) { core[b] = 1; work.push_back((int)b); }
            while (!work.empty()) { int x = work.back(); work.pop_back(); for (int p : fn.b[x].pred) if (in[p] && !core[p]) { core[p] = 1; work.push_back(p); } }
            in = core;
            if (std::find(in.begin(), in.end(), 1) == in.end()) {   // nothing in it can throw: the original never runs its catch blocks
                for (auto& C : T.catches) for (auto& B : fn.b) if (B.start && B.start - fn.base >= C.funclet && B.start - fn.base < C.end) { B.dead = true; B.st.clear(); B.succ.clear(); B.t = Term(); }
                fn.tries.erase(fn.tries.begin() + (long)t); --t;
                continue;
            }
        }
        // What the parent goes on with after a catch block is after the try statement, also where the map says otherwise: cl leaves
        // the state as it is before calls it knows not to throw (destructors, releases).
        {
            std::vector<char> cat(fn.b.size(), 0), stop(fn.b.size(), 0); std::vector<int> work;
            for (auto& C : T.catches) for (size_t b = 0; b < fn.b.size(); ++b) if (!fn.b[b].dead && fn.b[b].start && rvaOf((int)b) >= C.funclet && rvaOf((int)b) < C.end) cat[b] = 1;
            for (bool grew = true; grew;) {   // code of the function only the catch blocks go on at (`jmp` back into it) is theirs too
                grew = false;
                for (size_t b = 0; b < in.size(); ++b) {
                    if (in[b] || cat[b] || fn.b[b].dead || (int)b == fn.entry || fn.b[b].pred.empty()) continue;
                    if (std::all_of(fn.b[b].pred.begin(), fn.b[b].pred.end(), [&](int p) { return cat[p]; })) cat[b] = 1, grew = true;
                }
            }
            for (size_t b = 0; b < in.size(); ++b) if (in[b]) for (int p : fn.b[b].pred) if (!in[p] && !cat[p]) stop[b] = 1;
            auto add = [&](int s) { if (in[s] && !stop[s]) { in[s] = 0; work.push_back(s); } };
            for (size_t b = 0; b < cat.size(); ++b) if (cat[b]) for (int s : fn.b[b].succ) add(s);
            while (!work.empty()) {
                int x = work.back(); work.pop_back();
                T.after.push_back({ rvaOf(x), (uint32_t)(fn.b[x].end - fn.base) });
                for (int s : fn.b[x].succ) add(s);
            }
        }
        std::vector<int> entries;
        for (size_t b = 0; b < fn.b.size(); ++b) {
            if (!in[b]) continue;
            bool e = (int)b == fn.entry;
            for (int p : fn.b[b].pred) if (!in[p]) e = true;
            if (e) entries.push_back((int)b);
        }
        if (entries.empty()) { why = "a try block nothing reaches"; return false; }
        if (entries.size() > 1) {   // several ways in: the try block starts where they part, as long as nothing on the way can throw
            DomInfo D = ComputeDom(fn);
            int cd = entries[0];
            for (int e : entries) { while (cd >= 0 && !D.dominates(cd, e)) { if (D.idom[cd] == cd || D.idom[cd] < 0) { cd = -1; break; } cd = D.idom[cd]; } }
            if (cd < 0) { why = "a try block with several entries"; return false; }
            bool again = false;
            for (;;) {   // up out of the loops the try block is around: a way in that the block itself comes back to is not its start
                std::vector<char> more = in; std::vector<int> work; bool calls = false, loop = false;
                auto add = [&](int p) { if (p != cd && !more[p] && D.order[p] >= 0) { more[p] = 1; work.push_back(p); } };
                for (int e : entries) if (e != cd) for (int p : fn.b[e].pred) add(p);
                while (!work.empty()) {
                    int x = work.back(); work.pop_back();
                    if (HasCallStmt(fn, fn.b[x])) calls = true;
                    for (int p : fn.b[x].pred) add(p);
                }
                if (calls) {
                    // A call cl knows not to throw gets no mark of its own, so one in the cold code behind the try block's (`throw X();`
                    // of the code before it) seems to be in it: entered from outside only, and it never comes back.
                    size_t had = cold.size();
                    for (int e : entries) {
                        if (e == cd || !T.has(rvaOf(e) - 1)) continue;
                        std::vector<char> seen(fn.b.size(), 0); std::vector<int> w{ e }; seen[e] = 1; bool back = false;
                        while (!w.empty() && !back) {
                            int x = w.back(); w.pop_back();
                            back = fn.b[x].t.k == TK::Ret || fn.b[x].t.k == TK::TailCall || (x != e && in[x]);
                            for (int q : fn.b[x].succ) if (!seen[q]) { seen[q] = 1; w.push_back(q); }
                        }
                        if (back) continue;
                        cold.insert(e);
                        for (auto& s : fn.b[e].st) if (s.k == SK::Call) fn.quiet.insert(s.ip);
                    }
                    if (cold.size() != had) { again = true; break; }
                    why = "calls between the ways into a try block"; return false;
                }
                if (!in[cd]) for (int p : fn.b[cd].pred) if (more[p] && D.order[p] >= 0) loop = true;
                if (!in[cd] && !loop) {   // ... also where only part of the block is in the loop
                    std::vector<char> body(fn.b.size(), 0); std::vector<int> up;
                    for (int p : fn.b[cd].pred) if (D.dominates(cd, p) && !body[p]) { body[p] = 1; up.push_back(p); }
                    while (!up.empty()) { int x = up.back(); up.pop_back(); if (x == cd) continue; for (int p : fn.b[x].pred) if (D.order[p] >= 0 && !body[p]) { body[p] = 1; up.push_back(p); } }
                    if (std::find(body.begin(), body.end(), 1) != body.end()) for (int e : entries) if (e != cd && !body[e]) loop = true;
                }
                if (!loop) { in = more; break; }
                if (HasCallStmt(fn, fn.b[cd]) || D.idom[cd] < 0 || D.idom[cd] == cd) { why = "calls between the ways into a try block"; return false; }
                entries.push_back(cd); cd = D.idom[cd];
            }
            if (again) { --t; continue; }
            if (!in[cd]) {   // its part after the last call belongs to the try block
                size_t cut = 0;
                for (size_t i = 0; i < fn.b[cd].st.size(); ++i) if (Loud(fn, fn.b[cd].st[i])) cut = i + 1;
                Block tail = fn.b[cd];
                tail.st.erase(tail.st.begin(), tail.st.begin() + (long)cut);
                Block& H = fn.b[cd];
                H.st.resize(cut); H.succ = { (int)fn.b.size() }; H.t = Term(); H.t.k = TK::Jmp;
                fn.b.push_back(tail); in.push_back(1);
                cd = (int)fn.b.size() - 1;
            }
            Repred(fn);
            entries = { cd };
            for (size_t b = 0; b < fn.b.size(); ++b) if (in[b] && (int)b != cd) for (int p : fn.b[b].pred) if (!in[p]) { why = "a jump into a try block"; return false; }
        }
        cold.clear();
        const int E = entries[0];
        for (size_t b = 0; b < in.size(); ++b) if (in[b]) fn.b[b].tryMask |= 1ull << t;
        const int first = (int)fn.b.size(), n = (int)T.catches.size();
        for (int k = 0; k < n; ++k) {
            Block d; d.start = d.end = fn.b[E].start;
            d.t.k = TK::Br; d.t.cond = IntrinE("!__rm_catch", 1, { Cst(t, 4), Cst((uint64_t)k, 4) });
            if (T.catches[k].block < 0) { why = "a catch block that was not decoded"; return false; }
            d.succ = { T.catches[k].block, k + 1 < n ? first + k + 1 : E };
            fn.b.push_back(d);
        }
        for (size_t b = 0; b < in.size(); ++b) if (!in[b] && !fn.b[b].dead) for (int& s : fn.b[b].succ) if (s == E) s = first;
        if (fn.entry == E) fn.entry = first;
    }
    Repred(fn);
    // frame slots written inside a try block and read outside it hold what they held when the exception came: memory
    for (size_t t = 0; t < fn.tries.size(); ++t) {
        std::vector<std::pair<int64_t, int64_t>> rd;
        std::function<void(const EP&)> scan = [&](const EP& e) {
            if (!e) return;
            if (e->op == Op::Load && e->a.size() == 1 && e->a[0]->op == Op::StackAddr) { int64_t x = (int64_t)e->a[0]->k; rd.push_back({ x, x + e->size }); return; }
            for (auto& a : e->a) scan(a);
        };
        for (auto& B : fn.b) {
            if (B.dead || (B.tryMask >> t & 1)) continue;
            for (auto& s : B.st) { scan(s.val); scan(s.addr); if (s.call) scan(s.call->target); }
            scan(B.t.cond); scan(B.t.idx);
        }
        for (auto& B : fn.b) {
            if (B.dead || !(B.tryMask >> t & 1)) continue;
            for (auto& s : B.st) {
                if (s.k != SK::Store || !s.addr || s.addr->op != Op::StackAddr) continue;
                int64_t x = (int64_t)s.addr->k, e = x + s.size;
                for (auto& r : rd) if (x < r.second && r.first < e) { fn.trySlots.push_back({ x, e }); break; }
            }
        }
    }
    return true;
}

// Every call in the tree is inside exactly the try blocks the tables put it in, and nothing jumps into one.
bool CheckTries(const Function& fn, const Node& root, std::string& why) {
    if (fn.tries.empty()) return true;
    std::vector<int> body;                               // the try blocks around the node (bodies only)
    std::vector<const void*> scope;                      // ... bodies and catch blocks, for the jumps
    std::map<int, std::vector<const void*>> at;          // labelled block -> its scope
    std::vector<std::pair<int, std::vector<const void*>>> jumps;
    std::set<int> shown;
    bool ok = true;
    char m[96];
    auto call = [&](uint64_t ip) {
        if (!ip || !ok || fn.quiet.count(ip)) return;
        uint32_t r = (uint32_t)(ip - fn.base);
        for (size_t t = 0; t < fn.tries.size(); ++t) {
            bool want = fn.tries[t].has(r), is = std::find(body.begin(), body.end(), (int)t) != body.end();
            if (want == is) continue;
            bool late = false; for (auto& a : fn.tries[t].after) if (r >= a.first && r < a.second) late = true;
            if (late && !is) continue;
            snprintf(m, sizeof m, "the call at 0x%llX is %s its try block", (unsigned long long)ip, want ? "outside" : "wrongly inside"); why = m; ok = false;
            return;
        }
    };
    std::function<void(const EP&)> ex = [&](const EP& e) { if (!e) return; if (e->op == Op::Call) call(e->ip); for (auto& a : e->a) ex(a); };
    std::function<void(const Node&)> go = [&](const Node& n) {
        if (!ok) return;
        if (n.k == NK::Block && n.block >= 0) {
            at[n.block] = scope;
            for (auto& s : fn.b[n.block].st) { if (s.k == SK::Phi) continue; ex(s.val); ex(s.addr); for (auto& u : s.uses) ex(u); }
        }
        if (n.k == NK::Return && n.block >= 0) { ex(fn.b[n.block].t.retVal); ex(fn.b[n.block].t.retXmm); }
        if (n.k == NK::Goto) jumps.push_back({ n.block, scope });
        ex(n.cond);
        if (n.k == NK::Try) {
            shown.insert(n.block);
            for (size_t k = 0; k < n.kids.size(); ++k) {
                scope.push_back(&n.kids[k]); if (k == 0) body.push_back(n.block);
                go(n.kids[k]);
                scope.pop_back(); if (k == 0) body.pop_back();
            }
            return;
        }
        for (auto& k : n.kids) go(k);
    };
    go(root);
    if (!ok) return false;
    if (shown.size() != fn.tries.size()) { why = "a try block was lost"; return false; }
    for (auto& [b, from] : jumps) {
        auto it = at.find(b);
        if (it == at.end()) continue;
        if (it->second.size() > from.size() || !std::equal(it->second.begin(), it->second.end(), from.begin())) { why = "a jump into a try or catch block"; return false; }
    }
    return true;
}

} // namespace dc
