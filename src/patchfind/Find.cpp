// patchfind/Find.cpp -- one file, no original: what stands in the code that no compiler or linker writes. Every function is followed
// from its first instruction; a jump out of it, a call, a run of nops or an early return is a patch only when something else in the
// file contradicts it: the unwind data describes instructions that are gone, code is left behind that nothing reaches, the target is
// outside everything the linker laid out, or the code there jumps back into the middle of the function.
#include "patchfind/PatchFind.h"
#include "dc/Detour.h"
#include <atomic>
#include <mutex>
#include <thread>

namespace patchfind {
namespace {

using dc::Image;
enum class Spot { Start, Inside, Gap, Filler, Added, PastEnd, NotCode, Outside };   // what stands at a target

struct Event {
    enum K { Jump, Call, Nops, Return } k = Jump;
    uint32_t at = 0, end = 0, fn = 0; uint64_t to = 0;
    uint32_t slot = 0;
    bool first = false, inlineAddr = false, aligned = false;          // first: nothing of the function runs before it
    int score = 0; std::vector<std::string> why; dc::Detour d;
};
struct Range { uint32_t b, e; };
struct Job { uint32_t root; bool unwind; std::vector<Range> r; };
struct Out {
    std::vector<Event> ev; std::map<uint32_t, uint32_t> calls;   // code without unwind data that is called -> how often
    uint32_t insns = 0, fns = 0, thunks = 0, thunkAt = 0, table = 0, tableAt = 0, pad = 0, padAt = 0, hot = 0, hotAt = 0;
    std::set<uint32_t> noise;                         // functions whose bytes are no x64 code
};

bool Strong(Spot s) { return s == Spot::Added || s == Spot::PastEnd || s == Spot::NotCode || s == Spot::Outside; }

class Finder {
public:
    const Mod& m; const Image& im; std::set<uint32_t> called;
    mutable std::atomic<int> walks{ 0 };             // looks at where a jump leads; a damaged file could ask for billions
    static constexpr int kMostWalks = 300000;
    explicit Finder(const Mod& mod) : m(mod), im(mod.im) {}

    Spot spot(uint64_t va) const {
        const uint32_t r = im.vaToRva(va); if (r == 0xFFFFFFFFu) return Spot::Outside;
        for (size_t i = 0; i < im.secs.size(); ++i) {
            auto& s = im.secs[i]; if (r < s.va || r - s.va >= std::max(s.vsize, s.rawsize)) continue;
            if (!s.exec()) return Spot::NotCode;
            if (m.sec[i].added) return Spot::Added;
            if (s.vsize && r - s.va >= s.vsize) return Filler(im, r, r + 8) ? Spot::Filler : Spot::PastEnd;
            if (auto p = im.pdataAt(r)) return p->begin == r ? Spot::Start : Spot::Inside;
            if (m.starts.count(r)) return Spot::Start;
            return Filler(im, r, r + 4) ? Spot::Filler : Spot::Gap;
        }
        return Spot::Outside;
    }
    std::string spotText(uint64_t va, Spot s) const {
        const uint32_t r = im.vaToRva(va); const dc::Section* sec = r == 0xFFFFFFFFu ? nullptr : im.sectionOf(r);
        switch (s) {
        case Spot::Outside: return "the target is outside the program";
        case Spot::NotCode: return "the target is in " + sec->name + ", which is not a code section";
        case Spot::Added: return "the target is in " + sec->name + ", a section added after linking";
        case Spot::PastEnd: return "the target is behind the end the header gives for " + sec->name;
        default: return "";
        }
    }

    // How many of the first instructions that the unwind data describes are not there. ok: how many are.
    int prologGone(uint32_t fn, int* ok = nullptr) const {
        auto p = im.pdataAt(fn); if (ok) *ok = 0; if (!p || p->begin != fn) return 0;
        const uint32_t u = p->unwind & ~3u; const uint8_t vf = im.u8(u), n = im.u8(u + 2); int gone = 0;
        if ((vf & 7) != 1 && (vf & 7) != 2) return 0;
        for (int i = 0; i < n;) {
            const uint8_t k = im.u8(u + 4 + i * 2), b = im.u8(u + 5 + i * 2), op = b & 15, info = b >> 4; const uint32_t e = fn + k;
            auto at = [&](int back, std::initializer_list<int> v) { if (k < back) return false; uint32_t a = e - back; for (int x : v) { if (x >= 0 && im.u8(a) != x) return false; ++a; } return true; };
            int is = -1;
            if (!k) { i += op == 1 ? info ? 3 : 2 : op == 4 || op == 8 || op == 7 ? 2 : op == 5 || op == 9 ? 3 : 1; continue; }   // done by another part of the function
            switch (op) {
            case 0: is = k >= 1 && im.u8(e - 1) == (0x50 | (info & 7)); i += 1; break;
            case 1: case 2:
                is = at(4, { 0x48, 0x83, 0xEC }) || at(4, { 0x48, 0x83, 0xC4 }) || at(7, { 0x48, 0x81, 0xEC }) || at(7, { 0x48, 0x81, 0xC4 }) || at(3, { 0x48, 0x2B, 0xE0 }) || at(3, { 0x48, 0x29, 0xC4 }) ||
                     at(5, { 0x48, 0x8D, 0x64, 0x24 }) || at(8, { 0x48, 0x8D, 0xA4, 0x24 }) || (k >= 1 && (im.u8(e - 1) & 0xF8) == 0x50) ? 1 : -1;
                // another way to move the stack pointer is possible: only a jump or a nop there says that it is gone
                if (is < 0 && k >= 4) { const uint8_t c = im.u8(e - 4), c1 = im.u8(e - 1); if (c == 0xE9 || c == 0x90 || c1 == 0x90 || im.u8(fn) == 0xE9 || im.u8(fn) == 0xC3 || (im.u8(fn) == 0xFF && im.u8(fn + 1) == 0x25)) is = 0; }
                i += op == 2 ? 1 : info ? 3 : 2; break;
            case 4: case 8: i += 2; break;
            case 5: case 9: i += 3; break;
            case 10: return 0;                       // an interrupt frame: the processor made it
            case 7: i += 2; break;
            default: i += 1;
            }
            if (is == 0) ++gone; else if (is == 1 && ok) ++*ok;
        }
        return gone;
    }

    void scan(const Cs& cs, cs_insn* in, const Job& j, Out& o) const {
        ++o.fns;
        uint32_t total = 0; for (auto& r : j.r) total += r.e - r.b;
        std::vector<uint8_t> st(total, 0);           // 1: an instruction starts here, 2: inside one
        auto slot = [&](uint32_t a) -> int64_t { uint32_t base = 0; for (auto& r : j.r) { if (a >= r.b && a < r.e) return base + (a - r.b); base += r.e - r.b; } return -1; };
        auto own = [&](uint32_t a) { return slot(a) >= 0; };
        std::vector<uint32_t> work{ j.root }, guess, gaps; std::vector<Event> ev;   // guess: what a table seems to lead to, looked at last
        auto push = [&](uint32_t a) { const int64_t s = slot(a); if (s >= 0 && !st[(size_t)s]) work.push_back(a); };
        std::set<uint32_t> tables;
        auto table = [&](uint32_t t, uint32_t add) {   // a switch table: offsets that all land in this function
            if (guess.size() > 200000 || !tables.insert(t).second) return;
            std::vector<uint32_t> v;
            for (uint32_t k = 0; k < 4096 && im.valid(t + k * 4, 4); ++k) { const uint32_t a = im.u32(t + k * 4) + add; if (!own(a)) break; v.push_back(a); }
            if (v.size() >= 2) guess.insert(guess.end(), v.begin(), v.end());
        };
        bool firstRun = true, sure = true;
        while (!work.empty() || !guess.empty()) {
            if (work.empty()) { sure = false; work.push_back(guess.back()); guess.pop_back(); }
            uint32_t a = work.back(); work.pop_back();
            const size_t ev0 = ev.size(), gaps0 = gaps.size();
            std::vector<uint32_t> run; bool plain = firstRun; firstRun = false;
            for (;;) {
                const int64_t s = slot(a); if (s < 0) break;
                if (st[(size_t)s]) { if (st[(size_t)s] == 2 && !sure) { ev.resize(ev0); gaps.resize(gaps0); } break; }   // in the middle of an instruction: that was no table
                const uint8_t* p = im.ptr(a); if (!p) break;
                size_t n = std::min<size_t>(16, im.img.size() - a); uint64_t va = im.base + a;
                if (!cs_disasm_iter(cs.h, &p, &n, &va, in)) break;
                const uint32_t len = in->size, next = a + len; const unsigned id = in->id; const cs_x86& x = in->detail->x86;
                for (uint32_t k = 0; k < len && (size_t)s + k < st.size(); ++k) st[(size_t)s + k] = k ? 2 : 1;
                ++o.insns; run.push_back(a);
                Event e; e.at = a; e.end = next; e.fn = j.root; e.first = plain;
                const cs_x86_op* op = x.op_count ? &x.operands[0] : nullptr;
                auto codeSlot = [&](uint32_t& sl) {   // [rip+x] where x is in the code: an address written between the instructions
                    if (!op || op->type != X86_OP_MEM || op->mem.base != X86_REG_RIP || op->mem.index != X86_REG_INVALID) return false;
                    sl = im.vaToRva(im.base + next + op->mem.disp);
                    if (sl == 0xFFFFFFFFu || !im.valid(sl, 8) || !im.isExec(sl) || im.iat.count(sl)) return false;
                    const Spot v = spot(im.u64(sl)); return (sl >= next && sl - next <= 16) || v == Spot::Added || v == Spot::PastEnd;   // farther away it is a table the linker knows
                };
                const uint32_t from = run[run.size() > 12 ? run.size() - 12 : 0];
                if (id == X86_INS_INT3 || id == X86_INS_UD2 || id == X86_INS_HLT || (id == X86_INS_INT && op && op->imm == 0x29)) break;
                if (id == X86_INS_JMP) {
                    uint32_t sl = 0;
                    if (op->type == X86_OP_IMM) { e.to = (uint64_t)op->imm; const uint32_t t = im.vaToRva(e.to); if (t != 0xFFFFFFFFu && own(t)) { push(t); break; } }
                    else if (codeSlot(sl)) { e.to = im.u64(sl); e.inlineAddr = true; e.slot = sl; if (sl == next) e.end = next + 8; }
                    else if (op->type == X86_OP_REG && run.size() > 1) { e.to = dc::ConstTarget(cs.h, im, from, a); e.slot = loaded(run); e.inlineAddr = e.to != 0; if (!e.slot) e.to = 0; }
                    if (e.to && !sure && !e.inlineAddr && spot(e.to) == Spot::Outside) e.to = 0;
                    if (e.to) { e.k = Event::Jump; if (e.inlineAddr && op->type == X86_OP_REG) widen(run, e); ev.push_back(e); }
                    break;
                }
                if (id == X86_INS_RET || id == X86_INS_RETF || id == X86_INS_IRETQ) {
                    // (`push 5; ...; ret` comes up in bytes that are read wrongly: no address)
                    if (id == X86_INS_RET && run.size() > 1) if (loaded(run) && (e.to = dc::ConstTarget(cs.h, im, from, a))) { e.inlineAddr = true; e.slot = loaded(run); widen(run, e);
                        if (e.to < 0x80000000u && spot(e.to) == Spot::Outside) break;
                        ev.push_back(e); break; }
                    if (plain && a - j.root <= 12) { e.k = Event::Return; ev.push_back(e); }
                    break;
                }
                if (IsJcc(id)) {
                    if (op->type == X86_OP_IMM) { const uint32_t t = im.vaToRva((uint64_t)op->imm); if (t != 0xFFFFFFFFu && own(t)) push(t); else if (const Spot q = spot((uint64_t)op->imm); q == Spot::Added || q == Spot::PastEnd) { e.to = (uint64_t)op->imm; e.first = false; ev.push_back(e); } }
                    plain = false;
                } else if (id == X86_INS_CALL) {
                    uint32_t sl = 0;
                    if (op->type == X86_OP_IMM) { e.to = (uint64_t)op->imm; }
                    else if (codeSlot(sl)) { e.to = im.u64(sl); e.inlineAddr = true; }
                    else if (op->type == X86_OP_REG && run.size() > 1) { const uint64_t t = absCall(cs, run, op->reg); if (t) { e.to = t; e.inlineAddr = true; e.slot = run[run.size() - 2] + 2; } }
                    if (e.to) {
                        const Spot sp = spot(e.to); if (!sure && !e.inlineAddr && sp == Spot::Outside) break;
                        if (sp == Spot::Gap || sp == Spot::Filler) gaps.push_back(im.vaToRva(e.to));
                        if (sp != Spot::Start || e.inlineAddr) { e.k = Event::Call; ev.push_back(e); }
                    }
                    plain = false;
                    if (e.inlineAddr && im.u8(next) == 0xEB && im.u8(next + 1) == 8) { a = next + 10; continue; }   // call [rip+2]; jmp over the address
                } else {
                    for (int k = 0; k < x.op_count; ++k) {
                        const cs_x86_op& q = x.operands[k]; if (q.type != X86_OP_MEM) continue;
                        if (id == X86_INS_LEA && q.mem.base == X86_REG_RIP) { const uint32_t t = im.vaToRva(im.base + next + q.mem.disp); if (t != 0xFFFFFFFFu) table(t, t); }
                        else if (q.mem.scale == 4 && q.mem.index != X86_REG_INVALID && q.mem.base != X86_REG_INVALID && q.mem.disp > 0x1000 && q.mem.disp < 0x7FFFFFFF && im.valid((uint32_t)q.mem.disp, 8)) table((uint32_t)q.mem.disp, 0);
                    }
                    switch (id) { case X86_INS_MOV: case X86_INS_MOVABS: case X86_INS_PUSH: case X86_INS_POP: case X86_INS_XCHG: case X86_INS_NOP: case X86_INS_ENDBR64: case X86_INS_XOR: break; default: plain = false; }
                }
                a = next;
            }
        }
        if ((!ev.empty() || !gaps.empty()) && noise(cs, in, j, st, ev)) { o.noise.insert(j.root); return; }   // encrypted: nothing can be said about it
        for (uint32_t g : gaps) ++o.calls[g];
        judge(cs, j, ev, st, o);
        nops(j, st, o);
        if (im.u8(j.root) == 0x8B && im.u8(j.root + 1) == 0xFF) { if (!o.hot++) o.hotAt = j.root; }   // mov edi, edi
    }

private:
    // Are these bytes code at all? Encrypted functions decode to instructions no compiler writes.
    bool noise(const Cs& cs, cs_insn* in, const Job& j, const std::vector<uint8_t>& st, const std::vector<Event>& ev) const {
        // a hook's own address bytes and the cut instruction behind it decode to nonsense too and say nothing about the function: leave
        // them out, and start again behind them wherever the code makes most sense
        for (uint32_t shift = 0; shift < (ev.empty() ? 1u : 16u); ++shift) if (!noiseAt(cs, in, j, st, ev, shift)) return false;
        return true;
    }
    bool noiseAt(const Cs& cs, cs_insn* in, const Job& j, const std::vector<uint8_t>& st, const std::vector<Event>& ev, uint32_t shift) const {
        std::vector<Range> skip; for (auto& e : ev) if (skip.size() < 64) skip.push_back({ e.at, e.end + shift });
        uint32_t odd = 0, n = 0;
        for (auto& r : j.r) for (uint32_t a = r.b; a < r.e && im.valid(a) && n < 400;) {
            const uint32_t s = offsetOf(j, a); if (!j.unwind && !st[s]) { ++a; continue; }
            bool in16 = false; for (auto& k : skip) in16 |= a >= k.b && a < k.e;
            if (in16) { ++a; continue; }   // no known end: only what is reached
            const uint8_t* p = &im.img[a]; size_t left = std::min<size_t>(16, im.img.size() - a); uint64_t va = im.base + a; ++n;
            if (!cs_disasm_iter(cs.h, &p, &left, &va, in)) { ++odd; ++a; continue; }
            a += in->size;
            const cs_x86& x = in->detail->x86;
            switch (in->id) {
            case X86_INS_IN: case X86_INS_OUT: case X86_INS_INSB: case X86_INS_INSD: case X86_INS_OUTSB: case X86_INS_OUTSD: case X86_INS_RETF: case X86_INS_LOOP: case X86_INS_LOOPE: case X86_INS_LOOPNE:
            case X86_INS_JRCXZ: case X86_INS_JECXZ: case X86_INS_ENTER: case X86_INS_XLATB: case X86_INS_SAHF: case X86_INS_LAHF: case X86_INS_CMC: case X86_INS_STC: case X86_INS_CLC: case X86_INS_STD:
            case X86_INS_HLT: case X86_INS_CLI: case X86_INS_STI: case X86_INS_WAIT: case X86_INS_IRETD: case X86_INS_INT1: case X86_INS_LODSB: case X86_INS_LODSD:
            case X86_INS_SCASD: ++odd; break;
            case X86_INS_RET: if (x.op_count && x.operands[0].imm > 0x100) ++odd; break;
            case X86_INS_JMP: case X86_INS_CALL: if (x.operands[0].type == X86_OP_IMM && im.vaToRva((uint64_t)x.operands[0].imm) == 0xFFFFFFFFu && a - j.root > 16) ++odd; break;
            default: if ((x.prefix[1] == 0x26 || x.prefix[1] == 0x36 || x.prefix[1] == 0x64) && in->id != X86_INS_MOV) ++odd;   // es, ss, fs in front of anything else
            }
        }
        return odd >= 2 && odd * 16 >= n;
    }
    // every way out of the added code leads to one place
    bool oneWayBack(const Cs& cs, const dc::Detour& d, const std::function<bool(uint32_t)>& inside) const {
        for (auto& c : d.code) for (auto& x : Decode(cs, im, c.first, c.second)) if (x.to) { const uint32_t t = im.vaToRva(x.to); if (t != 0xFFFFFFFFu && inside(t) && t != d.back) return false; }
        return true;
    }
    bool alone(const dc::Detour& d) const {   // between filler, as code put into free space is
        uint32_t b = 0xFFFFFFFFu, e = 0; for (auto& c : d.code) { b = std::min(b, c.first); e = std::max(e, c.second); }
        auto free = [&](uint32_t a) { return (im.u8(a) == 0xCC && im.u8(a + 1) == 0xCC) || (!im.u8(a) && !im.u8(a + 1)); };   // nops only align
        return b > 4 && free(b - 2) && free(e);
    }
    // is the address written out just before (`mov rax, <address>`, `push <address>`)?
    uint32_t loaded(const std::vector<uint32_t>& run) const {   // 0: no; else where it stands
        for (size_t i = run.size() > 5 ? run.size() - 5 : 0; i < run.size(); ++i) { const uint8_t c = im.u8(run[i]); if ((c & 0xFE) == 0x48 && (im.u8(run[i] + 1) & 0xF8) == 0xB8) return run[i] + 2; if (c == 0x68) return run[i] + 1; }
        return 0;
    }
    uint64_t absCall(const Cs& cs, const std::vector<uint32_t>& run, unsigned reg) const {   // `mov rax, <address>; call rax`
        const uint32_t a = run[run.size() - 2]; const uint8_t r = im.u8(a), o = im.u8(a + 1);
        if ((r & 0xFE) != 0x48 || (o & 0xF8) != 0xB8 || run.back() - a != 10) return 0;
        static const x86_reg q[16] = { X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_RBX, X86_REG_RSP, X86_REG_RBP, X86_REG_RSI, X86_REG_RDI, X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11, X86_REG_R12, X86_REG_R13, X86_REG_R14, X86_REG_R15 };
        const uint64_t v = im.u64(a + 2); return q[(r & 1) * 8 + (o & 7)] == reg && v > 0xFFFF && v < 0x800000000000ull ? v : 0;
    }
    // an absolute jump in several instructions starts where its address is loaded
    void widen(const std::vector<uint32_t>& run, Event& e) const {
        for (size_t i = run.size() > 4 ? run.size() - 4 : 0; i < run.size(); ++i) {
            const uint8_t c = im.u8(run[i]), c1 = im.u8(run[i] + 1);
            if ((c == 0x50 && c1 >= 0x48 && c1 <= 0x49 && (im.u8(run[i] + 2) & 0xF8) == 0xB8) || ((c & 0xFE) == 0x48 && (c1 & 0xF8) == 0xB8) || c == 0x68) { e.at = run[i]; return; }
        }
    }

    // code of the function that nothing reaches any more, right behind a jump or return at its start
    uint32_t left(const Job& j, const std::vector<uint8_t>& st, uint32_t from) const {
        uint32_t base = 0, n = 0, run = 0;
        for (auto& r : j.r) {
            if (j.root >= r.b && j.root < r.e) for (uint32_t a = std::max(from, r.b); a < r.e; ++a) { if (st[base + a - r.b]) return 0; const uint8_t c = im.u8(a); if (c != 0xCC && c != 0x90 && c != 0) ++run; ++n; }
            base += r.e - r.b;
        }
        return run >= 4 && im.u8(from) != 0xCC ? n : 0;   // int3 right behind it: it ended there when it was compiled
    }

    void judge(const Cs& cs, const Job& j, std::vector<Event>& ev, const std::vector<uint8_t>& st, Out& o) const {
        auto inside = [&](uint32_t a) { for (auto& r : j.r) if (a >= r.b && a < r.e) return true; return false; };
        for (auto& e : ev) {
            auto plus = [&](int n, const std::string& w) { e.score += n; e.why.push_back(w); };
            const Spot sp = e.to ? spot(e.to) : Spot::Start; const uint32_t t = e.to ? im.vaToRva(e.to) : 0;
            const bool lost = (sp == Spot::Outside || sp == Spot::NotCode) && !e.inlineAddr;   // cannot work from a file: bytes read wrongly, or a file written from memory
            if (e.to && Strong(sp)) plus(lost && !(e.first && j.unwind && e.k == Event::Jump) ? 1 : 3, spotText(e.to, sp));
            // an address the loader adjusts is one the program was linked with
            if (e.inlineAddr) { if (!e.slot || !std::binary_search(m.relocs.begin(), m.relocs.end(), e.slot)) plus(3, "the full address is written into the code"); }
            if (e.first && e.k != Event::Call) {
                int ok = 0; const int gone = prologGone(j.root, &ok); const auto* pd = im.pdataAt(j.root); const bool part = pd && !im.u8((pd->unwind & ~3u) + 1) && im.u8((pd->unwind & ~3u) + 2);   // a part of a split function: its stack frame was made elsewhere
                uint32_t l = j.unwind && !part && sp != Spot::Inside ? left(j, st, e.end) : 0;   // a cold part that exceptions enter also begins like that
                if (l && l <= 16) { bool pad = true; for (auto& x : Decode(cs, im, e.end, e.end + l)) pad &= x.id == X86_INS_NOP; if (pad) l = 0; }
                // the unwind data gives the length of the part that sets up the stack frame; nothing leaves a function inside it
                const uint32_t pro = pd ? im.u8((pd->unwind & ~3u) + 1) : 0; const bool early = j.unwind && pd->begin == j.root && e.at - j.root < pro;
                if (early && !gone) plus(3, "the function is left before its stack frame is set up, which the unwind data says takes " + std::to_string(pro) + " bytes");
                if (gone) plus(3, "the unwind data describes " + std::to_string(gone) + " first instruction(s) that are no longer there");
                if (l) plus(2, std::to_string(l) + " bytes of the function are left behind it and nothing reaches them");
                if (e.k == Event::Jump && t == j.root - 5 && im.u8(t) == 0xE9) { plus(3, "the jump uses the free space in front of the function"); e.to = im.base + t + 5 + (int32_t)im.u32(t + 1); }
                if (e.k == Event::Return && !gone && !early) e.score = 0;      // a short function; what is behind it may be reached in a way not seen
                if (e.k == Event::Jump && !e.score) {
                    const bool tab = im.u8(j.root) == 0xE9 && ((j.root >= 5 && im.u8(j.root - 5) == 0xE9) || im.u8(j.root + 5) == 0xE9);
                    if (tab) { if (!o.table++) o.tableAt = j.root; } else if (!o.thunks++) o.thunkAt = j.root;
                }
            }
            if (e.k == Event::Jump && t != 0xFFFFFFFFu && im.isExec(t) && !im.pdataAt(t) && !im.exports.count(t) && ++walks < kMostWalks && dc::FindDetour(cs.h, im, t, inside, e.d)) {
                const uint32_t b = e.d.back;
                bool dead = b >= e.end && b - e.at <= 40 && oneWayBack(cs, e.d, inside); for (uint32_t a = e.end, s0 = 0; dead && a < b; ++a) { s0 = offsetOf(j, a); if (s0 == 0xFFFFFFFFu || (st[s0] == 1 && im.u8(a) != 0x90)) dead = false; }
                // cold code that a compiler moved away can look the same, but stands packed between other cold code and replaces nothing
                bool pad = im.u8(e.end) == 0xCC;                   // compilers put int3 behind a jump, and nops up to an aligned place
                if (b > e.end && b % 16 == 0) { pad = true; for (auto& x : Decode(cs, im, e.end, b)) pad &= x.id == X86_INS_NOP || x.id == X86_INS_INT3; }
                if (dead && !e.first) plus(Strong(sp) || (b > e.end && !pad) || (j.unwind && alone(e.d)) ? 3 : 1, "the code there jumps back to just behind it (rva " + Num(b) + ")" + (b > e.end ? "; the bytes in between are not used any more" : ""));
                else if (!dead) { if (Strong(sp)) e.why.push_back("the code there returns into the function at rva " + Num(b)); else e.d = dc::Detour(); }
            }
            if (e.k == Event::Call && !Strong(sp) && !e.inlineAddr) {
                if (sp == Spot::Filler) plus(1, "the target is filler between functions");
                else if (sp == Spot::Inside) plus(1, "the target is the middle of another function");
                else if (sp == Spot::Gap) {
                    dc::Detour d; if (++walks < kMostWalks && dc::FindCalledDetour(cs.h, im, t, d)) { plus(1, "the code called works on this function's registers and has no unwind data"); e.d = d; }
                    if (e.score && im.u8(e.end) == 0x90 && im.u8(e.end + 1) == 0x90) plus(1, "nops follow the call");
                }
            }
            if (e.score > 0) o.ev.push_back(e);
        }
    }
    uint32_t offsetOf(const Job& j, uint32_t a) const { uint32_t base = 0; for (auto& r : j.r) { if (a >= r.b && a < r.e) return base + a - r.b; base += r.e - r.b; } return 0xFFFFFFFFu; }

    bool afterCall(const Job& j, const std::vector<uint8_t>& st, uint32_t a) const {   // exception handling needs a place to return to
        for (uint32_t n = 2; n <= 7; ++n) { const uint32_t s = offsetOf(j, a - n); if (s != 0xFFFFFFFFu && st[s] == 1) return im.u8(a - n) == 0xE8 || im.u8(a - n) == 0xFF || im.u8(a - n + 1) == 0xFF; }
        return false;
    }
    void nops(const Job& j, const std::vector<uint8_t>& st, Out& o) const {
        uint32_t base = 0;
        for (auto& r : j.r) {
            for (uint32_t a = r.b; a < r.e;) {
                if (st[base + a - r.b] != 1 || im.u8(a) != 0x90) { ++a; continue; }
                uint32_t e = a; while (e < r.e && st[base + e - r.b] == 1 && im.u8(e) == 0x90) ++e;
                const uint32_t n = e - a;
                if (n >= 2) {
                    bool hooked = false; for (size_t k = o.ev.size(); k-- && o.ev[k].fn == j.root;) if (a >= o.ev[k].at && a <= o.ev[k].end + 16) hooked = true;
                    if (hooked) {}
                    else if (e % 8 == 0 || e >= r.e || im.u8(e) == 0xCC || im.u8(e) == 0xC3 || (n <= 3 && afterCall(j, st, a))) {
                        if (!o.pad++) o.padAt = a;
                        if (n >= 5 && n <= 16 && e < r.e && im.u8(e) != 0xCC && im.u8(e) != 0xC3 && e % 8 == 0) {
                            Event v; v.k = Event::Nops; v.at = a; v.end = e; v.fn = j.root; v.score = 1; v.aligned = true;
                            v.why.push_back(std::to_string(n) + " one-byte nops that the program runs through; they may only align what follows"); o.ev.push_back(v);
                        }
                    }
                    else {
                        Event v; v.k = Event::Nops; v.at = a; v.end = e; v.fn = j.root; v.score = n > 16 ? 1 : n >= 5 ? 3 : n == 4 ? 2 : 1;
                        v.why.push_back(std::to_string(n) + " one-byte nops that the program runs through, and what follows is not aligned");
                        if (a == j.root) if (int g = prologGone(j.root)) { v.score = 3; v.why.push_back("the unwind data describes " + std::to_string(g) + " first instruction(s) that are no longer there"); }
                        o.ev.push_back(v);
                    }
                }
                a = e;
            }
            base += r.e - r.b;
        }
    }
};

void Merge(Out& a, Out& b) {
    a.ev.insert(a.ev.end(), b.ev.begin(), b.ev.end()); for (auto& c : b.calls) a.calls[c.first] += c.second;
    a.noise.insert(b.noise.begin(), b.noise.end());
    a.insns += b.insns; a.fns += b.fns;
    auto add = [](uint32_t& n, uint32_t& at, uint32_t n2, uint32_t at2) { if (!n || (n2 && at2 < at)) at = at2; n += n2; };
    add(a.thunks, a.thunkAt, b.thunks, b.thunkAt); add(a.table, a.tableAt, b.table, b.tableAt); add(a.pad, a.padAt, b.pad, b.padAt); add(a.hot, a.hotAt, b.hot, b.hotAt);
}

Conf Level(int s) { return s >= 3 ? Conf::High : s == 2 ? Conf::Medium : Conf::Low; }

} // namespace

// A section that a tool put behind everything the linker lays out.
void MarkAdded(Mod& m) {
    size_t last = 0; bool have = false;
    for (size_t i = 0; i < m.im.secs.size(); ++i) { auto& s = m.im.secs[i]; if (s.name == ".reloc" || (m.dir[5][1] && m.dir[5][0] >= s.va && m.dir[5][0] < s.va + std::max(s.vsize, 1u))) { last = i; have = true; } }
    for (size_t i = last + 1; have && i < m.im.secs.size(); ++i) if (m.im.secs[i].exec()) { m.sec[i].added = true; m.sec[i].why = "it holds code and stands behind the relocation section, which the linker writes last"; }
}

bool Find(const Mod& m0, const NameFn& name, const FindOptions& opt, Report& r, std::string& err) {
    Mod copy; const Mod* mp = &m0;
    { bool any = false; for (auto& s : m0.sec) any |= s.added; if (!any) { copy = m0; MarkAdded(copy); mp = &copy; } }
    const Mod& m = *mp; const Image& im = m.im;
    r.mode = "find"; r.file = im.path; r.base = im.base; r.notes = m.notes;
    if (m.hybrid) { err = im.path + ": this x64 file also holds ARM64 code; looking for patches without the original is not supported for it"; return false; }
    { Cs t; if (!t.h) { err = "the disassembler could not be started"; return false; } }

    Finder f(m); Out all;
    std::map<uint32_t, Job> jobs;
    for (auto& p : im.pdata) { auto& j = jobs[p.root]; j.root = p.root; j.unwind = true; j.r.push_back({ p.begin, p.end }); }
    for (auto it = jobs.begin(); it != jobs.end();) { auto& v = it->second.r; if (std::none_of(v.begin(), v.end(), [&](const Range& x) { return x.b == it->first; }) || !im.isExec(it->first)) it = jobs.erase(it); else ++it; }
    uint32_t many = 0; for (auto& j : jobs) if (j.second.r.size() > 512) { ++many; auto& v = j.second.r; for (size_t i = 512; i < v.size(); ++i) if (v[i].b == j.first) std::swap(v[i], v[0]); v.resize(512); }
    std::set<uint32_t> soft; for (auto& s : m.starts) if (!im.pdataAt(s.first)) soft.insert(s.first);
    // code without unwind data: up to the next start or to padding
    auto softJob = [&](uint32_t a) {
        uint32_t e = std::min<uint64_t>(im.nextPdataBegin(a), im.img.size()); if (auto s = im.sectionOf(a)) e = std::min(e, s->va + std::max(s->vsize, s->rawsize));
        auto n = soft.upper_bound(a); if (n != soft.end()) e = std::min(e, *n);
        e = std::min(e, a + 0x10000);
        for (uint32_t k = a; k + 1 < e; ++k) if (im.u8(k) == 0xCC && im.u8(k + 1) == 0xCC) { e = k; break; }
        return Job{ a, false, { { a, e } } };
    };
    auto runAll = [&](const std::vector<Job>& v) {
        std::atomic<size_t> next{ 0 }; std::mutex mu;
        auto work = [&] {
            Cs cs; cs_insn* in = cs.h ? cs_malloc(cs.h) : nullptr; if (!in) return; Out o;
            for (size_t i; (i = next.fetch_add(64)) < v.size();) for (size_t k = i; k < std::min(v.size(), i + 64); ++k) if (v[k].r[0].e > v[k].r[0].b) f.scan(cs, in, v[k], o);
            cs_free(in, 1); std::lock_guard<std::mutex> g(mu); Merge(all, o);
        };
        const int n = (int)std::min<size_t>(opt.jobs > 0 ? opt.jobs : std::min(8u, std::max(1u, std::thread::hardware_concurrency())), v.size() / 256 + 1);
        std::vector<std::thread> t; for (int i = 1; i < n; ++i) t.emplace_back(work);
        work(); for (auto& x : t) x.join();
    };
    { std::vector<Job> v; for (auto& j : jobs) v.push_back(j.second); runAll(v); }
    std::set<uint32_t> done;
    for (int round = 0; round < 6; ++round) {
        for (auto& c : all.calls) if (!im.pdataAt(c.first) && im.isExec(c.first)) soft.insert(c.first);
        std::vector<Job> v; for (uint32_t a : soft) if (done.insert(a).second) v.push_back(softJob(a));
        if (v.empty()) break;
        runAll(v);
    }
    if (f.walks >= Finder::kMostWalks) r.notes.push_back("this file has too many jumps out of its functions: not every one was followed");
    if (many) r.notes.push_back(std::to_string(many) + " function(s) have more than 512 parts; the rest of them was not looked at");
    r.functions = all.fns; r.insns = all.insns;
    for (auto& s : im.secs) if (s.exec()) r.codeBytes += s.vsize;

    if (all.noise.size() >= 4) {   // a file with encrypted functions: a short one next to them is not judged either
        auto near = [&](uint32_t f) { auto it = all.noise.lower_bound(f > 0x1000 ? f - 0x1000 : 0); return it != all.noise.end() && *it < f + 0x1000; };
        all.ev.erase(std::remove_if(all.ev.begin(), all.ev.end(), [&](const Event& e) { if (!near(e.fn) && !(e.to && !e.inlineAddr && f.spot(e.to) == Spot::Outside)) return false; all.noise.insert(e.fn); return true; }), all.ev.end());
    }
    uint32_t alignedRuns = 0; for (auto& e : all.ev) alignedRuns += e.aligned;
    if (alignedRuns > 40) all.ev.erase(std::remove_if(all.ev.begin(), all.ev.end(), [](const Event& e) { return e.aligned; }), all.ev.end());   // the way this compiler aligns
    uint32_t shortRuns = 0; for (auto& e : all.ev) shortRuns += e.k == Event::Nops && e.end - e.at <= 4;
    if (shortRuns >= 20) {
        for (auto& e : all.ev) if (e.k == Event::Nops || (e.k == Event::Call && e.score == 2)) e.score = 1;
        r.notes.push_back("the compiler of this file leaves nops between instructions (" + std::to_string(shortRuns) + " short runs, as Go does): nops are only weak signs in it");
    }
    // a helper with its own way of passing registers has more than one caller
    all.ev.erase(std::remove_if(all.ev.begin(), all.ev.end(), [&](const Event& e) { return e.k == Event::Call && e.score == 1 && e.to && all.calls[im.vaToRva(e.to)] > 1; }), all.ev.end());
    if (!all.noise.empty()) r.notes.push_back(std::to_string(all.noise.size()) + " function(s) hold no x64 code in the file (encrypted, or data); they were not judged. First: rva " + Num(*all.noise.begin()));

    // one entry for what is one patch; a redirect takes in the nops and the signs inside it
    std::sort(all.ev.begin(), all.ev.end(), [](const Event& a, const Event& b) { return a.at != b.at ? a.at < b.at : a.score > b.score; });
    std::map<uint32_t, std::pair<uint32_t, std::vector<uint32_t>>> caves;   // added code: begin -> end, who leads there
    Cs cs; uint32_t covered = 0;
    auto inCave = [&](uint32_t a) { auto c = caves.upper_bound(a); return c != caves.begin() && a < std::prev(c)->second.first; };
    for (auto& e : all.ev) for (auto& c : e.d.code) { if (Level(e.score) == Conf::Low || f.spot(im.base + c.first) == Spot::Added) break; if (m.starts.count(c.first)) continue; auto& x = caves[c.first]; x.first = std::max(x.first, c.second); if (std::find(x.second.begin(), x.second.end(), e.at) == x.second.end()) x.second.push_back(e.at); }
    for (auto& e : all.ev) {
        if (e.at < covered || inCave(e.at)) continue;
        if (r.patches.size() >= 20000) { r.notes.push_back("more than 20000 places: the rest is not listed"); break; }
        Patch p; if (e.k == Event::Return) e.at = e.fn;
        p.rva = e.at; p.conf = Level(e.score); p.evidence = e.why; p.fn = e.fn; p.fnName = Place(m, name, e.fn);
        if (auto s = im.sectionOf(e.at)) p.section = s->name;
        uint32_t end = e.end; while (e.k != Event::Nops && im.u8(end) == 0x90 && end < e.end + 16) ++end;
        if (e.d.back > end && e.d.back - e.at <= 40 && !e.d.call) end = std::max(end, Filler(im, end, e.d.back) ? e.d.back : end);
        p.size = end - e.at; p.newB = BytesAt(im, e.at, p.size); p.newAsm = Join(Decode(cs, im, e.at, end));
        if (e.to) { p.target = e.to; const uint32_t t = im.vaToRva(e.to); p.targetText = t == 0xFFFFFFFFu ? Num(e.to) + " (outside the program)" : Place(m, name, t); }
        switch (e.k) {
        case Event::Nops: p.kind = "skip"; p.text = "instructions replaced by nops: " + std::to_string(p.size) + " bytes are skipped"; break;
        case Event::Return: p.kind = "return"; p.text = "the function returns at once"; break;
        case Event::Call: p.kind = "call-redirect"; p.text = "call leads to " + p.targetText; break;
        case Event::Jump: p.kind = "redirect"; p.back = e.d.back;
            p.text = e.first ? "the whole function is redirected to " + p.targetText : "redirected to " + p.targetText + (p.back ? ", then goes on at rva " + Num(p.back) : ""); break;
        }
        covered = end; r.patches.push_back(p);
    }
    for (auto& c : caves) {
        Patch p; p.rva = c.first; p.size = c.second.first - c.first; p.kind = "added-code"; p.from = c.second.second; p.conf = Conf::High;
        p.section = im.sectionOf(c.first) ? im.sectionOf(c.first)->name : ""; p.newB = BytesAt(im, p.rva, p.size); p.newAsm = Join(Decode(cs, im, p.rva, p.rva + p.size));
        p.text = std::to_string(p.size) + " bytes of added code"; p.evidence.push_back("a patched place leads here");
        r.patches.push_back(p);
    }

    for (size_t i = 0; i < im.secs.size(); ++i) if (Patch p; m.sec[i].added && AddedCode(cs, m, i, p)) { p.conf = Conf::High; p.evidence.push_back(m.sec[i].why); r.patches.push_back(p); }

    // bytes behind the end of a code section, which the linker leaves zero
    for (size_t i = 0; i < im.secs.size(); ++i) {
        auto& s = im.secs[i]; if (!s.exec() || m.sec[i].added || !s.vsize) continue;
        uint32_t b = s.va + s.vsize, e = m.sec[i].fileEnd; while (b < e && Filler(im, b, b + 1)) ++b; while (e > b && Filler(im, e - 1, e)) --e;
        if (b >= e || inCave(b)) continue;
        Patch p; p.rva = b; p.size = e - b; p.kind = "added-code"; p.section = s.name; p.newB = BytesAt(im, b, std::min(p.size, 4096u)); p.newAsm = Join(Decode(cs, im, b, std::min(e, b + 4096)));
        p.conf = Conf::Medium; p.text = std::to_string(p.size) + " bytes behind the end of " + s.name; p.evidence.push_back("the header says the section ends at rva " + Num(s.va + s.vsize));
        for (auto& q : r.patches) if (q.target && im.vaToRva(q.target) >= b && im.vaToRva(q.target) < e && q.rva != b) { p.from.push_back(q.rva); p.conf = Conf::High; }
        r.patches.push_back(p);
    }

    // addresses the loader adjusts: each was inside the program when it was linked
    uint32_t outN = 0, far = 0;
    auto outside = [&](uint64_t v) { return v < im.base || v > im.base + im.sizeOfImage; };
    for (uint32_t q : m.relocs) far += outside(im.u64(q));
    if (far > 32) r.notes.push_back(std::to_string(far) + " places in the relocation table hold no address of the program: encrypted data, or a file written from memory; they are not listed");
    for (uint32_t q : m.relocs) {
        const uint64_t v = im.u64(q); const Spot s = f.spot(v); const bool out = outside(v); if (out && far > 32) continue;
        if (!out && s != Spot::Added && s != Spot::PastEnd) continue;
        const dc::Section* own = im.sectionOf(q); if (!own || m.sec[own - im.secs.data()].added) continue;
        if (++outN > 200) continue;
        Patch p; p.rva = q; p.size = 8; p.kind = own->exec() ? "code" : "pointer"; p.section = own->name; p.newB = BytesAt(im, q, 8); p.target = v; p.conf = !out ? Conf::High : own->exec() && !im.pdataAt(q) ? Conf::Low : Conf::Medium;
        p.targetText = out ? Num(v) : Place(m, name, im.vaToRva(v)); p.fn = own->exec() ? Owner(m, q) : 0; if (p.fn) p.fnName = Place(m, name, p.fn);
        p.text = out ? "bytes changed where the relocation table says an address of the program stands" : "pointer leads to " + p.targetText; p.evidence.push_back(out ? "the value " + Num(v) + " is outside the program" : f.spotText(v, s));
        bool dup = false; for (auto& x : r.patches) if (q < x.rva + x.size && x.rva < q + 8) { x.evidence.push_back("a relocation still points into these bytes"); dup = true; }
        if (!dup) r.patches.push_back(p);
    }
    if (outN > 200) r.notes.push_back(std::to_string(outN - 200) + " more changed addresses are not listed");

    // the file around the code
    for (size_t i = 0; i < im.secs.size(); ++i) if (m.sec[i].added) r.changes.push_back({ "section", "section " + im.secs[i].name + " (" + Num(m.sec[i].mapped) + " bytes) was added: " + m.sec[i].why, Conf::High, im.secs[i].va });
    if (m.entry) { const Spot s = f.spot(im.base + m.entry); if (Strong(s)) r.changes.push_back({ "entry", "the program starts at rva " + Num(m.entry) + ": " + f.spotText(im.base + m.entry, s), Conf::High, m.entry }); }
    auto behind = [&](uint32_t a) {   // in a section behind .reloc, code or not
        size_t rel = im.secs.size(); for (size_t i = 0; i < im.secs.size(); ++i) if (im.secs[i].name == ".reloc") rel = i;
        for (size_t i = rel + 1; i < im.secs.size(); ++i) if (a >= im.secs[i].va && a - im.secs[i].va < std::max(im.secs[i].vsize, im.secs[i].rawsize)) return &im.secs[i];
        return (const dc::Section*)nullptr;
    };
    if (m.dir[1][0]) if (auto s = behind(m.dir[1][0])) {
        r.changes.push_back({ "import", "the import table was moved to " + s->name + ", behind the relocation section", Conf::High, m.dir[1][0] });
        for (auto& d : m.dlls) if (!d.delay && behind(d.iat)) r.changes.push_back({ "import", "import of " + d.name + " (" + std::to_string(d.count) + " function(s)) was added", Conf::High, d.desc });
    }
    for (auto& e : im.exports) { const Spot s = f.spot(im.base + e.first); if (s == Spot::Added || s == Spot::PastEnd) r.changes.push_back({ "export", "export " + e.second + " leads into added code", Conf::High, e.first }); }

    for (auto& p : r.patches) if (p.section.size() && p.from.empty() && p.kind == "added-code") for (auto& q : r.patches) if (q.target && im.vaToRva(q.target) >= p.rva && im.vaToRva(q.target) < p.rva + p.size && im.vaToRva(q.target) != 0xFFFFFFFFu) p.from.push_back(q.rva);
    std::sort(r.patches.begin(), r.patches.end(), [](const Patch& a, const Patch& b) { return a.rva < b.rva; });
    auto harm = [&](const char* k, const char* t, uint32_t n, uint32_t at) { if (n) r.harmless.push_back({ k, t, n, at }); };
    harm("tail-jump", "functions that are only a jump (compiler tail jumps and import stubs)", all.thunks, all.thunkAt);
    harm("link-table", "entries of an incremental-link jump table", all.table, all.tableAt);
    harm("alignment", "runs of nops the compiler uses (alignment, a place to return to)", all.pad, all.padAt);
    harm("hot-patch-space", "functions with unused Windows hot-patch space (mov edi, edi)", all.hot, all.hotAt);
    harm("loader-site", "calls and jumps with padding for Windows' own security rewriting (control flow guard, retpoline)", (uint32_t)m.loaderSites.size(), m.loaderSites.empty() ? 0 : *m.loaderSites.begin());
    if (m.sig == Mod::Matches) {
        for (auto& p : r.patches) p.conf = p.conf == Conf::High ? Conf::Medium : Conf::Low;
        for (auto& c : r.changes) c.conf = c.conf == Conf::High ? Conf::Medium : Conf::Low;
        if (!r.patches.empty() || !r.changes.empty()) r.notes.push_back("the file is unchanged since it was signed, so what is listed was there before that; the confidence was lowered for it");
        else r.notes.push_back("the file is unchanged since it was signed (the signature's digest matches; the certificate was not checked)");
    } else if (m.sig == Mod::Differs) r.notes.push_back("the file was changed after it was signed: its contents do not match the signature");
    if (m.checksum && m.checksum != m.checksumReal) r.notes.push_back("the checksum in the header is not the file's: it was changed after linking, or the tool that wrote it does not keep the checksum");
    r.notes.push_back("without the original, a changed number, a changed condition or a cleanly rewritten instruction cannot be seen; compare with --against <original file>");
    return true;
}

} // namespace patchfind
