#pragma once
// strdec/Emu.h -- runs one piece of the program under Unicorn and reports the text it wrote. Nothing of the real program
// runs: memory is the file's image plus invented arenas, imports are answered by a short list of stand-ins (allocate,
// copy, length, fill; anything else returns a fresh block), and system calls end the run.
//
// What nobody set (registers, memory) gets a value that depends on `seed`. A text that is the same under two seeds does not
// depend on invented input; the caller keeps only those.
#include "Interp.h"
#include <functional>
#include <map>
#include <memory>
#include <unordered_map>
#include <unordered_set>

namespace strdec {

using SymFn = std::function<void*(const char*)>;        // a symbol of libunicorn, or null

struct Uc {                                             // the part of Unicorn 2's C API used here
    typedef void* E;
    int (*open)(int, int, E*) = nullptr; int (*close)(E) = nullptr;
    int (*mem_map)(E, uint64_t, size_t, uint32_t) = nullptr; int (*mem_write)(E, uint64_t, const void*, uint64_t) = nullptr; int (*mem_read)(E, uint64_t, void*, uint64_t) = nullptr;
    int (*reg_write)(E, int, const void*) = nullptr; int (*reg_read)(E, int, void*) = nullptr;
    int (*hook_add)(E, size_t*, int, void*, void*, uint64_t, uint64_t, ...) = nullptr;
    int (*emu_start)(E, uint64_t, uint64_t, uint64_t, size_t) = nullptr; int (*emu_stop)(E) = nullptr;
    bool load(const SymFn& s) {
        if (!s) return false;
        auto g = [&](auto& f, const char* n) { f = reinterpret_cast<std::decay_t<decltype(f)>>(s(n)); return f != nullptr; };
        return g(open, "uc_open") && g(close, "uc_close") && g(mem_map, "uc_mem_map") && g(mem_write, "uc_mem_write") && g(mem_read, "uc_mem_read") && g(reg_write, "uc_reg_write")
            && g(reg_read, "uc_reg_read") && g(hook_add, "uc_hook_add") && g(emu_start, "uc_emu_start") && g(emu_stop, "uc_emu_stop");
    }
};

enum class End { Ret, Budget, Fault, BadInsn, System, TooMuch };

struct Found { Run run; uint64_t va = 0; uint32_t first = 0, last = 0; bool inLoop = false, inCallee = false; std::vector<bool> byLoop; };   // byLoop: per character, when inLoop
struct Job {
    uint32_t start = 0; int seed = 0; uint64_t budget = 200000;
    const CallState* call = nullptr;                            // start values from a call site; null = nothing known
    const std::vector<Range>* loops = nullptr;                  // decode loops of the function that is run
    const std::unordered_map<uint32_t, uint32_t>* force = nullptr; uint32_t forceEnd = 0;   // branch -> the way to go, until forceEnd is reached
    bool skipLongCalls = false;
};
struct Outcome { End end = End::Ret; std::vector<Found> found; std::unordered_set<uint32_t> loopsSeen; uint64_t steps = 0; size_t copies = 0; };

class Emu {
public:
    Emu(const Program& p, const Uc& u, size_t minLen) : P(p), U(u), minLen_(minLen) {
        read_.assign(P.img.size() / 64 + 1, 0);
        for (auto& [slot, name] : P.imports) { int k = (int)names_.size(); names_.push_back(name); slotStub_[slot] = kStub + 16 + (uint64_t)k * 16; if (names_.size() > 200000) break; }
    }
    ~Emu() { drop(); }
    Emu(const Emu&) = delete; Emu& operator=(const Emu&) = delete;

    bool run(const Job& j, Outcome& o) {
        o = Outcome{}; if (arenas_ > 128) drop();
        if (!uc_ && !open()) return false;
        job_ = &j; out_ = &o; steps_ = 0; heap_ = kHeap + (uint64_t)j.seed * 0x40; frames_.clear(); paint_.clear(); lastPage_ = ~0ull; lastPaint_ = nullptr; forcing_ = j.force != nullptr; scans_ = 0; fresh_ = false; pc_ = 0; stop_ = false;
        if (seed_ != j.seed) { seed_ = j.seed; for (auto& [g, d] : gran_) if (!P.inImage(g)) fillGranule(g); }
        uint64_t reg[16]; for (int i = 0; i < 16; ++i) reg[i] = symBase(0x4000u + i);
        if (j.call) for (int i = 0; i < 16; ++i) reg[i] = concrete(j.call->r[i]);
        uint64_t sp = (j.call ? concrete(j.call->r[4]) : symBase(kStackSym) + kEntryOff + 8) - 8;
        if (sp < kStackLo + 0x1000 || sp > kStackHi - 0x1000) return false;
        if (j.call) { auto& m = j.call->mem; std::vector<uint8_t> b;
            for (size_t i = 0; i < m.size();) { size_t k = i; b.clear(); while (k < m.size() && m[k].first.sym == m[i].first.sym && m[k].first.off == m[i].first.off + (k - i) && b.size() < 65536) b.push_back(m[k++].second); poke(symBase(m[i].first.sym) + m[i].first.off, b.data(), b.size()); i = k; } }
        uint64_t magic = kStub; poke(sp, &magic, 8); reg[4] = sp; entrySp_ = sp;
        for (int i = 0; i < 16; ++i) U.reg_write(uc_, kGpr[i], &reg[i]);
        uint64_t z[2] = { 0, 0 }; for (int i = 0; i < 16; ++i) U.reg_write(uc_, 122 + i, z);
        uint64_t fl = 2; U.reg_write(uc_, 25, &fl);   // EFLAGS: direction flag clear
        end_ = End::Ret; armed_ = true;
        int e = U.emu_start(uc_, P.base + j.start, ~0ull, 0, 0); armed_ = false;
        if (e && end_ == End::Ret && !stop_) end_ = e == 10 ? End::BadInsn : End::Fault;      // 10 = UC_ERR_INSN_INVALID
        scan(true); dropCopies(); o.end = end_; o.steps = steps_; restore(); return true;
    }

private:
    static constexpr uint64_t kStackLo = 0x7E0000000000ull, kStackHi = kStackLo + 0x400000, kSym = 0x5A0000000000ull, kHeap = 0x5C0000000000ull, kStub = 0x5D0000000000ull, kTeb = 0x5E0000000000ull, kG = 0x10000;
    static inline const int kGpr[16] = { 35, 38, 40, 37, 44, 36, 43, 39, 106, 107, 108, 109, 110, 111, 112, 113 };
    const Program& P; const Uc& U; size_t minLen_; Uc::E uc_ = nullptr;
    std::vector<std::string> names_; std::map<uint32_t, uint64_t> slotStub_;
    std::unordered_map<uint64_t, bool> gran_; size_t arenas_ = 0; int seed_ = 0;     // granule -> written to
    const Job* job_ = nullptr; Outcome* out_ = nullptr; uint64_t steps_ = 0, heap_ = 0, entrySp_ = 0; End end_ = End::Ret; bool forcing_ = false, armed_ = false, fresh_ = false, stop_ = false; int scans_ = 0; uint32_t pc_ = 0;
    struct Frame { uint64_t ret, sp, since; uint64_t keep[8]; };
    std::vector<Frame> frames_;
    struct Page { uint32_t pc[256]; uint64_t mask[4]; };
    std::map<uint64_t, std::unique_ptr<Page>> paint_; uint64_t lastPage_ = ~0ull; Page* lastPaint_ = nullptr;
    std::vector<uint64_t> read_; std::vector<uint32_t> readWords_;      // image bytes this run has read
    static constexpr uint32_t kDeep = 0x80000000u;             // painted by a called function

    static uint64_t mix(uint64_t x) { x ^= x >> 31; x *= 0x9E3779B97F4A7C15ull; x ^= x >> 29; return x; }
    uint64_t symBase(uint32_t s) const { return s == kStackSym ? kStackLo + 0x300000 - 0x100000000ull : kSym + (uint64_t)(s % 0xFFFF) * 0x100000 + 0x80000 + (uint64_t)seed_ * 0x4340; }
    uint64_t concrete(const Val& v) const { if (v.sym) return symBase(v.sym) + v.v; uint64_t r = v.v; for (int i = 0; i < 8; ++i) if (!(v.known >> i & 1)) r = (r & ~(0xFFull << (i * 8))) | (uint64_t)(seed_ ? 0x61 : 0) << (i * 8); return r; }

    bool open() {
        if (U.open(4, 8, &uc_)) { uc_ = nullptr; return false; }
        gran_.clear(); arenas_ = 0; size_t h;
        U.hook_add(uc_, &h, 4, (void*)&onCode, this, 1, 0); U.hook_add(uc_, &h, 112, (void*)&onUnmapped, this, 1, 0); U.hook_add(uc_, &h, 2048, (void*)&onWrite, this, 1, 0);
        U.hook_add(uc_, &h, 1024, (void*)&onRead, this, 1, 0);
        U.hook_add(uc_, &h, 1, (void*)&onIntr, this, 1, 0);
        U.hook_add(uc_, &h, 2, (void*)&onSyscall, this, 1, 0, 699);   // UC_HOOK_INSN, syscall
        uint64_t gs = kTeb; U.reg_write(uc_, 251, &gs); return true;
    }
    void drop() { if (uc_) U.close(uc_); uc_ = nullptr; gran_.clear(); arenas_ = 0; }

    bool ours(uint64_t a) const { return P.inImage(a) || (a >= kStackLo && a < kStackHi) || (a >= kSym && a < kHeap + 0x10000000) || (a >= kStub && a < kStub + 0x400000) || (a >= kTeb && a < kTeb + 0x10000); }
    void fillGranule(uint64_t g) {
        static thread_local std::vector<uint8_t> b; b.assign(kG, 0);
        if (P.inImage(g)) { uint64_t r = g - P.base; memcpy(b.data(), &P.img[r], std::min<uint64_t>(kG, P.img.size() - r)); for (auto it = slotStub_.lower_bound((uint32_t)(r > 7 ? r - 7 : 0)); it != slotStub_.end() && it->first < r + kG; ++it) for (int k = 0; k < 8; ++k) { uint64_t at = it->first + k; if (at >= r && at < r + kG) b[at - r] = (uint8_t)(it->second >> (k * 8)); } }
        else if (g >= kStub && g < kStub + 0x400000) memset(b.data(), 0xC3, kG);
        else if (g < kStub && seed_) memset(b.data(), 0xC9, kG);
        U.mem_write(uc_, g, b.data(), kG); gran_[g] = false;
    }
    bool touch(uint64_t a) {
        uint64_t g = a & ~(kG - 1); if (gran_.count(g)) return true;
        if (!ours(a) || arenas_ > 1024) return false;
        if (P.inImage(g)) {   // in pieces of 1 MB: Unicorn gets slow with many small regions
            uint64_t lo = P.base + ((g - P.base) & ~0xFFFFFull), n = std::min<uint64_t>(0x100000, P.base + P.img.size() - lo);
            if (U.mem_map(uc_, lo, n, 7)) return false;
            for (uint64_t q = lo; q < lo + n; q += kG) fillGranule(q);
            return true;
        }
        if (U.mem_map(uc_, g, kG, 7)) return false;
        ++arenas_; fillGranule(g); return true;
    }
    void poke(uint64_t a, const void* p, size_t n) {
        for (uint64_t g = a & ~(kG - 1); g < a + n; g += kG) { if (!touch(g)) return; gran_[g] = true; }
        U.mem_write(uc_, a, p, n);
    }
    bool peek(uint64_t a, void* p, size_t n) { for (uint64_t g = a & ~(kG - 1); g < a + n; g += kG) if (!touch(g)) return false; return U.mem_read(uc_, a, p, n) == 0; }
    void restore() { for (auto& [g, d] : gran_) if (d) fillGranule(g); }
    uint64_t reg(int i) { uint64_t v = 0; U.reg_read(uc_, kGpr[i], &v); return v; }
    void setReg(int i, uint64_t v) { U.reg_write(uc_, kGpr[i], &v); }
    void jump(uint64_t a) { U.reg_write(uc_, 41, &a); }
    void stop(End e) { end_ = e; stop_ = true; U.emu_stop(uc_); }

    static void onCode(Uc::E, uint64_t a, uint32_t size, void* p) { ((Emu*)p)->code(a, size); }
    static void onWrite(Uc::E, int, uint64_t a, int n, int64_t, void* p) { ((Emu*)p)->wrote(a, n); }
    static void onRead(Uc::E, int, uint64_t a, int n, int64_t, void* p) { auto* e = (Emu*)p; if (a - e->P.base < e->P.img.size()) e->noteRead(a - e->P.base, n); }
    static bool onUnmapped(Uc::E, int, uint64_t a, int n, int64_t, void* p) { auto* e = (Emu*)p; return e->touch(a) && e->touch(a + std::max(n, 1) - 1); }
    static void onIntr(Uc::E, uint32_t, void* p) { ((Emu*)p)->stop(End::System); }
    static void onSyscall(Uc::E, void* p) { ((Emu*)p)->stop(End::System); }

    void code(uint64_t a, uint32_t size) {
        if (stop_) return;
        if (++steps_ > job_->budget) return stop(End::Budget);
        if (!frames_.empty() && a == frames_.back().ret) frames_.pop_back();
        if (a >= kStub && a < kStub + 0x400000) return a == kStub ? stop(End::Ret) : import((size_t)((a - kStub) / 16 - 1));
        if (!P.inImage(a)) return stop(End::Fault);
        uint32_t r = (uint32_t)(a - P.base);
        if (frames_.empty()) {
            pc_ = r;
            if (job_->loops) for (auto& l : *job_->loops) if (r == l.b) out_->loopsSeen.insert(r);
            if (forcing_) { if (r == job_->forceEnd) forcing_ = false; else { auto it = job_->force->find(r); if (it != job_->force->end()) return jump(P.base + it->second); } }
        } else if (job_->skipLongCalls && steps_ - frames_[0].since > 40000) {          // a big callee: leave it unfinished
            Frame f = frames_[0]; frames_.clear(); static const int k[8] = { 3, 5, 6, 7, 12, 13, 14, 15 };
            for (int i = 0; i < 8; ++i) setReg(k[i], f.keep[i]); setReg(4, f.sp); setReg(0, block(0)); return jump(f.ret);
        }
        const uint8_t* b = &P.img[r]; uint32_t i = 0;
        if (size == 2 && P.has(r, 2) && b[0] == 0x0F && b[1] == 0xA2) { for (int q : { 0, 1, 2, 3 }) setReg(q, 0); return jump(a + 2); }   // cpuid: no features, and no processor name as text
        while (i < size && i < 4 && (b[i] & 0xF0) == 0x40) ++i;
        if (r + size > P.img.size() || i + 1 >= size) return;
        if (b[i] == 0xE8 || (b[i] == 0xFF && (b[i + 1] >> 3 & 7) == 2)) {
            if (frames_.size() >= 64) return stop(End::TooMuch);
            Frame f{}; f.ret = a + size; f.sp = reg(4); f.since = steps_;
            if (frames_.empty()) { static const int k[8] = { 3, 5, 6, 7, 12, 13, 14, 15 }; if (job_->skipLongCalls) { for (int q = 0; q < 8; ++q) f.keep[q] = reg(k[q]); scan(false); } }
            frames_.push_back(f);
        }
    }
    void noteRead(uint64_t r, uint64_t n) { for (uint64_t i = r; i < r + n && i < P.img.size(); ++i) { auto& w = read_[i >> 6]; if (!w) readWords_.push_back((uint32_t)(i >> 6)); w |= 1ull << (i & 63); } }
    // Is the text only a copy, or formatted from text that was read plainly? Counted in pieces of three characters.
    void dropCopies() {
        std::sort(readWords_.begin(), readWords_.end()); std::unordered_set<uint32_t> tri; uint8_t w[5] = {}; uint64_t prev = 0; int have = 0;
        auto low = [](uint8_t c) { return c >= 'A' && c <= 'Z' ? (uint8_t)(c | 32) : c; }; auto key = [](uint8_t a, uint8_t b, uint8_t c) { return (uint32_t)a << 16 | (uint32_t)b << 8 | c; };
        if (!out_->found.empty()) for (uint32_t q : readWords_) for (int b = 0; b < 64; ++b) { if (!(read_[q] >> b & 1)) continue; uint64_t i = (uint64_t)q * 64 + b; if (i >= P.img.size()) break;
            if (!have || i != prev + 1) have = 0; prev = i; memmove(w, w + 1, 4); w[4] = low(P.img[i]); ++have;
            if (have >= 3 && Printable(w[2]) && Printable(w[3]) && Printable(w[4])) tri.insert(key(w[2], w[3], w[4]));
            if (have >= 5 && Printable(w[0]) && !w[1] && Printable(w[2]) && !w[3] && Printable(w[4])) tri.insert(key(w[0], w[2], w[4])); }
        for (uint32_t q : readWords_) read_[q] = 0;
        readWords_.clear();
        auto copied = [&](const Found& f) {
            const std::string& t = f.run.text; std::vector<bool> cov(t.size());
            for (size_t i = 0; i + 3 <= t.size(); ++i) if (tri.count(key(low((uint8_t)t[i]), low((uint8_t)t[i + 1]), low((uint8_t)t[i + 2])))) cov[i] = cov[i + 1] = cov[i + 2] = true;
            // a compiler may have worked out the first part of a loop: what the loop itself wrote decides
            size_t n = 0, c = 0; for (size_t i = 0; i < t.size(); ++i) if (!f.inLoop || f.byLoop[i]) { ++n; c += cov[i]; }
            if (c * 2 >= n) return true;
            return Rearranged(P, f.va, f.run);
        };
        size_t n = out_->found.size(); out_->found.erase(std::remove_if(out_->found.begin(), out_->found.end(), copied), out_->found.end()); out_->copies = n - out_->found.size();
    }
    void wrote(uint64_t a, int n) {
        if (!armed_) return;
        uint32_t pc = frames_.empty() ? pc_ : pc_ | kDeep; if (n > 64) n = 64;
        for (uint64_t g : { a & ~(kG - 1), (a + n - 1) & ~(kG - 1) }) { if (!touch(g)) return; gran_[g] = true; }   // this hook comes before the one for unmapped memory
        for (int i = 0; i < n; ++i) mark(a + i, pc);
        fresh_ = true;
    }
    void mark(uint64_t a, uint32_t pc) {
        uint64_t pg = a >> 8;
        if (pg != lastPage_) { auto& q = paint_[pg]; if (!q) { if (paint_.size() > 2048) { paint_.erase(pg); lastPage_ = ~0ull; if (!stop_) stop(End::TooMuch); return; } q = std::make_unique<Page>(); memset(q.get(), 0, sizeof(Page)); } lastPaint_ = q.get(); lastPage_ = pg; }
        lastPaint_->pc[a & 255] = pc; lastPaint_->mask[(a & 255) >> 6] |= 1ull << (a & 63);
    }

    uint64_t block(uint64_t n) { uint64_t a = heap_; heap_ += (std::min<uint64_t>(n, 0x100000) + 0x4F) & ~0x3Full; if (heap_ > kHeap + 0x8000000) heap_ = kHeap; return a; }
    void work(uint64_t n) { steps_ += n; }        // what a stand-in does counts against the run's limit like instructions
    uint64_t length(uint64_t a, bool wide) { uint64_t n = 0; uint16_t c = 0; while (n < 65536 && peek(a + n * (wide ? 2 : 1), &c, wide ? 2 : 1) && c) { ++n; c = 0; } work(n * 4); return n; }
    void store(uint64_t a, const std::vector<uint8_t>& b) { if (b.empty()) return; poke(a, b.data(), b.size()); uint32_t pc = frames_.size() <= 1 ? pc_ : pc_ | kDeep; for (size_t i = 0; i < b.size() && !stop_; ++i) mark(a + i, pc); fresh_ = true; }
    void import(size_t k) {
        if (k >= names_.size()) return stop(End::Fault);
        const std::string& n = names_[k]; uint64_t a = reg(1), b = reg(2), c = reg(8), r; const uint64_t lim = 1 << 20;
        const uint64_t lim0 = 1 << 16;
        auto copy = [&](uint64_t from, uint64_t len) { work(std::min(len, lim)); std::vector<uint8_t> v((size_t)std::min(len, lim)); if (!v.empty() && peek(from, v.data(), v.size())) { if (P.inImage(from)) noteRead(from - P.base, v.size()); store(a, v); } return a; };
        if (n == "malloc" || n == "LocalAlloc" || n == "GlobalAlloc" || n == "??2@YAPEAX_K@Z" || n == "??_U@YAPEAX_K@Z" || n == "CoTaskMemAlloc" || n == "VirtualAlloc" || n == "HeapAlloc" || n == "RtlAllocateHeap" || n == "calloc" || n == "realloc") {
            uint64_t sz = n == "calloc" ? (a < lim && b < lim ? a * b : lim) : n == "HeapAlloc" || n == "RtlAllocateHeap" ? c : n == "LocalAlloc" || n == "GlobalAlloc" || n == "VirtualAlloc" || n == "realloc" ? b : a;
            r = block(sz); if (n == "realloc" && a) { uint64_t old = a; a = r; copy(old, std::min<uint64_t>(sz, 4096)); }
            if (n == "calloc" || n == "VirtualAlloc") { std::vector<uint8_t> z((size_t)std::min(sz, lim)); if (!z.empty()) poke(r, z.data(), z.size()); }
        }
        else if (n == "memcpy" || n == "memmove" || n == "RtlMoveMemory" || n == "RtlCopyMemory") r = copy(b, c);
        else if (n == "memset") { r = a; work(std::min(c, lim)); store(a, std::vector<uint8_t>((size_t)std::min(c, lim), (uint8_t)b)); }
        else if (n == "strlen" || n == "lstrlenA") r = length(a, false);
        else if (n == "wcslen" || n == "lstrlenW") r = length(a, true);
        else if (n == "strcpy" || n == "lstrcpyA") r = copy(b, length(b, false) + 1);
        else if (n == "wcscpy" || n == "lstrcpyW") r = copy(b, length(b, true) * 2 + 2);
        else if (n == "strchr" || n == "strrchr" || n == "memchr") { uint64_t len = n == "memchr" ? std::min(c, lim0) : length(a, false) + 1; r = 0; uint8_t q; for (uint64_t i = 0; i < len && peek(a + i, &q, 1); ++i) if (work(4), q == (uint8_t)b) { r = a + i; if (n != "strrchr") break; } }
        else if (n == "strcmp" || n == "memcmp" || n == "strncmp") { uint64_t len = n == "strcmp" ? lim0 : std::min(c, lim0); uint8_t p = 0, q = 0; r = 0; for (uint64_t i = 0; i < len && peek(a + i, &p, 1) && peek(b + i, &q, 1); ++i) { work(8); if (p != q) { r = (uint64_t)(int64_t)((int)p - (int)q); break; } if (!p && n != "memcmp") break; } }
        else { scan(true); r = block(64); }
        setReg(0, r);
    }

    // ---- text in what has been written so far. last: the end of the run, or a call that leaves the program
    void scan(bool last) {
        if (!fresh_ || (!last && ++scans_ > 48) || (last && ++scans_ > 400)) return;
        work(paint_.size() * 64); fresh_ = false; std::vector<uint8_t> b; std::vector<uint32_t> pcs; uint64_t lo = 0; std::vector<Run> runs;
        auto flush = [&] {
            if (pcs.size() < minLen_) { pcs.clear(); return; }
            b.resize(pcs.size()); if (!peek(lo, b.data(), b.size())) { pcs.clear(); return; }
            uint8_t post = 1; bool kn = peek(lo + b.size(), &post, 1);
            runs.clear(); FindRuns(b.data(), b.size(), -1, kn ? post : -1, minLen_, runs);
            for (auto& r : runs) {
                if (out_->found.size() >= 512) break;
                Found f; f.va = lo + r.at; f.first = 0xFFFFFFFFu; f.inCallee = true; f.byLoop.assign(r.text.size(), false); const uint32_t cu = r.wide ? 2 : 1;
                for (uint32_t i = 0; i < r.bytes && r.at + i < pcs.size(); ++i) {
                    uint32_t pc = pcs[r.at + i]; if (!(pc & kDeep)) { f.inCallee = false; if (job_->loops) for (auto& l : *job_->loops) if (pc >= l.b && pc < l.e) { if (!f.inLoop) f.last = pc; f.inLoop = true; if (i / cu < f.byLoop.size()) f.byLoop[i / cu] = true; } }
                    pc &= ~kDeep; f.first = std::min(f.first, pc); if (!f.inLoop) f.last = std::max(f.last, pc);
                }
                f.run = std::move(r); add(std::move(f));
            }
            pcs.clear();
        };
        for (auto& [pg, q] : paint_) for (int i = 0; i < 256; ++i) {
            uint64_t a = pg << 8 | (unsigned)i; if (!(i & 63) && !q->mask[i >> 6]) { flush(); i += 63; continue; }
            if (!(q->mask[i >> 6] >> (i & 63) & 1)) { flush(); continue; }
            if (!pcs.empty() && a != lo + pcs.size()) flush();
            if (pcs.empty()) lo = a;
            pcs.push_back(q->pc[i]);
        }
        flush();
    }
    void add(Found&& f) {
        for (auto& g : out_->found) if (g.run.wide == f.run.wide && g.va == f.va) {
            if (g.run.text == f.run.text) { g.run.conf = std::max(g.run.conf, f.run.conf); return; }
            if (g.run.text.size() > f.run.text.size() && !g.run.text.compare(0, f.run.text.size(), f.run.text)) return;
            if (f.run.text.size() > g.run.text.size() && !f.run.text.compare(0, g.run.text.size(), g.run.text)) { g = std::move(f); return; }
        }
        out_->found.push_back(std::move(f));
    }
};

} // namespace strdec
