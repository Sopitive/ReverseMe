// dc/Sweep.cpp -- the `probe` algorithm: generator, transforms, classifier, novelty queue, shrinker,
// and case store. Pure algorithm + I/O under ProbeOptions::outDir. See dc/Sweep.h and docs/PROBE.md.
#include "dc/Sweep.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include "rm_json.h"

namespace probe {

namespace {
namespace fs = std::filesystem;

// These mirror dc::SemWorld (dc/Sem.h). Kept as literals so this module need not pull the decompiler
// headers; a change there must change here (there is a static_assert-free comment, and tests/probe.sh
// exercises the boundaries).
constexpr uint64_t kHeap     = 0x0000200000000000ull;
constexpr uint64_t kStackTop = 0x00007FF000100000ull;
constexpr uint64_t kStackLo  = 0x00007FEFF0000000ull;
constexpr uint64_t kTeb      = 0x0000300000000000ull;
constexpr uint64_t kGran     = 0x10000ull;
constexpr uint64_t kNonCanon = 0x0000800000000000ull;
constexpr uint64_t kChase    = 0x0000200040000000ull;   // chase (pointer-field child) buffers live here, clear of the four argument runs
constexpr uint64_t kPtrScratch = 0x0000200050000000ull; // a small mapped run a `ptr` argument can point at, so a pointer seed dereferences real memory
constexpr uint32_t kPtrScratchLen = 256;                // its length (one granule's worth is mapped; the guards are the gaps around it)

// the register slot of each positional argument (Windows x64): rcx rdx r8 r9 as dc::Gpr indices
const int kGprIdx[4] = { 1, 2, 8, 9 };
// the positional argument registers, by index
const char* kArgReg[4] = { "rcx", "rdx", "r8", "r9" };

// EmuEnd codes mirroring dcbridge::EmuEnd (Bridge.h), passed to Classify so this file need not include it.
enum { END_NONE = 0, END_RETURN = 1, END_HALT = 2, END_TIMEOUT = 3, END_FAULT = 4, END_UNSUPPORTED = 5 };

// ---- PRNG: splitmix64 (documented, reproducible; no std::random_device) ----
struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed * 0x9E3779B97F4A7C15ull + 0x2545F4914F6CDD1Dull) {}
    uint64_t next() {
        uint64_t z = (s += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
    uint32_t below(uint32_t n) { return n ? (uint32_t)(next() % n) : 0; }
    double unit() { return (next() >> 11) * (1.0 / 9007199254740992.0); }
    bool chance(double p) { return unit() < p; }
};

// the ordered "interesting" integers used by seeds and transforms
const uint64_t kInteresting[] = {
    0, 1, 2, 7, 8, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
    0x7FFFFFFFFFFFFFFFull, 0x8000000000000000ull, 0xFFFFFFFFFFFFFFFFull,
    kHeap, kHeap - 1, kHeap + 0x1000, 0x1000, kStackTop - 8,
};
constexpr int kNInteresting = (int)(sizeof(kInteresting) / sizeof(kInteresting[0]));

std::string Hex(uint64_t v) { char b[20]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
std::string HexBytes(const std::vector<uint8_t>& v) { std::string s; char b[3]; for (uint8_t c : v) { snprintf(b, sizeof b, "%02x", c); s += b; } return s; }
std::vector<uint8_t> FromHex(const std::string& s) {
    std::vector<uint8_t> v; for (size_t i = 0; i + 1 < s.size(); i += 2) { unsigned b = 0; sscanf(s.c_str() + i, "%2x", &b); v.push_back((uint8_t)b); } return v;
}

} // namespace

// ---- buffer placement -------------------------------------------------------
uint64_t ArgRunStart(int i) { return kHeap + 0x100000ull * (uint64_t)(i + 1); }   // 1 MiB apart: a full-granule guard sits on each side
uint64_t ArgRunLen(uint32_t len) { uint64_t n = ((uint64_t)len + kGran - 1) & ~(kGran - 1); return n ? n : kGran; }
uint64_t BufferVA(int i, uint32_t len, bool highPlace) {
    uint64_t rs = ArgRunStart(i), rl = ArgRunLen(len);
    if (highPlace && len <= rl) return rs + rl - len;   // buffer ends at the run end: buf[len] lands in the upper guard
    return rs;                                           // buffer starts at the run start: buf[-1] lands in the lower guard
}

uint32_t EffLen(const Input& in, const ArgSpec args[4], int i) {
    if (i < 0 || i >= 4 || !args[i].present) return 0;
    return in.argLen[i] == 0xFFFFFFFFu ? args[i].len : in.argLen[i];
}

namespace {
// deterministic, non-null, pointer-free contents for the ptr scratch run, so a `ptr` seed dereferences plausible data
std::vector<uint8_t> PtrScratchBytes() {
    std::vector<uint8_t> v(kPtrScratchLen);
    for (uint32_t i = 0; i < kPtrScratchLen; ++i) v[i] = (uint8_t)(0x41 + (i & 0x1F));   // 'A'..'`' repeating
    return v;
}
// true if any present argument is a bare pointer (so Place maps the scratch run and seeds point at it)
bool HasPtrArg(const ArgSpec args[4]) {
    for (int i = 0; i < 4; ++i) if (args[i].present && args[i].kind == Kind::Ptr) return true;
    return false;
}
} // namespace

std::string RegionOf(uint64_t a, uint64_t imgBase, uint64_t imgSize, const ArgSpec args[4]) {
    if (a < kGran) return "null";
    for (int i = 0; i < 4; ++i) {
        if (!args[i].present || (args[i].kind != Kind::Buf && args[i].kind != Kind::Str)) continue;
        uint64_t rs = ArgRunStart(i), rl = ArgRunLen(args[i].len);
        if (a >= rs - kGran && a < rs + rl + kGran) { char b[8]; snprintf(b, sizeof b, "arg%d", i); return b; }   // the run or either guard
    }
    // a chase (pointer-field) child buffer run; the index is recoverable but the region name is enough for the report
    if (a >= kChase && a < kChase + 0x100000ull * 64) { int c = (int)((a - kChase) / 0x100000ull) - 1; char b[12]; snprintf(b, sizeof b, "chase%d", c < 0 ? 0 : c); return b; }
    if (a >= kPtrScratch - kGran && a < kPtrScratch + ArgRunLen(kPtrScratchLen) + kGran) return "ptrscratch";
    if (imgSize && a >= imgBase && a < imgBase + imgSize) return "image";
    if (a >= kStackLo && a < kStackTop + 0x1000) return "stack";
    if (a >= kTeb && a < kTeb + kGran) return "teb";
    if (a >= kNonCanon) return "noncanon";
    return "unmapped";
}

uint64_t ChaseRunStart(int i) { return kChase + 0x100000ull * (uint64_t)(i + 1); }   // 1 MiB apart: a guard granule on each side

Placement Place(const Input& in, const ArgSpec args[4]) {
    Placement pl;
    uint64_t regVal[4] = {};
    for (int i = 0; i < 4; ++i) {
        if (!args[i].present) continue;
        const Arg& a = in.arg[i];
        switch (a.kind) {
            case Kind::Int: case Kind::U32: case Kind::Ptr: regVal[i] = a.value; break;
            case Kind::Buf: case Kind::Str: {
                uint32_t eff = EffLen(in, args, i);
                uint64_t va = BufferVA(i, eff, in.highPlace);
                regVal[i] = va;
                // place only the effective length: bytes beyond it belong past the guard, so the run and the guard sit at `eff`
                std::vector<uint8_t> bytes = a.bytes;
                if (bytes.size() > eff) bytes.resize(eff);
                pl.mem.push_back({ va, bytes });
                uint64_t rs = ArgRunStart(i), rl = ArgRunLen(eff);
                pl.ranges.push_back({ rs, rs + rl });
                break;
            }
            case Kind::Same: case Kind::Len: break;   // resolved below
        }
    }
    // a `ptr` argument: map a small scratch run so a pointer seed that points at it dereferences real memory
    if (HasPtrArg(args)) {
        pl.mem.push_back({ kPtrScratch, PtrScratchBytes() });
        pl.ranges.push_back({ kPtrScratch, kPtrScratch + ArgRunLen(kPtrScratchLen) });
    }
    // chase (pointer-field) child buffers: place each at its own guarded run, then patch its parent field to its VA.
    // Parents are placed before children in `in.chase` order (the schema appends), so a chain resolves in one pass.
    auto parentVA = [&](int parent) -> uint64_t {
        if (parent >= 0 && parent < 4) return BufferVA(parent, EffLen(in, args, parent), in.highPlace);
        int c = parent - 4;
        return (c >= 0 && c < (int)in.chase.size()) ? ChaseRunStart(c) : 0;
    };
    for (size_t c = 0; c < in.chase.size(); ++c) {
        const ChaseBuf& cb = in.chase[c];
        uint64_t cva = ChaseRunStart((int)c);
        pl.mem.push_back({ cva, cb.bytes });
        uint64_t rl = ArgRunLen(cb.len);
        pl.ranges.push_back({ cva, cva + rl });
    }
    // the patches go AFTER every buffer's bytes, so the pointer VA overrides whatever the parent buffer held there
    for (size_t c = 0; c < in.chase.size(); ++c) {
        const ChaseBuf& cb = in.chase[c];
        uint64_t pva = parentVA(cb.parent);
        if (!pva) continue;
        uint64_t cva = ChaseRunStart((int)c);
        std::vector<uint8_t> p8(8); for (int k = 0; k < 8; ++k) p8[k] = (uint8_t)(cva >> (8 * k));
        pl.mem.push_back({ pva + cb.off, p8 });
    }
    for (int i = 0; i < 4; ++i) {
        if (!args[i].present) continue;
        const Arg& a = in.arg[i];
        if (a.kind == Kind::Same) { int r = args[i].ref; regVal[i] = (r >= 0 && r < 4) ? regVal[r] : 0; }
        else if (a.kind == Kind::Len) {
            int r = args[i].ref; int64_t n = 0;
            if (r >= 0 && r < 4) n = (int64_t)in.arg[r].bytes.size();
            n += (int64_t)a.value;   // lenDelta (transform 10 / seeds): off-by-one probing
            if (n < 0) n = 0;
            regVal[i] = (uint64_t)n;
        }
    }
    for (int i = 0; i < 4; ++i) if (args[i].present) pl.regs.push_back({ kGprIdx[i], regVal[i] });
    return pl;
}

// ---- seed table -------------------------------------------------------------
namespace {
// the standard seed buffers for a Buf/Str argument of declared length `n` (section 5), in order
std::vector<std::vector<uint8_t>> SeedBuffers(uint32_t n) {
    std::vector<std::vector<uint8_t>> out;
    if (n == 0) { out.push_back({}); return out; }
    out.push_back(std::vector<uint8_t>(n, 0x00));
    out.push_back(std::vector<uint8_t>(n, 0xFF));
    out.push_back(std::vector<uint8_t>(n, 0x41));
    { std::vector<uint8_t> v(n); for (uint32_t i = 0; i < n; ++i) v[i] = (i & 1) ? 0xFF : 0x00; out.push_back(v); }
    { std::string d = std::to_string(n); std::vector<uint8_t> v(n, 0); for (size_t i = 0; i < d.size() && i < n; ++i) v[i] = (uint8_t)d[i]; out.push_back(v); }
    { const char* s = "123456789"; std::vector<uint8_t> v(n, 0); for (uint32_t i = 0; i < n; ++i) v[i] = (uint8_t)s[i % 9]; out.push_back(v); }
    auto tok = [&](const char* s) { std::vector<uint8_t> v(n, 0); size_t L = strlen(s); for (uint32_t i = 0; i < n; ++i) v[i] = (uint8_t)s[i % L]; out.push_back(v); };
    tok("%s%s%n"); tok("%n"); tok("../../"); tok("\\");
    { std::vector<uint8_t> v(n, 0); if (n >= 1) v[0] = 'M'; if (n >= 2) v[1] = 'Z'; out.push_back(v); }   // "MZ" + zeros
    // length-slot probes at a few offsets
    const uint32_t offs[] = { 0, 4, 8, 16 };
    const uint64_t vals[] = { 0, 1, n, (n ? n - 1 : 0), (uint64_t)n + 1, 0x7FFFFFFF, 0xFFFFFFFF };
    for (uint32_t off : offs) {
        if (off + 4 > n) continue;
        for (uint64_t val : vals) { std::vector<uint8_t> v(n, 0); uint32_t w = (uint32_t)val; memcpy(v.data() + off, &w, 4); out.push_back(v); }
    }
    return out;
}
} // namespace

namespace {
// mapped pointer values a `ptr` argument can take: the scratch run and each buffer's start / near-end (low placement).
// These dereference real memory, unlike the global interesting table (kHeap etc.), which only faults.
std::vector<uint64_t> PtrSeedValues(const ArgSpec args[4]) {
    std::vector<uint64_t> v = { kPtrScratch, kPtrScratch + 8, kPtrScratch + kPtrScratchLen - 1 };
    for (int j = 0; j < 4; ++j) {
        if (!args[j].present || (args[j].kind != Kind::Buf && args[j].kind != Kind::Str)) continue;
        uint64_t b = BufferVA(j, args[j].len, false);
        for (uint64_t d : { (uint64_t)0, (uint64_t)1, (uint64_t)2, (uint64_t)4, (uint64_t)8 }) v.push_back(b + d);
        if (args[j].len) { v.push_back(b + args[j].len - 1); v.push_back(b + args[j].len); }
    }
    return v;
}
} // namespace

std::vector<Input> SeedTable(const ProbeOptions& opt) {
    std::vector<Input> out;
    // find the first Buf/Str slot (its buffer seeds vary; everything else takes a representative value)
    int bufIdx = -1; for (int i = 0; i < 4; ++i) if (opt.args[i].present && (opt.args[i].kind == Kind::Buf || opt.args[i].kind == Kind::Str)) { bufIdx = i; break; }
    auto baseArg = [&](int i) -> Arg {
        Arg a; a.kind = opt.args[i].kind;
        switch (a.kind) {
            case Kind::Buf: case Kind::Str: a.bytes.assign(opt.args[i].len, 0); break;
            case Kind::Len: a.value = 0; break;   // lenDelta 0 = exact length
            default: a.value = 0; break;
        }
        return a;
    };
    auto baseInput = [&](bool high) {
        Input in; in.seed = opt.seed; in.highPlace = high;
        for (int i = 0; i < 4; ++i) if (opt.args[i].present) in.arg[i] = baseArg(i);
        return in;
    };
    // 1) each interesting integer in each non-buffer integer slot (one slot varied at a time)
    for (int i = 0; i < 4; ++i) {
        if (!opt.args[i].present) continue;
        Kind k = opt.args[i].kind;
        if (k != Kind::Int && k != Kind::U32 && k != Kind::Ptr) continue;
        // a pointer slot: try mapped pointer values first (scratch run, buffer VAs), so a deref hits real memory
        if (k == Kind::Ptr)
            for (uint64_t pv : PtrSeedValues(opt.args)) { Input in = baseInput(false); in.arg[i].value = pv; out.push_back(in); }
        for (int j = 0; j < kNInteresting; ++j) {
            Input in = baseInput(false);
            in.arg[i].value = (k == Kind::U32) ? (kInteresting[j] & 0xFFFFFFFFull) : kInteresting[j];
            out.push_back(in);
        }
    }
    // 2) the standard seed buffers in the first buffer slot, both placements
    if (bufIdx >= 0) {
        auto bufs = SeedBuffers(opt.args[bufIdx].len);
        for (bool high : { false, true })
            for (auto& b : bufs) {
                Input in = baseInput(high);
                in.arg[bufIdx].bytes = b;
                if (opt.args[bufIdx].kind == Kind::Str && !in.arg[bufIdx].bytes.empty()) in.arg[bufIdx].bytes.back() = 0;
                out.push_back(in);
            }
    }
    // 3) at least the all-zero baseline, so a function with no varying slot still runs once
    if (out.empty()) out.push_back(baseInput(false));
    return out;
}

// ---- transforms -------------------------------------------------------------
namespace {
// keep a record valid: str buffers keep a terminator. Returns false if the record cannot be made valid.
bool Repair(Input& in, const ArgSpec args[4]) {
    for (int i = 0; i < 4; ++i) {
        if (!args[i].present) continue;
        if (args[i].kind == Kind::Str && !in.arg[i].bytes.empty()) in.arg[i].bytes.back() = 0;
    }
    return true;
}
// pick a present argument of one of the given kinds; -1 if none
int PickKind(Rng& r, const ArgSpec args[4], std::initializer_list<Kind> kinds) {
    int cand[4], n = 0;
    for (int i = 0; i < 4; ++i) { if (!args[i].present) continue; for (Kind k : kinds) if (args[i].kind == k) { cand[n++] = i; break; } }
    return n ? cand[r.below(n)] : -1;
}
// mutate one byte / aligned word of a chase (pointer-field) child buffer -- this is what drives exploration of the
// data a learned pointer points at (a length field, a count, a nested pointer the next hop will dereference)
bool MutateChase(Input& in, Rng& r) {
    if (in.chase.empty()) return false;
    auto& b = in.chase[r.below((uint32_t)in.chase.size())].bytes;
    if (b.empty()) return false;
    if (r.chance(0.5) && b.size() >= 4) {   // an interesting dword at an aligned offset (lengths / counts live here)
        uint32_t off = r.below((uint32_t)(b.size() / 4)) * 4;
        uint32_t v = (uint32_t)kInteresting[r.below(kNInteresting)];
        memcpy(b.data() + off, &v, 4);
    } else {
        uint8_t cands[] = { 0x00, 0xFF, 0x41, 0x01, 0x80, 0x7F };
        b[r.below((uint32_t)b.size())] = cands[r.below(6)];
    }
    return true;
}
// apply exactly one transform; returns true if it changed the record
bool Transform(Input& in, const ArgSpec args[4], Rng& r) {
    if (!in.chase.empty() && r.chance(0.35)) return MutateChase(in, r);   // explore the data behind learned pointers
    int t = (int)r.below(10);
    switch (t) {
        case 0: {   // replace one integer with an interesting value
            int i = PickKind(r, args, { Kind::Int, Kind::U32, Kind::Ptr });
            if (i < 0) return false;
            if (args[i].kind == Kind::Ptr && r.chance(0.5)) {   // half the time, a mapped pointer (scratch / a buffer VA), not a raw constant
                auto pv = PtrSeedValues(args);
                in.arg[i].value = pv[r.below((uint32_t)pv.size())];
            } else {
                in.arg[i].value = kInteresting[r.below(kNInteresting)];
                if (args[i].kind == Kind::U32) in.arg[i].value &= 0xFFFFFFFFull;
            }
            return true;
        }
        case 1: {   // add / subtract a small constant or a buffer length
            int i = PickKind(r, args, { Kind::Int, Kind::U32, Kind::Ptr });
            if (i < 0) return false;
            uint64_t deltas[] = { 1, 8, 0x1000, 0 };
            uint64_t d = deltas[r.below(4)];
            if (d == 0) { int b = PickKind(r, args, { Kind::Buf, Kind::Str }); d = b >= 0 ? in.arg[b].bytes.size() : 1; }
            in.arg[i].value += r.chance(0.5) ? d : (uint64_t)0 - d;
            if (args[i].kind == Kind::U32) in.arg[i].value &= 0xFFFFFFFFull;
            return true;
        }
        case 2: {   // flip one random bit of an integer
            int i = PickKind(r, args, { Kind::Int, Kind::U32, Kind::Ptr });
            if (i < 0) return false;
            int bits = args[i].kind == Kind::U32 ? 32 : 64;
            in.arg[i].value ^= (1ull << r.below(bits));
            return true;
        }
        case 3: {   // swap the low and high 8-byte lanes (rotate 32) of an integer
            int i = PickKind(r, args, { Kind::Int, Kind::Ptr });
            if (i < 0) return false;
            uint64_t v = in.arg[i].value; in.arg[i].value = (v << 32) | (v >> 32);
            return true;
        }
        case 4: {   // write an interesting value at an aligned offset in a buffer
            int i = PickKind(r, args, { Kind::Buf, Kind::Str });
            if (i < 0 || in.arg[i].bytes.size() < 4) return false;
            uint32_t slots = (uint32_t)(in.arg[i].bytes.size() / 4);
            uint32_t off = r.below(slots) * 4;
            uint32_t v = (uint32_t)kInteresting[r.below(kNInteresting)];
            memcpy(in.arg[i].bytes.data() + off, &v, 4);
            return true;
        }
        case 5: {   // set one random buffer byte
            int i = PickKind(r, args, { Kind::Buf, Kind::Str });
            if (i < 0 || in.arg[i].bytes.empty()) return false;
            uint8_t cands[] = { 0x00, 0xFF, 0x41, 0x25, 0x2E, 0x01 };
            in.arg[i].bytes[r.below((uint32_t)in.arg[i].bytes.size())] = cands[r.below(6)];
            return true;
        }
        case 6: {   // truncate / extend a buffer (stays within the declared run)
            int i = PickKind(r, args, { Kind::Buf, Kind::Str });
            if (i < 0) return false;
            auto& b = in.arg[i].bytes;
            if (r.chance(0.5) && !b.empty()) b.resize(b.size() - 1 - r.below((uint32_t)b.size()));
            else { uint32_t cap = args[i].len; uint8_t fill = r.chance(0.5) ? 0x00 : 0xFF; while (b.size() < cap && r.chance(0.7)) b.push_back(fill); }
            return true;
        }
        case 7: {   // insert a token at a random offset in a buffer (capped at the declared length)
            int i = PickKind(r, args, { Kind::Buf, Kind::Str });
            if (i < 0 || in.arg[i].bytes.empty()) return false;
            const char* toks[] = { "AAAAAAAA", "../", "%s" };
            const char* tk = toks[r.below(3)];
            auto& b = in.arg[i].bytes;
            uint32_t off = r.below((uint32_t)b.size());
            for (size_t j = 0; tk[j] && off + j < args[i].len && off + j < b.size(); ++j) b[off + j] = (uint8_t)tk[j];
            return true;
        }
        case 8: {   // perturb a len: argument's delta to -1 / 0 / +1
            int i = PickKind(r, args, { Kind::Len });
            if (i < 0) return false;
            int64_t deltas[] = { -1, 0, 1 };
            in.arg[i].value = (uint64_t)deltas[r.below(3)];
            return true;
        }
        case 9: {   // set the whole of a buffer to a repeated interesting byte
            int i = PickKind(r, args, { Kind::Buf, Kind::Str });
            if (i < 0 || in.arg[i].bytes.empty()) return false;
            uint8_t v = (uint8_t)kInteresting[r.below(kNInteresting)];
            std::fill(in.arg[i].bytes.begin(), in.arg[i].bytes.end(), v);
            return true;
        }
    }
    return false;
}
} // namespace

// ---- classification ---------------------------------------------------------
void Classify(Outcome& oc, const ProbeOptions& opt, const Input& in,
              const std::vector<std::pair<uint64_t, std::vector<uint8_t>>>& writes,
              const std::string& why, uint64_t endKind) {
    oc.kind.clear(); oc.region = "-"; oc.addressRegion.clear(); oc.signature.clear();
    uint64_t imgSize = 0;   // RegionOf only needs base+size for the "image" test; the verb passed image addrs via args/base.
    // We derive image size lazily: the verb sets opt.base; the module can't see the image size, so "image" is
    // detected by the verb's RegionOf through a large window. Use a generous 512 MiB window from base.
    imgSize = 0x20000000ull;
    auto nameAt = [&](uint64_t ip) -> std::string { return opt.nameAt ? opt.nameAt(ip) : Hex(ip); };

    oc.primitive.clear();
    if (endKind == END_UNSUPPORTED) { oc.kind = "unsupported"; oc.primitive = "unsupported"; oc.returnSlot = oc.cookieSlot = false; oc.signature = "unsupported"; return; }
    // #DE (interrupt 0): a divide by zero / quotient overflow ends the run as a trap
    if (endKind == END_HALT && why.rfind("interrupt 0", 0) == 0 && why.size() == 11) {
        oc.kind = "div0"; oc.primitive = "exec"; oc.region = "-"; oc.returnSlot = oc.cookieSlot = false;
        oc.signature = "div0:" + nameAt(oc.ip) + ":-";
        return;
    }
    if (endKind == END_TIMEOUT) {
        uint64_t ip = oc.pcs.empty() ? 0 : *oc.pcs.rbegin();
        oc.ip = ip; oc.kind = "hang"; oc.primitive = "hang"; oc.region = "-"; oc.returnSlot = oc.cookieSlot = false;
        oc.signature = "hang:" + nameAt(ip) + ":-";
        return;
    }
    if (endKind == END_FAULT) {
        uint64_t fa = oc.faultAddr, ip = oc.ip;
        std::string region = RegionOf(fa, opt.base, imgSize, opt.args);
        // Provenance: an argN region is trusted only when the faulting pointer actually came from that argument --
        // its base register is argN's register, or the base value traces to a field of argN's buffer. A seeded,
        // unmodelled register that merely lands in a guard is a wild access, not an overrun of that buffer.
        if (region.rfind("arg", 0) == 0) {
            int ai = region[3] - '0';
            bool prov = (!oc.baseReg.empty() && ai >= 0 && ai < 4 && oc.baseReg == kArgReg[ai]);
            if (!prov) { bool fnd = false; Field fl = TraceField(oc.base ? oc.base : fa, in, opt.args, fnd); prov = fnd && fl.parent == ai; }
            if (!prov) { oc.addressRegion = region; region = oc.baseReg.empty() ? "unmapped" : "register"; }
        }
        bool write = why.find("write") != std::string::npos || why.find("destination") != std::string::npos;
        bool exec = why.find("execution at unmapped") != std::string::npos;
        bool smash = why.find("return address") != std::string::npos;
        bool noncanon = why.find("non-canonical") != std::string::npos || region == "noncanon" || fa >= kNonCanon;
        if (exec) oc.kind = "exec";
        else if (smash) oc.kind = "stack.smash";
        else if (ip == 0 && fa == 0) oc.kind = "fault";   // an engine error with no address (not a memory access)
        else if (noncanon) oc.kind = "pointer";
        else if (region == "null") oc.kind = write ? "null.write" : "null.read";
        else oc.kind = write ? "oob.write" : "oob.read";
        oc.region = region;
        oc.signature = oc.kind + ":" + nameAt(ip) + ":" + region;
        // The fault SITE (ip) identifies the bug; a wild pointer / corrupted jump target is uncontrolled garbage that
        // differs every case, so for pointer / exec we collapse by site. Append the target only when it lands in a
        // mapped region (image / a caller buffer / stack / teb), where the specific address is meaningful, not junk.
        bool meaningful = region == "image" || region == "stack" || region == "teb" || region.rfind("arg", 0) == 0;
        if ((oc.kind == "exec" || oc.kind == "pointer") && meaningful)
            oc.signature += ":" + Hex(fa & ~(kGran - 1));
        if (oc.copy) oc.primitive = "copy";
        else if (oc.kind.rfind("null.", 0) == 0) oc.primitive = "null";
        else if (oc.kind == "exec" || oc.kind == "pointer" || oc.kind == "div0") oc.primitive = "exec";
        else if (oc.write) oc.primitive = "write";
        else oc.primitive = "read";
        return;
    }
    // a clean return / noreturn halt: still look for a write the caller never asked for (foreign.write).
    // Slot flags describe the faulting access; a clean return has none.
    oc.returnSlot = false; oc.cookieSlot = false;
    for (auto& [va, bytes] : writes) {
        std::string region = RegionOf(va, opt.base, imgSize, opt.args);
        if (region == "stack" || region == "teb") {   // writes into caller buffers (argN) and image globals are expected
            oc.kind = "foreign.write"; oc.primitive = "write"; oc.region = region; oc.faultAddr = va; oc.ip = 0;
            oc.signature = "foreign.write:" + region + ":" + Hex(va & ~(kGran - 1));
            return;
        }
    }
}

namespace {
std::string HexOff(int64_t d) { char b[24]; snprintf(b, sizeof b, d < 0 ? "-0x%llX" : "+0x%llX", (unsigned long long)(d < 0 ? -d : d)); return b; }
// a human name for a buffer: the argument register, or "the child buffer N levels down" for a chase buffer
std::string BufName(int parent, const Input& in) {
    if (parent >= 0 && parent < 4) return std::string("the input buffer (the one passed in ") + kArgReg[parent] + ")";
    int c = parent - 4;
    std::string via;
    if (c >= 0 && c < (int)in.chase.size()) via = " (reached via " + std::to_string(c + 1) + " pointer hop" + (c ? "s" : "") + ")";
    return "a chase child buffer" + via;
}
}

Field TraceField(uint64_t value, const Input& in, const ArgSpec args[4], bool& found) {
    found = false;
    if (value < 0x10000) return {};
    // argument buffers (parent 0..3)
    for (int i = 0; i < 4; ++i) {
        if (!args[i].present || (args[i].kind != Kind::Buf && args[i].kind != Kind::Str)) continue;
        const auto& b = in.arg[i].bytes;
        for (size_t o = 0; o + 8 <= b.size(); o += 8) {   // pointer-aligned 8-byte fields
            uint64_t q = 0; for (int k = 0; k < 8; ++k) q |= (uint64_t)b[o + k] << (8 * k);
            if (q == value) { found = true; return { i, (uint32_t)o }; }
        }
    }
    // chase child buffers (parent 4+c), so a pointer hop can discover the next hop
    for (size_t c = 0; c < in.chase.size(); ++c) {
        const auto& b = in.chase[c].bytes;
        for (size_t o = 0; o + 8 <= b.size(); o += 8) {
            uint64_t q = 0; for (int k = 0; k < 8; ++k) q |= (uint64_t)b[o + k] << (8 * k);
            if (q == value) { found = true; return { 4 + (int)c, (uint32_t)o }; }
        }
    }
    return {};
}

namespace {
// exact-field scan. allowSmall: a 0..0xFFFF value is evidence too (an offset/length), otherwise it is
// ignored because zero/small words match everywhere. Wider fields are tried first.
std::string FindFieldOrigin(uint64_t value, const Input& in, const ArgSpec args[4], bool allowSmall) {
    if (!allowSmall && value < 0x10000) return "";
    if (allowSmall && value == 0) return "";
    auto scan = [&](const std::vector<uint8_t>& b, const std::string& name) -> std::string {
        for (int w : { 8, 4, 2, 1 }) {
            if (w < 4 && !allowSmall) continue;
            if (w < 8 && (value >> (8 * w)) != 0) continue;
            for (size_t o = 0; o + (size_t)w <= b.size(); ++o) {
                uint64_t q = 0; for (int k = 0; k < w; ++k) q |= (uint64_t)b[o + k] << (8 * k);
                if (q == value) return std::to_string(w) + " byte(s) at offset " + Hex(o) + " of " + name;
            }
        }
        return "";
    };
    for (int i = 0; i < 4; ++i) {
        if (!args[i].present) continue;
        if (args[i].kind == Kind::Buf || args[i].kind == Kind::Str) {
            if (value == BufferVA(i, EffLen(in, args, i), in.highPlace))
                return std::string("the buffer passed in ") + kArgReg[i];
            std::string s = scan(in.arg[i].bytes, BufName(i, in));
            if (!s.empty()) return "the " + s;
        }
    }
    for (size_t c = 0; c < in.chase.size(); ++c) {
        std::string s = scan(in.chase[c].bytes, BufName(4 + (int)c, in));
        if (!s.empty()) return "the " + s;
    }
    for (int i = 0; i < 4; ++i) {
        if (!args[i].present) continue;
        if (args[i].kind == Kind::Len && args[i].ref >= 0 && args[i].ref < 4) {
            int64_t n = (int64_t)EffLen(in, args, args[i].ref) + (int64_t)in.arg[i].value;
            if (n >= 0 && (uint64_t)n == value) return std::string("the length passed in ") + kArgReg[i];
        }
        if (args[i].kind == Kind::Same && args[i].ref >= 0 && args[i].ref < 4 && in.arg[args[i].ref].value == value)
            return std::string("the value passed in ") + kArgReg[i] + " (the same as " + kArgReg[args[i].ref] + ")";
        if ((args[i].kind == Kind::Int || args[i].kind == Kind::U32 || args[i].kind == Kind::Ptr) && in.arg[i].value == value)
            return std::string("the value passed in ") + kArgReg[i] + " (an argument)";
    }
    return "";
}
} // namespace

bool LocateField(uint64_t value, const Input& in, const ArgSpec args[4], FieldLoc& out) {
    if (value == 0) return false;
    auto scan = [&](const std::vector<uint8_t>& b, int parent) -> bool {
        for (int w : { 8, 4, 2, 1 }) {
            if (w < 8 && (value >> (8 * w)) != 0) continue;
            for (size_t o = 0; o + (size_t)w <= b.size(); ++o) {
                uint64_t q = 0; for (int k = 0; k < w; ++k) q |= (uint64_t)b[o + k] << (8 * k);
                if (q == value) { out.parent = parent; out.off = (uint32_t)o; out.width = (uint32_t)w; return true; }
            }
        }
        return false;
    };
    for (int i = 0; i < 4; ++i)
        if (args[i].present && (args[i].kind == Kind::Buf || args[i].kind == Kind::Str) && scan(in.arg[i].bytes, i)) return true;
    for (size_t c = 0; c < in.chase.size(); ++c)
        if (scan(in.chase[c].bytes, 4 + (int)c)) return true;
    return false;
}

std::string OriginOf(uint64_t value, const Input& in, const ArgSpec args[4]) {
    return FindFieldOrigin(value, in, args, false);
}
std::string OffsetOrigin(uint64_t value, const Input& in, const ArgSpec args[4]) {
    return FindFieldOrigin(value, in, args, true);
}

int RankOf(const Finding& f) {
    bool inputWrite = (f.copy && (f.controlledDst || f.controlledSrc || f.controlledLen))
                   || (f.write && (f.controlledDst || f.controlledValue));
    if (f.cookieBypass) return 6;
    if (f.kind == "stack.smash" || ((f.kind == "exec" || f.kind == "pointer" || f.kind == "call" || f.kind == "vtable") && f.controlledTarget) || inputWrite) return 5;
    if (f.primitive == "copy" || f.kind == "oob.write") return 4;
    if (f.kind == "oob.read") return 3;
    if (f.kind.rfind("null.", 0) == 0) return 2;
    if (f.kind == "hang") return 1;
    return 0;
}

std::string Explain(const Finding& f, const ProbeOptions& opt) {
    auto H = [](uint64_t v) { return Hex(v); };
    std::string acc = f.write ? "write" : "read";
    std::string sized = f.size ? std::to_string(f.size) + "-byte " : "";
    auto an = [](const std::string& w) { return (!w.empty() && (w[0] == '8' || w.rfind("11", 0) == 0 || w.rfind("18", 0) == 0)) ? "an " : "a "; };
    bool viaCall = f.why.rfind("memcpy", 0) == 0 || f.why.rfind("memset", 0) == 0 || f.why.rfind("memmove", 0) == 0;
    std::string what = viaCall ? (f.why.substr(0, f.why.find(' ')) + " of " + std::to_string(f.size) + " bytes")   // "memcpy of 300 bytes"
                               : (an(sized.empty() ? acc : sized) + sized + acc);
    std::string ptr;   // "rcx = 0x0" -- the pointer register at the faulting instruction (not necessarily an argument)
    if (!f.baseReg.empty()) ptr = "the pointer register " + f.baseReg + " held " + H(f.base);
    std::string from = f.origin.empty() ? "" : " That pointer value is " + f.origin + ", so the function used input data as a "
        "pointer. If every caller stores a valid pointer there (a struct field), this is an artifact of filling the struct with random "
        "bytes rather than a bug; if the bytes can come from outside (a packet, a file), it is a real unchecked pointer.";

    if (f.kind == "stack.smash") {
        bool top = f.faultAddr == kStackTop - 8;
        std::string s = "Stack buffer overflow: " + what + " overwrote the saved return address at " + H(f.faultAddr) + " ("
               + (top ? std::string("the probed function's own") : std::string("a called function's")) + " frame). "
               "A write into a local buffer ran past its end; on real hardware this corrupts the return. The location shown is the store that did it.";
        if (f.cookieProtected) s += f.cookieSlot ? " The function checks a stack cookie and this write covers the cookie slot."
                                                 : " The function checks a stack cookie; if the write does not cover it, the epilogue check may stop this before the return.";
        return s;
    }
    if (f.kind == "null.read" || f.kind == "null.write") {
        std::string s = "NULL pointer dereference: " + what + " at address " + H(f.faultAddr) + ", inside the NULL page";
        if (!ptr.empty()) s += " (" + ptr + (f.faultAddr != f.base ? ", plus offset " + HexOff((int64_t)(f.faultAddr - f.base)) : "") + ")";
        return s + ". The code uses a pointer without checking it for NULL; whether that is a real bug depends on whether a "
                   "caller can pass/produce NULL here." + from;
    }
    if ((f.kind == "oob.read" || f.kind == "oob.write") && f.region.rfind("arg", 0) == 0) {
        int i = f.region[3] - '0';
        uint32_t n = EffLen(f.input, opt.args, i);
        uint64_t va = BufferVA(i, n, f.input.highPlace);
        int64_t off = (int64_t)(f.faultAddr - va);
        std::string s = "Out-of-bounds " + acc + ": " + what + " at " + kArgReg[i] + HexOff(off) + ", but the buffer passed in "
                        + kArgReg[i] + " is only " + std::to_string(n) + " bytes";
        if (off >= (int64_t)n) s += " (valid offsets are 0.." + std::to_string(n ? n - 1 : 0) + "; this is "
                                   + (off == (int64_t)n ? std::string("the first byte past the end)") : std::to_string(off - (int64_t)n + 1) + " bytes past the end)");
        else if (off < 0) s += " (" + std::to_string(-off) + " bytes before its start)";
        return s + ". The function reads/writes further than the length it was given -- an unchecked length, index or loop bound.";
    }
    if (f.kind == "oob.read" || f.kind == "oob.write") {
        std::string s = "Wild " + acc + ": " + what + " at " + H(f.faultAddr) + ", which is not the image, the stack, or any buffer the caller passed";
        if (!ptr.empty()) s += " (" + ptr + ")";
        return s + ". The code followed a pointer that does not point at anything it was given." + from;
    }
    if (f.kind == "pointer") {
        std::string s = "Garbage pointer: " + what + " through " + H(f.faultAddr) + ", which is outside user space (non-canonical "
                        "or kernel range), so it cannot be a valid pointer here";
        if (!ptr.empty()) s += "; " + ptr;
        return s + "." + from;
    }
    if (f.kind == "exec") {
        std::string s = "Control jumped to " + H(f.faultAddr) + ", which is not code";
        if (!f.insn.empty()) s += ", via `" + f.insn + "`";
        if (f.insn.rfind("ret", 0) == 0) s += ". The return address on the stack was corrupted (a stack overwrite earlier in the run).";
        else if (f.insn.rfind("jmp", 0) == 0 || f.insn.rfind("call", 0) == 0) s += ". A function pointer / jump-table entry held a bad value.";
        else s += ".";
        return s + from;
    }
    if (f.kind == "call" || f.kind == "vtable") {
        std::string s = f.kind == "vtable"
            ? "Controlled vtable pointer: the call at " + H(f.ip) + " reads through a vtable pointer supplied by " + (f.targetOrigin.empty() ? std::string("the input") : f.targetOrigin) + "."
            : "Controlled indirect call target: the call at " + H(f.ip) + " uses " + H(f.faultAddr) + ", which comes from " + (f.targetOrigin.empty() ? std::string("the input") : f.targetOrigin) + ".";
        if (f.kind == "vtable") s += " Slot +" + H((uint64_t)f.slotOff) + ".";
        return s + " The emulator stubs the call, so this is a control-flow primitive, not necessarily a fault.";
    }
    if (f.kind == "div0") return "Divide error (#DE): `" + (f.insn.empty() ? std::string("div") : f.insn) + "` divided by zero (or the quotient overflowed). The divisor is not checked.";
    if (f.kind == "hang") return "No return within the step budget (" + std::to_string(f.steps) + " instructions): an unbounded loop, "
                                 "or just a long path. Re-run with a larger --max-steps to tell them apart.";
    if (f.kind == "foreign.write") return "Write to memory the caller did not provide: " + H(f.faultAddr) + " (" + f.region
                                          + "), outside the function's own frame and every buffer passed in.";
    if (f.kind == "fault") return "The emulator stopped without a memory fault: " + f.why + ".";
    return f.why;
}

// ---- case / manifest JSON ---------------------------------------------------
namespace {
const char* KindName(Kind k) {
    switch (k) { case Kind::Int: return "int"; case Kind::U32: return "u32"; case Kind::Buf: return "buf";
                 case Kind::Str: return "str"; case Kind::Ptr: return "ptr"; case Kind::Same: return "same"; case Kind::Len: return "len"; }
    return "int";
}
Kind KindFrom(const std::string& s) {
    if (s == "u32") return Kind::U32; if (s == "buf") return Kind::Buf; if (s == "str") return Kind::Str;
    if (s == "ptr") return Kind::Ptr; if (s == "same") return Kind::Same; if (s == "len") return Kind::Len; return Kind::Int;
}
rmjson::Value ArgJson(const Input& in, const ArgSpec args[4], int i) {
    rmjson::Object o; o["kind"] = rmjson::Value(std::string(KindName(in.arg[i].kind)));
    if (in.arg[i].kind == Kind::Buf || in.arg[i].kind == Kind::Str) {
        o["len"] = rmjson::Value((long long)in.arg[i].bytes.size());
        o["declared"] = rmjson::Value((long long)args[i].len);
        o["eff"] = rmjson::Value((long long)EffLen(in, args, i));   // effective (mapped) length: the guard sits here
        o["hex"] = rmjson::Value(HexBytes(in.arg[i].bytes));
    } else if (in.arg[i].kind == Kind::Same || in.arg[i].kind == Kind::Len) {
        o["ref"] = rmjson::Value((long long)args[i].ref);
        if (in.arg[i].kind == Kind::Len) o["delta"] = rmjson::Value((long long)(int64_t)in.arg[i].value);
    } else {
        o["value"] = rmjson::Value(Hex(in.arg[i].value));
    }
    return rmjson::Value(o);
}
} // namespace

std::string DumpCase(const Finding& f, const ArgSpec args[4], const ProbeOptions& opt) {
    rmjson::Object o;
    o["case"] = rmjson::Value((long long)f.caseNo);
    o["module"] = rmjson::Value(f.module);
    o["rva"] = rmjson::Value(Hex(f.rva));
    o["signature"] = rmjson::Value(f.signature);
    o["kind"] = rmjson::Value(f.kind);
    o["region"] = rmjson::Value(f.region);
    if (!f.addressRegion.empty()) o["address_region"] = rmjson::Value(f.addressRegion);   // where the address landed, when provenance overrode the region
    o["fault_addr"] = rmjson::Value(Hex(f.faultAddr));
    o["ip"] = rmjson::Value(Hex(f.ip));
    o["hits"] = rmjson::Value((long long)f.hits);
    o["seed"] = rmjson::Value((long long)f.seed);
    o["steps"] = rmjson::Value((long long)f.steps);
    o["null_page"] = rmjson::Value(f.nullPage);
    o["high_place"] = rmjson::Value(f.input.highPlace);
    o["access"] = rmjson::Value(std::string(f.write ? "write" : "read"));
    o["size"] = rmjson::Value((long long)f.size);
    o["insn"] = rmjson::Value(f.insn);
    o["primitive"] = rmjson::Value(f.primitive);
    o["rank"] = rmjson::Value((long long)f.rank);
    if (!f.baseReg.empty()) { o["base_reg"] = rmjson::Value(f.baseReg); o["base"] = rmjson::Value(Hex(f.base)); }
    if (f.valueKnown) {
        o["value"] = rmjson::Value(Hex(f.value));
        if (!f.valueReg.empty()) o["value_reg"] = rmjson::Value(f.valueReg);
    }
    if (!f.valueOrigin.empty()) o["value_origin"] = rmjson::Value(f.valueOrigin);
    if (f.copy) {
        rmjson::Object c;
        c["op"] = rmjson::Value(f.copyName);
        c["dst"] = rmjson::Value(Hex(f.copyDst));
        c["src"] = rmjson::Value(f.copyName == "memset" ? Hex(f.copySrc) : Hex(f.copySrc));
        c["len"] = rmjson::Value(Hex(f.copyLen));
        if (!f.dstOrigin.empty()) c["dst_origin"] = rmjson::Value(f.dstOrigin);
        if (!f.srcOrigin.empty()) c["src_origin"] = rmjson::Value(f.srcOrigin);
        if (!f.lenOrigin.empty()) c["len_origin"] = rmjson::Value(f.lenOrigin);
        o["copy"] = rmjson::Value(c);
    }
    {
        rmjson::Object c;
        c["dst"] = rmjson::Value(f.controlledDst);
        c["src"] = rmjson::Value(f.controlledSrc);
        c["len"] = rmjson::Value(f.controlledLen);
        c["value"] = rmjson::Value(f.controlledValue);
        c["target"] = rmjson::Value(f.controlledTarget);
        o["controlled"] = rmjson::Value(c);
    }
    o["write_what_where"] = rmjson::Value(f.write && f.controlledDst && f.controlledValue);
    o["control_flow"] = rmjson::Value(f.controlledTarget && (f.kind == "exec" || f.kind == "pointer" || f.kind == "stack.smash" || f.kind == "call" || f.kind == "vtable"));
    o["cookie_bypass"] = rmjson::Value(f.cookieBypass);
    o["seed_dependent"] = rmjson::Value(f.seedDependent);
    if (!f.targetOrigin.empty()) o["target_origin"] = rmjson::Value(f.targetOrigin);
    if (!f.via.empty()) o["via"] = rmjson::Value(f.via);
    if (!f.offsetOrigin.empty()) o["offset_origin"] = rmjson::Value(f.offsetOrigin);
    if (f.fieldParent >= 0) {
        rmjson::Object fl;
        fl["parent"] = rmjson::Value((long long)f.fieldParent);
        fl["off"] = rmjson::Value((long long)f.fieldOff);
        fl["width"] = rmjson::Value((long long)f.fieldWidth);
        o["field"] = rmjson::Value(fl);
    }
    if (f.slotOff) o["slot_off"] = rmjson::Value((long long)f.slotOff);
    o["return_slot"] = rmjson::Value(f.returnSlot);
    o["cookie_slot"] = rmjson::Value(f.cookieSlot);
    o["cookie_protected"] = rmjson::Value(f.cookieProtected);
    o["full_overwrite"] = rmjson::Value(f.fullOverwrite);
    { rmjson::Array ch; for (size_t k = 0; k < f.chain.size(); ++k) { rmjson::Object c; c["call"] = rmjson::Value(Hex(f.chain[k]));
        if (k < f.chainTo.size()) c["to"] = rmjson::Value(Hex(f.chainTo[k])); ch.push_back(rmjson::Value(c)); } o["chain"] = rmjson::Value(ch); }
    o["origin"] = rmjson::Value(f.origin);
    o["explain"] = rmjson::Value(f.explain);
    o["why"] = rmjson::Value(f.why);
    rmjson::Object as;
    const char* rn[4] = { "rcx", "rdx", "r8", "r9" };
    for (int i = 0; i < 4; ++i) if (args[i].present) as[rn[i]] = ArgJson(f.input, args, i);
    o["args"] = rmjson::Value(as);
    if (!f.input.chase.empty()) {   // learned pointer-field children, so replay reconstructs the same pointer graph
        rmjson::Array ch;
        for (auto& cb : f.input.chase) {
            rmjson::Object c; c["parent"] = rmjson::Value((long long)cb.parent); c["off"] = rmjson::Value((long long)cb.off);
            c["len"] = rmjson::Value((long long)cb.len); c["hex"] = rmjson::Value(HexBytes(cb.bytes));
            ch.push_back(rmjson::Value(c));
        }
        o["chase"] = rmjson::Value(ch);
    }
    rmjson::Object sh; sh["before"] = rmjson::Value((long long)f.shrinkBefore); sh["after"] = rmjson::Value((long long)f.shrinkAfter);
    o["shrink"] = rmjson::Value(sh);
    // the run configuration, so replay reproduces under the same options rather than the defaults (P0.1)
    {
        rmjson::Object op;
        op["max_steps"] = rmjson::Value((long long)opt.maxSteps);
        op["strict_memory"] = rmjson::Value(opt.strictMem);
        op["follow"] = rmjson::Value(opt.followCalls);
        op["follow_depth"] = rmjson::Value((long long)opt.followDepth);
        op["chase"] = rmjson::Value(opt.chase);
        op["chase_depth"] = rmjson::Value((long long)opt.chaseDepth);
        if (!opt.moduleSha.empty()) op["sha16"] = rmjson::Value(opt.moduleSha);
        if (!opt.fixedReg.empty()) {
            rmjson::Array fr; for (auto& [idx, v] : opt.fixedReg) { rmjson::Object e; e["gpr"] = rmjson::Value((long long)idx); e["value"] = rmjson::Value(Hex(v)); fr.push_back(rmjson::Value(e)); }
            op["fixed_regs"] = rmjson::Value(fr);
        }
        if (!opt.fixedMem.empty()) {
            rmjson::Array fm; for (auto& [va, bytes] : opt.fixedMem) { rmjson::Object e; e["va"] = rmjson::Value(Hex(va)); e["hex"] = rmjson::Value(HexBytes(bytes)); fm.push_back(rmjson::Value(e)); }
            op["fixed_mem"] = rmjson::Value(fm);
        }
        o["options"] = rmjson::Value(op);
    }
    o["repro"] = rmjson::Value(f.repro);
    return rmjson::Dump(rmjson::Value(o));
}

bool ParseCase(const std::string& json, Input& in, ArgSpec args[4], std::string& signature, std::string& err) {
    rmjson::Value v; if (!rmjson::Parse(json, v, err)) return false;
    signature = v["signature"].str();
    in.seed = (uint64_t)v["seed"].num(1);
    in.highPlace = v["high_place"].boolean(false);
    const rmjson::Value& as = v["args"];
    const char* rn[4] = { "rcx", "rdx", "r8", "r9" };
    for (int i = 0; i < 4; ++i) {
        const rmjson::Value& a = as[rn[i]];
        if (!a.isObj()) { args[i].present = false; continue; }
        args[i].present = true;
        args[i].kind = KindFrom(a["kind"].str("int"));
        in.arg[i].kind = args[i].kind;
        if (args[i].kind == Kind::Buf || args[i].kind == Kind::Str) {
            args[i].len = (uint32_t)a["declared"].num(a["len"].num(0));
            in.arg[i].bytes = FromHex(a["hex"].str());
            // effective (mapped) length; absent in old files -> use the declared capacity (UINT32_MAX sentinel)
            if (a["eff"].isNum()) in.argLen[i] = (uint32_t)a["eff"].num((double)args[i].len);
            else in.argLen[i] = 0xFFFFFFFFu;
        } else if (args[i].kind == Kind::Same || args[i].kind == Kind::Len) {
            args[i].ref = (int)a["ref"].num(-1);
            in.arg[i].value = (uint64_t)(int64_t)a["delta"].num(0);
        } else {
            in.arg[i].value = strtoull(a["value"].str("0").c_str(), nullptr, 0);
        }
    }
    in.chase.clear();
    const rmjson::Value& ch = v["chase"];
    for (size_t k = 0; k < ch.size(); ++k) {
        ChaseBuf cb; cb.parent = (int)ch[k]["parent"].num(0); cb.off = (uint32_t)ch[k]["off"].num(0);
        cb.len = (uint32_t)ch[k]["len"].num(0); cb.bytes = FromHex(ch[k]["hex"].str());
        in.chase.push_back(std::move(cb));
    }
    return true;
}

bool ParseCaseConfig(const std::string& json, CaseConfig& cfg) {
    rmjson::Value v; std::string err;
    if (!rmjson::Parse(json, v, err) || !v["options"].isObj()) return false;
    const rmjson::Value& op = v["options"];
    cfg.present = true;
    cfg.maxSteps = (uint64_t)op["max_steps"].num((double)cfg.maxSteps);
    cfg.strictMem = op["strict_memory"].boolean(cfg.strictMem);
    cfg.followCalls = op["follow"].boolean(cfg.followCalls);
    cfg.followDepth = (int)op["follow_depth"].num((double)cfg.followDepth);
    cfg.chase = op["chase"].boolean(cfg.chase);
    cfg.chaseDepth = (int)op["chase_depth"].num((double)cfg.chaseDepth);
    cfg.moduleSha = op["sha16"].str();
    const rmjson::Value& fr = op["fixed_regs"];
    for (size_t k = 0; k < fr.size(); ++k) cfg.fixedReg.push_back({ (int)fr[k]["gpr"].num(0), strtoull(fr[k]["value"].str("0").c_str(), nullptr, 0) });
    const rmjson::Value& fm = op["fixed_mem"];
    for (size_t k = 0; k < fm.size(); ++k) cfg.fixedMem.push_back({ strtoull(fm[k]["va"].str("0").c_str(), nullptr, 0), FromHex(fm[k]["hex"].str()) });
    return true;
}

// ---- the search -------------------------------------------------------------
namespace {
int BufBytes(const Input& in, const ArgSpec args[4]) {   // total effective (mapped) buffer bytes (for shrink reporting)
    int n = 0; for (int i = 0; i < 4; ++i) if (args[i].present && (args[i].kind == Kind::Buf || args[i].kind == Kind::Str)) n += (int)EffLen(in, args, i); return n;
}
bool AnyArgPresent(const ArgSpec args[4]) { for (int i = 0; i < 4; ++i) if (args[i].present) return true; return false; }
} // namespace

// Load extra seed cases from --corpus directories (and, with --resume, outDir): *.json cases (ParseCase) and
// *.bin buffers (the first buffer argument's content). File names are sorted so the order is deterministic (P0.6).
std::vector<Input> LoadCorpus(const ProbeOptions& opt) {
    std::vector<Input> out;
    int bufIdx = -1; for (int i = 0; i < 4; ++i) if (opt.args[i].present && (opt.args[i].kind == Kind::Buf || opt.args[i].kind == Kind::Str)) { bufIdx = i; break; }
    std::vector<std::string> dirs = opt.corpusDirs;
    if (opt.resume && !opt.outDir.empty()) dirs.push_back(opt.outDir);
    for (const auto& dir : dirs) {
        std::error_code ec;
        std::vector<std::string> files;
        for (auto& e : fs::directory_iterator(dir, ec)) {
            if (!e.is_regular_file()) continue;
            std::string ext = e.path().extension().string();
            if (ext == ".json" || ext == ".bin") files.push_back(e.path().string());
        }
        if (ec) continue;
        std::sort(files.begin(), files.end());
        for (const auto& fp : files) {
            bool isJson = fp.size() >= 5 && fp.compare(fp.size() - 5, 5, ".json") == 0;
            std::ifstream f(fp, std::ios::binary);
            if (!f) continue;
            if (isJson) {
                if (fp.size() >= 8 && fp.compare(fp.size() - 8, 8, "run.json") == 0) continue;   // not a case file
                std::string js((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
                Input in; ArgSpec a[4] = {}; std::string sig, err;
                if (ParseCase(js, in, a, sig, err) && AnyArgPresent(a)) out.push_back(std::move(in));
            } else if (bufIdx >= 0) {
                std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
                if (bytes.size() > opt.args[bufIdx].len) continue;   // must fit the declared capacity
                Input in; in.seed = opt.seed;
                for (int i = 0; i < 4; ++i) if (opt.args[i].present) { in.arg[i].kind = opt.args[i].kind; if (opt.args[i].kind == Kind::Buf || opt.args[i].kind == Kind::Str) in.arg[i].bytes.assign(opt.args[i].len, 0); }
                in.arg[bufIdx].bytes = std::move(bytes);
                out.push_back(std::move(in));
            }
        }
    }
    return out;
}

ProbeResult Run(const ProbeOptions& opt) {
    ProbeResult res;
    using Clock = std::chrono::steady_clock;
    auto t0 = Clock::now();
    auto timeUp = [&]() { return opt.maxMs > 0 && std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count() >= (long long)opt.maxMs; };

    std::set<uint64_t> seenPcs;
    std::map<std::string, size_t> sigMap;      // signature -> index into res.findings
    std::vector<Input> corpus;                 // FIFO retained cases
    std::vector<char> pinned;                  // parallel: a fault case is pinned (never evicted)

    // pointer-field schema, learned on the fly: when a buffer field is dereferenced as a pointer, we add it here and
    // from then on every input carries a child buffer there, so the search explores past the dereference (chase).
    std::vector<Field> schemaFields;           // the learned fields, in order (parent may be a prior chase buffer -> chains)
    std::function<int(int)> depthOf = [&](int parent) -> int {
        if (parent < 4) return 0;
        int c = parent - 4;
        return (c >= 0 && c < (int)schemaFields.size()) ? depthOf(schemaFields[c].parent) + 1 : 0;
    };
    // ensure `in` carries one child buffer per learned field (appending zero-filled ones), keeping any bytes it already has
    auto applySchema = [&](Input& in) {
        if (in.chase.size() > schemaFields.size()) in.chase.resize(schemaFields.size());
        for (size_t k = 0; k < schemaFields.size(); ++k) {
            if (k >= in.chase.size()) in.chase.push_back({});
            ChaseBuf& cb = in.chase[k];
            cb.parent = schemaFields[k].parent; cb.off = schemaFields[k].off; cb.len = opt.chaseLen;
            if (cb.bytes.size() != opt.chaseLen) cb.bytes.resize(opt.chaseLen, 0);
        }
    };

    auto retain = [&](const Input& in, bool pin) {
        corpus.push_back(in); pinned.push_back(pin ? 1 : 0); res.retained++;
        if ((int)corpus.size() > opt.maxCorpus) {
            for (size_t k = 0; k < corpus.size(); ++k) if (!pinned[k]) { corpus.erase(corpus.begin() + k); pinned.erase(pinned.begin() + k); break; }
        }
    };

    auto consider = [&](const Input& in, int caseNo) -> bool {
        Outcome oc; std::string err;
        if (!opt.runOne(in, oc, err)) { res.err = err; return false; }
        res.cases++;
        if (opt.onCase) opt.onCase(caseNo, in, oc);
        bool novel = false;
        for (uint64_t p : oc.pcs) if (seenPcs.insert(p).second) { novel = true; res.newInsns++; }
        bool newSig = false;
        if (!oc.kind.empty() && oc.kind != "unsupported") {
            auto it = sigMap.find(oc.signature);
            if (it == sigMap.end()) {
                newSig = true;
                Finding f;
                f.module = opt.module; f.rva = opt.rva;
                f.signature = oc.signature; f.kind = oc.kind; f.region = oc.region; f.addressRegion = oc.addressRegion;
                f.faultAddr = oc.faultAddr; f.ip = oc.ip; f.steps = oc.steps; f.seed = in.seed; f.nullPage = oc.nullPage;
                f.caseNo = caseNo; f.input = in; f.hits = 1;
                f.size = oc.size; f.write = oc.write; f.insn = oc.insn; f.baseReg = oc.baseReg; f.base = oc.base;
                f.chain = oc.chain; f.chainTo = oc.chainTo; f.why = oc.why;
                sigMap[oc.signature] = res.findings.size();
                res.findings.push_back(std::move(f));
            } else {
                res.findings[it->second].hits++;
            }
        } else if (oc.kind == "unsupported") {
            res.unsupported++;
        }
        // A call whose target (or the vtable pointer it reads) is an input field is a control-flow
        // primitive even when the emulator stubs the call instead of faulting.
        for (auto& c : oc.calls) {
            if (!c.imp.empty() || !c.target || c.tail) continue;
            FieldLoc ft {}, fb {};
            bool hasT = LocateField(c.target, in, opt.args, ft);
            bool hasB = c.base && LocateField(c.base, in, opt.args, fb);
            if (!hasT && !hasB) continue;
            const char* kind = hasT ? "call" : "vtable";
            int fp = hasT ? ft.parent : fb.parent;
            uint32_t fo = hasT ? ft.off : fb.off, fw = hasT ? ft.width : fb.width;
            uint64_t tv = hasT ? c.target : c.base;
            std::string to = OriginOf(tv, in, opt.args);
            if (to.empty()) to = OffsetOrigin(tv, in, opt.args);
            std::string sig = std::string(kind) + ":" + (opt.nameAt ? opt.nameAt(c.ip) : Hex(c.ip)) + ":" + std::to_string(fp) + ":" + Hex(fo);
            auto it = sigMap.find(sig);
            if (it != sigMap.end()) { res.findings[it->second].hits++; continue; }
            newSig = true;
            Finding f;
            f.module = opt.module; f.rva = opt.rva; f.signature = sig;
            f.kind = kind; f.region = hasT ? "call" : "vtable"; f.primitive = "exec"; f.rank = 5;
            f.faultAddr = tv; f.ip = c.ip; f.steps = oc.steps; f.seed = in.seed;
            f.caseNo = caseNo; f.input = in; f.hits = 1; f.insn = hasT ? "call" : "call [mem]";
            f.targetOrigin = to; f.controlledTarget = true; f.fieldParent = fp; f.fieldOff = fo; f.fieldWidth = fw;
            f.slotOff = hasT ? 0 : c.slotOff;
            f.baseReg = c.baseReg; f.base = c.base;
            f.cookieBypass = true;   // control through a call target, not the return/cookie slot
            f.chain = oc.chain; f.chainTo = oc.chainTo;
            sigMap[sig] = res.findings.size();
            res.findings.push_back(std::move(f));
        }
        // chase: the fault came from dereferencing a pointer whose value is a field of an input buffer. Point that field
        // at a fresh child buffer and keep that case in the corpus, so the search explores past the dereference.
        if (opt.chase && (int)schemaFields.size() < opt.maxChase && !oc.kind.empty()
            && (oc.kind == "pointer" || oc.kind == "exec" || oc.kind.rfind("oob.", 0) == 0 || oc.kind.rfind("null.", 0) == 0)) {
            uint64_t pv = oc.baseReg.empty() ? oc.faultAddr : oc.base;
            bool found = false; Field fld = TraceField(pv, in, opt.args, found);
            if (found && depthOf(fld.parent) < opt.chaseDepth
                && std::find(schemaFields.begin(), schemaFields.end(), fld) == schemaFields.end()) {
                schemaFields.push_back(fld);
                Input inflated = in; applySchema(inflated);
                retain(inflated, true);   // pinned: this is the seed for exploring past the pointer
                return true;
            }
        }
        if (newSig || novel) retain(in, newSig);
        return true;
    };

    // 1) the seed table -- corpus / resume cases first (P0.6), then the built-in seeds
    std::vector<Input> seeds = LoadCorpus(opt);
    res.corpusSeeds = (int)seeds.size();
    { auto builtin = SeedTable(opt); for (auto& s : builtin) seeds.push_back(std::move(s)); }
    int caseNo = 0;
    for (auto& s : seeds) { if (!consider(s, caseNo++)) return res; if (timeUp()) break; }

    // 2) the search loop
    Rng rng(opt.seed ^ 0x50524F4245ull /* "PROBE" */);
    for (; caseNo < opt.cases && !timeUp(); ++caseNo) {
        Input in;
        if (!corpus.empty() && rng.chance(0.8)) in = corpus[rng.below((uint32_t)corpus.size())];
        else in = seeds[rng.below((uint32_t)seeds.size())];
        applySchema(in);   // carry the learned pointer-field children (schema may have grown since this case was retained)
        int nT = rng.chance(0.2) ? 2 : 1;
        for (int t = 0; t < nT; ++t) { for (int tries = 0; tries < 6; ++tries) if (Transform(in, opt.args, rng)) break; }
        Repair(in, opt.args);
        if (!consider(in, caseNo)) return res;
    }

    // 3) shrink each finding (bounded by maxMs)
    auto sigOf = [&](const Input& in, std::string& sig) -> bool {
        Outcome oc; std::string err;
        if (!opt.runOne(in, oc, err)) return false;
        sig = oc.signature; return true;
    };
    for (auto& f : res.findings) {
        f.shrinkBefore = BufBytes(f.input, opt.args);
        f.shrinkAfter = f.shrinkBefore;
        if (opt.shrinkRounds <= 0 || f.kind == "unsupported") { continue; }
        std::string want; if (!sigOf(f.input, want) || want != f.signature) { continue; }   // can't reproduce: leave it alone
        for (int round = 0; round < opt.shrinkRounds && !timeUp(); ++round) {
            bool changed = false;
            // integer args -> 0, 1, -1
            for (int i = 0; i < 4; ++i) {
                if (!opt.args[i].present) continue;
                Kind k = opt.args[i].kind;
                if (k != Kind::Int && k != Kind::U32 && k != Kind::Ptr) continue;
                uint64_t orig = f.input.arg[i].value;
                for (uint64_t cand : { (uint64_t)0, (uint64_t)1, (uint64_t)-1 }) {
                    if (cand == orig) continue;
                    f.input.arg[i].value = (k == Kind::U32) ? (cand & 0xFFFFFFFFull) : cand;
                    std::string s; if (sigOf(f.input, s) && s == f.signature) { orig = f.input.arg[i].value; changed = true; break; }
                    f.input.arg[i].value = orig;
                }
            }
            // buffer bytes -> 0x00 then 0xFF
            for (int i = 0; i < 4; ++i) {
                if (!opt.args[i].present || (opt.args[i].kind != Kind::Buf && opt.args[i].kind != Kind::Str)) continue;
                auto& b = f.input.arg[i].bytes;
                for (size_t j = 0; j < b.size(); ++j) {
                    if (opt.args[i].kind == Kind::Str && j + 1 == b.size()) continue;   // keep the terminator
                    uint8_t orig = b[j];
                    for (uint8_t cand : { (uint8_t)0x00, (uint8_t)0xFF }) {
                        if (cand == orig) continue;
                        b[j] = cand;
                        std::string s; if (sigOf(f.input, s) && s == f.signature) { orig = cand; changed = true; break; }
                        b[j] = orig;
                    }
                }
            }
            // shrink the EFFECTIVE (mapped) length: move the guard in. The buffer's declared capacity and content
            // stay; only how much is mapped changes, so a smaller reproducing size is the genuinely minimal one.
            for (int i = 0; i < 4; ++i) {
                if (!opt.args[i].present || (opt.args[i].kind != Kind::Buf && opt.args[i].kind != Kind::Str)) continue;
                uint32_t n0 = EffLen(f.input, opt.args, i);
                uint32_t orig = f.input.argLen[i];
                for (uint32_t cand : { n0 ? n0 - 1 : 0u, n0 / 2, n0 / 4 }) {
                    if (cand >= n0 || cand == 0) continue;
                    f.input.argLen[i] = cand;
                    std::string s; if (sigOf(f.input, s) && s == f.signature) { orig = cand; changed = true; break; }
                    f.input.argLen[i] = orig;
                }
            }
            if (!changed) break;
        }
        f.shrinkAfter = BufBytes(f.input, opt.args);
    }

    // 3b) the facts of each finding come from its (shrunk) stored input, so the case file, the explanation and a
    // replay all agree; then say where a bad pointer came from and what the fault means.
    for (auto& f : res.findings) {
        Outcome oc; std::string err;
        if (f.kind != "unsupported" && opt.runOne(f.input, oc, err) && oc.signature == f.signature) {
            f.faultAddr = oc.faultAddr; f.ip = oc.ip; f.steps = oc.steps; f.nullPage = oc.nullPage;
            f.size = oc.size; f.write = oc.write; f.insn = oc.insn; f.baseReg = oc.baseReg; f.base = oc.base;
            f.valueKnown = oc.valueKnown; f.value = oc.value; f.valueReg = oc.valueReg;
            f.copy = oc.copy; f.copyName = oc.copyName; f.copyDst = oc.copyDst; f.copySrc = oc.copySrc; f.copyLen = oc.copyLen;
            f.returnSlot = oc.returnSlot; f.cookieSlot = oc.cookieSlot; f.cookieProtected = oc.cookieProtected;
            f.primitive = oc.primitive;
            f.chain = oc.chain; f.chainTo = oc.chainTo; f.why = oc.why;
        }
        if (f.primitive.empty()) {
            if (f.kind.rfind("null.", 0) == 0) f.primitive = "null";
            else if (f.kind == "exec" || f.kind == "pointer" || f.kind == "div0") f.primitive = "exec";
            else if (f.kind == "hang") f.primitive = "hang";
            else if (f.copy) f.primitive = "copy";
            else f.primitive = f.write ? "write" : "read";
        }
        // pointer provenance (existing) plus the operands that make the fault a read/write/copy primitive
        f.origin = OriginOf(f.base, f.input, opt.args);
        if (f.origin.empty() && (f.kind == "exec" || f.kind == "pointer")) f.origin = OriginOf(f.faultAddr, f.input, opt.args);
        if (f.kind != "call" && f.kind != "vtable")
            f.targetOrigin = f.kind == "exec" || f.kind == "pointer" ? OriginOf(f.faultAddr, f.input, opt.args) : "";
        if (f.kind == "stack.smash" && f.valueKnown) f.targetOrigin = OriginOf(f.value, f.input, opt.args);
        f.controlledTarget = !f.targetOrigin.empty() || f.kind == "call" || f.kind == "vtable";
        if (!f.insn.empty()) {
            if (f.insn.rfind("ret", 0) == 0) f.via = "ret";
            else if (f.insn.rfind("jmp", 0) == 0) f.via = "jmp";
            else if (f.insn.rfind("call", 0) == 0) f.via = "call";
        }
        f.fullOverwrite = f.kind == "stack.smash" && f.size >= 8;
        if (f.copy) {
            f.dstOrigin = OriginOf(f.copyDst, f.input, opt.args);
            f.srcOrigin = f.copyName == "memset" ? OffsetOrigin(f.copySrc, f.input, opt.args) : OriginOf(f.copySrc, f.input, opt.args);
            f.lenOrigin = OffsetOrigin(f.copyLen, f.input, opt.args);
            f.controlledDst = !f.dstOrigin.empty();
            f.controlledSrc = !f.srcOrigin.empty();
            f.controlledLen = !f.lenOrigin.empty();
            f.controlledValue = f.controlledSrc;   // a copy writes the source bytes
            if (f.kind == "stack.smash" && f.targetOrigin.empty()) f.targetOrigin = f.srcOrigin;
            if (f.kind == "stack.smash") f.controlledTarget = !f.targetOrigin.empty();
        } else if (f.write) {
            f.dstOrigin = OriginOf(f.base, f.input, opt.args);
            if (f.valueKnown) {
                if (f.valueReg.empty()) f.valueOrigin = "an immediate";
                else { f.valueOrigin = OriginOf(f.value, f.input, opt.args); if (f.valueOrigin.empty()) f.valueOrigin = "a computed value"; }
            }
            f.controlledDst = !f.dstOrigin.empty();
            f.controlledValue = f.valueKnown && !f.valueReg.empty() && f.valueOrigin.rfind("the ", 0) == 0;
        }
        if (f.region.rfind("arg", 0) == 0) {
            int i = f.region[3] - '0';
            uint64_t va = BufferVA(i, EffLen(f.input, opt.args, i), f.input.highPlace);
            int64_t off = (int64_t)(f.faultAddr - va);
            if (off >= 0) f.offsetOrigin = OffsetOrigin((uint64_t)off, f.input, opt.args);
        }
        bool argBase = (f.baseReg == "rcx" && opt.args[0].present) || (f.baseReg == "rdx" && opt.args[1].present)
                    || (f.baseReg == "r8" && opt.args[2].present) || (f.baseReg == "r9" && opt.args[3].present);
        f.seedDependent = f.kind != "hang" && f.kind != "unsupported" && f.kind != "stack.smash"
                       && !argBase && f.origin.empty() && f.targetOrigin.empty()
                       && !f.controlledDst && !f.controlledSrc && !f.controlledLen && !f.controlledValue;
        if (!f.targetOrigin.empty() || f.controlledTarget) {
            FieldLoc fl; uint64_t fv = f.valueKnown ? f.value : f.faultAddr;
            if (LocateField(fv, f.input, opt.args, fl)) { f.fieldParent = fl.parent; f.fieldOff = fl.off; f.fieldWidth = fl.width; }
        }
        f.cookieBypass = f.controlledTarget && !f.returnSlot && !f.cookieSlot
                      && (f.kind == "exec" || f.kind == "pointer" || f.kind == "call" || f.kind == "vtable");
        f.rank = RankOf(f);
        f.explain = Explain(f, opt);
        std::string prov;
        if (f.controlledDst) prov += " The destination matches input data.";
        if (f.controlledValue) prov += " The stored value matches input data.";
        if (f.controlledSrc) prov += " The copy source matches input data.";
        if (f.controlledLen) prov += " The copy length matches input data.";
        if (f.controlledTarget) prov += " The control-flow target matches input data.";
        if (!f.offsetOrigin.empty()) prov += " The offset matches " + f.offsetOrigin + ".";
        if (!prov.empty()) f.explain += prov;
    }

    // 4) write the store
    std::error_code ec; fs::create_directories(opt.outDir, ec);
    {
        std::ofstream mf(opt.outDir + "/manifest.jsonl", std::ios::trunc);
        int idx = 1;
        for (auto& f : res.findings) {
            char fn[32]; snprintf(fn, sizeof fn, "case-%04d.json", idx);
            f.repro = "reverseme probe replay " + opt.module + " " + opt.outDir + "/" + fn;
            std::ofstream cf(opt.outDir + "/" + fn, std::ios::trunc);
            cf << DumpCase(f, opt.args, opt) << "\n";
            // manifest line: a compact summary
            rmjson::Object m;
            m["file"] = rmjson::Value(std::string(fn));
            m["signature"] = rmjson::Value(f.signature);
            m["kind"] = rmjson::Value(f.kind);
            m["region"] = rmjson::Value(f.region);
            m["ip"] = rmjson::Value(Hex(f.ip));
            m["fault_addr"] = rmjson::Value(Hex(f.faultAddr));
            m["hits"] = rmjson::Value((long long)f.hits);
            if (opt.nameAt) m["at"] = rmjson::Value(opt.nameAt(f.ip));
            m["insn"] = rmjson::Value(f.insn);
            m["explain"] = rmjson::Value(f.explain);
            mf << rmjson::Dump(rmjson::Value(m)) << "\n";
            ++idx;
        }
    }
    {
        std::ofstream rf(opt.outDir + "/run.json", std::ios::trunc);
        rmjson::Object o;
        o["module"] = rmjson::Value(opt.module);
        o["pe"] = rmjson::Value(opt.pePath);
        o["rva"] = rmjson::Value(Hex(opt.rva));
        o["fn"] = rmjson::Value(opt.fnName);
        o["seed"] = rmjson::Value((long long)opt.seed);
        o["cases"] = rmjson::Value((long long)res.cases);
        o["corpus_seeds"] = rmjson::Value((long long)res.corpusSeeds);
        o["retained"] = rmjson::Value((long long)res.retained);
        o["new_insns"] = rmjson::Value((long long)res.newInsns);
        o["faults"] = rmjson::Value((long long)res.findings.size());
        o["unsupported"] = rmjson::Value((long long)res.unsupported);
        rf << rmjson::Dump(rmjson::Value(o)) << "\n";
    }
    return res;
}

// ---- selftest ---------------------------------------------------------------
bool SelfTest(std::string& report) {
    bool ok = true;
    auto check = [&](bool cond, const std::string& name) { report += (cond ? "  ok   " : "  FAIL ") + name + "\n"; if (!cond) ok = false; };

    // a representative argument model: a buffer, its length, and two ints
    ArgSpec args[4];
    args[0] = { Kind::Buf, 64, -1, true };
    args[1] = { Kind::Len, 0, 0, true };
    args[2] = { Kind::Int, 0, -1, true };
    args[3] = { Kind::Int, 0, -1, true };
    ProbeOptions opt; for (int i = 0; i < 4; ++i) opt.args[i] = args[i];
    opt.seed = 1; opt.cases = 50; opt.base = 0x180000000ull; opt.module = "x"; opt.fnName = "f";
    opt.nameAt = [](uint64_t ip) { return "f+" + Hex(ip); };

    // generator determinism: the same seed and model give byte-identical seed tables
    {
        auto a = SeedTable(opt), b = SeedTable(opt);
        bool same = a.size() == b.size();
        for (size_t i = 0; same && i < a.size(); ++i)
            same = a[i].arg[0].bytes == b[i].arg[0].bytes && a[i].arg[2].value == b[i].arg[2].value && a[i].highPlace == b[i].highPlace;
        check(same && !a.empty(), "generator is deterministic (" + std::to_string(a.size()) + " seeds)");
    }

    // buffer placement: the run, both guards, and the boundary access land in the right regions
    {
        uint64_t rs = ArgRunStart(0), rl = ArgRunLen(64);
        bool a = RegionOf(rs, opt.base, 0x20000000, args) == "arg0";           // the buffer run
        bool b = RegionOf(rs - 1, opt.base, 0x20000000, args) == "arg0";       // lower guard attributed to arg0
        bool c = RegionOf(rs + rl, opt.base, 0x20000000, args) == "arg0";      // upper guard attributed to arg0
        bool d = RegionOf(0x18, 0, 0, args) == "null";                         // small pointer
        bool e = RegionOf(kStackTop - 0x10, 0, 0, args) == "stack";
        check(a && b && c && d && e, "placement / region attribution");
        bool hi = BufferVA(0, 64, true) == rs + rl - 64;                       // high placement ends at the run end
        bool lo = BufferVA(0, 64, false) == rs;                                // low placement at the run start
        check(hi && lo, "buffer placement alternates by case");
    }

    // transforms preserve validity: str terminator, buffers stay within the declared length, same/len bound
    {
        ArgSpec sargs[4];
        sargs[0] = { Kind::Str, 32, -1, true };
        sargs[1] = { Kind::Same, 0, 0, true };
        sargs[2] = { Kind::Len, 0, 0, true };
        sargs[3] = { Kind::Int, 0, -1, true };
        Input in; for (int i = 0; i < 4; ++i) in.arg[i].kind = sargs[i].kind;
        in.arg[0].bytes.assign(32, 0x41); in.arg[0].bytes.back() = 0;
        Rng r(7); bool good = true;
        for (int k = 0; k < 2000; ++k) {
            Transform(in, sargs, r); Repair(in, sargs);
            if (!in.arg[0].bytes.empty() && in.arg[0].bytes.back() != 0) { good = false; break; }   // terminator kept
            if (in.arg[0].bytes.size() > 32) { good = false; break; }                               // within declared length
        }
        // Place resolves same: to the buffer VA and len: to its length
        Placement pl = Place(in, sargs);
        uint64_t bufVa = BufferVA(0, 32, in.highPlace);
        bool same = false, lenOk = false;
        for (auto& [idx, val] : pl.regs) { if (idx == kGprIdx[1]) same = (val == bufVa); if (idx == kGprIdx[2]) lenOk = (val == in.arg[0].bytes.size()); }
        check(good, "transforms keep str terminator and buffer length");
        check(same && lenOk, "same:/len: resolve to the buffer VA and length");
    }

    // classifier: synthetic outcomes map to the expected class and signature
    {
        // an input whose arg0 is a 64-byte buffer, for provenance checks
        Input cin; for (int i = 0; i < 4; ++i) cin.arg[i].kind = args[i].kind; cin.arg[0].bytes.assign(64, 0);
        auto cl = [&](uint64_t fa, uint64_t ip, const std::string& why, uint64_t endKind, const std::string& baseReg = "", uint64_t base = 0) {
            Outcome oc; oc.faultAddr = fa; oc.ip = ip; oc.baseReg = baseReg; oc.base = base;
            Classify(oc, opt, cin, {}, why, endKind);
            return oc;
        };
        uint64_t rs = ArgRunStart(0), rl = ArgRunLen(64);
        auto o1 = cl(rs + rl, 0x1a4, "out-of-range read of 0x... at ip 0x1a4", END_FAULT, "rcx", rs);   // base is arg0's register -> arg0
        auto o2 = cl(0x18, 0x220, "out-of-range write of 0x18 at ip 0x220", END_FAULT);
        auto o3 = cl(0, 0x2f0, "step budget", END_TIMEOUT);
        auto o4 = cl(0xdead0000ull, 0x300, "execution at unmapped address 0x... (ip 0x300)", END_FAULT);
        check(o1.kind == "oob.read" && o1.region == "arg0", "classifier: oob.read in arg0 (" + o1.signature + ")");
        check(o2.kind == "null.write" && o2.region == "null", "classifier: null.write (" + o2.signature + ")");
        check(o3.kind == "hang", "classifier: hang (" + o3.signature + ")");
        check(o4.kind == "exec", "classifier: exec (" + o4.signature + ")");
        auto o5 = cl(0, 0x400, "unsupported", END_UNSUPPORTED);
        check(o5.kind == "unsupported", "classifier: unsupported");
        auto o6 = cl(0, 0x410, "out-of-range read of 0x0 at ip 0x410", END_FAULT);
        check(o6.kind == "null.read", "classifier: a read of address 0 is a NULL read, not a generic fault (" + o6.kind + ")");
        auto o7 = cl(kStackTop - 8, 0x420, "return address overwritten at 0x7FF0000FFFF8 (ip 0x420)", END_FAULT);
        check(o7.kind == "stack.smash", "classifier: a write over the return address is stack.smash (" + o7.kind + ")");
        auto o8 = cl(0, 0x430, "interrupt 0", END_HALT);
        check(o8.kind == "div0", "classifier: #DE is div0 (" + o8.kind + ")");
        // provenance (P0.3): a seeded register (r8, not arg0's rcx) that lands in arg0's guard is a wild access,
        // reported as `register`, not an arg0 overrun -- with arg0 kept as the secondary address_region.
        auto o9 = cl(rs - 0x40, 0x440, "out-of-range read of 0x... at ip 0x440", END_FAULT, "r8", rs - 0x40);
        check(o9.kind == "oob.read" && o9.region == "register" && o9.addressRegion == "arg0",
              "classifier: a seeded register in arg0's guard is `register`, not arg0 (" + o9.region + "/" + o9.addressRegion + ")");
    }

    // origin + explanation: a pointer planted in the input is traced back to its offset, and the text says what happened
    {
        Input in; in.seed = 1;
        for (int i = 0; i < 4; ++i) in.arg[i].kind = args[i].kind;
        in.arg[0].bytes.assign(64, 0);
        uint64_t planted = 0x4142434445464748ull;
        for (int k = 0; k < 8; ++k) in.arg[0].bytes[0x10 + k] = (uint8_t)(planted >> (8 * k));
        std::string o = OriginOf(planted, in, args);
        check(o.find("offset 0x10") != std::string::npos && o.find("rcx") != std::string::npos, "origin: planted pointer found at offset 0x10 (" + o + ")");
        check(OriginOf(0, in, args).empty(), "origin: small values are not evidence");
        Finding f; f.kind = "null.read"; f.region = "null"; f.faultAddr = 8; f.size = 8; f.baseReg = "rax"; f.base = 0; f.input = in;
        std::string e = Explain(f, opt);
        check(e.find("NULL") != std::string::npos && e.find("rax") != std::string::npos && e.find("an 8-byte read") != std::string::npos,
              "explain: NULL read names the register and size (" + e + ")");
        Finding g; g.kind = "oob.write"; g.region = "arg0"; g.size = 1; g.write = true; g.input = in;
        g.faultAddr = BufferVA(0, args[0].len, in.highPlace) + 64;
        std::string e2 = Explain(g, opt);
        check(e2.find("rcx+0x40") != std::string::npos && e2.find("only 64 bytes") != std::string::npos, "explain: overrun gives the offset and buffer size (" + e2 + ")");
    }

    // chase (pointer-field) seeding: a planted pointer value is traced to its field, and the child buffer is placed
    {
        Input in; in.seed = 1;
        for (int i = 0; i < 4; ++i) in.arg[i].kind = args[i].kind;
        in.arg[0].bytes.assign(64, 0);
        uint64_t p = 0x4142434445464748ull;
        for (int k = 0; k < 8; ++k) in.arg[0].bytes[0x10 + k] = (uint8_t)(p >> (8 * k));
        bool found = false; Field fld = TraceField(p, in, args, found);
        check(found && fld.parent == 0 && fld.off == 0x10, "chase: a dereferenced field is traced to (arg0, 0x10)");
        // inflate the field and confirm Place maps the child and patches the parent to its VA
        in.chase.push_back({ 0, 0x10, 128, std::vector<uint8_t>(128, 0) });
        Placement pl = Place(in, args);
        uint64_t childVA = ChaseRunStart(0);
        bool mappedChild = false; for (auto& [lo, hi] : pl.ranges) if (lo == childVA) mappedChild = true;
        uint64_t parentVA = BufferVA(0, args[0].len, in.highPlace);
        bool patched = false;
        for (auto& [va, bytes] : pl.mem) if (va == parentVA + 0x10 && bytes.size() == 8) {
            uint64_t q = 0; for (int k = 0; k < 8; ++k) q |= (uint64_t)bytes[k] << (8 * k);
            if (q == childVA) patched = true;
        }
        check(mappedChild, "chase: the child buffer gets its own mapped run");
        check(patched, "chase: the parent field is patched to the child buffer VA");
        bool f2 = false; TraceField(childVA + 0x8, in, args, f2);   // a value inside the child -> a next-hop field
        // (we do not assert f2 here: bytes are zero; this just exercises the chase-buffer scan path)
        (void)f2;
    }

    // case round-trip: dump then parse restores the input and signature
    {
        Finding f; f.signature = "oob.read:f+0x1a4:arg0"; f.kind = "oob.read"; f.region = "arg0";
        f.faultAddr = ArgRunStart(0) + 64; f.ip = 0x1a4; f.hits = 7; f.seed = 1; f.caseNo = 7;
        f.input.seed = 1; f.input.highPlace = true;
        for (int i = 0; i < 4; ++i) f.input.arg[i].kind = args[i].kind;
        f.input.arg[0].bytes.assign(9, 0x41);
        f.input.argLen[0] = 9;   // a shrunk effective length
        f.input.arg[2].value = 0x41;
        probe::ProbeOptions dopt; for (int i = 0; i < 4; ++i) dopt.args[i] = args[i];
        dopt.maxSteps = 40000; dopt.strictMem = true; dopt.followCalls = false; dopt.followDepth = 2; dopt.moduleSha = "abc123";
        dopt.fixedReg = { { 8, 0 } }; dopt.fixedMem = { { 0x1000, { 0xDE, 0xAD } } };
        std::string j = DumpCase(f, args, dopt);
        Input in2; ArgSpec a2[4]; std::string sig, err;
        bool p = ParseCase(j, in2, a2, sig, err);
        bool match = p && sig == f.signature && in2.highPlace == true && in2.arg[0].bytes == f.input.arg[0].bytes && a2[0].len == 64 && in2.argLen[0] == 9;
        check(match, "case JSON round-trips");
        // the options block round-trips (P0.1)
        CaseConfig cfg; bool cp = ParseCaseConfig(j, cfg);
        bool cmatch = cp && cfg.present && cfg.maxSteps == 40000 && !cfg.followCalls && cfg.followDepth == 2
                      && cfg.moduleSha == "abc123" && cfg.fixedReg.size() == 1 && cfg.fixedReg[0].first == 8
                      && cfg.fixedMem.size() == 1 && cfg.fixedMem[0].first == 0x1000 && cfg.fixedMem[0].second.size() == 2;
        check(cmatch, "case options (max_steps/follow/reg/mem) round-trip");
    }
    report += ok ? "probe selftest: PASS\n" : "probe selftest: FAIL\n";
    return ok;
}

} // namespace probe
