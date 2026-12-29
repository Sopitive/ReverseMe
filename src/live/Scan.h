#pragma once
// live/Scan.h -- the value scanner behind reverseme-live (Cheat Engine's first scan / next scan), platform-neutral:
// memory comes through a Reader callback, so the server reads another process (process_vm_readv) and the self-test
// reads its own.
//
//   first scan:  exact / bigger / smaller / between / unknown (snapshot) over a set of regions
//   next scan:   exact / bigger / smaller / between / changed / unchanged / increased / decreased /
//                increased_by / decreased_by, against each result's previous value
//
// Results are (address, previous value) pairs kept here; an "unknown initial value" first scan keeps a snapshot of
// the regions instead and turns into pairs on the next scan. Floats compare with Cheat Engine's "rounded" rule: the
// typed value with as many decimals as typed (100 matches [99.5, 100.5); 1.25 matches [1.245, 1.255)).
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace livescan {

enum class VType : uint8_t { U8, U16, U32, U64, F32, F64, Str, WStr, Aob };
enum class Mode : uint8_t { Exact, Bigger, Smaller, Between, Unknown, Changed, Unchanged, Increased, Decreased, IncreasedBy, DecreasedBy };

inline int Width(VType t) { switch (t) { case VType::U8: return 1; case VType::U16: return 2; case VType::U32: case VType::F32: return 4; default: return 8; } }
inline bool IsNumeric(VType t) { return t != VType::Str && t != VType::WStr && t != VType::Aob; }

struct Region { uint64_t base = 0, size = 0; };

// Reads n bytes at addr into dst; returns bytes read (0 on failure). Must be thread-safe.
using Reader = std::function<size_t(uint64_t addr, void* dst, size_t n)>;

struct Query {
    VType type = VType::U32;
    Mode mode = Mode::Exact;
    std::string value, value2;        // as typed (decimal, 0x hex, float text, string, AOB "48 8B ?? 05")
    bool hexInput = false;            // value is hex without 0x (CE's "Hex" checkbox)
    uint32_t align = 0;               // 0 = the type's width (CE "fast scan"); 1 = every byte
    bool signedInt = true;            // bigger/smaller on integers: signed comparison
};

// A parsed numeric value with the float tolerance window.
struct Num { int64_t i = 0; double d = 0, lo = 0, hi = 0; bool ok = false; };

inline Num ParseNum(VType t, const std::string& s, bool hex) {
    Num n; if (s.empty()) return n;
    char* e = nullptr;
    if (t == VType::F32 || t == VType::F64) {
        n.d = strtod(s.c_str(), &e); if (!e || *e) return n;
        size_t dot = s.find('.'); int dec = dot == std::string::npos ? 0 : (int)(s.size() - dot - 1);
        double half = 0.5 * std::pow(10.0, -dec);
        n.lo = n.d - half; n.hi = n.d + half; n.ok = true; return n;
    }
    if (hex || s.compare(0, 2, "0x") == 0 || s.compare(0, 2, "0X") == 0) n.i = (int64_t)strtoull(s.c_str() + ((s.size() > 1 && (s[1] == 'x' || s[1] == 'X')) ? 2 : 0), &e, 16);
    else if (s[0] == '-') n.i = strtoll(s.c_str(), &e, 10);
    else n.i = (int64_t)strtoull(s.c_str(), &e, 10);
    n.ok = e && !*e; n.d = (double)n.i; return n;
}

// The value at p as a signed integer (sign-extended from the width) or a double.
inline int64_t AsInt(VType t, const uint8_t* p) {
    switch (t) { case VType::U8: return (int8_t)p[0]; case VType::U16: { int16_t v; memcpy(&v, p, 2); return v; }
                 case VType::U32: { int32_t v; memcpy(&v, p, 4); return v; } default: { int64_t v; memcpy(&v, p, 8); return v; } }
}
inline uint64_t AsUint(VType t, const uint8_t* p) {
    uint64_t v = 0; memcpy(&v, p, (size_t)Width(t)); return v;
}
inline double AsDouble(VType t, const uint8_t* p) {
    if (t == VType::F32) { float f; memcpy(&f, p, 4); return f; }
    if (t == VType::F64) { double d; memcpy(&d, p, 8); return d; }
    return (double)AsInt(t, p);
}

// A string / AOB pattern: bytes + mask (0 = wildcard).
inline bool ParsePattern(VType t, const std::string& s, std::vector<uint8_t>& b, std::vector<uint8_t>& m) {
    b.clear(); m.clear();
    if (t == VType::Str) { for (char c : s) { b.push_back((uint8_t)c); m.push_back(1); } return !b.empty(); }
    if (t == VType::WStr) { for (char c : s) { b.push_back((uint8_t)c); b.push_back(0); m.push_back(1); m.push_back(1); } return !b.empty(); }
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == ',')) ++i;
        if (i >= s.size()) break;
        std::string tok; while (i < s.size() && s[i] != ' ' && s[i] != ',') tok += s[i++];
        if (tok == "?" || tok == "??" || tok == "*") { b.push_back(0); m.push_back(0); continue; }
        if (tok.size() > 2) return false;
        char* e = nullptr; unsigned long v = strtoul(tok.c_str(), &e, 16); if (!e || *e) return false;
        b.push_back((uint8_t)v); m.push_back(1);
    }
    return !b.empty();
}

class Scanner {
public:
    struct Hit { uint64_t addr; uint64_t prev; };   // prev: the raw bytes (numeric types) at the last scan

    std::atomic<uint64_t> done{0}, total{0};        // bytes, for progress
    std::atomic<bool> cancel{false};

    size_t count() const { std::lock_guard<std::mutex> g(mu_); return snapshot_ ? snapBytes_ / std::max<uint32_t>(1, step_) : hits_.size(); }
    bool isSnapshot() const { return snapshot_; }
    VType type() const { return q_.type; }
    std::vector<Hit> page(size_t off, size_t n) const {
        std::lock_guard<std::mutex> g(mu_);
        std::vector<Hit> v; if (snapshot_) return v;
        for (size_t i = off; i < hits_.size() && v.size() < n; ++i) v.push_back(hits_[i]);
        return v;
    }
    bool canUndo() const { return !undo_.empty(); }
    void undo() { std::lock_guard<std::mutex> g(mu_); if (undo_.empty()) return; hits_.swap(undo_); undo_.clear(); snapshot_ = false; }
    void reset() { std::lock_guard<std::mutex> g(mu_); hits_.clear(); undo_.clear(); snaps_.clear(); snapshot_ = false; snapBytes_ = 0; }

    // First scan over regions. Returns false with err on a bad query.
    bool first(const Query& q, const std::vector<Region>& regions, const Reader& rd, int threads, std::string& err) {
        reset(); q_ = q; cancel = false; done = 0; total = 0;
        for (auto& r : regions) total += r.size;
        step_ = q.align ? q.align : (IsNumeric(q.type) ? (uint32_t)Width(q.type) : 1u);
        if (q.mode == Mode::Unknown) {
            if (!IsNumeric(q.type)) { err = "unknown initial value needs a number type"; return false; }
            std::vector<Snap> s(regions.size());
            Parallel(regions.size(), threads, [&](size_t i) {
                s[i].base = regions[i].base; s[i].bytes.resize(regions[i].size);
                size_t got = Chunked(rd, regions[i].base, s[i].bytes.data(), regions[i].size);
                s[i].bytes.resize(got);
            });
            std::lock_guard<std::mutex> g(mu_);
            snaps_ = std::move(s); snapshot_ = true; snapBytes_ = 0;
            for (auto& x : snaps_) snapBytes_ += x.bytes.size();
            return true;
        }
        Prepared p; if (!Prepare(q, p, err)) return false;
        std::vector<std::vector<Hit>> per(regions.size());
        Parallel(regions.size(), threads, [&](size_t i) { ScanRegion(regions[i], rd, p, per[i]); });
        std::lock_guard<std::mutex> g(mu_);
        for (auto& v : per) hits_.insert(hits_.end(), v.begin(), v.end());
        return true;
    }

    // Next scan against the previous values.
    bool next(const Query& q, const Reader& rd, int threads, std::string& err) {
        cancel = false; done = 0;
        if (!IsNumeric(q_.type) && q.mode != Mode::Exact) { err = "string / array-of-bytes results can only be rescanned for the exact value"; return false; }
        Query nq = q; nq.type = q_.type; nq.align = q_.align;
        Prepared p; if (q.mode != Mode::Changed && q.mode != Mode::Unchanged && q.mode != Mode::Increased && q.mode != Mode::Decreased && !Prepare(nq, p, err)) return false;
        if (q.mode == Mode::Changed || q.mode == Mode::Unchanged || q.mode == Mode::Increased || q.mode == Mode::Decreased) { p.type = q_.type; p.mode = q.mode; p.width = Width(q_.type); p.ok = true; }
        std::vector<Hit> out;
        if (snapshot_) {
            total = snapBytes_;
            std::vector<std::vector<Hit>> per(snaps_.size());
            Parallel(snaps_.size(), threads, [&](size_t i) { RescanSnap(snaps_[i], rd, p, per[i]); });
            for (auto& v : per) out.insert(out.end(), v.begin(), v.end());
        } else {
            total = hits_.size() * (uint64_t)std::max(1, p.width);
            const size_t nThreads = (size_t)std::max(1, threads), per = (hits_.size() + nThreads - 1) / nThreads;
            std::vector<std::vector<Hit>> parts(nThreads);
            Parallel(nThreads, threads, [&](size_t t) {
                size_t a = t * per, b = std::min(hits_.size(), a + per);
                RescanHits(a, b, rd, p, parts[t]);
            });
            for (auto& v : parts) out.insert(out.end(), v.begin(), v.end());
        }
        std::lock_guard<std::mutex> g(mu_);
        if (!snapshot_) undo_.swap(hits_); else undo_.clear();
        hits_.swap(out); snapshot_ = false; snaps_.clear(); snapBytes_ = 0;
        q_.mode = q.mode;
        return true;
    }

private:
    struct Snap { uint64_t base = 0; std::vector<uint8_t> bytes; };
    struct Prepared {
        VType type = VType::U32; Mode mode = Mode::Exact; int width = 4; bool ok = false;
        Num a, b; std::vector<uint8_t> pat, mask; bool signedInt = true;
    };

    Query q_; uint32_t step_ = 4;
    std::vector<Hit> hits_, undo_;
    std::vector<Snap> snaps_; bool snapshot_ = false; uint64_t snapBytes_ = 0;
    mutable std::mutex mu_;

    static bool Prepare(const Query& q, Prepared& p, std::string& err) {
        p.type = q.type; p.mode = q.mode; p.width = IsNumeric(q.type) ? Width(q.type) : 0; p.signedInt = q.signedInt;
        if (!IsNumeric(q.type)) {
            if (q.mode != Mode::Exact) { err = "strings and byte arrays are scanned for an exact match"; return false; }
            if (!ParsePattern(q.type, q.value, p.pat, p.mask)) { err = "bad pattern (array of bytes: hex pairs, ?? for any byte)"; return false; }
            p.width = (int)p.pat.size(); p.ok = true; return true;
        }
        p.a = ParseNum(q.type, q.value, q.hexInput);
        bool needA = q.mode == Mode::Exact || q.mode == Mode::Bigger || q.mode == Mode::Smaller || q.mode == Mode::Between || q.mode == Mode::IncreasedBy || q.mode == Mode::DecreasedBy;
        if (needA && !p.a.ok) { err = "'" + q.value + "' is not a value of that type"; return false; }
        if (q.mode == Mode::Between) { p.b = ParseNum(q.type, q.value2, q.hexInput); if (!p.b.ok) { err = "'" + q.value2 + "' is not a value of that type"; return false; } }
        p.ok = true; return true;
    }

    static bool IsFloat(VType t) { return t == VType::F32 || t == VType::F64; }

    // Does the value at cur (previous value at prev, may be null) satisfy the query?
    static bool Match(const Prepared& p, const uint8_t* cur, const uint8_t* prev) {
        if (!IsNumeric(p.type)) {
            for (size_t i = 0; i < p.pat.size(); ++i) if (p.mask[i] && cur[i] != p.pat[i]) return false;
            return true;
        }
        if (IsFloat(p.type)) {
            double v = AsDouble(p.type, cur);
            if (std::isnan(v)) return p.mode == Mode::Changed && prev && memcmp(cur, prev, (size_t)p.width) != 0;
            double pv = prev ? AsDouble(p.type, prev) : 0;
            switch (p.mode) {
                case Mode::Exact: return v >= p.a.lo && v < p.a.hi;
                case Mode::Bigger: return v > p.a.d;
                case Mode::Smaller: return v < p.a.d;
                case Mode::Between: return v >= std::min(p.a.d, p.b.d) && v <= std::max(p.a.d, p.b.d);
                case Mode::Changed: return memcmp(cur, prev, (size_t)p.width) != 0;
                case Mode::Unchanged: return memcmp(cur, prev, (size_t)p.width) == 0;
                case Mode::Increased: return v > pv;
                case Mode::Decreased: return v < pv;
                case Mode::IncreasedBy: return std::fabs((v - pv) - p.a.d) < (p.a.hi - p.a.lo) / 2 + 1e-9;
                case Mode::DecreasedBy: return std::fabs((pv - v) - p.a.d) < (p.a.hi - p.a.lo) / 2 + 1e-9;
                default: return false;
            }
        }
        int64_t v = AsInt(p.type, cur), pv = prev ? AsInt(p.type, prev) : 0;
        uint64_t uv = AsUint(p.type, cur), upv = prev ? AsUint(p.type, prev) : 0;
        uint64_t mask = p.width == 8 ? ~0ull : ((1ull << (8 * p.width)) - 1);
        switch (p.mode) {
            case Mode::Exact: return uv == ((uint64_t)p.a.i & mask);
            case Mode::Bigger: return p.signedInt ? v > p.a.i : uv > ((uint64_t)p.a.i & mask);
            case Mode::Smaller: return p.signedInt ? v < p.a.i : uv < ((uint64_t)p.a.i & mask);
            case Mode::Between: { int64_t lo = std::min(p.a.i, p.b.i), hi = std::max(p.a.i, p.b.i); return v >= lo && v <= hi; }
            case Mode::Changed: return uv != upv;
            case Mode::Unchanged: return uv == upv;
            case Mode::Increased: return p.signedInt ? v > pv : uv > upv;
            case Mode::Decreased: return p.signedInt ? v < pv : uv < upv;
            case Mode::IncreasedBy: return ((uv - upv) & mask) == ((uint64_t)p.a.i & mask);
            case Mode::DecreasedBy: return ((upv - uv) & mask) == ((uint64_t)p.a.i & mask);
            default: return false;
        }
    }

    static uint64_t Raw(const uint8_t* p, int w) { uint64_t v = 0; memcpy(&v, p, (size_t)std::min(w, 8)); return v; }

    static size_t Chunked(const Reader& rd, uint64_t addr, uint8_t* dst, size_t n) {
        // a region can have unreadable holes (guard pages): read 1 MB at a time and zero what fails
        size_t got = 0;
        for (size_t o = 0; o < n; o += (1u << 20)) {
            size_t k = std::min<size_t>(1u << 20, n - o);
            size_t r = rd(addr + o, dst + o, k);
            if (r < k) memset(dst + o + r, 0, k - r);
            got = o + k;
        }
        return got;
    }

    void ScanRegion(const Region& r, const Reader& rd, const Prepared& p, std::vector<Hit>& out) {
        const size_t chunk = 1u << 20, w = (size_t)p.width, overlap = w > 0 ? w - 1 : 0;
        std::vector<uint8_t> buf(chunk + overlap);
        for (uint64_t o = 0; o < r.size && !cancel; o += chunk) {
            size_t k = (size_t)std::min<uint64_t>(chunk + overlap, r.size - o);
            size_t got = rd(r.base + o, buf.data(), k);
            done += std::min<uint64_t>(chunk, r.size - o);
            if (got < w) continue;
            size_t lim = std::min(got, std::min<size_t>(chunk, (size_t)(r.size - o))) ;
            for (size_t i = 0; i < lim && i + w <= got; i += step_) {
                // keep the address aligned to the step from the region base (regions are page-aligned)
                if (Match(p, &buf[i], nullptr)) out.push_back({ r.base + o + i, Raw(&buf[i], (int)w) });
            }
        }
    }

    void RescanSnap(const Snap& s, const Reader& rd, const Prepared& p, std::vector<Hit>& out) {
        const size_t chunk = 1u << 20, w = (size_t)p.width;
        std::vector<uint8_t> buf(chunk + 8);
        for (size_t o = 0; o < s.bytes.size() && !cancel; o += chunk) {
            size_t k = std::min(chunk, s.bytes.size() - o);
            size_t got = rd(s.base + o, buf.data(), k);
            done += k;
            for (size_t i = 0; i + w <= got && i + w <= k; i += step_)
                if (Match(p, &buf[i], &s.bytes[o + i])) out.push_back({ s.base + o + i, Raw(&buf[i], (int)w) });
        }
    }

    void RescanHits(size_t a, size_t b, const Reader& rd, const Prepared& p, std::vector<Hit>& out) {
        const size_t w = (size_t)std::max(1, p.width);
        uint8_t cur[64];
        // neighbouring hits share pages: read runs of nearby addresses in one call
        size_t i = a;
        std::vector<uint8_t> buf;
        while (i < b && !cancel) {
            size_t j = i; uint64_t start = hits_[i].addr;
            while (j + 1 < b && hits_[j + 1].addr - start < 4096 - w) ++j;
            uint64_t len = hits_[j].addr + w - start;
            buf.resize((size_t)len);
            size_t got = rd(start, buf.data(), (size_t)len);
            for (size_t k = i; k <= j; ++k) {
                uint64_t off = hits_[k].addr - start;
                if (off + w > got) continue;
                memcpy(cur, &buf[(size_t)off], w);
                uint8_t prev[8]; memcpy(prev, &hits_[k].prev, 8);
                if (Match(p, cur, prev)) out.push_back({ hits_[k].addr, Raw(cur, (int)w) });
            }
            done += (j - i + 1) * w;
            i = j + 1;
        }
    }

    static void Parallel(size_t n, int threads, const std::function<void(size_t)>& f) {
        std::atomic<size_t> nextI{0};
        int t = std::max(1, std::min<int>(threads, (int)n));
        std::vector<std::thread> ws;
        for (int k = 0; k < t; ++k) ws.emplace_back([&] { for (size_t i; (i = nextI++) < n;) f(i); });
        for (auto& w : ws) w.join();
    }
};

inline bool ParseType(const std::string& s, VType& t) {
    static const std::pair<const char*, VType> m[] = { {"byte", VType::U8}, {"u8", VType::U8}, {"2bytes", VType::U16}, {"u16", VType::U16}, {"4bytes", VType::U32}, {"u32", VType::U32},
        {"8bytes", VType::U64}, {"u64", VType::U64}, {"float", VType::F32}, {"f32", VType::F32}, {"double", VType::F64}, {"f64", VType::F64},
        {"string", VType::Str}, {"wstring", VType::WStr}, {"aob", VType::Aob} };
    for (auto& [k, v] : m) if (s == k) { t = v; return true; }
    return false;
}
inline const char* TypeName(VType t) {
    switch (t) { case VType::U8: return "byte"; case VType::U16: return "2bytes"; case VType::U32: return "4bytes"; case VType::U64: return "8bytes";
                 case VType::F32: return "float"; case VType::F64: return "double"; case VType::Str: return "string"; case VType::WStr: return "wstring"; default: return "aob"; }
}
inline bool ParseMode(const std::string& s, Mode& m) {
    static const std::pair<const char*, Mode> t[] = { {"exact", Mode::Exact}, {"bigger", Mode::Bigger}, {"smaller", Mode::Smaller}, {"between", Mode::Between},
        {"unknown", Mode::Unknown}, {"changed", Mode::Changed}, {"unchanged", Mode::Unchanged}, {"increased", Mode::Increased}, {"decreased", Mode::Decreased},
        {"increased_by", Mode::IncreasedBy}, {"decreased_by", Mode::DecreasedBy} };
    for (auto& [k, v] : t) if (s == k) { m = v; return true; }
    return false;
}

// A value as text for display (numbers as signed decimal / float; strings as text; AOB as hex).
inline std::string Format(VType t, const uint8_t* p, size_t n) {
    char b[64];
    switch (t) {
        case VType::F32: case VType::F64: snprintf(b, sizeof b, "%.6g", AsDouble(t, p)); return b;
        case VType::U8: case VType::U16: case VType::U32: case VType::U64: snprintf(b, sizeof b, "%lld", (long long)AsInt(t, p)); return b;
        case VType::Str: { std::string s; for (size_t i = 0; i < n && p[i]; ++i) s += (p[i] >= 0x20 && p[i] < 0x7F) ? (char)p[i] : '.'; return s; }
        case VType::WStr: { std::string s; for (size_t i = 0; i + 1 < n && (p[i] || p[i + 1]); i += 2) s += (p[i] >= 0x20 && p[i] < 0x7F && !p[i + 1]) ? (char)p[i] : '.'; return s; }
        default: { std::string s; for (size_t i = 0; i < n; ++i) { snprintf(b, sizeof b, "%s%02X", i ? " " : "", p[i]); s += b; } return s; }
    }
}

// Text -> the bytes to write for a type (numbers in range of the width; strings as typed).
inline bool Encode(VType t, const std::string& s, std::vector<uint8_t>& out) {
    out.clear();
    if (t == VType::Str || t == VType::WStr || t == VType::Aob) {
        std::vector<uint8_t> m; if (!ParsePattern(t, s, out, m)) return false;
        for (uint8_t x : m) if (!x) return false;   // no wildcards in a write
        return true;
    }
    Num n = ParseNum(t, s, false); if (!n.ok) return false;
    out.resize((size_t)Width(t));
    if (t == VType::F32) { float f = (float)n.d; memcpy(out.data(), &f, 4); }
    else if (t == VType::F64) { memcpy(out.data(), &n.d, 8); }
    else memcpy(out.data(), &n.i, out.size());
    return true;
}

} // namespace livescan
