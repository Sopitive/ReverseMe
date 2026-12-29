// live/ProfAnalysis.cpp -- see ProfAnalysis.h.
#include "live/ProfAnalysis.h"

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdlib>
#include <unistd.h>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <set>
#include <sstream>

namespace liveprof {
namespace {

std::string Fmt(const char* f, ...) __attribute__((format(printf, 1, 2)));
std::string Fmt(const char* f, ...) {
    char b[1024]; va_list ap; va_start(ap, f); vsnprintf(b, sizeof b, f, ap); va_end(ap); return b;
}
std::string LowerS(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }

std::string ModuleOf(const std::string& label) {
    size_t p = label.find_first_of("!+"); return p == std::string::npos ? std::string() : label.substr(0, p);
}
bool IsPe(const std::string& mod) {
    std::string m = LowerS(mod);
    return m.size() > 4 && (m.compare(m.size() - 4, 4, ".dll") == 0 || m.compare(m.size() - 4, 4, ".exe") == 0);
}
bool IsSystem(const std::string& mod) {
    static const std::set<std::string> sys = { "ntdll.dll", "kernelbase.dll", "kernel32.dll", "ucrtbase.dll", "msvcrt.dll",
        "win32u.dll", "user32.dll", "vcruntime140.dll", "msvcp140.dll", "combase.dll", "rpcrt4.dll", "sechost.dll", "ws2_32.dll" };
    return !IsPe(mod) || sys.count(LowerS(mod)) > 0;
}
// Where in the PROGRAM this stack is: the innermost frame in a non-system PE module (skips ntdll/kernelbase/libc/driver frames).
std::string Site(const std::vector<std::string>& st) {
    for (auto& l : st) if (!IsSystem(ModuleOf(l))) return l;
    for (auto& l : st) if (IsPe(ModuleOf(l))) return l;
    return st.empty() ? std::string("[no stack]") : st[0];
}
std::string Leaf(const std::vector<std::string>& st) { return st.empty() ? std::string("[no stack]") : st[0]; }
// The first NT call on the stack (ntdll.dll!Nt*/Zw*), i.e. which Windows API made a wineserver round trip.
std::string NtCall(const std::vector<std::string>& st) {
    for (auto& l : st) { size_t b = l.find('!'); if (b != std::string::npos && LowerS(l.substr(0, b)) == "ntdll.dll" && (l.compare(b + 1, 2, "Nt") == 0 || l.compare(b + 1, 2, "Zw") == 0)) return l.substr(b + 1); }
    for (auto& l : st) {
        if (LowerS(ModuleOf(l)) != "ntdll.dll") continue;
        return l.substr(l.find_first_of("!+") + (l.find('!') != std::string::npos ? 1 : 0));
    }
    return "?";
}
std::string Trunc(const std::string& s, size_t n) { return s.size() <= n ? s : s.substr(0, n - 1) + "~"; }

template <class M> std::vector<std::pair<typename M::key_type, uint64_t>> Sorted(const M& m) {
    std::vector<std::pair<typename M::key_type, uint64_t>> v(m.begin(), m.end());
    std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.second != b.second ? a.second > b.second : a.first < b.first; });
    return v;
}
double Pctl(std::vector<double> v, double p) {
    if (v.empty()) return 0;
    std::sort(v.begin(), v.end());
    size_t i = (size_t)std::min<double>((double)v.size() - 1, std::floor(p * (double)(v.size() - 1) + 0.5)); return v[i];
}

// ---- derived data ---------------------------------------------------------------------------
struct TAgg {
    uint64_t onW = 0, offW = 0;
    std::map<std::string, uint64_t> waits, objs, leafOn, siteOn, siteOff;
};
struct Sched {
    uint64_t onNs = 0, blockNs = 0, preNs = 0, wakes = 0;
    std::vector<std::pair<uint64_t, uint64_t>> on;                  // sorted on-CPU intervals
    std::vector<std::pair<uint64_t, uint64_t>> blockGaps;           // voluntary off intervals (switch-out -> switch-in)
};
struct WakeEdge { int waiter = 0, waker = 0; uint64_t wakes = 0, hits = 0; double control = 0, lift = 0; };

struct Derived {
    const Capture& c;
    std::map<int, TAgg> th;
    std::map<int, Sched> sched;
    bool haveSched = false;
    std::vector<WakeEdge> wakers;                                    // inferred, strongest first
    // frames
    std::string allCpus;                                             // the most common affinity = "unrestricted"
    int frameTid = 0; std::vector<uint64_t> ft; std::vector<double> fms; int frameThreads = 0;
    std::map<int, std::vector<size_t>> byTid;                        // sample indices per tid, by time

    explicit Derived(const Capture& cc) : c(cc) { build(); }

    double ms(uint64_t w) const { return c.hz ? (double)w * 1000.0 / c.hz : 0; }
    double core(uint64_t w) const { return (c.hz && c.windowSec > 0) ? 100.0 * (double)w / ((double)c.hz * c.windowSec) : 0; }
    std::string name(int tid) const {
        if (tid < 0) return "wine-tid " + std::to_string(-tid) + "(no Linux tid: never seen waiting)";
        auto it = c.threads.find(tid);
        std::string n = (it != c.threads.end() && !it->second.name.empty()) ? it->second.name : std::string("?");
        return n + "(" + std::to_string(tid) + ")";
    }
    // exact busy share of the window when schedstat or switches are known, else sampled
    double busyPct(int tid) const {
        auto it = c.threads.find(tid);
        if (it != c.threads.end() && it->second.sched && c.windowSec > 0) return 100.0 * (double)it->second.runNs / (c.windowSec * 1e9);
        auto s = sched.find(tid); if (s != sched.end() && c.windowSec > 0) return 100.0 * (double)s->second.onNs / (c.windowSec * 1e9);
        auto a = th.find(tid); return a == th.end() ? 0 : core(a->second.onW);
    }
    double runqPct(int tid) const {
        auto it = c.threads.find(tid);
        if (it != c.threads.end() && it->second.sched && c.windowSec > 0) return 100.0 * (double)it->second.runqNs / (c.windowSec * 1e9);
        auto s = sched.find(tid); if (s != sched.end() && c.windowSec > 0) return 100.0 * (double)s->second.preNs / (c.windowSec * 1e9);
        return -1;
    }
    double busyIn(int tid, uint64_t a, uint64_t b) const {   // ms on-CPU in [a,b)
        auto s = sched.find(tid);
        if (haveSched && s != sched.end() && !s->second.on.empty()) {   // a thread with no switch records (spinning, or never scheduled) falls back to samples
            const auto& v = s->second.on; double tot = 0;
            auto it = std::upper_bound(v.begin(), v.end(), std::make_pair(a, (uint64_t)0));
            if (it != v.begin()) --it;
            for (; it != v.end() && it->first < b; ++it) { uint64_t lo = std::max(a, it->first), hi = std::min(b, it->second); if (hi > lo) tot += (double)(hi - lo); }
            return tot / 1e6;
        }
        auto bt = byTid.find(tid); if (bt == byTid.end()) return 0;
        uint64_t w = 0;
        for (size_t i : bt->second) { const LSample& x = c.samples[i]; if (x.t_ns >= a && x.t_ns < b && !x.off) w += x.w; }
        return ms(w);
    }

    void build() {
        for (size_t i = 0; i < c.samples.size(); ++i) {
            const LSample& s = c.samples[i];
            TAgg& a = th[s.tid];
            byTid[s.tid].push_back(i);
            if (s.off) {
                a.offW += s.w;
                a.waits[s.wait.empty() ? "(unknown)" : s.wait] += s.w;
                if (!s.obj.empty()) a.objs[s.obj] += s.w;
                a.siteOff[Site(s.stack)] += s.w;
            } else {
                a.onW += s.w;
                a.leafOn[Leaf(s.stack)] += s.w;
                a.siteOn[Site(s.stack)] += s.w;
            }
        }
        { std::map<std::string, int> cc; for (auto& [t, ti] : c.threads) if (!ti.cpus.empty()) cc[ti.cpus]++; int b = 0; for (auto& [k, n] : cc) if (n > b) { b = n; allCpus = k; } }
        for (auto& [tid, v] : byTid) std::sort(v.begin(), v.end(), [&](size_t x, size_t y) { return c.samples[x].t_ns < c.samples[y].t_ns; });
        buildSched();
        buildWakers();
        buildFrames();
    }

    void buildSched() {
        if (c.switches.empty()) return;
        haveSched = true;
        std::map<int, std::vector<Switch>> per;
        for (auto& s : c.switches) per[s.tid].push_back(s);
        for (auto& [tid, v] : per) {
            std::sort(v.begin(), v.end(), [](const Switch& a, const Switch& b) { return a.t < b.t; });
            Sched& S = sched[tid];
            uint64_t inT = 0, outT = 0; int outKind = 0; bool running = false, first = true;
            for (auto& e : v) {
                if (e.kind == 0) {
                    if (!running && outT) {
                        uint64_t g = e.t > outT ? e.t - outT : 0;
                        if (outKind == 2) S.preNs += g; else { S.blockNs += g; S.blockGaps.push_back({ outT, e.t }); ++S.wakes; }
                    }
                    inT = e.t; running = true;
                } else {
                    uint64_t from = running ? inT : (first ? c.t0 : 0);
                    if (from && e.t > from) { S.on.push_back({ from, e.t }); S.onNs += e.t - from; }
                    outT = e.t; outKind = e.kind; running = false;
                }
                first = false;
            }
            if (running && c.t1 > inT) { S.on.push_back({ inT, c.t1 }); S.onNs += c.t1 - inT; }
            else if (!running && outT && c.t1 > outT) { if (outKind == 2) S.preNs += c.t1 - outT; else S.blockNs += c.t1 - outT; }
        }
    }

    // Inferred wakers: a thread that blocked (voluntary switch-out) is woken by someone running just before it is
    // switched back in. Over many wakes, the real waker is on-CPU in that window far more often than at unrelated
    // (control) times shortly before. lift = hits / control; only strong, frequent edges are reported.
    void buildWakers() {
        if (!haveSched || c.t1 <= c.t0) return;
        const uint64_t B = 100000;                                    // 100 us buckets
        const uint64_t nb = (c.t1 - c.t0) / B + 1;
        if (nb > 20000000) return;
        std::map<int, std::vector<uint64_t>> bits;
        for (auto& [tid, S] : sched) {
            auto& bv = bits[tid]; bv.assign((size_t)(nb / 64 + 1), 0);
            for (auto& iv : S.on) {
                uint64_t lo = iv.first < c.t0 ? 0 : (iv.first - c.t0) / B, hi = iv.second < c.t0 ? 0 : (iv.second - c.t0) / B;
                for (uint64_t k = lo; k <= hi && k < nb; ++k) bv[k / 64] |= 1ull << (k % 64);
            }
        }
        auto onIn = [&](const std::vector<uint64_t>& bv, uint64_t t0w, uint64_t t1w) {
            if (t1w < c.t0) return false;
            uint64_t lo = t0w < c.t0 ? 0 : (t0w - c.t0) / B, hi = (t1w - c.t0) / B;
            for (uint64_t k = lo; k <= hi && k < nb; ++k) if (bv[k / 64] >> (k % 64) & 1) return true;
            return false;
        };
        const uint64_t W = 300000;                                    // look 300 us back from the switch-in
        const uint64_t shifts[3] = { 3100000, 7300000, 11900000 };    // control windows (not frame-periodic)
        for (auto& [waiter, S] : sched) {
            std::map<int, std::pair<uint64_t, double>> score;         // waker -> (hits, control)
            uint64_t wakes = 0;
            for (auto& g : S.blockGaps) {
                if (g.second - g.first < 200000) continue;            // ignore sub-200us blips
                ++wakes;
                for (auto& [cand, bv] : bits) {
                    if (cand == waiter) continue;
                    auto& sc = score[cand];
                    if (onIn(bv, g.second - W, g.second)) ++sc.first;
                    for (uint64_t sh : shifts) if (g.second > sh + W && onIn(bv, g.second - sh - W, g.second - sh)) sc.second += 1.0 / 3;
                }
            }
            if (wakes < 10) continue;
            for (auto& [cand, sc] : score) {
                double lift = sc.first / std::max(1.0, sc.second);
                if (sc.first < 8 || (double)sc.first < 0.25 * (double)wakes || lift < 2.0) continue;
                wakers.push_back({ waiter, cand, wakes, sc.first, sc.second, lift });
            }
        }
        std::sort(wakers.begin(), wakers.end(), [](const WakeEdge& a, const WakeEdge& b) {
            double sa = (double)a.hits * a.lift, sb = (double)b.hits * b.lift; return sa != sb ? sa > sb : a.waiter < b.waiter; });
    }

    void buildFrames() {
        if (c.marks.empty()) return;
        std::map<int, std::vector<uint64_t>> per;
        for (auto& [tid, t] : c.marks) per[tid].push_back(t);
        frameThreads = (int)per.size();
        size_t best = 0;
        for (auto& [tid, v] : per) if (v.size() > best) { best = v.size(); frameTid = tid; }
        ft = per[frameTid];
        std::sort(ft.begin(), ft.end());
        // collapse re-entrant hits within 0.5 ms (a present that calls itself / a thunk hit twice)
        std::vector<uint64_t> d;
        for (uint64_t t : ft) if (d.empty() || t - d.back() > 500000) d.push_back(t);
        ft.swap(d);
        for (size_t i = 1; i < ft.size(); ++i) fms.push_back((double)(ft[i] - ft[i - 1]) / 1e6);
    }

    // top-k of a weighted map as "name pct%" (pct of `of`)
    std::string topList(const std::map<std::string, uint64_t>& m, uint64_t of, int k, size_t w = 60) const {
        std::string o; int n = 0;
        for (auto& [lbl, v] : Sorted(m)) {
            if (n++ >= k) break;
            if (!o.empty()) o += ", ";
            o += Trunc(lbl, w) + Fmt(" %.0f%%", of ? 100.0 * (double)v / (double)of : 0.0);
        }
        return o;
    }
    std::vector<int> threadsByBusy() const {
        std::set<int> all; for (auto& [t, a] : th) all.insert(t); for (auto& [t, i] : c.threads) all.insert(t);
        std::vector<int> v(all.begin(), all.end());
        std::sort(v.begin(), v.end(), [&](int a, int b) { double x = busyPct(a), y = busyPct(b); return x != y ? x > y : a < b; });
        return v;
    }

    // What a thread was doing around time t (the holder / waker's state): its nearest sample within tol.
    std::string stateAt(int tid, uint64_t t, uint64_t tol) const {
        auto bt = byTid.find(tid); if (bt == byTid.end()) return "";
        const auto& v = bt->second;
        auto it = std::lower_bound(v.begin(), v.end(), t, [&](size_t i, uint64_t tt) { return c.samples[i].t_ns < tt; });
        const LSample* best = nullptr; uint64_t bd = tol + 1;
        for (auto j : { it, it == v.begin() ? it : it - 1 }) {
            if (j == v.end()) continue;
            const LSample& x = c.samples[*j]; uint64_t d = x.t_ns > t ? x.t_ns - t : t - x.t_ns;
            if (d < bd) { bd = d; best = &x; }
        }
        if (!best) return "";
        if (!best->off) return "on-CPU " + Site(best->stack);
        return best->wait + (best->obj.empty() ? "" : " " + best->obj) + " @ " + Site(best->stack);
    }
};

// ---- sections ------------------------------------------------------------------------------------
struct Section { std::string head; std::vector<std::string> lines; size_t minLines = 2; };

Section HeaderSec(const Derived& d) {
    const Capture& c = d.c;
    Section s; s.minLines = 99;
    uint64_t on = 0, off = 0; for (auto& [t, a] : d.th) { on += a.onW; off += a.offW; }
    s.head = c.title.empty() ? "reverseme profile" : c.title;
    s.lines.push_back(Fmt("window %.1f s, %d Hz on-CPU%s, %zu threads, %zu samples (on-CPU %.1f core-s, off-CPU %.1f thread-s)%s",
        c.windowSec, c.hz, c.offHz ? Fmt(" + %d Hz off-CPU poll", c.offHz).c_str() : "", c.threads.size() ? c.threads.size() : d.th.size(),
        c.samples.size(), d.ms(on) / 1000, d.ms(off) / 1000, c.dropped ? Fmt(", %llu dropped", (unsigned long long)c.dropped).c_str() : ""));
    if (c.wineserverCpu >= 0) s.lines.push_back(Fmt("wineserver CPU: %.1f%% of one core", 100 * c.wineserverCpu));
    for (auto& e : c.env) s.lines.push_back(e);
    if (!d.haveSched) s.lines.push_back("(no context-switch data: busy/runq are sampled estimates)");
    s.lines.push_back("units: busy/runq/off = % of the window per thread; core% = % of one CPU core; ms = per window unless 'per frame'");
    return s;
}

Section FramesSec(const Derived& d, int worst, bool full) {
    Section s; s.head = "FRAMES";
    if (d.fms.empty()) return s;
    const Capture& c = d.c;
    std::vector<double> v = d.fms;
    double avg = 0; for (double x : v) avg += x; avg /= (double)v.size();
    s.lines.push_back(Fmt("%zu frames via %s on %s%s: avg %.2f ms (%.1f fps)  p50 %.2f  p90 %.2f  p99 %.2f  max %.2f ms",
        v.size(), c.frameFn.empty() ? "frame marks" : c.frameFn.c_str(), d.name(d.frameTid).c_str(),
        d.frameThreads > 1 ? Fmt(" (hit on %d threads; busiest used)", d.frameThreads).c_str() : "",
        avg, avg > 0 ? 1000 / avg : 0, Pctl(v, .5), Pctl(v, .9), Pctl(v, .99), *std::max_element(v.begin(), v.end())));
    static const double edges[] = { 8.34, 11.12, 16.67, 20.0, 25.0, 33.34, 50.0, 100.0 };
    size_t cnt[9] = {0}; for (double x : v) { size_t k = 0; while (k < 8 && x >= edges[k]) ++k; ++cnt[k]; }
    std::string h = "histogram:";
    const char* lab[9] = { "<8.3", "<11.1", "<16.7", "<20", "<25", "<33.3", "<50", "<100", ">=100" };
    for (int k = 0; k < 9; ++k) if (cnt[k]) h += Fmt(" %s:%zu", lab[k], cnt[k]);
    s.lines.push_back(h);
    {
        double med = Pctl(v, .5); std::string hl; size_t nh = 0;
        for (size_t i = 0; i < v.size(); ++i) if (v[i] > 2 * med) { if (++nh <= 8) hl += Fmt(" +%.2fs:%.1fms", (double)(d.ft[i] - c.t0) / 1e9, v[i]); }
        if (nh) s.lines.push_back(Fmt("hitches (> 2x median %.1f ms): %zu frames%s%s", med, nh, hl.c_str(), nh > 8 ? " ..." : ""));
    }

    // per-thread busy ms per frame: median and p90, threads ranked by median
    std::vector<int> ts = d.threadsByBusy();
    if (ts.size() > (size_t)(full ? 24 : 8)) ts.resize(full ? 24 : 8);
    std::vector<std::pair<double, std::string>> rows;
    std::map<int, std::vector<double>> perT;
    for (int tid : ts) {
        std::vector<double> b; for (size_t i = 1; i < d.ft.size(); ++i) b.push_back(d.busyIn(tid, d.ft[i - 1], d.ft[i]));
        perT[tid] = b;
        rows.push_back({ Pctl(b, .5), Fmt("  %-26s busy/frame p50 %6.2f ms  p90 %6.2f ms", Trunc(d.name(tid), 26).c_str(), Pctl(b, .5), Pctl(b, .9)) });
    }
    std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    s.lines.push_back(Fmt("per-thread on-CPU per frame (%s):", d.haveSched ? "exact, from context switches" : "sampled"));
    for (auto& r : rows) s.lines.push_back(r.second);

    // worst frames: who was busier than usual, and the frame thread's waits
    std::vector<size_t> idx(d.fms.size()); for (size_t i = 0; i < idx.size(); ++i) idx[i] = i;
    std::sort(idx.begin(), idx.end(), [&](size_t a, size_t b) { return d.fms[a] > d.fms[b]; });
    for (int w = 0; w < worst && w < (int)idx.size(); ++w) {
        size_t i = idx[(size_t)w]; uint64_t a = d.ft[i], b = d.ft[i + 1];
        std::string l = Fmt("worst #%d: %.2f ms at +%.3f s.", w + 1, d.fms[i], (double)(a - c.t0) / 1e9);
        std::vector<std::pair<double, int>> over;
        for (auto& [tid, b2] : perT) { double x = b2[i], med = Pctl(b2, .5); if (x - med > 0.5) over.push_back({ x - med, tid }); }
        std::sort(over.rbegin(), over.rend());
        if (!over.empty()) { l += " busier than usual:"; for (size_t k = 0; k < over.size() && k < 3; ++k) l += Fmt(" %s +%.1fms", d.name(over[k].second).c_str(), over[k].first); l += "."; }
        // frame thread's off-CPU waits inside the frame
        std::map<std::string, uint64_t> wt; uint64_t offw = 0;
        auto bt = d.byTid.find(d.frameTid);
        if (bt != d.byTid.end()) for (size_t j : bt->second) { const LSample& x = c.samples[j]; if (x.t_ns >= a && x.t_ns < b && x.off) { wt[x.wait + (x.obj.empty() ? "" : " " + x.obj)] += x.w; offw += x.w; } }
        if (offw) l += " frame thread blocked " + Fmt("%.1fms", d.ms(offw)) + ": " + d.topList(wt, offw, 2, 40) + ".";
        // hottest program sites inside the frame, all threads
        std::map<std::string, uint64_t> hot; uint64_t hw = 0;
        for (auto& x : c.samples) if (!x.off && x.t_ns >= a && x.t_ns < b) { hot[Site(x.stack)] += x.w; hw += x.w; }
        if (hw) l += " on-CPU: " + d.topList(hot, hw, 3, 48);
        s.lines.push_back(l);
    }

    // slow-frame signature: on-CPU program sites per frame, slow (>p90) vs typical (<=p50) frames
    double p50 = Pctl(v, .5), p90 = Pctl(v, .9);
    std::map<std::string, double> slowW, fastW; size_t nSlow = 0, nFast = 0;
    std::vector<int> cls(d.fms.size(), 0);
    for (size_t i = 0; i < d.fms.size(); ++i) { if (d.fms[i] > p90) { cls[i] = 2; ++nSlow; } else if (d.fms[i] <= p50) { cls[i] = 1; ++nFast; } }
    if (nSlow && nFast) {
        for (auto& x : c.samples) {
            if (x.off) continue;
            auto it = std::upper_bound(d.ft.begin(), d.ft.end(), x.t_ns);
            if (it == d.ft.begin() || it == d.ft.end()) continue;
            size_t fi = (size_t)(it - d.ft.begin()) - 1;
            if (cls[fi] == 2) slowW[Site(x.stack)] += x.w; else if (cls[fi] == 1) fastW[Site(x.stack)] += x.w;
        }
        std::vector<std::pair<double, std::string>> grow;
        for (auto& [k, w] : slowW) { double sm = d.ms((uint64_t)w) / (double)nSlow, fm = d.ms((uint64_t)fastW[k]) / (double)nFast; if (sm - fm > 0.2) grow.push_back({ sm - fm, Fmt("  %+6.2f ms/frame  %s (slow %.2f vs typical %.2f)", sm - fm, Trunc(k, 70).c_str(), sm, fm) }); }
        std::sort(grow.rbegin(), grow.rend());
        if (!grow.empty()) {
            s.lines.push_back(Fmt("slow-frame signature (%zu frames > p90 %.1f ms vs %zu <= p50): on-CPU growth per frame", nSlow, p90, nFast));
            for (size_t k = 0; k < grow.size() && k < (full ? 20u : 6u); ++k) s.lines.push_back(grow[k].second);
        }
    }
    return s;
}

Section ThreadsSec(const Derived& d, int top, int perThread) {
    Section s; s.head = "THREADS (busiest first; busy/runq = % of window on-CPU / runnable-but-waiting-for-a-CPU)";
    s.minLines = 4;
    int n = 0;
    for (int tid : d.threadsByBusy()) {
        if (n++ >= top) break;
        auto a = d.th.count(tid) ? d.th.at(tid) : TAgg{};
        double rq = d.runqPct(tid);
        std::string l = Fmt("  %-26s busy %5.1f%%%s", Trunc(d.name(tid), 26).c_str(), d.busyPct(tid), rq >= 0 ? Fmt(" runq %4.1f%%", rq).c_str() : "");
        if (auto ti = d.c.threads.find(tid); ti != d.c.threads.end()) {
            if (ti->second.nice) l += Fmt(" nice %d", ti->second.nice);
            if (!ti->second.cpus.empty() && ti->second.cpus != d.allCpus) l += " cpus " + ti->second.cpus;
        }
        if (a.onW) l += " | on: " + d.topList(a.siteOn, a.onW, perThread, 56);
        if (a.offW) {
            l += Fmt(" | off %.0f%%: ", d.core(a.offW)) + d.topList(a.waits, a.offW, 2, 24);
            if (!a.objs.empty()) l += " [" + d.topList(a.objs, a.offW, 1, 40) + "]";
        }
        s.lines.push_back(l);
    }
    // groups
    std::map<std::string, std::pair<int, double>> grp;
    for (int tid : d.threadsByBusy()) { auto it = d.c.threads.find(tid); std::string g = ThreadGroup(it != d.c.threads.end() ? it->second.name : "?"); grp[g].first++; grp[g].second += d.busyPct(tid); }
    std::vector<std::pair<double, std::string>> gv;
    for (auto& [g, v] : grp) if (v.first > 1) gv.push_back({ v.second, Fmt("  %-22s x%-3d total %6.1f core%%  avg %5.1f%%", Trunc(g, 22).c_str(), v.first, v.second, v.second / v.first) });
    std::sort(gv.rbegin(), gv.rend());
    if (!gv.empty()) {
        s.lines.push_back("thread groups (same name modulo trailing number):");
        for (size_t k = 0; k < gv.size() && k < 8; ++k) s.lines.push_back(gv[k].second);
    }
    return s;
}

// Hot wait objects (locks / events / futexes): blocked time, waiters, the holder and what it was doing.
Section WaitObjSec(const Derived& d, int top) {
    Section s; s.head = "HOT WAIT OBJECTS (blocked thread-ms; holder = ntsync mutex owner)";
    const Capture& c = d.c;
    struct O { uint64_t w = 0; std::map<int, uint64_t> waiters, owners; std::map<std::string, uint64_t> sites, holderDoing; std::string wait; };
    std::map<std::string, O> objs;
    const uint64_t tol = c.offHz ? (uint64_t)(2e9 / c.offHz) : 20000000;
    for (auto& x : c.samples) {
        if (!x.off || x.obj.empty()) continue;
        O& o = objs[x.obj]; o.w += x.w; o.waiters[x.tid] += x.w; o.sites[Site(x.stack)] += x.w; o.wait = x.wait;
        if (x.owner) { o.owners[x.owner] += x.w; std::string st = d.stateAt(x.owner, x.t_ns, tol); if (!st.empty()) o.holderDoing[st] += x.w; }
    }
    std::vector<std::pair<uint64_t, std::string>> v; for (auto& [k, o] : objs) v.push_back({ o.w, k });
    std::sort(v.rbegin(), v.rend());
    int n = 0;
    for (auto& [w, k] : v) {
        if (n++ >= top) break;
        const O& o = objs[k];
        std::string ws; int m = 0;
        for (auto& [tid, tw] : Sorted(o.waiters)) { if (m++ >= 3) { ws += Fmt(" +%zu", o.waiters.size() - 3); break; } ws += (ws.empty() ? "" : ", ") + d.name(tid); (void)tw; }
        std::string l = Fmt("  %-30s %8.1f ms  waiters: %s | at %s", Trunc(k, 30).c_str(), d.ms(w), ws.c_str(), Trunc(Sorted(o.sites)[0].first, 60).c_str());
        if (!o.owners.empty()) {
            l += " | holder " + d.name(Sorted(o.owners)[0].first);
            if (!o.holderDoing.empty()) l += " doing: " + d.topList(o.holderDoing, o.w, 2, 60);
        }
        s.lines.push_back(l);
    }
    return s;
}

// Wait chains: definite (mutex owner) and inferred (waker) edges, followed up to 3 hops.
Section ChainsSec(const Derived& d, int top) {
    Section s; s.head = "WAIT CHAINS (who blocks whom: 'owner' = definite ntsync mutex owner, 'woken by' = inferred from context switches)";
    const Capture& c = d.c;
    struct E { uint64_t w = 0; std::string how, obj; double lift = 0, share = 0; };
    std::map<std::pair<int, int>, E> edges;
    for (auto& x : c.samples) if (x.off && x.owner && x.owner != x.tid) { E& e = edges[{ x.tid, x.owner }]; e.w += x.w; e.how = "owner"; e.obj = x.obj; }
    for (auto& wk : d.wakers) {
        E& e = edges[{ wk.waiter, wk.waker }];
        if (e.how == "owner") continue;
        auto a = d.th.find(wk.waiter);
        uint64_t offw = a == d.th.end() ? 0 : a->second.offW;
        auto sc = d.sched.find(wk.waiter);                       // exact blocked time from the switch records
        if (sc != d.sched.end()) offw = std::max<uint64_t>(offw, (uint64_t)((double)sc->second.blockNs * c.hz / 1e9));
        e.w = std::max<uint64_t>(e.w, (uint64_t)((double)offw * (double)wk.hits / (double)std::max<uint64_t>(1, wk.wakes)));
        e.how = "woken by"; e.lift = wk.lift; e.share = (double)wk.hits / (double)std::max<uint64_t>(1, wk.wakes);
        if (a != d.th.end() && !a->second.objs.empty()) e.obj = Sorted(a->second.objs)[0].first;
    }
    std::vector<std::pair<uint64_t, std::pair<int, int>>> v;
    for (auto& [k, e] : edges) if (d.ms(e.w) >= 1.0) v.push_back({ e.w, k });   // drop sub-millisecond edges
    std::sort(v.rbegin(), v.rend());
    auto doing = [&](int tid) {
        auto a = d.th.find(tid); if (a == d.th.end()) return std::string(tid < 0 ? "not sampled" : "?");
        uint64_t tot = a->second.onW + a->second.offW;
        std::string o = Fmt("busy %.0f%%", d.busyPct(tid));
        if (a->second.onW) o += " in " + d.topList(a->second.siteOn, a->second.onW, 1, 50);
        if (a->second.offW && tot) o += Fmt("; off %.0f%% ", 100.0 * (double)a->second.offW / (double)tot) + d.topList(a->second.waits, a->second.offW, 1, 20);
        return o;
    };
    int n = 0;
    for (auto& [w, k] : v) {
        if (n++ >= top) break;
        const E& e = edges[k];
        std::string l = Fmt("  %s blocked %.0f ms%s -> %s %s", d.name(k.first).c_str(), d.ms(w), e.obj.empty() ? "" : (" on " + Trunc(e.obj, 30)).c_str(),
                            e.how.c_str(), d.name(k.second).c_str());
        if (e.how == "woken by") l += Fmt(" (%.0f%% of wakes, lift %.1fx)", 100 * e.share, e.lift);
        l += " [" + doing(k.second) + "]";
        // one more hop: what the blocker itself waits on
        for (auto& [w2, k2] : v) if (k2.first == k.second && k2.second != k.first) { l += " -> " + edges[k2].how + " " + d.name(k2.second) + " [" + doing(k2.second) + "]"; break; }
        s.lines.push_back(l);
    }
    if (v.empty() && !d.haveSched) s.lines.push_back("  (none found; waker inference needs the perf engine's context-switch records)");
    return s;
}

Section WineserverSec(const Derived& d, int top) {
    Section s; s.head = "WINESERVER ROUND TRIPS (thread blocked on a wineserver reply, by NT call)";
    const Capture& c = d.c;
    std::map<std::string, uint64_t> byCall; std::map<int, uint64_t> byT; std::map<std::string, uint64_t> bySite; uint64_t tot = 0;
    for (auto& x : c.samples) if (x.off && x.wait == "wineserver") { tot += x.w; byCall[NtCall(x.stack)] += x.w; byT[x.tid] += x.w; bySite[Site(x.stack)] += x.w; }
    if (!tot && c.wineserverCpu < 0) return s;
    s.lines.push_back(Fmt("  total %.1f thread-ms (%.1f%% of all off-CPU)%s", d.ms(tot), [&] { uint64_t o = 0; for (auto& [t, a] : d.th) o += a.offW; return o ? 100.0 * (double)tot / (double)o : 0.0; }(),
                          c.wineserverCpu >= 0 ? Fmt("; wineserver process CPU %.1f%% of a core", 100 * c.wineserverCpu).c_str() : ""));
    if (!tot) return s;
    s.lines.push_back("  by call: " + d.topList(byCall, tot, top, 40));
    std::map<std::string, uint64_t> bt; for (auto& [t, w] : byT) bt[d.name(t)] = w;
    s.lines.push_back("  by thread: " + d.topList(bt, tot, top, 30));
    s.lines.push_back("  by caller: " + d.topList(bySite, tot, top, 60));
    return s;
}

Section TopFuncsSec(const Derived& d, int top) {
    Section s; s.head = "TOP ON-CPU (all threads; self = leaf frame, site = innermost program frame)";
    std::map<std::string, uint64_t> leaf, site;
    for (auto& x : d.c.samples) if (!x.off) { leaf[Leaf(x.stack)] += x.w; site[Site(x.stack)] += x.w; }
    int n = 0;
    for (auto& [l, w] : Sorted(leaf)) { if (n++ >= top) break; s.lines.push_back(Fmt("  self %5.1f core%%  %s", d.core(w), Trunc(l, 100).c_str())); }
    n = 0;
    for (auto& [l, w] : Sorted(site)) { if (n++ >= top) break; s.lines.push_back(Fmt("  site %5.1f core%%  %s", d.core(w), Trunc(l, 100).c_str())); }
    return s;
}

std::string Render(const std::vector<Section>& secs, const std::vector<size_t>& caps) {
    std::string o;
    for (size_t i = 0; i < secs.size(); ++i) {
        if (secs[i].lines.empty() || !caps[i]) continue;
        o += secs[i].head + "\n";
        size_t n = std::min(caps[i], secs[i].lines.size());
        for (size_t k = 0; k < n; ++k) o += secs[i].lines[k] + "\n";
        if (n < secs[i].lines.size()) o += Fmt("  (+%zu more lines in the session files)\n", secs[i].lines.size() - n);
        o += "\n";
    }
    return o;
}

// ---- persistence helpers ---------------------------------------------------------------------
std::string JEsc(const std::string& s) {
    std::string o; o.reserve(s.size() + 2);
    for (char ch : s) {
        unsigned char u = (unsigned char)ch;
        if (ch == '"' || ch == '\\') { o += '\\'; o += ch; }
        else if (u < 0x20) o += Fmt("\\u%04x", u);
        else o += ch;
    }
    return o;
}
// Parse a JSON string starting at s[i] == '"'; returns the end index past the closing quote.
size_t JStr(const std::string& s, size_t i, std::string& out) {
    out.clear(); if (i >= s.size() || s[i] != '"') return std::string::npos;
    for (++i; i < s.size(); ++i) {
        char ch = s[i];
        if (ch == '"') return i + 1;
        if (ch == '\\' && i + 1 < s.size()) {
            char e = s[++i];
            if (e == 'u' && i + 4 < s.size()) { out += (char)strtol(s.substr(i + 1, 4).c_str(), nullptr, 16); i += 4; }
            else if (e == 'n') out += '\n'; else if (e == 't') out += '\t'; else out += e;
        } else out += ch;
    }
    return std::string::npos;
}
bool JGetStr(const std::string& l, const char* key, std::string& out) {
    std::string k = std::string("\"") + key + "\":"; size_t p = l.find(k); if (p == std::string::npos) return false;
    return JStr(l, p + k.size(), out) != std::string::npos;
}
bool JGetNum(const std::string& l, const char* key, double& out) {
    std::string k = std::string("\"") + key + "\":"; size_t p = l.find(k); if (p == std::string::npos) return false;
    out = strtod(l.c_str() + p + k.size(), nullptr); return true;
}
uint64_t JGetU(const std::string& l, const char* key, uint64_t dflt = 0) {
    std::string k = std::string("\"") + key + "\":"; size_t p = l.find(k); if (p == std::string::npos) return dflt;
    return strtoull(l.c_str() + p + k.size(), nullptr, 10);
}

}  // namespace

std::string ChromeTrace(const Capture& c, size_t maxEvents) {
    Derived d(c);
    std::ostringstream os;
    os << "{\"displayTimeUnit\":\"ms\",\"traceEvents\":[\n";
    size_t n = 0; bool first = true;
    auto ev = [&](const std::string& body) { if (n >= maxEvents) return; os << (first ? "" : ",\n") << body; first = false; ++n; };
    auto us = [&](uint64_t t) { return t >= c.t0 ? (double)(t - c.t0) / 1000.0 : 0.0; };
    for (auto& [tid, ti] : c.threads) ev(Fmt("{\"ph\":\"M\",\"pid\":1,\"tid\":%d,\"name\":\"thread_name\",\"args\":{\"name\":\"%s\"}}", tid, JEsc(ti.name).c_str()));
    for (size_t i = 0; i + 1 < d.ft.size(); ++i) ev(Fmt("{\"ph\":\"X\",\"pid\":1,\"tid\":0,\"name\":\"frame %.2f ms\",\"ts\":%.3f,\"dur\":%.3f}", d.fms[i], us(d.ft[i]), (double)(d.ft[i + 1] - d.ft[i]) / 1000.0));
    for (auto& [tid, S] : d.sched) for (auto& iv : S.on) ev(Fmt("{\"ph\":\"X\",\"pid\":1,\"tid\":%d,\"name\":\"on-CPU\",\"ts\":%.3f,\"dur\":%.3f}", tid, us(iv.first), (double)(iv.second - iv.first) / 1000.0));
    for (auto& x : c.samples) {
        if (x.off) ev(Fmt("{\"ph\":\"i\",\"s\":\"t\",\"pid\":1,\"tid\":%d,\"name\":\"%s\",\"ts\":%.3f,\"args\":{\"obj\":\"%s\",\"at\":\"%s\"}}", x.tid, JEsc(x.wait).c_str(), us(x.t_ns), JEsc(x.obj).c_str(), JEsc(Site(x.stack)).c_str()));
        else ev(Fmt("{\"ph\":\"i\",\"s\":\"t\",\"pid\":1,\"tid\":%d,\"name\":\"%s\",\"ts\":%.3f}", x.tid, JEsc(Trunc(Site(x.stack), 200)).c_str(), us(x.t_ns)));
    }
    os << "\n]}\n";
    return os.str();
}

std::string ThreadGroup(const std::string& name) {
    size_t e = name.size();
    while (e > 0 && isdigit((unsigned char)name[e - 1])) --e;
    if (e == name.size() || e == 0) return name;
    std::string g = name.substr(0, e);
    return g + "#";
}

std::string Summary(const Capture& c, const ReportOptions& o) {
    Derived d(c);
    std::vector<Section> secs = { HeaderSec(d), FramesSec(d, o.worstFrames, false), ThreadsSec(d, o.topThreads, 3),
                                  ChainsSec(d, 8), WaitObjSec(d, 8), WineserverSec(d, 5), TopFuncsSec(d, o.topFuncs) };
    std::vector<size_t> caps; for (auto& s : secs) caps.push_back(s.lines.size());
    const size_t budget = o.budgetTokens * 4;
    std::string out = Render(secs, caps);
    // shrink by priority: the lowest section loses lines first (down to its minimum), then the next one up;
    // if the minimums still do not fit, whole sections are dropped from the bottom. The header always stays.
    for (size_t i = secs.size(); i-- > 1 && out.size() > budget;) {
        size_t floor = std::max<size_t>(secs[i].minLines == 99 ? 2 : secs[i].minLines, 2);
        while (caps[i] > floor && out.size() > budget) { caps[i]--; out = Render(secs, caps); }
    }
    for (size_t i = secs.size(); i-- > 1 && out.size() > budget;) { caps[i] = 0; out = Render(secs, caps); }
    out += "full detail: threads.txt waits.txt frames.txt top.txt collapsed.txt flame.svg (samples.jsonl = raw)\n";
    return out;
}

std::string ThreadsText(const Capture& c, int per) {
    Derived d(c);
    std::ostringstream os;
    os << "per-thread detail (busy/runq from schedstat or context switches when available)\n\n";
    for (int tid : d.threadsByBusy()) {
        auto it = d.th.find(tid);
        TAgg a = it == d.th.end() ? TAgg{} : it->second;
        double rq = d.runqPct(tid);
        os << Fmt("%s  busy %.1f%%%s  sampled on %.1f ms  off %.1f ms", d.name(tid).c_str(), d.busyPct(tid), rq >= 0 ? Fmt("  runq %.1f%%", rq).c_str() : "", d.ms(a.onW), d.ms(a.offW));
        if (auto ti = c.threads.find(tid); ti != c.threads.end()) os << Fmt("  nice %d  cpus %s", ti->second.nice, ti->second.cpus.empty() ? "?" : ti->second.cpus.c_str());
        auto s = d.sched.find(tid);
        if (s != d.sched.end()) os << Fmt("  [switches: on %.1f ms, blocked %.1f ms, preempted %.1f ms, %llu wakes]", s->second.onNs / 1e6, s->second.blockNs / 1e6, s->second.preNs / 1e6, (unsigned long long)s->second.wakes);
        os << "\n";
        int n = 0;
        for (auto& [l, w] : Sorted(a.leafOn)) { if (n++ >= per) break; os << Fmt("    on  %6.1f ms  %s\n", d.ms(w), l.c_str()); }
        n = 0;
        for (auto& [l, w] : Sorted(a.siteOn)) { if (n++ >= per) break; os << Fmt("    in  %6.1f ms  %s\n", d.ms(w), l.c_str()); }
        n = 0;
        for (auto& [l, w] : Sorted(a.waits)) { if (n++ >= per) break; os << Fmt("    off %6.1f ms  %s\n", d.ms(w), l.c_str()); }
        n = 0;
        for (auto& [l, w] : Sorted(a.objs)) { if (n++ >= per) break; os << Fmt("    obj %6.1f ms  %s\n", d.ms(w), l.c_str()); }
        n = 0;
        for (auto& [l, w] : Sorted(a.siteOff)) { if (n++ >= per) break; os << Fmt("    at  %6.1f ms  %s\n", d.ms(w), l.c_str()); }
        os << "\n";
    }
    return os.str();
}

std::string WaitsText(const Capture& c) {
    Derived d(c);
    std::vector<Section> secs = { ChainsSec(d, 1000), WaitObjSec(d, 1000), WineserverSec(d, 20) };
    if (!d.wakers.empty()) {
        Section s; s.head = "INFERRED WAKERS (all edges: hits = wakes with the candidate on-CPU in the 300us before; control = same at shifted times)";
        for (auto& w : d.wakers) s.lines.push_back(Fmt("  %s woken by %s: %llu/%llu wakes, control %.1f, lift %.1fx", d.name(w.waiter).c_str(), d.name(w.waker).c_str(),
                                                         (unsigned long long)w.hits, (unsigned long long)w.wakes, w.control, w.lift));
        secs.push_back(s);
    }
    std::vector<size_t> caps; for (auto& s : secs) caps.push_back(s.lines.size());
    return Render(secs, caps);
}

std::string FramesText(const Capture& c) {
    Derived d(c);
    if (d.fms.empty()) return "";
    Section s = FramesSec(d, 20, true);
    std::string o = Render({ s }, { s.lines.size() });
    o += "frame times (ms, in order):\n";
    for (size_t i = 0; i < d.fms.size(); ++i) o += Fmt("%.2f%s", d.fms[i], (i % 16 == 15) ? "\n" : " ");
    return o + "\n";
}

std::string Diff(const Capture& a, const Capture& b, const ReportOptions& o) {
    Derived A(a), B(b);
    std::ostringstream os;
    os << "A: " << a.title << "\nB: " << b.title << "\n";
    {
        std::set<std::string> ea, eb; for (auto& e : a.env) if (e.rfind("build:", 0) == 0) ea.insert(e); for (auto& e : b.env) if (e.rfind("build:", 0) == 0) eb.insert(e);
        for (auto& e : ea) if (!eb.count(e)) os << "WARNING: runs differ: A has '" << e << "'\n";
        for (auto& e : eb) if (!ea.count(e)) os << "WARNING: runs differ: B has '" << e << "'\n";
        for (auto& e : b.env) if (e.rfind("warn:", 0) == 0) os << "B " << e << "\n";
        for (auto& e : a.env) if (e.rfind("warn:", 0) == 0) os << "A " << e << "\n";
        if (a.target != b.target) os << "WARNING: different targets (" << a.target << " vs " << b.target << ")\n";
    }
    os << "values are % of one core (functions, waits) or % of the window (threads), so captures of different length compare\n\n";
    auto rowsOf = [](const std::map<std::string, double>& x, const std::map<std::string, double>& y, size_t top, const char* unit) {
        std::set<std::string> keys; for (auto& [k, v] : x) keys.insert(k); for (auto& [k, v] : y) keys.insert(k);
        std::vector<std::pair<double, std::string>> r;
        for (auto& k : keys) { double va = x.count(k) ? x.at(k) : 0, vb = y.count(k) ? y.at(k) : 0; if (std::fabs(vb - va) >= 0.2) r.push_back({ vb - va, Fmt("  %+7.1f %s  (%6.1f -> %6.1f)  %s", vb - va, unit, va, vb, Trunc(k, 90).c_str()) }); }
        std::sort(r.begin(), r.end(), [](const auto& p, const auto& q) { return std::fabs(p.first) > std::fabs(q.first); });
        std::string s; for (size_t i = 0; i < r.size() && i < top; ++i) s += r[i].second + "\n";
        return s.empty() ? std::string("  (no change >= 0.2)\n") : s;
    };
    auto funcs = [](const Derived& d, bool site) { std::map<std::string, double> m; for (auto& x : d.c.samples) if (!x.off) m[site ? Site(x.stack) : Leaf(x.stack)] += d.core(x.w); return m; };
    auto waits = [](const Derived& d) { std::map<std::string, double> m; for (auto& x : d.c.samples) if (x.off) m[x.wait + (x.obj.empty() ? "" : " " + x.obj)] += d.core(x.w); return m; };
    auto threads = [](const Derived& d, bool group) {
        std::map<std::string, double> m;
        for (int tid : d.threadsByBusy()) { auto it = d.c.threads.find(tid); std::string n = it != d.c.threads.end() ? it->second.name : "?"; m[group ? ThreadGroup(n) : n] += d.busyPct(tid); }
        return m;
    };
    std::string head = os.str(), out;
    if (!A.fms.empty() || !B.fms.empty()) {
        auto fs = [](const Derived& d) { if (d.fms.empty()) return std::string("no frames"); double avg = 0; for (double x : d.fms) avg += x; avg /= (double)d.fms.size();
            return Fmt("avg %.2f ms (%.1f fps) p50 %.2f p90 %.2f p99 %.2f", avg, 1000 / avg, Pctl(d.fms, .5), Pctl(d.fms, .9), Pctl(d.fms, .99)); };
        head += "FRAMES\n  A: " + fs(A) + "\n  B: " + fs(B) + "\n\n";
    }
    auto tgA = threads(A, true), tgB = threads(B, true), tA = threads(A, false), tB = threads(B, false);
    auto sA = funcs(A, true), sB = funcs(B, true), lA = funcs(A, false), lB = funcs(B, false), wA = waits(A), wB = waits(B);
    for (size_t top = (size_t)std::max(5, o.topFuncs * 2); top >= 2; --top) {   // fewer rows per section until it fits
        out = head;
        out += "THREAD GROUPS busy (% of window, summed over the group)\n" + rowsOf(tgA, tgB, top, "%") + "\n";
        out += "THREADS busy (% of window)\n" + rowsOf(tA, tB, top, "%") + "\n";
        out += "ON-CPU SITES (innermost program frame, core%)\n" + rowsOf(sA, sB, top, "core%") + "\n";
        out += "OFF-CPU WAITS (thread-time as core%)\n" + rowsOf(wA, wB, top, "core%") + "\n";
        out += "ON-CPU SELF (leaf frame, core%)\n" + rowsOf(lA, lB, top, "core%") + "\n";
        if (out.size() <= o.budgetTokens * 4) break;
    }
    return out;
}

// ---- noise-aware A/B (`profile diff --gate`) ------------------------------------------------------------------
// A plain diff subtracts two totals; a 1.5 core% swing in a 10 s capture can be noise. Two noise sources:
//   within a run  -- each run's window is cut into K equal time blocks (~0.5 s), a key's share is measured per block,
//                    and the standard error of the block mean is taken (blocks are long against a frame, so their
//                    means are close to independent; a one-block burst is not a trend);
//   between runs  -- identical runs of the same build differ (CPU clocks, scheduling, thread start order). Measured
//                    only when a side has 2+ runs: the spread of the per-run means.
// A side's standard error is the larger of the two; the change is tested with Welch's z. Frame times likewise, on
// the per-frame ms. A change counts when |delta| >= minDelta AND |z| >= zMin.
GateResult Gate(const std::vector<const Capture*>& as, const std::vector<const Capture*>& bs, const GateOptions& g) {
    GateResult r;
    std::ostringstream os;
    if (as.empty() || bs.empty()) { r.comparable = false; r.text = "gate: no captures\n"; return r; }
    for (auto* c : as) if (c->windowSec <= 0) { r.comparable = false; r.text = "gate: a capture has no window length\n"; return r; }
    for (auto* c : bs) if (c->windowSec <= 0) { r.comparable = false; r.text = "gate: a capture has no window length\n"; return r; }
    // comparability: a different Wine/Proton build changes every wait's cost; the image may differ (that is the A/B)
    {
        std::set<std::string> wines;
        for (auto* v : { &as, &bs }) for (auto* c : *v) for (auto& e : c->env) if (e.rfind("build: wine", 0) == 0) wines.insert(e);
        if (wines.size() > 1) { r.comparable = false; os << "NOT COMPARABLE: the runs used different Wine/Proton builds (" << *wines.begin() << " vs " << *wines.rbegin() << ")\n"; }
        if (as[0]->hz != bs[0]->hz || as[0]->engine != bs[0]->engine)
            os << "note: sampling differs (" << as[0]->engine << "@" << as[0]->hz << "Hz vs " << bs[0]->engine << "@" << bs[0]->hz << "Hz); shares are normalized\n";
    }
    // one run's per-key (mean core%, standard error of the block mean)
    struct MS { double m = 0, se = 0; };
    using RunStats = std::map<std::string, MS>;
    auto runStats = [&](const Capture& c, int what, int& kOut, double& secOut) {
        int k = std::max(6, std::min(30, (int)std::lround(c.windowSec * 2))); double sec = c.windowSec / k; kOut = k; secOut = sec;
        std::map<std::string, std::vector<double>> m;
        for (auto& x : c.samples) {
            std::string key;
            if (what == 0) { if (x.off) continue; key = Site(x.stack); }
            else if (what == 1) { if (!x.off) continue; key = x.wait + (x.obj.empty() ? "" : " " + x.obj); }
            else { if (x.off) continue; auto it = c.threads.find(x.tid); key = ThreadGroup(it != c.threads.end() ? it->second.name : "?"); }
            int i = (x.t_ns >= c.t0 && c.t1 > c.t0) ? (int)((double)(x.t_ns - c.t0) / (double)(c.t1 - c.t0) * k) : 0;
            i = std::max(0, std::min(k - 1, i));
            auto& v = m[key]; if (v.empty()) v.assign((size_t)k, 0.0);
            v[(size_t)i] += 100.0 * (double)x.w / ((double)c.hz * sec);
        }
        RunStats out;
        for (auto& [key, v] : m) {
            double mean = 0; for (double x : v) mean += x; mean /= k;
            double ss = 0; for (double x : v) ss += (x - mean) * (x - mean);
            out[key] = { mean, std::sqrt((k > 1 ? ss / (k - 1) : 0) / k) };
        }
        return out;
    };
    // a side = several runs: mean of run means; SE = max(within, between)
    struct Side { double m = 0, se = 0; int present = 0; };
    auto side = [](const std::vector<RunStats>& runs, const std::string& key) {
        Side sd; size_t n = runs.size(); std::vector<double> ms; double w2 = 0;
        for (auto& rs : runs) { auto it = rs.find(key); MS v = it == rs.end() ? MS{} : it->second; if (it != rs.end() && v.m >= 0.5) ++sd.present; ms.push_back(v.m); w2 += v.se * v.se; }
        for (double x : ms) sd.m += x; sd.m /= (double)n;
        double within = std::sqrt(w2 / (double)n / (double)n), between = 0;
        if (n >= 2) { double ss = 0; for (double x : ms) ss += (x - sd.m) * (x - sd.m); between = std::sqrt(ss / (double)(n - 1) / (double)n); }
        sd.se = std::max(within, between);
        return sd;
    };
    struct Row { double d, z, ma, mb, ci; std::string key, kind, tag; bool gated; };
    std::vector<Row> rows;
    const char* kinds[3] = { "site", "wait", "thread group" };
    int kA = 0, kB = 0; double sA = 0, sB = 0;
    for (int what = 0; what < 3; ++what) {
        std::vector<RunStats> ra, rb;
        for (auto* c : as) ra.push_back(runStats(*c, what, kA, sA));
        for (auto* c : bs) rb.push_back(runStats(*c, what, kB, sB));
        std::set<std::string> keys; for (auto* v : { &ra, &rb }) for (auto& rs : *v) for (auto& [k, x] : rs) keys.insert(k);
        for (auto& k : keys) {
            Side A = side(ra, k), B = side(rb, k);
            double se = std::max(std::sqrt(A.se * A.se + B.se * B.se), 0.05);   // floor: a 0-variance key is not infinitely certain
            double d = B.m - A.m, z = d / se;
            if (std::fabs(d) < g.minDelta) continue;
            Row row{ d, z, A.m, B.m, 1.96 * se, k, kinds[what], "", what != 1 };
            // a thread group seen in only one side is usually a thread named differently (a name set after the
            // capture started, a pool that grew); its time moved, it did not appear. Reported, not gated.
            if (what == 2 && (A.present == 0 || B.present == 0)) { row.gated = false; row.tag = A.present == 0 ? " (only in B: renamed/new thread?)" : " (only in A: renamed/gone thread?)"; }
            rows.push_back(row);
        }
    }
    // ...and the group its time moved to (equal and opposite within 15%) is the same rename seen from the other side
    for (auto& o : rows) if (o.kind == "thread group" && !o.gated && !o.tag.empty())
        for (auto& w : rows) if (&w != &o && w.kind == "thread group" && w.gated && w.d * o.d < 0 && std::fabs(w.d + o.d) <= 0.15 * std::fabs(o.d)) {
            w.gated = false; w.tag = " (mirrors " + Trunc(o.key, 30) + ": renamed thread?)"; break; }
    std::sort(rows.begin(), rows.end(), [](const Row& x, const Row& y) { return std::fabs(x.z) > std::fabs(y.z); });
    os << Fmt("NOISE-CHECKED CHANGES  (%zu vs %zu run%s; Welch z, per side SE = max(within-run over %d/%d time blocks, between-run); shown: |delta| >= %.1f core%%; * = |z| >= %.1f)\n",
              as.size(), bs.size(), (as.size() + bs.size()) > 2 ? "s" : "", kA, kB, g.minDelta, g.zMin);
    if (as.size() < 2 || bs.size() < 2)
        os << "  note: with one run on a side, run-to-run variation is not measured and z overstates confidence;\n"
              "        pass 2+ runs per side (A1,A2 B1,B2) before trusting a gate on a small change\n";
    size_t shown = 0;
    for (auto& w : rows) {
        bool sig = std::fabs(w.z) >= g.zMin;
        if (sig && w.d > 0 && w.gated) ++r.regressions;              // more on-CPU time = a regression
        if (sig && w.d > 0 && w.kind == "wait") ++r.waitGrowth;      // waits are reported, not gated
        if (shown++ >= (size_t)g.maxRows) continue;
        os << Fmt("  %s %+7.1f core%% +-%-5.1f z=%+6.1f  (%6.1f -> %6.1f)  %-12s %s%s\n", sig && w.gated ? "*" : sig ? "~" : " ", w.d, w.ci, w.z, w.ma, w.mb,
                  w.kind.c_str(), Trunc(w.key, 80).c_str(), w.tag.c_str());
    }
    if (rows.empty()) os << "  (nothing changed by >= the threshold)\n";
    // frame times: per run, mean + SE over frames; sides combine like the keys
    {
        auto fside = [&](const std::vector<const Capture*>& v, double& m, double& se, std::vector<double>& all) {
            std::vector<double> ms; double w2 = 0; size_t n = 0;
            for (auto* c : v) { Derived D(*c); if (D.fms.size() < 5) continue; ++n;
                double mm = 0; for (double x : D.fms) mm += x; mm /= D.fms.size();
                double ss = 0; for (double x : D.fms) ss += (x - mm) * (x - mm);
                ms.push_back(mm); w2 += ss / (D.fms.size() - 1) / D.fms.size(); all.insert(all.end(), D.fms.begin(), D.fms.end()); }
            if (!n) return false;
            m = 0; for (double x : ms) m += x; m /= n;
            double within = std::sqrt(w2 / n / n), between = 0;
            if (n >= 2) { double ss = 0; for (double x : ms) ss += (x - m) * (x - m); between = std::sqrt(ss / (n - 1) / n); }
            se = std::max(within, between); return true;
        };
        double ma, sa, mb, sb; std::vector<double> fa, fb;
        if (fside(as, ma, sa, fa) && fside(bs, mb, sb, fb)) {
            double se = std::max(std::sqrt(sa * sa + sb * sb), 1e-6), d = mb - ma, z = d / se;
            bool sig = std::fabs(z) >= g.zMin && std::fabs(d) >= std::max(g.minFrameMs, ma * g.minFramePct / 100.0);
            if (sig && d > 0) { ++r.regressions; r.frameRegressed = true; }
            os << Fmt("FRAME TIME  %s mean %.2f -> %.2f ms (%+.2f, +-%.2f, z=%+.1f)  p50 %.2f -> %.2f  p90 %.2f -> %.2f  p99 %.2f -> %.2f  (%zu / %zu frames)\n",
                      sig ? "*" : " ", ma, mb, d, 1.96 * se, z, Pctl(fa, .5), Pctl(fb, .5), Pctl(fa, .9), Pctl(fb, .9), Pctl(fa, .99), Pctl(fb, .99), fa.size(), fb.size());
        }
    }
    os << Fmt("GATE: %d significant regression%s (on-CPU sites / thread groups grew, or frame time)%s%s\n", r.regressions, r.regressions == 1 ? "" : "s",
              r.waitGrowth ? Fmt("; %d wait(s) grew significantly (reported, not gated)", r.waitGrowth).c_str() : "",
              r.comparable ? "" : "; NOT COMPARABLE");
    r.text = os.str();
    return r;
}
GateResult Gate(const Capture& a, const Capture& b, const GateOptions& g) { return Gate(std::vector<const Capture*>{ &a }, std::vector<const Capture*>{ &b }, g); }

bool SaveCapture(const Capture& c, const std::string& dir, std::string& err) {
    {
        std::ofstream f(dir + "/samples.jsonl");
        if (!f) { err = "cannot write " + dir + "/samples.jsonl"; return false; }
        for (auto& s : c.samples) {
            std::string n; auto it = c.threads.find(s.tid); if (it != c.threads.end()) n = it->second.name;
            f << "{\"tid\":" << s.tid << ",\"t_ns\":" << s.t_ns << ",\"state\":\"" << (s.off ? "off" : "on") << "\",\"wait\":\"" << JEsc(s.wait)
              << "\",\"obj\":\"" << JEsc(s.obj) << "\",\"owner\":" << s.owner << ",\"w\":" << s.w << ",\"thread\":\"" << JEsc(n) << "\",\"stack\":[";
            for (size_t k = 0; k < s.stack.size(); ++k) f << (k ? "," : "") << "\"" << JEsc(s.stack[k]) << "\"";
            f << "]}\n";
        }
    }
    {
        std::ofstream f(dir + "/threads.tsv");
        f << "# tid\tname\trun_ns\trunq_ns\tslices\thave_schedstat\tnice\tcpus\n";
        for (auto& [tid, t] : c.threads) f << tid << "\t" << t.name << "\t" << t.runNs << "\t" << t.runqNs << "\t" << t.slices << "\t" << (t.sched ? 1 : 0) << "\t" << t.nice << "\t" << t.cpus << "\n";
    }
    if (!c.switches.empty()) {
        std::ofstream f(dir + "/switches.bin", std::ios::binary);
        for (auto& s : c.switches) { uint32_t hdr[2] = { (uint32_t)s.tid, s.kind }; f.write((const char*)hdr, 8); f.write((const char*)&s.t, 8); }
    }
    { std::ofstream f(dir + "/env.txt"); for (auto& e : c.env) f << e << "\n"; }
    if (!c.marks.empty()) {
        std::ofstream f(dir + "/marks.tsv");
        for (auto& [tid, t] : c.marks) f << tid << "\t" << t << "\n";
    }
    {
        std::ofstream f(dir + "/capture.json");
        f << "{\"title\":\"" << JEsc(c.title) << "\",\"target\":\"" << JEsc(c.target) << "\",\"engine\":\"" << JEsc(c.engine) << "\",\"event\":\"" << JEsc(c.event)
          << "\",\"hz\":" << c.hz << ",\"off_hz\":" << c.offHz << ",\"window_sec\":" << Fmt("%.6f", c.windowSec) << ",\"t0\":" << c.t0 << ",\"t1\":" << c.t1
          << ",\"dropped\":" << c.dropped << ",\"wineserver_cpu\":" << Fmt("%.6f", c.wineserverCpu) << ",\"frame_fn\":\"" << JEsc(c.frameFn) << "\"}\n";
    }
    return true;
}

bool LoadCapture(const std::string& dir, Capture& c, std::string& err) {
    c = Capture{};
    std::string l;
    {
        std::ifstream f(dir + "/capture.json");
        if (f && std::getline(f, l)) {
            JGetStr(l, "title", c.title); JGetStr(l, "target", c.target); JGetStr(l, "engine", c.engine); JGetStr(l, "event", c.event); JGetStr(l, "frame_fn", c.frameFn);
            double v;
            if (JGetNum(l, "hz", v)) c.hz = (int)v;
            if (JGetNum(l, "off_hz", v)) c.offHz = (int)v;
            if (JGetNum(l, "window_sec", v)) c.windowSec = v;
            if (JGetNum(l, "wineserver_cpu", v)) c.wineserverCpu = v;
            c.t0 = JGetU(l, "t0"); c.t1 = JGetU(l, "t1"); c.dropped = JGetU(l, "dropped");
        } else {
            // an older session: run.json carries hz only
            std::ifstream r(dir + "/run.json"); if (r && std::getline(r, l)) { double v; if (JGetNum(l, "hz", v)) c.hz = (int)v; JGetStr(l, "engine", c.engine); }
            c.title = "reverseme profile report " + dir;
        }
    }
    std::ifstream f(dir + "/samples.jsonl");
    if (!f) { err = "cannot open " + dir + "/samples.jsonl"; return false; }
    std::map<int, std::string> nameFromSamples;
    uint64_t tmin = UINT64_MAX, tmax = 0;
    while (std::getline(f, l)) {
        size_t sp = l.find("\"stack\":["); if (sp == std::string::npos) continue;
        LSample s;
        s.tid = (int)JGetU(l, "tid"); s.t_ns = JGetU(l, "t_ns"); s.w = (uint32_t)JGetU(l, "w", 1); if (!s.w) s.w = 1;
        { std::string k = "\"owner\":"; size_t p = l.find(k); if (p != std::string::npos) s.owner = (int)strtoll(l.c_str() + p + k.size(), nullptr, 10); }
        std::string st; JGetStr(l, "state", st); s.off = st == "off";
        JGetStr(l, "wait", s.wait); JGetStr(l, "obj", s.obj);
        std::string tn; if (JGetStr(l, "thread", tn) && !tn.empty()) nameFromSamples[s.tid] = tn;
        for (size_t p = sp + 9; p < l.size() && l[p] != ']';) {
            if (l[p] == '"') { std::string x; size_t e = JStr(l, p, x); if (e == std::string::npos) break; s.stack.push_back(x); p = e; }
            else ++p;
        }
        if (s.t_ns) { tmin = std::min(tmin, s.t_ns); tmax = std::max(tmax, s.t_ns); }
        c.samples.push_back(std::move(s));
    }
    {
        std::ifstream t(dir + "/threads.tsv");
        while (std::getline(t, l)) {
            if (l.empty() || l[0] == '#') continue;
            std::vector<std::string> fld; size_t p = 0; for (;;) { size_t q = l.find('\t', p); fld.push_back(l.substr(p, q == std::string::npos ? std::string::npos : q - p)); if (q == std::string::npos) break; p = q + 1; }
            if (fld.size() < 6) continue;
            ThreadInfo ti; ti.tid = atoi(fld[0].c_str()); ti.name = fld[1]; ti.runNs = strtoull(fld[2].c_str(), nullptr, 10); ti.runqNs = strtoull(fld[3].c_str(), nullptr, 10);
            ti.slices = strtoull(fld[4].c_str(), nullptr, 10); ti.sched = fld[5] == "1";
            if (fld.size() >= 8) { ti.nice = atoi(fld[6].c_str()); ti.cpus = fld[7]; }
            c.threads[ti.tid] = ti;
        }
    }
    for (auto& [tid, n] : nameFromSamples) if (!c.threads.count(tid)) { ThreadInfo ti; ti.tid = tid; ti.name = n; c.threads[tid] = ti; }
    {
        std::ifstream b(dir + "/switches.bin", std::ios::binary);
        char rec[16];
        while (b.read(rec, 16)) { uint32_t h[2]; uint64_t t; memcpy(h, rec, 8); memcpy(&t, rec + 8, 8); c.switches.push_back({ (int)h[0], t, (uint8_t)h[1] }); }
    }
    {
        std::ifstream m(dir + "/marks.tsv");
        while (std::getline(m, l)) { int tid = 0; unsigned long long t = 0; if (sscanf(l.c_str(), "%d %llu", &tid, &t) == 2) c.marks.push_back({ tid, t }); }
    }
    { std::ifstream e(dir + "/env.txt"); while (std::getline(e, l)) if (!l.empty()) c.env.push_back(l); }
    if (!c.t0 && tmax > tmin) { c.t0 = tmin; c.t1 = tmax; }
    if (c.windowSec <= 0 && c.t1 > c.t0) c.windowSec = (double)(c.t1 - c.t0) / 1e9;
    if (c.samples.empty()) { err = "no samples in " + dir + "/samples.jsonl"; return false; }
    return true;
}

// ---- selftest: a canned capture with a known answer ---------------------------------------------
bool AnalysisSelfTest(std::string& report) {
    Capture c;
    c.title = "selftest capture"; c.hz = 1000; c.offHz = 250; c.windowSec = 1.0; c.t0 = 1000000000ull; c.t1 = c.t0 + 1000000000ull;
    const int MAIN = 10, SUBMIT = 11, L1 = 12, L2 = 13, W1 = 14;
    c.threads[MAIN] = { MAIN, "main", 0, 0, 0, false, 0, "" };
    c.threads[SUBMIT] = { SUBMIT, "victory-submit", 900000000ull, 10000000ull, 100, true, 0, "" };
    c.threads[L1] = { L1, "victory-list-1", 0, 0, 0, false, 0, "" };
    c.threads[L2] = { L2, "victory-list-2", 0, 0, 0, false, 0, "" };
    c.threads[W1] = { W1, "wine-worker", 0, 0, 0, false, 0, "" };
    for (auto& [tid, ti] : c.threads) ti.cpus = "0-31";
    c.threads[SUBMIT].nice = 5; c.threads[W1].cpus = "0-3";
    c.env.push_back("build: proton GE-Proton11-14");
    // frames: every 16 ms on MAIN, except one 50 ms frame starting at +480 ms
    uint64_t t = c.t0; std::vector<uint64_t> fstarts;
    while (t < c.t1) { fstarts.push_back(t); c.marks.push_back({ MAIN, t }); t += (t - c.t0 >= 480000000ull && t - c.t0 < 490000000ull) ? 50000000ull : 16000000ull; }
    // samples: 1 ms on-CPU grid for SUBMIT (busy), MAIN busy in heavy_fn only during the slow frame
    for (uint64_t ms = 0; ms < 1000; ++ms) {
        uint64_t ts = c.t0 + ms * 1000000ull + 500000ull;
        c.samples.push_back({ SUBMIT, ts, false, 1, "", "", 0, { "victory.exe!submit_batch", "victory.exe!submit_loop" } });
        bool slow = ms >= 480 && ms < 530;
        if (slow) c.samples.push_back({ MAIN, ts, false, 1, "", "", 0, { "ntdll.dll!memcpy", "game.exe!heavy_fn", "game.exe!frame" } });
        else if (ms % 4 == 0) c.samples.push_back({ MAIN, ts, false, 1, "", "", 0, { "game.exe!light_fn", "game.exe!frame" } });
        if (ms % 4 == 0) {   // 250 Hz off-CPU poll: lists blocked on a mutex the submit thread owns; a wineserver call
            c.samples.push_back({ L1, ts, true, 4, "ntsync", "ntsync:mutex#41", SUBMIT, { "libc.so.6!ioctl", "ntdll.dll!NtWaitForSingleObject", "victory.exe!record_list" } });
            c.samples.push_back({ L2, ts, true, 4, "ntsync", "ntsync:mutex#41", SUBMIT, { "libc.so.6!ioctl", "ntdll.dll!NtWaitForSingleObject", "victory.exe!record_list" } });
            c.samples.push_back({ W1, ts, true, 4, "wineserver", "", 0, { "libc.so.6!read", "ntdll.dll!NtQueryInformationThread", "kernelbase.dll!GetThreadPriority", "victory.exe!poll_prio" } });
        }
    }
    // a holder never seen waiting: owner = -(Wine tid)
    c.samples.push_back({ W1, c.t0 + 5000000ull, true, 4, "ntsync", "ntsync:mutex#77", -240, { "libc.so.6!ioctl", "ntdll.dll!NtWaitForSingleObject", "victory.exe!other_lock" } });

    // context switches: SUBMIT runs short slices at irregular times (an LCG, so not periodic); L1 blocks and is
    // switched in 50 us after each slice ends (it is woken by SUBMIT); MAIN runs at unrelated irregular times.
    {
        uint64_t x = 12345, tt = c.t0 + 100000ull, tm = c.t0 + 1700000ull;
        while (tt + 3000000ull < c.t1) {
            x = x * 6364136223846793005ull + 1442695040888963407ull;
            uint64_t a = tt, b = a + 200000ull;
            c.switches.push_back({ SUBMIT, a, 0 }); c.switches.push_back({ SUBMIT, b, 1 });
            c.switches.push_back({ L1, b + 50000ull, 0 }); c.switches.push_back({ L1, b + 120000ull, 1 });
            tt += 2000000ull + (x >> 33) % 3000000ull;
        }
        while (tm + 3000000ull < c.t1) {
            x = x * 6364136223846793005ull + 1442695040888963407ull;
            c.switches.push_back({ MAIN, tm, 0 }); c.switches.push_back({ MAIN, tm + 250000ull, 1 });
            tm += 1500000ull + (x >> 33) % 4000000ull;
        }
    }

    int fail = 0;
    std::ostringstream os;
    auto chk = [&](const char* what, bool ok) { os << "  [" << (ok ? "ok" : "FAIL") << "] " << what << "\n"; if (!ok) ++fail; };

    ReportOptions ro; ro.budgetTokens = 2500;
    std::string sum = Summary(c, ro);
    chk("summary fits the token budget", sum.size() <= ro.budgetTokens * 4 + 200);
    chk("summary has FRAMES with a ~50 ms max", sum.find("FRAMES") != std::string::npos && sum.find("max 50.00 ms") != std::string::npos);
    chk("worst frame names heavy_fn", sum.find("worst #1: 50.00 ms") != std::string::npos && sum.find("game.exe!heavy_fn") != std::string::npos);
    chk("slow-frame signature grows heavy_fn", sum.find("slow-frame signature") != std::string::npos);
    {
        size_t th = sum.find("THREADS ("), nl = th == std::string::npos ? th : sum.find('\n', th), nl2 = nl == std::string::npos ? nl : sum.find('\n', nl + 1);
        std::string first = nl2 == std::string::npos ? std::string() : sum.substr(nl + 1, nl2 - nl - 1);
        chk("busiest thread first is victory-submit (exact schedstat 90%)", first.find("victory-submit(11)") != std::string::npos && first.find("busy  90.0%") != std::string::npos);
    }
    chk("definite chain: list blocked on mutex#41 -> owner victory-submit", sum.find("victory-list-1(12) blocked") != std::string::npos && sum.find("-> owner victory-submit(11)") != std::string::npos);
    chk("hot wait object mutex#41 with holder doing submit_batch", sum.find("ntsync:mutex#41") != std::string::npos && sum.find("holder victory-submit(11) doing: on-CPU victory.exe!submit_batch") != std::string::npos);
    chk("wineserver attributed to NtQueryInformationThread via poll_prio", sum.find("NtQueryInformationThread") != std::string::npos && sum.find("victory.exe!poll_prio") != std::string::npos);
    chk("thread group victory-list-# x2", sum.find("victory-list-#") != std::string::npos);

    chk("unmapped holder shown by Wine tid", WaitsText(c).find("holder wine-tid 240(no Linux tid") != std::string::npos);
    chk("hitch frames listed (> 2x median)", sum.find("hitches (> 2x median 16.0 ms): 1 frames +0.48s:50.0ms") != std::string::npos);
    chk("effective nice + restricted affinity shown", sum.find("nice 5") != std::string::npos && sum.find("cpus 0-3") != std::string::npos);
    chk("env line in header", sum.find("build: proton GE-Proton11-14") != std::string::npos);
    {
        std::string tr = ChromeTrace(c);
        chk("chrome trace has thread names, frames and on-CPU slices", tr.rfind("{\"displayTimeUnit\"", 0) == 0 && tr.find("victory-submit") != std::string::npos
            && tr.find("\"name\":\"frame 50.00 ms\"") != std::string::npos && tr.find("\"on-CPU\"") != std::string::npos);
    }
    Derived d(c);
    bool wk = false; for (auto& w : d.wakers) if (w.waiter == L1 && w.waker == SUBMIT) wk = true;
    chk("waker inference: victory-list-1 woken by victory-submit", wk);
    bool noFalse = true; for (auto& w : d.wakers) if (w.waker == MAIN) noFalse = false;
    chk("no spurious waker edge to main", noFalse);

    ReportOptions tiny; tiny.budgetTokens = 300;
    std::string small = Summary(c, tiny);
    chk("tiny budget still keeps the header and stays small", small.size() < 300 * 4 + 400 && small.find("selftest capture") != std::string::npos);

    // persistence round trip -> identical summary
    char tmpl[] = "/tmp/rmprof-selftest-XXXXXX";
    std::string dir = mkdtemp(tmpl) ? std::string(tmpl) : std::string();
    std::string err; Capture back;
    bool saved = !dir.empty() && SaveCapture(c, dir, err), loaded = saved && LoadCapture(dir, back, err);
    chk("save + load round trip", saved && loaded && back.samples.size() == c.samples.size() && back.switches.size() == c.switches.size() && back.marks.size() == c.marks.size());
    chk("summary identical after round trip", loaded && Summary(back, ro) == sum);
    if (!dir.empty()) { for (const char* fn : { "samples.jsonl", "threads.tsv", "switches.bin", "marks.tsv", "capture.json", "env.txt" }) ::remove((dir + "/" + fn).c_str()); ::rmdir(dir.c_str()); }

    // diff: B = A with heavy_fn doubled
    Capture b2 = c; b2.title = "selftest B";
    for (uint64_t ms = 0; ms < 200; ++ms) b2.samples.push_back({ MAIN, c.t0 + ms * 1000000ull, false, 1, "", "", 0, { "game.exe!heavy_fn", "game.exe!frame" } });
    std::string df = Diff(c, b2, ro);
    chk("diff shows heavy_fn growth", df.find("game.exe!heavy_fn") != std::string::npos && df.find("+20.0 core%") != std::string::npos);
    chk("thread groups", ThreadGroup("victory-list-11") == "victory-list-#" && ThreadGroup("main") == "main" && ThreadGroup("1234") == "1234");
    // gate: the same capture against itself = no regression; heavy_fn doubled over the whole window = a regression
    // that the gate must catch (the bite), and the opposite direction must not count as one.
    {
        GateOptions go; go.minDelta = 1.0; go.zMin = 3.0;
        GateResult same = Gate(c, c, go);
        chk("gate: a capture against itself has no regression", same.regressions == 0 && same.comparable);
        Capture b3 = c; b3.title = "selftest B3";
        for (uint64_t ms = 0; ms < (uint64_t)(c.windowSec * 1000); ms += 2)
            b3.samples.push_back({ MAIN, c.t0 + ms * 1000000ull, false, 1, "", "", 0, { "game.exe!heavy_fn", "game.exe!frame" } });
        GateResult up = Gate(c, b3, go), down = Gate(b3, c, go);
        auto lineWith = [](const std::string& t, const std::string& k) { size_t p = t.find(k); if (p == std::string::npos) return std::string(); size_t b0 = t.rfind('\n', p); return t.substr(b0 == std::string::npos ? 0 : b0 + 1, p - (b0 == std::string::npos ? 0 : b0 + 1)); };
        chk("gate: a steady +50 core% on heavy_fn is a significant regression (starred row)", up.regressions >= 1 && lineWith(up.text, "game.exe!heavy_fn").rfind("  * ", 0) == 0);
        chk("gate: the same change in the other direction is not a regression", down.regressions == 0);
        // a burst: the same total extra time packed into one block is NOT significant (it is one event, not a trend)
        Capture b4 = c; b4.title = "selftest B4";
        uint64_t burstNs = (uint64_t)(c.windowSec * 1e9 / 30);
        for (uint64_t k = 0; k < 40; ++k) b4.samples.push_back({ MAIN, c.t0 + k * (burstNs / 40), false, 1, "", "", 0, { "game.exe!rare_fn", "game.exe!frame" } });
        GateResult burst = Gate(c, b4, go);
        std::string bl = lineWith(burst.text, "game.exe!rare_fn");
        chk("gate: a one-block burst is measured (shown) but not called significant", !bl.empty() && bl.rfind("    ", 0) == 0 && burst.regressions == 0);
        // a thread renamed between runs (MAIN's name differs): its time moves between groups -> reported, not gated
        Capture b6 = c; for (auto& [tid, t] : b6.threads) if (tid == MAIN) t.name = "renamed-main";
        GateResult ren = Gate(c, b6, go);
        chk("gate: a renamed thread is tagged and not a regression", ren.regressions == 0 && ren.text.find("only in B") != std::string::npos);
        // between-run variation: two A runs at +0 / +20 core% on heavy_fn (mean +10, between-run SE 10) make a ~+14
        // core% B (delta ~4, shown) not significant,
        // while the same B against a single A run is (the within-run SE alone is tiny for a steady load)
        Capture a7 = c, a8 = c; for (uint64_t ms = 0; ms < (uint64_t)(c.windowSec * 1000); ms += 5) a8.samples.push_back({ MAIN, c.t0 + ms * 1000000ull, false, 1, "", "", 0, { "game.exe!heavy_fn", "game.exe!frame" } });
        Capture b7 = c; for (uint64_t ms = 0; ms < (uint64_t)(c.windowSec * 1000); ms += 7) b7.samples.push_back({ MAIN, c.t0 + ms * 1000000ull, false, 1, "", "", 0, { "game.exe!heavy_fn", "game.exe!frame" } });
        GateResult one = Gate(std::vector<const Capture*>{ &a7 }, std::vector<const Capture*>{ &b7 }, go);
        GateResult two = Gate(std::vector<const Capture*>{ &a7, &a8 }, std::vector<const Capture*>{ &b7, &b7 }, go);
        chk("gate: between-run spread (2 runs per side) widens the error: ~+14 core% vs a 0/+20 A is shown, not starred", lineWith(one.text, "game.exe!heavy_fn").rfind("  * ", 0) == 0 && !lineWith(two.text, "game.exe!heavy_fn").empty() && lineWith(two.text, "game.exe!heavy_fn").rfind("  * ", 0) != 0);
        Capture b5 = c; b5.env.push_back("build: wine /other/proton"); Capture a5 = c; a5.env.push_back("build: wine /some/proton");
        chk("gate: different Wine builds = not comparable", !Gate(a5, b5, go).comparable);
    }

    os << (fail ? "\nANALYSIS SELFTEST FAILED\n" : "\nANALYSIS SELFTEST PASSED\n");
    if (fail) os << "\n--- summary ---\n" << sum << "\n--- diff ---\n" << df;
    report = os.str();
    return fail == 0;
}

}  // namespace liveprof
