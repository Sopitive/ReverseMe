// live/Profile.cpp -- see Profile.h. Engine-agnostic aggregation + output for `reverseme profile`.
#include "live/Profile.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <sstream>

namespace liveprof {
namespace {

std::string esc(const std::string& s) {  // minimal XML escape for SVG text
    std::string o; o.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '&': o += "&amp;"; break;
            case '<': o += "&lt;"; break;
            case '>': o += "&gt;"; break;
            case '"': o += "&quot;"; break;
            default: o += c;
        }
    }
    return o;
}

// A deterministic colour for a frame: hue by state (warm = on-CPU, cool = off-CPU), lightness
// jittered by a hash of the label so neighbouring frames are distinguishable. Both palettes keep
// a mid lightness so dark text stays readable in either UI theme.
std::string colour(const std::string& label, bool mostlyOff) {
    uint32_t h = 2166136261u;
    for (char c : label) { h ^= (uint8_t)c; h *= 16777619u; }
    int jitter = (int)(h % 40);                 // 0..39
    if (mostlyOff) {                            // cool: blue-cyan
        char b[16]; snprintf(b, sizeof b, "#%02x%02x%02x", 70 + jitter, 120 + jitter, 190 + jitter);
        return b;
    }
    char b[16]; snprintf(b, sizeof b, "#%02x%02x%02x", 210 + (jitter / 2), 110 + jitter, 60 + jitter / 2);  // warm: orange-red
    return b;
}

}  // namespace

FrameSym Profile::resolve(uint64_t pc) {
    auto it = symCache_.find(pc);
    if (it != symCache_.end()) return it->second;
    FrameSym fs = sym_ ? sym_(pc) : FrameSym{};
    if (fs.label.empty()) {
        char b[32]; snprintf(b, sizeof b, "0x%llx", (unsigned long long)pc);
        fs.label = b;
    }
    symCache_[pc] = fs;
    return fs;
}

void Profile::add(const Sample& s) {
    const bool off = s.state == State::OffCpu;
    const uint64_t W = s.w ? s.w : 1;
    if (off) nOff_ += W; else nOn_ += W;
    if (off) waitHist_[s.wait.empty() ? "(unknown)" : s.wait] += W;

    // Resolve the stack outermost-first (the raw stack is innermost-first).
    struct Fr { uint64_t id; std::string label; uint64_t pc; };
    std::vector<Fr> fr;
    for (auto it = s.pcs.rbegin(); it != s.pcs.rend(); ++it) {
        FrameSym fs = resolve(*it);
        fr.push_back({ fs.func ? fs.func : *it, fs.label, *it });
    }
    if (fr.empty()) fr.push_back({ 0, "[no stack]", 0 });

    // Call tree: descend from the root, crediting total at every frame, self at the innermost.
    Node* n = &root_;
    if (off) root_.totOff += W; else root_.totOn += W;
    for (size_t i = 0; i < fr.size(); ++i) {
        Node& k = n->kids[fr[i].id];
        if (k.label.empty()) { k.id = fr[i].id; k.label = fr[i].label; }
        if (off) k.totOff += W; else k.totOn += W;
        n = &k;
    }
    if (off) n->selfOff += W; else n->selfOn += W;
    n->pcHist[fr.back().pc] += W;

    // Flat per-function stats: total counts each function once per sample; self the innermost only.
    std::map<uint64_t, const Fr*> uniq;
    for (auto& f : fr) uniq.emplace(f.id, &f);
    for (auto& [id, f] : uniq) {
        FlatStat& fs = flat_[id];
        if (fs.label.empty()) { fs.id = id; fs.label = f->label; }
        if (off) fs.totOff += W; else fs.totOn += W;
    }
    {
        FlatStat& fs = flat_[fr.back().id];
        if (off) fs.selfOff += W; else fs.selfOn += W;
    }

    // Collapsed stack key (outermost-first, ';'-joined), split by state.
    std::string key;
    for (size_t i = 0; i < fr.size(); ++i) { if (i) key += ';'; key += fr[i].label; }
    auto& c = stacks_[key];
    if (off) c.second += W; else c.first += W;
}

std::vector<FlatStat> Profile::flat() const {
    std::vector<FlatStat> v;
    v.reserve(flat_.size());
    for (auto& [id, f] : flat_) v.push_back(f);
    std::sort(v.begin(), v.end(), [](const FlatStat& a, const FlatStat& b) {
        uint64_t as = a.selfOn + a.selfOff, bs = b.selfOn + b.selfOff;
        if (as != bs) return as > bs;
        uint64_t at = a.totOn + a.totOff, bt = b.totOn + b.totOff;
        if (at != bt) return at > bt;
        return a.label < b.label;
    });
    return v;
}

std::string Profile::collapsed(bool withState) const {
    std::vector<std::string> lines;
    for (auto& [key, cnt] : stacks_) {
        if (!withState) {
            lines.push_back(key + " " + std::to_string(cnt.first + cnt.second));
            continue;
        }
        if (cnt.first) lines.push_back(key + " " + std::to_string(cnt.first));
        if (cnt.second) {
            // Suffix the innermost frame so a folded flame can colour off-CPU time.
            std::string k = key;
            auto p = k.find_last_of(';');
            std::string tail = p == std::string::npos ? k : k.substr(p + 1);
            std::string head = p == std::string::npos ? "" : k.substr(0, p + 1);
            lines.push_back(head + tail + " (off) " + std::to_string(cnt.second));
        }
    }
    std::sort(lines.begin(), lines.end());
    std::string o;
    for (auto& l : lines) { o += l; o += '\n'; }
    return o;
}

std::string Profile::topText(const Options& o) const {
    const uint64_t N = nOn_ + nOff_;
    std::ostringstream os;
    os << o.title << "\n";
    os << N << " samples (" << nOn_ << " on-CPU, " << nOff_ << " off-CPU)\n\n";
    os << "  self%   self(on/off)     total%  total(on/off)    function\n";
    if (!N) return os.str();
    for (auto& f : flat()) {
        uint64_t self = f.selfOn + f.selfOff, tot = f.totOn + f.totOff;
        double totPct = 100.0 * tot / N, selfPct = 100.0 * self / N;
        if (totPct < o.minPercent) continue;
        char line[256];
        snprintf(line, sizeof line, "  %5.1f   %6llu/%-6llu    %5.1f   %6llu/%-6llu    %s\n",
                 selfPct, (unsigned long long)f.selfOn, (unsigned long long)f.selfOff,
                 totPct, (unsigned long long)f.totOn, (unsigned long long)f.totOff, f.label.c_str());
        os << line;
    }
    if (nOff_ && !waitHist_.empty()) {
        std::vector<std::pair<std::string, uint64_t>> w(waitHist_.begin(), waitHist_.end());
        std::sort(w.begin(), w.end(), [](const auto& a, const auto& b) { return a.second != b.second ? a.second > b.second : a.first < b.first; });
        os << "\noff-CPU waits (" << nOff_ << " samples):\n";
        for (auto& [label, cnt] : w) {
            char line[128];
            snprintf(line, sizeof line, "  %5.1f%%  %8llu  %s\n", 100.0 * cnt / nOff_, (unsigned long long)cnt, label.c_str());
            os << line;
        }
    }
    return os.str();
}

std::string Profile::flameSvg(const Options& o) const {
    const uint64_t rootTot = root_.totOn + root_.totOff;
    const int W = o.flameWidth, rowH = 16, pad = 10, textMin = 28;

    // Deterministic child order: (total desc, label asc). Collect rows [depth][ {x0,x1,node} ].
    struct Cell { double x0, x1; const Node* n; int depth; };
    std::vector<Cell> cells;
    int maxDepth = 0;
    std::function<void(const Node&, double, double, int)> lay =
        [&](const Node& n, double x0, double x1, int depth) {
            if (depth > 0) { cells.push_back({ x0, x1, &n, depth - 1 }); maxDepth = std::max(maxDepth, depth - 1); }
            uint64_t nt = n.totOn + n.totOff;
            if (!nt) return;
            std::vector<const Node*> ks;
            for (auto& [id, k] : n.kids) ks.push_back(&k);
            std::sort(ks.begin(), ks.end(), [](const Node* a, const Node* b) {
                uint64_t at = a->totOn + a->totOff, bt = b->totOn + b->totOff;
                if (at != bt) return at > bt;
                return a->label < b->label;
            });
            double span = x1 - x0, cur = x0;
            for (const Node* k : ks) {
                double w = span * (double)(k->totOn + k->totOff) / (double)nt;
                lay(*k, cur, cur + w, depth + 1);
                cur += w;
            }
        };
    if (rootTot) lay(root_, pad, W - pad, 0);

    int H = (maxDepth + 1) * rowH + 2 * pad + 24;
    std::ostringstream s;
    s << "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"" << W << "\" height=\"" << H
      << "\" font-family=\"monospace\" font-size=\"11\">\n";
    s << "<rect width=\"" << W << "\" height=\"" << H << "\" fill=\"#ffffff\"/>\n";
    s << "<text x=\"" << pad << "\" y=\"16\" font-size=\"12\" fill=\"#222\">" << esc(o.title)
      << "  (" << rootTot << " samples, warm=on-CPU cool=off-CPU)</text>\n";
    int top = 24 + pad;
    for (auto& c : cells) {
        double w = c.x1 - c.x0;
        if (w < 0.5) continue;
        int y = H - pad - (c.depth + 1) * rowH;
        (void)top;
        bool mostlyOff = (c.n->totOff > c.n->totOn);
        uint64_t nt = c.n->totOn + c.n->totOff;
        double pct = rootTot ? 100.0 * nt / rootTot : 0.0;
        s << "<rect x=\"" << c.x0 << "\" y=\"" << y << "\" width=\"" << w << "\" height=\"" << (rowH - 1)
          << "\" fill=\"" << colour(c.n->label, mostlyOff) << "\" stroke=\"#ffffff\" stroke-width=\"0.5\">";
        char tip[256];
        snprintf(tip, sizeof tip, "%s  %.1f%% (%llu)", c.n->label.c_str(), pct, (unsigned long long)nt);
        s << "<title>" << esc(tip) << "</title></rect>\n";
        if (w >= textMin) {
            int chars = (int)(w / 6.2) - 1;
            std::string lbl = c.n->label;
            if (chars > 0 && (int)lbl.size() > chars) lbl = lbl.substr(0, chars);
            if (chars > 0)
                s << "<text x=\"" << (c.x0 + 2) << "\" y=\"" << (y + rowH - 4) << "\" fill=\"#111\">"
                  << esc(lbl) << "</text>\n";
        }
    }
    s << "</svg>\n";
    return s.str();
}

bool SelfTest(std::string& report) {
    struct Ent { uint64_t lo, hi, func; const char* mod; const char* name; };
    static const Ent tab[] = {
        { 0x1000, 0x1100, 0x1000, "game.exe", "main" },
        { 0x2000, 0x2100, 0x2000, "game.exe", "frame_update" },
        { 0x3000, 0x3100, 0x3000, "game.exe", "object_update" },
        { 0x4000, 0x4100, 0x4000, "game.exe", "render_present" },
        { 0x5000, 0x5100, 0x5000, "ntdll.dll", "NtWaitForSingleObject" },
    };
    SymFn sym = [](uint64_t pc) -> FrameSym {
        for (auto& e : tab)
            if (pc >= e.lo && pc < e.hi) return { e.func, e.mod, std::string(e.mod) + "!" + e.name };
        return {};
    };
    Profile p(sym);
    for (int i = 0; i < 40; ++i) p.add({ 1, 0, State::OnCpu, "", { 0x3000 + (uint64_t)(i % 8), 0x2010, 0x1010 }, {} });
    for (int i = 0; i < 10; ++i) p.add({ 1, 0, State::OnCpu, "", { 0x4000, 0x2010, 0x1010 }, {} });
    for (int i = 0; i < 50; ++i) p.add({ 2, 0, State::OffCpu, "present", { 0x5000, 0x4010, 0x1010 }, {} });

    int fail = 0;
    std::ostringstream os;
    auto chk = [&](const char* what, bool ok) { os << "  [" << (ok ? "ok" : "FAIL") << "] " << what << "\n"; if (!ok) ++fail; };

    chk("100 samples total", p.samples() == 100);
    chk("50 on-CPU / 50 off-CPU", p.samplesOn() == 50 && p.samplesOff() == 50);

    uint64_t ouSelf = 0, ntSelf = 0, fuTot = 0, mainTot = 0;
    for (auto& f : p.flat()) {
        if (f.label == "game.exe!object_update") ouSelf = f.selfOn + f.selfOff;
        if (f.label == "ntdll.dll!NtWaitForSingleObject") ntSelf = f.selfOn + f.selfOff;
        if (f.label == "game.exe!frame_update") fuTot = f.totOn + f.totOff;
        if (f.label == "game.exe!main") mainTot = f.totOn + f.totOff;
    }
    chk("object_update self == 40 (hot path, 8 leaf pcs folded)", ouSelf == 40);
    chk("NtWaitForSingleObject self == 50 (all off-CPU)", ntSelf == 50);
    chk("frame_update total == 50", fuTot == 50);
    chk("main total == 100 (root of every stack)", mainTot == 100);

    std::string c1 = p.collapsed(true), c2 = p.collapsed(true);
    chk("collapsed() is deterministic", c1 == c2);
    chk("off-CPU collapsed line is suffixed", c1.find("NtWaitForSingleObject (off) 50") != std::string::npos);

    Options o; o.title = "selftest game.exe"; o.minPercent = 0.0;
    std::string top = p.topText(o), svg = p.flameSvg(o);
    chk("top table lists object_update", top.find("object_update") != std::string::npos);
    chk("off-CPU waits breakdown present", top.find("off-CPU waits (50 samples)") != std::string::npos && top.find("present") != std::string::npos);
    chk("wait histogram has present=50", p.waitHist().count("present") && p.waitHist().at("present") == 50);
    chk("flame SVG well-formed start", svg.size() > 200 && svg.rfind("<svg", 0) == 0);
    chk("flame SVG names object_update", svg.find("object_update") != std::string::npos);

    os << (fail ? "\nSELFTEST FAILED\n" : "\nSELFTEST PASSED\n");
    report = os.str();
    return fail == 0;
}

}  // namespace liveprof
