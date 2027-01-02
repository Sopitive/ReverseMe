// tests/slice_driver.cpp -- the `slice` verb without the rest of the engine: src/slice + src/dc behind a small main, for a sanitizer
// build. `slice_driver slice <module> <rva|export> --dll <file> [options]` prints what `reverseme slice` prints (without class headers
// and stored names); `slice_driver sweep <file> <count> [step]` slices that many of the file's functions, several targets each.
#include "slice/SliceRun.h"
#include "slice/Slice.h"
#include "dc/Bridge.h"
#include "dc/Dc.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>

static int Sweep(const std::string& file, size_t count, size_t step) {
    std::string err; dc::Decompiler* d = dc::ForPath(file, err);
    if (!d) { std::cerr << err << "\n"; return 2; }
    size_t fns = 0, slices = 0, refused = 0, shown = 0, total = 0, unc = 0, seen = 0, bad = 0; double tSlice = 0, worst = 0, ratio = 0; uint32_t worstAt = 0;
    std::vector<double> pct; std::map<std::string, int> reasons;
    for (auto& rf : d->image().pdata) {
        if (rf.root != rf.begin || rf.end - rf.begin < 64 || seen++ % step) continue;
        if (fns >= count) break;
        dc::LineMap lm; std::string text;
        const std::function<void(const dc::PrintedFn&)> cb = [&](const dc::PrintedFn& p) {
            const slicer::EffectFn facts = slicer::CalleeFacts(p.d);
            std::vector<int> at;   // targets: the statements at 1/4, 1/2, 3/4 and the last one
            std::vector<int> code; for (size_t i = 0; i < p.body.size(); ++i) if (i + p.head < lm.lines.size() && p.body[i].node && !lm.lines[i + p.head].insns.empty()) code.push_back((int)(i + p.head) + 1);
            for (int k = 1; k <= 4 && !code.empty(); ++k) at.push_back(code[std::min(code.size() - 1, code.size() * k / 4)]);
            for (int line : at) for (bool fw : { false, true }) {
                slicer::Request q; q.forward = fw; q.line = line; slicer::Result r; std::string why;
                auto t0 = std::chrono::steady_clock::now();
                const bool ok = slicer::Slice(p, lm, q, facts, r, why);
                const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
                tSlice += ms; if (ms > worst) { worst = ms; worstAt = rf.begin; }
                if (!ok) {   // the line itself: it tells which kind of line is not covered
                    ++refused; size_t a = 0; for (int i = 1; i < line; ++i) a = p.text.find('\n', a) + 1;
                    ++reasons[why + ": " + p.text.substr(a, p.text.find('\n', a) - a)]; continue;
                }
                const std::string out = slicer::Render(text.empty() ? p.text : text, r);
                int depth = 0; for (char c : out) depth += c == '{' ? 1 : c == '}' ? -1 : 0;   // (strings with braces: counted in the full text as well)
                int full = 0; for (char c : p.text) full += c == '{' ? 1 : c == '}' ? -1 : 0;
                if (depth != full && full == 0) { ++bad; printf("unbalanced 0x%X line %d %s\n", rf.begin, line, fw ? "forward" : "back"); }
                if (fw) continue;
                ++slices; shown += r.shown; total += r.total; unc += r.uncertain; if (r.total) { ratio += 1.0 - (double)r.shown / r.total; pct.push_back(100.0 * r.shown / r.total); }
            }
        };
        if (!dcbridge::DecompileLineMap(file, rf.begin, nullptr, nullptr, text, err, lm, nullptr, &cb)) { ++refused; ++reasons[err]; continue; }
        ++fns;
    }
    std::sort(pct.begin(), pct.end());
    printf("functions %zu, backward slices %zu, refused %zu, unbalanced %zu\n", fns, slices, refused, bad);
    printf("lines shown %zu of %zu (%zu uncertain); average reduction per slice %.1f%%, median slice shows %.1f%%\n", shown, total, unc, slices ? 100 * ratio / slices : 0.0, pct.empty() ? 0.0 : pct[pct.size() / 2]);
    printf("slicing time %.1f ms per slice, worst %.1f ms at 0x%X\n", slices ? tSlice / (2 * slices) : 0.0, worst, worstAt);
    for (auto& [w, n] : reasons) printf("refused %d: %s\n", n, w.c_str());
    return bad ? 1 : 0;
}

int main(int argc, char** argv) {
    if (argc >= 4 && !strcmp(argv[1], "sweep")) return Sweep(argv[2], strtoul(argv[3], nullptr, 10), argc > 4 ? strtoul(argv[4], nullptr, 10) : 1);
    slicer::Options o; slicer::Where w; std::string err, out;
    const bool whole = argc > 1 && !strcmp(argv[1], "func");   // `func <module> <fn> --dll <file>`: the text the slice is taken from
    std::vector<char*> av(argv, argv + argc); char line[] = "--line", one[] = "1", verb[] = "slice"; if (whole) { av[1] = verb; av.push_back(line); av.push_back(one); }
    if (argc < 2 || (!whole && strcmp(argv[1], "slice")) || !slicer::Parse((int)av.size(), av.data(), o, err)) { std::cerr << "[ERROR] slice: " << err << "\n"; return 1; }
    w.pe = o.dll; dc::Decompiler* d = dc::ForPath(w.pe, err);
    if (!d) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    w.base = d->image().base;
    auto find = [&](const std::string& t) -> uint32_t {
        for (auto& [r, n] : d->image().exports) if (n == t) return r;
        char* e = nullptr; uint64_t v = strtoull(t.c_str() + (t.rfind("sub_", 0) == 0 ? 4 : 0), &e, 16); return e && !*e ? (uint32_t)(v >= w.base ? v - w.base : v) : 0; };
    w.rva = find(o.fn); if (!w.rva) { std::cerr << "[ERROR] no function " << o.fn << "\n"; return 4; }
    if (!o.to.empty()) w.to = find(o.to);
    if (whole) { if (!dcbridge::Decompile(w.pe, w.rva, false, nullptr, nullptr, out, err)) { std::cerr << err << "\n"; return 3; } std::cout << out; return 0; }
    const int rc = slicer::Run(o, w, out, err);
    if (rc) { std::cerr << "[ERROR] slice: " << err << "\n"; return rc; }
    std::cout << out; return 0;
}
