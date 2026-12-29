// `ppc lift`: run the PowerPC decompiler over a sample of functions and report what it could not model.
#include "PpcCliCommon.h"
#include "dc/Dc.h"
#include <algorithm>
#include <chrono>
#include <map>

namespace ppc {
namespace cli {

int RunLiftStats(Ctx& c, const Args& a) {
    std::string err;
    dc::Decompiler* d = dc::ForPath(c.path, err);
    if (!d) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    d->fnName = [&c](uint32_t r) { return c.name(r); };
    std::vector<uint32_t> fns;
    for (auto& f : c.A->fns) if (!(f.how & (DF_THUNK | DF_FUNCLET | DF_ALT))) fns.push_back(f.b);
    long want = a.has("--all") ? (long)fns.size() : a.num("--sample", 300);
    size_t step = want > 0 && (size_t)want < fns.size() ? fns.size() / (size_t)want : 1;
    long nfn = 0, ok = 0, failed = 0, withAsm = 0, nAsm = 0, gotos = 0, bugs = 0, lines = 0;
    std::map<std::string, long> hist;
    auto t0 = std::chrono::steady_clock::now();
    std::vector<std::string> failures;
    for (size_t i = 0; i < fns.size(); i += step) {
        std::string out, e2; nfn++;
        bool good = false;
        dc::OnBigStack([&] { good = d->decompile(fns[i], out, e2); });
        if (!good) { failed++; if (failures.size() < 8) failures.push_back(HexStr(c.va(fns[i])) + ": " + e2); continue; }
        ok++;
        size_t p = 0; bool any = false;
        for (size_t nl; p < out.size(); p = nl + 1) {
            nl = out.find('\n', p); if (nl == std::string::npos) nl = out.size();
            std::string ln = out.substr(p, nl - p); lines++;
            size_t q = ln.find("__asm { ");
            if (q != std::string::npos) {
                any = true; nAsm++;
                std::string t = ln.substr(q + 8); size_t sp = t.find_first_of(" ,;}"); hist[t.substr(0, sp)]++;
            }
            if (ln.find("goto ") != std::string::npos) gotos++;
            if (ln.find("decompiler bug") != std::string::npos) bugs++;
        }
        if (any) withAsm++;
        if (a.has("--print")) printf("%s\n", out.c_str());
    }
    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    printf("// ppc lift %s: %ld function(s) decompiled in %.1fs (%.1f ms each): %ld ok, %ld failed; %ld lines, %ld goto line(s), %ld decompiler-bug marker(s)\n",
           c.mod.c_str(), nfn, secs, nfn ? 1000.0 * secs / nfn : 0.0, ok, failed, lines, gotos, bugs);
    printf("// %ld function(s) contain an instruction the lifter does not model (%ld __asm statement(s))\n", withAsm, nAsm);
    std::vector<std::pair<long, std::string>> hv; for (auto& kv : hist) hv.push_back({ kv.second, kv.first });
    std::sort(hv.rbegin(), hv.rend());
    for (size_t i = 0; i < hv.size() && i < (size_t)a.num("--top", 40); i++) printf("  %6ld  %s\n", hv[i].first, hv[i].second.c_str());
    for (auto& f : failures) printf("  failed %s\n", f.c_str());
    return 0;
}

}  // namespace cli
}  // namespace ppc
