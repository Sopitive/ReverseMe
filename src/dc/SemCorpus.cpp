// dc/SemCorpus.cpp — `compare <module> --corpus --semantic`: the semantic gate
// over many functions. The decompiler is single-threaded, so the work is split
// across forked worker processes (each with its own summary cache); every worker
// streams one line per function back through a pipe.
#include "dc/Bridge.h"
#include "dc/Dc.h"
#include "dc/Sem.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif
#include <vector>

namespace dcbridge {

namespace {
std::string OneLine(dc::Decompiler& d, uint32_t rva, const dc::SemOptions& o) {
    dc::SemResult r; std::string err;
    char b[256];
    if (!dc::SemCheck(d, rva, o, r, err)) { snprintf(b, sizeof b, "0x%X\terror\t0\t0\t0\t", rva); return b + err; }
    snprintf(b, sizeof b, "0x%X\t%s\t%d\t%d\t%d\t", rva, r.verdict.c_str(), r.compared, r.runs, r.mismatched);
    std::string s = b + r.why;
    for (auto& x : r.details) { std::string y = x; std::replace(y.begin(), y.end(), '\t', ' '); s += "\t" + y; }
    return s;
}
} // namespace

int SemCorpus(const std::string& pePath, const std::vector<uint32_t>& rvas, int seeds, int jobs, bool verbose) {
    std::string why;
    if (!dc::SemEmuAvailable(why)) { fprintf(stderr, "[ERROR] --semantic: %s\n", why.c_str()); return 2; }
    dc::SemOptions o; o.seeds = seeds > 0 ? seeds : 8; o.verbose = verbose;
    jobs = std::max(1, std::min(jobs, (int)rvas.size()));
#ifdef _WIN32
    if (jobs > 1) fprintf(stderr, "[compare] --jobs: forked workers are Linux-only; the Windows build runs the semantic gate serially\n");
    jobs = 1;
#endif
    std::vector<std::string> lines;
    if (jobs == 1) {
        std::string err; dc::Decompiler* d = dc::ForPath(pePath, err);
        if (!d) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 2; }   // (no summary cache: dev gate, cold by design)
        for (uint32_t r : rvas) lines.push_back(OneLine(*d, r, o));
    } else {
#ifndef _WIN32
        struct W { pid_t pid; int fd; std::string buf; };
        std::vector<W> ws;
        fflush(stdout); fflush(stderr);
        for (int j = 0; j < jobs; ++j) {
            int p[2]; if (pipe(p) != 0) { perror("pipe"); return 2; }
            pid_t pid = fork();
            if (pid < 0) { perror("fork"); return 2; }
            if (pid == 0) {
                close(p[0]);
                std::string err; dc::Decompiler* d = dc::ForPath(pePath, err);
                for (size_t i = (size_t)j; i < rvas.size(); i += (size_t)jobs) {
                    std::string l = d ? OneLine(*d, rvas[i], o) : "0x0\terror\t0\t0\t0\t" + err;
                    l += "\n";
                    for (size_t off = 0; off < l.size();) { ssize_t n = write(p[1], l.data() + off, l.size() - off); if (n <= 0) break; off += (size_t)n; }
                }
                close(p[1]);
                _exit(0);
            }
            close(p[1]);
            ws.push_back({ pid, p[0], {} });
        }
        char buf[65536];
        for (auto& w : ws) {
            ssize_t n;
            while ((n = read(w.fd, buf, sizeof buf)) > 0) w.buf.append(buf, (size_t)n);
            close(w.fd);
            int st = 0; waitpid(w.pid, &st, 0);
            size_t a = 0, e;
            while ((e = w.buf.find('\n', a)) != std::string::npos) { lines.push_back(w.buf.substr(a, e - a)); a = e + 1; }
        }
#endif
    }
    // report: per-function lines for everything that is not a clean ok, then the totals
    std::map<std::string, int> count, reasons;
    int fullyCovered = 0;
    std::sort(lines.begin(), lines.end(), [](const std::string& x, const std::string& y) { return strtoul(x.c_str(), nullptr, 16) < strtoul(y.c_str(), nullptr, 16); });
    for (auto& l : lines) {
        std::vector<std::string> f; size_t a = 0, e;
        while ((e = l.find('\t', a)) != std::string::npos) { f.push_back(l.substr(a, e - a)); a = e + 1; }
        f.push_back(l.substr(a));
        if (f.size() < 6) continue;
        count[f[1]]++;
        if (f[1] == "ok" && atoi(f[2].c_str()) >= o.seeds) ++fullyCovered;
        if (f[1] == "uncheckable") reasons[f[5]]++;
        if (f[1] != "ok" || verbose) {
            printf("%s: %s  (%s/%s seeds compared, %s mismatched)%s\n", f[0].c_str(), f[1].c_str(), f[2].c_str(), f[3].c_str(), f[4].c_str(),
                   f[5].empty() ? "" : ("  [" + f[5] + "]").c_str());
            for (size_t i = 6; i < f.size(); ++i) printf("  %s\n", f[i].c_str());
        }
    }
    printf("\nsemantic gate: %zu function(s), %d seed(s) each\n", lines.size(), o.seeds);
    printf("  ok            %d  (%d with all %d seeds compared)\n", count["ok"], fullyCovered, o.seeds);
    printf("  MISMATCH      %d\n", count["MISMATCH"]);
    printf("  uncheckable   %d\n", count["uncheckable"]);
    if (count["error"]) printf("  error         %d\n", count["error"]);
    for (auto& [r, n] : reasons) printf("    %3d  %s\n", n, r.c_str());
    return count["MISMATCH"] ? 7 : 0;
}

} // namespace dcbridge
