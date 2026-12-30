// parse_corpus <file> [-v] : parse every line, check whitespace-insensitive round trip + idempotence
#include "../../src/templ/TName.h"
#include <fstream>
#include <iostream>
#include <chrono>
using namespace rmtempl;
static std::string Norm(std::string s) {
    if (!s.empty() && s.back() == '?') s.pop_back();
    for (size_t q; (q = s.find("%2C")) != std::string::npos; ) s.replace(q, 3, ",");
    std::string r; for (char c : s) if (c != ' ' && c != '\t' && c != '_') r += c;
    // IDA `>_>` / `>_,` and the old `> >`
    std::string o; for (size_t i = 0; i < r.size(); ++i) { if (r[i] == '_' && i && r[i-1] == '>' && i + 1 < r.size() && (r[i+1] == '>' || r[i+1] == ',')) continue; o += r[i]; }
    return o;
}
int main(int argc, char** argv) {
    std::ifstream f(argv[1]); bool v = argc > 2; std::string l; size_t hyph = 0, n = 0, fail = 0, soft = 0, rt = 0, idem = 0; size_t shown = 0;
    auto t0 = std::chrono::steady_clock::now();
    while (std::getline(f, l)) {
        if (l.empty()) continue;
        { bool hy = l.find('-') != std::string::npos && l.find_first_of("<>:(`~ ") == std::string::npos; if (hy) { ++hyph; continue; } }
        ++n;
        Parser p(l); Sym y = p.ParseSymbol();
        if (!y.ok) { ++fail; if (v && shown++ < 40) std::cout << "FAIL " << l << "\n"; continue; }
        if (y.soft) { ++soft; if (v && shown++ < 40) std::cout << "SOFT " << l << "\n"; }
        PrintOpt o; std::string out = PrintSym(y, o);
        if (Norm(out) != Norm(l)) { ++rt; if (v && shown++ < 40) std::cout << "RT   " << l << "\n  -> " << out << "\n"; }
        Parser p2(out); Sym y2 = p2.ParseSymbol();
        if (!y2.ok || PrintSym(y2, o) != out) { ++idem; if (v && shown++ < 40) std::cout << "IDEM " << l << "\n  -> " << out << "\n"; }
    }
    double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    std::cout << argv[1] << ": " << n << " names (+" << hyph << " hyphenated registration names skipped), parse-fail " << fail << ", soft(raw args) " << soft << ", roundtrip-diff " << rt << ", not-idempotent " << idem << "  (" << ms << " ms)\n";
}
