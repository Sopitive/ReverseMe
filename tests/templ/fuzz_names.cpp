// fuzz_names <file> [mutations-per-name]: mutate real names (delete/insert/swap/truncate/duplicate
// runs) and feed both the demangled parser and the decorated demangler. Passes when nothing
// crashes (build with -fsanitize=address,undefined) and every call stays bounded.
#include "../../src/templ/TDecor.h"
#include <fstream>
#include <iostream>
#include <chrono>
using namespace rmtempl;
int main(int argc, char** argv) {
    std::ifstream f(argv[1]); int per = argc > 2 ? atoi(argv[2]) : 20; std::string l;
    uint64_t r = 0x9E3779B97F4A7C15ull; auto rnd = [&]() { r ^= r << 13; r ^= r >> 7; r ^= r << 17; return r; };
    static const char junk[] = "<>(),:*&`'@?$ 0123456789_~[]{}\"\\-=!";
    size_t n = 0, calls = 0, okc = 0; double worst = 0;
    while (std::getline(f, l)) {
        if (l.empty()) continue; ++n;
        for (int m = 0; m <= per; ++m) {
            std::string s = l;
            if (m) {
                int ops = 1 + (int)(rnd() % 4);
                for (int k = 0; k < ops && !s.empty(); ++k) {
                    size_t p = rnd() % s.size();
                    switch (rnd() % 6) {
                    case 0: s.erase(p, 1 + rnd() % 3); break;
                    case 1: s.insert(p, 1, junk[rnd() % (sizeof junk - 1)]); break;
                    case 2: s.resize(p); break;
                    case 3: s.insert(p, s.substr(p, 1 + rnd() % 12)); break;
                    case 4: std::swap(s[p], s[rnd() % s.size()]); break;
                    case 5: s.insert(p, std::string(1 + rnd() % 30, junk[rnd() % (sizeof junk - 1)])); break;
                    }
                }
            }
            auto t0 = std::chrono::steady_clock::now();
            { Parser p(s); Sym y = p.ParseSymbol(); if (y.ok) { ++okc; PrintOpt o; (void)PrintSym(y, o); } }
            { Decor d(s); Sym y = d.Demangle(); if (y.ok) { PrintOpt o; (void)PrintSym(y, o); } }
            double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            if (ms > worst) worst = ms; ++calls;
            if (ms > 500) { std::cout << "SLOW " << ms << "ms: " << s << "\n"; }
        }
    }
    // pathological shapes
    for (int d : { 100, 1000, 5000 }) {
        std::string a, b, c; for (int i = 0; i < d; ++i) { a += "a<"; b += "P6A"; c += "?$a@"; }
        for (auto& s : { a, b, c, a + std::string(d, '>'), "?" + c }) { Parser p(s); (void)p.ParseSymbol(); Decor dd(s); (void)dd.Demangle(); ++calls; }
    }
    std::cout << "fuzz: " << n << " names, " << calls << " calls, " << okc << " parsed, worst " << worst << " ms: no crash\n";
}
