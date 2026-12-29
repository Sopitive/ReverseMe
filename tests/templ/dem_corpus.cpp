// dem_corpus <decorated.txt> <llvm-undname-output.txt> [-v]: compare TDecor against llvm-undname
#include "../../src/templ/TDecor.h"
#include <fstream>
#include <iostream>
#include <map>
using namespace rmtempl;
static std::string N(const std::string& s) {
    std::string r; for (char c : s) if (c != ' ') r += c;
    for (const char* w : { "__ptr64", "__cdecl", "__thiscall" }) { size_t p; while ((p = r.find(w)) != std::string::npos) r.erase(p, strlen(w)); }
    std::string o; for (size_t i = 0; i < r.size(); ++i) { if (r[i] == '_' && i && r[i-1] == '>' && i + 1 < r.size() && (r[i+1] == '>' || r[i+1] == ',')) continue; o += r[i]; }
    return o;
}
int main(int argc, char** argv) {
    std::ifstream f(argv[1]), g(argv[2]); bool v = argc > 3;
    std::map<std::string, std::string> ref; std::string a, b;
    // llvm-undname stdin mode: "<input>\n<output>\n\n"
    std::string all((std::istreambuf_iterator<char>(g)), {}); size_t p = 0;
    while (p < all.size()) { size_t e = all.find("\n\n", p); std::string rec = all.substr(p, e == std::string::npos ? std::string::npos : e - p); p = e == std::string::npos ? all.size() : e + 2;
        while (!rec.empty() && rec[0] == '\n') rec.erase(0, 1); size_t nl = rec.find('\n'); if (nl == std::string::npos) continue; ref[rec.substr(0, nl)] = rec.substr(nl + 1); }
    size_t noreparse = 0, reparse = 0, plain = 0, declr = 0, symarg = 0, n = 0, ok = 0, same = 0, noref = 0, fail = 0, shown = 0;
    while (std::getline(f, a)) {
        if (a.empty()) continue; ++n;
        Sym y = Demangle(a);
        bool td = a.compare(0, 3, ".?A") == 0;
        auto it = ref.find(td ? "?x@@3" + a.substr(3) + "A" : a);
        if (!y.ok) { if (a[0] != '?' && a.compare(0, 3, ".?A") != 0) { ++plain; continue; } ++fail; if (v && shown < 60 && it != ref.end()) { ++shown; std::cout << "FAIL " << a << "\n   ref " << it->second << "\n"; } continue; }
        ++ok; PrintOpt o; std::string out = PrintSym(y, o);
        if (td) out += " x";
        { std::string pr = td ? PrintName(y.name, o) : PrintSym(y, o); Parser p2(pr); Sym y2 = p2.ParseSymbol(); if (!y2.ok) { ++noreparse; if (v && shown < 80) { ++shown; std::cout << "NOREPARSE " << a << "\n   " << pr << "\n"; } }
          else if (PrintSym(y2, o) != pr) { ++reparse; if (v && shown < 80) { ++shown; std::cout << "REPARSE " << pr << "\n   " << PrintSym(y2, o) << "\n"; } } }
        if (it == ref.end()) { ++noref; continue; }
        auto cut = [](std::string x) { size_t q = x.find(",&"); if (q == std::string::npos) q = x.find("<&"); return q == std::string::npos ? x : x.substr(0, q); };
        std::string no = N(out), nr = N(it->second);
        { size_t a1 = no.rfind("'::"), a2 = nr.rfind("'::"); if (a1 != std::string::npos && a2 != std::string::npos && nr.find("'::`") != std::string::npos) { no = no.substr(a1); nr = nr.substr(a2); } }
        if (no == nr) ++same;
        else if (nr.find("*__cdecl`") != std::string::npos || it->second.find("(__cdecl * __cdecl") != std::string::npos || it->second.find("(__cdecl ** __cdecl") != std::string::npos) ++declr;
        else if (no.find('&') != std::string::npos && cut(no) == cut(nr)) ++symarg; else if (v && shown < 60) { ++shown; std::cout << "DIFF " << a << "\n   got " << out << "\n   ref " << it->second << "\n"; }
    }
    std::cout << "decorated " << n << ": demangled " << ok << ", failed " << fail << " (+" << plain << " undecorated C names)" << ", equal-to-llvm " << same << ", fnptr-return-declarator " << declr << ", demangled-then-parsed: unparsable " << noreparse << " changed " << reparse << ", symbol-arg-elided " << symarg << " (no ref " << noref << ")\n";
}
