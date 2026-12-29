// show_compact <decorated.txt> [pattern] : decorated -> full form -> compact display
#include "../../src/templ/TDecor.h"
#include "../../src/templ/TCompact.h"
#include <fstream>
#include <iostream>
using namespace rmtempl;
int main(int argc, char** argv) {
    std::ifstream f(argv[1]); std::string l; std::string pat = argc > 2 ? argv[2] : ""; size_t shown = 0, total = 0, changed = 0, longer = 0;
    while (std::getline(f, l)) {
        Sym y = Demangle(l); if (!y.ok) continue;
        PrintOpt o; std::string full = PrintSym(y, o); ++total;
        std::string c = DisplayRaw(full);
        if (c != full) ++changed;
        if (full.size() > c.size()) longer += full.size() - c.size();
        if (c != full && (pat.empty() || full.find(pat) != std::string::npos) && shown < 12) { ++shown; std::cout << full << "\n   -> " << c << "\n"; }
    }
    std::cout << total << " names, " << changed << " compacted, " << longer << " characters removed\n";
}
