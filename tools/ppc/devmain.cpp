// Dev harness: bench / quick disassembly without the full reverseme build.
//   clang++ -std=c++20 -Isrc tools/ppc/devmain.cpp src/ppc/Ppc*.cpp -o devbench
#include "ppc/PpcBench.h"
#include "ppc/PpcOracle.h"
#include "ppc/PpcAnalysis.h"
#include "ppc/PpcFmt.h"
#include "ppc/PpcDis.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
int main(int argc, char** argv) {
    if (argc >= 4 && !strcmp(argv[1], "fdis")) {
        std::string err; auto A = ppc::GetAnalysis(argv[2], err); if (!A) return 2;
        uint32_t va = (uint32_t)strtoul(argv[3], 0, 16); const ppc::Fn* f = A->ownerAt(va - (uint32_t)A->img->base);
        if (!f) return 3; ppc::DisOpts o; o.module = "m"; printf("%s", ppc::DisassembleFunction(*A, *f, o).c_str()); return 0;
    }
    if (argc >= 5 && !strcmp(argv[1], "dis")) {
        std::string err; auto im = ppc::Image::Get(argv[2], err); if (!im) return 2;
        uint32_t va = (uint32_t)strtoul(argv[3], 0, 16), n = atoi(argv[4]);
        for (uint32_t i = 0; i < n; i++) {
            ppc::Insn in; if (!ppc::Fetch(*im, va - (uint32_t)im->base + i * 4, in)) break;
            printf("%08X  %08X  %s\n", in.addr, in.word, ppc::Format(in).c_str());
        }
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "oracle")) return ppc::RunOracleOnImage(argv[2], argc > 3 ? strtoull(argv[3], 0, 0) : 0, argc > 4) < 0 ? 2 : 0;
    if (argc < 2) return 2;
    return ppc::RunBench(argv[1], argc > 2 ? argv[2] : "", false, argc > 3);
}
