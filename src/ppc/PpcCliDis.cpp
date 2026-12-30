#include "PpcCliCommon.h"
#include <algorithm>

namespace ppc {
namespace cli {

// reverseme func <module> <fn> --asm | ppc dis <module> <addr> [count]
int RunDis(Ctx& c, const Args& a) {
    if (a.pos.size() < 2) { std::cerr << "usage: reverseme ppc dis <module> <fn|addr> [count] [--to <addr>] [--bytes N] [--no-words]\n"; return 2; }
    uint32_t r; if (!c.resolve(a.pos[1], r)) return 2;
    const Analysis& A = *c.A;
    DisOpts o; o.module = c.mod; o.words = !a.has("--no-words"); o.annotate = !a.has("--no-annotate");
    const Fn* f = A.ownerAt(r);
    uint32_t b = r, e = r;
    uint64_t cnt = 0;
    if (a.pos.size() > 2) ParseNum(a.pos[2], cnt);
    if (a.cmd == "ppc" || cnt) {                       // exact range from the address
        if (!cnt) cnt = 32;
        b = r & ~3u; e = b + (uint32_t)cnt * 4;
        if (a.str("--to").size()) { uint32_t t; if (c.resolve(a.str("--to"), t)) e = t & ~3u; }
    } else if (f) {
        b = f->b; e = f->e;
        if (a.str("--from").size()) { uint32_t t; if (c.resolve(a.str("--from"), t) && t >= b && t < e) b = t & ~3u; }
        if (a.str("--to").size()) { uint32_t t; if (c.resolve(a.str("--to"), t) && t > b && t <= e) e = t & ~3u; }
        if (a.str("--around").size()) {
            uint32_t t; long ctx = a.num("--ctx", 8);
            if (c.resolve(a.str("--around"), t)) { b = std::max<long>(f->b, (long)(t & ~3u) - ctx * 4); e = std::min<long>(f->e, (long)(t & ~3u) + (ctx + 1) * 4); }
        }
        if (a.str("--bytes").size()) e = std::min<uint32_t>(e, b + (uint32_t)a.num("--bytes", 0));
    } else { std::cerr << "[ERROR] " << c.modOff(r) << " is not inside a known function (use `ppc dis <module> <addr> <count>`)\n"; return 2; }
    if (e <= b || !A.img->at(b, 4)) { std::cerr << "[ERROR] nothing to disassemble at " << c.modOff(r) << "\n"; return 2; }
    printf("%s", DisassembleRange(A, b, e, o).c_str());
    return 0;
}

}  // namespace cli
}  // namespace ppc
