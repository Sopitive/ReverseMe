// hermes/HbcDefs.cpp -- recognise Metro's `__d(factory, moduleId, [dependencyMap])` calls inside a function.
#include "hermes/HbcIndex.h"
#include <cstring>
namespace hbc {

// the instruction that last wrote `reg` within the window before history index `at` (-1 when none)
static int LastDef(const std::vector<Insn>& h, int at, uint32_t reg) {
    for (int i = at - 1; i >= 0 && i >= at - 48; --i) if (WritesDst(h[i].Info()) && h[i].v[0] == reg) return i;
    return -1;
}

void Index::ScanDefines(const Bundle& b, uint32_t fn, uint32_t strId) {
    const Func& f = b.funcs[fn]; std::vector<Insn> h; h.reserve(f.size / 3 + 4);
    Insn in; uint32_t off = 0;
    while (off < f.size && b.Decode(f, off, in) && !in.bad) {
        const OpInfo& oi = in.Info(); int me = (int)h.size(); h.push_back(in); off += in.len;
        int na = InlineArgs(oi); if (na < 5 || strncmp(oi.name, "Call", 4)) continue;   // __d takes (this, factory, id, deps) = Call4; the dev-only 4th (name) argument form is not handled
        int c = LastDef(h, me, in.v[1]); if (c < 0) continue;
        const Insn& g = h[c]; const char* gn = g.Info().name;
        if (!(strstr(gn, "GetById")) || g.v[g.NumOps() - 1] != strId) continue;
        Module m; m.defFn = fn; m.defOff = in.off;
        int d = LastDef(h, me, in.v[3]), i = LastDef(h, me, in.v[4]), a = LastDef(h, me, in.v[5]);
        if (d < 0 || i < 0) continue;
        if (!IsClosureName(h[d].Info().name)) continue;
        m.fn = h[d].v[2]; if (m.fn >= b.funcs.size()) continue;
        const Insn& ii = h[i]; const char* in_ = ii.Info().name;
        if (!strcmp(in_, "LoadConstUInt8")) m.id = ii.v[1]; else if (!strcmp(in_, "LoadConstInt")) m.id = (uint32_t)ii.Signed(1);
        else if (!strcmp(in_, "LoadConstZero")) m.id = 0; else if (!strcmp(in_, "LoadConstDouble")) m.id = (uint32_t)ii.dbl; else continue;
        if (a >= 0) {
            const Insn& ai = h[a]; const char* an = ai.Info().name;
            if (!strncmp(an, "NewArrayWithBuffer", 18)) { for (const Lit& l : b.ArrayLit(ai.v[3], ai.v[2])) m.deps.push_back(l.kind == Lit::Num ? (uint32_t)l.num : (uint32_t)l.ival); m.depsComplete = ai.v[1] <= ai.v[2]; }
            else if (!strcmp(an, "NewArray")) m.depsComplete = ai.v[1] == 0;
            else m.depsComplete = false;
        }
        mods.push_back(m);
    }
}

} // namespace hbc
