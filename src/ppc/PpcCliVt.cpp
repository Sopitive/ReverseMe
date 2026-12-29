#include "PpcCliCommon.h"
#include <algorithm>

namespace ppc {
namespace cli {

int RunVtable(Ctx& c, const Args& a) {
    if (a.pos.size() < 2) { std::cerr << "usage: reverseme vtable <module> <addr>\n"; return 2; }
    uint32_t r; if (!c.resolve(a.pos[1], r)) return 2;
    const Vtable* v = c.A->vtableAt(r);
    if (!v) { printf("// vtable %s +0x%X: no run of function pointers here (a table needs >= 2 consecutive function starts)\n", c.mod.c_str(), r); return 1; }
    const Image& im = *c.A->img;
    printf("// vtable %s +0x%X (va %s) -- %zu slot(s)%s\n", c.mod.c_str(), v->rva, HexStr(c.va(v->rva)).c_str(), v->fns.size(), v->rtti.empty() ? "" : ("   RTTI " + v->rtti).c_str());
    printf("slot  off   target       name\n");
    for (size_t i = 0; i < v->fns.size(); i++) printf("%4zu  +0x%02zX  %s  %s\n", i, i * 4, HexStr(c.va(v->fns[i])).c_str(), c.name(v->fns[i]).c_str());
    for (uint32_t f : v->ctors) printf("// constructor: %s  %s\n", HexStr(c.va(f)).c_str(), c.name(f).c_str());
    (void)im;
    return 0;
}

// rtti <module> <vtable>: the MSVC type descriptor of a vtable (32-bit complete-object-locator layout)
int RunRtti(Ctx& c, const Args& a) {
    if (a.pos.size() < 2) { std::cerr << "usage: reverseme rtti <module> <vtableVA>\n"; return 2; }
    uint32_t r; if (!c.resolve(a.pos[1], r)) return 2;
    const Vtable* v = c.A->vtableAt(r);
    if (!v || v->rtti.empty()) { printf("// rtti %s +0x%X: no RTTI before this table (this title may be built without /GR)\n", c.mod.c_str(), r); return 1; }
    std::string n = v->rtti.substr(4); size_t at = n.find("@@"); if (at != std::string::npos) n = n.substr(0, at);
    printf("// rtti %s vtable %s: %s  (%s, %zu slot(s), complete object locator %s)\n", c.mod.c_str(), HexStr(c.va(v->rva)).c_str(), n.c_str(), v->rtti.c_str(), v->fns.size(), HexStr(c.va(v->col)).c_str());
    return 0;
}

int RunClasses(Ctx& c, const Args& a) {
    size_t minSlots = (size_t)a.num("--min", 3);
    const Analysis& A = *c.A;
    size_t shown = 0, withCtor = 0, withRtti = 0, total = 0;
    for (auto& v : A.vtables) { if (v.fns.size() < minSlots) continue; total++; withCtor += !v.ctors.empty(); withRtti += !v.rtti.empty(); }
    printf("// classes %s: %zu vtable candidate(s) with >= %zu slots (%zu with a recognised constructor, %zu with MSVC RTTI); this title is built without RTTI,\n"
           "// so class identity comes from constructors storing the table address at offset 0.\n", c.mod.c_str(), total, minSlots, withCtor, withRtti);
    long max = a.has("--all") ? 0 : a.num("--max", 200);
    for (auto& v : A.vtables) {
        if (v.fns.size() < minSlots) continue;
        if (max && (long)shown >= max) { printf("// ... more (--max N or --all)\n"); break; }
        shown++;
        std::string ct; for (size_t i = 0; i < v.ctors.size() && i < 3; i++) ct += (i ? ", " : "") + c.name(v.ctors[i]);
        printf("  %s  %3zu slots  %s%s%s\n", HexStr(c.va(v.rva)).c_str(), v.fns.size(), v.rtti.empty() ? "" : v.rtti.c_str(), ct.empty() ? "" : "  ctor: ", ct.c_str());
    }
    return 0;
}

}  // namespace cli
}  // namespace ppc
