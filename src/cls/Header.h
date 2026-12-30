#pragma once
// cls/Header.h -- the class context a decompile shows: `// class c_foo : c_base  (ctor)  vtable 0x... ; 12 methods, 3 virtual`.
#include "cls/Load.h"
#include <functional>
#include <tuple>

namespace rmcls {

inline std::string RoleText(const Member& m) {
    std::string r = RoleName(m.role);
    if ((m.role == Role::Virtual || m.role == Role::DeletingDtor || m.role == Role::Thunk) && m.slot >= 0) r += " slot " + std::to_string(m.slot);
    return r;
}
inline std::string SrcText(const Member& m) { return m.user ? std::string("user") : (m.src.empty() ? std::string("auto") : m.src) + (m.conf.empty() ? "" : "/" + m.conf); }

struct ClassCounts { size_t methods = 0, virt = 0, ctors = 0, dtors = 0; };
inline ClassCounts Count(const Db& db, const std::string& cls) {
    ClassCounts n; for (const Member* m : db.of(cls)) { ++n.methods;
        if (m->role == Role::Virtual || m->role == Role::DeletingDtor) ++n.virt;
        if (m->role == Role::Ctor) ++n.ctors; if (m->role == Role::Dtor) ++n.dtors; }
    return n;
}

// "" when the function has no class. level 0: one line; 1 (--class-context): + sibling methods and the class summary.
inline std::string FuncHeader(const Db& db, uint64_t imageBase, uint32_t fn, int level, const std::function<std::string(uint32_t)>& nameOf = nullptr) {
    const Member* m = db.primary(fn); if (!m) return std::string();
    auto ci = db.classes.find(m->cls); static const ClassRec none; const ClassRec& c = ci == db.classes.end() ? none : ci->second;
    ClassCounts n = Count(db, m->cls);
    std::string o = "// class " + m->cls;
    if (!c.bases.empty()) { o += " :"; for (size_t i = 0; i < c.bases.size(); ++i) o += (i ? ", " : " ") + c.bases[i]; }
    o += "  (" + RoleText(*m) + ")";
    if (!c.vtables.empty()) o += "  vtable " + Hex(imageBase + c.vtables[0]);
    o += "  ; " + std::to_string(n.methods) + " method" + (n.methods == 1 ? "" : "s") + ", " + std::to_string(n.virt) + " virtual   [" + SrcText(*m) + "]\n";
    if (level < 1) return o;
    if (c.size) o += "//   size " + Hex(c.size) + "\n";
    if (c.vtables.size() > 1) { o += "//   vtables:"; for (uint32_t v : c.vtables) o += " " + Hex(imageBase + v); o += "\n"; }
    auto d = db.derived.find(m->cls); if (d != db.derived.end() && !d->second.empty()) { o += "//   derived:"; size_t k = 0; for (auto& x : d->second) { if (k++ >= 8) { o += " ..."; break; } o += " " + x; } o += "\n"; }
    size_t shown = 0; auto ms = db.of(m->cls);
    std::stable_sort(ms.begin(), ms.end(), [](const Member* a, const Member* b) { return std::make_tuple((int)(a->role != Role::Ctor), (int)(a->role != Role::Dtor), a->slot < 0 ? 1 << 20 : a->slot, a->fn) < std::make_tuple((int)(b->role != Role::Ctor), (int)(b->role != Role::Dtor), b->slot < 0 ? 1 << 20 : b->slot, b->fn); });
    o += "//   methods:\n";
    for (const Member* s : ms) {
        if (shown++ >= 40) { o += "//     ... +" + std::to_string(ms.size() - 40) + " more (reverseme class <module> " + m->cls + " --methods)\n"; break; }
        std::string nm = nameOf ? nameOf(s->fn) : std::string();
        o += "//     " + Hex(imageBase + s->fn) + "  " + RoleText(*s) + (s->fn == fn ? "  <- this function" : "") + (nm.empty() ? "" : "  " + nm) + "\n";
    }
    return o;
}

}  // namespace rmcls
