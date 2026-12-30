// import/ApplyTypes.cpp -- the types phase: database types -> the user types store.
#include "import/ApplyInt.h"

namespace rmimport {

bool PhaseTypes(Ctx& c, std::string& err) {
    bool write = c.o.wants("types");
    bool any = !c.d.structs.empty() || !c.d.typedefs.empty() || !c.d.enums.empty() || !c.d.forward.empty();
    if (!any) return true;
    if (!BuildUserTypes(c.d, c.store, c.o.force, !write, c.trep, c.mp, err)) return false;
    c.typesBuilt = true;
    if (!write) return true;
    const TypeReport& t = c.trep;
    Report& r = c.r;
    r.c("types", "structs/unions in the database") = t.structsSeen;
    r.c("types", "new") = t.structsNew;
    r.c("types", "replaced") = t.structsChanged;
    r.c("types", "unchanged") = t.structsSame;
    r.c("types", "kept (existing user type differs)") = t.structsKept;
    r.c("types", "typedefs new") = t.typedefsNew;
    r.c("types", "typedefs unchanged") = t.typedefsSame;
    r.c("types", "enums as integer typedefs") = t.enums;
    r.c("types", "forward declarations") = t.forwardDecl;
    r.c("types", "layouts flagged (size)") = t.sizeFlags;
    for (auto& [k, n] : t.reasons) r.reasons["types: " + k] += n;
    for (auto& l : t.lines) r.lines.push_back("types: " + l);
    c.typesDirty = t.structsNew + t.structsChanged + t.typedefsNew + t.forwardDecl > 0;
    return true;
}

} // namespace rmimport
