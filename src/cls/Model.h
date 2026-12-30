#pragma once
// =============================================================================
// cls/Model.h -- the CLASS ASSOCIATION model (docs/CLASSES.md).
//
// A class entry says "this class exists, derives from these, has these vtables". A MEMBER says "this function belongs to
// that class, with this role". Both live in the annotation store (annot::PathForBuild(sha)) next to the name records, as
// extra jsonl lines that carry "kind":"class" / "kind":"member" and NO "rva" key -- an older reader skips them
// (annot::Parse needs "rva"), so the store stays version-tolerant in both directions.
//
// Two LAYERS, merged on read (cls/Merge.h):
//   user  -- by=user (or an import / agent). Always wins; automatic inference never writes or overwrites it.
//   auto  -- by=infer. Written by `class infer --apply`; the same records live in the analysis cache between runs.
// =============================================================================
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace rmcls {

enum class Role : uint8_t { Unknown = 0, Ctor, Dtor, DeletingDtor, Method, Virtual, Static, Operator, Thunk };

inline const char* RoleName(Role r) {
    switch (r) { case Role::Ctor: return "ctor"; case Role::Dtor: return "dtor"; case Role::DeletingDtor: return "deleting-dtor";
                 case Role::Method: return "method"; case Role::Virtual: return "virtual"; case Role::Static: return "static";
                 case Role::Operator: return "operator"; case Role::Thunk: return "thunk"; default: return "unknown"; }
}
// "ctor" | "dtor" | "deleting-dtor" | "method" | "virtual" | "virtual:3" | "static" | "operator" | "thunk" | "unknown" | ""
// -> role (+ slot for virtual:N). Returns false for an unrecognised word; "" parses as Unknown with ok=true.
inline bool ParseRole(const std::string& s, Role& r, int& slot) {
    slot = -1; r = Role::Unknown; if (s.empty()) return true;
    std::string w = s; size_t c = w.find(':');
    if (c != std::string::npos) { slot = atoi(w.c_str() + c + 1); w.resize(c); }
    for (auto& ch : w) ch = (char)tolower((unsigned char)ch);
    static const std::pair<const char*, Role> k[] = { {"ctor", Role::Ctor}, {"constructor", Role::Ctor}, {"dtor", Role::Dtor}, {"destructor", Role::Dtor},
        {"deleting-dtor", Role::DeletingDtor}, {"deleting", Role::DeletingDtor}, {"method", Role::Method}, {"virtual", Role::Virtual}, {"static", Role::Static},
        {"operator", Role::Operator}, {"thunk", Role::Thunk}, {"unknown", Role::Unknown} };
    for (auto& p : k) if (w == p.first) { r = p.second; return true; }
    return false;
}
// 0..3 for sorting: high > med > low > ""
inline int ConfRank(const std::string& c) { return c == "high" ? 3 : c == "med" ? 2 : c == "low" ? 1 : 0; }
inline bool IsAutoBy(const std::string& by) { return by.compare(0, 5, "infer") == 0; }

struct ClassRec {
    std::string name, kind = "class";       // kind: class | struct
    std::vector<std::string> bases;         // DIRECT bases, declaration order
    bool basesSet = false;                  // the record spelled the base list (an empty list then means "none")
    std::vector<uint32_t> vtables;          // rvas: primary (subobject 0) first
    uint32_t size = 0;                      // 0 = unknown
    std::string src, conf, by, note, ts;    // src: user rtti ctor-scan name import ...; conf high|med|low
    bool user = false;                      // a user record contributed (merged view)
    bool fromRtti = false;                  // the image's RTTI knows the class (merged view)
};

struct Member {
    uint32_t fn = 0; std::string cls;
    Role role = Role::Unknown; int slot = -1; uint32_t vt = 0;
    std::string conf, src, by, evidence, ts;
    bool user = false;                      // merged view: a user record decided this
    bool shadowed = false;                  // an auto guess the user overrode by assigning the function elsewhere
    bool user_() const { return !IsAutoBy(by); }
};

// One parsed store/cache line, in file order.
struct Rec {
    enum Kind { ClassDef, ClassDel, ClassRename, MemberSet, MemberUnset, MemberReject } kind = ClassDef;
    ClassRec c; Member m; std::string to;   // ClassRename: c.name -> to
    bool forget = false;                    // MemberUnset: take the user's record back WITHOUT rejecting the automatic guess (undo)
};

}  // namespace rmcls
