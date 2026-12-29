#pragma once
// cls/VerbWrite.h -- the explicit set commands: class define | assign | unassign | rename | delete. User records, applied at once.
#include "cls/VerbClass.h"

namespace clsv {

struct WOpts { std::string dll, role, name, conf = "high", note, kind; std::vector<std::string> bases, vts, pos; long size = -1; int slot = -1; bool noBase = false, rename = false, dry = false, json = false, renameMembers = false, force = false, forget = false; };

inline bool ParseW(int argc, char** argv, int from, WOpts& o, const char* verb) {
    for (int i = from; i < argc; ++i) { std::string a = argv[i];
        auto val = [&](std::string& d) { if (i + 1 >= argc) { std::cerr << "[ERROR] " << a << " needs a value\n"; return false; } d = argv[++i]; return true; };
        if (a == "--dll") { if (!val(o.dll)) return false; } else if (a == "--role") { if (!val(o.role)) return false; } else if (a == "--name") { if (!val(o.name)) return false; }
        else if (a == "--conf" || a == "--confidence") { if (!val(o.conf)) return false; } else if (a == "--note") { if (!val(o.note)) return false; } else if (a == "--kind") { if (!val(o.kind)) return false; }
        else if (a == "--base") { std::string b; if (!val(b)) return false; o.bases.push_back(b); } else if (a == "--vtable") { std::string b; if (!val(b)) return false; o.vts.push_back(b); }
        else if (a == "--size") { std::string b; if (!val(b)) return false; o.size = strtol(b.c_str(), nullptr, 0); } else if (a == "--slot") { std::string b; if (!val(b)) return false; o.slot = atoi(b.c_str()); }
        else if (a == "--no-base") o.noBase = true; else if (a == "--rename") o.rename = true; else if (a == "--rename-members") o.renameMembers = true;
        else if (a == "--dry-run" || a == "-n") o.dry = true; else if (a == "--json") o.json = true; else if (a == "--force") o.force = true; else if (a == "--forget") o.forget = true;
        else if (a.size() > 1 && a[0] == '-' && a[1] == '-') { std::cerr << "[ERROR] class " << verb << ": unknown option " << a << "\n"; return false; }
        else o.pos.push_back(a); }
    return true;
}
inline std::string Trim(const std::string& s) { size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t"); return a == std::string::npos ? std::string() : s.substr(a, b - a + 1); }
inline bool GoodClassName(const std::string& n) {
    if (n.empty() || n.size() > 400) return false; for (unsigned char c : n) if (c < 0x20 || c == '"' || c == '\\') return false; return true;
}
// "0x1000,sub_1400,name" -> function rvas (names resolve through the provider; an ambiguous name is an error)
inline bool ResolveList(Tgt& t, const std::string& list, std::vector<uint32_t>& out) {
    size_t a = 0;
    while (a <= list.size()) {
        size_t b = list.find(',', a); std::string tok = Trim(list.substr(a, b == std::string::npos ? std::string::npos : b - a));
        if (!tok.empty()) { uint32_t r = 0; std::string err;
            try { if (!rmnames::Resolve(*t.P, tok, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return false; } }
            catch (const rmnames::AmbiguousName& e) { std::cerr << "[ERROR] '" << tok << "' names " << e.rvas.size() << " functions; give an address\n"; return false; }
            out.push_back(r); }
        if (b == std::string::npos) break; a = b + 1; }
    return !out.empty();
}
inline bool ResolveVt(Tgt& t, const std::vector<std::string>& in, std::vector<uint32_t>& out) {
    for (auto& s : in) { uint32_t r = 0; std::string err; if (!rmnames::Resolve(*t.P, s, r, err)) { std::cerr << "[ERROR] --vtable: " << err << "\n"; return false; } out.push_back(r); }
    return true;
}
inline std::string StampNow() { return annot::NowStamp(); }

}  // namespace clsv
