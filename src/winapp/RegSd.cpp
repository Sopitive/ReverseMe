// winapp/RegSd.cpp -- security descriptor decoding.
#include "winapp/RegSd.h"

namespace wa {

static std::string ParseSid(const uint8_t* p, size_t avail, size_t& used) {
    used = 0; if (avail < 8 || p[0] != 1) return "";
    size_t sub = p[1]; if (sub > 15 || 8 + 4 * sub > avail) return "";
    uint64_t auth = 0; for (int i = 0; i < 6; ++i) auth = (auth << 8) | p[2 + i];
    std::string s = Fmt("S-1-%llu", (unsigned long long)auth); for (size_t i = 0; i < sub; ++i) s += Fmt("-%u", R32(p + 8 + 4 * i));
    used = 8 + 4 * sub; return s;
}

std::string SidName(const std::string& sid) {
    static const struct { const char* sid; const char* name; } k[] = {
        {"S-1-1-0", "Everyone"}, {"S-1-5-18", "NT AUTHORITY\\SYSTEM"}, {"S-1-5-19", "NT AUTHORITY\\LOCAL SERVICE"}, {"S-1-5-20", "NT AUTHORITY\\NETWORK SERVICE"},
        {"S-1-5-32-544", "BUILTIN\\Administrators"}, {"S-1-5-32-545", "BUILTIN\\Users"}, {"S-1-5-32-546", "BUILTIN\\Guests"}, {"S-1-5-32-547", "BUILTIN\\Power Users"},
        {"S-1-5-32-555", "BUILTIN\\Remote Desktop Users"}, {"S-1-5-32-562", "BUILTIN\\Distributed COM Users"}, {"S-1-5-32-573", "BUILTIN\\Event Log Readers"},
        {"S-1-5-10", "NT AUTHORITY\\SELF"}, {"S-1-5-4", "NT AUTHORITY\\INTERACTIVE"}, {"S-1-5-11", "NT AUTHORITY\\Authenticated Users"}, {"S-1-5-7", "NT AUTHORITY\\ANONYMOUS LOGON"},
        {"S-1-5-6", "NT AUTHORITY\\SERVICE"}, {"S-1-5-2", "NT AUTHORITY\\NETWORK"}, {"S-1-5-3", "NT AUTHORITY\\BATCH"}, {"S-1-5-14", "NT AUTHORITY\\REMOTE INTERACTIVE LOGON"},
        {"S-1-5-15", "NT AUTHORITY\\This Organization"}, {"S-1-5-113", "NT AUTHORITY\\Local account"}, {"S-1-3-0", "CREATOR OWNER"}, {"S-1-3-1", "CREATOR GROUP"},
        {"S-1-15-2-1", "APPLICATION PACKAGE AUTHORITY\\ALL APPLICATION PACKAGES"}, {"S-1-15-2-2", "APPLICATION PACKAGE AUTHORITY\\ALL RESTRICTED APPLICATION PACKAGES"},
        {"S-1-5-5-0-0", "logon session"}, {"S-1-16-4096", "Low integrity"}, {"S-1-16-8192", "Medium integrity"}, {"S-1-16-12288", "High integrity"}, {"S-1-16-16384", "System integrity"},
    };
    for (auto& e : k) if (sid == e.sid) return e.name;
    if (sid.compare(0, 9, "S-1-5-80-") == 0) return "NT SERVICE\\<service SID>";
    if (sid.compare(0, 11, "S-1-5-5-0-0") == 0) return "logon session";
    if (sid.compare(0, 9, "S-1-5-21-") == 0) { size_t d = sid.rfind('-'); unsigned rid = (unsigned)atol(sid.c_str() + d + 1);
        const char* n = rid == 500 ? "Administrator" : rid == 501 ? "Guest" : rid == 512 ? "Domain Admins" : rid == 513 ? "Domain Users" : rid == 544 ? "Administrators" : nullptr;
        return n ? Fmt("<machine/domain>\\%s", n) : Fmt("<machine/domain>\\RID %u", rid); }
    if (sid.compare(0, 11, "S-1-15-2-") == 0) return "<app container package SID>";
    return "";
}

static std::string Rights(uint32_t m, SdKind kind) {
    std::vector<std::string> v;
    if (kind == SdKind::Com) {
        static const struct { uint32_t b; const char* n; } r[] = { {1, "EXECUTE"}, {2, "EXECUTE_LOCAL"}, {4, "EXECUTE_REMOTE"}, {8, "ACTIVATE_LOCAL"}, {0x10, "ACTIVATE_REMOTE"} };
        for (auto& x : r) if (m & x.b) { v.push_back(x.n); m &= ~x.b; }
    } else if (kind == SdKind::Service) {
        static const struct { uint32_t b; const char* n; } r[] = { {1, "QUERY_CONFIG"}, {2, "CHANGE_CONFIG"}, {4, "QUERY_STATUS"}, {8, "ENUM_DEPENDENTS"}, {0x10, "START"}, {0x20, "STOP"},
                                                                    {0x40, "PAUSE_CONTINUE"}, {0x80, "INTERROGATE"}, {0x100, "USER_DEFINED"} };
        for (auto& x : r) if (m & x.b) { v.push_back(x.n); m &= ~x.b; }
    }
    static const struct { uint32_t b; const char* n; } g[] = { {0x10000, "DELETE"}, {0x20000, "READ_CONTROL"}, {0x40000, "WRITE_DAC"}, {0x80000, "WRITE_OWNER"}, {0x100000, "SYNCHRONIZE"},
                                                               {0x10000000, "GENERIC_ALL"}, {0x20000000, "GENERIC_EXECUTE"}, {0x40000000, "GENERIC_WRITE"}, {0x80000000u, "GENERIC_READ"} };
    for (auto& x : g) if (m & x.b) { v.push_back(x.n); m &= ~x.b; }
    if (m) v.push_back(Fmt("0x%X", m));
    return Join(v, "|");
}

SdInfo DecodeSd(const std::vector<uint8_t>& d, SdKind kind) {
    SdInfo r; if (d.size() < 20 || d[0] != 1) { r.err = "not a self-relative security descriptor"; return r; }
    uint16_t ctl = R16(&d[2]); uint32_t oo = R32(&d[4]), og = R32(&d[8]), od = R32(&d[16]); size_t u;
    if (oo && oo < d.size()) { r.owner = ParseSid(&d[oo], d.size() - oo, u); r.ownerName = SidName(r.owner); }
    if (og && og < d.size()) { r.group = ParseSid(&d[og], d.size() - og, u); r.groupName = SidName(r.group); }
    r.daclPresent = (ctl & 4) != 0; r.daclNull = r.daclPresent && !od;
    if (od && od + 8 <= d.size()) {
        uint32_t n = R16(&d[od + 4]), pos = od + 8;
        for (uint32_t i = 0; i < n && pos + 8 <= d.size(); ++i) {
            uint8_t ty = d[pos], fl = d[pos + 1]; uint32_t sz = R16(&d[pos + 2]); if (sz < 8 || pos + sz > d.size()) break;
            SdAce a; a.flags = fl; a.mask = R32(&d[pos + 4]);
            a.type = ty == 0 ? "allow" : ty == 1 ? "deny" : ty == 2 ? "audit" : ty == 5 ? "allow-object" : ty == 6 ? "deny-object" : ty == 0x11 ? "mandatory-label" : Fmt("type%u", ty);
            size_t off = pos + 8; if (ty == 5 || ty == 6) { uint32_t f = R32(&d[pos + 8]); off += 4 + ((f & 1) ? 16 : 0) + ((f & 2) ? 16 : 0); }
            if (off < pos + sz) a.sid = ParseSid(&d[off], pos + sz - off, u);
            a.who = SidName(a.sid); a.rights = Rights(a.mask, kind); r.dacl.push_back(a); pos += sz;
        }
    }
    r.ok = true; return r;
}

std::vector<std::string> SdLines(const SdInfo& sd) {
    std::vector<std::string> l; if (!sd.ok) { l.push_back("(" + sd.err + ")"); return l; }
    if (!sd.owner.empty()) l.push_back("owner " + sd.owner + (sd.ownerName.empty() ? "" : "  " + sd.ownerName));
    if (!sd.group.empty()) l.push_back("group " + sd.group + (sd.groupName.empty() ? "" : "  " + sd.groupName));
    if (sd.daclNull) l.push_back("DACL: NULL (everyone has full access)"); else if (!sd.daclPresent) l.push_back("DACL: absent");
    for (auto& a : sd.dacl) l.push_back(a.type + " " + a.sid + (a.who.empty() ? "" : "  " + a.who) + "  " + a.rights);
    return l;
}

} // namespace wa
