// winapp/ComDb.cpp -- open the hives, GUID helpers, class / ProgID readers.
#include "winapp/ComDb.h"

namespace wa {

std::string NormGuid(const std::string& s0) {
    std::string s = Trim(s0); if (s.size() == 36) s = "{" + s + "}";
    if (s.size() != 38 || s[0] != '{' || s[37] != '}') return "";
    for (size_t i = 1; i < 37; ++i) { bool dash = i == 9 || i == 14 || i == 19 || i == 24; if (dash ? s[i] != '-' : !isxdigit((unsigned char)s[i])) return ""; }
    for (auto& c : s) if (c >= 'a' && c <= 'f') c = (char)(c - 32);
    return s;
}

bool ComDb::open(const WinRoot& w, const std::string& sw, const std::string& sys, std::string& err) {
    wr = w; hivePath = sw.empty() ? w.Hive("SOFTWARE") : sw;
    if (hivePath.empty()) { err = "no SOFTWARE hive (pass --win DIR or --software FILE)"; return false; }
    if (!h_.open(hivePath, err)) return false; dirty = h_.dirty;
    std::string e2; haveSvc_ = LoadServices(w, sys, "", svc_, e2); return true;
}

Hive::Key ComDb::root(const std::string& view) const {
    return h_.find(view == "wow64" ? "Classes\\WOW6432Node" : "Classes");
}
size_t ComDb::classCount() const { return h_.subkeyCount(h_.find("Classes\\CLSID")); }
size_t ComDb::interfaceCount() const { return h_.subkeyCount(h_.find("Classes\\Interface")); }

void ComDb::fillServer(ComServer& s) const {
    std::string p = s.path; size_t q = p.find('"'); if (q == 0) { size_t e = p.find('"', 1); p = p.substr(1, e == std::string::npos ? std::string::npos : e - 1); }
    else if (s.kind == "LocalServer32") { std::string a; p = ExeOfCommandLine(p, wr, a); }
    if (wr.ok() && !p.empty() && s.kind != "LocalService") s.host = wr.MapPath(p);
    if (s.kind == "LocalService" && haveSvc_) if (const Service* sv = svc_.find(s.path)) { s.serviceImpl = sv->implementation(); s.host = !sv->dllHost.empty() ? sv->dllHost : sv->exeHost; }
}

ComClass ComDb::cls(const std::string& clsid, const std::string& view) const {
    ComClass c; c.clsid = NormGuid(clsid); c.view = view; Hive::Key r = root(view); if (r == Hive::kNone || c.clsid.empty()) return c;
    Hive::Key k = h_.find("CLSID\\" + c.clsid, r);
    if (k != Hive::kNone) {
        c.found = true; c.name = h_.getStr(k, ""); c.appId = h_.getStr(k, "AppID"); c.typeLib = h_.getStr(k, "TypeLib"); c.treatAs = h_.getStr(h_.child(k, "TreatAs"), "");
        c.progId = h_.getStr(h_.child(k, "ProgID"), ""); c.verIndProgId = h_.getStr(h_.child(k, "VersionIndependentProgID"), "");
        for (const char* kind : { "InprocServer32", "LocalServer32", "InprocHandler32" }) {
            Hive::Key sk = h_.child(k, kind); if (sk == Hive::kNone) continue;
            ComServer s; s.kind = kind; s.path = h_.getStr(sk, ""); s.threading = h_.getStr(sk, "ThreadingModel"); s.view = view;
            if (!h_.getStr(sk, "Assembly").empty()) s.note = ".NET assembly " + h_.getStr(sk, "Assembly") + " class " + h_.getStr(sk, "Class");
            fillServer(s); c.servers.push_back(s);
        }
        Hive::Key cats = h_.child(k, "Implemented Categories"); if (cats != Hive::kNone) for (Hive::Key x : h_.subkeys(cats)) c.categories.push_back(h_.name(x));
        if (!c.appId.empty()) { Hive::Key ak = h_.find("AppID\\" + NormGuid(c.appId), r); std::string ls = ak == Hive::kNone ? "" : h_.getStr(ak, "LocalService");
            if (!ls.empty()) { ComServer s; s.kind = "LocalService"; s.path = ls; s.view = view; fillServer(s); c.servers.push_back(s); } }
    }
    if (c.view == "native" && !c.clsid.empty()) addPackaged(c);
    return c;
}

ComClass ComDb::progId(const std::string& name) const {
    Hive::Key r = root("native"); Hive::Key k = r == Hive::kNone ? Hive::kNone : h_.child(r, name);
    if (k == Hive::kNone) return ComClass(); std::string id = h_.getStr(h_.child(k, "CLSID"), "");
    if (id.empty()) { std::string cur = h_.getStr(h_.child(k, "CurVer"), ""); if (!cur.empty() && !IEq(cur, name)) return progId(cur); }
    ComClass c = cls(id); if (c.found && c.progId.empty()) c.progId = name; return c;
}

} // namespace wa
