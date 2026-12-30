// winapp/ComDb2.cpp -- AppID, interface, type library readers and the searches.
#include "winapp/ComDb.h"

namespace wa {

ComApp ComDb::app(const std::string& id) const {
    ComApp a; a.appId = NormGuid(id); Hive::Key r = h_.find("Classes"); if (r == Hive::kNone || a.appId.empty()) return a;
    Hive::Key k = h_.find("AppID\\" + a.appId, r); if (k == Hive::kNone) return a;
    a.found = true; a.name = h_.getStr(k, ""); a.localService = h_.getStr(k, "LocalService"); a.serviceParams = h_.getStr(k, "ServiceParameters"); a.runAs = h_.getStr(k, "RunAs");
    a.dllSurrogate = h_.getStr(k, "DllSurrogate"); a.remoteServer = h_.getStr(k, "RemoteServerName"); a.activateAtStorage = h_.getStr(k, "ActivateAtStorage");
    uint64_t v; if (h_.getNum(k, "AuthenticationLevel", v)) a.authLevel = std::to_string(v);
    RegValue rv;
    if (h_.value(k, "LaunchPermission", rv)) { a.hasLaunch = true; a.launch = DecodeSd(rv.data, SdKind::Com); }
    if (h_.value(k, "AccessPermission", rv)) { a.hasAccess = true; a.access = DecodeSd(rv.data, SdKind::Com); }
    return a;
}

ComIface ComDb::iface(const std::string& iid, const std::string& view) const {
    ComIface f; f.iid = NormGuid(iid); f.view = view; Hive::Key r = root(view); if (r == Hive::kNone || f.iid.empty()) return f;
    Hive::Key k = h_.find("Interface\\" + f.iid, r); if (k == Hive::kNone) return f;
    f.found = true; f.name = h_.getStr(k, ""); f.numMethods = h_.getStr(h_.child(k, "NumMethods"), ""); f.baseInterface = h_.getStr(h_.child(k, "BaseInterface"), "");
    Hive::Key tl = h_.child(k, "TypeLib"); if (tl != Hive::kNone) { f.typeLib = h_.getStr(tl, ""); f.typeLibVer = h_.getStr(tl, "Version"); }
    f.proxyStub = h_.getStr(h_.child(k, "ProxyStubClsid32"), "");
    if (f.proxyStub.empty()) f.proxyStub = h_.getStr(h_.child(k, "ProxyStubClsid"), "");
    if (!f.proxyStub.empty()) { ComClass c = cls(f.proxyStub, view); for (auto& s : c.servers) if (s.kind == "InprocServer32") { f.proxyDll = s.path; f.proxyHost = s.host; break; } }
    return f;
}

ComTypeLib ComDb::typeLib(const std::string& guid) const {
    ComTypeLib t; t.guid = NormGuid(guid); Hive::Key r = h_.find("Classes"); if (r == Hive::kNone || t.guid.empty()) return t;
    Hive::Key k = h_.find("TypeLib\\" + t.guid, r); if (k == Hive::kNone) return t; t.found = true;
    for (Hive::Key ver : h_.subkeys(k)) {
        std::string vn = h_.name(ver), desc = h_.getStr(ver, ""); if (t.name.empty()) t.name = desc;
        for (Hive::Key lcid : h_.subkeys(ver)) for (Hive::Key plat : h_.subkeys(lcid)) {
            if (!IEq(h_.name(plat).substr(0, 3), "win") ) continue;
            t.entries.push_back(vn + " [" + h_.name(lcid) + "] " + h_.name(plat) + "  " + h_.getStr(plat, ""));
        }
    }
    return t;
}

std::vector<std::string> ComDb::findClasses(const std::string& text, size_t limit) const {
    std::vector<std::string> r; Hive::Key r0 = h_.find("Classes\\CLSID"); if (r0 == Hive::kNone) return r;
    for (Hive::Key k : h_.subkeys(r0)) {
        std::string id = h_.name(k); bool hit = IContains(id, text) || IContains(h_.getStr(k, ""), text) || IContains(h_.getStr(h_.child(k, "ProgID"), ""), text);
        if (!hit) for (const char* s : { "InprocServer32", "LocalServer32" }) { Hive::Key sk = h_.child(k, s); if (sk != Hive::kNone && IContains(h_.getStr(sk, ""), text)) hit = true; }
        if (hit) { r.push_back(id); if (r.size() >= limit) break; }
    }
    return r;
}

std::vector<std::string> ComDb::findInterfaces(const std::string& text, size_t limit) const {
    std::vector<std::string> r; Hive::Key r0 = h_.find("Classes\\Interface"); if (r0 == Hive::kNone) return r;
    for (Hive::Key k : h_.subkeys(r0)) if (IContains(h_.getStr(k, ""), text)) { r.push_back(h_.name(k)); if (r.size() >= limit) break; }
    return r;
}

std::vector<std::string> ComDb::classesOfServer(const std::string& file, size_t limit) const {
    std::vector<std::string> r; Hive::Key r0 = h_.find("Classes\\CLSID"); if (r0 == Hive::kNone) return r;
    for (Hive::Key k : h_.subkeys(r0)) for (const char* s : { "InprocServer32", "LocalServer32" }) {
        Hive::Key sk = h_.child(k, s); if (sk == Hive::kNone) continue; std::string p = h_.getStr(sk, "");
        if (IContains(p, file)) { r.push_back(h_.name(k)); break; }
        if (r.size() >= limit) return r;
    }
    return r;
}

std::vector<std::string> ComDb::classesOfApp(const std::string& appId) const {
    std::vector<std::string> r; std::string a = NormGuid(appId); Hive::Key r0 = h_.find("Classes\\CLSID"); if (r0 == Hive::kNone) return r;
    for (Hive::Key k : h_.subkeys(r0)) { std::string v = h_.getStr(k, "AppID"); if (!v.empty() && IEq(NormGuid(v), a)) r.push_back(h_.name(k)); }
    return r;
}

bool ComDb::machineDefaults(std::vector<std::pair<std::string, SdInfo>>& out) const {
    Hive::Key k = h_.find("Microsoft\\Ole"); if (k == Hive::kNone) return false;
    for (const char* n : { "DefaultLaunchPermission", "DefaultAccessPermission", "MachineLaunchRestriction", "MachineAccessRestriction" }) { RegValue v; if (h_.value(k, n, v)) out.push_back({ n, DecodeSd(v.data, SdKind::Com) }); }
    return !out.empty();
}

} // namespace wa

namespace wa {

// Packaged COM (HKLM\SOFTWARE\Classes\PackagedCom): ClassIndex\{clsid}\<package> -> Package\<package>\Class\{clsid}\ServerId -> Package\<package>\Server\<id>.
void ComDb::addPackaged(ComClass& c) const {
    Hive::Key ci = h_.find("Classes\\PackagedCom\\ClassIndex\\" + c.clsid); if (ci == Hive::kNone) return;
    for (Hive::Key pk : h_.subkeys(ci)) {
        std::string pkg = h_.name(pk); Hive::Key base = h_.find("Classes\\PackagedCom\\Package\\" + pkg); if (base == Hive::kNone) continue;
        Hive::Key ck = h_.find("Class\\" + c.clsid, base); if (ck == Hive::kNone) continue;
        c.found = true; c.package = pkg; if (c.name.empty()) c.name = h_.getStr(ck, "DisplayName");
        uint64_t sid = 0; h_.getNum(ck, "ServerId", sid); Hive::Key sk = h_.find("Server\\" + std::to_string(sid), base);
        ComServer s; s.kind = "PackagedCom"; s.view = "native"; s.threading = h_.getStr(ck, "ThreadingModel");
        std::string dll = h_.getStr(ck, "DllPath"); std::string exe = sk == Hive::kNone ? "" : h_.getStr(sk, "Executable");
        s.path = pkg + "\\" + (!dll.empty() ? dll : exe); if (sk != Hive::kNone && !h_.getStr(sk, "Arguments").empty()) s.note = "arguments " + h_.getStr(sk, "Arguments");
        std::string rel = !dll.empty() ? dll : exe; if (wr.ok() && !wr.root.empty() && !rel.empty()) { for (auto& ch : rel) if (ch == '\\') ch = '/'; s.host = ResolveCI(wr.root + "/Program Files/WindowsApps/" + pkg + "/" + rel); }
        c.servers.push_back(s);
    }
}

} // namespace wa

namespace wa {
std::vector<std::string> ComDb::keyNames(const std::string& path) const {
    std::vector<std::string> r; Hive::Key k = h_.find("Classes\\" + path); if (k == Hive::kNone) return r;
    for (Hive::Key c : h_.subkeys(k)) r.push_back(h_.name(c)); return r;
}
}
