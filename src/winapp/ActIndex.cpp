// winapp/ActIndex.cpp -- registry side of the activation index.
#include "winapp/ActIndex.h"

namespace wa {

void ActIndex::add(ActEntry e) { by_.insert({ Lower(e.cls), v_.size() }); v_.push_back(std::move(e)); }

std::vector<const ActEntry*> ActIndex::find(const std::string& cls) const {
    std::vector<const ActEntry*> r; auto b = by_.equal_range(Lower(cls)); for (auto i = b.first; i != b.second; ++i) r.push_back(&v_[i->second]); return r;
}
std::vector<const ActEntry*> ActIndex::inNamespace(const std::string& prefix) const {
    std::vector<const ActEntry*> r; std::string p = Lower(prefix);
    for (auto i = by_.lower_bound(p); i != by_.end() && i->first.compare(0, p.size(), p) == 0; ++i) r.push_back(&v_[i->second]); return r;
}

static const char* kThreading[] = { "0", "1", "2" };

static void FromKey(const Hive& h, Hive::Key k, const std::string& source, const std::string& pkg, Hive::Key serverRoot, const ServiceSet* svc, const WinRoot& wr, ActEntry& e) {
    e.source = source; e.package = pkg; e.cls = h.name(k);
    uint64_t at = 0; h.getNum(k, "ActivationType", at); e.kind = at == 1 ? "out-of-process" : "in-process";
    e.dll = h.getStr(k, "DllPath"); e.clsid = h.getStr(k, "CLSID"); e.server = h.getStr(k, "Server");
    uint64_t v; if (h.getNum(k, "Threading", v)) e.threading = std::to_string(v);
    if (h.getNum(k, "TrustLevel", v)) e.trust = v == 0 ? "base" : v == 1 ? "partial" : v == 2 ? "full" : std::to_string(v);
    (void)kThreading;
    if (!e.dll.empty() && wr.ok()) e.dllHost = wr.MapPath(e.dll);
    if (!e.server.empty() && serverRoot != Hive::kNone) {
        Hive::Key sk = h.child(serverRoot, e.server);
        if (sk != Hive::kNone) {
            e.serverService = h.getStr(sk, "ServiceName"); e.serverExe = h.getStr(sk, "ExePath"); e.serverIdentity = h.getStr(sk, "Identity");
            if (e.serverExe.empty()) e.serverExe = h.getStr(sk, "AppUserModelId");
            if (svc && !e.serverService.empty()) if (const Service* s = svc->find(e.serverService)) { e.serverDll = s->implementation(); if (e.dllHost.empty()) e.dllHost = !s->dllHost.empty() ? s->dllHost : s->exeHost; }
        }
    }
}

bool ActIndex::loadRegistry(const WinRoot& wr, const std::string& swPath, const std::string& sysPath, std::string& err) {
    std::string sp = swPath.empty() ? wr.Hive("SOFTWARE") : swPath;
    if (sp.empty()) { err = "no SOFTWARE hive (pass --win DIR or --software FILE)"; return false; }
    Hive h; if (!h.open(sp, err)) return false;
    ServiceSet S; const ServiceSet* ps = nullptr; std::string e2;
    if (LoadServices(wr, sysPath, "", S, e2)) ps = &S;
    size_t before = v_.size();
    Hive::Key base = h.find("Microsoft\\WindowsRuntime"), ids = base == Hive::kNone ? Hive::kNone : h.child(base, "ActivatableClassId");
    Hive::Key srv = base == Hive::kNone ? Hive::kNone : h.child(base, "Server");
    if (ids != Hive::kNone) for (Hive::Key k : h.subkeys(ids)) { ActEntry e; FromKey(h, k, "registry", "", srv, ps, wr, e); add(std::move(e)); }
    Hive::Key ac = h.find("Classes\\ActivatableClasses");
    if (ac != Hive::kNone) {
        Hive::Key g = h.child(ac, "ActivatableClassId"); Hive::Key gs = h.child(ac, "Server");
        if (g != Hive::kNone) for (Hive::Key k : h.subkeys(g)) { ActEntry e; FromKey(h, k, "registry", "", gs, ps, wr, e); add(std::move(e)); }
        Hive::Key pk = h.child(ac, "Package");
        if (pk != Hive::kNone) for (Hive::Key p : h.subkeys(pk)) {
            Hive::Key pi = h.child(p, "ActivatableClassId"), ps2 = h.child(p, "Server");
            if (pi != Hive::kNone) for (Hive::Key k : h.subkeys(pi)) { ActEntry e; FromKey(h, k, "registry-package", h.name(p), ps2, ps, wr, e); add(std::move(e)); }
        }
    }
    registryCount = v_.size() - before; return true;
}

} // namespace wa
