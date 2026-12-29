// winapp/ComJson.cpp -- JSON output of `com`.
#include "winapp/ComOut.h"

namespace wa {

static void Sd(W& w, const char* key, const SdInfo& sd) {
    w.key(key).obj().kvOpt("owner", sd.owner).key("dacl").arr();
    for (auto& a : sd.dacl) w.obj().kv("type", a.type).kv("sid", a.sid).kvOpt("who", a.who).kv("mask", (long long)a.mask).kv("rights", a.rights).end();
    w.end().end();
}

void JsonClass(W& w, const ComClass& c, const ComDb& db, bool sd) {
    w.obj().kv("kind", "clsid").kv("clsid", c.clsid).kv("found", c.found).kv("view", c.view).kvOpt("name", c.name).kvOpt("progid", c.progId).kvOpt("version_independent_progid", c.verIndProgId)
     .kvOpt("appid", c.appId).kvOpt("typelib", c.typeLib).kvOpt("treat_as", c.treatAs).kvOpt("package", c.package).key("servers").arr();
    for (auto& s : c.servers) w.obj().kv("kind", s.kind).kv("path", s.path).kvOpt("threading", s.threading).kvOpt("on_disk", s.host).kvOpt("service_implementation", s.serviceImpl).kvOpt("note", s.note).kvOpt("file_facts", ServerFacts(s.host)).end();
    w.end().key("categories").arr(); for (auto& x : c.categories) w.val(x); w.end();
    if (!c.appId.empty()) { ComApp a = db.app(c.appId); if (a.found) { w.key("app"); JsonApp(w, a, sd); } }
    w.end();
}
void JsonApp(W& w, const ComApp& a, bool sd) {
    w.obj().kv("kind", "appid").kv("appid", a.appId).kv("found", a.found).kvOpt("name", a.name).kvOpt("local_service", a.localService).kvOpt("service_parameters", a.serviceParams).kvOpt("run_as", a.runAs)
     .kvOpt("dll_surrogate", a.dllSurrogate).kvOpt("remote_server", a.remoteServer).kvOpt("authentication_level", a.authLevel);
    w.kv("launch_acl_entries", a.launch.dacl.size()).kv("access_acl_entries", a.access.dacl.size());
    if (sd && a.hasLaunch) Sd(w, "launch_permission", a.launch); if (sd && a.hasAccess) Sd(w, "access_permission", a.access);
    w.end();
}
void JsonIface(W& w, const ComIface& f) {
    w.obj().kv("kind", "iid").kv("iid", f.iid).kv("found", f.found).kv("view", f.view).kvOpt("name", f.name).kvOpt("num_methods", f.numMethods).kvOpt("base_interface", f.baseInterface)
     .kvOpt("typelib", f.typeLib).kvOpt("typelib_version", f.typeLibVer).kvOpt("proxy_stub_clsid", f.proxyStub).kvOpt("proxy_dll", f.proxyDll).kvOpt("proxy_on_disk", f.proxyHost).end();
}
void JsonTypeLib(W& w, const ComTypeLib& t) {
    w.obj().kv("kind", "typelib").kv("guid", t.guid).kv("found", t.found).kvOpt("name", t.name).key("entries").arr(); for (auto& e : t.entries) w.val(e); w.end().end();
}

} // namespace wa
