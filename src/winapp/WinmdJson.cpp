// winapp/WinmdJson.cpp -- JSON output of `winmd`.
#include "winapp/WinmdDetail.h"
#include "winapp/WaJson.h"

namespace wa {

static void Act(W& w, const ActEntry& e) {
    w.obj().kv("source", e.source).kv("kind", e.kind).kvOpt("package", e.package).kvOpt("dll", e.dll).kvOpt("dll_on_disk", e.dllHost).kvOpt("clsid", e.clsid).kvOpt("server", e.server)
     .kvOpt("service", e.serverService).kvOpt("service_dll", e.serverDll).kvOpt("threading", e.threading).kvOpt("trust", e.trust).kvOpt("extension", e.extension);
    DllFacts f = FactsOf(e.dllHost); if (f.ok) w.kvOpt("file_version", f.version).kvOpt("file_description", f.description);
    w.end();
}

static void Methods(W& w, const WmType& t) {
    w.key("methods").arr();
    for (auto& m : t.methods) { w.obj().kv("name", m.name).kv("returns", m.ret).kv("signature", m.sig).kv("static", m.isStatic).kvOpt("accessor", m.accessor); if (m.slot >= 0) w.kv("slot", m.slot);
        w.key("params").arr(); for (auto& p : m.params) w.obj().kv("name", p.name).kv("type", p.type).kvOpt("dir", p.dir).end(); w.end(); w.end(); }
    w.end().key("properties").arr(); for (auto& p : t.props) w.obj().kv("name", p.name).kv("type", p.type).kvOpt("getter", p.getter).kvOpt("setter", p.setter).end(); w.end();
    w.key("events").arr(); for (auto& e : t.events) w.obj().kv("name", e.name).kv("type", e.type).kvOpt("add", e.add).kvOpt("remove", e.remove).end(); w.end();
    w.key("fields").arr(); for (auto& f : t.fields) w.obj().kv("name", f.name).kv("type", f.type).kvOpt("value", f.value).end(); w.end();
}

void PrintWinmdJson(const WinmdOpts& o, WinmdSet& s) {
    auto sel = Select(o, s); W w; bool full = !o.type.empty() || o.members;
    w.obj().key("modules").arr(); for (auto& m : s.mods) w.obj().kv("path", m.path).kv("assembly", m.assembly).kv("version", m.version).kv("metadata", m.runtimeVersion).kv("winrt", m.winrt).kv("types", m.types.size()).end(); w.end();
    if (s.haveAct) w.key("activation_index").obj().kv("registry_entries", s.act.registryCount).kv("package_entries", s.act.packageCount).kv("packages_scanned", s.act.packagesScanned).end();
    w.kv("count", sel.size()).key("types").arr(); size_t n = 0;
    for (auto& [m, t] : sel) { if (o.limit && n++ >= o.limit) break;
        w.obj().kv("namespace", t->ns).kv("name", t->name).kv("full_name", t->full()).kv("kind", t->kind).kvOpt("iid", t->iid).kvOpt("extends", t->extends).kvOpt("contract", t->contract.text()).kvOpt("default_interface", t->defaultInterface).kvOpt("exclusive_to", t->exclusiveTo).kv("module", m->path);
        if (t->hasVersion) w.kv("version", Fmt("%u.%u", t->version >> 16, t->version & 0xFFFF));
        w.key("interfaces").arr(); for (auto& i : t->interfaces) { w.obj().kv("name", i); std::string id = s.iidOf(i); if (!id.empty()) w.kv("iid", id); w.end(); } w.end();
        w.key("statics").arr(); for (auto& i : t->statics) w.val(i); w.end(); w.key("factories").arr(); for (auto& i : t->factories) w.val(i); w.end();
        if (t->kind == "class") w.kv("default_constructor", t->defaultActivatable);
        if (s.haveAct && t->kind == "class") { w.key("activation").arr(); for (auto* e : s.act.find(t->full())) Act(w, *e); w.end(); }
        if (full || !o.find.empty()) Methods(w, *t);
        w.end(); }
    w.end().end(); printf("%s\n", w.s.c_str());
}

} // namespace wa
