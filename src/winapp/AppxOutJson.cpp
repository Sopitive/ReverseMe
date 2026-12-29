// winapp/AppxOutJson.cpp -- JSON rendering of packages and the package table.
#include "winapp/AppxOut.h"
#include "winapp/WaJson.h"

namespace wa {

static void StrArr(W& w, const char* k, const std::vector<std::string>& v) { w.key(k).arr(); for (auto& s : v) w.val(s); w.end(); }

static void One(W& w, const AppxPackage& p, const AppxView& v) {
    w.obj().kv("source", p.source).kv("kind", p.sourceKind).kvOpt("name", p.name).kvOpt("version", p.version).kvOpt("arch", p.arch).kvOpt("resource_id", p.resourceId)
     .kvOpt("publisher", p.publisher).kvOpt("family_name", p.familyName).kvOpt("full_name", p.fullName).kvOpt("display_name", p.displayName)
     .kvOpt("publisher_display_name", p.publisherDisplayName).kvOpt("description", p.description);
    w.key("blockmap").obj().kv("present", p.hasBlockMap).kv("files", p.blockMapFiles).kv("blocks", p.blockMapBlocks).kv("bytes", p.blockMapBytes).end();
    w.key("signature").obj().kv("present", p.hasSignature).kv("bytes", p.signatureBytes).kvOpt("magic", p.signatureMagic).kv("validated", false).end();
    w.kv("content_types", p.hasContentTypes);
    StrArr(w, "dependencies", p.deps); StrArr(w, "capabilities", p.capabilities); StrArr(w, "protocols", p.protocols); StrArr(w, "file_types", p.fileTypes);
    StrArr(w, "services", p.services); StrArr(w, "bundle_packages", p.bundlePackages);
    w.key("applications").arr(); for (auto& a : p.apps) w.obj().kv("id", a.id).kv("executable", a.executable).kv("entry_point", a.entryPoint).kv("display_name", a.displayName).end(); w.end();
    w.key("activations").arr();
    for (auto& a : p.activations) if (v.match.empty() || IContains(a.classId, v.match) || IContains(a.server, v.match))
        w.obj().kv("class_id", a.classId).kv("kind", a.kind).kv("server", a.server).kv("executable", a.executable).kv("threading", a.threading).kv("extension", a.extension).end();
    w.end();
    w.key("extensions").arr();
    for (auto& e : p.exts) { w.obj().kv("category", e.category).kv("app", e.appId).kv("entry_point", e.entryPoint).kv("executable", e.executable);
        w.key("attrs").arr(); for (auto& a : e.attrs) w.obj().kv("name", a.first).kv("value", a.second).end(); w.end(); w.end(); }
    w.end();
    w.key("info").arr(); for (auto& a : p.info) w.obj().kv("key", a.first).kv("value", a.second).end(); w.end();
    if (v.files) StrArr(w, "files", p.files);
    w.end();
}

void PrintAppxJson(const AppxPackage& p, const AppxView& v) { W w; One(w, p, v); printf("%s\n", w.s.c_str()); }

void PrintAppxTableJson(const std::vector<AppxPackage>& ps, const std::vector<std::string>& skipped, const AppxView& v) {
    W w; w.obj().key("packages").arr();
    for (auto& p : ps) {
        size_t cls = 0; for (auto& a : p.activations) if (a.kind != "comServer" && a.kind != "comExeServer" && a.kind != "comSurrogate") ++cls;
        w.obj().kv("dir", p.source).kv("name", p.name).kv("version", p.version).kv("arch", p.arch).kv("publisher", p.publisher).kv("family_name", p.familyName)
         .kv("applications", p.apps.size()).kv("activatable_classes", cls).kv("com_classes", p.activations.size() - cls).kv("capabilities", p.capabilities.size())
         .kv("extensions", p.exts.size()).kv("services", p.services.size()).end();
    }
    w.end(); StrArr(w, "skipped", skipped); w.end(); printf("%s\n", w.s.c_str());
}

} // namespace wa
