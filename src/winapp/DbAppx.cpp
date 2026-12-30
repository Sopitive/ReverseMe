// winapp/DbAppx.cpp -- wa_packages, wa_package_items.
#include "winapp/ActIndex.h"
#include "winapp/DbWinappInt.h"

namespace wa {

bool DbAppx(DbCtx& c) {
    std::string root = ResolveCI(c.wr.root + "/Program Files/WindowsApps"); if (c.wr.root.empty() || root.empty()) { c.note("appx: skipped (no Program Files/WindowsApps)"); return true; }
    size_t skipped = 0; std::string e; auto pk = LoadPackageDir(root, skipped, e);
    rmsql::Stmt p, it; if (!p.prepare(c.db.get(), "INSERT OR REPLACE INTO wa_packages VALUES(?,?,?,?,?,?,?,?,?,?)", c.err) || !it.prepare(c.db.get(), "INSERT INTO wa_package_items VALUES(?,?,?,?)", c.err)) return false;
    auto item = [&](const std::string& pkg, const char* kind, const std::string& name, const std::string& val) { it.t(1, pkg).t(2, kind).t(3, name).tn(4, val); bool ok = it.run(c.err); ++c.rows["wa_package_items"]; return ok; };
    for (auto& k : pk) {
        std::string id = k.fullName.empty() ? k.name + "_" + k.version : k.fullName;
        p.t(1, id).t(2, k.name).tn(3, k.version).tn(4, k.arch).tn(5, k.publisher).tn(6, k.familyName).tn(7, k.displayName).t(8, k.packageDir).i(9, (int64_t)k.apps.size()).i(10, (int64_t)k.activations.size());
        if (!p.run(c.err)) return false; ++c.rows["wa_packages"];
        for (auto& d : k.deps) if (!item(id, "dependency", d, "")) return false;
        for (auto& d : k.capabilities) if (!item(id, "capability", d, "")) return false;
        for (auto& a : k.apps) if (!item(id, "app", a.id, a.executable + (a.entryPoint.empty() ? "" : " | " + a.entryPoint))) return false;
        for (auto& x : k.exts) { std::vector<std::string> kv; for (auto& a : x.attrs) kv.push_back(a.first + "=" + a.second); if (!item(id, "extension", x.category, Join(kv, "; "))) return false; }
        for (auto& x : k.protocols) if (!item(id, "protocol", x, "")) return false;
        for (auto& x : k.fileTypes) if (!item(id, "filetype", x, "")) return false;
        for (auto& x : k.services) if (!item(id, "service", x, "")) return false;
        for (auto& a : k.activations) if (!item(id, "activation", a.classId, a.kind + " " + a.server)) return false;
    }
    c.note("appx: %zu package(s) (%zu folder(s) without a manifest or unreadable)", pk.size(), skipped);
    return true;
}

} // namespace wa
