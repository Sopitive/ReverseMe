// winapp/InvOut.cpp -- text / JSON / CSV rendering of an inventory.
#include "winapp/Inventory.h"
#include "winapp/WaJson.h"

namespace wa {

static std::string Tags(const PeInfo& p) { return Join(std::vector<std::string>(p.tags.begin(), p.tags.end()), ","); }
static std::string Svcs(const InvRow& r) { std::vector<std::string> v; for (auto* s : r.svc) v.push_back(s->name); return Join(v, ","); }
static std::string OneLine(std::string s) { for (auto& c : s) if ((unsigned char)c < 0x20) c = ' '; return s; }
static std::string Sign(const PeInfo& p) { return p.signedEmbedded ? "embedded" : "none"; }

static void Json(const InvOpts& o, const InvResult& R) {
    W w; w.obj(); w.kv("scanned", R.scanned).kv("not_pe", R.notPe).kv("failed", R.failed).kv("count", R.rows.size());
    if (R.haveSet) { w.kv("control_set", R.set.controlSet).kv("services_in_hive", R.set.list.size()); }
    w.key("files").arr();
    for (auto& r : R.rows) { const PeInfo& p = r.pe;
        w.obj().kv("path", r.path).kv("name", r.name).kv("size", (long long)p.fileSize).kvOpt("version", ShortVersion(p)).kvOpt("file_version", p.fileVersion)
         .kvOpt("product", p.product).kvOpt("company", p.company).kvOpt("description", p.description).kvOpt("original_name", p.originalName)
         .kv("machine", p.machineName()).kv("subsystem", p.subsystemName()).kv("kind", p.kind()).kv("is_driver", p.isDriver).kv("is_dll", p.isDll)
         .kv("exports", (long long)p.exportCount).kv("imports", p.importDlls.size()).kv("signed", Sign(p)).kv("dotnet", p.dotnet).kv("winrt_server", p.winrtServer)
         .kv("timestamp", (long long)p.timestamp).kvOpt("pdb", p.pdb);
        w.key("tags").arr(); for (auto& t : p.tags) w.val(t); w.end();
        if (o.imports) { w.key("import_dlls").arr(); for (auto& d : p.importDlls) w.val(d); w.end(); w.key("delay_dlls").arr(); for (auto& d : p.delayDlls) w.val(d); w.end();
                         w.key("imports_of_interest").arr(); for (auto& d : p.importFns) w.val(d); w.end(); }
        if (R.haveSet) { w.key("services").arr(); for (auto* s : r.svc) w.obj().kv("name", s->name).kv("start", s->startName()).kv("type", s->typeName()).kvOpt("account", s->objectName).kvOpt("svchost_group", s->svchostGroup).end(); w.end(); }
        w.end(); }
    w.end().end(); printf("%s\n", w.s.c_str());
}

static void Csv(const InvOpts& o, const InvResult& R) {
    printf("path,name,size,version,product,company,description,machine,subsystem,kind,exports,imports,signed,tags%s\n", R.haveSet ? ",services" : "");
    for (auto& r : R.rows) { const PeInfo& p = r.pe;
        printf("%s,%s,%llu,%s,%s,%s,%s,%s,%s,%s,%u,%zu,%s,%s", CsvCell(r.path).c_str(), CsvCell(r.name).c_str(), (unsigned long long)p.fileSize, CsvCell(ShortVersion(p)).c_str(),
               CsvCell(p.product).c_str(), CsvCell(p.company).c_str(), CsvCell(p.description).c_str(), p.machineName().c_str(), p.subsystemName().c_str(), p.kind().c_str(),
               p.exportCount, p.importDlls.size(), Sign(p).c_str(), CsvCell(Tags(p)).c_str());
        if (R.haveSet) printf(",%s", CsvCell(Svcs(r)).c_str()); printf("\n"); }
    (void)o;
}

void PrintInventory(const InvOpts& o, const InvResult& R) {
    if (o.json) { Json(o, R); return; }
    if (o.csv) { Csv(o, R); return; }
    std::vector<std::vector<std::string>> t = { { "NAME", "SIZE", "VERSION", "ARCH", "KIND", "EXP", "IMP", "SIGNED", "TAGS", "DESCRIPTION" } };
    if (R.haveSet) t[0].insert(t[0].begin() + 9, "SERVICES");
    for (auto& r : R.rows) { const PeInfo& p = r.pe;
        std::vector<std::string> c = { o.paths ? r.path : r.name, std::to_string(p.fileSize), ShortVersion(p), p.machineName(), p.kind(), std::to_string(p.exportCount),
                                       std::to_string(p.importDlls.size()), Sign(p), Tags(p), OneLine(p.description) };
        if (R.haveSet) c.insert(c.begin() + 9, Svcs(r)); t.push_back(c);
        if (o.imports) { std::string l = "    imports: " + Join(p.importDlls, " "); if (!p.delayDlls.empty()) l += "  | delay: " + Join(p.delayDlls, " ");
                         if (!p.importFns.empty()) l += "  | of interest: " + Join(std::vector<std::string>(p.importFns.begin(), p.importFns.end()), " "); t.push_back({ "\x01" + l }); } }
    std::vector<size_t> wd(t[0].size(), 0);
    for (auto& row : t) if (row[0][0] != '\x01') for (size_t i = 0; i < row.size(); ++i) wd[i] = std::max(wd[i], std::min<size_t>(row[i].size(), i == row.size() - 1 ? 60 : 48));
    for (auto& row : t) {
        if (row[0][0] == '\x01') { printf("%s\n", row[0].c_str() + 1); continue; }
        std::string line; for (size_t i = 0; i < row.size(); ++i) { std::string c = row[i]; if (c.size() > wd[i]) c = c.substr(0, wd[i] - 1) + "~";
            line += c; if (i + 1 < row.size()) line += std::string(wd[i] - c.size() + 2, ' '); } printf("%s\n", line.c_str()); }
    printf("// %zu file(s) listed (%zu PE candidates scanned, %zu not PE, %zu unreadable)%s\n", R.rows.size(), R.scanned, R.notPe, R.failed,
           R.haveSet ? Fmt("; %zu services in %s", R.set.list.size(), R.set.controlSet.c_str()).c_str() : "");
}

} // namespace wa
