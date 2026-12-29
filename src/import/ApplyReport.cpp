// import/ApplyReport.cpp -- the summary (text and --json) and the import-report.txt body.
#include "import/ApplyInt.h"
#include <cstring>   // rm_json.h uses strlen
#include "rm_json.h"

namespace rmimport {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

std::string ReportText(const Ctx& c) {
    std::string o = "# ReverseMe import report: " + c.e.module + " (build " + c.e.sha.substr(0, 16) + ")\n# source: " + c.e.srcDesc + "\n";
    o += "# every item the import skipped or degraded; counts first, then one line per item\n\n";
    for (auto& [cat, cs] : c.r.cats) { o += cat + "\n"; for (auto& [n, v] : cs) o += "    " + n + ": " + std::to_string(v) + "\n"; }
    o += "\nreasons (count)\n";
    for (auto& [k, n] : c.r.reasons) o += "    " + std::to_string(n) + "  " + k + "\n";
    o += "\nitems\n";
    for (auto& l : c.r.lines) o += l + "\n";
    return o;
}

std::string SummaryText(const Doc& d, const Env& e, const Opts& o, const Report& r) {
    std::string s = "// import " + e.module + ": " + e.srcDesc + "\n";
    char b[160];
    for (auto& [cat, cs] : r.cats) {
        std::string line = "//   " + cat + ":"; size_t col = line.size();
        for (size_t i = 0; i < cs.size(); ++i) {
            snprintf(b, sizeof b, "%s %zu %s", i ? "," : "", cs[i].second, cs[i].first.c_str());
            if (col + strlen(b) > 118) { s += line + "\n"; line = "//       "; col = line.size(); snprintf(b, sizeof b, "%zu %s", cs[i].second, cs[i].first.c_str()); }
            line += b; col += strlen(b);
        }
        s += line + "\n";
    }
    for (auto& x : r.examples) s += "//   " + x + "\n";
    if (!r.reasons.empty()) {
        s += "//   degraded / skipped, by reason:\n";
        std::vector<std::pair<size_t, std::string>> v; for (auto& [k, n] : r.reasons) v.push_back({ n, k });
        std::sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.first > b.first; });
        for (size_t i = 0; i < v.size() && i < 14; ++i) s += "//     " + std::to_string(v[i].first) + "  " + v[i].second + "\n";
        if (v.size() > 14) s += "//     ... " + std::to_string(v.size() - 14) + " more reason(s) in the report\n";
    }
    for (auto& n : d.notes) s += "//   exporter note: " + n + "\n";
    if (o.dry) s += "// --dry-run: nothing written (" + std::to_string(r.written) + " annotation record(s) would be appended to " + r.storePath + ")\n";
    else s += "// wrote " + std::to_string(r.written) + " annotation record(s) to " + r.storePath + "; full list of skipped/degraded items: " + r.reportPath + "\n";
    return s;
}

std::string SummaryJson(const Doc& d, const Env& e, const Opts& o, const Report& r) {
    Object root; root["module"] = e.module; root["sha256"] = e.sha; root["source"] = e.srcDesc; root["tool"] = d.tool;
    root["dry_run"] = o.dry; root["records_written"] = (long long)r.written;
    Object cats;
    for (auto& [cat, cs] : r.cats) { Object c; for (auto& [n, v] : cs) c[n] = (long long)v; cats[cat] = c; }
    root["categories"] = cats;
    Object rs; for (auto& [k, n] : r.reasons) rs[k] = (long long)n; root["reasons"] = rs;
    Array nt; for (auto& n : d.notes) nt.push_back(n); root["exporter_notes"] = nt;
    Array ex; for (auto& x : r.examples) ex.push_back(x); root["examples"] = ex;
    root["store_file"] = r.storePath; if (!o.dry) root["report_file"] = r.reportPath;
    return rmjson::Dump(Value(root)) + "\n";
}

} // namespace rmimport
