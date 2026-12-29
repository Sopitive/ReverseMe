#pragma once
//
// import/Apply.h -- apply an rm-import-v1 Doc to ReverseMe's stores (names, user types, applied types,
// annotation notes). The CLI glue (import/Verb.h) supplies the module facts in Env and prints the Report.
//
#include "import/Doc.h"
#include <functional>

namespace rmimport {

struct Opts {
    std::set<std::string> only;      // names types protos locals comments funcs bookmarks (empty = all)
    bool force = false, dry = false, keepBoilerplate = false, allProtos = false;
    std::string by, conf = "med";
    std::string reportPath;          // "" = <store>/<sha16>.import-report.txt
    bool wants(const char* c) const { return only.empty() || only.count(c) != 0; }
};

struct Sec { uint32_t va = 0, size = 0; bool code = false; };

struct Env {
    std::string module, path, sha, userDir, srcDesc;
    uint64_t base = 0;
    std::vector<Sec> secs;
    std::set<uint32_t> fnStarts;     // this tool's function index (.pdata starts); empty = unavailable
    bool haveFnStarts = false;
    std::function<bool(const std::string&)> isAutoName;      // rmnames::IsAutoName
    const Sec* secOf(uint32_t rva) const { for (auto& s : secs) if (rva >= s.va && rva < s.va + s.size) return &s; return nullptr; }
};

struct Report {
    // category -> counter -> n, printed in this order
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, size_t>>>> cats;
    std::map<std::string, size_t> reasons;     // skipped / degraded, by reason
    std::vector<std::string> lines;            // detail for import-report.txt
    std::vector<std::string> examples;         // a few "kept"/"over" lines for the summary
    std::string reportPath, enumsPath, storePath;
    size_t written = 0;                        // annotation records appended
    size_t& c(const std::string& cat, const std::string& name);
    void why(const std::string& cat, const std::string& reason, const std::string& line);
};

// 0 ok; 2 store/IO errors (err filled)
int Apply(const Doc& d, const Opts& o, const Env& e, Report& r, std::string& err);
std::string SummaryText(const Doc& d, const Env& e, const Opts& o, const Report& r);
std::string SummaryJson(const Doc& d, const Env& e, const Opts& o, const Report& r);

} // namespace rmimport
