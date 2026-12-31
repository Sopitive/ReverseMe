#pragma once
// RustVerb.h -- `rust`: Rust binaries -- compiler release, crates and versions, and the source file and line of every place that can
// panic with the functions it is in (src/rust/RustInfo.h; docs/release/RUST.md).
//
// Included INTO Cli.cpp after GoVerb.h (uses FindModulePath, ResolveModuleName, JsonEsc).
//
//   reverseme rust <file|module> [--crates] [--locations [--own] | --funcs [--own]] [--match TEXT] [--json]
#include "rust/RustInfo.h"

namespace rustverb {

inline int Print(const rustinfo::Info& in, const std::string& path, const std::string& tok, bool crates, bool locs, bool funcs, bool own, const std::string& match, bool json) {
    auto lower = [](std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }; const std::string lm = lower(match);
    auto hex = [](uint64_t v) { char h[24]; snprintf(h, sizeof h, "0x%llX", (unsigned long long)v); return std::string(h); };
    auto wanted = [&](const rustinfo::detail::Path& p) { return (!own || p.kind == rustinfo::detail::Path::Own) && (lm.empty() || lower(p.shown).find(lm) != std::string::npos); };
    std::ostringstream o; size_t used = 0; for (auto& l : in.locations) used += !l.users.empty();
    std::vector<rustinfo::Crate> cs; for (auto& c : in.crates) if (lm.empty() || lower(c.name).find(lm) != std::string::npos) cs.push_back(c);
    std::map<uint64_t, std::map<std::string, std::set<uint32_t>>> byFn; if (funcs) for (auto& l : in.locations) { auto p = rustinfo::detail::Classify(l.file); if (wanted(p)) for (uint64_t u : l.users) byFn[u][p.shown].insert(l.line); }

    if (json) {
        o << "{\"file\":\"" << JsonEsc(path) << "\",\"format\":\"" << in.format << "\",\"rustc\":\"" << in.version << "\",\"commit\":\"" << in.commit << "\",\"locations_total\":" << in.locations.size() << ",\"locations_used\":" << used << ",\"crates\":[";
        for (size_t i = 0; i < cs.size(); ++i) o << (i ? "," : "") << "{\"name\":\"" << JsonEsc(cs[i].name) << "\",\"version\":\"" << JsonEsc(cs[i].version) << "\",\"files\":" << cs[i].files << ",\"locations\":" << cs[i].locations << "}";
        o << "],\"own\":["; bool first = true; for (auto& [f, n] : in.own) { o << (first ? "" : ",") << "{\"file\":\"" << JsonEsc(f) << "\",\"locations\":" << n << "}"; first = false; } o << "]";
        if (locs) { o << ",\"locations\":["; first = true;
            for (auto& l : in.locations) { auto p = rustinfo::detail::Classify(l.file); if (!wanted(p)) continue;
                o << (first ? "" : ",") << "{\"va\":\"" << hex(l.va) << "\",\"file\":\"" << JsonEsc(p.shown) << "\",\"line\":" << l.line << ",\"col\":" << l.col << ",\"functions\":["; first = false;
                for (size_t i = 0; i < l.users.size(); ++i) o << (i ? "," : "") << "\"" << hex(l.users[i]) << "\""; o << "]}"; }
            o << "]"; }
        if (funcs) { o << ",\"functions\":["; first = true;
            for (auto& [va, fs] : byFn) { o << (first ? "" : ",") << "{\"va\":\"" << hex(va) << "\",\"lines\":{"; first = false; bool f1 = true;
                for (auto& [f, ls] : fs) { o << (f1 ? "" : ",") << "\"" << JsonEsc(f) << "\":["; f1 = false; bool f2 = true; for (uint32_t x : ls) { o << (f2 ? "" : ",") << x; f2 = false; } o << "]"; }
                o << "}}"; }
            o << "]"; }
        o << "}\n"; std::cout << o.str(); return 0;
    }
    if (locs) {
        size_t n = 0; for (auto& l : in.locations) { auto p = rustinfo::detail::Classify(l.file); if (!wanted(p)) continue; ++n; o << hex(l.va) << "  " << p.shown << ":" << l.line << ":" << l.col; for (size_t i = 0; i < l.users.size(); ++i) o << (i ? ", " : "  in ") << hex(l.users[i]); o << "\n"; }
        o << "// " << n << " panic location(s)\n"; std::cout << o.str(); return 0; }
    if (funcs) {
        for (auto& [va, fs] : byFn) { o << hex(va); const char* sep = "  "; for (auto& [f, ls] : fs) { o << sep << f << ":"; sep = "; "; bool first = true; for (uint32_t x : ls) { o << (first ? "" : ",") << x; first = false; } } o << "\n"; }
        o << "// " << byFn.size() << " function(s) with a source position" << (in.x64 ? "" : " (functions are traced in x64 code only)") << "\n"; std::cout << o.str(); return 0; }
    if (crates) { for (auto& c : cs) o << c.name << " " << (c.version.empty() ? "(version not in the path)" : c.version) << "  " << c.files << " file(s), " << c.locations << " location(s)\n"; o << "// " << cs.size() << " crate(s)\n"; std::cout << o.str(); return 0; }
    o << "// " << path << "\n// Rust, " << in.format << "\ncompiler: " << (in.version.empty() ? in.commit.empty() ? "unknown (no standard library path)" : "not a release this version knows (nightly, or newer)" : "rustc " + in.version) << (in.commit.empty() ? "" : "  commit " + in.commit) << "\n";
    o << "crates: " << cs.size(); size_t shown = 0; for (auto& c : cs) { if (shown == 12) { o << ", ..."; break; } o << (shown++ ? ", " : "  ") << c.name << (c.version.empty() ? "" : " " + c.version); } o << "\n";
    o << "panic locations: " << in.locations.size() << " (" << used << " traced to functions)\nown source files: " << in.own.size() << "\n"; shown = 0;
    std::vector<std::pair<size_t, std::string>> top; for (auto& [f, n] : in.own) top.push_back({ n, f }); std::sort(top.begin(), top.end(), [](auto& a, auto& b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
    for (auto& [n, f] : top) { if (++shown > 15) { o << "    ...\n"; break; } o << "    " << f << "  (" << n << ")\n"; }
    o << "\n// `rust " << tok << " --crates | --locations | --funcs`; `--own` leaves out the standard library and the crates\n"; std::cout << o.str(); return 0;
}

inline int Run(int argc, char** argv) {
    std::string tok, match; bool crates = false, locs = false, funcs = false, own = false, json = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--crates") crates = true;
        else if (a == "--locations") locs = true;
        else if (a == "--funcs") funcs = true;
        else if (a == "--own") own = true;
        else if (a == "--json") json = true;
        else if (a == "--match" && i + 1 < argc) match = argv[++i];
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] rust: unknown option " << a << "\n"; return rmhelp::UsageHint("rust"); }
        else if (tok.empty()) tok = a;
        else { std::cerr << "[ERROR] rust: one file at a time\n"; return rmhelp::UsageHint("rust"); }
    }
    if (tok.empty()) { std::cerr << "usage: reverseme rust <file|module> [--crates | --locations | --funcs] [--own] [--match TEXT] [--json]\n"; return rmhelp::UsageHint("rust"); }
    std::string path = tok; std::error_code ec;
    if (!std::filesystem::is_regular_file(std::filesystem::path(tok), ec)) {
        uint64_t b = 0; std::string p; if (!FindModulePath(ResolveModuleName(TrimCopy(tok)), p, b)) { std::cerr << "[ERROR] rust: no file or module " << tok << "\n"; return 2; }
        path = WideToUtf8(p);
    }
    std::vector<uint8_t> buf; { std::ifstream f(path, std::ios::binary); if (!f) { std::cerr << "[ERROR] rust: cannot read " << path << "\n"; return 2; } buf.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()); }
    rustinfo::Info in = rustinfo::Read(buf);
    if (!in.found) { std::cerr << "[ERROR] rust: no Rust source paths or panic locations in " << path << " -- not a Rust binary, packed, or built without them (-Zlocation-detail=none)\n"; return 2; }
    return Print(in, path, tok, crates, locs, funcs, own, match, json);
}

} // namespace rustverb
