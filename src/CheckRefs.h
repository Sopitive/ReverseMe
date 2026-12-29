#pragma once
// ---------------------------------------------------------------------------
// CheckRefs.h  --  `names <module> check-refs <dir|file...> [--json]`
//
// Source comments quote addresses ("player_spawn @0x3A4360"). After a game update the
// address names a different function and the comment silently lies. This scans text
// files for name/address references and checks each against the name store and the
// function index:
//
//   OK              the address carries that name (or a sub_<VA> names a function start)
//   MOVED           the name now lives at another address (suggested)
//   WRONG           the address now carries a different name
//   NOT-A-FUNCTION  the address is not a function start (mid-function, or outside the image)
//   UNKNOWN         neither side can be checked (unnamed function / data / name not stored)
//
// Recognised forms (RVA or VA; VA = >= image base):
//   Name @0x3A4360   Name @ 0x1803A4360   Name@0x3A4360      (name, then @ and an address)
//   // 0x3A4360 Name   # 0x3A4360 Name   ; 0x3A4360 Name     (a comment that starts with one)
//   Name (0x3A4360)                                           (a space before the parenthesis)
//   sub_1803A4360                                             (address only)
// Binary files (a NUL in the first 8 KB) are skipped; directories are walked recursively,
// skipping dot-directories. Exit 1 when any MOVED / WRONG / NOT-A-FUNCTION is found.
//
// Included INTO NamesVerb.h (so into Cli.cpp, after AnnotTarget / IndexGraphOf).
// ---------------------------------------------------------------------------
#include <regex>
#include <filesystem>
#include <fstream>

namespace checkrefs {

struct Ref { std::string file; int line = 0; std::string name, text; uint64_t addr = 0; };

inline bool IsBinaryFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary); if (!f) return true;
    char b[8192]; f.read(b, sizeof b); std::streamsize n = f.gcount();
    for (std::streamsize i = 0; i < n; ++i) if (b[i] == 0) return true;
    return false;
}

inline bool Keyword(const std::string& w) {
    static const char* const k[] = { "if", "while", "for", "switch", "return", "sizeof", "case", "and", "or", "not", "at", "in", "is" };
    for (auto* x : k) if (rmnames::Lower(w) == x) return true;
    return false;
}

// Every reference on one line (left to right; one per address position).
inline void ScanLine(const std::string& ln, const std::string& file, int lineNo, std::vector<Ref>& out) {
    static const std::regex reAt(R"(([A-Za-z_][\w:~]*)\s*@\s*\+?0x([0-9A-Fa-f]{4,16})\b)");
    static const std::regex reCmt(R"((?://|#|;|/\*|--)\s*0x([0-9A-Fa-f]{5,16})\s+([A-Za-z_][\w:~]*))");
    static const std::regex rePar(R"(([A-Za-z_][\w:~]*)\s+\(\s*0x([0-9A-Fa-f]{4,16})\s*\))");
    static const std::regex reSub(R"(\bsub_([0-9A-Fa-f]{5,16})\b)");
    std::set<size_t> seenAt;   // address positions already taken by a more specific form
    auto add = [&](const std::string& nm, const std::string& hex, size_t at, const std::string& text) {
        if (!seenAt.insert(at).second) return;
        if (!nm.empty() && (Keyword(nm) || rmnames::IsAutoName(nm))) return;
        Ref r; r.file = file; r.line = lineNo; r.name = nm; r.text = text; r.addr = strtoull(hex.c_str(), nullptr, 16);
        out.push_back(r); };
    for (auto it = std::sregex_iterator(ln.begin(), ln.end(), reAt); it != std::sregex_iterator(); ++it)
        add((*it)[1], (*it)[2], (size_t)it->position(2), it->str());
    for (auto it = std::sregex_iterator(ln.begin(), ln.end(), reCmt); it != std::sregex_iterator(); ++it)
        add((*it)[2], (*it)[1], (size_t)it->position(1), it->str());
    for (auto it = std::sregex_iterator(ln.begin(), ln.end(), rePar); it != std::sregex_iterator(); ++it)
        add((*it)[1], (*it)[2], (size_t)it->position(2), it->str());
    for (auto it = std::sregex_iterator(ln.begin(), ln.end(), reSub); it != std::sregex_iterator(); ++it)
        add("", (*it)[1], (size_t)it->position(1), it->str());
}

inline void ScanPath(const std::string& p, std::vector<Ref>& out, size_t& files, size_t& binaries) {
    namespace fs = std::filesystem; std::error_code ec;
    if (fs::is_directory(p, ec)) {
        for (auto it = fs::recursive_directory_iterator(p, fs::directory_options::skip_permission_denied, ec);
             it != fs::recursive_directory_iterator(); it.increment(ec)) {
            if (ec) break;
            std::string leaf = it->path().filename().string();
            if (it->is_directory(ec)) { if (!leaf.empty() && leaf[0] == '.') it.disable_recursion_pending(); continue; }
            if (it->is_regular_file(ec)) ScanPath(it->path().string(), out, files, binaries);
        }
        return;
    }
    if (IsBinaryFile(p)) { ++binaries; return; }
    ++files;
    std::ifstream f(p); std::string ln; int n = 0;
    while (std::getline(f, ln)) { ++n; if (ln.size() < 20000) ScanLine(ln, p, n, out); }
}

struct Verdict { std::string status, now, suggest, note; uint32_t rva = 0; };

// starts: function start -> size (the index); P: the name provider.
inline Verdict Check(const Ref& r, const rmnames::Provider& P, const std::unordered_map<uint32_t, uint32_t>& sizes,
                     const std::vector<uint32_t>& starts, const std::vector<ExSec>& secs) {
    Verdict v; v.rva = rmnames::VaToRva(r.addr, P.base);
    char b[96];
    auto hexr = [&](uint32_t x) { snprintf(b, sizeof b, "0x%X", x); return std::string(b); };
    const ExSec* sec = nullptr;
    for (auto& s : secs) { uint32_t vs = s.vs > s.rs ? s.vs : s.rs; if (v.rva >= s.va && v.rva < s.va + vs) { sec = &s; break; } }
    bool isStart = sizes.count(v.rva) != 0, inImage = sec != nullptr, code = sec && (sec->ch & 0x20000000u);
    const rmnames::Entry* at = P.find(v.rva);
    if (at) v.now = rmnames::Shown(*at);
    std::string inside;                       // "Foo+0x1C" when the address is inside a function
    if (!isStart && code) {
        auto it = std::upper_bound(starts.begin(), starts.end(), v.rva);
        if (it != starts.begin()) { uint32_t f = *(it - 1); auto sz = sizes.find(f);
            if (sz != sizes.end() && v.rva < f + sz->second) { snprintf(b, sizeof b, "+0x%X", v.rva - f); inside = P.display(f) + b; } }
    }
    if (r.name.empty()) {                     // sub_<VA>: only "is it still a function start"
        if (isStart) { v.status = "OK"; if (at) v.note = "now named " + v.now; }
        else { v.status = "NOT-A-FUNCTION"; v.note = inside.empty() ? (inImage ? "not a function start" : "outside the image") : "inside " + inside; }
        return v;
    }
    std::string want = rmnames::Lower(rmnames::Bare(r.name));
    auto tail = [](const std::string& q) { size_t c = q.rfind("::"); return c == std::string::npos ? q : q.substr(c + 2); };
    std::vector<uint32_t> homes;
    for (const std::string& key : { want, tail(want) }) {
        auto it = P.byLower.find(key);
        if (it != P.byLower.end()) { homes = rmnames::DistinctRvas(it->second); break; }
    }
    if (std::find(homes.begin(), homes.end(), v.rva) != homes.end()) {
        v.status = "OK";
        if (homes.size() > 1) v.note = "the name is also on " + std::to_string(homes.size() - 1) + " other address(es)";
        return v;
    }
    if (!homes.empty()) {
        v.status = "MOVED";
        for (uint32_t h : homes) v.suggest += (v.suggest.empty() ? "" : " ") + hexr(h);
        std::string was = at ? v.now : isStart ? P.display(v.rva) : inside.empty() ? std::string("not a function") : "inside " + inside;
        v.note = hexr(v.rva) + " is now " + was;
        return v;
    }
    if (!isStart && code) { v.status = "NOT-A-FUNCTION"; v.note = inside.empty() ? "not a function start" : "inside " + inside; return v; }
    if (!inImage) { v.status = "NOT-A-FUNCTION"; v.note = "outside the image"; return v; }
    if (at) { v.status = "WRONG"; v.note = "the address is now " + v.now; return v; }
    v.status = "UNKNOWN";
    v.note = code ? "unnamed function; the name is not in the store" : "data address; the name is not in the store";
    return v;
}

// `names <module> check-refs <dir|file...> [--json]`. pos = { module, "check-refs", paths... }.
inline int Run(const std::vector<std::string>& pos, const std::string& dll, bool json) {
    if (pos.size() < 3) { std::cerr << "usage: reverseme names <module> check-refs <dir|file>... [--json]\n"; return rmhelp::UsageHint("names"); }
    std::string modName, path, sha; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;
    const rmnames::Provider& P = rmnames::For(modName, path, base);
    cg::Graph G; if (!IndexGraphOf(modName, path, G)) { std::cerr << "[ERROR] no function index for " << modName << "\n"; return 2; }
    std::vector<uint32_t> starts; for (auto& kv : G.size) starts.push_back(kv.first);
    std::sort(starts.begin(), starts.end());
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
    std::vector<Ref> refs; size_t files = 0, binaries = 0;
    for (size_t i = 2; i < pos.size(); ++i) {
        std::error_code ec;
        if (!std::filesystem::exists(pos[i], ec)) { std::cerr << "[ERROR] no such file or directory: " << pos[i] << "\n"; return 2; }
        ScanPath(pos[i], refs, files, binaries);
    }
    std::map<std::string, size_t> count; size_t problems = 0;
    std::vector<Verdict> vs;
    for (auto& r : refs) { vs.push_back(Check(r, P, G.size, starts, secs)); ++count[vs.back().status];
        const std::string& st = vs.back().status; if (st == "MOVED" || st == "WRONG" || st == "NOT-A-FUNCTION") ++problems; }
    if (json) {
        std::ostringstream o;
        o << "{\"module\":\"" << JsonEsc(modName) << "\",\"files\":" << files << ",\"binary_files_skipped\":" << binaries
          << ",\"problems\":" << problems << ",\"refs\":[";
        for (size_t i = 0; i < refs.size(); ++i) { const Ref& r = refs[i]; const Verdict& v = vs[i]; char a[64];
            snprintf(a, sizeof a, "\"addr\":\"0x%llX\",\"rva\":\"0x%X\"", (unsigned long long)r.addr, v.rva);
            o << (i ? "," : "") << "{\"file\":\"" << JsonEsc(r.file) << "\",\"line\":" << r.line << ",\"text\":\"" << JsonEsc(r.text)
              << "\",\"name\":\"" << JsonEsc(r.name) << "\"," << a << ",\"status\":\"" << v.status << "\",\"now\":\"" << JsonEsc(v.now)
              << "\",\"suggest\":\"" << v.suggest << "\",\"note\":\"" << JsonEsc(v.note) << "\"}"; }
        o << "],\"counts\":{"; size_t k = 0;
        for (auto& kv : count) o << (k++ ? "," : "") << "\"" << kv.first << "\":" << kv.second;
        o << "}}\n"; std::cout << o.str();
        return problems ? 1 : 0;
    }
    printf("// names %s check-refs: %zu reference(s) in %zu text file(s)%s\n", modName.c_str(), refs.size(), files,
           binaries ? (" (" + std::to_string(binaries) + " binary file(s) skipped)").c_str() : "");
    for (size_t i = 0; i < refs.size(); ++i) {
        const Ref& r = refs[i]; const Verdict& v = vs[i];
        std::string where = r.file + ":" + std::to_string(r.line);
        printf("%-15s %s  %s", v.status.c_str(), where.c_str(), r.text.c_str());
        if (!v.suggest.empty()) printf("  -> now at %s", v.suggest.c_str());
        if (!v.note.empty()) printf("  (%s)", v.note.c_str());
        printf("\n");
    }
    printf("// ");
    { size_t k = 0; for (auto& kv : count) printf("%s%zu %s", k++ ? ", " : "", kv.second, kv.first.c_str()); }
    printf("%s; %zu problem(s)\n", count.empty() ? "no references found" : "", problems);
    return problems ? 1 : 0;
}

} // namespace checkrefs
