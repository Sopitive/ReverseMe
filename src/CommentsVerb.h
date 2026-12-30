#pragma once
// CommentsVerb.h -- `comment` / `comments`: comments on any address (an instruction, a data item), the IDA `;` /
// Ghidra EOL comment. The GUI shows them beside the instruction and at the end of the C line that address maps to.
//
// Included INTO Cli.cpp after EmulateVerb.h (uses ResolveModuleName, FindModulePath, ResolveAddrArg, OpenIndexFor,
// annot::, JsonEsc).
//
//   reverseme comment <module> <addr> <text...> [--by WHO] [--json]
//   reverseme comment <module> <addr> --delete [--json]
//   reverseme comments <module> [<fn>] [--user | --imported] [--json]
//
// STORE. Your comments: <annotations dir>/comments/<sha16>.jsonl, one JSON object per line, last write wins per
// address, an empty text deletes (the same append-only, build-keyed rules as the annotation store). Kept apart from
// the function records so a comment on a function's first instruction never mixes with that function's note.
// `comments` also lists the comments `import --from ida|ghidra` stored as note blocks ("[import:<tool>] comment:
// ...") on the annotation record of their address.

namespace cmtverb {

struct Cmt { uint32_t rva = 0; std::string text, by, ts, source, kind; };

inline std::string StorePath(const std::string& sha) { return annot::StoreRoot() + "/comments/" + sha.substr(0, 16) + ".jsonl"; }

inline std::map<uint32_t, Cmt> LoadUser(const std::string& sha) {
    std::map<uint32_t, Cmt> out;
    std::ifstream f(StorePath(sha));
    std::string line;
    while (std::getline(f, line)) {
        rmjson::Value v; std::string err;
        if (line.empty() || !rmjson::Parse(line, v, err)) continue;
        Cmt c; c.rva = (uint32_t)strtoul(v["rva"].str().c_str(), nullptr, 16); c.text = v["text"].str(); c.by = v["by"].str(); c.ts = v["ts"].str();
        c.source = "user"; c.kind = "comment";
        if (c.text.empty()) out.erase(c.rva); else out[c.rva] = c;
    }
    return out;
}

// Comment blocks an import left in the annotation notes.
inline std::multimap<uint32_t, Cmt> LoadImported(const std::string& sha) {
    static const std::set<std::string> kinds = { "comment", "repeatable comment", "anterior comment", "posterior comment",
                                                 "end-of-line comment", "pseudocode comment" };
    std::multimap<uint32_t, Cmt> out;
    for (auto& kv : annot::Load(sha)) {
        const std::string& n = kv.second.note; size_t p = 0;
        while (p < n.size()) {
            size_t e = n.find('\n', p); std::string l = n.substr(p, e == std::string::npos ? std::string::npos : e - p);
            p = e == std::string::npos ? n.size() : e + 1;
            if (l.compare(0, 8, "[import:") != 0) continue;
            size_t rb = l.find("] "); if (rb == std::string::npos) continue;
            size_t colon = l.find(": ", rb + 2); if (colon == std::string::npos) continue;
            std::string kind = l.substr(rb + 2, colon - rb - 2);
            if (!kinds.count(kind)) continue;
            Cmt c; c.rva = kv.first; c.kind = kind; c.source = l.substr(1, rb - 1); c.text = l.substr(colon + 2); c.by = kv.second.by;
            while (p < n.size() && n.compare(p, 2, "  ") == 0) {   // continuation lines
                size_t e2 = n.find('\n', p); c.text += "\n" + n.substr(p + 2, e2 == std::string::npos ? std::string::npos : e2 - p - 2);
                p = e2 == std::string::npos ? n.size() : e2 + 1;
            }
            out.insert({ c.rva, c });
        }
    }
    return out;
}

inline bool Resolve(const std::string& modTok, const std::string& dll, std::string& modName, std::string& path, uint64_t& base, std::string& sha) {
    modName = ResolveModuleName(TrimCopy(modTok));
    if (!dll.empty()) { path = WidenUtf8(dll); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return false; } NoteResolvedDll(path); }
    else if (!FindModulePath(modName, path, base)) { std::cerr << "[ERROR] couldn't find " << modName << " on disk. Pass --dll <path>.\n"; return false; }
    sha = annot::Sha256File(WideToUtf8(path));
    if (sha.empty()) { std::cerr << "[ERROR] couldn't hash the binary\n"; return false; }
    return true;
}

inline std::string Esc(const std::string& s) { return JsonEsc(s); }

inline int Comment(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll, by = "user"; bool del = false, json = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--delete") del = true;
        else if (a == "--json") json = true;
        else if (a == "--by" && i + 1 < argc) by = argv[++i];
        else if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else pos.push_back(a);
    }
    if (pos.size() < 2 || (pos.size() < 3 && !del)) {
        std::cerr << "usage: reverseme comment <module> <addr> <text...> [--by WHO] [--json]\n       reverseme comment <module> <addr> --delete\n";
        return rmhelp::UsageHint("comment");
    }
    std::string modName, path, sha; uint64_t base = 0;
    if (!Resolve(pos[0], dll, modName, path, base, sha)) return 2;
    uint64_t va = 0;
    if (!ResolveAddrArg(modName, path, base, pos[1], va)) return 1;
    if (va < base || va - base > 0xFFFFFFFFull) { std::cerr << "[ERROR] comment: address outside the module\n"; return 1; }
    uint32_t rva = (uint32_t)(va - base);
    std::string text;
    if (!del) for (size_t i = 2; i < pos.size(); ++i) text += (i > 2 ? " " : "") + pos[i];
    auto cur = LoadUser(sha); auto it = cur.find(rva);
    std::string prev = it == cur.end() ? "" : it->second.text;
    std::string ts = annot::NowStamp();
    std::ostringstream js;
    js << "{\"rva\":\"0x" << std::hex << std::uppercase << rva << std::dec << "\",\"text\":\"" << Esc(text) << "\",\"by\":\"" << Esc(by) << "\",\"ts\":\"" << ts << "\"}";
    if (prev != text) {
        annot::EnsureDir(annot::StoreRoot() + "/comments");
        std::ofstream f(StorePath(sha), std::ios::app | std::ios::binary);
        std::string line = js.str() + "\n";
        f.write(line.data(), (std::streamsize)line.size());
        if (!f) { std::cerr << "[ERROR] cannot write " << StorePath(sha) << "\n"; return 2; }
    }
    if (json) printf("{\"module\":\"%s\",\"rva\":\"0x%X\",\"text\":\"%s\",\"previous\":\"%s\",\"changed\":%s}\n", Esc(modName).c_str(), rva, Esc(text).c_str(), Esc(prev).c_str(), prev != text ? "true" : "false");
    else if (prev == text) printf("// %s+0x%X: unchanged\n", modName.c_str(), rva);
    else if (text.empty()) printf("// %s+0x%X: comment deleted (was: %s)\n", modName.c_str(), rva, prev.c_str());
    else printf("// %s+0x%X: %s%s\n", modName.c_str(), rva, text.c_str(), prev.empty() ? "" : ("   (was: " + prev + ")").c_str());
    return 0;
}

inline int List(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll; bool json = false, onlyUser = false, onlyImp = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--user") onlyUser = true;
        else if (a == "--imported") onlyImp = true;
        else if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else pos.push_back(a);
    }
    if (pos.empty() || pos.size() > 2) { std::cerr << "usage: reverseme comments <module> [<fn>] [--user | --imported] [--json]\n"; return rmhelp::UsageHint("comments"); }
    std::string modName, path, sha; uint64_t base = 0;
    if (!Resolve(pos[0], dll, modName, path, base, sha)) return 2;
    uint32_t lo = 0, hi = 0xFFFFFFFFu;
    if (pos.size() == 2) {   // one function: its extent from the index
        uint32_t rva = 0;
        if (!ResolveFnArg(modName, path, base, pos[1], rva)) return 1;
        bincache::View v; std::string s2; uint64_t b2 = 0;
        if (!OpenIndexFor(modName, WideToUtf8(path), v, s2, b2)) return 2;
        lo = rva; hi = rva + 1;
        for (uint32_t i = 0; i < v.hdr->fnCount; ++i) if (v.fns[i].begin == rva) { hi = v.fns[i].end; break; }
    }
    std::vector<Cmt> all;
    if (!onlyImp) for (auto& kv : LoadUser(sha)) if (kv.first >= lo && kv.first < hi) all.push_back(kv.second);
    if (!onlyUser) {   // the same text at the same address from two importers (IDA via idalib and the native reader) once
        std::set<std::pair<uint32_t, std::string>> seen;
        for (auto& kv : LoadImported(sha)) if (kv.first >= lo && kv.first < hi && seen.insert({ kv.first, kv.second.text }).second) all.push_back(kv.second);
    }
    std::stable_sort(all.begin(), all.end(), [](const Cmt& a, const Cmt& b) { return a.rva < b.rva; });
    if (json) {
        std::ostringstream js; js << "{\"module\":\"" << Esc(modName) << "\",\"count\":" << all.size() << ",\"comments\":[";
        for (size_t i = 0; i < all.size(); ++i) { char b[16]; snprintf(b, sizeof b, "0x%X", all[i].rva);
            js << (i ? "," : "") << "{\"rva\":\"" << b << "\",\"text\":\"" << Esc(all[i].text) << "\",\"source\":\"" << Esc(all[i].source) << "\",\"kind\":\"" << Esc(all[i].kind) << "\"}"; }
        js << "]}\n"; std::cout << js.str(); return 0;
    }
    for (auto& c : all) {
        std::string t = c.text; for (char& ch : t) if (ch == '\n') ch = ' ';
        printf("  +0x%-8X %s   [%s%s]\n", c.rva, t.c_str(), c.source.c_str(), c.kind == "comment" ? "" : (", " + c.kind).c_str());
    }
    printf("// %zu comment(s)\n", all.size());
    return 0;
}

} // namespace cmtverb
