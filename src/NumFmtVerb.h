#pragma once
// NumFmtVerb.h -- `numfmt` / `numfmts`: how a number is shown at one instruction (IDA's H / _ / R / B, Ghidra's
// Convert): hex, decimal, signed, character or binary. The GUI applies them to the operand of that instruction and
// to the same value on the C lines the instruction maps to.
//
// Included INTO Cli.cpp after CommentsVerb.h (uses cmtverb::Resolve, ResolveAddrArg, annot::, JsonEsc).
//
//   reverseme numfmt <module> <addr> <value> hex|dec|signed|char|bin|default [--json]
//   reverseme numfmts <module> [--json]
//
// STORE. <annotations dir>/numfmt/<sha16>.jsonl: {"rva","value","fmt"} per line, last write wins per (rva, value),
// "default" deletes. A value is kept as written in the 64-bit two's complement (-1 = 0xFFFFFFFFFFFFFFFF); readers
// match it to a 32-bit spelling too (0xFFFFFFFF), see gui/src/model/numfmt.rs.

namespace numfmtverb {

inline std::string StorePath(const std::string& sha) { return annot::StoreRoot() + "/numfmt/" + sha.substr(0, 16) + ".jsonl"; }

inline bool ParseValue(const std::string& s, uint64_t& v) {
    if (s.empty()) return false;
    char* e = nullptr;
    if (s.size() == 3 && s[0] == '\'' && s[2] == '\'') { v = (uint8_t)s[1]; return true; }
    if (s[0] == '-') { long long x = strtoll(s.c_str(), &e, 0); v = (uint64_t)x; }
    else v = strtoull(s.c_str(), &e, 0);
    return e && !*e;
}

inline std::map<std::pair<uint32_t, uint64_t>, std::string> Load(const std::string& sha) {
    std::map<std::pair<uint32_t, uint64_t>, std::string> out;
    std::ifstream f(StorePath(sha)); std::string line;
    while (std::getline(f, line)) {
        rmjson::Value v; std::string err;
        if (line.empty() || !rmjson::Parse(line, v, err)) continue;
        auto k = std::make_pair((uint32_t)strtoul(v["rva"].str().c_str(), nullptr, 16), (uint64_t)strtoull(v["value"].str().c_str(), nullptr, 16));
        std::string fmt = v["fmt"].str();
        if (fmt == "default" || fmt.empty()) out.erase(k); else out[k] = fmt;
    }
    return out;
}

inline int Set(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll; bool json = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") json = true; else if (a == "--dll" && i + 1 < argc) dll = argv[++i]; else pos.push_back(a); }
    static const std::set<std::string> fmts = { "hex", "dec", "signed", "char", "bin", "default" };
    if (pos.size() != 4 || !fmts.count(pos[3])) {
        std::cerr << "usage: reverseme numfmt <module> <addr> <value> hex|dec|signed|char|bin|default [--json]\n";
        return rmhelp::UsageHint("numfmt");
    }
    std::string modName, path, sha; uint64_t base = 0;
    if (!cmtverb::Resolve(pos[0], dll, modName, path, base, sha)) return 2;
    uint64_t va = 0, value = 0;
    if (!ResolveAddrArg(modName, path, base, pos[1], va)) return 1;
    if (!ParseValue(pos[2], value)) { std::cerr << "[ERROR] numfmt: bad value " << pos[2] << " (0x hex, decimal, negative, or 'c')\n"; return 1; }
    uint32_t rva = (uint32_t)(va - base);
    auto cur = Load(sha); auto it = cur.find({ rva, value });
    std::string prev = it == cur.end() ? "default" : it->second;
    if (prev != pos[3]) {
        annot::EnsureDir(annot::StoreRoot() + "/numfmt");
        char b[160]; snprintf(b, sizeof b, "{\"rva\":\"0x%X\",\"value\":\"0x%llX\",\"fmt\":\"%s\",\"ts\":\"%s\"}\n", rva, (unsigned long long)value, pos[3].c_str(), annot::NowStamp().c_str());
        std::ofstream f(StorePath(sha), std::ios::app | std::ios::binary); f << b;
        if (!f) { std::cerr << "[ERROR] cannot write " << StorePath(sha) << "\n"; return 2; }
    }
    if (json) printf("{\"module\":\"%s\",\"rva\":\"0x%X\",\"value\":\"0x%llX\",\"fmt\":\"%s\",\"previous\":\"%s\"}\n", JsonEsc(modName).c_str(), rva, (unsigned long long)value, pos[3].c_str(), prev.c_str());
    else printf("// %s+0x%X: 0x%llX shown as %s (was %s)\n", modName.c_str(), rva, (unsigned long long)value, pos[3].c_str(), prev.c_str());
    return 0;
}

inline int List(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll; bool json = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") json = true; else if (a == "--dll" && i + 1 < argc) dll = argv[++i]; else pos.push_back(a); }
    if (pos.size() != 1) { std::cerr << "usage: reverseme numfmts <module> [--json]\n"; return rmhelp::UsageHint("numfmts"); }
    std::string modName, path, sha; uint64_t base = 0;
    if (!cmtverb::Resolve(pos[0], dll, modName, path, base, sha)) return 2;
    auto all = Load(sha);
    if (json) {
        printf("{\"module\":\"%s\",\"count\":%zu,\"formats\":[", JsonEsc(modName).c_str(), all.size()); bool first = true;
        for (auto& [k, f] : all) { printf("%s{\"rva\":\"0x%X\",\"value\":\"0x%llX\",\"fmt\":\"%s\"}", first ? "" : ",", k.first, (unsigned long long)k.second, f.c_str()); first = false; }
        printf("]}\n"); return 0;
    }
    for (auto& [k, f] : all) printf("  +0x%-8X 0x%-18llX %s\n", k.first, (unsigned long long)k.second, f.c_str());
    printf("// %zu number format(s)\n", all.size());
    return 0;
}

} // namespace numfmtverb
