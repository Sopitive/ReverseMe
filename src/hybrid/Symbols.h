#pragma once
// hybrid/Symbols.h -- names -> original addresses: the module's function list, the emit tree's syms.tsv,
// and the handful of compiler libcalls (memcpy/memset/__chkstk). Port of tools/hybrid/rmh/symbols.py.
#include "Toolchain.h"   // ReadFileText
#include <cstdint>
#include <cstdlib>
#include <map>
#include <regex>
#include <string>
#include <vector>

namespace hybrid {

struct FuncRow { uint32_t rva; uint32_t size; std::string name; };

// [(rva, size, name)] from `reverseme funcs <module> --all` output text.
inline std::vector<FuncRow> ReadFuncsText(const std::string& text, uint64_t base) {
    std::vector<FuncRow> out;
    static const std::regex LINE(R"(^\s*0x([0-9A-Fa-f]+)\s+(\S+)\s+\S+\+0x[0-9A-Fa-f]+\s+(\d+) b)");
    size_t p = 0;
    while (p <= text.size()) {
        size_t nl = text.find('\n', p);
        std::string ln = text.substr(p, nl == std::string::npos ? std::string::npos : nl - p);
        std::smatch m;
        if (std::regex_search(ln, m, LINE)) {
            uint64_t va = strtoull(m[1].str().c_str(), nullptr, 16);
            std::string name = m[2].str(); while (!name.empty() && name.back() == '?') name.pop_back();
            out.push_back({ (uint32_t)(va - base), (uint32_t)strtoul(m[3].str().c_str(), nullptr, 10), name });
        }
        if (nl == std::string::npos) break; p = nl + 1;
    }
    std::sort(out.begin(), out.end(), [](const FuncRow& a, const FuncRow& b) { return a.rva < b.rva || (a.rva == b.rva && a.name < b.name); });
    return out;
}

// same, reading the output from a file.
inline std::vector<FuncRow> ReadFuncs(const std::string& path, uint64_t base) {
    std::string text; if (!ReadFileText(path, text)) return {};
    return ReadFuncsText(text, base);
}

class Syms {
public:
    std::map<std::string, uint32_t> map;    // name -> rva (syms.tsv + the module's own function names)
    std::map<std::string, std::string> kind;
    std::map<std::string, uint32_t> libcalls;
    uint64_t base_hint = 0x180000000ull;    // for a bare sub_<VA> name (x64 default DLL base)

    explicit Syms(const std::vector<FuncRow>& funcs) {
        std::map<std::string, uint32_t> names;
        // libcalls prefer the FIRST occurrence (python setdefault); syms.map keeps the LAST (python
        // `{n: r for r,s,n in funcs}` over a list sorted by rva), so overwrite here.
        for (auto& f : funcs) { if (!names.count(f.name)) names[f.name] = f.rva; map[f.name] = f.rva; }
        static const std::vector<std::pair<std::string, std::vector<std::string>>> LIB = {
            {"memcpy", {"memcpy"}}, {"memset", {"memset"}}, {"memmove", {"memmove"}},
            {"__chkstk", {"__chkstk", "_alloca_probe", "__alloca_probe"}} };
        for (auto& [sym, cands] : LIB)
            for (auto& c : cands) { auto it = names.find(c); if (it != names.end()) { libcalls[sym] = it->second; break; } }
    }

    void load_tsv(const std::string& path) {
        std::string text; if (!ReadFileText(path, text)) return;
        size_t p = 0;
        while (p <= text.size()) {
            size_t nl = text.find('\n', p);
            std::string ln = text.substr(p, nl == std::string::npos ? std::string::npos : nl - p);
            if (!ln.empty() && ln[0] != '#') {
                size_t t1 = ln.find('\t'); size_t t2 = t1 == std::string::npos ? std::string::npos : ln.find('\t', t1 + 1);
                if (t1 != std::string::npos && t2 != std::string::npos) {
                    std::string n = ln.substr(0, t1), r = ln.substr(t1 + 1, t2 - t1 - 1), k = ln.substr(t2 + 1);
                    while (!k.empty() && (k.back() == '\r' || k.back() == '\n')) k.pop_back();
                    map[n] = (uint32_t)strtoull(r.c_str(), nullptr, 16); kind[n] = k;
                }
            }
            if (nl == std::string::npos) break; p = nl + 1;
        }
    }

    // rva of a name, or -1 (python None).
    long lookup(const std::string& name) const {
        if (name == "__ImageBase") return 0;
        auto it = map.find(name); if (it != map.end()) return (long)it->second;
        auto lit = libcalls.find(name); if (lit != libcalls.end()) return (long)lit->second;
        static const std::regex SUB(R"(sub_[0-9A-Fa-f]{9,})");
        if (name.rfind("sub_", 0) == 0 && std::regex_match(name, SUB))
            return (long)(strtoull(name.c_str() + 4, nullptr, 16) - base_hint);
        return -1;
    }
};

}  // namespace hybrid
