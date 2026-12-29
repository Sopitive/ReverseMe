// hermes/HbcCmdModules.cpp -- `hermes <bundle> modules [--match RE] [<id>]`: the Metro module graph.
#include "hermes/HbcRunInt.h"
#include <algorithm>
namespace hbc {

std::string ModuleHint(const Bundle& b, const Index& ix, int mi) { return mi < 0 ? "" : ix.mods[mi].hint; (void)b; }


int CmdModules(Session& s) {
    const Bundle& b = s.b; const Index& ix = s.Ix(); std::regex re; std::string err, pat = s.a.Opt("--match");
    if (!pat.empty() && !CompileRe(pat, re, err)) { std::cerr << "[ERROR] hermes: " << err << "\n"; return 2; }
    std::map<uint32_t, std::vector<uint32_t>> users;                    // module id -> modules that depend on it
    for (auto& m : ix.mods) for (uint32_t d : m.deps) users[d].push_back(m.id);
    long modWant = -1; if (!s.a.pos.empty()) modWant = atol(s.a.pos[0].c_str());
    wa::W w; if (s.json) w.arr(); long shown = 0;
    for (size_t mi = 0; mi < ix.mods.size(); ++mi) {
        const Module& m = ix.mods[mi]; if (modWant >= 0 && (long)m.id != modWant) continue;
        if (!pat.empty() && !std::regex_search(m.hint + " " + b.FuncName(m.fn), re)) continue;
        if (s.limit && shown >= s.limit) break;
        ++shown;
        uint32_t nf = ix.modFuncCount[mi]; const Func& f = b.funcs[m.fn]; auto& us = users[m.id];
        if (s.json) {
            w.obj().kv("id", m.id).kv("function", m.fn).kv("name", b.Str(f.nameId)).kv("size", f.size).kv("functions", nf).kv("hint", m.hint);
            w.key("dependencies").arr(); for (uint32_t d : m.deps) w.val(d); w.end(); w.key("dependents").arr(); for (uint32_t d : us) w.val(d); w.end();
            w.kv("dependencies_complete", m.depsComplete).end(); continue;
        }
        if (modWant < 0) { printf("#%-5u fn%-6u %6u B  %4u funcs  deps %-3zu used-by %-3zu %s\n", m.id, m.fn, f.size, nf, m.deps.size(), us.size(), m.hint.c_str()); continue; }
        printf("module #%u  factory fn%u (%u B), %u functions, defined in fn%u at +%u\n", m.id, m.fn, f.size, nf, m.defFn, m.defOff);
        printf("  dependencies (dependencyMap order):"); size_t k = 0; for (uint32_t d : m.deps) printf(" [%zu]=#%u", k++, d); printf("\n  used by:"); for (uint32_t d : us) printf(" #%u", d); printf("\n");
        if (!m.hint.empty()) printf("  hint: %s\n", m.hint.c_str());
    }
    if (s.json) { w.end(); printf("%s\n", w.s.c_str()); } else if (modWant >= 0 && !shown) printf("no module with id %ld\n", modWant);
    return 0;
}

} // namespace hbc
