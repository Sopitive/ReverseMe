#pragma once
// Il2cppVerb.h -- `il2cpp`: Unity games whose C# was compiled to native code (src/il2cpp/, docs/release/IL2CPP.md).
//
// Included INTO Cli.cpp after RustVerb.h (uses FindModulePath, ResolveModuleName, JsonEsc, RunImport).
//
//   reverseme il2cpp <GameAssembly.dll|module> [global-metadata.dat] [--funcs | --types [--c] | --strings | --globals] [--match TEXT] [--json]
//   reverseme il2cpp <GameAssembly.dll|module> [global-metadata.dat] --apply [--dry-run]
#include "il2cpp/Il2cpp.h"

namespace il2cppverb {

inline std::string Hex(uint64_t v) { char h[24]; snprintf(h, sizeof h, "0x%llX", (unsigned long long)v); return h; }
inline std::string Low(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }

inline void Funcs(const il2cpp::Program& p, const std::string& lm, bool json, std::ostream& o) {
    struct Row { uint64_t va; std::string name, decl; }; std::vector<Row> rows;
    for (size_t i = 0; i < p.methods.size(); ++i) if (p.methods[i].va) rows.push_back({ p.methods[i].va, p.methodName((int32_t)i), p.declaration((int32_t)i) });
    for (auto& x : p.instances) rows.push_back({ x.va, p.methodName(x.method, x.cls, x.args), "" });
    std::stable_sort(rows.begin(), rows.end(), [](auto& a, auto& b) { return a.va < b.va; }); size_t n = 0;
    for (auto& r : rows) { if (!lm.empty() && Low(r.name).find(lm) == std::string::npos) continue;
        if (json) o << (n ? "," : "") << "{\"va\":\"" << Hex(r.va) << "\",\"name\":\"" << JsonEsc(r.name) << "\"" << (r.decl.empty() ? "" : ",\"declaration\":\"" + JsonEsc(r.decl) + "\"") << "}"; else { std::string h = Hex(r.va); h.resize(std::max<size_t>(h.size(), 14), ' '); o << h << " " << r.name << (r.decl.empty() ? "" : "  // " + r.decl) << "\n"; } ++n; }
    if (!json) o << "// " << n << " function(s)\n";
}

// a class as C#, with addresses and offsets
inline void Class(const il2cpp::Program& p, int32_t c, bool json, std::ostream& o) {
    auto& k = p.classes[c]; std::string is = k.isEnum() ? "enum" : k.isInterface() ? "interface" : k.isValue() ? "struct" : (k.flags & 0x180) == 0x180 ? "static class" : k.flags & 0x80 ? "abstract class" : k.flags & 0x100 ? "sealed class" : "class";
    std::string base = k.isEnum() || k.isValue() || k.parent < 0 ? "" : p.typeName(k.parent, true); if (base == "object") base.clear(); const uint32_t H = p.header();
    if (json) o << "{\"name\":\"" << JsonEsc(p.className(c)) << "\",\"is\":\"" << is << "\",\"base\":\"" << JsonEsc(base) << "\",\"assembly\":\"" << JsonEsc(k.image < 0 ? "" : p.modules[k.image].name) << "\",\"size\":" << (k.isValue() && k.size >= H ? k.size - H : k.size) << ",\"fields\":[";
    else o << "\n// " << (k.image < 0 ? "" : p.modules[k.image].name) << (k.size ? ", " + Hex(k.isValue() && k.size >= H ? k.size - H : k.size) + " bytes" : "") << "\n" << is << " " << p.className(c) << (base.empty() ? "" : " : " + base) << " {\n";
    bool first = true;
    for (int i = 0; i < k.nfields; ++i) { auto& f = p.fields[k.fields + i]; il2cpp::Type t; if (!p.type(f.type, t)) continue; const bool lit = t.attrs & 0x40, st = t.attrs & 0x10; std::string v = lit ? p.constant(f) : ""; if (k.isEnum() && !lit) continue;
        int64_t off = lit || f.offset < 0 || (k.generic >= 0 && !st) ? -1 : k.isValue() && !st ? (int64_t)f.offset - H : f.offset;
        if (json) { o << (first ? "" : ",") << "{\"name\":\"" << JsonEsc(f.name) << "\",\"type\":\"" << JsonEsc(p.typeName(t)) << "\",\"static\":" << (st ? "true" : "false"); if (off >= 0) o << ",\"offset\":" << off; if (lit) o << ",\"value\":\"" << JsonEsc(v) << "\""; o << "}"; first = false; continue; }
        if (k.isEnum()) { o << "    " << f.name << " = " << v << ",\n"; continue; }
        std::string at = off < 0 ? "" : "+" + Hex((uint64_t)off); at.resize(std::max<size_t>(at.size(), 7), ' '); o << "    /* " << at << " */ " << (lit ? "const " : st ? "static " : "") << p.typeName(t) << " " << f.name << (lit ? " = " + v : "") << ";\n"; }
    if (json) o << "],\"methods\":["; first = true;
    for (int i = 0; i < k.nmethods; ++i) { int32_t m = k.methods + i; uint64_t va = p.methods[m].va;
        if (json) { o << (first ? "" : ",") << "{\"name\":\"" << JsonEsc(p.methods[m].name) << "\",\"declaration\":\"" << JsonEsc(p.declaration(m)) << "\"" << (va ? ",\"va\":\"" + Hex(va) + "\"" : "") << "}"; first = false; } else o << "    " << p.declaration(m) << ";" << (va ? "  // " + Hex(va) : "") << "\n"; }
    o << (json ? "]}" : "}\n");
}

inline int Run(int argc, char** argv) {
    std::string tok, meta, match; bool funcs = false, types = false, asC = false, strings = false, globals = false, apply = false, dry = false, force = false, json = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--funcs") funcs = true; else if (a == "--types") types = true; else if (a == "--c") types = asC = true; else if (a == "--strings") strings = true; else if (a == "--globals") globals = true;
        else if (a == "--match" && i + 1 < argc) match = argv[++i]; else if (a == "--apply") apply = true; else if (a == "--dry-run" || a == "-n") dry = true; else if (a == "--force") force = true; else if (a == "--json") json = true;
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] il2cpp: unknown option " << a << "\n"; return rmhelp::UsageHint("il2cpp"); }
        else if (tok.empty()) tok = a; else if (meta.empty()) meta = a; else { std::cerr << "[ERROR] il2cpp: one program and its global-metadata.dat\n"; return rmhelp::UsageHint("il2cpp"); } }
    if (tok.empty()) { std::cerr << "usage: reverseme il2cpp <GameAssembly.dll> [global-metadata.dat] [--funcs | --types [--c] | --strings | --globals] [--match TEXT] [--json] | --apply [--dry-run]\n"; return rmhelp::UsageHint("il2cpp"); }
    std::string path = tok; std::error_code ec;
    if (!std::filesystem::is_regular_file(std::filesystem::path(tok), ec)) { uint64_t b = 0; std::string q; if (!FindModulePath(ResolveModuleName(TrimCopy(tok)), q, b)) { std::cerr << "[ERROR] il2cpp: no file or module " << tok << "\n"; return 2; } path = WideToUtf8(q); }
    if (apply) {                                                          // names, prototypes, layouts and globals go the way of any import
        std::vector<std::string> a = { argv[0], "import", "--dll", path, "--from", "il2cpp" }; if (!meta.empty()) a.push_back(meta); if (dry) a.push_back("--dry-run"); if (force) a.push_back("--force"); if (json) a.push_back("--json");
        std::vector<char*> v; for (auto& s : a) v.push_back(s.data()); return importverb::Run((int)v.size(), v.data()); }
    il2cpp::Program p; std::string err; if (!p.load(path, meta, err)) { std::cerr << "[ERROR] il2cpp: " << err << "\n"; return 2; }
    const std::string lm = Low(match); std::ostringstream o;
    if (types && asC) { std::vector<int32_t> w; for (size_t i = 0; i < p.classes.size(); ++i) if (lm.empty() || Low(p.className((int32_t)i)).find(lm) != std::string::npos) w.push_back((int32_t)i);
        std::cout << "// " << path << ": C# classes as C, for `reverseme types <module> import`\n#include <stdint.h>\n" << il2cpp::CHeader(p, w); return 0; }
    if (json) o << "{\"file\":\"" << JsonEsc(path) << "\",\"metadata\":\"" << JsonEsc(p.metadataPath) << "\",\"format\":" << p.version << ",\"unity\":\"" << JsonEsc(p.unity) << "\",\"classes\":" << p.classes.size() << ",\"methods\":" << p.methods.size() << ",\"texts\":" << p.texts.size();
    if (funcs) { if (json) o << ",\"funcs\":["; Funcs(p, lm, json, o); if (json) o << "]"; }
    if (types) { if (json) o << ",\"types\":["; size_t n = 0; for (size_t i = 0; i < p.classes.size(); ++i) { if (!lm.empty() && Low(p.className((int32_t)i)).find(lm) == std::string::npos) continue; if (json && n) o << ","; ++n; Class(p, (int32_t)i, json, o); } if (json) o << "]"; else o << "\n// " << n << " type(s)\n"; }
    if (strings) { std::vector<uint64_t> at(p.texts.size()); for (auto& s : p.slots) if (s.kind == il2cpp::SlotText && !at[s.index]) at[s.index] = s.va; if (json) o << ",\"strings\":["; size_t n = 0;
        for (size_t i = 0; i < p.texts.size(); ++i) { if (!lm.empty() && Low(p.texts[i]).find(lm) == std::string::npos) continue; if (json) o << (n ? "," : "") << "{\"text\":\"" << JsonEsc(p.texts[i]) << "\"" << (at[i] ? ",\"va\":\"" + Hex(at[i]) + "\"" : "") << "}"; else { std::string h = at[i] ? Hex(at[i]) : ""; h.resize(std::max<size_t>(h.size(), 14), ' '); o << h << " " << il2cpp::Quote(p.texts[i]) << "\n"; } ++n; }
        if (json) o << "]"; else o << "// " << n << " text(s)\n"; }
    if (globals) { if (json) o << ",\"globals\":["; size_t n = 0; for (auto& s : p.slots) { std::string nm = p.slotName(s), tx = p.slotText(s); if (!lm.empty() && Low(nm).find(lm) == std::string::npos && Low(tx).find(lm) == std::string::npos) continue; if (json) o << (n ? "," : "") << "{\"va\":\"" << Hex(s.va) << "\",\"name\":\"" << JsonEsc(nm) << "\",\"holds\":\"" << JsonEsc(tx) << "\"}"; else o << Hex(s.va) << "   " << nm << "  // " << tx << "\n"; ++n; }
        if (json) o << "]"; else o << "// " << n << " global(s)\n"; }
    if (json) { std::cout << o.str() << "}\n"; return 0; }
    if (funcs || types || strings || globals) { std::cout << o.str(); return 0; }
    size_t code = 0; std::set<uint64_t> bodies; for (auto& m : p.methods) if (m.va) { ++code; bodies.insert(m.va); } for (auto& x : p.instances) bodies.insert(x.va); std::vector<std::pair<int, std::string>> big; for (auto& m : p.modules) big.push_back({ m.classes, m.name }); std::sort(big.rbegin(), big.rend());
    printf("// %s\n// Unity IL2CPP, metadata format %d (Unity %s): %s\n", path.c_str(), p.version, p.unity.c_str(), p.metadataPath.c_str());
    printf("classes: %zu in %zu assemblies; largest:", p.classes.size(), p.modules.size()); for (size_t i = 0; i < big.size() && i < 6; ++i) printf("%s %s (%d)", i ? "," : "", big[i].second.c_str(), big[i].first);
    printf("\nmethods: %zu, %zu with code of their own; %zu functions named in all, generic ones for given types included\nfields: %zu   texts: %zu   globals that hold a class, method or text: %zu\n", p.methods.size(), code, bodies.size(), p.fields.size(), p.texts.size(), p.slots.size());
    printf("\n// `il2cpp %s --funcs`, `--types`, `--strings` list them (`--match TEXT` narrows); `--apply` puts names, types and prototypes into every other view\n", tok.c_str()); return 0;
}

} // namespace il2cppverb
