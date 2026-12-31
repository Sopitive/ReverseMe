#pragma once
// GoVerb.h -- `go`: Go binaries -- version, main module and every function name from the runtime's pclntab
// (src/golang/GoPcln.h), for PE and ELF; `--apply` stores the names of a PE build (docs/release/GO.md).
//
// Included INTO Cli.cpp after PoolVerb.h (uses FindModulePath, ResolveModuleName, annot::, rmnames::, JsonEsc).
//
//   reverseme go <file|module> [--funcs [--match TEXT]] [--json]
//   reverseme go <file|module> --types [--match TEXT] [--c] | --itabs [--match TEXT]      (src/golang/GoTypes.h)
//   reverseme go <file|module> --apply [--dry-run]
#include "golang/GoTypes.h"
#include "dc/GoAbi.h"

namespace goverb {

inline bool Weak(const rmnames::Entry& e) {   // names a Go symbol table may replace
    return e.guess || e.by.compare(0, 4, "sig:") == 0 || e.by.compare(0, 5, "pool:") == 0 || e.by == "autotag" || e.by == "go:pclntab";
}

inline int Types(const std::vector<uint8_t>& buf, const gopcln::Info& in, const std::string& path, const std::string& lm, bool types, bool itabs, bool asC, bool json) {
    gotypes::Reader r(buf, in); if (!r.ok) { std::cerr << "[ERROR] go: " << path << ": " << r.why << "\n"; return 2; }
    auto wanted = [&](const std::string& s) { if (lm.empty()) return true; std::string l = s; for (char& c : l) c = (char)tolower((unsigned char)c); return l.find(lm) != std::string::npos; };
    auto hex = [](uint64_t v) { char h[24]; snprintf(h, sizeof h, "0x%llX", (unsigned long long)v); return std::string(h); };
    std::unordered_map<uint64_t, std::string> fn; for (auto& f : in.funcs) fn[f.va] = f.name;
    std::vector<const gotypes::Type*> show; for (auto& [va, t] : r.all) if ((wanted(r.full(t)) || wanted(t.name)) && (t.named ? !t.pkg.empty() || t.kind == gotypes::Struct || !lm.empty() : (asC && !lm.empty()))) show.push_back(&t);
    std::sort(show.begin(), show.end(), [&](auto a, auto b) { std::string x = r.full(*a), y = r.full(*b); return x != y ? x < y : a->va < b->va; });
    std::ostringstream o; size_t nt = 0, ni = 0;
    if (types && asC) { o << "// " << path << ": Go types as C, for `reverseme types <module> import`\n" << gotypes::CHeader(r).text(show); std::cout << o.str(); return 0; }
    if (json) o << "{\"file\":\"" << JsonEsc(path) << "\",\"go\":\"" << JsonEsc(in.version) << "\"";
    std::unordered_map<uint64_t, std::vector<const gotypes::Type*>> pointers; for (auto& [va, p] : r.all) if (p.kind == gotypes::Pointer && !p.methods.empty()) pointers[p.elem].push_back(&p);
    if (types) {
        if (json) o << ",\"types\":[";
        for (auto t : show) {
            std::vector<std::pair<std::string, const gotypes::Method*>> ms; std::set<std::string> own; for (auto& m : t->methods) { ms.push_back({ "", &m }); own.insert(m.name); }
            for (auto p : pointers[t->va]) for (auto& m : p->methods) if (!own.count(m.name)) ms.push_back({ "*", &m });
            if (json) {
                o << (nt++ ? "," : "") << "{\"va\":\"" << hex(t->va) << "\",\"name\":\"" << JsonEsc(r.full(*t)) << "\",\"is\":\"" << JsonEsc(r.under(*t)) << "\",\"size\":" << t->size << ",\"fields\":[";
                for (size_t i = 0; i < t->fields.size(); ++i) { auto& f = t->fields[i]; o << (i ? "," : "") << "{\"offset\":" << f.offset << ",\"name\":\"" << JsonEsc(f.name) << "\",\"type\":\"" << JsonEsc(r.ref(f.type)) << "\",\"embedded\":" << (f.embedded ? "true" : "false") << ",\"tag\":\"" << JsonEsc(f.tag) << "\"}"; }
                o << "],\"methods\":["; bool first = true;
                for (auto& [star, m] : ms) { o << (first ? "" : ",") << "{\"name\":\"" << JsonEsc(m->name) << "\",\"pointer\":" << (star.empty() ? "false" : "true") << ",\"signature\":\"" << JsonEsc(m->type ? r.signature(m->type) : "") << "\",\"va\":\"" << hex(m->fn) << "\"}"; first = false; }
                o << "]}"; continue;
            }
            ++nt; o << "\n// " << hex(t->va) << ", " << t->size << " bytes\ntype " << r.full(*t) << " " << r.under(*t);
            if (t->kind == gotypes::Struct) {
                o << " {\n"; for (auto& f : t->fields) { char h[24]; snprintf(h, sizeof h, "%-8s", ("+" + hex(f.offset)).c_str()); o << "    /* " << h << " */ " << (f.embedded ? "" : f.name + " ") << r.ref(f.type) << (f.tag.empty() ? "" : " `" + f.tag + "`") << "\n"; } o << "}"; }
            if (t->kind == gotypes::Interface) { o << " {\n"; for (auto& m : t->methods) o << "    " << m.name << r.signature(m.type) << "\n"; o << "}\n"; continue; }
            o << "\n";
            for (auto& [star, m] : ms) o << "func (" << star << t->name << ") " << m->name << (m->type ? r.signature(m->type) : "(...)") << (m->fn ? "  // " + hex(m->fn) : "  // not linked in") << "\n";
        }
        if (json) o << "]";
    }
    if (itabs) {
        if (json) o << ",\"itabs\":[";
        for (auto& t : r.tables) {
            auto i = r.find(t.iface), c = r.find(t.type); if (!wanted(r.full(*i)) && !wanted(r.full(*c)) && !wanted(i->name) && !wanted(c->name)) continue;
            if (json) o << (ni++ ? "," : "") << "{\"va\":\"" << hex(t.va) << "\",\"interface\":\"" << JsonEsc(r.full(*i)) << "\",\"type\":\"" << JsonEsc(r.full(*c)) << "\",\"methods\":["; else { ++ni; o << "\n// " << hex(t.va) << "\n" << r.full(*c) << " as " << r.full(*i) << "\n"; }
            for (size_t k = 0; k < t.fns.size(); ++k) { auto f = fn.find(t.fns[k]); std::string n = f == fn.end() ? "?" : f->second;
                if (json) o << (k ? "," : "") << "{\"name\":\"" << JsonEsc(i->methods[k].name) << "\",\"va\":\"" << hex(t.fns[k]) << "\",\"function\":\"" << JsonEsc(n) << "\"}"; else o << "    " << i->methods[k].name << " = " << hex(t.fns[k]) << " " << n << "\n"; }
            if (json) o << "]}";
        }
        if (json) o << "]";
    }
    if (json) o << "}\n"; else { if (types) o << "\n// " << nt << " named type(s) of " << r.all.size() << "\n"; if (itabs) o << "// " << ni << " interface table(s)\n"; }
    std::cout << o.str(); return 0;
}

// What each function takes and returns in registers (dc/GoAbi.h): Windows programs for amd64, Go 1.17+.
inline int Abi(const std::string& path, const std::string& match, bool json) {
    std::string err; dc::Decompiler* d = dc::ForPath(path, err);
    if (!d || !d->go) { std::cerr << "[ERROR] go --abi: " << (d ? "not a Go 1.17+ program for 64-bit Windows" : err) << "\n"; return 2; }
    auto lower = [](std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }; const std::string lm = lower(match);
    auto list = [](const std::vector<dc::GoLoc>& v) { std::string s; for (auto& l : v) { static const char* n[9] = { "rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11" }; s += (s.empty() ? "" : " ") + (l.reg < 0 ? "stack+" + std::to_string(l.off) : l.reg >= 16 ? "xmm" + std::to_string(l.reg - 16) : std::string(n[l.reg])) + ":" + std::to_string((int)l.size); } return s; };
    std::ostringstream o; size_t n = 0; uint64_t base = d->image().base;
    for (uint32_t r : d->go->functions()) {
        std::string name = d->go->name(r); if (!lm.empty() && lower(name).find(lm) == std::string::npos) continue;
        const dc::GoSig& g = d->go->sig(r); char h[32]; snprintf(h, sizeof h, "0x%llX", (unsigned long long)(base + r));
        const char* kind = g.kind == dc::GoSig::Normal ? "" : g.kind == dc::GoSig::StackAbi ? "assembly" : "runtime helper";
        if (json) o << (n ? "," : "") << "{\"va\":\"" << h << "\",\"name\":\"" << JsonEsc(name) << "\",\"args\":\"" << list(g.params) << "\",\"results\":\"" << list(g.rets) << "\",\"noreturn\":" << (g.noReturn ? "true" : "false") << ",\"kind\":\"" << kind << "\"}";
        else o << h << "  " << name << "(" << list(g.params) << ")" << (g.rets.empty() ? "" : " -> " + list(g.rets)) << (g.noReturn ? "  never returns" : "") << (*kind ? std::string("  // ") + kind : "") << "\n";
        ++n;
    }
    if (json) std::cout << "{\"file\":\"" << JsonEsc(path) << "\",\"functions\":[" << o.str() << "]}\n"; else std::cout << o.str() << "// " << n << " function(s)\n";
    return 0;
}

inline int Run(int argc, char** argv) {
    std::string tok, match; bool funcs = false, lines = false, types = false, itabs = false, abi = false, asC = false, apply = false, dry = false, json = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--funcs") funcs = true;
        else if (a == "--lines") funcs = lines = true;
        else if (a == "--types") types = true;
        else if (a == "--itabs") itabs = true;
        else if (a == "--abi") abi = true;
        else if (a == "--c") types = asC = true;
        else if (a == "--match" && i + 1 < argc) match = argv[++i];
        else if (a == "--apply") apply = true;
        else if (a == "--dry-run" || a == "-n") dry = true;
        else if (a == "--json") json = true;
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] go: unknown option " << a << "\n"; return rmhelp::UsageHint("go"); }
        else if (tok.empty()) tok = a;
        else { std::cerr << "[ERROR] go: one file at a time\n"; return rmhelp::UsageHint("go"); }
    }
    if (tok.empty()) { std::cerr << "usage: reverseme go <file|module> [--funcs [--lines] | --types [--c] | --itabs | --abi] [--match TEXT] [--json] | --apply [--dry-run]\n"; return rmhelp::UsageHint("go"); }
    std::string path = tok, modName; std::error_code ec;
    if (!std::filesystem::is_regular_file(std::filesystem::path(tok), ec)) {
        uint64_t b = 0; std::string p; modName = ResolveModuleName(TrimCopy(tok));
        if (!FindModulePath(modName, p, b)) { std::cerr << "[ERROR] go: no file or module " << tok << "\n"; return 2; }
        path = WideToUtf8(p);
    } else modName = std::filesystem::path(tok).filename().string();
    if (abi) return Abi(path, match, json);
    std::vector<uint8_t> buf;
    { std::ifstream f(path, std::ios::binary); if (!f) { std::cerr << "[ERROR] go: cannot read " << path << "\n"; return 2; }
      buf.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()); }
    gopcln::Info in = gopcln::Read(buf);
    if (!in.found) {
        std::cerr << "[ERROR] go: no Go symbol table (pclntab) in " << path << " -- not a Go binary, or packed\n";
        return 2;
    }
    auto lower = [](std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; };
    std::string lm = lower(match);
    size_t mainFns = 0; for (auto& f : in.funcs) if (f.name.compare(0, 5, "main.") == 0) ++mainFns;

    const char* const format = in.pe ? "PE" : in.macho ? "Mach-O" : "ELF";
    if ((types || itabs) && !apply) return Types(buf, in, path, lm, types, itabs, asC, json);
    std::unordered_map<uint64_t, gotypes::Source> src; if (lines) src = gotypes::Sources(buf, in);

    if (json && !apply) {
        std::ostringstream js;
        js << "{\"file\":\"" << JsonEsc(path) << "\",\"format\":\"" << (in.pe ? "pe" : in.macho ? "macho" : "elf") << "\",\"go\":\"" << JsonEsc(in.version) << "\",\"pclntab\":\"" << in.goRange
           << "\",\"main\":\"" << JsonEsc(in.mainPath) << "\",\"functions\":" << in.funcs.size() << ",\"main_functions\":" << mainFns;
        if (funcs) {
            js << ",\"funcs\":["; bool first = true;
            for (auto& f : in.funcs) { if (!lm.empty() && lower(f.name).find(lm) == std::string::npos) continue;
                char a[24]; snprintf(a, sizeof a, "0x%llX", (unsigned long long)f.va);
                js << (first ? "" : ",") << "{\"va\":\"" << a << "\",\"name\":\"" << JsonEsc(f.name) << "\""; auto l = src.find(f.va);
                if (l != src.end()) js << ",\"file\":\"" << JsonEsc(l->second.file) << "\",\"first\":" << l->second.first << ",\"last\":" << l->second.last;
                js << "}"; first = false; }
            js << "]";
        }
        js << "}\n"; std::cout << js.str(); return 0;
    }
    if (!apply) {
        if (funcs) {
            size_t n = 0;
            for (auto& f : in.funcs) { if (!lm.empty() && lower(f.name).find(lm) == std::string::npos) continue; auto l = src.find(f.va); ++n;
                if (l == src.end()) printf("0x%-14llX %s\n", (unsigned long long)f.va, f.name.c_str()); else printf("0x%-14llX %s  // %s:%d-%d\n", (unsigned long long)f.va, f.name.c_str(), l->second.file.c_str(), l->second.first, l->second.last); }
            printf("// %zu function(s)\n", n); return 0;
        }
        printf("// %s\n", path.c_str());
        printf("// Go %s (pclntab layout %s), %s, pointer size %u\n", in.version.empty() ? "version unknown" : in.version.c_str(), in.goRange.c_str(), format, in.ptrSize);
        if (!in.mainPath.empty()) printf("main module: %s\n", in.mainPath.c_str());
        printf("functions: %zu named by the runtime's symbol table (%zu in package main)\n", in.funcs.size(), mainFns);
        std::map<std::string, size_t> pk;
        for (auto& f : in.funcs) {   // package = text before the first '.' after the last '/'
            size_t sl = f.name.rfind('/', f.name.find('(') == std::string::npos ? std::string::npos : f.name.find('('));
            size_t d = f.name.find('.', sl == std::string::npos ? 0 : sl);
            ++pk[d == std::string::npos ? f.name : f.name.substr(0, d)];
        }
        std::vector<std::pair<size_t, std::string>> top; for (auto& kv : pk) top.push_back({ kv.second, kv.first });
        std::sort(top.rbegin(), top.rend());
        printf("packages: %zu; largest:", pk.size()); for (size_t i = 0; i < top.size() && i < 8; ++i) printf("%s %s (%zu)", i ? "," : "", top[i].second.c_str(), top[i].first); printf("\n");
        gotypes::Reader ty(buf, in);
        if (ty.ok) { size_t named = 0, st = 0; for (auto& [va, t] : ty.all) { named += t.named; st += t.kind == gotypes::Struct; } printf("types: %zu (%zu named, %zu structs), %zu interface tables: --types, --itabs\n", ty.all.size(), named, st, ty.tables.size()); }
        else printf("types: %s\n", ty.why.c_str());
        printf("\n// `go %s --funcs [--match TEXT]` lists them, `--lines` with source file and lines%s\n", tok.c_str(), in.pe ? "; `--apply` stores them for the other verbs (func, callers, sql...)" : "");
        return 0;
    }
    if (!in.pe) { std::cerr << "[ERROR] go --apply: the names store keys PE builds; " << path << " is " << format << " (use --funcs)\n"; return 2; }
    std::string sha = annot::Sha256File(path);
    if (sha.empty()) { std::cerr << "[ERROR] go: couldn't hash " << path << "\n"; return 2; }
    const rmnames::Provider& P = rmnames::For(modName, path, in.imageBase);
    std::vector<annot::Record> writes; size_t same = 0, kept = 0, outside = 0;
    for (auto& f : in.funcs) {
        if (f.va < in.imageBase || f.va - in.imageBase > 0xFFFFFFFFull || !gopcln::Mapped(buf, f.va)) { ++outside; continue; }
        uint32_t rva = (uint32_t)(f.va - in.imageBase);
        auto e = P.find(rva);
        if (e && e->name == f.name) { ++same; continue; }
        if (e && !Weak(*e)) { ++kept; continue; }
        annot::Record r; r.rva = rva; r.name = f.name; r.by = "go:pclntab"; r.confidence = "high"; r.module = modName; r.ts = annot::NowStamp();
        r.evidence = "Go runtime symbol table (pclntab " + in.goRange + (in.version.empty() ? "" : ", " + in.version) + ")";
        writes.push_back(std::move(r));
    }
    printf("// go %s --apply: %zu function name(s): %zu to write, %zu already there, %zu kept (named by you or an import), %zu outside the image\n",
           modName.c_str(), in.funcs.size(), writes.size(), same, kept, outside);
    if (dry) { printf("// --dry-run: nothing written (%s)\n", annot::PathForBuild(sha).c_str()); return 0; }
    for (auto& r : writes) { std::string err; if (!annot::Append(sha, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; } }
    rmnames::Invalidate();
    printf("// wrote %zu record(s) to %s\n", writes.size(), annot::PathForBuild(sha).c_str());
    return 0;
}

} // namespace goverb
