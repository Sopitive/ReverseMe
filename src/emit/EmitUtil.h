#pragma once
// EmitUtil.h — small shared helpers for the decompile-all / emit pipeline (EmitAll.h).
#include "EmitAll.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace emitall {

// MSVC decorates a C-linkage __vectorcall symbol as identifier@@argumentBytes.
inline std::string CoffSourceName(const std::string& symbol) {
    // `<name>__rm`: a definition whose signature is not the declared one, compiled under its own name and linked as <name>
    // (tools/edit_model/autovar.py isolate)
    if (symbol.size() > 4 && symbol.compare(symbol.size() - 4, 4, "__rm") == 0) return symbol.substr(0, symbol.size() - 4);
    size_t suffix = symbol.find("@@");
    if (suffix == std::string::npos || suffix == 0 || suffix + 2 == symbol.size() ||
        symbol.find_first_not_of("0123456789", suffix + 2) != std::string::npos ||
        symbol.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != suffix)
        return symbol;
    return symbol.substr(0, suffix);
}

struct Options {
    std::string out;
    int jobs = 0;
    int sample = 0;                  // keep every K-th function
    uint32_t lo = 0, hi = 0xFFFFFFFFu; // --range (rva or VA)
    std::string list;                // --list file of rvas/VAs
    std::string excludeList;         // --exclude-list file of rvas/VAs: never selected (`--residual` writes the library functions here)
    bool resume = false, warm = true;
    double timeout = 120;
    // emit
    bool compile = false, fix = false;
    int fixRounds = 6;
    std::string clang = "clang";
    std::string only;                // --only <rva,rva,...> (compile a few functions; debugging)
    std::string seedGroups;          // --seed-groups <tsv>: rva<TAB>group<TAB>evidence (tools/emit/port_groups.py)
    bool msvc = false;               // --target msvc: MSVC prelude and text (EmitMsvc.cpp); default clang
    uint64_t tlsIndex = 0;           // --tls-index-global <rva|va>: the global holding the thread index (--target msvc)
    bool link = false;               // --link: C text fixes for miscompiles that crash a linked DLL (EmitModel.cpp, LinkFixText)
    bool shareInlined = true;        // pasted-in copies of a helper become calls of one definition (EmitInlined.h); --no-share-inlined: only labelled
    std::string flagsMap;            // --flags-map <csv>: start,end,flags per address region (manifest `opt`, Makefile)
    // --bytes*: functions kept as original machine code (EmitBytes.h)
    std::vector<std::string> bytesList, bytesEquiv, bytesLedger;
    std::string bytesClass, bytesEh = "none";
    bool bytesAll = false, bytesOn = false;
    std::string bytesPrimitives;     // --bytes-primitives FILE: more library primitives (rva / VA / name per line)
    bool noBytesPrimitives = false;  // --no-bytes-primitives
};

inline std::vector<std::string> SplitTab(const std::string& l, char sep = '\t') {
    std::vector<std::string> f; size_t a = 0, e;
    while ((e = l.find(sep, a)) != std::string::npos) { f.push_back(l.substr(a, e - a)); a = e + 1; }
    f.push_back(l.substr(a));
    return f;
}

inline std::string JsonStr(const std::string& s) {
    std::string o = "\"";
    for (unsigned char ch : s) {
        if (ch == '"' || ch == '\\') { o += '\\'; o += (char)ch; }
        else if (ch == '\n') o += "\\n";
        else if (ch == '\t') o += "\\t";
        else if (ch < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", ch); o += b; }
        else o += (char)ch;
    }
    return o + "\"";
}

inline void MkdirP(const std::string& d) {
    std::string cur;
    for (size_t i = 0; i < d.size(); ++i) { cur += d[i]; if ((d[i] == '/' && i) || i + 1 == d.size()) mkdir(cur.c_str(), 0755); }
}

inline bool ReadFile(const std::string& p, std::string& out) {
    std::ifstream f(p, std::ios::binary); if (!f) return false;
    std::ostringstream ss; ss << f.rdbuf(); out = ss.str(); return true;
}
inline bool WriteFile(const std::string& p, const std::string& s) {
    {   // unchanged content keeps its timestamp: `make` does not rebuild a tree emit rewrote with the same text
        struct stat st;
        std::string old;
        if (stat(p.c_str(), &st) == 0 && (size_t)st.st_size == s.size() && ReadFile(p, old) && old == s) return true;
    }
    std::string tmp = p + ".tmp";
    FILE* f = fopen(tmp.c_str(), "wb"); if (!f) return false;
    bool ok = fwrite(s.data(), 1, s.size(), f) == s.size();
    ok = fclose(f) == 0 && ok;
    return ok && rename(tmp.c_str(), p.c_str()) == 0;
}

inline uint32_t ParseAddr(const Ctx& c, const std::string& s) {
    uint64_t v = strtoull(s.c_str(), nullptr, 16);
    if (v >= c.base && c.base) v -= c.base;
    return (uint32_t)v;
}

inline bool ParseOptions(int argc, char** argv, Options& o, bool decompile) {
    for (int i = 3; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string { return i + 1 < argc ? std::string(argv[++i]) : std::string(); };
        if (a == "--out" || a == "-o") o.out = next();
        else if (a == "--jobs" || a == "-j") o.jobs = atoi(next().c_str());
        else if (a == "--sample") o.sample = atoi(next().c_str());
        else if (a == "--range") { std::string r = next(); size_t d = r.find('-'); o.lo = (uint32_t)strtoull(r.c_str(), nullptr, 16);
                                   if (d != std::string::npos) o.hi = (uint32_t)strtoull(r.c_str() + d + 1, nullptr, 16); }
        else if (a == "--list") o.list = next();
        else if (a == "--exclude-list") o.excludeList = next();
        else if (a == "--resume") o.resume = true;
        else if (a == "--no-warm") o.warm = false;
        else if (a == "--timeout") o.timeout = atof(next().c_str());
        else if (a == "--compile") o.compile = true;
        else if (a == "--fix") { o.fix = true; o.compile = true; }
        else if (a == "--fix-rounds") o.fixRounds = atoi(next().c_str());
        else if (a == "--clang") o.clang = next();
        else if (a == "--only") o.only = next();
        else if (a == "--seed-groups") o.seedGroups = next();
        else if (a == "--target") { std::string t = next(); if (t == "msvc") o.msvc = true; else if (t != "clang") { fprintf(stderr, "[ERROR] --target %s: expected clang or msvc\n", t.c_str()); return false; } }
        else if (a == "--flags-map") o.flagsMap = next();
        else if (a == "--link") o.link = true;
        else if (a == "--tls-index-global") o.tlsIndex = strtoull(next().c_str(), nullptr, 0);
        else if (a == "--bytes") { std::string v = next(); o.bytesOn = true; if (v == "all") o.bytesAll = true; else if (v != "none") o.bytesList.push_back(v); }
        else if (a == "--bytes-from-equiv") { o.bytesOn = true; o.bytesEquiv.push_back(next()); }
        else if (a == "--bytes-ledger") { o.bytesOn = true; o.bytesLedger.push_back(next()); }
        else if (a == "--bytes-primitives") { o.bytesPrimitives = next(); o.bytesOn = true; }
        else if (a == "--no-share-inlined") o.shareInlined = false;
        else if (a == "--no-bytes-primitives") o.noBytesPrimitives = true;
        else if (a == "--bytes-class") o.bytesClass = next();
        else if (a == "--bytes-eh") { o.bytesEh = next(); o.bytesOn = true; if (o.bytesEh != "none" && o.bytesEh != "catch" && o.bytesEh != "all") { fprintf(stderr, "[ERROR] --bytes-eh %s: expected catch, all or none\n", o.bytesEh.c_str()); return false; } }
        else if (a == "--types") {}   // the CLI loads the type DB (dcbridge::SetTypes)
        else if (a == "--no-user-types") {}   // the CLI skips the user-supplied types
        else if (a == "--propagate-types") {}   // the CLI loads/derives the argument types (dcbridge::PropagateTypes)
        else if (a == "--no-name-locals") {}   // readable output only
        else { fprintf(stderr, "[ERROR] unknown option %s\n", a.c_str()); return false; }
    }
    if (o.out.empty()) {
        fprintf(stderr, decompile
            ? "usage: reverseme decompile-all <module> --out <dir> [--jobs N] [--sample K | --range a-b | --list file] [--exclude-list file] [--residual] [--resume] [--timeout S] [--no-warm]\n"
            : "usage: reverseme emit <module> --out <dir> [--target clang|msvc] [--flags-map regions.csv] [--compile] [--fix] [--jobs N] [--clang path] [--bytes list|all] [--bytes-from-equiv F] [--bytes-ledger F] [--bytes-class C] [--bytes-eh catch|all|none]\n");
        return false;
    }
    if (o.jobs <= 0) { long n = sysconf(_SC_NPROCESSORS_ONLN); o.jobs = (int)std::max(1L, std::min(12L, n / 2)); }
    return true;
}

inline std::vector<uint32_t> SelectFunctions0(const Ctx& c, const Options& o) {
    std::vector<uint32_t> v;
    if (!o.list.empty()) {
        std::ifstream f(o.list); std::string l;
        while (std::getline(f, l)) { if (l.empty() || l[0] == '#') continue; v.push_back(ParseAddr(c, l)); }
        return v;
    }
    uint32_t lo = o.lo, hi = o.hi;
    if (c.base && lo >= c.base) lo = (uint32_t)(lo - c.base);
    if (c.base && hi != 0xFFFFFFFFu && hi >= c.base) hi = (uint32_t)(hi - c.base);
    size_t i = 0;
    for (auto& f : c.functions) {
        if (f.begin < lo || f.begin > hi) continue;
        if (o.sample > 1 && (i++ % (size_t)o.sample) != 0) continue;
        v.push_back(f.begin);
    }
    return v;
}

inline std::vector<uint32_t> SelectFunctions(const Ctx& c, const Options& o) {
    std::vector<uint32_t> v = SelectFunctions0(c, o);
    if (o.excludeList.empty()) return v;
    std::set<uint32_t> ex; std::ifstream f(o.excludeList); std::string l;
    while (std::getline(f, l)) { if (l.empty() || l[0] == '#') continue; ex.insert(ParseAddr(c, l)); }
    std::vector<uint32_t> r; for (uint32_t x : v) if (!ex.count(x)) r.push_back(x);
    fprintf(stderr, "[select] --exclude-list: %zu of %zu function(s) left out\n", v.size() - r.size(), v.size());
    return r;
}

struct StatusRec { std::string status, err; double ms = 0; int bugs = 0, asmN = 0; };

// minimal reader for our own status.jsonl lines (flat objects, string/number values)
inline std::string JsonField(const std::string& l, const char* key) {
    std::string k = std::string("\"") + key + "\":";
    size_t p = l.find(k); if (p == std::string::npos) return {};
    p += k.size();
    if (p < l.size() && l[p] == '"') {
        std::string v;
        for (size_t i = p + 1; i < l.size() && l[i] != '"'; ++i) {
            if (l[i] == '\\' && i + 1 < l.size()) { ++i; v += l[i] == 'n' ? '\n' : l[i] == 't' ? '\t' : l[i]; }
            else v += l[i];
        }
        return v;
    }
    size_t e = l.find_first_of(",}", p);
    return l.substr(p, e == std::string::npos ? std::string::npos : e - p);
}

inline std::map<uint32_t, StatusRec> ReadStatus(const std::string& path) {
    std::map<uint32_t, StatusRec> m;
    std::ifstream f(path); std::string l;
    while (std::getline(f, l)) {
        std::string r = JsonField(l, "rva"); if (r.empty()) continue;
        StatusRec s; s.status = JsonField(l, "status"); s.err = JsonField(l, "err");
        s.ms = atof(JsonField(l, "ms").c_str()); s.bugs = atoi(JsonField(l, "bugs").c_str()); s.asmN = atoi(JsonField(l, "asm").c_str());
        m[(uint32_t)strtoul(r.c_str(), nullptr, 16)] = s;   // later lines win (resume)
    }
    return m;
}

// types: "inferred" (decompile-all --types: the text names t_*_aN types), "user" (only the user-supplied types) or "none";
// a plain `emit` of an "inferred" folder loads the type DB by itself (Cli.cpp RunEmitVerbs)
inline void WriteMeta(const Ctx& c, const Options& o, const char* types = "none") {
    char b[640];
    snprintf(b, sizeof b, "{\"module\":%s,\"pe\":%s,\"base\":\"0x%llX\",\"functions\":%zu,\"sample\":%d,\"types\":\"%s\"}\n",
             JsonStr(c.module).c_str(), JsonStr(c.pe).c_str(), (unsigned long long)c.base, c.functions.size(), o.sample, types);
    WriteFile(o.out + "/meta.json", b);
}

} // namespace emitall
