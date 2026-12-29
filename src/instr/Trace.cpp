// instr/Trace.cpp — `reverseme trace <exe|pid> <pattern>...`: log calls with arguments decoded from
// the static prototypes (and the build's user types), the return value, thread and call depth.
#include "instr/Common.h"
#include "instr/Proto.h"

#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <regex>
#include <set>

namespace instr {

static const char* kUsage =
    "usage: reverseme trace <exe|pid> <pattern>... [--max-hits N] [--backtrace] [--no-proto] [--force] [--timeout <s>] [--json]\n"
    "  pattern: a name, a glob (Boot*, *_update), /regex/, module!pattern, or an address (0x...)\n";

namespace {

struct HitArgs : ArgSource {
    live::HookContext& h;
    explicit HitArgs(live::HookContext& x) : h(x) {}
    uint64_t gpr(int i) override { return h.arg(i); }
    uint64_t xmm(int i) override { return h.reg((live::Reg)((int)live::Reg::Xmm0 + i)); }
    uint64_t stack(int i) override { return h.arg(i); }
};

bool Glob(const char* p, const char* s) {
    for (; *p; ++p, ++s) {
        if (*p == '*') { while (p[1] == '*') ++p; if (!p[1]) return true; for (; *s; ++s) if (Glob(p + 1, s)) return true; return false; }
        if (!*s || (*p != '?' && tolower((unsigned char)*p) != tolower((unsigned char)*s))) return false;
    }
    return !*s;
}

struct Trace {
    Target& tg; bool json, bt, proto; long maxHits;
    long hits = 0; std::map<uint64_t, int> depth; std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    std::map<uint64_t, std::string> names;
    Trace(Target& t, bool j, bool b, bool p, long m) : tg(t), json(j), bt(b), proto(p), maxHits(m) {}

    double Ms() { return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count(); }

    std::string ArgsText(uint64_t fn, live::HookContext& h, std::vector<std::string>* list) {
        const Proto& p = tg.proto(fn); std::string o;
        if (!p.ok) {
            for (int i = 0; i < 4; ++i) { std::string v = Hex(h.arg(i)); if (list) list->push_back(v); o += (i ? ", " : "") + v; }
            return o + (list ? "" : "  /* prototype unknown: 4 raw argument registers */");
        }
        HitArgs src(h);
        for (size_t i = 0; i < p.params.size(); ++i) {
            std::string v = FormatValue(tg, p.params[i].ty, ArgBits(src, p.params[i].ty, (int)i));
            if (list) list->push_back(v);
            o += (i ? ", " : "") + v;
        }
        return o;
    }

    void Event(uint64_t fn, bool isExit, live::HookContext& h) {
        tg.cur = &h;
        uint64_t th = h.winThreadId() ? h.winThreadId() : h.threadId();
        int d = isExit ? --depth[th] : depth[th]++; if (d < 0) { d = 0; depth[th] = 0; }
        const std::string& nm = names[fn]; std::string line, argText, ret;
        std::vector<std::string> list; const Proto& p = tg.proto(fn);
        if (!isExit) argText = ArgsText(fn, h, json ? &list : nullptr);
        else if (!p.ok || !p.ret.isVoid) ret = p.ok ? FormatValue(tg, p.ret, p.ret.isFloat && !p.ret.ptr ? h.returnXmm0() : h.returnValue()) : Hex(h.returnValue());
        if (json) {
            std::string a = "["; for (size_t i = 0; i < list.size(); ++i) a += (i ? "," : "") + std::string("\"") + list[i] + "\"";
            printf("{\"t\":%.3f,\"thread\":%llu,\"depth\":%d,\"event\":\"%s\",\"fn\":\"%s\",\"address\":\"%s\"", Ms(), (unsigned long long)th, d,
                   isExit ? "leave" : "enter", nm.c_str(), Hex(fn).c_str());
            if (!isExit) printf(",\"args\":%s]", a.c_str()); else if (!p.ok || !p.ret.isVoid) printf(",\"ret\":\"%s\"", ret.c_str());
            if (bt && !isExit) { printf(",\"backtrace\":["); auto f = tg.backtrace(h.reg(live::Reg::Rsp), h.reg(live::Reg::Rbp), true, 8);
                for (size_t i = 0; i < f.size(); ++i) printf("%s\"%s\"", i ? "," : "", tg.symbolize(f[i]).c_str()); printf("]"); }
            printf("}\n");
        } else {
            std::string ind(d * 2, ' ');
            if (!isExit) printf("%9.3f ms  [%llu] %s%s(%s)\n", Ms(), (unsigned long long)th, ind.c_str(), nm.c_str(), argText.c_str());
            else printf("%9.3f ms  [%llu] %s%s%s\n", Ms(), (unsigned long long)th, ind.c_str(), nm.c_str(), ret.empty() ? " returned" : (" => " + ret).c_str());
            if (bt && !isExit)
                for (uint64_t r : tg.backtrace(h.reg(live::Reg::Rsp), h.reg(live::Reg::Rbp), true, 8)) printf("%*s  from %s\n", 24 + d * 2, "", tg.symbolize(r).c_str());
        }
        fflush(stdout);
        tg.cur = nullptr;
        if (!isExit && maxHits > 0 && ++hits >= maxHits) g_stop = 1;
    }
};

} // namespace

// expands one pattern into function addresses
static bool Expand(Target& tg, const std::string& pat, bool force, std::set<uint64_t>& out, std::string& err) {
    std::string modPart, namePart = pat; size_t bang = pat.find('!');
    if (bang != std::string::npos) { modPart = pat.substr(0, bang); namePart = pat.substr(bang + 1); }
    uint64_t v = 0;
    if (modPart.empty() && namePart.size() > 2 && namePart[0] == '0' && (namePart[1] == 'x' || namePart[1] == 'X')) {
        std::string e; if (!tg.resolve(namePart, v, e)) { err = e; return false; }
        out.insert(v); return true;
    }
    bool isRegex = namePart.size() > 2 && namePart.front() == '/' && namePart.back() == '/';
    bool isGlob = !isRegex && namePart.find_first_of("*?") != std::string::npos;
    if (!isRegex && !isGlob) {                     // an exact name (the resolver refuses a duplicated one)
        if (!tg.resolve(pat, v, err)) return false;
        out.insert(v); return true;
    }
    std::regex re; if (isRegex) { try { re = std::regex(namePart.substr(1, namePart.size() - 2), std::regex::icase); } catch (...) { err = "bad regex " + namePart; return false; } }
    size_t found = 0;
    for (auto& m : tg.modules()) {
        if (!modPart.empty() && Lower(m.name) != Lower(modPart) && Lower(m.name).rfind(Lower(modPart) + ".", 0) != 0) continue;
        if (modPart.empty() && &m != tg.mainModule()) continue;          // without module!: the main program
        if (!tg.host.names) continue;
        for (auto& kv : tg.host.names(m.name, m.path)) {
            bool hit = isRegex ? std::regex_search(kv.second, re) : Glob(namePart.c_str(), kv.second.c_str());
            if (!hit) continue;
            uint64_t a = m.base + kv.first;
            uint64_t st = 0;
            if (!force && !(tg.isCode(a) && tg.functionStart(a, st) && st == a)) continue;   // a data label or a mid-function name
            out.insert(a); ++found;
        }
    }
    if (!found) { err = "'" + pat + "' matches no named function" + (modPart.empty() ? " in the main program (module!pattern for a DLL)" : ""); return false; }
    return true;
}

int RunTrace(int argc, char** argv, const StaticHost& host) {
    std::vector<std::string> pats; std::string target; long maxHits = 0, maxHooks = 300; int timeout = 0;
    bool json = false, bt = false, proto = true, force = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--max-hits" && i + 1 < argc) maxHits = atol(argv[++i]);
        else if (a == "--max-hooks" && i + 1 < argc) maxHooks = atol(argv[++i]);
        else if (a == "--timeout" && i + 1 < argc) timeout = atoi(argv[++i]);
        else if (a == "--json") json = true;
        else if (a == "--backtrace") bt = true;
        else if (a == "--no-proto") proto = false;
        else if (a == "--force") force = true;
        else if (a.size() > 1 && a[0] == '-' && a[1] == '-') { fprintf(stderr, "[ERROR] trace: unknown option %s\n%s", a.c_str(), kUsage); return 2; }
        else if (target.empty()) target = a; else pats.push_back(a);
    }
    if (target.empty() || pats.empty()) { fputs(kUsage, stderr); return 2; }
    Attached at; if (int rc = Attach(target, at)) return rc;
    Target tg(*at.session, host); std::set<uint64_t> addrs; int rc = 0;
    for (auto& p : pats) { std::string err; if (!Expand(tg, p, force, addrs, err)) { fprintf(stderr, "[ERROR] trace: %s\n", err.c_str()); rc = 2; } }
    if (!rc && (long)addrs.size() > maxHooks) { fprintf(stderr, "[ERROR] trace: %zu functions match; --max-hooks %ld refuses that many (narrow the patterns or raise it)\n", addrs.size(), maxHooks); rc = 2; }
    if (rc) { at.session->close(); return rc; }
    Trace T(tg, json, bt, proto, maxHits);
    if (proto) { if (!json) fprintf(stderr, "[trace] reading %zu prototype(s)...\n", addrs.size()); for (uint64_t a : addrs) tg.proto(a); }
    for (uint64_t a : addrs) {
        std::string n = tg.nameAt(a); T.names[a] = n.empty() ? "sub_" + Hex(a).substr(2) : n;
        std::string err;
        auto en = [&T, a](live::HookContext& h) { T.Event(a, false, h); };
        auto ex = [&T, a](live::HookContext& h) { T.Event(a, true, h); };
        if (!at.session->addBreakpoint(a, en, ex, err)) { fprintf(stderr, "[trace] cannot hook %s (%s): %s\n", T.names[a].c_str(), Hex(a).c_str(), err.c_str()); }
    }
    if (!json) fprintf(stderr, "[trace] tracing %zu function(s); Ctrl-C to stop\n", addrs.size());
    InstallStopHandler();
    double end = timeout > 0 ? T.Ms() + timeout * 1000.0 : 0;
    while (!g_stop && (end == 0 || T.Ms() < end)) { if (at.session->poll(100) < 0) { fprintf(stderr, "[trace] the session ended\n"); break; } }
    for (uint64_t a : addrs) at.session->removeBreakpoint(a);
    at.session->close();
    if (!json) fprintf(stderr, "[trace] %ld call(s) logged\n", T.hits);
    return 0;
}

} // namespace instr
