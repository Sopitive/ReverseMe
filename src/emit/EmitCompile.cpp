// EmitCompile.cpp — clang compile loop + automatic fix passes (docs/EMIT.md).
//
// Every function is compiled on its own (-fsyntax-only) against a precompiled externs.h,
// so one function's error never hides another's and the per-function verdict is exact.
// The fix passes rewrite only what a diagnostic pins down: clang's source range for the
// offending expression (-fdiagnostics-print-source-range-info) gets a cast to the type the
// diagnostic names. A fixed text is kept only when it has fewer errors than before.
#include "EmitLayout.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <fcntl.h>
#include <regex>
#ifdef _WIN32
#include "compat/win/rm_win_extra.h"
#else
#include <sys/wait.h>
#endif
#include <unistd.h>

namespace emitall {

namespace {

// the target flags are the Makefile's (EmitWrite.cpp, kTargetFlags): SSE4.1/4.2 and popcnt intrinsics
// (_mm_blend_ps, _mm_dp_ps, _mm_mullo_epi32, __popcnt ...) need them to compile to code
const char* kFlags[] = { "-target", "x86_64-pc-windows-msvc", "-msse4.2", "-mpopcnt", "-fms-extensions", "-std=gnu17", "-flax-vector-conversions=all",
                         "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-fno-delete-null-pointer-checks", "-w", "-ferror-limit=0", "-fdiagnostics-print-source-range-info",
                         "-fno-caret-diagnostics", "-fno-diagnostics-fixit-info", "-fno-color-diagnostics" };

struct Diag { int line = 0, col = 0; std::vector<std::array<int, 4>> ranges; std::string msg; bool inUnit = false; };

// Runs cmds in parallel (at most `jobs`), stderr of each to errFiles[i]. Returns exit codes.
std::vector<int> RunAll(const std::vector<std::vector<std::string>>& cmds, const std::vector<std::string>& errFiles, int jobs) {
#ifdef _WIN32
    return rmwin::RunAllRedirected(cmds, errFiles, jobs);   // CreateProcess pool (compat/win/win_process.cpp)
#else
    std::vector<int> rc(cmds.size(), -1);
    std::map<pid_t, size_t> live;
    size_t next = 0;
    while (next < cmds.size() || !live.empty()) {
        while (next < cmds.size() && (int)live.size() < jobs) {
            pid_t p = fork();
            if (p == 0) {
                int fd = open(errFiles[next].c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) { dup2(fd, 2); dup2(fd, 1); close(fd); }
                std::vector<char*> av;
                for (auto& a : cmds[next]) av.push_back(const_cast<char*>(a.c_str()));
                av.push_back(nullptr);
                execvp(av[0], av.data());
                _exit(127);
            }
            if (p > 0) live[p] = next;
            ++next;
        }
        int st = 0; pid_t p = wait(&st);
        if (p < 0) break;
        auto it = live.find(p);
        if (it != live.end()) { rc[it->second] = WIFEXITED(st) ? WEXITSTATUS(st) : 128; live.erase(it); }
    }
    return rc;
#endif
}

std::vector<Diag> ParseDiags(const std::string& err, const std::string& unitName) {
    std::vector<Diag> v;
    size_t a = 0;
    while (a < err.size()) {
        size_t e = err.find('\n', a); if (e == std::string::npos) e = err.size();
        std::string l = err.substr(a, e - a); a = e + 1;
        size_t ep = l.find(": error: ");
        if (ep == std::string::npos) continue;
        Diag d; d.msg = l.substr(ep + 9);
        std::string loc = l.substr(0, ep);
        // file:line:col:{l:c-l:c}{...}
        size_t c1 = loc.find(':');
        if (c1 == std::string::npos) { v.push_back(d); continue; }
        d.inUnit = loc.compare(0, c1, unitName) == 0 || loc.find(unitName + ":") != std::string::npos;
        size_t f = loc.rfind(unitName + ":");
        std::string rest = f == std::string::npos ? loc.substr(c1 + 1) : loc.substr(f + unitName.size() + 1);
        d.line = atoi(rest.c_str());
        size_t c2 = rest.find(':'); if (c2 != std::string::npos) d.col = atoi(rest.c_str() + c2 + 1);
        size_t b = 0;
        while ((b = rest.find('{', b)) != std::string::npos) {
            std::array<int, 4> r{}; if (sscanf(rest.c_str() + b, "{%d:%d-%d:%d}", &r[0], &r[1], &r[2], &r[3]) == 4) d.ranges.push_back(r);
            ++b;
        }
        v.push_back(d);
    }
    return v;
}

// error class: the message with quoted parts and identifiers normalised
std::string ClassOf(const std::string& msg) {
    static const std::regex q("'[^']*'( \\(aka '[^']*'\\))?( \\(vector of [0-9]+ '[^']*' values\\))?");
    std::string s = std::regex_replace(msg, q, "'T'");
    size_t w = s.find(" [-W"); if (w != std::string::npos) s = s.substr(0, w);
    size_t semi = s.find("; "); if (semi != std::string::npos) s = s.substr(0, semi);
    return s;
}

std::string FirstQuoted(const std::string& m, size_t from = 0) {
    size_t a = m.find('\'', from); if (a == std::string::npos) return {};
    size_t b = m.find('\'', a + 1); if (b == std::string::npos) return {};
    return m.substr(a + 1, b - a - 1);
}

bool IsVector(const std::string& t) { return t == "__m128" || t == "__m128i" || t == "__m128d" || t.find("vector of") != std::string::npos; }
bool IsFloatTy(const std::string& t) { return t == "float" || t == "double"; }

// The wrapper a conversion diagnostic asks for: {prefix, suffix}; empty prefix = no fix.
std::pair<std::string, std::string> FixFor(const std::string& msg) {
    std::string target, from;
    size_t p;
    if ((p = msg.find("to parameter of type '")) != std::string::npos) { target = FirstQuoted(msg, p + 20); from = FirstQuoted(msg, msg.find("passing")); }
    else if ((p = msg.find("to parameter of incompatible type '")) != std::string::npos) { target = FirstQuoted(msg, p + 33); from = FirstQuoted(msg, msg.find("passing")); }
    else if ((p = msg.find("assigning to '")) != std::string::npos) { target = FirstQuoted(msg, p + 12); size_t f = msg.find(" from ", p); from = f == std::string::npos ? "" : FirstQuoted(msg, f); }
    else if ((p = msg.find("initializing '")) != std::string::npos) { target = FirstQuoted(msg, p + 12); size_t f = msg.find("of type ", p); from = f == std::string::npos ? "" : FirstQuoted(msg, f); }
    else if ((p = msg.find("with result type '")) != std::string::npos) { target = FirstQuoted(msg, p + 16); from = FirstQuoted(msg, msg.find("returning")); }
    else return {};
    if (target.empty()) return {};
    bool conv = msg.find("conversion") != std::string::npos || msg.find("incompatible pointer types") != std::string::npos;
    bool incompat = msg.find("incompatible type") != std::string::npos;
    if (IsVector(target) && !IsVector(from)) return { "__RM_SS(", ")" };
    if (!IsVector(target) && IsVector(from)) {
        if (target == "float") return { "__RM_TO_F(", ")" };
        if (target == "double") return { "__RM_TO_D(", ")" };
        if (target.find("__int128") != std::string::npos || target == "_OWORD" || target == "_UOWORD") return { "(" + target + ")__RM_TO_O(", ")" };
        return { "(" + target + ")__RM_TO_Q(", ")" };
    }
    if (conv || incompat) return { "(" + target + ")(", ")" };
    return {};
}

size_t OffsetOf(const std::vector<size_t>& lineStart, const std::string& s, int line, int col) {
    if (line < 1 || (size_t)line > lineStart.size()) return std::string::npos;
    size_t o = lineStart[(size_t)line - 1] + (size_t)(col - 1);
    return o <= s.size() ? o : std::string::npos;
}

// Apply every fixable diagnostic of one function; returns the new text (== text when nothing applied).
std::string ApplyFixes(const std::string& text, const std::vector<Diag>& ds, std::map<std::string, int>& applied) {
    std::vector<size_t> ls{ 0 };
    for (size_t i = 0; i < text.size(); ++i) if (text[i] == '\n') ls.push_back(i + 1);
    struct Ed { size_t a, b; std::string pre, suf; };
    std::vector<Ed> eds;
    auto add = [&](size_t a, size_t b, const std::string& pre, const std::string& suf, const std::string& cls) {
        if (a == std::string::npos || b == std::string::npos || b <= a) return;
        while (b > a && isspace((unsigned char)text[b - 1])) --b;
        for (auto& e : eds) if ((a < e.a && b > e.a && b < e.b) || (a > e.a && a < e.b && b > e.b) || (a == e.a && b == e.b)) return;
        eds.push_back({ a, b, pre, suf });
        ++applied[cls];
    };
    for (auto& d : ds) {
        if (!d.inUnit) continue;
        std::string cls = ClassOf(d.msg);
        if (d.msg.rfind("invalid operands to binary expression", 0) == 0 && d.ranges.size() >= 2) {
            // ('A' and 'B'): bit operations on a float / arithmetic with a pointer
            size_t q = d.msg.find('(');
            std::string A = FirstQuoted(d.msg, q), B = FirstQuoted(d.msg, d.msg.find(" and '", q));
            auto wrap = [&](const std::string& t, const std::array<int, 4>& r) {
                std::string pre;
                if (t.find('*') != std::string::npos || t.find('[') != std::string::npos || t.find('(') != std::string::npos) pre = "(__int64)(";
                else if (t == "float") pre = "COERCE_UNSIGNED_INT(";
                else if (t == "double") pre = "COERCE_UNSIGNED_INT64(";
                else return;
                add(OffsetOf(ls, text, r[0], r[1]), OffsetOf(ls, text, r[2], r[3]), pre, ")", cls);
            };
            wrap(A, d.ranges[0]); wrap(B, d.ranges[1]);
            continue;
        }
        auto fx = FixFor(d.msg);
        if (fx.first.empty()) continue;
        if (d.msg.find("passing ") != std::string::npos) {
            // the argument runs from the caret to the next top-level ',' or ')' (the printed range
            // is the whole macro invocation when the argument sits inside one)
            size_t a = OffsetOf(ls, text, d.line, d.col);
            if (a == std::string::npos) continue;
            size_t b = a; int depth = 0;
            for (; b < text.size(); ++b) {
                char c = text[b];
                if (c == '"' || c == '\'') { char q = c; for (++b; b < text.size() && text[b] != q; ++b) if (text[b] == '\\') ++b; continue; }
                if (c == '(' || c == '[') ++depth;
                else if (c == ')' || c == ']') { if (depth == 0) break; --depth; }
                else if (c == ',' && depth == 0) break;
                else if (c == ';' || c == '\n') { b = std::string::npos; break; }
            }
            add(a, b, fx.first, fx.second, cls);
            continue;
        }
        if (d.ranges.empty()) continue;
        // the range that is not the caret (assignment: caret at '=', range = RHS)
        auto r = d.ranges.back();
        add(OffsetOf(ls, text, r[0], r[1]), OffsetOf(ls, text, r[2], r[3]), fx.first, fx.second, cls);
    }
    if (eds.empty()) return text;
    // insertion points: opens (outer first) and closes (inner first)
    struct Ins { size_t at; int order; std::string s; };
    std::vector<Ins> ins;
    for (auto& e : eds) { ins.push_back({ e.a, -(int)(e.b - e.a), e.pre }); ins.push_back({ e.b, (int)(e.b - e.a), e.suf }); }
    std::sort(ins.begin(), ins.end(), [](const Ins& x, const Ins& y) {
        if (x.at != y.at) return x.at < y.at;
        bool xc = x.order > 0, yc = y.order > 0;
        if (xc != yc) return xc;        // closes before opens at the same offset
        return x.order < y.order;       // opens: longer first; closes: shorter first
    });
    std::string o; size_t last = 0;
    for (auto& i : ins) { o.append(text, last, i.at - last); o += i.s; last = i.at; }
    o.append(text, last, std::string::npos);
    return o;
}

} // namespace

struct UnitResult { bool ok = false; int errors = 0; std::string first, cls; std::vector<Diag> diags; };

static std::map<uint32_t, UnitResult> CompileFns(Model& m, const Options& o, const std::string& bd, const std::string& pch,
                                                 const std::vector<uint32_t>& rvas) {
    std::vector<std::vector<std::string>> cmds; std::vector<std::string> errs;
    for (uint32_t r : rvas) {
        char nm[32]; snprintf(nm, sizeof nm, "%08X.c", r);
        WriteFile(bd + "/fn/" + nm, m.fns[r].text);
        std::vector<std::string> c{ o.clang, "-fsyntax-only" };
        for (auto* f : kFlags) c.push_back(f);
        c.push_back("-include-pch"); c.push_back(pch);
        c.push_back(bd + "/fn/" + nm);
        cmds.push_back(c); errs.push_back(bd + "/fn/" + nm + ".err");
    }
    auto rc = RunAll(cmds, errs, o.jobs);
    std::map<uint32_t, UnitResult> res;
    for (size_t i = 0; i < rvas.size(); ++i) {
        std::string e; ReadFile(errs[i], e);
        char nm[32]; snprintf(nm, sizeof nm, "%08X.c", rvas[i]);
        UnitResult u; u.ok = rc[i] == 0;
        u.diags = ParseDiags(e, nm);
        u.errors = (int)u.diags.size();
        if (!u.ok && u.diags.empty()) { u.errors = 1; u.first = e.substr(0, e.find('\n')); u.cls = "clang failed: " + u.first.substr(0, 80); }
        if (!u.diags.empty()) { u.first = u.diags[0].msg; u.cls = ClassOf(u.first); }
        res[rvas[i]] = u;
    }
    return res;
}

static void Table(const char* title, const std::map<uint32_t, UnitResult>& res) {
    size_t ok = 0; std::map<std::string, int> first, all;
    for (auto& [r, u] : res) { if (u.ok) ++ok; else ++first[u.cls]; for (auto& d : u.diags) ++all[ClassOf(d.msg)]; }
    printf("\n%s: %zu/%zu functions compile (%.1f%%)\n", title, ok, res.size(), res.empty() ? 0.0 : 100.0 * ok / res.size());
    std::vector<std::pair<int, std::string>> v;
    for (auto& [k, n] : first) v.push_back({ n, k });
    std::sort(v.rbegin(), v.rend());
    printf("  %-8s %-8s  %s\n", "fns", "errors", "first-error class");
    for (size_t i = 0; i < v.size() && i < 25; ++i) printf("  %-8d %-8d  %s\n", v[i].first, all[v[i].second], v[i].second.c_str());
    if (v.size() > 25) printf("  ... %zu more classes\n", v.size() - 25);
}

int CompileTree(Model& m, const Options& o) {
    auto t0 = std::chrono::steady_clock::now();
    std::string bd = o.out + "/.build";
    MkdirP(bd + "/fn");
    std::string pch = bd + "/externs.pch";
    {
        std::vector<std::string> c{ o.clang, "-x", "c-header" };
        for (auto* f : kFlags) c.push_back(f);
        c.push_back(o.out + "/externs.h"); c.push_back("-o"); c.push_back(pch);
        auto rc = RunAll({ c }, { bd + "/pch.err" }, 1);
        if (rc[0] != 0) { std::string e; ReadFile(bd + "/pch.err", e); fprintf(stderr, "[ERROR] externs.h does not compile:\n%s\n", e.substr(0, 4000).c_str());
                         if (e.find("unknown type name 't_") != std::string::npos || e.find("unknown type name 's_") != std::string::npos)
                             fprintf(stderr, "[hint] the decompile text uses struct types (decompile-all --types or user types): pass --types to emit,\n"
                                             "       or keep the types.h that decompile-all wrote in %s\n", o.out.c_str());
                         return 3; }
    }
    std::vector<uint32_t> all;
    std::set<uint32_t> only;
    if (!o.only.empty()) for (auto& t : SplitTab(o.only, ',')) only.insert((uint32_t)strtoul(t.c_str(), nullptr, 16));
    for (auto& [r, f] : m.fns) if (only.empty() || only.count(r)) all.push_back(r);
    auto res = CompileFns(m, o, bd, pch, all);
    Table("before fixes", res);
    if (o.fix) {
        std::map<std::string, int> applied;
        for (int round = 1; round <= o.fixRounds; ++round) {
            std::vector<uint32_t> redo; std::map<uint32_t, std::string> old;
            for (auto& [r, u] : res) {
                if (u.ok) continue;
                std::map<std::string, int> ap;
                std::string t = ApplyFixes(m.fns[r].text, u.diags, ap);
                if (t == m.fns[r].text) continue;
                old[r] = m.fns[r].text; m.fns[r].text = t; redo.push_back(r);
                for (auto& [k, n] : ap) applied[k] += n;
            }
            if (redo.empty()) break;
            auto again = CompileFns(m, o, bd, pch, redo);
            size_t better = 0;
            for (auto& [r, u] : again) {
                // progress = fewer errors, or as many but different ones (clang reports only the first
                // bad argument of a call, so fixing it can surface the next one at the same count)
                auto sig = [](const UnitResult& x) { std::string k; for (auto& d : x.diags) k += std::to_string(d.line) + ":" + std::to_string(d.col) + d.msg + "\n"; return k; };
                if (u.ok || u.errors < res[r].errors || (u.errors == res[r].errors && sig(u) != sig(res[r]))) { res[r] = u; ++better; }
                else m.fns[r].text = old[r];   // no progress: keep the previous text
            }
            printf("  fix round %d: %zu functions rewritten, %zu improved\n", round, redo.size(), better);
            if (!better) break;
        }
        printf("  fixes applied by class:\n");
        for (auto& [k, n] : applied) printf("    %6d  %s\n", n, k.c_str());
        Table("after fixes", res);
        m.write(o);   // the tree now carries the fixed bodies
    }
    // per-function record
    std::string j;
    for (auto& [r, u] : res) {
        char b[64]; snprintf(b, sizeof b, "{\"rva\":\"0x%X\",\"ok\":%s,\"errors\":%d", r, u.ok ? "true" : "false", u.errors);
        j += b; j += ",\"class\":" + JsonStr(u.cls) + ",\"first\":" + JsonStr(u.first) + "}\n";
    }
    WriteFile(o.out + "/compile.jsonl", j);
    printf("\ncompile: %.1f s, per-function results in %s/compile.jsonl\n",
           std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(), o.out.c_str());
    return 0;
}

} // namespace emitall
