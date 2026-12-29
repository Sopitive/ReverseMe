#pragma once
//
// Compare.h — `compare`: score ReverseMe's decompiler against IDA (Hex-Rays) and
// Ghidra reference output, per function or over a benchmark corpus.
//
//   compare <module> <rva|fn>... [--ref ida|ghidra|both] [--engine legacy|dc|both]
//                                [--side-by-side] [--show ours|ida|ghidra|all] [--json]
//   compare <module> --corpus [file] | --sample N [--seed S] [--size-range a-b]
//                                [--ref ...] [--engine ...] [--json] [--per-fn] [--worst N]
//
// References are JSONL lines produced by tools/ref_ida.py / tools/ghidra/RefDecomp.java
// (one object per function: pseudocode, prototype, callees, call_sites with Hex-Rays/
// Ghidra arg counts, strings, constants, control counts). They are cached per binary
// as <dir>/<sha16>.<tool>.jsonl, looked up in:
//   $REVERSEME_REF_DIR, <store>/.reverseme/ref, <store>/.refcache
// and produced on a miss by shelling out to the exporters (REVERSEME_TOOLS_DIR or
// <exe-dir>/../tools; REVERSEME_IDADIR / REVERSEME_GHIDRA are honoured by them).
//
// The metrics are deliberately objective and text-level so that any engine (or any
// future tool) can be scored the same way:
//   callee recall/precision  — call targets in the code vs the reference's ctree calls
//   arg agreement            — per call site, our argument count == the reference's
//   string / constant recall — literals the reference shows that we also show
//   params / ret kind        — signature agreement (count; void / int / float)
//   structure                — gotos beyond the reference's, if/loop/switch counts
//   junk                     — ReverseMe-specific clutter: '...?', 'UNCERTAIN',
//                              'uninit', raw register names, '(...)', comments
//   lines                    — non-empty line ratio vs the reference
//   composite                — weighted 0..100 "would an agent prefer it" score
//
#include <string>
#include <vector>
#include <map>
#include <set>
#include <functional>
#include <random>
#include <fstream>
#include <sstream>
#include <cstdio>
#include <cmath>
#include <algorithm>
#include "rm_json.h"

namespace cmpx {

// ---------------------------------------------------------------- reference record
struct RefCall { uint32_t site = 0; int64_t target = -1; int nargs = -1; };
struct Ref {
    bool ok = false;
    std::string tool, name, proto, retType, code, error;
    uint32_t rva = 0, size = 0;
    int nparams = -1;
    std::vector<uint32_t> callees;
    std::vector<RefCall> calls;
    std::vector<std::string> strings;
    std::vector<int64_t> constants;
    std::map<std::string, uint32_t> names;   // identifier in pseudocode -> rva
    std::map<std::string, int> ctrl;
};

inline Ref RefFromJson(const rmjson::Value& v) {
    Ref r; r.ok = true;
    r.tool = v["tool"].str(); r.name = v["name"].str(); r.proto = v["proto"].str();
    r.retType = v["ret_type"].str(); r.code = v["pseudocode"].str();
    r.error = v["error"].isStr() ? v["error"].str() : "";
    r.rva = (uint32_t)v["rva"].num(); r.size = (uint32_t)v["size"].num();
    r.nparams = v["nparams"].isNum() ? (int)v["nparams"].num() : -1;
    for (auto& c : v["callees"].a) r.callees.push_back((uint32_t)c.num());
    for (auto& c : v["call_sites"].a) {
        RefCall rc; rc.site = (uint32_t)c["site_rva"].num();
        rc.target = c["target_rva"].isNum() ? (int64_t)c["target_rva"].num() : -1;
        rc.nargs = c["nargs"].isNum() ? (int)c["nargs"].num() : -1;
        r.calls.push_back(rc);
    }
    for (auto& s : v["strings"].a) r.strings.push_back(s.str());
    for (auto& c : v["constants"].a) r.constants.push_back((int64_t)c.num());
    for (auto& kv : v["names"].o) r.names[kv.first] = (uint32_t)kv.second.num();
    for (auto& kv : v["ctrl"].o) r.ctrl[kv.first] = (int)kv.second.num();
    if (!r.error.empty() && r.code.empty()) r.ok = false;
    return r;
}

// Load every line of a reference cache file (later lines win).
inline void LoadRefFile(const std::string& path, std::map<uint32_t, Ref>& out) {
    std::ifstream f(path); std::string line;
    while (std::getline(f, line)) {
        if (line.empty()) continue;
        rmjson::Value v; std::string err;
        if (!rmjson::Parse(line, v, err) || !v.isObj()) continue;
        Ref r = RefFromJson(v); out[r.rva] = r;
    }
}

// ---------------------------------------------------------------- text features
struct CallUse { std::string callee; int64_t rva = -1; int nargs = -1; };
struct Features {
    std::vector<CallUse> calls;
    std::set<std::string> strings;
    std::vector<int64_t> constants;
    int nparams = -1;
    std::string retType;
    std::map<std::string, int> ctrl;
    int junkUncertain = 0, junkUninit = 0, junkRegs = 0, junkPlaceholder = 0, comments = 0;
    int lines = 0;
};

inline bool IsIdStart(char c) { return isalpha((unsigned char)c) || c == '_'; }
inline bool IsId(char c) { return isalnum((unsigned char)c) || c == '_' || c == '$' || c == '@' || c == '?'; }

// Split code into (code-without-comments-and-strings, comments count, strings).
inline std::string StripCommentsAndStrings(const std::string& s, int& comments, std::set<std::string>& strs) {
    std::string o; o.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        if (s.compare(i, 2, "//") == 0) {
            // A trailing comment on a pure declaration line (`int v1; // rax`) is a storage note,
            // not clutter in the code; everything else counts.
            size_t ls = o.rfind('\n'); std::string pre = o.substr(ls == std::string::npos ? 0 : ls + 1);
            size_t e = pre.find_last_not_of(" \t");
            bool decl = e != std::string::npos && pre[e] == ';' && pre.find('=') == std::string::npos && pre.find('(') == std::string::npos;
            if (!decl) ++comments;
            while (i < s.size() && s[i] != '\n') ++i; continue; }
        if (s.compare(i, 2, "/*") == 0) { ++comments; size_t e = s.find("*/", i + 2); i = (e == std::string::npos) ? s.size() : e + 2; o += ' '; continue; }
        if (s[i] == '"' || (s[i] == 'L' && i + 1 < s.size() && s[i + 1] == '"' && (i == 0 || !IsId(s[i - 1])))) {
            if (s[i] == 'L') ++i;
            std::string lit; ++i;
            while (i < s.size() && s[i] != '"') {
                if (s[i] == '\\' && i + 1 < s.size()) {
                    char c = s[i + 1]; i += 2;
                    switch (c) { case 'n': lit += '\n'; break; case 't': lit += '\t'; break; case 'r': lit += '\r'; break;
                                 case '0': lit += '\0'; break; case 'x': { unsigned v = 0; int n = 0; while (n < 2 && i < s.size() && isxdigit((unsigned char)s[i])) { v = v * 16 + (unsigned)(isdigit((unsigned char)s[i]) ? s[i] - '0' : (tolower(s[i]) - 'a' + 10)); ++i; ++n; } lit += (char)v; break; }
                                 default: lit += c; }
                    continue;
                }
                if (s[i] == '\n') break;
                lit += s[i++];
            }
            if (i < s.size()) ++i;
            strs.insert(lit); o += "\"S\""; continue;
        }
        if (s[i] == '\'' ) {   // char literal
            size_t j = i + 1; while (j < s.size() && s[j] != '\'' && s[j] != '\n') { if (s[j] == '\\') ++j; ++j; }
            o += s.substr(i, std::min(j + 1, s.size()) - i); i = j + 1; continue;
        }
        o += s[i++];
    }
    return o;
}

inline int64_t AddrFromName(const std::string& id, uint64_t base) {
    static const char* pfx[] = { "sub_", "fn_", "FUN_", "j_sub_", "nullsub_", "LAB_", "loc_", "thunk_FUN_", nullptr };
    for (int i = 0; pfx[i]; ++i) {
        size_t n = strlen(pfx[i]);
        if (id.compare(0, n, pfx[i]) == 0 && id.size() > n) {
            std::string h = id.substr(n); if (h.size() < 5 || h.size() > 16) continue;
            bool ok = true; for (char c : h) if (!isxdigit((unsigned char)c)) ok = false;
            if (!ok) continue;
            uint64_t v = strtoull(h.c_str(), nullptr, 16);
            if (v >= base) v -= base;
            return (int64_t)v;
        }
    }
    return -1;
}

inline int CountTopLevelArgs(const std::string& code, size_t open, size_t& close) {
    int depth = 0; int args = 0; bool any = false; size_t i = open;
    for (; i < code.size(); ++i) {
        char c = code[i];
        if (c == '(' || c == '[' || c == '{') { if (depth++ == 0 && c == '(') continue; }
        else if (c == ')' || c == ']' || c == '}') { if (--depth == 0) break; }
        else if (c == ',' && depth == 1) { ++args; continue; }
        if (depth >= 1 && !isspace((unsigned char)c)) any = true;
    }
    close = i;
    std::string inner = code.substr(open + 1, i > open ? i - open - 1 : 0);
    std::string t; for (char c : inner) if (!isspace((unsigned char)c)) t += c;
    if (t == "..." ) return -1;
    if (!any || t.empty() || t == "void") return 0;
    return args + 1;
}

inline Features ExtractFeatures(const std::string& text, const std::map<std::string, uint32_t>& names, uint64_t base) {
    Features f;
    {   // junk markers (on the raw text including comments)
        auto cnt = [&](const char* needle) { int n = 0; size_t p = 0; while ((p = text.find(needle, p)) != std::string::npos) { ++n; p += strlen(needle); } return n; };
        f.junkUncertain = cnt("UNCERTAIN") + cnt("...?") + cnt("UNKNOWN") + cnt("unresolved");
        f.junkUninit = cnt("uninit");
    }
    std::string code = StripCommentsAndStrings(text, f.comments, f.strings);
    for (size_t i = 0, ls = 0; i <= code.size(); ++i)
        if (i == code.size() || code[i] == '\n') {
            bool ne = false; for (size_t j = ls; j < i; ++j) if (!isspace((unsigned char)code[j]) && code[j] != '{' && code[j] != '}') ne = true;
            if (ne) ++f.lines; ls = i + 1; }
    // signature: first '(' ... ')' before the first '{'
    size_t brace = code.find('{');
    if (brace != std::string::npos) {
        size_t sigOpen = code.find('(');
        if (sigOpen != std::string::npos && sigOpen < brace) {
            size_t close = 0; f.nparams = CountTopLevelArgs(code, sigOpen, close);
            size_t ls = code.rfind('\n', sigOpen); ls = (ls == std::string::npos) ? 0 : ls + 1;
            std::string head = code.substr(ls, sigOpen - ls);
            size_t e = head.find_last_not_of(" \t"); if (e != std::string::npos) head = head.substr(0, e + 1);
            size_t s = head.find_last_of(" \t*"); f.retType = (s == std::string::npos) ? "" : head.substr(0, s + 1);
            while (!f.retType.empty() && f.retType.back() == ' ') f.retType.pop_back();
            for (const char* cc : { "__fastcall", "__cdecl", "__stdcall", "__thiscall" }) {
                size_t p = f.retType.find(cc); if (p != std::string::npos) f.retType.erase(p, strlen(cc)); }
            while (!f.retType.empty() && f.retType.back() == ' ') f.retType.pop_back();
        }
    }
    std::string body = brace == std::string::npos ? code : code.substr(brace);
    static const std::set<std::string> kw = { "if", "while", "for", "switch", "return", "sizeof", "do", "else", "case", "goto", "break", "continue", "default" };
    static const std::set<std::string> regs = { "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","eax","ebx","ecx","edx","esi","edi","ebp","esp",
        "r8","r9","r10","r11","r12","r13","r14","r15","r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d","al","bl","cl","dl","ax","bx","cx","dx",
        "xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15" };
    for (size_t i = 0; i < body.size();) {
        char c = body[i];
        if (IsIdStart(c) && (i == 0 || !IsId(body[i - 1]))) {
            size_t j = i; while (j < body.size() && IsId(body[j])) ++j;
            std::string id = body.substr(i, j - i);
            if (kw.count(id)) f.ctrl[id]++;
            // a `p->field_1CC` member (dc --types) carries its byte offset: the constant the
            // reference prints as `(a1 + 0x1CC)` / `a1 + 460`
            if (id.size() > 6 && id.compare(0, 6, "field_") == 0 && i >= 1 && (body[i - 1] == '.' || (i >= 2 && body[i - 1] == '>' && body[i - 2] == '-')) &&
                id.find_first_not_of("0123456789ABCDEF", 6) == std::string::npos)
                f.constants.push_back((int64_t)strtoull(id.c_str() + 6, nullptr, 16));
            if (regs.count(id)) f.junkRegs++;
            size_t k = j; while (k < body.size() && (body[k] == ' ' || body[k] == '\t')) ++k;
            if (k < body.size() && body[k] == '(' && !kw.count(id)) {
                CallUse cu; cu.callee = id;
                auto it = names.find(id); cu.rva = it != names.end() ? (int64_t)it->second : AddrFromName(id, base);
                size_t close = 0; cu.nargs = CountTopLevelArgs(body, k, close);
                if (cu.nargs < 0) f.junkPlaceholder++;
                // skip casts like LOBYTE(...)/HIDWORD(...) and our own helper macros: they are not calls
                static const std::set<std::string> notCalls = { "LOBYTE","HIBYTE","LOWORD","HIWORD","LODWORD","HIDWORD","BYTE1","BYTE2","BYTE3","SLODWORD","SHIDWORD","SLOWORD","SLOBYTE","__PAIR64__","COERCE_FLOAT","COERCE_DOUBLE","COERCE_UNSIGNED_INT","CONCAT44","CONCAT71","SUB41","SUB81","SUB84","ZEXT48","SEXT48","CARRY4","CARRY8","SCARRY4","SBORROW4" };
                if (!notCalls.count(id)) f.calls.push_back(cu);
            }
            i = j; continue;
        }
        if (isdigit((unsigned char)c) && (i == 0 || !IsId(body[i - 1]))) {
            size_t j = i; bool hex = false;
            if (c == '0' && i + 1 < body.size() && (body[i + 1] == 'x' || body[i + 1] == 'X')) { hex = true; j += 2; while (j < body.size() && isxdigit((unsigned char)body[j])) ++j; }
            else { while (j < body.size() && isdigit((unsigned char)body[j])) ++j; }
            bool isFloat = !hex && j < body.size() && (body[j] == '.' || body[j] == 'e');
            std::string num = body.substr(i, j - i);
            while (j < body.size() && (IsId(body[j]) || body[j] == '.')) ++j;   // suffixes / float tails
            if (!isFloat) {
                uint64_t v = strtoull(num.c_str(), nullptr, hex ? 16 : 10);
                bool neg = false; size_t p = i; while (p > 0 && body[p - 1] == ' ') --p;
                if (p > 0 && body[p - 1] == '-') { size_t q = p - 1; while (q > 0 && body[q - 1] == ' ') --q;
                    char pc = q > 0 ? body[q - 1] : '(';
                    if (pc == '(' || pc == ',' || pc == '=' || pc == '<' || pc == '>' || pc == '?' || pc == ':' || pc == '[') neg = true; }
                f.constants.push_back(neg ? -(int64_t)v : (int64_t)v);
            }
            i = j; continue;
        }
        ++i;
    }
    // `do { } while` counts one `do` and one `while`: report while as loops-not-do
    if (f.ctrl.count("do")) f.ctrl["while"] -= std::min(f.ctrl["while"], f.ctrl["do"]);
    return f;
}

// ---------------------------------------------------------------- scoring
struct Score {
    double calleeRecall = 1, calleePrecision = 1, argAgree = 1, strRecall = 1, constRecall = 1;
    int paramOk = 1, retOk = 1;
    int gotos = 0, refGotos = 0, ifs = 0, loops = 0, switches = 0, refIfs = 0, refLoops = 0, refSwitches = 0;
    int junk = 0, comments = 0;
    double lineRatio = 1;
    double composite = 0;
    int nCallsRef = 0, nArgChecked = 0;
    std::string note;
};

inline int RetKind(const std::string& t) {
    std::string s = t; for (auto& c : s) c = (char)tolower((unsigned char)c);
    if (s.empty() || s == "void") return 0;
    if (s.find('*') != std::string::npos) return 1;
    if (s.find("float") != std::string::npos || s.find("double") != std::string::npos) return 2;
    return 1;
}

inline bool ConstEq(int64_t a, int64_t b) {
    if (a == b) return true;
    if (((uint64_t)a & 0xFFFFFFFFull) == ((uint64_t)b & 0xFFFFFFFFull)) return true;
    return false;
}

inline Score ScoreAgainst(const Features& ours, const Ref& ref, uint64_t base) {
    Score s;
    Features rf = ExtractFeatures(ref.code, ref.names, base);
    // callees: reference truth = targets of ref ctree call sites that are direct
    std::set<int64_t> R, O;
    for (auto& c : ref.calls) if (c.target >= 0) R.insert(c.target);
    for (auto& c : ours.calls) if (c.rva >= 0) O.insert(c.rva);
    // named callees we could not map to an address: match by name against the ref text calls
    std::set<std::string> refNamedCalls; for (auto& c : rf.calls) if (c.rva < 0) refNamedCalls.insert(c.callee);
    std::set<std::string> ourNamed; for (auto& c : ours.calls) if (c.rva < 0) ourNamed.insert(c.callee);
    size_t inter = 0; for (auto v : R) if (O.count(v)) ++inter;
    size_t interN = 0; for (auto& n : refNamedCalls) if (ourNamed.count(n)) ++interN;
    size_t rN = R.size() + refNamedCalls.size();
    size_t oAddr = 0; for (auto v : O) if (R.count(v) || true) ++oAddr;
    size_t oN = O.size() + interN;    // unmatched names on our side are not counted against precision (helper macros)
    s.calleeRecall = rN ? double(inter + interN) / rN : 1.0;
    s.calleePrecision = oN ? double(inter + interN) / oN : (rN ? 0.0 : 1.0);
    // argument counts: per target, multiset of counts
    std::map<int64_t, std::vector<int>> rc, oc;
    for (auto& c : ref.calls) if (c.target >= 0 && c.nargs >= 0) rc[c.target].push_back(c.nargs);
    for (auto& c : ours.calls) if (c.rva >= 0) oc[c.rva].push_back(c.nargs);
    int checked = 0, agree = 0;
    for (auto& kv : rc) {
        auto it = oc.find(kv.first); auto ov = it == oc.end() ? std::vector<int>{} : it->second;
        for (int n : kv.second) {
            ++checked;
            auto m = std::find(ov.begin(), ov.end(), n);
            if (m != ov.end()) { ++agree; ov.erase(m); }
        }
    }
    s.nArgChecked = checked; s.nCallsRef = (int)ref.calls.size();
    s.argAgree = checked ? double(agree) / checked : 1.0;
    // strings
    if (!ref.strings.empty()) {
        int hit = 0;
        for (auto& rs : ref.strings) {
            bool h = ours.strings.count(rs) != 0;
            if (!h) for (auto& os : ours.strings) if (!os.empty() && (os.find(rs) != std::string::npos || rs.find(os) == 0)) { h = true; break; }
            hit += h;
        }
        s.strRecall = double(hit) / ref.strings.size();
    }
    // constants (ignore 0/1/-1: present everywhere)
    std::vector<int64_t> rcs; for (auto v : ref.constants) if (v != 0 && v != 1 && v != -1) rcs.push_back(v);
    std::sort(rcs.begin(), rcs.end()); rcs.erase(std::unique(rcs.begin(), rcs.end()), rcs.end());
    if (!rcs.empty()) {
        int hit = 0;
        for (auto v : rcs) { bool h = false; for (auto o : ours.constants) if (ConstEq(o, v)) { h = true; break; } hit += h; }
        s.constRecall = double(hit) / rcs.size();
    }
    int rp = ref.nparams >= 0 ? ref.nparams : rf.nparams;
    s.paramOk = (ours.nparams == rp) ? 1 : 0;
    s.retOk = RetKind(ours.retType) == RetKind(ref.retType.empty() ? rf.retType : ref.retType) ? 1 : 0;
    auto g = [](const std::map<std::string, int>& m, const char* k) { auto it = m.find(k); return it == m.end() ? 0 : it->second; };
    s.gotos = g(ours.ctrl, "goto"); s.refGotos = ref.ctrl.count("goto") ? ref.ctrl.at("goto") : g(rf.ctrl, "goto");
    s.ifs = g(ours.ctrl, "if"); s.loops = g(ours.ctrl, "while") + g(ours.ctrl, "for") + g(ours.ctrl, "do"); s.switches = g(ours.ctrl, "switch");
    auto rg = [&](const char* k) { return ref.ctrl.count(k) ? ref.ctrl.at(k) : g(rf.ctrl, k); };
    s.refIfs = rg("if"); s.refLoops = rg("while") + rg("for") + rg("do"); s.refSwitches = rg("switch");
    s.junk = ours.junkUncertain + ours.junkUninit + ours.junkRegs + ours.junkPlaceholder;
    s.comments = ours.comments;
    s.lineRatio = rf.lines ? double(ours.lines) / rf.lines : 1.0;
    // composite
    double f1 = (s.calleeRecall + s.calleePrecision) > 0 ? 2 * s.calleeRecall * s.calleePrecision / (s.calleeRecall + s.calleePrecision) : 0;
    double structure = 1.0 / (1.0 + std::max(0, s.gotos - s.refGotos));
    if (s.refSwitches > 0 && s.switches == 0) structure *= 0.5;
    if (s.refLoops > 0 && s.loops == 0) structure *= 0.75;
    double junkS = 1.0 / (1.0 + (s.junk + std::max(0, s.comments - 2) / 2.0) / 4.0);
    double lines = s.lineRatio <= 1.25 ? 1.0 : 1.0 / (s.lineRatio - 0.25);
    s.composite = 25 * f1 + 20 * s.argAgree + 8 * s.strRecall + 8 * s.constRecall + 8 * s.paramOk + 4 * s.retOk
                + 12 * structure + 10 * junkS + 5 * lines;
    return s;
}

// ---------------------------------------------------------------- aggregation
struct Agg {
    int n = 0;
    double calleeRecall = 0, calleePrecision = 0, argAgree = 0, strRecall = 0, constRecall = 0, paramOk = 0, retOk = 0;
    double gotos = 0, refGotos = 0, junk = 0, comments = 0, lineRatio = 0, composite = 0, switchHit = 0, switchN = 0, loopHit = 0, loopN = 0;
    void add(const Score& s) {
        ++n; calleeRecall += s.calleeRecall; calleePrecision += s.calleePrecision; argAgree += s.argAgree;
        strRecall += s.strRecall; constRecall += s.constRecall; paramOk += s.paramOk; retOk += s.retOk;
        gotos += s.gotos; refGotos += s.refGotos; junk += s.junk; comments += s.comments;
        lineRatio += std::min(s.lineRatio, 10.0); composite += s.composite;
        if (s.refSwitches) { switchN++; switchHit += s.switches > 0; }
        if (s.refLoops) { loopN++; loopHit += s.loops > 0; }
    }
    rmjson::Object json() const {
        double d = n ? n : 1; rmjson::Object o;
        o["n"] = n; o["callee_recall"] = calleeRecall / d; o["callee_precision"] = calleePrecision / d;
        o["arg_agree"] = argAgree / d; o["string_recall"] = strRecall / d; o["const_recall"] = constRecall / d;
        o["param_ok"] = paramOk / d; o["ret_ok"] = retOk / d; o["gotos_per_fn"] = gotos / d; o["ref_gotos_per_fn"] = refGotos / d;
        o["junk_per_fn"] = junk / d; o["comments_per_fn"] = comments / d; o["line_ratio"] = lineRatio / d; o["composite"] = composite / d;
        o["switch_recovered"] = switchN ? switchHit / switchN : 1.0; o["loop_recovered"] = loopN ? loopHit / loopN : 1.0;
        return o;
    }
};

inline std::string Pct(double v) { char b[32]; snprintf(b, sizeof b, "%5.1f%%", v * 100); return b; }
inline std::string Fx(double v, int p = 2) { char b[32]; snprintf(b, sizeof b, "%.*f", p, v); return b; }

inline void PrintAggTable(const std::vector<std::pair<std::string, Agg>>& cols) {
    struct Row { const char* label; std::function<std::string(const Agg&)> f; };
    auto d = [](const Agg& a) { return a.n ? (double)a.n : 1.0; };
    std::vector<Row> rows = {
        { "functions",        [&](const Agg& a) { return std::to_string(a.n); } },
        { "composite (0-100)",[&](const Agg& a) { return Fx(a.composite / d(a), 1); } },
        { "callee recall",    [&](const Agg& a) { return Pct(a.calleeRecall / d(a)); } },
        { "callee precision", [&](const Agg& a) { return Pct(a.calleePrecision / d(a)); } },
        { "call-arg agree",   [&](const Agg& a) { return Pct(a.argAgree / d(a)); } },
        { "string recall",    [&](const Agg& a) { return Pct(a.strRecall / d(a)); } },
        { "const recall",     [&](const Agg& a) { return Pct(a.constRecall / d(a)); } },
        { "param count ok",   [&](const Agg& a) { return Pct(a.paramOk / d(a)); } },
        { "ret kind ok",      [&](const Agg& a) { return Pct(a.retOk / d(a)); } },
        { "switch recovered", [&](const Agg& a) { return a.switchN ? Pct(a.switchHit / a.switchN) : std::string("   n/a"); } },
        { "loop recovered",   [&](const Agg& a) { return a.loopN ? Pct(a.loopHit / a.loopN) : std::string("   n/a"); } },
        { "gotos / fn",       [&](const Agg& a) { return Fx(a.gotos / d(a)) + " (ref " + Fx(a.refGotos / d(a)) + ")"; } },
        { "junk / fn",        [&](const Agg& a) { return Fx(a.junk / d(a)); } },
        { "comments / fn",    [&](const Agg& a) { return Fx(a.comments / d(a)); } },
        { "line ratio",       [&](const Agg& a) { return Fx(a.lineRatio / d(a)); } },
    };
    printf("%-20s", "metric"); for (auto& c : cols) printf(" | %-24s", c.first.c_str()); printf("\n");
    printf("%-20s", "--------------------"); for (size_t i = 0; i < cols.size(); ++i) printf(" | %-24s", "------------------------"); printf("\n");
    for (auto& r : rows) { printf("%-20s", r.label); for (auto& c : cols) printf(" | %-24s", r.f(c.second).c_str()); printf("\n"); }
}

// side-by-side columns
inline void SideBySide(const std::vector<std::pair<std::string, std::string>>& panes, int width) {
    std::vector<std::vector<std::string>> L;
    for (auto& p : panes) {
        std::vector<std::string> v; std::istringstream is(p.second); std::string line;
        while (std::getline(is, line)) {
            for (auto& c : line) if (c == '\t') c = ' ';
            while ((int)line.size() > width) { v.push_back(line.substr(0, width)); line = "  " + line.substr(width); }
            v.push_back(line);
        }
        L.push_back(v);
    }
    for (size_t i = 0; i < panes.size(); ++i) { std::string h = "== " + panes[i].first + " "; h.resize(width, '='); printf("%s%s", i ? " | " : "", h.c_str()); }
    printf("\n");
    size_t n = 0; for (auto& v : L) n = std::max(n, v.size());
    for (size_t r = 0; r < n; ++r) {
        for (size_t i = 0; i < L.size(); ++i) { std::string s = r < L[i].size() ? L[i][r] : ""; s.resize(width, ' '); printf("%s%s", i ? " | " : "", s.c_str()); }
        printf("\n");
    }
}

} // namespace cmpx
