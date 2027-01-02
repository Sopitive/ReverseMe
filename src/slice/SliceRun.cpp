// slice/SliceRun.cpp -- see SliceRun.h. Also decides what a direct callee can do to memory, from its own code.
#include "slice/SliceRun.h"
#include "slice/Slice.h"
#include "dc/Bridge.h"
#include "dc/Dc.h"
#include "rm_json.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace slicer {
using namespace dc;

namespace {

std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
bool Number(const std::string& s, uint64_t& v) {
    if (s.empty() || !isxdigit((unsigned char)s[0])) return false;
    char* e = nullptr; v = strtoull(s.c_str(), &e, 16); return e && !*e;
}

// Does a callee write or read memory that outlives its own frame? Small functions only, a few calls deep; anything else may do both.
class Effects {
public:
    explicit Effects(Decompiler& d) : d_(d) {}
    Callee callee(const Expr& c) {
        Callee r; r.effect = of(c);
        if (!c.name.empty() || c.a.empty() || c.a[0]->op != Op::Global) return r;
        const uint32_t rva = (uint32_t)c.a[0]->k; const Summary* s = d_.summary(rva, d_.maxDepth);
        if (!s || !s->known || s->variadic) return r;
        bool any = false; for (auto& p : s->params) any |= p.extent != 0;
        if (any && plain(rva, 0)) for (auto& p : s->params) r.bytes.push_back(p.extent);
        return r;
    }
private:
    unsigned of(const Expr& c) {
        const std::string n = c.name.rfind("__imp_", 0) == 0 ? c.name.substr(6) : c.name;
        if (!n.empty()) return byName(n);
        return c.a.empty() || c.a[0]->op != Op::Global ? kWrites | kReads : of((uint32_t)c.a[0]->k, 0);
    }
    Decompiler& d_; std::map<uint32_t, unsigned> memo_; std::map<uint32_t, bool> plain_; int budget_ = 300;
    // ParamInfo::extent does not look at repeated string instructions: believed only where neither the callee nor what it hands a
    // pointer on to has one
    bool plain(uint32_t rva, int depth) {
        if (auto it = plain_.find(rva); it != plain_.end()) return it->second;
        plain_[rva] = false;
        const RuntimeFn* rf = d_.image().pdataAt(rva);
        if (depth > 3 || budget_-- <= 0 || (rf && rf->end - rf->begin > 4096)) return false;
        Function fn; std::string e;
        if (!d_.analyze(rva, fn, e, d_.maxDepth)) return false;
        bool ok = true;
        std::function<void(const EP&)> look = [&](const EP& x) {
            if (!x || !ok) return;
            if (x->op == Op::Call && x->a.size() > 1 && x->a[0]->op == Op::Global) {
                const Summary* s = d_.summary((uint32_t)x->a[0]->k, d_.maxDepth); bool any = false;
                if (s) for (auto& p : s->params) any |= p.extent != 0;
                if (any && !plain((uint32_t)x->a[0]->k, depth + 1)) ok = false;
            }
            for (auto& k : x->a) look(k);
        };
        for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) { if (s.k == SK::Asm) ok = false; look(s.val); look(s.addr); } look(B.t.cond); look(B.t.retVal); look(B.t.retXmm); look(B.t.idx); }
        return plain_[rva] = ok;
    }
    static unsigned byName(const std::string& n) {
        static const std::set<std::string> pure = { "sqrtf", "sinf", "cosf", "tanf", "acosf", "asinf", "atanf", "atan2f", "floorf", "ceilf", "fabsf", "abs", "labs", "sqrt", "sin", "cos", "tan", "acos",
            "asin", "atan", "atan2", "floor", "ceil", "fabs" };
        static const std::set<std::string> reads = { "strlen", "wcslen", "strcmp", "strncmp", "wcscmp", "wcsncmp", "memcmp", "strchr", "strrchr", "strstr", "wcschr", "wcsrchr", "wcsstr", "memchr", "lstrlenA", "lstrlenW" };
        return pure.count(n) ? 0 : reads.count(n) ? kReads : kWrites | kReads;
    }
    unsigned of(uint32_t rva, int depth) {
        if (auto it = memo_.find(rva); it != memo_.end()) return it->second;
        memo_[rva] = kWrites | kReads;                     // (also while it is being looked at: a recursive call)
        const RuntimeFn* rf = d_.image().pdataAt(rva);
        if (depth > 3 || budget_-- <= 0 || (rf && rf->end - rf->begin > 1024)) return kWrites | kReads;
        Function fn; std::string e;
        if (!d_.analyze(rva, fn, e, d_.maxDepth)) return kWrites | kReads;
        unsigned f = 0;
        auto own = [](const EP& a) { return PlaceOf(a, [](int v) { return v; }).k == Place::Frame; };
        std::function<void(const EP&)> look = [&](const EP& x) {
            if (!x || f == (kWrites | kReads)) return;
            if (x->op == Op::Load && !own(x->a[0]) && !IsReadOnlyLoad(x)) f |= kReads;
            if (x->op == Op::Intrin && (x->name.rfind("__readgs", 0) == 0 || x->name.rfind("__readfs", 0) == 0)) f |= kReads;
            if (x->op == Op::Intrin && !x->name.empty() && x->name[0] == '!') f |= kWrites | kReads;
            if (x->op == Op::Call) f |= !x->name.empty() ? byName(x->name.rfind("__imp_", 0) == 0 ? x->name.substr(6) : x->name)
                                     : !x->a.empty() && x->a[0]->op == Op::Global ? of((uint32_t)x->a[0]->k, depth + 1) : kWrites | kReads;
            for (auto& k : x->a) look(k);
        };
        for (auto& B : fn.b) {
            if (B.dead) continue;
            if (B.t.k != TK::Jmp && B.t.k != TK::Br && B.t.k != TK::Ret && B.t.k != TK::Switch) f |= kWrites | kReads;
            for (auto& s : B.st) {
                if (s.k == SK::Asm || (s.k == SK::Call && !s.val)) f |= kWrites | kReads;
                if (s.k == SK::Store && !own(s.addr)) f |= kWrites;
                ForEachExpr(s, [&](EP& x) { look(x); });
            }
            ForEachExpr(B.t, [&](EP& x) { look(x); });
        }
        return memo_[rva] = f;
    }
};

std::string List(const std::vector<std::string>& v) { std::string o; for (auto& s : v) o += (o.empty() ? "" : ", ") + s; return o; }

} // namespace

EffectFn CalleeFacts(Decompiler& d) { auto fx = std::make_shared<Effects>(d); return [fx](const Expr& c) { return fx->callee(c); }; }

bool Parse(int argc, char** argv, Options& o, std::string& err) {
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        auto value = [&](std::string& v) { if (i + 1 >= argc || !strncmp(argv[i + 1], "--", 2)) { err = a + " needs a value"; return false; } v = argv[++i]; return true; };
        std::string n;
        if (a == "--at") { if (!value(o.at)) return false; }
        else if (a == "--var") { if (!value(o.var)) return false; }
        else if (a == "--to") { if (!value(o.to)) return false; }
        else if (a == "--dll") { if (!value(o.dll)) return false; }
        else if (a == "--line") { if (!value(n)) return false; o.line = atoi(n.c_str()); if (o.line <= 0) { err = "--line: expected a line number, got '" + n + "'"; return false; } }
        else if (a == "--forward") o.forward = true;
        else if (a == "--backward") o.forward = false;
        else if (a == "--json") o.json = true;
        else if (a == "--no-class") o.noClass = true;
        else if (a == "--no-user-types") o.noUserTypes = true;
        else if (a == "--no-project") o.noProject = true;
        else if (a.rfind("--", 0) == 0) { err = "unknown option " + a; return false; }
        else pos.push_back(a);
    }
    if (!pos.empty()) { const size_t plus = pos[0].find('+'); o.module = pos[0].substr(0, plus); if (plus != std::string::npos) pos.insert(pos.begin() + 1, pos[0].substr(plus + 1)); }
    if (pos.size() == 1 && !o.at.empty() && o.at[0] != '+') pos.push_back(o.at);   // the function that holds the address
    if (pos.size() != 2) { err = pos.size() < 2 ? "expected a module and a function" : "one function at a time"; return false; }
    o.fn = pos[1];
    if (o.at.empty() && o.var.empty() && o.to.empty() && !o.line) { err = "say what to slice for: --at <address>, --to <callee>, --var <name> or --line <n>"; return false; }
    if ((!o.at.empty()) + (!o.to.empty()) + (o.line > 0) > 1) { err = "--at, --to and --line name the same thing: give one"; return false; }
    if (!o.to.empty() && !o.var.empty()) { err = "--var goes with --at or --line, not with --to"; return false; }
    return true;
}

int Run(const Options& o, const Where& w, std::string& out, std::string& err) {
    Request q; q.forward = o.forward; q.line = o.line ? o.line - w.offset : 0; q.var = o.var;
    if (o.line && q.line <= 0) { err = "line " + std::to_string(o.line) + " is above the function's own text"; return 1; }
    if (!o.at.empty()) {
        uint64_t v = 0; const bool rel = o.at[0] == '+';
        if (!Number(rel ? o.at.substr(1) : o.at, v)) { err = "--at: not an address: " + o.at; return 1; }
        q.haveAt = true; q.at = rel ? w.base + w.rva + v : v < w.base ? w.base + v : v;
    }
    if (!o.to.empty()) { q.haveTo = true; q.to = o.to; q.toRva = w.to; if (w.to && w.name) { std::string n = w.name(w.to); if (!n.empty()) q.to = n; } }
    LineMap lm; std::string text, why; Result r; bool done = false, ok = false;
    const std::function<void(const PrintedFn&)> cb = [&](const PrintedFn& p) {
        done = true;
        if (p.d.image().ppc()) { why = "PowerPC images are not supported"; return; }
        ok = Slice(p, lm, q, CalleeFacts(p.d), r, why);
    };
    if (!dcbridge::DecompileLineMap(w.pe, w.rva, w.name, w.name, text, err, lm, nullptr, &cb)) { if (err.empty()) err = "cannot decompile " + Hex(w.rva); return 3; }
    if (!done) { err = "the decompiler printed no text to slice"; return 3; }
    if (!ok) { err = why; return 1; }

    const std::string target = !o.to.empty() ? "calls of " + q.to : (!o.var.empty() ? o.var + (q.haveAt || o.line ? " at " : "") : std::string()) + (q.haveAt ? Hex(q.at) : o.line ? "line " + std::to_string(o.line) : "");
    std::vector<std::string> notes = r.notes;
    if (!o.forward && r.calls) notes.push_back(std::to_string(r.calls) + " line(s) with a call are left out: taken to return normally");
    if (!o.forward && r.loops) notes.push_back(std::to_string(r.loops) + " loop(s) are left out: taken to end");
    if (o.json) {
        out = "{\"module\":\"" + rmjson::Esc(o.module) + "\",\"rva\":\"" + Hex(w.rva) + "\",\"va\":\"" + Hex(w.base + w.rva) + "\",\"direction\":\"" + (o.forward ? "forward" : "backward") +
              "\",\"target\":\"" + rmjson::Esc(target) + "\",\"target_lines\":[";
        for (size_t i = 0; i < r.targets.size(); ++i) out += (i ? "," : "") + std::to_string(r.targets[i] + w.offset);
        out += "],\"shown\":" + std::to_string(r.shown) + ",\"total\":" + std::to_string(r.total) + ",\"uncertain\":" + std::to_string(r.uncertain) + ",\"inputs\":[";
        for (size_t i = 0; i < r.inputs.size(); ++i) out += std::string(i ? "," : "") + "\"" + rmjson::Esc(r.inputs[i]) + "\"";
        out += "],\"notes\":[";
        for (size_t i = 0; i < notes.size(); ++i) out += std::string(i ? "," : "") + "\"" + rmjson::Esc(notes[i]) + "\"";
        out += "],\"lines\":" + Json(text, r, lm, w.offset) + "}\n";
        return 0;
    }
    out = "// slice " + std::string(o.forward ? "forward from " : "back from ") + target + ": " + std::to_string(r.shown) + " of " + std::to_string(r.total) + " lines shown";
    out += r.uncertain ? ", " + std::to_string(r.uncertain) + " of them kept because uncertain (marked /*?*/)\n" : "\n";
    if (!r.inputs.empty()) out += "// depends on the caller's " + List(r.inputs) + "\n";
    for (auto& n : notes) out += "// note: " + n + "\n";
    out += Render(text, r);
    return 0;
}

} // namespace slicer
