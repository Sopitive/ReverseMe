// live/AutoAsm.cpp -- see AutoAsm.h.
#include "live/AutoAsm.h"
#include "live/Asm.h"
#include "live/Expr.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <set>

namespace liveaa {
namespace {

std::string Lower(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }
std::string Trim(const std::string& s) { size_t a = s.find_first_not_of(" \t\r"), b = s.find_last_not_of(" \t\r"); return a == std::string::npos ? "" : s.substr(a, b - a + 1); }
std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }
bool IdChar(char c) { return isalnum((unsigned char)c) || c == '_'; }

struct SLine { int no = 0; std::string text; int sec = 0; };   // sec: 0 both, 1 [ENABLE], 2 [DISABLE]

// The script's lines without comments, with their line numbers and sections.
bool Lines(const std::string& s, std::vector<SLine>& out, Diag& err) {
    std::string cur; int line = 1, sec = 0; bool brace = false; char q = 0;
    auto push = [&] {
        std::string t = Trim(cur), lo = Lower(t); cur.clear();
        if (lo == "[enable]") sec = 1; else if (lo == "[disable]") sec = 2;
        else if (!t.empty()) out.push_back({ line, t, sec });
        ++line;
    };
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (brace) { if (c == '}') brace = false; else if (c == '\n') push(); continue; }
        if (q) { cur += c; if (c == q) q = 0; else if (c == '\n') { cur.pop_back(); q = 0; push(); } continue; }
        if (c == '\'' || c == '"') { q = c; cur += c; continue; }
        if (c == '/' && i + 1 < s.size() && s[i + 1] == '/') { while (i + 1 < s.size() && s[i + 1] != '\n') ++i; continue; }
        if (c == '{') {
            if (i + 1 < s.size() && s[i + 1] == '$') {   // {$lua} / {$asm} / {$strict} ...
                size_t e = s.find('}', i); std::string d = Lower(s.substr(i, e == std::string::npos ? std::string::npos : e - i + 1));
                if (d.compare(0, 5, "{$lua") == 0) { err = { line, "Lua sections ({$lua}) are not supported yet" }; return false; }
                if (e == std::string::npos) break;
                i = e; continue;
            }
            brace = true; continue;
        }
        if (c == '\n') { push(); continue; }
        cur += c;
    }
    push();
    return true;
}

// Top-level comma split (quotes and brackets kept whole).
std::vector<std::string> Args(const std::string& s) {
    std::vector<std::string> v; std::string cur; int depth = 0; char q = 0;
    for (char c : s) {
        if (q) { cur += c; if (c == q) q = 0; continue; }
        if (c == '\'' || c == '"') { q = c; cur += c; continue; }
        if (c == '(' || c == '[') ++depth; if (c == ')' || c == ']') --depth;
        if (c == ',' && depth == 0) { v.push_back(Trim(cur)); cur.clear(); } else cur += c;
    }
    if (!Trim(cur).empty() || !v.empty()) v.push_back(Trim(cur));
    return v;
}

// "name(args)" -> name (lower) and args; false = not a directive form.
bool Directive(const std::string& t, std::string& name, std::vector<std::string>& args) {
    size_t p = t.find('(');
    if (p == std::string::npos || t.back() != ')') return false;
    name = Lower(Trim(t.substr(0, p)));
    if (name.empty() || !std::all_of(name.begin(), name.end(), IdChar)) return false;
    args = Args(t.substr(p + 1, t.size() - p - 2));
    return true;
}

// Whole-word replacement outside quotes (define).
std::string Substitute(const std::string& t, const std::vector<std::pair<std::string, std::string>>& defs) {
    if (defs.empty()) return t;
    std::string out; char q = 0;
    for (size_t i = 0; i < t.size();) {
        char c = t[i];
        if (q) { out += c; if (c == q) q = 0; ++i; continue; }
        if (c == '\'' || c == '"') { q = c; out += c; ++i; continue; }
        if (IdChar(c) && (i == 0 || !IdChar(t[i - 1]))) {
            size_t j = i; while (j < t.size() && IdChar(t[j])) ++j;
            std::string w = t.substr(i, j - i), lw = Lower(w);
            const std::string* rep = nullptr;
            for (auto it = defs.rbegin(); it != defs.rend(); ++it) if (it->first == lw) { rep = &it->second; break; }
            out += rep ? *rep : w; i = j; continue;
        }
        out += c; ++i;
    }
    return out;
}

// "48 8B ?? 05", "488B??05", "48 8b * 05" -> bytes + mask.
bool Pattern(const std::string& s0, std::vector<uint8_t>& b, std::vector<uint8_t>& m) {
    b.clear(); m.clear();
    std::string s = s0; if (s.size() >= 2 && (s[0] == '\'' || s[0] == '"') && s.back() == s[0]) s = s.substr(1, s.size() - 2);
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && isspace((unsigned char)s[i])) ++i;
        if (i >= s.size()) break;
        std::string tok; while (i < s.size() && !isspace((unsigned char)s[i])) tok += s[i++];
        if (tok == "*" || tok == "?") { b.push_back(0); m.push_back(0); continue; }
        if (tok.size() % 2) return false;
        for (size_t k = 0; k < tok.size(); k += 2) {
            std::string pr = tok.substr(k, 2);
            if (pr == "??" || pr == "**") { b.push_back(0); m.push_back(0); continue; }
            if (!isxdigit((unsigned char)pr[0]) || !isxdigit((unsigned char)pr[1])) return false;
            b.push_back((uint8_t)strtoul(pr.c_str(), nullptr, 16)); m.push_back(1);
        }
    }
    return !b.empty();
}

std::string Name(const std::string& a) {   // alloc(newmem,...) / label("x") -> the bare name
    std::string t = Trim(a);
    if (t.size() >= 2 && (t[0] == '"' || t[0] == '\'') && t.back() == t[0]) t = t.substr(1, t.size() - 2);
    return t;
}
bool ValidName(const std::string& n) { return !n.empty() && !isdigit((unsigned char)n[0]) && std::all_of(n.begin(), n.end(), [](char c) { return IdChar(c) || c == '.' || c == '@'; }); }

struct Code { int no = 0; std::string text; bool addr = false; std::string name; bool readmem = false; };

class Runner {
public:
    Runner(const Host& h, State& st, Out& out, bool dry) : h_(h), st_(st), out_(out), dry_(dry) {}

    bool run(const std::string& script, bool enable) {
        std::vector<SLine> all; Diag d;
        if (!Lines(script, all, d)) return fail(d.line, d.msg);
        bool sections = std::any_of(all.begin(), all.end(), [](const SLine& l) { return l.sec != 0; }) || HasSections(script);
        if (!enable && !sections) return revertAll();
        int want = enable ? 1 : 2;
        std::vector<std::pair<std::string, std::string>> defs;
        std::vector<SLine> lines;
        for (auto& l : all) {
            if (l.sec != 0 && l.sec != want) continue;
            SLine x = l; x.text = Substitute(l.text, defs);
            std::string dn; std::vector<std::string> da;
            if (Directive(x.text, dn, da) && dn == "define") {
                if (da.size() != 2 || !ValidName(Name(da[0]))) return fail(x.no, "define(name, text)");
                defs.push_back({ Lower(Name(da[0])), da[1] });
                continue;
            }
            lines.push_back(x);
        }
        // directives
        struct AllocReq { int no; std::string name, size, near; bool global; };
        std::vector<AllocReq> allocs; std::vector<std::pair<int, std::vector<std::string>>> asserts, regs, unregs, deallocs;
        std::vector<Code> code;
        for (auto& l : lines) {
            std::string dn; std::vector<std::string> a;
            if (!Directive(l.text, dn, a)) {
                std::string t = l.text;
                if (t.back() == ':' && t.find(' ') == std::string::npos) { code.push_back({ l.no, t, true, Trim(t.substr(0, t.size() - 1)) }); continue; }
                if (t.back() == ':') { code.push_back({ l.no, t, true, Trim(t.substr(0, t.size() - 1)) }); continue; }
                code.push_back({ l.no, t });
                continue;
            }
            if (dn == "alloc" || dn == "globalalloc") {
                if (a.size() < 2 || a.size() > 3 || !ValidName(Name(a[0]))) return fail(l.no, dn + "(name, size[, near address])");
                allocs.push_back({ l.no, Name(a[0]), a[1], a.size() == 3 ? a[2] : "", dn == "globalalloc" });
            } else if (dn == "label") {
                if (a.empty()) return fail(l.no, "label(name)");
                for (auto& x : a) { if (!ValidName(Name(x))) return fail(l.no, "not a name: " + x); labels_.insert(Lower(Name(x))); labelLine_[Lower(Name(x))] = l.no; labelName_[Lower(Name(x))] = Name(x); }
            } else if (dn == "aobscan" || dn == "aobscanmodule" || dn == "aobscanregion") {
                if (!aobscan(l.no, dn, a)) return false;
            } else if (dn == "registersymbol") regs.push_back({ l.no, a });
            else if (dn == "unregistersymbol") unregs.push_back({ l.no, a });
            else if (dn == "dealloc") deallocs.push_back({ l.no, a });
            else if (dn == "assert") asserts.push_back({ l.no, a });
            else if (dn == "fullaccess") { /* writes go through the kernel (page protection does not stop them) */ }
            else if (dn == "readmem") code.push_back({ l.no, l.text, false, "", true });
            else if (dn == "createthread" || dn == "createthreadandwait" || dn == "loadlibrary" || dn == "luacall" || dn == "loadbinary" || dn == "include")
                return fail(l.no, dn + "() is not supported yet");
            else code.push_back({ l.no, l.text });   // an instruction with parentheses: the assembler decides
        }
        // allocations (their `near` may name an AOB result or a define)
        for (auto& r : allocs) {
            uint64_t size = 0, near = 0; std::string e;
            if (!eval(r.size, size, e) || !size) return failAll(r.no, "alloc size: " + (e.empty() ? std::string("must be more than 0") : e));
            if (!r.near.empty() && !eval(r.near, near, e)) return failAll(r.no, "alloc near: " + e);
            uint64_t at = 0;
            if (!h_.alloc(size, !r.near.empty(), near, dry_, at, e)) return failAll(r.no, "alloc(" + r.name + "): " + e);
            Alloc al{ r.name, at, size };
            made_.push_back(al); out_.allocs.push_back(al);
            local_[Lower(r.name)] = at;
            if (r.global) regs.push_back({ r.no, { r.name } });
            if (!r.near.empty() && (at > near + 0x7FFF0000ull || near > at + 0x7FFF0000ull)) out_.log.push_back(r.name + " is more than 2 GB from " + r.near + " (nothing free nearer): jumps between them use the 14-byte absolute form, and [address] operands go through a scratch register");
        }
        for (auto& [no, a] : asserts) {
            uint64_t at = 0; std::string e; std::vector<uint8_t> p, m;
            if (a.size() != 2) return failAll(no, "assert(address, bytes)");
            if (!eval(a[0], at, e)) return failAll(no, "assert: " + e);
            if (!Pattern(a[1], p, m)) return failAll(no, "assert: not a byte pattern: " + a[1]);
            std::vector<uint8_t> now(p.size());
            if (h_.read(at, now.data(), now.size()) != now.size()) return failAll(no, "assert: cannot read " + Hex(at));
            for (size_t i = 0; i < p.size(); ++i) if (m[i] && now[i] != p[i]) return failAll(no, "assert failed: the bytes at " + Hex(at) + " are not " + a[1] + " (another version of the program, or already patched)");
        }
        for (auto& [no, a] : deallocs) {
            for (auto& x : a) {
                std::string n = Lower(Name(x));
                bool known = std::any_of(st_.allocs.begin(), st_.allocs.end(), [&](const Alloc& z) { return Lower(z.name) == n; }) || std::any_of(made_.begin(), made_.end(), [&](const Alloc& z) { return Lower(z.name) == n; });
                if (!known) return failAll(no, "dealloc(" + Name(x) + "): no allocation of that name in this script");
            }
        }
        if (!place(code)) return rollback();
        for (auto& l : labels_) if (!placed_.count(l)) return failAll(labelLine_[l], "label(" + labelName_[l] + ") is declared but no line places it (" + labelName_[l] + ":)");
        for (auto& [no, a] : regs) for (auto& x : a) { uint64_t v; if (!lookup(Name(x), v) && !h_.resolve(Name(x), v)) return failAll(no, "registersymbol: unknown name " + Name(x)); }
        // write
        std::vector<Write> done;
        for (auto& b : out_.blocks) {
            if (dry_) continue;
            Write w; w.addr = b.addr; w.now = b.bytes; w.line = b.line; w.orig.resize(b.bytes.size());
            std::string e;
            if (h_.read(b.addr, w.orig.data(), w.orig.size()) != w.orig.size()) { undo(done); return failAll(b.line, "cannot read " + Hex(b.addr)); }
            if (!h_.write(b.addr, b.bytes.data(), b.bytes.size(), e)) { undo(done); return failAll(b.line, "cannot write " + std::to_string(b.bytes.size()) + " byte(s) at " + Hex(b.addr) + (e.empty() ? "" : ": " + e)); }
            done.push_back(w);
        }
        // symbols, frees
        for (auto& [no, a] : regs) for (auto& x : a) {
            uint64_t v = 0; std::string n = Name(x); if (!lookup(n, v)) h_.resolve(n, v);
            if (!dry_) h_.reg(n, v);
            if (std::find(st_.registered.begin(), st_.registered.end(), n) == st_.registered.end()) st_.registered.push_back(n);
        }
        for (auto& [no, a] : unregs) for (auto& x : a) {
            std::string n = Name(x);
            if (!dry_) h_.unreg(n);
            st_.registered.erase(std::remove_if(st_.registered.begin(), st_.registered.end(), [&](const std::string& z) { return Lower(z) == Lower(n); }), st_.registered.end());
        }
        for (auto& [no, a] : deallocs) for (auto& x : a) {
            std::string n = Lower(Name(x));
            for (auto* list : { &st_.allocs, &made_ }) {
                for (auto it = list->begin(); it != list->end();) {
                    if (Lower(it->name) == n) { if (!dry_) h_.free(it->addr, it->size); it = list->erase(it); } else ++it;
                }
            }
        }
        if (enable) {
            for (auto& [k, v] : local_) st_.syms[k] = v;
            for (auto& [k, v] : placed_) st_.syms[k] = v;
            for (auto& a : made_) st_.allocs.push_back(a);
            for (auto& w : done) st_.writes.push_back(w);
        } else {
            for (auto& a : st_.allocs) out_.log.push_back(a.name + " (" + Hex(a.addr) + ") stays allocated: the [DISABLE] section has no dealloc(" + a.name + ")");
            st_ = State{};
        }
        out_.ok = true;
        return true;
    }

private:
    const Host& h_; State& st_; Out& out_; bool dry_;
    std::map<std::string, uint64_t> local_;        // allocations, AOB results (lower-case)
    std::set<std::string> labels_; std::map<std::string, int> labelLine_; std::map<std::string, std::string> labelName_;
    std::map<std::string, uint64_t> placed_;       // label addresses, final pass
    std::vector<Alloc> made_;                      // this run's allocations (freed again on a failure)

    bool fail(int line, const std::string& msg) { out_.errors.push_back({ line, msg }); out_.ok = false; return false; }
    bool failAll(int line, const std::string& msg) { fail(line, msg); return rollback(); }
    bool rollback() {
        if (!dry_) for (auto& a : made_) h_.free(a.addr, a.size);
        made_.clear(); out_.allocs.clear();
        return false;
    }
    void undo(std::vector<Write>& done) {
        for (auto it = done.rbegin(); it != done.rend(); ++it) { std::string e; h_.write(it->addr, it->orig.data(), it->orig.size(), e); }
        done.clear();
    }

    // A script with no sections, disabled: every byte back (unless something else changed it since), frees, symbols.
    bool revertAll() {
        for (auto it = st_.writes.rbegin(); it != st_.writes.rend(); ++it) {
            std::vector<uint8_t> cur(it->now.size());
            if (h_.read(it->addr, cur.data(), cur.size()) != cur.size()) { out_.log.push_back("cannot read " + Hex(it->addr) + ": left as is"); continue; }
            if (cur != it->now) { out_.log.push_back("the bytes at " + Hex(it->addr) + " changed since the enable: left as is"); continue; }
            std::string e;
            if (!dry_ && !h_.write(it->addr, it->orig.data(), it->orig.size(), e)) out_.log.push_back("cannot write " + Hex(it->addr) + ": " + e);
            out_.blocks.push_back({ it->addr, it->orig, it->line });
        }
        if (!dry_) { for (auto& a : st_.allocs) h_.free(a.addr, a.size); for (auto& n : st_.registered) h_.unreg(n); }
        st_ = State{};
        out_.ok = true;
        return true;
    }

    bool lookup(const std::string& n0, uint64_t& v) {
        std::string n = Lower(n0);
        if (auto it = local_.find(n); it != local_.end()) { v = it->second; return true; }
        if (auto it = placed_.find(n); it != placed_.end()) { v = it->second; return true; }
        if (auto it = st_.syms.find(n); it != st_.syms.end()) { v = it->second; return true; }
        return false;
    }
    liveexpr::Env env(const std::function<bool(const std::string&, uint64_t&)>& first) {
        liveexpr::Env e;
        e.first = first;
        e.name = h_.resolve;
        e.mem = [this](uint64_t a, int n, uint64_t& v) { v = 0; return h_.read(a, &v, (size_t)n) == (size_t)n; };
        return e;
    }
    bool eval(const std::string& x0, uint64_t& v, std::string& err) {
        std::string x; for (char c : x0) x += c == '#' ? '.' : c;
        return liveexpr::Eval(x, env([this](const std::string& n, uint64_t& o) { return lookup(n, o); }), v, err);
    }

    bool aobscan(int no, const std::string& dn, const std::vector<std::string>& a) {
        size_t want = dn == "aobscan" ? 2 : dn == "aobscanmodule" ? 3 : 4;
        if (a.size() != want) return fail(no, dn == "aobscan" ? "aobscan(name, bytes)" : dn == "aobscanmodule" ? "aobscanmodule(name, module, bytes)" : "aobscanregion(name, start, end, bytes)");
        std::string name = Name(a[0]);
        if (!ValidName(name)) return fail(no, "not a name: " + a[0]);
        std::vector<uint8_t> p, m;
        if (!Pattern(a.back(), p, m)) return fail(no, "not a byte pattern: " + a.back() + " (hex pairs, ?? for any byte)");
        std::string mod; uint64_t lo = 0, hi = ~0ull; std::string e;
        if (dn == "aobscanmodule") mod = Name(a[1]);
        if (dn == "aobscanregion" && (!eval(a[1], lo, e) || !eval(a[2], hi, e))) return fail(no, dn + ": " + e);
        std::vector<uint64_t> hits;
        if (!h_.aob(mod, lo, hi, p, m, hits, e)) return fail(no, dn + ": " + e);
        if (hits.empty()) return fail(no, dn + "(" + name + "): no match" + (mod.empty() ? "" : " in " + mod) + " (another version of the program, or already patched)");
        if (hits.size() > 1) out_.log.push_back(name + ": " + std::to_string(hits.size()) + " matches, the first (" + Hex(hits[0]) + ") is used");
        local_[Lower(name)] = hits[0];
        return true;
    }

    // Place the code lines: every pass assembles each line where the last pass put the labels, until none moves.
    bool place(const std::vector<Code>& code) {
        std::vector<size_t> sz(code.size(), 0);
        std::map<std::string, uint64_t> prev;
        for (int pass = 0; pass < 40; ++pass) {
            std::map<std::string, uint64_t> now;
            std::vector<Block> blocks;
            uint64_t cur = 0; bool have = false, grew = false;
            auto first = [&](const std::string& n0, uint64_t& v) {
                std::string n = Lower(n0);
                if (labels_.count(n)) {
                    if (auto it = now.find(n); it != now.end()) v = it->second;
                    else if (auto it2 = prev.find(n); it2 != prev.end()) v = it2->second;
                    else v = cur;   // not placed yet (first pass): here, then the next pass knows
                    return true;
                }
                return lookup(n0, v);
            };
            for (size_t i = 0; i < code.size(); ++i) {
                const Code& c = code[i];
                if (c.addr) {
                    std::string n = Lower(Name(c.name));
                    if (labels_.count(n)) {
                        if (!have) return fail(c.no, c.name + ": a label needs an address before it (an alloc or address line)");
                        if (now.count(n)) return fail(c.no, c.name + " is placed twice");
                        now[n] = cur; continue;
                    }
                    uint64_t v = 0; std::string e;
                    std::string x; for (char ch : c.name) x += ch == '#' ? '.' : ch;
                    if (!liveexpr::Eval(x, env(first), v, e)) return fail(c.no, "address " + c.name + ": " + e + (ValidName(c.name) ? " (declare it with label(" + c.name + ") or alloc)" : ""));
                    cur = v; have = true; continue;
                }
                if (!have) return fail(c.no, "no address for this line yet: put an address line (newmem: or game.exe+1234:) before it");
                std::vector<uint8_t> bytes; std::string e;
                if (c.readmem) {
                    std::string dn; std::vector<std::string> a; Directive(c.text, dn, a);
                    uint64_t at = 0, n = 0;
                    if (a.size() != 2 || !eval(a[0], at, e) || !eval(a[1], n, e)) return fail(c.no, "readmem(address, size)" + (e.empty() ? "" : ": " + e));
                    if (n > 0x10000) return fail(c.no, "readmem: too large");
                    bytes.resize((size_t)n);
                    if (h_.read(at, bytes.data(), bytes.size()) != bytes.size()) return fail(c.no, "readmem: cannot read " + Hex(at));
                } else {
                    liveasm::SetFirstNames(first);
                    bool ok = liveasm::AssembleLine(c.text, cur, h_.resolve, bytes, e);
                    liveasm::SetFirstNames(nullptr);
                    if (!ok) return fail(c.no, e);
                }
                if (bytes.size() > sz[i]) { if (pass > 0) grew = true; sz[i] = bytes.size(); }
                bytes.resize(sz[i], 0x90);   // shorter than an earlier pass: keep the place (nops after it)
                if (!bytes.empty()) {
                    if (!blocks.empty() && blocks.back().addr + blocks.back().bytes.size() == cur) blocks.back().bytes.insert(blocks.back().bytes.end(), bytes.begin(), bytes.end());
                    else blocks.push_back({ cur, bytes, c.no });
                }
                cur += sz[i];
            }
            if (pass > 0 && !grew && now == prev) { placed_ = now; out_.blocks = blocks; return true; }
            prev = now;
        }
        return fail(0, "the label addresses did not settle (a jump between two places that keeps changing size)");
    }
};

} // namespace

bool HasSections(const std::string& script) {
    std::string lo = Lower(script);
    return lo.find("[enable]") != std::string::npos || lo.find("[disable]") != std::string::npos;
}

bool Run(const std::string& script, bool enable, bool dry, const Host& h, State& st, Out& out) {
    out = Out{};
    Runner r(h, st, out, dry);
    return r.run(script, enable);
}

bool Check(const std::string& script, const Host& h, Out& out) {
    State st; Out en;
    bool ok = Run(script, true, true, h, st, en);
    out = en;
    if (!ok || !HasSections(script)) return ok;
    Out dis;
    ok = Run(script, false, true, h, st, dis);
    for (auto& e : dis.errors) out.errors.push_back(e);
    for (auto& l : dis.log) out.log.push_back("[DISABLE] " + l);
    out.ok = ok;
    return ok;
}

} // namespace liveaa
