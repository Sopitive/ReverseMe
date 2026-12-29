// rpc/ScanLabels.cpp -- label-string naming of RPC client wrappers (docs/RPC.md, "Labels").
//
// A client wrapper is a function with exactly one NDR client call whose interface and opnum were recovered. When that function
// references exactly one identifier-like ASCII string (the name it hands to a trace / log helper: "WLIDCAcquireTokensEx"), the
// string is the wrapper's label; the label then names the wrapper (<Interface>_<Label>), the procedure (opnum) of the interface
// and, when a server of the same interface is in the scan set, the server routine of that opnum (JoinLabels, low confidence).
// When the function has no such string but emits exactly one TraceLogging event, the event name is the label (labelSrc "etw").
#include "rpc/Scan.h"
#include "etw/Load.h"
#include <algorithm>
#include <set>
#include <tuple>

namespace rpcx {

namespace {

// a developer-written name has a lower-case letter and a second kind of boundary (an upper-case letter or '_'); FALSE, ERROR, kernel32 are not labels
bool HasUpperOrUnderscore(const std::string& s) {
    bool low = false, up = false; for (char c : s) { low |= c >= 'a' && c <= 'z'; up |= (c >= 'A' && c <= 'Z') || c == '_'; } return low && up; }

// A name a developer wrote: [A-Za-z_][A-Za-z0-9_]*, optionally Scope::Member, at least 5 characters, not a plain lower-case word
// ("kernel32") and not a file or format string.
bool IdentLike(const std::string& s) {
    if (s.size() < 6 || s.size() > 96) return false;
    if (!(isalpha((unsigned char)s[0]) || s[0] == '_')) return false;
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = s[i];
        if (isalnum(c) || c == '_') continue;
        if (c == ':' && i + 2 < s.size() && s[i + 1] == ':' && (isalpha((unsigned char)s[i + 2]) || s[i + 2] == '_' || s[i + 2] == '~')) { ++i; continue; }
        if (c == '~' && i && s[i - 1] == ':') continue;
        return false;
    }
    if (!HasUpperOrUnderscore(s)) return false;
    int run = 0, best = 0; for (char c : s) { if (c >= 'a' && c <= 'z') best = std::max(best, ++run); else run = 0; }
    return best >= 3;                                   // a word in it ("zWrLh" is a random string, not a name)
}

uint32_t EndOf(const Img& m, uint32_t fn) {
    size_t lo = 0, hi = m.funcs.size();
    while (lo < hi) { size_t k = (lo + hi) / 2; if (m.funcs[k].begin < fn) lo = k + 1; else hi = k; }
    return lo < m.funcs.size() && m.funcs[lo].begin == fn ? m.funcs[lo].end : 0;
}

// Every distinct identifier-like ASCII string the function loads with `lea reg,[rip+disp]` (data sections only).
std::vector<std::string> FunctionLabels(const Img& m, uint32_t fn) {
    std::vector<std::string> out; uint32_t end = EndOf(m, fn);
    if (!end || end - fn > 0x6000) return out;
    for (uint32_t a = fn; a + 7 <= end; ++a) {
        const uint8_t* p = m.at(a, 7); if (!p) break;
        if ((p[0] & 0xFA) != 0x48 || p[1] != 0x8D || (p[2] & 0xC7) != 0x05) continue;
        uint32_t t = a + 7 + (int32_t)wa::R32(p + 3); if (m.isExec(t)) continue;
        std::string s = m.cstr(t, 100); if (!IdentLike(s)) continue;
        bool dup = false; for (auto& x : out) dup |= x == s; if (!dup) out.push_back(s);
    }
    return out;
}

std::string Flat(std::string s) {                // Scope::Member -> Scope_Member
    std::string o; for (size_t i = 0; i < s.size(); ++i) { if (s[i] == ':' ) { if (o.empty() || o.back() != '_') o += '_'; } else if (s[i] != '~') o += s[i]; } return o;
}

bool IsFuncBegin(const Img& m, uint32_t rva) {
    size_t lo = 0, hi = m.funcs.size();
    while (lo < hi) { size_t k = (lo + hi) / 2; if (m.funcs[k].begin < rva) lo = k + 1; else hi = k; }
    return lo < m.funcs.size() && m.funcs[lo].begin == rva;
}

// Direct callees (E8) and tail jumps (E9) of a function that land on the start of another function.
std::set<uint32_t> CallTargets(const Img& m, uint32_t fn) {
    std::set<uint32_t> out; uint32_t end = EndOf(m, fn);
    for (uint32_t a = fn; end && a + 5 <= end; ++a) {
        const uint8_t* p = m.at(a, 5); if (!p) break;
        if (p[0] != 0xE8 && p[0] != 0xE9) continue;
        uint32_t t = a + 5 + (int32_t)wa::R32(p + 1); if (t != fn && IsFuncBegin(m, t)) out.insert(t);
    }
    return out;
}

} // namespace

std::string LabelIdent(const std::string& s) { return Flat(s); }
bool LabelLike(const std::string& s) { return IdentLike(s); }

namespace {

// Replaces the proposal for the same rva (a label beats the generic Rpc_<id>_ClientProc<N> name), else appends.
void SetName(Result& r, uint32_t rva, const std::string& name, const char* kind, const std::string& why, const char* by, const char* conf) {
    for (auto& n : r.names) if (n.rva == rva) { n.name = name; n.kind = kind; n.why = why; n.by = by; n.confidence = conf; return; }
    NameProp p; p.rva = rva; p.name = name; p.kind = kind; p.why = why; p.by = by; p.confidence = conf; r.names.push_back(p);
}

} // namespace

void FindLabels(const Img& m, Result& r) {
    std::map<uint32_t, std::vector<CallSite*>> byFn;
    for (auto& c : r.calls) if (c.func && c.opnum >= 0 && !c.uuid.empty() && c.api.find("Call") != std::string::npos) byFn[c.func].push_back(&c);
    std::map<uint32_t, int> total; for (auto& c : r.calls) if (c.func && c.api.find("Call") != std::string::npos) ++total[c.func];   // unresolved calls count too
    std::map<uint32_t, std::set<uint32_t>> callers;
    etw::ModuleEtw tl; bool tlTried = false, tlOk = false;
    for (auto& kv : byFn) {
        if (kv.second.size() != 1 || total[kv.first] != 1) continue;           // a function with several calls is not the wrapper of one procedure
        CallSite& c = *kv.second[0]; std::vector<std::string> labs = FunctionLabels(m, kv.first);
        if (labs.size() == 1) { c.label = Flat(labs[0]); c.labelSrc = "string"; }
        if (labs.empty()) {                    // the label may sit in a small logging helper that only this wrapper calls
            if (callers.empty()) for (auto& f : m.funcs) for (uint32_t t : CallTargets(m, f.begin)) callers[t].insert(f.begin);
            std::set<std::string> hs;
            for (uint32_t t : CallTargets(m, kv.first)) {
                auto ci = callers.find(t); uint32_t te = EndOf(m, t);
                if (ci == callers.end() || ci->second.size() != 1 || te - t > 0x200) continue;
                std::vector<std::string> hl = FunctionLabels(m, t); if (hl.size() == 1) hs.insert(hl[0]);
            }
            if (hs.size() == 1) { c.label = Flat(*hs.begin()); c.labelSrc = "callee-string"; }
        }
        if (c.label.empty() && labs.empty()) {
            if (!tlTried) { tlTried = true; std::string e; tlOk = etw::LoadTraceLogging(r.path, true, tl, e); }
            std::set<std::string> ev; if (tlOk) for (auto& e : tl.tl.events) for (auto& s : e.sites) if (s.fn == kv.first) ev.insert(e.name);
            if (ev.size() == 1) { std::string id = Flat(*ev.begin()); for (auto& ch : id) if (!isalnum((unsigned char)ch) && ch != '_') ch = '_';
                                  if (id.size() >= 3 && isalpha((unsigned char)id[0])) { c.label = id; c.labelSrc = "etw"; } }
        }
    }
    // A label that several procedures share is not the name of one of them (a generic "ClientRpcRecoverableError" event, a common helper's name).
    std::map<std::string, std::set<std::pair<std::string, int>>> users;
    for (auto& kv : byFn) { CallSite& c = *kv.second[0]; if (kv.second.size() == 1 && !c.label.empty()) users[c.label].insert({ c.uuid, c.opnum }); }
    for (auto& kv : byFn) {
        if (kv.second.size() != 1) continue; CallSite& c = *kv.second[0];
        if (c.label.empty()) continue;
        if (users[c.label].size() > 1) { c.label.clear(); c.labelSrc.clear(); continue; }
        std::string L = "Rpc_" + c.uuid.substr(0, 8);
        for (auto& f : r.ifaces) if (f.uuid == c.uuid) { L = Ident(IfaceLabel(f)); break; }
        SetName(r, kv.first, L + "_" + c.label, "func", "RPC client wrapper of " + c.uuid + " opnum " + std::to_string(c.opnum) + "; label " + (c.labelSrc == "etw" ? "= its TraceLogging event \"" : c.labelSrc == "callee-string" ? "= the string of its logging helper \"" : "= the string \"") + c.label + "\"", "label", c.labelSrc == "string" ? "med" : "low");
    }
}

// (uuid, opnum) -> label over every module of the set; names the procedures of every interface with that uuid and the server routines.
// Several wrappers may share an opnum (WLIDCAcquireTokens and WLIDCAcquireTokensEx both call opnum 17: an old and a new API over one RPC procedure):
// the label of the most wrappers wins (ties: the longer, then the alphabetically first), the others are listed in Proc::aliases. The result does
// not depend on the order of the modules, and a name set by an earlier single-module join is recomputed over the whole set.
void JoinLabels(const std::vector<Result*>& rs) {
    struct Cand { std::map<std::string, int> n; std::string site; };
    std::map<std::pair<std::string, int>, Cand> L; std::set<std::tuple<std::string, int, std::string, uint32_t>> seen;
    for (auto* r : rs) for (auto& c : r->calls) {
        if (c.label.empty() || c.uuid.empty() || c.opnum < 0) continue;
        if (!seen.insert({ c.uuid, c.opnum, r->module, c.func }).second) continue;
        Cand& k = L[{ c.uuid, c.opnum }]; k.n[c.label]++; if (k.site.empty() || r->module + wa::Fmt("+0x%X", c.func) < k.site) k.site = r->module + wa::Fmt("+0x%X", c.func);
    }
    std::map<std::pair<std::string, int>, std::pair<std::string, std::string>> best;       // key -> label, "also a, b"
    for (auto& kv : L) {
        std::vector<std::pair<std::string, int>> v(kv.second.n.begin(), kv.second.n.end());
        std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.second != b.second ? a.second > b.second : a.first.size() != b.first.size() ? a.first.size() > b.first.size() : a.first < b.first; });
        std::string alias; for (size_t i = 1; i < v.size(); ++i) alias += (alias.empty() ? "" : ", ") + v[i].first;
        best[kv.first] = { v[0].first, alias };
    }
    for (auto* r : rs) for (auto& f : r->ifaces) for (auto& p : f.procs) {
        auto it = best.find({ f.uuid, (int)p.opnum }); if (it == best.end() || p.delegated || p.name == "-") continue;
        if (p.name.empty() || p.nameSrc == "label") { p.name = it->second.first; p.nameSrc = "label"; p.aliases = it->second.second; }
        if (f.kind == "server" && p.serverRva)
            SetName(*r, p.serverRva, it->second.first + "_server", "func", "server routine of opnum " + std::to_string(p.opnum) + " of " + f.uuid + "; its client wrapper " + L[{ f.uuid, (int)p.opnum }].site + " is labelled \"" + it->second.first + "\"" + (it->second.second.empty() ? "" : " (also " + it->second.second + ")"), "label", "low");
    }
}

} // namespace rpcx
