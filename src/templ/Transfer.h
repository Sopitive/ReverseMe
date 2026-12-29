#pragma once
// ---------------------------------------------------------------------------
// templ/Transfer.h -- structural clusters of template instantiations and name transfer.
//
// 1. CLUSTER  functions with the same Shape (Shape.h) are "the same code up to constants,
//             registers and callees": instantiations of one template, its inlined twins, ...
// 2. TRANSFER a cluster whose NAMED members all belong to one template member
//             (scope::tmpl<args>::member) names its unnamed members:
//                 scope::tmpl<A,?>::member
//             the argument slots are filled where the code says what they are:
//               - a value argument (64) that appears as a constant `a*value+b` in the code of
//                 every named member is read back from the unnamed member's constant;
//               - a type argument whose sizeof appears as a constant is matched against the
//                 types of that size (user types, sizes learned from the named members, scalars)
//                 when exactly one fits;
//               - a function that is a virtual slot of an RTTI template class takes that class's
//                 arguments;
//               - everything else stays `?`.
//
// Pure: inputs are Fx records + families (Families.h), output is a list of Proposals. The verb
// (TemplVerb.h) loads the module, writes by=template-transfer records and prints the counts.
// ---------------------------------------------------------------------------
#include "Shape.h"
#include "Families.h"
#include <cstdlib>

namespace rmtempl {

struct Unit {
    Fx fx;
    bool named = false;        // has a real (non-auto) name of any kind
    bool tpl = false;          // ... and it is a template member (fam valid)
    Fam fam;                   // from the name when tpl
    std::string full;          // the name (for reports)
    std::string cscope;        // the class part of a named member: `ns::Foo<A,B>` of `ns::Foo<A,B>::get` (callee evidence)
    std::vector<std::string> cargs;   // the template arguments of that class, when it is a template
    bool hasRtti = false;      // virtual slot of an RTTI template class
    Fam rtti;
    bool hold = false;         // evaluation: name hidden from the seeds
    bool guess = false;        // the name is itself a guess (low confidence / GUI-propagated): never a seed, never replaced
};

struct Proposal {
    uint32_t rva = 0;
    std::string name, conf, evidence, reason;
    Fam fam;                               // scope / tmpl / member / args ("?" for unknown slots)
    size_t cluster = 0;
    int known = 0, unknown = 0;
};

struct Cluster {
    uint64_t shape = 0; uint32_t ninsn = 0;
    std::vector<size_t> members;           // indexes into the unit list
    size_t named = 0, tplNamed = 0, plainNamed = 0, unnamed = 0;
    size_t varying = 0;                    // constant positions that differ between members
    std::string reason;                    // why no transfer happened ("" = transferable)
};

class SizeDb {
public:
    std::map<std::string, int64_t> user, learned;
    static std::string Norm(std::string t) { std::string r; for (char c : t) if (c != ' ') r += c; return r; }
    int64_t Get(const std::string& type) const {
        std::string t = Norm(type);
        while (t.size() > 5 && t.compare(t.size() - 5, 5, "const") == 0 && t.find('*') == std::string::npos) t.resize(t.size() - 5);
        if (!t.empty() && t.back() == '*') return 8;
        if (t.size() > 8 && t.compare(t.size() - 8, 8, "*const") == 0) return 8;
        if (!t.empty() && t.back() == '&') return 8;
        static const std::map<std::string, int64_t> b = {
            {"char", 1}, {"signedchar", 1}, {"unsignedchar", 1}, {"bool", 1}, {"__int8", 1}, {"unsigned__int8", 1}, {"char8_t", 1},
            {"short", 2}, {"unsignedshort", 2}, {"wchar_t", 2}, {"char16_t", 2}, {"__int16", 2}, {"unsigned__int16", 2},
            {"int", 4}, {"unsignedint", 4}, {"long", 4}, {"unsignedlong", 4}, {"float", 4}, {"char32_t", 4}, {"__int32", 4}, {"unsigned__int32", 4},
            {"__int64", 8}, {"unsigned__int64", 8}, {"double", 8}, {"longlong", 8}, {"unsignedlonglong", 8}, {"longdouble", 8},
            {"__int128", 16}, {"unsigned__int128", 16}, {"__m128", 16} };
        auto it = b.find(t); if (it != b.end()) return it->second;
        auto u = user.find(t); if (u != user.end()) return u->second;
        auto l = learned.find(t); if (l != learned.end()) return l->second;
        return -1;
    }
    // types of exactly this size (user + learned + the scalar set)
    std::vector<std::string> OfSize(int64_t s) const {
        std::vector<std::string> v;
        for (auto& kv : user) if (kv.second == s) v.push_back(kv.first);
        for (auto& kv : learned) if (kv.second == s && !user.count(kv.first)) v.push_back(kv.first);
        return v;
    }
};

inline bool ParseInt(const std::string& s, int64_t& v) {
    if (s.empty()) return false;
    char* e = nullptr; v = strtoll(s.c_str(), &e, 0);
    return e && !*e;
}

struct Options {
    uint32_t minInsns = 6;       // shorter functions are too generic to cluster on
    size_t maxCluster = 4000;
    bool allowLow = true;
};

// --- clustering ----------------------------------------------------------------------------
inline std::vector<Cluster> MakeClusters(const std::vector<Unit>& u, const Options& o) {
    std::unordered_map<uint64_t, std::vector<size_t>> by;
    for (size_t i = 0; i < u.size(); ++i) if (u[i].fx.ok && u[i].fx.ninsn >= o.minInsns) by[u[i].fx.shape].push_back(i);
    std::vector<Cluster> out;
    for (auto& kv : by) {
        if (kv.second.size() < 2) continue;
        Cluster c; c.shape = kv.first; c.members = kv.second; c.ninsn = u[kv.second[0]].fx.ninsn;
        for (size_t i : c.members) {
            const Unit& x = u[i];
            if (x.named && !x.guess && !x.hold) { ++c.named; if (x.tpl) ++c.tplNamed; else ++c.plainNamed; } else if (!x.named || x.hold) ++c.unnamed;
        }
        const auto& a = u[c.members[0]].fx.consts;
        for (size_t p = 0; p < a.size(); ++p)
            for (size_t i : c.members) { const auto& b = u[i].fx.consts; if (p < b.size() && b[p] != a[p]) { ++c.varying; break; } }
        out.push_back(std::move(c));
    }
    std::sort(out.begin(), out.end(), [](const Cluster& a, const Cluster& b) { return a.members.size() > b.members.size() || (a.members.size() == b.members.size() && a.shape < b.shape); });
    return out;
}

namespace tr_detail {
struct Rule { int slot = -1, pos = -1; char kind = 0; int64_t a = 1, b = 0; int points = 0; int sel = -1; };   // kind 'v' value, 's' sizeof, 'c' callee (sel -1 = its class, else its template arg)

inline bool OkMember(const std::string& m) { return m.find('`') == std::string::npos && m.find('\'') == std::string::npos && m.find('$') == std::string::npos && m != "local"; }

inline std::string Join(const std::vector<std::string>& v) { std::string r; for (size_t i = 0; i < v.size(); ++i) r += (i ? "," : "") + v[i]; return r; }
}

// --- transfer for one cluster ------------------------------------------------------------------
inline void TransferCluster(const std::vector<Unit>& u, const std::map<uint32_t, size_t>& at, Cluster& c, size_t cid, SizeDb& sizes, const Options& o, std::vector<Proposal>& out) {
    using namespace tr_detail;
    if (c.members.size() > o.maxCluster) { c.reason = "cluster too large"; return; }
    std::vector<size_t> seeds, targets;
    for (size_t i : c.members) { const Unit& x = u[i]; if (x.named && !x.hold) { if (!x.guess) seeds.push_back(i); } else targets.push_back(i); }
    if (seeds.empty()) { c.reason = "no named member"; return; }
    if (targets.empty()) { c.reason = "nothing unnamed"; return; }
    if (c.plainNamed) { c.reason = "mixed with non-template names"; return; }
    const Fam& f0 = u[seeds[0]].fam;
    for (size_t i : seeds) {
        const Fam& f = u[i].fam;
        if (f.scope != f0.scope || f.tmpl != f0.tmpl || f.member != f0.member || f.args.size() != f0.args.size()) { c.reason = "named members disagree"; return; }
    }
    if (f0.local || !OkMember(f0.member)) { c.reason = "member is a local static / EH funclet"; return; }
    const size_t K = f0.args.size();
    // learn type sizes from scalar anchors, then the rules (two rounds: sizes learned in the first help the second)
    std::vector<Rule> rules;
    for (int round = 0; round < 2; ++round) {
        rules.clear();
        std::set<int> usedPos;
        for (size_t j = 0; j < K; ++j) {
            std::vector<std::string> vals; std::set<std::string> dist;
            for (size_t i : seeds) { vals.push_back(u[i].fam.args[j]); dist.insert(u[i].fam.args[j]); }
            if (dist.size() < 2) {                                              // one value in every named member
                int64_t x0; if (!ParseInt(*dist.begin(), x0) || x0 < 32) continue;    // small values collide with element sizes and strides
                // a single constant equal to the value that also differs somewhere in the cluster: low-confidence identity
                size_t np1 = u[seeds[0]].fx.consts.size(), hit = 0, hp = 0;
                for (size_t p = 0; p < np1; ++p) {
                    if (usedPos.count((int)p)) continue;
                    bool same = true; for (size_t i : seeds) { const auto& cs = u[i].fx.consts; if (p >= cs.size() || cs[p] != x0) { same = false; break; } }
                    if (!same) continue;
                    bool varies = false; for (size_t t : c.members) { const auto& cs = u[t].fx.consts; if (p < cs.size() && cs[p] != x0) { varies = true; break; } }
                    if (varies) { ++hit; hp = p; }
                }
                if (hit == 1) { Rule r; r.slot = (int)j; r.pos = (int)hp; r.kind = 'v'; r.points = 1; rules.push_back(r); usedPos.insert((int)hp); }
                continue;
            }
            bool numeric = true; std::vector<int64_t> nv;
            for (auto& v : vals) { int64_t x; if (!ParseInt(v, x)) { numeric = false; break; } nv.push_back(x); }
            size_t np = u[seeds[0]].fx.consts.size();
            if (numeric) {
                // a constant of the code that follows the argument: identity first, then c = a*v, then c = a*v + b
                std::set<int64_t> dv(nv.begin(), nv.end());
                bool found = false;
                for (int pass = 0; pass < 3 && !found; ++pass) {
                    const size_t need = pass == 0 ? 2 : pass == 1 ? 3 : 4;
                    if (dv.size() < need) continue;
                    for (size_t p = 0; p < np && !found; ++p) {
                        if (usedPos.count((int)p)) continue;
                        std::vector<int64_t> cv; bool okp = true;
                        for (size_t i : seeds) { if (p >= u[i].fx.consts.size()) { okp = false; break; } cv.push_back(u[i].fx.consts[p]); }
                        if (!okp) continue;
                        int64_t a = 1, b = 0;
                        if (pass > 0) {
                            size_t a2 = 0; for (size_t q = 1; q < nv.size(); ++q) if (nv[q] != nv[0]) { a2 = q; break; }
                            if (!a2) continue;
                            int64_t dvv = nv[a2] - nv[0], dc = cv[a2] - cv[0];
                            if (dvv == 0 || dc % dvv != 0) continue;
                            a = dc / dvv; if (a < 1 || a > 4096) continue;
                            b = cv[0] - a * nv[0];
                            if (pass == 1 && b != 0) continue;
                            if (b < -64 || b > 64) continue;
                        }
                        bool all = true; for (size_t q = 0; q < nv.size(); ++q) if (cv[q] != a * nv[q] + b) { all = false; break; }
                        if (!all) continue;
                        Rule r; r.slot = (int)j; r.pos = (int)p; r.kind = 'v'; r.a = a; r.b = b; r.points = (int)dv.size();
                        rules.push_back(r); usedPos.insert((int)p); found = true;
                    }
                }
            } else {
                std::vector<int64_t> sz; int nknown = 0; std::set<int64_t> knownVals;
                for (auto& v : vals) { int64_t s = sizes.Get(v); sz.push_back(s); if (s >= 0) { ++nknown; knownVals.insert(s); } }
                                bool found = false;
                for (size_t p = 0; p < np && !found && nknown >= 3 && knownVals.size() >= 3; ++p) {
                    if (usedPos.count((int)p)) continue;
                    bool all = true;
                    for (size_t q = 0; q < seeds.size(); ++q) {
                        if (sz[q] < 0) continue;
                        const auto& cs = u[seeds[q]].fx.consts; if (p >= cs.size() || cs[p] != sz[q]) { all = false; break; }
                    }
                    if (!all) continue;
                    Rule r; r.slot = (int)j; r.pos = (int)p; r.kind = 's'; r.points = (int)knownVals.size();
                    rules.push_back(r); usedPos.insert((int)p); found = true;
                    for (size_t q = 0; q < seeds.size(); ++q) if (sz[q] < 0) {                      // learn the unknown seeds' sizes
                        const auto& cs = u[seeds[q]].fx.consts; if (p < cs.size() && cs[p] > 0 && cs[p] <= 65536) sizes.learned.emplace(SizeDb::Norm(vals[q]), cs[p]); }
                }
            }
        }
    }
    // callee evidence: slot j is (a part of) the name of the n-th callee, in every named member
    auto calleeUnit = [&](const Unit& x, size_t q) -> const Unit* {
        if (q >= x.fx.callees.size()) return nullptr;
        auto it = at.find(x.fx.callees[q]); if (it == at.end()) return nullptr;
        const Unit& cu = u[it->second]; return (cu.named && !cu.hold && !cu.guess && !cu.cscope.empty()) ? &cu : nullptr;
    };
    for (size_t j = 0; j < K; ++j) {
        bool have = false; for (auto& r : rules) if (r.slot == (int)j) have = true;
        if (have) continue;
        size_t nq = u[seeds[0]].fx.callees.size();
        bool found = false;
        for (size_t q = 0; q < nq && !found; ++q) {
            for (int sel = -1; sel < 6 && !found; ++sel) {
                bool all = true; size_t okn = 0;
                for (size_t i : seeds) {
                    const Unit* cu = calleeUnit(u[i], q); if (!cu) { all = false; break; }
                    const std::string& want = u[i].fam.args[j];
                    std::string got = sel < 0 ? cu->cscope : ((size_t)sel < cu->cargs.size() ? cu->cargs[sel] : std::string());
                    if (got.empty() || got != want) { all = false; break; }
                    ++okn;
                }
                if (!all || !okn) continue;
                const std::string& w0 = u[seeds[0]].fam.args[j];
                bool structured = w0.find('<') != std::string::npos || w0.find("::") != std::string::npos || w0.size() >= 5;
                if (!structured && seeds.size() < 2) continue;
                Rule r; r.slot = (int)j; r.pos = (int)q; r.kind = 'c'; r.sel = sel; r.points = (int)(std::min<size_t>)(seeds.size(), 3);
                rules.push_back(r); found = true;
            }
        }
    }
    // propose
    for (size_t t : targets) {
        const Unit& x = u[t];
        if (x.tpl && !x.hold) continue;
        Proposal pr; pr.rva = x.fx.rva; pr.cluster = cid; pr.fam = f0; pr.fam.args.assign(K, "?");
        std::string how;
        bool viaRtti = false;
        if (x.hasRtti) {
            if (x.rtti.scope == f0.scope && x.rtti.tmpl == f0.tmpl && x.rtti.args.size() == K) { pr.fam.args = x.rtti.args; viaRtti = true; how = "args from the RTTI class"; }
            else continue;                                                      // a slot of another class's vtable: not this member
        }
        int resolved = 0, points = 99;
        if (!viaRtti) {
            for (size_t j = 0; j < K; ++j) {
                std::set<std::string> dist; for (size_t i : seeds) dist.insert(u[i].fam.args[j]);
                bool hasRule = false; for (auto& r : rules) if (r.slot == (int)j) hasRule = true;
                if (dist.size() == 1 && !hasRule) {                               // the same in every named member: trusted only from three of them agreeing
                    if (seeds.size() >= 3) { pr.fam.args[j] = *dist.begin(); ++resolved; points = (std::min)(points, 1); }
                    continue;
                }
                for (auto& r : rules) if (r.slot == (int)j) {
                    if ((size_t)r.pos >= x.fx.consts.size()) break;
                    int64_t cu = x.fx.consts[r.pos];
                    if (r.kind == 'c') {
                        const Unit* cu = calleeUnit(x, (size_t)r.pos); if (!cu) break;
                        std::string got = r.sel < 0 ? cu->cscope : ((size_t)r.sel < cu->cargs.size() ? cu->cargs[r.sel] : std::string());
                        if (got.empty()) break;
                        pr.fam.args[j] = got; ++resolved; points = (std::min)(points, r.points);
                    } else if (r.kind == 'v') {
                        int64_t d = cu - r.b; if (d < 0 || d % r.a != 0) break;
                        pr.fam.args[j] = std::to_string(d / r.a); ++resolved; points = (std::min)(points, r.points);
                    } else {
                        auto cand = sizes.OfSize(cu);
                        if (cand.size() == 1) { pr.fam.args[j] = cand[0]; ++resolved; points = (std::min)(points, r.points); }
                        else if (cand.empty()) { /* unknown type of size cu */ }
                    }
                    break;
                }
            }
        }
        for (auto& a : pr.fam.args) (a == "?" ? pr.unknown : pr.known)++;
        std::string head = pr.fam.scope.empty() ? pr.fam.tmpl : pr.fam.scope + "::" + pr.fam.tmpl;
        std::string mem = pr.fam.member;
        if (mem == "ctor") mem = pr.fam.tmpl; else if (mem == "dtor") mem = "~" + pr.fam.tmpl;
        pr.name = head + "<" + Join(pr.fam.args) + ">" + (pr.fam.member_is_tmpl ? std::string() : "::" + mem);
        pr.conf = (pr.unknown == 0 && (viaRtti || points >= 2)) ? "med" : "low";
        pr.evidence = "same machine code (shape " + std::to_string(c.ninsn) + " insns) as " + std::to_string(seeds.size()) + " named member(s) of " + head + "<...>::" + pr.fam.member
                    + "; " + (viaRtti ? how : std::to_string(resolved) + " of " + std::to_string(K) + " template argument(s) read from the constants");
        if (!o.allowLow && pr.conf == "low") continue;
        out.push_back(std::move(pr));
    }
}

} // namespace rmtempl
