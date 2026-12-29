// types/UserCheck.cpp — `types <m> check`: accesses in the facts that conflict with user types.
//
// Terms get a user type from the roots (typed params, typed globals, the TLS block, typed callee
// returns), from typed callee params they are passed to, and through typed pointer fields and
// arrays (Load / Elem). Every access on a typed term is then resolved against the layout.
#include "types/UserVerb.h"
#include "types/Facts.h"
#include <cstdio>
#include <algorithm>
#include <map>

namespace types {

namespace {
struct TT { int sid = -1; int64_t d = 0; };
std::string ToHex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }

// the user struct a pointer type points to (one level), -1 otherwise
int PtrSid(const UserTypes& u, const std::string& t) {
    UTy x; std::string e;
    return u.parseType(t, x, e) && x.ptr == 1 && x.sid >= 0 && !x.fnptr ? x.sid : -1;
}
} // namespace

// fn's terms -> user types
static std::vector<TT> TypeTerms(const UserStore& s, const FnFacts& f) {
    const UserTypes& u = s.t;
    std::vector<TT> tt(f.terms.size());
    auto argSid = [&](uint32_t fn, int i) { auto it = s.a.args.find({ fn, i }); return it == s.a.args.end() ? -1 : PtrSid(u, it->second); };
    for (size_t i = 0; i < f.terms.size(); ++i) {
        const Term& t = f.terms[i];
        if (t.k == TK::Param) tt[i].sid = argSid(f.rva, (int)t.a);
        else if (t.k == TK::Tls && s.a.tlsIndex) tt[i].sid = PtrSid(u, s.a.tlsType);
        else if (t.k == TK::CallRet) { auto it = s.a.rets.find(f.sites[t.a].target); if (it != s.a.rets.end()) tt[i].sid = PtrSid(u, it->second); }
        else if (t.k == TK::Global) {
            auto it = s.a.globals.upper_bound(t.a);
            if (it != s.a.globals.begin()) {
                --it; UTy x; std::string e;
                if (u.parseType(it->second, x, e) && x.isStructVal() && t.a < it->first + u.structs[x.sid].size) { tt[i].sid = x.sid; tt[i].d = t.a - it->first; }
            }
        }
    }
    for (auto& a : f.args) {   // passed to a typed parameter
        if (a.term >= tt.size() || tt[a.term].sid >= 0) continue;
        int sid = argSid(f.sites[a.site].target, a.idx);
        if (sid >= 0) { tt[a.term].sid = sid; tt[a.term].d = -a.delta; }
    }
    for (size_t i = 0; i < f.terms.size(); ++i) {   // parents precede children
        const Term& t = f.terms[i];
        if (tt[i].sid >= 0 || (t.k != TK::Load && t.k != TK::Elem) || t.a >= i) continue;
        if (t.k == TK::Load && f.terms[t.a].k == TK::Global && t.b == 0) {   // a typed pointer global
            auto g = s.a.globals.find(f.terms[t.a].a);
            if (g != s.a.globals.end()) { tt[i].sid = PtrSid(u, g->second); continue; }
        }
        const TT& p = tt[t.a];
        if (p.sid < 0) continue;
        if (t.k == TK::Load) {
            UHit h = UResolve(u, p.sid, p.d + t.b, 8, false);
            if (h.k == UHit::Exact && h.ty.ptr == 1 && h.ty.sid >= 0) tt[i].sid = h.ty.sid;
        } else {   // Elem: parent + b + i*c
            std::string path; UTy el; int64_t inner = 0;
            if (UArrayAt(u, p.sid, p.d + t.b, t.c, path, el, inner) && el.isStructVal()) { tt[i].sid = el.sid; tt[i].d = inner; }
            else if (p.d == 0 && u.structs[p.sid].size == t.c) { tt[i].sid = p.sid; tt[i].d = t.b; }
        }
    }
    return tt;
}

int RunUserCheck(Inputs& in, const FactSet& fs, const std::vector<std::string>& pos, bool json, size_t maxN) {
    UserStore s;
    if (!LoadUser(in, s)) return 3;
    if (s.t.empty() || !s.a.size()) { fprintf(stderr, "[ERROR] nothing to check: import user types and apply them first (`types %s applied`)\n", in.module.c_str()); return 1; }
    std::vector<uint32_t> only; bool gaps = false;
    for (auto& p : pos) {
        if (p == "--undeclared") { gaps = true; continue; }
        uint32_t r; if (!in.resolve(p, r)) return 4; only.push_back(r);
    }
    const char* kName[] = { "width", "misaligned", "past-end", "undeclared", "kind" };
    size_t cnt[5] = {}, checked = 0, fns = 0, printed = 0;
    for (auto& f : fs.fns) {
        if (!f.ok || (!only.empty() && std::find(only.begin(), only.end(), f.rva) == only.end())) continue;
        auto tt = TypeTerms(s, f);
        bool any = false;
        for (auto& a : f.acc) {
            if (a.term >= tt.size() || tt[a.term].sid < 0) continue;
            ++checked; any = true;
            int sid = tt[a.term].sid; int64_t off = tt[a.term].d + a.off;
            bool fl = (a.kind & K_FLOAT) && !(a.kind & (K_INT | K_PTR));
            UHit h = UResolve(s.t, sid, off, a.size, fl);
            int c = -1;
            if (h.k == UHit::Past) c = 2;
            else if (h.k == UHit::Gap) c = 3;
            else if (h.k == UHit::Inside) c = h.inner ? 1 : (h.leafSize != a.size || h.isStruct) ? 0 : 4;
            if (c < 0) continue;
            ++cnt[c];
            if (printed >= maxN || (c == 3 && !gaps)) continue;
            ++printed;
            std::string fn = in.fnName ? in.fnName(f.rva) : ""; if (fn.empty()) { char b[24]; snprintf(b, sizeof b, "sub_%X", f.rva); fn = b; }
            const UStruct& S = s.t.structs[sid];
            std::string what = h.k == UHit::Past ? "past the end (size 0x" + ToHex(S.size) + ")"
                             : h.k == UHit::Gap ? "in no declared member"
                             : S.name + "." + h.path + " is " + s.t.spell(h.ty) + " (" + std::to_string(h.leafSize) + " bytes at +0x" + ToHex((uint64_t)h.leafOff) + ")";
            if (json) printf("{\"kind\":\"%s\",\"fn\":\"0x%X\",\"name\":\"%s\",\"type\":\"%s\",\"off\":%lld,\"size\":%u,\"write\":%d}\n", kName[c], f.rva, fn.c_str(), S.name.c_str(), (long long)off, a.size, a.write);
            else printf("%-10s 0x%-7X %-36s %s+0x%llX %s :%u  %s\n", kName[c], f.rva, fn.c_str(), S.name.c_str(), (unsigned long long)off, a.write ? "write" : "read ", a.size, what.c_str());
        }
        fns += any;
    }
    size_t total = cnt[0] + cnt[1] + cnt[2] + cnt[3] + cnt[4];
    printf("// types %s check: %zu access(es) on user-typed pointers in %zu function(s); %zu conflict(s): width %zu, misaligned %zu, past-end %zu, kind %zu; undeclared %zu%s\n",
           in.module.c_str(), checked, fns, total - cnt[3], cnt[0], cnt[1], cnt[2], cnt[4], cnt[3], printed < total - (gaps ? 0 : cnt[3]) ? " (--max N / --all prints more)" : "");
    return total - cnt[3] ? 1 : 0;
}

} // namespace types
