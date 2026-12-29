#pragma once
// ---------------------------------------------------------------------------
// templ/TemplVerb.h -- `templates <module> [pattern] [--instances T] [--members] ...`
//
// Included into Cli.cpp after ClassModel.h / SigsVerb.h / NamesVerb.h (uses their loaders).
// The grouping itself is Families.h (pure); this file gathers its inputs from a module:
// the name provider, `sigs match` hits and the RTTI class model.
// ---------------------------------------------------------------------------
#include "Families.h"
#include "Transfer.h"
#include <regex>
#include <thread>
#include <atomic>
#include <random>

namespace templverb {

struct Opts { bool sigs = true, rtti = true; };

struct Loaded {
    std::string module, path, sha; uint64_t base = 0;
    std::vector<rmtempl::In> in;
    rmtempl::Result res;
    size_t nNames = 0, nSigHits = 0, nClasses = 0, nTplClasses = 0;
};

inline bool Collect(const std::string& modTok, const std::string& dll, const Opts& op, Loaded& L) {
    libsig::Image im; std::vector<libsig::Fn> fns;
    if (!sigsverb::LoadTarget(modTok, dll, L.module, L.path, L.sha, L.base, im, fns)) return false;
    std::map<uint32_t, uint32_t> sizeOf; for (auto& f : fns) sizeOf[f.begin] = f.end - f.begin;
    auto sz = [&](uint32_t r) { auto it = sizeOf.find(r); return it == sizeOf.end() ? 0u : it->second; };
    const rmnames::Provider& P = rmnames::For(L.module, L.path, L.base);
    for (auto& kv : P.best) {
        if (!rmtempl::IsTemplateish(kv.second.name)) continue;
        rmtempl::In i; i.rva = kv.first; i.size = sz(kv.first); i.isData = !sizeOf.count(kv.first); i.src = "names"; i.name = kv.second.name; L.in.push_back(i); ++L.nNames;
    }
    if (op.sigs) {
        libsig::Db db; std::vector<std::string> used;
        if (sigsverb::LoadSets({}, db, used) && !db.sigs.empty()) {
            libsig::MatchOpts mo; mo.minConcrete = 16;
            libsig::MatchResult R = libsig::Match(db, im, fns, mo);
            for (auto& h : R.hits) {
                if (h.name.size() < 2 || h.name[0] != '?' || h.name.find("?$") == std::string::npos) continue;
                rmtempl::In i; i.rva = h.rva; i.size = sz(h.rva); i.src = "sig"; i.decorated = h.name; L.in.push_back(i); ++L.nSigHits;
            }
        }
    }
    if (op.rtti) {
        std::vector<uint8_t> img; std::vector<ExSec> secs; clsm::Model M;
        if (LoadPeImage(L.path, img, secs) && M.build(img, secs, L.base)) {
            for (auto& kv : M.byName) {
                const clsm::Cls& c = kv.second; ++L.nClasses;
                if (c.decorated.find("?$") == std::string::npos) continue;
                ++L.nTplClasses;
                size_t nvt = c.vts.size();
                for (size_t v = 0; v < nvt; ++v) {
                    const clsm::Vt& vt = c.vts[v];
                    rmtempl::In d; d.rva = vt.rva; d.size = vt.slots * 8; d.src = "rtti"; d.decorated = c.decorated; d.isData = true; L.in.push_back(d);
                    for (size_t s = 0; s < vt.fns.size(); ++s) {
                        if (!vt.fns[s]) continue;
                        rmtempl::In i; i.rva = vt.fns[s]; i.size = sz(vt.fns[s]); i.src = "rtti"; i.decorated = c.decorated;
                        i.hint = (nvt > 1 ? "vf" + std::to_string(v) + "_" : std::string("vf")) + std::to_string(s); L.in.push_back(i);
                    }
                }
            }
        }
    }
    L.res = rmtempl::BuildFamilies(L.in);
    return true;
}

inline std::string SizeRange(const rmtempl::Result& R, const std::vector<size_t>& idx, bool codeOnly = true) {
    uint32_t lo = 0, hi = 0; bool any = false;
    for (size_t k : idx) { const auto& x = R.insts[k]; if (codeOnly && x.isData) continue; if (!x.size) continue;
        if (!any) { lo = hi = x.size; any = true; } else { lo = (std::min)(lo, x.size); hi = (std::max)(hi, x.size); } }
    if (!any) return "-";
    return lo == hi ? std::to_string(lo) : std::to_string(lo) + "-" + std::to_string(hi);
}

// matches a pattern against "scope::name" or "scope::name::member" (exact first, then substring; regex when it has | ^ $ ( [)
struct Matcher {
    std::string raw, lo; bool re = false; std::regex rx; bool exactOnly = false;
    bool init(const std::string& p, std::string& err) {
        raw = p; lo = rmnames::Lower(p);
        re = p.find_first_of("|^$([") != std::string::npos;
        if (re) { try { rx = std::regex(p, std::regex::ECMAScript | std::regex::icase); } catch (const std::regex_error& e) { err = e.what(); return false; } }
        return true;
    }
    bool operator()(const std::string& q, const std::string& qm) const {
        if (raw.empty()) return true;
        if (re) return std::regex_search(q, rx) || std::regex_search(qm, rx);
        std::string a = rmnames::Lower(q), b = rmnames::Lower(qm);
        if (exactOnly) return a == lo || b == lo;
        return a.find(lo) != std::string::npos || b.find(lo) != std::string::npos;
    }
};

inline int Usage() {
    std::cerr << "usage: reverseme templates <module> [pattern] [--instances <template[::member]>] [--members] [--no-sigs] [--no-rtti]\n"
                 "                                   [--min N] [--max N] [--json] [--dll <path>]\n"
                 "   template families: every instantiation of one template (c_static_array<...>::get: 41 instances, sizes 12-48)\n";
    return rmhelp::UsageHint("templates");
}

inline int RunSub(int argc, char** argv, const std::string& sub);

inline int Run(int argc, char** argv) {
    std::string dll, inst, pat; std::vector<std::string> pos; Opts op; bool json = false, members = false; long minN = 1, maxN = 0;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--instances" && i + 1 < argc) inst = argv[++i];
        else if (a == "--json") json = true; else if (a == "--members") members = true;
        else if (a == "--no-sigs") op.sigs = false; else if (a == "--no-rtti") op.rtti = false;
        else if (a == "--min" && i + 1 < argc) minN = atol(argv[++i]);
        else if ((a == "--max" || a == "--limit") && i + 1 < argc) maxN = atol(argv[++i]);
        else pos.push_back(a); }
    if (pos.empty()) return Usage();
    if (pos.size() >= 2 && (pos[1] == "clusters" || pos[1] == "cluster" || pos[1] == "transfer")) return RunSub(argc, argv, pos[1] == "cluster" ? "clusters" : pos[1]);
    for (size_t i = 1; i < pos.size(); ++i) { if (!pat.empty()) pat += " "; pat += pos[i]; }
    Loaded L; if (!Collect(pos[0], dll, op, L)) return 2;
    const rmtempl::Result& R = L.res;
    std::string err; Matcher M; if (!M.init(inst.empty() ? pat : inst, err)) { std::cerr << "[ERROR] templates: bad regex: " << err << "\n"; return 2; }
    char hdr[256];
    snprintf(hdr, sizeof hdr, "%zu template(s), %zu instance(s)  [names %zu, sigs %zu, rtti %zu; %zu unparsed, %zu without template arguments]",
             R.templates.size(), R.insts.size(), R.fromNames, R.fromSigs, R.fromRtti, R.unparsed, R.noTemplate);
    // ---- --instances: the rows of one family
    if (!inst.empty()) {
        std::vector<size_t> rows;
        auto collect = [&](bool exact) { rows.clear(); M.exactOnly = exact;
            for (size_t k = 0; k < R.insts.size(); ++k) { const auto& x = R.insts[k];
                std::string q = x.scope.empty() ? x.tmpl : x.scope + "::" + x.tmpl;
                if (M(q, q + "::" + x.member)) rows.push_back(k); } };
        collect(true); if (rows.empty()) collect(false);
        if (rows.empty()) { std::cerr << "[ERROR] no template instance matches '" << inst << "' in " << L.module << " (" << R.templates.size() << " templates; `templates " << pos[0] << "` lists them)\n"; return 4; }
        std::sort(rows.begin(), rows.end(), [&](size_t a, size_t b) { return R.insts[a].rva < R.insts[b].rva; });
        size_t nn = 0, ns = 0, nr = 0; for (size_t k : rows) { const auto& x = R.insts[k]; (x.src == "names" ? nn : x.src == "sig" ? ns : nr)++; }
        std::string sr = SizeRange(R, rows);
        if (json) {
            std::ostringstream o; o << "{\"module\":\"" << JsonEsc(L.module) << "\",\"pattern\":\"" << JsonEsc(inst) << "\",\"n_instances\":" << rows.size() << ",\"sizes\":\"" << sr << "\",\"instances\":[";
            for (size_t i = 0; i < rows.size(); ++i) { const auto& x = R.insts[rows[i]];
                o << (i ? "," : "") << "{\"rva\":\"0x" << std::hex << std::uppercase << x.rva << std::dec << "\",\"size\":" << x.size << ",\"source\":\"" << x.src << "\",\"template\":\"" << JsonEsc(x.scope.empty() ? x.tmpl : x.scope + "::" + x.tmpl)
                  << "\",\"member\":\"" << JsonEsc(x.member) << "\",\"args\":[";
                for (size_t a = 0; a < x.args.size(); ++a) o << (a ? "," : "") << "\"" << JsonEsc(x.args[a]) << "\"";
                o << "],\"name\":\"" << JsonEsc(x.name) << "\",\"display\":\"" << JsonEsc(x.display) << "\",\"data\":" << (x.isData ? "true" : "false") << "}"; }
            o << "]}\n"; std::cout << o.str(); return 0;
        }
        const auto& f = R.insts[rows[0]];
        printf("// %s%s: %zu instance(s), sizes %s bytes   [names %zu, sigs %zu, rtti %zu]\n", inst.c_str(), "", rows.size(), sr.c_str(), nn, ns, nr);
        (void)f;
        for (size_t k : rows) { const auto& x = R.insts[k];
            std::string a; for (size_t i = 0; i < x.args.size(); ++i) a += (i ? "," : "") + x.args[i];
            printf("  +0x%-8X %6u  %-5s %-34s  %s%s\n", x.rva, x.size, x.src.c_str(), a.size() > 34 ? (a.substr(0, 31) + "...").c_str() : a.c_str(), x.display.c_str(), x.isData ? "  [vtable]" : ""); }
        return 0;
    }
    // ---- the template list (or member families)
    struct Row { const rmtempl::Template* t; std::string member; std::vector<size_t> idx; };
    std::vector<Row> rows;
    for (auto& t : R.templates) {
        std::string q = t.qualified();
        if (!pat.empty() && !M(q, q + "::")) continue;
        if (members) {
            std::map<std::string, std::vector<size_t>> by; for (size_t k : t.inst) by[R.insts[k].member].push_back(k);
            for (auto& kv : by) rows.push_back({ &t, kv.first, kv.second });
        } else rows.push_back({ &t, "", t.inst });
    }
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) { return a.idx.size() > b.idx.size(); });
    std::vector<Row> shown; for (auto& r : rows) if ((long)r.idx.size() >= minN) shown.push_back(r);
    size_t matched = shown.size(); if (maxN && (long)shown.size() > maxN) shown.resize((size_t)maxN);
    if (json) {
        std::ostringstream o; o << "{\"module\":\"" << JsonEsc(L.module) << "\",\"templates\":" << R.templates.size() << ",\"instances\":" << R.insts.size()
                                << ",\"sources\":{\"names\":" << R.fromNames << ",\"sigs\":" << R.fromSigs << ",\"rtti\":" << R.fromRtti << "},\"matched\":" << matched << ",\"rows\":[";
        for (size_t i = 0; i < shown.size(); ++i) { auto& r = shown[i];
            o << (i ? "," : "") << "{\"id\":" << r.t->id << ",\"scope\":\"" << JsonEsc(r.t->scope) << "\",\"name\":\"" << JsonEsc(r.t->name) << "\",\"arity\":" << r.t->arity
              << ",\"n_instances\":" << r.idx.size() << ",\"sizes\":\"" << SizeRange(R, r.idx) << "\"";
            if (members) o << ",\"member\":\"" << JsonEsc(r.member) << "\"";
            else { std::map<std::string, size_t> by; for (size_t k : r.idx) ++by[R.insts[k].member];
                   std::vector<std::pair<size_t, std::string>> v; for (auto& kv : by) v.push_back({ kv.second, kv.first }); std::sort(v.rbegin(), v.rend());
                   o << ",\"members\":["; for (size_t m = 0; m < v.size() && m < 12; ++m) o << (m ? "," : "") << "{\"member\":\"" << JsonEsc(v[m].second) << "\",\"n\":" << v[m].first << "}"; o << "]"; }
            o << "}"; }
        o << "]}\n"; std::cout << o.str(); return 0;
    }
    printf("// templates %s: %s\n", L.module.c_str(), hdr);
    for (auto& r : shown) {
        std::string label = rmtempl::TemplateLabel(*r.t) + (members ? "::" + r.member : "");
        std::string mem;
        if (!members) { std::map<std::string, size_t> by; for (size_t k : r.idx) ++by[R.insts[k].member];
            std::vector<std::pair<size_t, std::string>> v; for (auto& kv : by) v.push_back({ kv.second, kv.first }); std::sort(v.rbegin(), v.rend());
            for (size_t m = 0; m < v.size() && m < 5; ++m) mem += (m ? " " : "") + (v[m].second.empty() ? std::string("(self)") : v[m].second) + "(" + std::to_string(v[m].first) + ")";
            if (v.size() > 5) mem += " ..."; }
        printf("  %-48s arity %-2d %5zu inst  sizes %-12s %s\n", label.c_str(), r.t->arity, r.idx.size(), SizeRange(R, r.idx).c_str(), mem.c_str());
    }
    if (matched > shown.size()) printf("// ... %zu more (--max N, --min N)\n", matched - shown.size());
    printf("// `templates %s --instances <template[::member]>` lists the functions of one family\n", pos[0].c_str());
    return 0;
}


// ===========================================================================================
// templates <module> clusters | transfer
// ===========================================================================================
struct Work {
    std::string module, path, sha; uint64_t base = 0;
    std::vector<rmtempl::Unit> u;
    std::map<uint32_t, size_t> at;                 // rva -> index into u
    rmtempl::SizeDb sizes;
    size_t nNamed = 0, nTpl = 0, nSigNamed = 0, nRtti = 0;
    std::vector<std::string> notes;
};

inline std::string JoinArgsFwd(const std::vector<std::string>& a) { std::string r; for (size_t i = 0; i < a.size(); ++i) r += (i ? "," : "") + a[i]; return r; }

// the class part of a name (callee evidence) and, for templates, its family
inline void FillUnitName(rmtempl::Unit& x, const rmtempl::Name& n) {
    rmtempl::PrintOpt o; o.dropKw = true;
    x.fam = rmtempl::FamilyOf(n); x.tpl = x.fam.ok;
    if (x.tpl) {
        x.cscope = (x.fam.scope.empty() ? x.fam.tmpl : x.fam.scope + "::" + x.fam.tmpl) + "<" + JoinArgsFwd(x.fam.args) + ">"; x.cargs = x.fam.args;
    } else if (n.comps.size() >= 2) {
        rmtempl::Name sc = n; sc.comps.pop_back(); x.cscope = rmtempl::PrintName(sc, o);
    }
}

// one Unit per indexed function: shape, name (provider, then sig hits), RTTI membership
inline bool LoadWork(const std::string& modTok, const std::string& dll, const Opts& op, Work& W, const std::string& sizesFile) {
    libsig::Image im; std::vector<libsig::Fn> fns;
    if (!sigsverb::LoadTarget(modTok, dll, W.module, W.path, W.sha, W.base, im, fns)) return false;
    W.u.resize(fns.size());
    unsigned nth = (std::max)(1u, (std::min)(16u, std::thread::hardware_concurrency()));
    std::atomic<size_t> next{ 0 };
    std::vector<std::thread> th;
    for (unsigned t = 0; t < nth; ++t) th.emplace_back([&] {
        rmtempl::Shaper sh;
        for (;;) { size_t i = next.fetch_add(64); if (i >= fns.size()) break;
            for (size_t k = i; k < (std::min)(fns.size(), i + 64); ++k) W.u[k].fx = sh.Extract(im, fns[k].begin, fns[k].end); } });
    for (auto& t : th) t.join();
    for (size_t i = 0; i < fns.size(); ++i) { W.u[i].fx.rva = fns[i].begin; W.at[fns[i].begin] = i; }
    const rmnames::Provider& P = rmnames::For(W.module, W.path, W.base);
    for (auto& kv : P.best) {
        auto it = W.at.find(kv.first); if (it == W.at.end()) continue;
        rmtempl::Unit& x = W.u[it->second];
        x.named = true; x.guess = kv.second.guess; x.full = kv.second.name; ++W.nNamed;
        rmtempl::Sym y;
        if (kv.second.name[0] == '?') y = rmtempl::Demangle(kv.second.name);                  // decorated name stored as the name
        else { rmtempl::Parser p(kv.second.name); y = p.ParseSymbol(); }
        if (!y.ok) continue;
        FillUnitName(x, y.name); if (x.tpl) ++W.nTpl;
    }
    if (op.sigs) {
        libsig::Db db; std::vector<std::string> used;
        if (sigsverb::LoadSets({}, db, used) && !db.sigs.empty()) {
            libsig::MatchOpts mo; mo.minConcrete = 16;
            libsig::MatchResult R = libsig::Match(db, im, fns, mo);
            for (auto& h : R.hits) {
                auto it = W.at.find(h.rva); if (it == W.at.end()) continue;
                rmtempl::Unit& x = W.u[it->second]; if (x.named) continue;
                rmtempl::Sym y = rmtempl::Demangle(h.name); x.named = true; x.full = h.name; ++W.nSigNamed;
                if (y.ok) { FillUnitName(x, y.name); if (x.tpl) ++W.nTpl; }
            }
        }
    }
    if (op.rtti) {
        std::vector<uint8_t> img; std::vector<ExSec> secs; clsm::Model M;
        if (LoadPeImage(W.path, img, secs) && M.build(img, secs, W.base)) {
            for (auto& kv : M.byName) {
                const clsm::Cls& c = kv.second; if (c.decorated.find("?$") == std::string::npos) continue;
                rmtempl::Sym y = rmtempl::Demangle(c.decorated); if (!y.ok) continue;
                rmtempl::Fam f = rmtempl::FamilyOf(y.name); if (!f.ok) continue;
                for (auto& vt : c.vts) for (uint32_t fn : vt.fns) {
                    auto it = W.at.find(fn); if (it == W.at.end()) continue;
                    rmtempl::Unit& x = W.u[it->second]; if (x.hasRtti) { x.hasRtti = false; x.rtti = rmtempl::Fam(); x.full += ""; continue; }   // shared by two classes: ambiguous
                    x.hasRtti = true; x.rtti = f; ++W.nRtti;
                }
            }
        }
    }
    // known sizes: the user types of this build, then --type-sizes
    {
#ifdef REVERSEME_HAVE_NATIVE
        auto us = std::make_shared<types::UserStore>(); std::string e;
        if (types::LoadUserStore(annot::StoreRoot() + "/usertypes", W.sha, *us, e))
            for (size_t sid = 0; sid < us->t.structs.size(); ++sid) { const auto& S = us->t.structs[sid]; if (!S.anon && !S.name.empty() && S.size) W.sizes.user[rmtempl::SizeDb::Norm(S.name)] = S.size; }
#endif
        if (!sizesFile.empty()) {
            std::ifstream f(sizesFile); std::stringstream ss; ss << f.rdbuf(); rmjson::Value v; std::string e2;
            if (!rmjson::Parse(ss.str(), v, e2) || !v.isObj()) { std::cerr << "[ERROR] --type-sizes " << sizesFile << ": " << (e2.empty() ? "not a JSON object {name: size}" : e2) << "\n"; return false; }
            for (auto& kv : v.o) if (kv.second.isNum()) W.sizes.user[rmtempl::SizeDb::Norm(kv.first)] = (int64_t)kv.second.n;
        }
    }
    return true;
}

inline std::string FamLabel(const rmtempl::Fam& f) {
    return (f.scope.empty() ? f.tmpl : f.scope + "::" + f.tmpl) + "<" + std::string(f.args.empty() ? "" : "…") + ">" + (f.member.empty() ? "" : "::" + f.member);
}

inline int RunClusters(const std::string& modTok, const std::string& dll, const Opts& op, uint32_t minInsns, long top, bool json, bool onlyTpl = false, bool showNames = false) {
    Work W; if (!LoadWork(modTok, dll, op, W, "")) return 2;
    rmtempl::Options o; o.minInsns = minInsns;
    auto cl = rmtempl::MakeClusters(W.u, o);
    size_t covered = 0, withTpl = 0, unnamedIn = 0, mixed = 0;
    for (auto& c : cl) { covered += c.members.size(); if (c.tplNamed) { ++withTpl; unnamedIn += c.unnamed; } if (c.tplNamed && c.plainNamed) ++mixed; }
    if (json) {
        std::ostringstream os; os << "{\"module\":\"" << JsonEsc(W.module) << "\",\"functions\":" << W.u.size() << ",\"min_insns\":" << minInsns << ",\"clusters\":" << cl.size()
            << ",\"functions_in_clusters\":" << covered << ",\"clusters_with_template_name\":" << withTpl << ",\"unnamed_in_those\":" << unnamedIn << ",\"rows\":[";
        for (size_t i = 0; i < cl.size() && (long)i < top; ++i) { auto& c = cl[i];
            os << (i ? "," : "") << "{\"size\":" << c.members.size() << ",\"insns\":" << c.ninsn << ",\"named\":" << c.named << ",\"template_named\":" << c.tplNamed << ",\"unnamed\":" << c.unnamed
               << ",\"varying_constants\":" << c.varying << ",\"members\":[";
            for (size_t k = 0; k < c.members.size() && k < 16; ++k) os << (k ? "," : "") << "\"0x" << std::hex << std::uppercase << W.u[c.members[k]].fx.rva << std::dec << "\"";
            os << "]}"; }
        os << "]}\n"; std::cout << os.str(); return 0;
    }
    printf("// templates %s clusters: %zu function(s) hashed (>= %u insns), %zu cluster(s) of 2+ same-shape functions covering %zu\n", W.module.c_str(), W.u.size(), minInsns, cl.size(), covered);
    printf("//   %zu cluster(s) contain a template-named function; %zu unnamed function(s) sit in them (transfer candidates)\n", withTpl, unnamedIn);
    long shownN = 0;
    for (size_t i = 0; i < cl.size() && shownN < top; ++i) { auto& c = cl[i];
        if (onlyTpl && !c.tplNamed) continue;
        ++shownN;
        std::string lab;
        for (size_t m : c.members) if (W.u[m].tpl && !W.u[m].hold) { lab = FamLabel(W.u[m].fam); break; }
        printf("  %5zu fn  %4u insns  %4zu named (%zu template)  %4zu unnamed  %3zu varying const(s)  %s\n", c.members.size(), c.ninsn, c.named, c.tplNamed, c.unnamed, c.varying,
               lab.empty() ? "(no template name)" : lab.c_str());
        if (showNames) { int n = 0; for (size_t m : c.members) { if (!W.u[m].named) continue; if (n++ >= 6) break; printf("          +0x%-8X %s\n", W.u[m].fx.rva, W.u[m].full.c_str()); } } }
    printf("// `templates %s transfer` names the unnamed members of the template-named clusters\n", modTok.c_str());
    return 0;
}

inline std::string JoinArgs(const std::vector<std::string>& a) { std::string r; for (size_t i = 0; i < a.size(); ++i) r += (i ? "," : "") + a[i]; return r; }

// hold-out evaluation: hide some template-named functions, transfer from the rest, compare with the hidden names
struct Eval {
    size_t hidden = 0, seedsLeft = 0, proposed = 0, familyOk = 0, exact = 0, partialOk = 0, wrong = 0, onNever = 0;
    size_t medN = 0, medOk = 0, lowN = 0, lowOk = 0;
};

inline int RunTransfer(const std::string& modTok, const std::string& dll, const Opts& op, const rmtempl::Options& to, bool apply, bool dry, bool force, bool list, bool json,
                       const std::string& by, const std::string& sizesFile, int holdPct, unsigned holdSeed, long maxList) {
    Work W; if (!LoadWork(modTok, dll, op, W, sizesFile)) return 2;
    std::map<uint32_t, rmtempl::Fam> truth; std::map<uint32_t, std::string> truthName;
    if (holdPct > 0) {
        for (auto& x : W.u) {
            if (!x.tpl || x.fam.local || !rmtempl::tr_detail::OkMember(x.fam.member) || !x.named || x.guess) continue;
            uint64_t h = (uint64_t)x.fx.rva * 0x9E3779B97F4A7C15ull ^ ((uint64_t)holdSeed * 0xD1B54A32D192ED03ull); h ^= h >> 29; h *= 0xBF58476D1CE4E5B9ull; h ^= h >> 32;
            if ((int)(h % 100) < holdPct) { x.hold = true; truth[x.fx.rva] = x.fam; truthName[x.fx.rva] = x.full; }
        }
    }
    auto cl = rmtempl::MakeClusters(W.u, to);
    std::vector<rmtempl::Proposal> props;
    std::map<std::string, size_t> why;
    for (size_t i = 0; i < cl.size(); ++i) { rmtempl::TransferCluster(W.u, W.at, cl[i], i, W.sizes, to, props); if (!cl[i].reason.empty()) ++why[cl[i].reason]; }
    if (holdPct > 0) {
        Eval E; E.hidden = truth.size(); E.seedsLeft = W.nTpl - truth.size() + 0;
        for (auto& p : props) {
            auto t = truth.find(p.rva);
            if (t == truth.end()) { ++E.onNever; continue; }
            ++E.proposed;
            const rmtempl::Fam& g = t->second;
            bool fam = g.scope == p.fam.scope && g.tmpl == p.fam.tmpl && g.member == p.fam.member && g.args.size() == p.fam.args.size();
            if (fam) ++E.familyOk;
            bool bad = !fam, any = false;
            if (fam) for (size_t j = 0; j < g.args.size(); ++j) { if (p.fam.args[j] == "?") continue; any = true; if (rmtempl::SizeDb::Norm(p.fam.args[j]) != rmtempl::SizeDb::Norm(g.args[j])) bad = true; }
            bool okAll = !bad;
            if (bad) ++E.wrong; else if (p.unknown == 0) ++E.exact; else ++E.partialOk;
            (void)any;
            if (p.conf == "med") { ++E.medN; E.medOk += okAll; } else { ++E.lowN; E.lowOk += okAll; }
        }
        size_t newNames = E.onNever;
        if (json) {
            printf("{\"module\":\"%s\",\"holdout_pct\":%d,\"seed\":%u,\"hidden\":%zu,\"proposed_on_hidden\":%zu,\"family_correct\":%zu,\"exact\":%zu,\"partial_correct\":%zu,\"wrong\":%zu,"
                   "\"med\":{\"n\":%zu,\"correct\":%zu},\"low\":{\"n\":%zu,\"correct\":%zu},\"new_names_on_unnamed\":%zu,\"clusters\":%zu}\n",
                   JsonEsc(W.module).c_str(), holdPct, holdSeed, E.hidden, E.proposed, E.familyOk, E.exact, E.partialOk, E.wrong, E.medN, E.medOk, E.lowN, E.lowOk, newNames, cl.size());
            return 0;
        }
        auto pc = [](size_t a, size_t b) { return b ? 100.0 * (double)a / (double)b : 0.0; };
        printf("// templates %s transfer, hold-out evaluation: %d%% of the %zu template-named functions hidden (seed %u)\n", W.module.c_str(), holdPct, W.nTpl, holdSeed);
        printf("//   hidden %zu; proposals on hidden %zu (coverage %.1f%%)\n", E.hidden, E.proposed, pc(E.proposed, E.hidden));
        printf("//   template+member correct: %zu / %zu = %.1f%%\n", E.familyOk, E.proposed, pc(E.familyOk, E.proposed));
        printf("//   arguments: fully right %zu, known slots all right (rest ?) %zu, a known slot wrong %zu  -> no-wrong precision %.1f%%\n", E.exact, E.partialOk, E.wrong, pc(E.exact + E.partialOk, E.proposed));
        printf("//   by confidence: med %zu/%zu right (%.1f%%), low %zu/%zu right (%.1f%%)\n", E.medOk, E.medN, pc(E.medOk, E.medN), E.lowOk, E.lowN, pc(E.lowOk, E.lowN));
        printf("//   %zu proposal(s) on functions that never had a name (the real output)\n", newNames);
        for (auto& w : why) printf("//   clusters skipped: %-34s %zu\n", w.first.c_str(), w.second);
        if (list) { long n = 0; for (auto& p : props) { auto t = truthName.find(p.rva); if (t == truthName.end() || (maxList && n >= maxList)) continue; ++n;
            printf("  +0x%-8X %-4s %s\n       was %s\n       %s\n", p.rva, p.conf.c_str(), p.name.c_str(), t->second.c_str(), p.evidence.c_str()); } }
        return 0;
    }
    // ---- real run
    const rmnames::Provider& P = rmnames::For(W.module, W.path, W.base);
    auto cur = annot::Load(W.sha);
    size_t nNew = 0, nRe = 0, nSame = 0, nKept = 0, nMed = 0, nLow = 0; std::vector<annot::Record> writes; std::vector<const rmtempl::Proposal*> shown;
    for (auto& p : props) {
        auto e = P.find(p.rva);
        if (e && e->by != by && !force) { ++nKept; continue; }
        auto ci = cur.find(p.rva);
        if (ci != cur.end() && ci->second.by != by && !ci->second.name.empty() && !rmnames::IsAutoName(ci->second.name) && !force) { ++nKept; continue; }
        if (ci != cur.end() && ci->second.name == p.name && ci->second.by == by) { ++nSame; continue; }
        (ci != cur.end() && ci->second.by == by ? nRe : nNew)++;
        (p.conf == "med" ? nMed : nLow)++;
        annot::Record r; if (ci != cur.end()) r = ci->second;
        r.rva = p.rva; r.name = p.name; r.by = by; r.confidence = p.conf; r.module = W.module; r.ts = annot::NowStamp(); r.evidence = p.evidence;
        writes.push_back(r); shown.push_back(&p);
    }
    if (json) {
        std::ostringstream os; os << "{\"module\":\"" << JsonEsc(W.module) << "\",\"clusters\":" << cl.size() << ",\"proposals\":" << props.size() << ",\"new\":" << nNew << ",\"replaced\":" << nRe << ",\"unchanged\":" << nSame
           << ",\"kept\":" << nKept << ",\"med\":" << nMed << ",\"low\":" << nLow << ",\"applied\":" << ((apply && !dry) ? "true" : "false") << ",\"names\":[";
        for (size_t i = 0; i < shown.size() && (!maxList || (long)i < maxList); ++i) { auto& p = *shown[i];
            os << (i ? "," : "") << "{\"rva\":\"0x" << std::hex << std::uppercase << p.rva << std::dec << "\",\"name\":\"" << JsonEsc(p.name) << "\",\"confidence\":\"" << p.conf << "\",\"evidence\":\"" << JsonEsc(p.evidence) << "\"}"; }
        os << "]}\n"; std::cout << os.str();
    } else {
        printf("// templates %s transfer: %zu cluster(s), %zu proposal(s): %zu new, %zu replaced, %zu unchanged, %zu kept (function already has a real name)\n", W.module.c_str(), cl.size(), props.size(), nNew, nRe, nSame, nKept);
        printf("//   confidence: med %zu, low %zu (low = some template argument stays ?)\n", nMed, nLow);
        for (auto& w : why) printf("//   clusters skipped: %-34s %zu\n", w.first.c_str(), w.second);
        if (list) { long n = 0; for (auto* p : shown) { if (maxList && n++ >= maxList) break; printf("  +0x%-8X %-4s %s\n", p->rva, p->conf.c_str(), p->name.c_str()); } }
    }
    if (!apply) { if (!json) printf("// --apply writes these as by=%s (a real name always wins); --list prints them; --holdout 50 measures precision\n", by.c_str()); return 0; }
    if (dry) { fprintf(json ? stderr : stdout, "// --dry-run: nothing written (%zu record(s) would go to %s)\n", writes.size(), annot::PathForBuild(W.sha).c_str()); return 0; }
    for (auto& r : writes) { std::string werr; if (!annot::Append(W.sha, r, werr)) { std::cerr << "[ERROR] " << werr << "\n"; return 2; } }
    rmnames::Invalidate();
    fprintf(json ? stderr : stdout, "// wrote %zu record(s) to %s\n", writes.size(), annot::PathForBuild(W.sha).c_str());
    return 0;
}

inline int RunSub(int argc, char** argv, const std::string& sub) {
    std::string dll, sizesFile, by = "template-transfer"; std::vector<std::string> pos; Opts op;
    bool onlyTpl = false, showNames = false, json = false, apply = false, dry = false, force = false, list = false; uint32_t minInsns = 6; long top = 30, maxList = 0; int hold = 0; unsigned seed = 1;
    rmtempl::Options to;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--json") json = true; else if (a == "--apply") apply = true; else if (a == "--dry-run" || a == "-n") dry = true;
        else if (a == "--force") force = true; else if (a == "--list") list = true;
        else if (a == "--no-sigs") op.sigs = false; else if (a == "--no-rtti") op.rtti = false;
        else if (a == "--min-insns" && i + 1 < argc) minInsns = (uint32_t)atoi(argv[++i]);
        else if (a == "--top" && i + 1 < argc) top = atol(argv[++i]);
        else if ((a == "--max" || a == "--limit") && i + 1 < argc) { maxList = atol(argv[++i]); top = maxList; }
        else if (a == "--by" && i + 1 < argc) by = argv[++i];
        else if (a == "--type-sizes" && i + 1 < argc) sizesFile = argv[++i];
        else if (a == "--no-low") to.allowLow = false;
        else if (a == "--template") onlyTpl = true; else if (a == "--names") showNames = true;
        else if (a == "--holdout" && i + 1 < argc) { std::string v = argv[++i]; size_t c = v.find(','); hold = atoi(v.substr(0, c).c_str()); if (c != std::string::npos) seed = (unsigned)atoi(v.c_str() + c + 1); }
        else pos.push_back(a); }
    to.minInsns = minInsns;
    if (pos.size() < 2) return Usage();
    if (sub == "clusters") return RunClusters(pos[0], dll, op, minInsns, top, json, onlyTpl, showNames);
    return RunTransfer(pos[0], dll, op, to, apply, dry, force, list, json, by, sizesFile, hold, seed, maxList);
}

} // namespace templverb
