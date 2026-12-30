// winapp/InvGather.cpp -- expand paths, read PE headers on a small thread pool, join services.
#include "winapp/Inventory.h"
#include <atomic>
#include <thread>
#include <mutex>

namespace wa {

std::string NormPath(const std::string& p) {
    std::string s = Lower(p); for (auto& c : s) if (c == '\\') c = '/';
    std::vector<std::string> out; for (auto& part : Split(s, '/')) { if (part == "." ) continue; if (part == ".." && !out.empty()) { out.pop_back(); continue; } out.push_back(part); }
    return Join(out, "/");
}

static std::string Tail(const std::string& norm) {      // last three components: tolerates a differently spelled mount prefix
    auto v = Split(norm, '/'); if (v.size() > 3) v.erase(v.begin(), v.end() - 3); return Join(v, "/");
}

std::string ShortVersion(const PeInfo& p) {
    std::string v = !p.fileVersion.empty() ? p.fileVersion : p.fixedVersion;
    size_t sp = v.find(' '); return sp == std::string::npos ? v : v.substr(0, sp);
}

static bool WantExt(const InvOpts& o, const std::string& path) {
    if (o.all) return true;
    size_t d = path.find_last_of('.'), s = path.find_last_of('/');
    if (d == std::string::npos || (s != std::string::npos && d < s)) return false;
    std::string e = Lower(path.substr(d + 1)); for (auto& x : o.exts) if (x == e) return true; return false;
}

static bool Matches(const InvOpts& o, const InvRow& r) {
    for (auto& m : o.match) {
        std::string hay = r.name + "\n" + r.pe.description + "\n" + r.pe.product + "\n" + r.pe.company + "\n" + r.pe.originalName + "\n" + r.pe.internalName + "\n" + r.path;
        for (auto& s : r.svc) hay += "\n" + s->name;
        if (!IContains(hay, m)) return false;
    }
    for (auto& t : o.tags) if (!r.pe.tags.count(Lower(t))) return false;
    if (!o.kind.empty()) { std::string k = r.pe.kind(); if (o.kind != k && !(o.kind == "dotnet" && r.pe.dotnet) && !(o.kind == "dll" && r.pe.isDll && !r.pe.isDriver)) return false; }
    return true;
}

bool Gather(const InvOpts& o, InvResult& R, std::string& err) {
    std::vector<std::string> files = ExpandPaths(o.patterns, o.recursive, err);
    std::vector<std::string> cand; for (auto& f : files) if (WantExt(o, f)) cand.push_back(f);
    R.scanned = cand.size();
    if (o.services) {
        WinRoot wr = o.win.empty() ? WinRoot() : FindWinRoot(o.win); std::string e2;
        if (!o.win.empty() && !wr.ok()) { err += "not a Windows directory (no System32): " + o.win + "\n"; return false; }
        if (LoadServices(wr, o.systemHive, o.softwareHive, R.set, e2)) R.haveSet = true; else { err += e2 + "\n"; return false; }
    }
    std::vector<InvRow> rows(cand.size()); std::atomic<size_t> next{0};
    auto work = [&] { for (size_t i; (i = next++) < cand.size();) { rows[i].path = cand[i]; size_t s = cand[i].find_last_of('/'); rows[i].name = s == std::string::npos ? cand[i] : cand[i].substr(s + 1);
                                                   rows[i].ok = ReadPe(cand[i], rows[i].pe); } };
    std::vector<std::thread> th; int n = std::max(1, std::min<int>(o.jobs, (int)cand.size() ? (int)cand.size() : 1));
    for (int i = 0; i < n; ++i) th.emplace_back(work); for (auto& t : th) t.join();
    std::map<std::string, std::vector<const Service*>> byFile, byTail;
    if (R.haveSet) for (auto& s : R.set.list) { std::string h = !s.dllHost.empty() ? s.dllHost : s.exeHost; if (!h.empty()) { byFile[NormPath(h)].push_back(&s); byTail[Tail(NormPath(h))].push_back(&s); } }
    for (auto& r : rows) {
        if (!r.ok) { if (r.pe.err.compare(0, 6, "not a ") == 0) ++R.notPe; else ++R.failed; continue; }
        auto it = byFile.find(NormPath(r.path)); if (it != byFile.end()) r.svc = it->second;
        else { auto t2 = byTail.find(Tail(NormPath(r.path))); if (t2 != byTail.end()) r.svc = t2->second; }
        if (Matches(o, r)) R.rows.push_back(std::move(r));
    }
    return true;
}

} // namespace wa
