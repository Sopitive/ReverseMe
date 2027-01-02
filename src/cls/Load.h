#pragma once
// cls/Load.h -- where the class layer's data lives and how it is read back (store + analysis cache).
#include <unistd.h>   // getpid: two processes may write at once
#include "cls/Merge2.h"
#include "BinaryCache.h"
#include <sys/stat.h>

namespace rmcls {

constexpr int kInferVersion = 13;        // bump when the structural inference changes: older caches are ignored

inline std::string CacheFile(const std::string& sha) { return bincache::BinCacheDir(sha) + "/" + sha.substr(0, 16) + ".clsinf"; }

// The cache holds by=infer records of the last structural run: line 1 {"kind":"meta","clsinf":N}.
inline bool CacheValid(const std::string& sha) {
    std::ifstream f(CacheFile(sha)); std::string l; if (!std::getline(f, l)) return false;
    std::string v; return annot::GetStr(l, "clsinf", v) && atoi(v.c_str()) == kInferVersion;
}
inline std::vector<Rec> ReadCache(const std::string& sha) {
    if (sha.empty() || !CacheValid(sha)) return {};
    return ReadFile(CacheFile(sha));
}
inline bool WriteCache(const std::string& sha, const std::vector<Rec>& recs, const std::string& module, std::string& err) {
    bincache::EnsureCacheDir();
    std::string tmp = CacheFile(sha) + "." + std::to_string((long)::getpid()) + ".tmp", all = "{\"kind\":\"meta\",\"clsinf\":\"" + std::to_string(kInferVersion) + "\",\"module\":\"" + annot::Esc(module) + "\"}\n";
    for (auto& r : recs) all += (r.kind == Rec::ClassDef ? EmitClass("define", r.c, module) : EmitMember("set", r.m, module)) + "\n";
    { std::ofstream f(tmp, std::ios::binary); if (!f) { err = "cannot write " + tmp; return false; } f.write(all.data(), (std::streamsize)all.size()); if (!f) { err = "write failed: " + tmp; return false; } }
    if (std::rename(tmp.c_str(), CacheFile(sha).c_str()) != 0) { err = "cannot rename " + tmp; return false; }
    return true;
}

// Store only (what a plain `func` reads): user records and applied inference.
inline Db LoadStoreDb(const std::string& sha) { return sha.empty() ? Db() : Build(ReadFile(annot::PathForBuild(sha))); }
// Cache + store, with `extra` (name-derived records) underneath both.
inline Db LoadFullDb(const std::string& sha, const std::vector<Rec>& extra = {}) {
    std::vector<Rec> all = extra; auto c = ReadCache(sha); all.insert(all.end(), c.begin(), c.end());
    auto s = sha.empty() ? std::vector<Rec>() : ReadFile(annot::PathForBuild(sha)); all.insert(all.end(), s.begin(), s.end());
    return Build(all);
}

}  // namespace rmcls
