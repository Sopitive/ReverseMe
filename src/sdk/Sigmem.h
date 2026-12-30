#pragma once
// sdk/Sigmem.h -- run the library signature sets (`sigs match`) over the module IN MEMORY and put the hits
// into Input.name / nameBy as `sig:<set>` for functions that have no name yet. Nothing is written to the
// store. This is what lets `sdk auto` see the statically linked CRT / STL without `sigs match --apply`.
#include "Load.h"

namespace sdk {

struct SigMem { size_t hits = 0, applied = 0; std::map<std::string, size_t> perLib; std::map<uint32_t, std::string> lib; };

inline SigMem ApplySigsInMemory(Loaded& L) {
    SigMem out; Input& I = L.in;
    libsig::Image im; std::string err; if (!im.Load(L.path, err)) return out;
    std::vector<libsig::Fn> fns; for (size_t f = 0; f < I.n(); ++f) fns.push_back({ I.fb[f], I.fe[f] });
    libsig::Db db; std::vector<std::string> used; if (!sigsverb::LoadSets({}, db, used) || db.sigs.empty()) return out;
    libsig::MatchOpts o; libsig::MatchResult R = libsig::Match(db, im, fns, o);
    std::vector<namesverb::Item> items; for (auto& h : R.hits) { namesverb::Item it; it.addr = h.rva; it.isRva = true; it.name = h.name; items.push_back(it); }
    namesverb::DemangleAll(items);
    for (size_t i = 0; i < R.hits.size(); ++i) { const libsig::Hit& h = R.hits[i]; ++out.hits; ++out.perLib[h.lib]; out.lib[h.rva] = h.lib;
        int f = I.fnStart(h.rva); if (f < 0 || !I.name[(size_t)f].empty()) continue;
        I.name[(size_t)f] = items[i].name; I.nameBy[(size_t)f] = "sig:" + h.lib; ++out.applied; }
    return out;
}

} // namespace sdk
