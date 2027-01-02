// import/ApplyNames.cpp -- the names phase: same rules as `names <m> import` (docs/NAMES.md).
//   a real name is never overwritten without --force; a library-signature name (by=sig:*) is the weakest;
//   auto names (sub_, loc_, FUN_ ...), non-user data labels, addresses outside the image are skipped.
#include "import/ApplyInt.h"

namespace rmimport {

void PhaseNames(Ctx& c) {
    Report& r = c.r;
    size_t nIn = c.d.names.size(), nAuto = 0, nKind = 0, nOut = 0, nNotCode = 0, nSame = 0, nKept = 0, nNew = 0, nOver = 0, nDup = 0;
    std::set<uint32_t> seen; size_t keptEx = 0, overEx = 0;
    for (auto& it : c.d.names) {
        if (c.e.isAutoName && c.e.isAutoName(it.name)) { ++nAuto; continue; }
        bool isFn = it.kind.empty() || it.kind == "function" || it.kind == "func";
        if (!isFn && !it.user) { ++nKind; continue; }
        const Sec* s = c.e.secOf(it.rva);
        if (!s) { ++nOut; r.why("names", "address outside the image", Hex(it.rva) + " " + it.name); continue; }
        if (isFn && !s->code) { ++nNotCode; r.why("names", "function name on an address that is not code", Hex(it.rva) + " " + it.name); continue; }
        if (!seen.insert(it.rva).second) { ++nDup; continue; }
        auto ci = c.cur.find(it.rva);
        bool had = ci != c.cur.end();
        const annot::Record* old = had ? &ci->second : nullptr;
        auto dec = [&]() { if (!it.decorated.empty()) AddBlock(c, it.rva, "names", "decorated", it.decorated); };
        if (had && old->name == it.name) { ++nSame; dec(); continue; }
        bool real = had && !old->name.empty() && !(c.e.isAutoName && c.e.isAutoName(old->name));
        const bool reread = (c.by.rfind("ReverseMe IL2CPP", 0) == 0 || c.by.rfind("ReverseMe Delphi", 0) == 0) && old && old->by == c.by;   // names this reader gave itself: a newer version may know better
        if (real && !c.o.force && !reread && old->by.compare(0, 4, "sig:") != 0) {
            ++nKept; r.why("names", "kept: the store already has a name there (--force overwrites)", Hex(it.rva) + " " + old->name + " (by " + old->by + ") over " + it.name);
            if (keptEx++ < 5) r.examples.push_back("kept   " + Hex(it.rva) + " " + old->name + " (by " + old->by + ") over " + it.name);
            continue;
        }
        if (real) { ++nOver; if (overEx++ < 5) r.examples.push_back("over   " + Hex(it.rva) + " " + old->name + " -> " + it.name); } else ++nNew;
        annot::Record& w = c.rec(it.rva);
        w.name = it.name; w.by = c.by; w.confidence = c.o.conf; w.module = c.e.module;
        w.evidence = c.evidence() + (c.d.sha.empty() ? " (no input hash in source)" : " (input sha256 matches)");
        if (it.kind == "data" && std::find(w.tags.begin(), w.tags.end(), "global") == w.tags.end()) w.tags.push_back("global");
        dec();
    }
    r.c("names", "in the database") = nIn;
    r.c("names", "new") = nNew;
    r.c("names", "overwritten") = nOver;
    r.c("names", "unchanged") = nSame;
    r.c("names", "kept (existing name)") = nKept;
    r.c("names", "skipped: auto names") = nAuto;
    r.c("names", "skipped: non-user data/labels") = nKind;
    r.c("names", "skipped: outside the image") = nOut;
    r.c("names", "skipped: function name not in code") = nNotCode;
    r.c("names", "skipped: duplicate rva") = nDup;
    if (nIn && (nOut + nNotCode) * 2 > nIn) r.examples.push_back("WARNING: most addresses do not land in this image's code -- wrong build or wrong image base?");
}

} // namespace rmimport
