#pragma once
// ask/AskState.h -- the `state` Jev is shown for one function: the `digest --json` entry `classify`
// uses, plus what the questions need that the digest alone does not carry:
//   importCalls   a callee that is an import thunk (`jmp [iat]`) is unnamed in the digest
//                 (sub_18078933C); this says what it really is (VCRUNTIME140.dll!_CxxThrowException).
//                 Without it "does this function throw?" cannot be answered from call names.
//   importsCalled every import the function calls, directly or through a thunk.
//   decompiled    (--with-text) the decompiled C of the function, capped, from the code index.
// The result goes through jevc::TrimState (JevClassify.h) like classify's states, and the trim
// is reported, never silent.
#include "JevClassify.h"
#include "Classifier.h"
#include "sql/Sqlite.h"
#include <map>
#include <set>
#include <cstring>
#include <cmath>

namespace jask {

struct ImportInfo {
    std::map<uint32_t, std::vector<std::string>> byFn;      // function -> imports it calls
    std::map<std::string, std::string> thunk;               // callee display name -> dll!import
};

inline std::string IntList(const std::vector<uint32_t>& v) {
    std::string s; for (size_t i = 0; i < v.size(); ++i) s += (i ? "," : "") + std::to_string(v[i]);
    return s.empty() ? "NULL" : s;
}

inline void LoadImports(rmsql::Db& db, const std::vector<uint32_t>& batch, ImportInfo& out) {
    std::string e, in = IntList(batch);
    rmsql::Stmt s;
    if (s.prepare(db.get(), "SELECT DISTINCT func, import FROM import_calls_v WHERE func IN (" + in + ") ORDER BY func, import", e))
        while (s.step() == SQLITE_ROW) out.byFn[(uint32_t)s.int64(0)].push_back(s.text(1));
    rmsql::Stmt t;
    if (t.prepare(db.get(), "SELECT DISTINCT f.display, i.import FROM xrefs x JOIN functions f ON f.rva = x.dst AND f.is_import_thunk = 1 "
                            "JOIN import_refs i ON i.func = f.rva WHERE x.kind IN ('call','tail') AND x.src_func IN (" + in + ")", e))
        while (t.step() == SQLITE_ROW) out.thunk[t.text(0)] = t.text(1);
}

// The decompiled text is capped at whole lines; the cut is said in the text and returned.
inline std::string CapText(const std::string& text, size_t cap, std::string& note) {
    if (text.size() <= cap) return text;
    size_t cut = text.rfind('\n', cap); if (cut == std::string::npos || cut < cap / 2) cut = cap;
    size_t dropped = 0; for (size_t i = cut; i < text.size(); ++i) if (text[i] == '\n') ++dropped;
    note = "decompiled text cut to " + std::to_string(cut) + " of " + std::to_string(text.size()) + " chars (" + std::to_string(dropped) + " line(s) dropped)";
    return text.substr(0, cut) + "\n/* ... " + std::to_string(dropped) + " more line(s) not shown ... */\n";
}

// Reinterpret a stored integer bit-pattern as a float/double when its exponent looks real, so a
// config constant reads "0.1f" / "-9.8f" (the thing that identifies a settings/ctor function) rather
// than a meaningless "1065353216". Small integers (counts, flags) stay integers.
inline std::string FmtStored(double dv, int size) {
    long long v = (long long)dv;
    if (size == 4) { uint32_t u = (uint32_t)v; uint32_t e = (u >> 23) & 0xFF;
        if (e >= 100 && e <= 160) { float f; std::memcpy(&f, &u, 4); char b[32]; snprintf(b, sizeof b, "%gf", (double)f); return b; } }
    else if (size == 8) { uint64_t u = (uint64_t)v; uint32_t e = (uint32_t)((u >> 52) & 0x7FF);
        if (e >= 1000 && e <= 1055) { double f; std::memcpy(&f, &u, 8); char b[32]; snprintf(b, sizeof b, "%g", f); return b; } }
    char b[24]; snprintf(b, sizeof b, "%lld", v); return b;
}

// A one-line salient fingerprint of a function's constructor behaviour and the constants it writes --
// the signal that identifies a settings/ctor function (e.g. a physics world config) when it has no
// strings. Shared by the locate callee gist AND the SELF-frontier state, so "does this callee lead to
// it?" and "is THIS the answer?" see the same evidence. Blind-safe: a vtable is an rva (not a symbol),
// constants are binary data. "" when the function has no such fingerprint.
inline std::string Fingerprint(const rmjson::Value& d) {
    const rmjson::Value& objs = d["objects"];
    std::string vt; int writes = 0; std::vector<std::string> interesting, plain; std::set<std::string> seenC;
    for (size_t i = 0; i < objs.size(); ++i) {
        if (vt.empty() && objs[i].has("vtable")) vt = objs[i]["vtable"].str("");
        const rmjson::Value& fs = objs[i]["fields"];
        for (size_t j = 0; j < fs.size(); ++j) {
            if (fs[j]["w"].num(0) > 0) ++writes;
            int sz = (int)fs[j]["size"].num(0);
            const rmjson::Value& stv = fs[j]["stored"];
            for (size_t k = 0; k < stv.size(); ++k) {
                std::string c = FmtStored(stv[k].num(0), sz);
                if (!seenC.insert(c).second) continue;
                bool distinctive = c.find('.') != std::string::npos || (c.back() == 'f' && c != "0f" && c != "1f" && c != "-1f");
                (distinctive ? interesting : plain).push_back(c);
            }
        }
    }
    std::vector<std::string> consts = interesting;
    for (size_t i = 0; i < plain.size() && consts.size() < 8; ++i) consts.push_back(plain[i]);
    if (consts.size() > 8) consts.resize(8);
    std::string g;
    if (!vt.empty()) g += "ctor, installs vtable " + vt;
    if (writes) g += (g.empty() ? "" : "; ") + std::to_string(writes) + " field write(s)";
    if (!consts.empty()) { g += (g.empty() ? "" : "; ") + std::string("stores "); for (size_t i = 0; i < consts.size(); ++i) g += (i ? ", " : "") + consts[i]; }
    return g;
}

// digestFn: one element of digest --json's functions[]. `trimmed` is "" when nothing was cut.
inline rmjson::Value MakeState(const rmjson::Value& digestFn, uint32_t rva, const ImportInfo& imps, const std::string* text,
                               size_t textCap, std::string& trimmed) {
    rmjson::Value st = digestFn; trimmed.clear();
    { std::string fp = Fingerprint(digestFn); if (!fp.empty()) st.o["fingerprint"] = rmjson::Value(fp); }   // salient ctor/constant signal so SELF judges on the same evidence the callee gist shows
    auto it = imps.byFn.find(rva);
    if (it != imps.byFn.end() && !it->second.empty()) {
        rmjson::Array a; for (size_t i = 0; i < it->second.size() && i < 80; ++i) a.push_back(rmjson::Value(it->second[i]));
        st.o["importsCalled"] = rmjson::Value(a);
    }
    rmjson::Object calls;
    for (auto& key : { "calls", "tailCalls" }) {
        const rmjson::Value& cs = digestFn[key];
        for (size_t i = 0; i < cs.size(); ++i) { auto t = imps.thunk.find(cs[i].str()); if (t != imps.thunk.end()) calls[t->first] = rmjson::Value(t->second); }
    }
    if (!calls.empty()) st.o["importCalls"] = rmjson::Value(calls);
    std::string note;
    if (text && !text->empty()) { st.o["decompiled"] = rmjson::Value(CapText(*text, textCap, note)); }
    std::string rep = jevc::TrimState(st);
    trimmed = note.empty() ? rep : (rep.empty() ? note : note + "; " + rep);
    return st;
}

} // namespace jask
