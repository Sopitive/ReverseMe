#pragma once
//
// dc/InlineIo.h — byte serialisation of a whole InlineScan (the `inlines` / `func` / `db --inlines` scan cache,
// <cache>/<sha16>.i<options hash>.dcisc, written by Decompiler::scanInlinesCached in SumCache.cpp).
//
#include "Inline.h"
#include <cstring>

namespace dc { namespace inlio {

struct W {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u32(uint32_t v) { b.insert(b.end(), (uint8_t*)&v, (uint8_t*)&v + 4); }
    void u64(uint64_t v) { b.insert(b.end(), (uint8_t*)&v, (uint8_t*)&v + 8); }
    void str(const std::string& s) { u32((uint32_t)s.size()); b.insert(b.end(), s.begin(), s.end()); }
};
struct R {
    const uint8_t* p; size_t n, o = 0; bool ok = true;
    R(const uint8_t* p_, size_t n_) : p(p_), n(n_) {}
    uint8_t u8() { if (o + 1 > n) { ok = false; return 0; } return p[o++]; }
    uint32_t u32() { uint32_t v = 0; if (o + 4 > n) { ok = false; return 0; } memcpy(&v, p + o, 4); o += 4; return v; }
    uint64_t u64() { uint64_t v = 0; if (o + 8 > n) { ok = false; return 0; } memcpy(&v, p + o, 8); o += 8; return v; }
    std::string str() { uint32_t l = u32(); if (!ok || o + l > n) { ok = false; return {}; } std::string s((const char*)p + o, l); o += l; return s; }
};

inline void PutSite(W& w, const InlineSite& s) {
    for (uint32_t v : { s.func, s.start, s.end, s.tmpl, s.tstart, (uint32_t)s.tmplLen, (uint32_t)s.matched, (uint32_t)s.skipped, (uint32_t)s.imms, (uint32_t)s.immsEq,
                        (uint32_t)s.calls, (uint32_t)s.tcallers, (uint32_t)s.evMatched, (uint32_t)s.evTotal, s.cls, (uint32_t)s.exact }) w.u32(v);
    w.u8(s.callerRule); w.u8(s.fuzzy); w.u8((uint8_t)s.kind); w.str(s.bindings);
    const InlineCollapse& c = s.col;
    w.u8(c.ok); w.u8(c.intLive); w.u8(c.fltLive); w.u8(c.flagsWritten); w.u8(c.retIntSize); w.u8(c.retFltSize);
    w.u32(c.retIntReg); w.u32(c.retFltReg);
    for (int k = 0; k < 8; ++k) w.u8((uint8_t)c.arg[k]);
    w.u32((uint32_t)s.insns.size());
    for (uint32_t r : s.insns) w.u32(r);
}
inline bool GetSite(R& r, InlineSite& s) {
    uint32_t v[16]; for (auto& x : v) x = r.u32();
    s.func = v[0]; s.start = v[1]; s.end = v[2]; s.tmpl = v[3]; s.tstart = v[4]; s.tmplLen = (int)v[5]; s.matched = (int)v[6]; s.skipped = (int)v[7];
    s.imms = (int)v[8]; s.immsEq = (int)v[9]; s.calls = (int)v[10]; s.tcallers = (int)v[11]; s.evMatched = (int)v[12]; s.evTotal = (int)v[13];
    s.cls = v[14]; s.exact = (int)v[15];
    s.callerRule = r.u8() != 0; s.fuzzy = r.u8() != 0; s.kind = (char)r.u8(); s.bindings = r.str();
    InlineCollapse& c = s.col;
    c.ok = r.u8() != 0; c.intLive = r.u8() != 0; c.fltLive = r.u8() != 0; c.flagsWritten = r.u8() != 0; c.retIntSize = r.u8(); c.retFltSize = r.u8();
    c.retIntReg = (uint16_t)r.u32(); c.retFltReg = (uint16_t)r.u32();
    for (int k = 0; k < 8; ++k) c.arg[k] = (int8_t)r.u8();
    uint32_t ni = r.u32();
    if (!r.ok || ni > (r.n - r.o) / 4) { r.ok = false; return false; }
    s.insns.resize(ni);
    for (uint32_t i = 0; i < ni; ++i) s.insns[i] = r.u32();
    return r.ok;
}

inline void Put(W& w, const InlineScan& S) {
    w.u64(S.functions); w.u64(S.insns); w.u64(S.templates); w.u64(S.generic); w.u64(S.cloneTemplates);
    w.u32((uint32_t)S.classes.size());
    for (auto& c : S.classes) { w.u32(c.fn); w.u32(c.strict); w.u32(c.relaxed); }
    w.u32((uint32_t)S.sites.size());
    for (auto& s : S.sites) PutSite(w, s);
}
inline bool Get(R& r, InlineScan& S) {
    S.functions = r.u64(); S.insns = r.u64(); S.templates = r.u64(); S.generic = r.u64(); S.cloneTemplates = r.u64();
    uint32_t nc = r.u32();
    if (!r.ok || nc > (r.n - r.o) / 12) return false;
    S.classes.resize(nc);
    for (auto& c : S.classes) { c.fn = r.u32(); c.strict = r.u32(); c.relaxed = r.u32(); }
    uint32_t ns = r.u32();
    if (!r.ok || ns > (r.n - r.o) / 40) return false;
    S.sites.resize(ns);
    for (auto& s : S.sites) if (!GetSite(r, s)) return false;
    return r.ok && r.o == r.n;
}

// the options, as bytes: part of the cache key
inline void PutOpts(W& w, const InlineOptions& o) {
    for (int v : { o.minLen, o.maxLen, o.maxAnchor, o.cloneK, o.cloneMin, o.cloneMax, o.cloneEvK }) w.u32((uint32_t)v);
    for (double d : { o.minFrac, o.minEvFrac, o.ownFrac }) { uint64_t u; memcpy(&u, &d, 8); w.u64(u); }
    for (bool b : { o.fuzzy, o.cloneEvents, o.needCallers, o.clones }) w.u8(b);
}

}} // namespace dc::inlio
