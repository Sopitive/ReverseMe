#pragma once
// ---------------------------------------------------------------------------
// FnGist.h -- one short line that says what a function does, from the index alone.
//
// The same facts `explain` leads with (constant return, the strings it references,
// the functions it calls), read from the persistent index (BinaryCache.h) so a caller
// can afford one per row: `table` prints one per slot, the ambiguous-name refusal one
// per candidate address. No disassembly happens here.
//
//   "empty"                       body is effectively `ret`
//   "returns 0xC"                 `mov eax, 0Ch; ret` (FF_CONST_RET)
//   "tail to Foo"                 a single `jmp Foo`
//   "string 'x'; calls A, B (+3)" otherwise: first string, first callees, indirect count
// ---------------------------------------------------------------------------
#include "BinaryCache.h"
#include <cstdio>
#include <string>

namespace fngist {

inline std::string Clip(const std::string& s, size_t n) {
    std::string o;
    for (unsigned char c : s) o += (c < 0x20 || c == 0x7F) ? ' ' : (char)c;
    return o.size() > n ? o.substr(0, n - 3) + "..." : o;
}

// nameOf(rva) -> display name. maxCalls: callees named before "(+N)".
template <class NameFn>
inline std::string Gist(const bincache::View& v, uint32_t rva, NameFn nameOf, size_t maxCalls = 3) {
    const bincache::FnEntry* fe = v.ok ? v.find(rva) : nullptr;
    if (!fe) return "not an indexed function start";
    if (fe->flags & bincache::FF_ONLY_RET) return "empty";
    uint32_t nc = 0; const int64_t* calls = v.span(*fe, bincache::SP_CALL, nc);
    if ((fe->flags & bincache::FF_THUNK) && nc == 1) return "tail to " + nameOf((uint32_t)calls[0]);
    char b[64];
    if (fe->flags & bincache::FF_CONST_RET) {
        int64_t c = fe->constRetVal;
        if (c < 0 && c > -0x10000) snprintf(b, sizeof b, "returns %lld", (long long)c);
        else snprintf(b, sizeof b, "returns 0x%llX", (unsigned long long)c);
        return b;
    }
    std::string s;
    auto add = [&](const std::string& part) { if (!part.empty()) s += (s.empty() ? "" : "; ") + part; };
    if (fe->strCnt) { const char* st = v.str(*fe, 0); if (st && *st) add("string '" + Clip(st, 48) + "'"); }
    if (nc) {
        std::string c = "calls ";
        for (uint32_t k = 0; k < nc && k < maxCalls; ++k) c += (k ? ", " : "") + nameOf((uint32_t)calls[k]);
        if (nc > maxCalls) { snprintf(b, sizeof b, " (+%u)", nc - (uint32_t)maxCalls); c += b; }
        add(c);
    }
    if (fe->indirect) { snprintf(b, sizeof b, "%u indirect call(s)", fe->indirect); add(b); }
    if (s.empty()) { snprintf(b, sizeof b, "%u b, no calls or strings", fe->size); s = b; }
    return s;
}

} // namespace fngist
