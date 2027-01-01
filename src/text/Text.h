#pragma once
// text/Text.h -- short string helpers for code that reads and rewrites source text and reports. Text is bytes.
#include "text/Rx.h"
#include <cstdarg>
#include <cstdio>

namespace txt {

using Str = std::string;
using Lines = std::vector<Str>;
using rx::Match;
using rx::Re;

inline Lines Split(const Str& s, char c = '\n') { Lines o; size_t a = 0; for (size_t e; (e = s.find(c, a)) != Str::npos; a = e + 1) o.push_back(s.substr(a, e - a)); o.push_back(s.substr(a)); return o; }
inline Str Join(const Lines& l, const Str& sep = "\n") { Str o; for (size_t i = 0; i < l.size(); ++i) { if (i) o += sep; o += l[i]; } return o; }
inline Str LStrip(const Str& s) { size_t a = 0; while (a < s.size() && rx::IsSpace((unsigned char)s[a])) ++a; return s.substr(a); }
inline Str RStrip(const Str& s) { size_t e = s.size(); while (e && rx::IsSpace((unsigned char)s[e - 1])) --e; return s.substr(0, e); }
inline Str Strip(const Str& s) { return LStrip(RStrip(s)); }
inline Str Indent(const Str& s) { return s.substr(0, s.size() - LStrip(s).size()); }
inline Str Chomp(Str s) { while (!s.empty() && s.back() == '\n') s.pop_back(); return s; }
inline bool Starts(const Str& s, const Str& p) { return s.compare(0, p.size(), p) == 0; }
inline bool Ends(const Str& s, const Str& p) { return s.size() >= p.size() && s.compare(s.size() - p.size(), p.size(), p) == 0; }
inline bool StartsAny(const Str& s, std::initializer_list<const char*> ps) { for (auto p : ps) if (Starts(s, p)) return true; return false; }
inline bool Has(const Str& s, const Str& p) { return s.find(p) != Str::npos; }
inline Str Replace(const Str& s, const Str& a, const Str& b, int times = -1) {
    Str o; size_t p = 0;
    for (size_t e; times && (e = s.find(a, p)) != Str::npos; p = e + a.size(), --times) { o.append(s, p, e - p); o += b; }
    return o.append(s, p, Str::npos);
}
#if defined(__GNUC__)
__attribute__((format(printf, 1, 2)))
#endif
inline Str F(const char* f, ...) {
    va_list a, b; va_start(a, f); va_copy(b, a); Str o((size_t)std::max(0, vsnprintf(nullptr, 0, f, a)), '\0'); vsnprintf(o.data(), o.size() + 1, f, b); va_end(b); va_end(a); return o;
}
inline Lines Slice(const Lines& l, int a, int b) { a = std::clamp(a, 0, (int)l.size()); b = std::clamp(b, a, (int)l.size()); return Lines(l.begin() + a, l.begin() + b); }
inline void Splice(Lines& l, int a, int b, const Lines& with) {   // l[a:b] = with
    a = std::clamp(a, 0, (int)l.size()); b = std::clamp(b, a, (int)l.size());
    l.erase(l.begin() + a, l.begin() + b); l.insert(l.begin() + a, with.begin(), with.end());
}

}   // namespace txt
