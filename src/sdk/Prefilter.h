#pragma once
// sdk/Prefilter.h -- a literal every match of a marker's regular expression must contain.
//
// `sdk` tests every string literal and function name of a binary against the markers of 19 profiles, with std::regex (an
// order of magnitude slower than a substring search): 90% of a run on a 100k-function binary. Most markers carry a literal
// (`hkp`, `Havok`, `[\\/]fmod[\\/]` needs "fmod", `^(inflate|deflate|zlib_)\w*$` needs one of three words). A string that
// lacks it cannot match, so the regex is skipped. Only a NECESSARY condition is derived, and from a parse that gives up
// (no literal) at anything it does not fully understand: lookarounds, back-references, case-insensitive markers, an
// unparsable quantifier. REVERSEME_SDK_PREFILTER_CHECK=1 runs both and aborts if the filter ever rejects a match.
#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <string>
#include <vector>

namespace sdk { namespace prefilter {

// "A match contains at least one of `any`" (empty: no condition).
struct Need { std::vector<std::string> any; };

namespace detail {
struct P {
    const std::string& s; size_t i = 0; bool bail = false;
    explicit P(const std::string& str) : s(str) {}
    static size_t score(const std::vector<std::string>& v) {   // shorter alternatives set / longer literals are better
        if (v.empty()) return 0;
        size_t mn = ~(size_t)0; for (auto& x : v) mn = std::min(mn, x.size());
        return mn * 8 / (v.size() + 1) + (mn ? 1 : 0);
    }
    // alternation: each branch needs a literal, else the whole needs none
    std::vector<std::string> alt(int depth) {
        std::vector<std::string> all; bool none = false;
        for (;;) {
            std::vector<std::string> b = seq(depth);
            if (b.empty()) none = true; else all.insert(all.end(), b.begin(), b.end());
            if (i < s.size() && s[i] == '|') { ++i; continue; }
            break;
        }
        return none || bail ? std::vector<std::string>() : all;
    }
    // one branch: the best literal (set) among its parts
    std::vector<std::string> seq(int depth) {
        std::vector<std::string> best; std::string run;
        auto offer = [&](std::vector<std::string> c) { if (!c.empty() && score(c) > score(best)) best = std::move(c); };
        auto flush = [&] { if (!run.empty()) offer({ run }); run.clear(); };
        while (i < s.size() && !bail) {
            char c = s[i];
            if (c == '|' || c == ')') break;
            std::vector<std::string> group; char lit = 0; bool isLit = false, zeroWidth = false;
            if (c == '(') {
                ++i;
                if (i < s.size() && s[i] == '?') {
                    if (i + 1 < s.size() && s[i + 1] == ':') i += 2; else { bail = true; break; }   // lookahead / lookbehind / named group: give up
                }
                if (depth > 12) { bail = true; break; }
                group = alt(depth + 1);
                if (bail) break;
                if (i >= s.size() || s[i] != ')') { bail = true; break; }
                ++i;
            } else if (c == '[') {
                ++i; if (i < s.size() && s[i] == '^') ++i;
                if (i < s.size() && s[i] == ']') ++i;
                while (i < s.size() && s[i] != ']') { if (s[i] == '\\') ++i; ++i; }
                if (i >= s.size()) { bail = true; break; }
                ++i;
            } else if (c == '\\') {
                if (i + 1 >= s.size()) { bail = true; break; }
                char e = s[i + 1]; i += 2;
                if (e == 'b' || e == 'B') zeroWidth = true;
                else if ((e >= '0' && e <= '9') || e == 'x' || e == 'u' || e == 'c' || e == 'k' || e == 'p' || e == 'P') { bail = true; break; }   // back-reference, hex / unicode / control / named escapes: their digits are not literals
                else if ((e >= 'a' && e <= 'z') || (e >= 'A' && e <= 'Z')) { /* \d \w \s \t ...: a class or a control character, no literal */ }
                else { isLit = true; lit = e; }                         // \. \\ \/ \- \( ...
            } else if (c == '^' || c == '$') { ++i; zeroWidth = true; }
            else if (c == '.') ++i;
            else if (c == '*' || c == '+' || c == '?' || c == '{' || c == '}' || c == ']') { bail = true; break; }   // a dangling quantifier / brace
            else { isLit = true; lit = c; ++i; }
            // quantifier
            int minRep = 1; bool quant = false;
            if (i < s.size()) {
                char q = s[i];
                if (q == '*' || q == '?') { minRep = 0; ++i; quant = true; }
                else if (q == '+') { ++i; quant = true; }
                else if (q == '{') {
                    size_t j = i + 1, d = j; while (j < s.size() && s[j] >= '0' && s[j] <= '9') ++j;
                    if (j == d) { bail = true; break; }
                    minRep = atoi(s.substr(d, j - d).c_str());
                    if (j < s.size() && s[j] == ',') { ++j; while (j < s.size() && s[j] >= '0' && s[j] <= '9') ++j; }
                    if (j >= s.size() || s[j] != '}') { bail = true; break; }
                    i = j + 1; quant = true;
                }
                if (i < s.size() && s[i] == '?' && (q == '*' || q == '+' || q == '?' || q == '}')) ++i;   // lazy
                else if (i < s.size() && (s[i] == '*' || s[i] == '+')) { bail = true; break; }
            }
            if (isLit && !quant) { run += lit; continue; }
            flush();
            if (minRep >= 1 && !group.empty()) offer(group);
            else if (minRep >= 1 && isLit) offer({ std::string(1, lit) });
            (void)zeroWidth;
        }
        flush();
        return bail ? std::vector<std::string>() : best;
    }
};
}

inline Need Build(const std::string& pat, bool icase) {
    Need n; if (icase) return n;
    detail::P p(pat);
    std::vector<std::string> v = p.alt(0);
    if (p.bail || p.i != pat.size()) return n;            // unparsed tail (an unbalanced ')'): no filter
    for (auto& x : v) if (x.empty()) return n;
    n.any = std::move(v);
    return n;
}
inline bool May(const Need& n, const std::string& s) {
    if (n.any.empty()) return true;
    for (auto& x : n.any) if (s.find(x) != std::string::npos) return true;
    return false;
}

}} // namespace sdk::prefilter
