#pragma once
// strdec/Text.h -- what counts as text in bytes a program builds at run time.
//
// A run is printable ASCII (0x20-0x7E, tab, CR, LF), or the same as UTF-16LE. Its confidence comes from four facts:
//   bounded  the run begins where the written bytes begin (or after a NUL) and ends at a NUL
//   wordy    of the neighbouring letter pairs, at least 60% are pairs that are common in words and identifiers
//   smooth   the character class (letter, digit, space, punctuation) changes at most at 45% of the steps
//   length
// high   = bounded, wordy, smooth, 6 characters or more
// medium = bounded, wordy, smooth, shorter; or bounded, at least 60% letters, digits and spaces, and either
//          smooth and 8 or more or any 12 or more; or open-ended, wordy, smooth, 10 or more
// low    = printable, and nothing more can be said
// Numbers, digests (only hex digits and dashes) and runs that are mostly one repeated character are never more than low.
// Runs of one or two different characters, counting sequences (tables) and SipHash's start values are not text at all.
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

namespace strdec {

enum Conf { kNone = 0, kLow = 1, kMedium = 2, kHigh = 3 };
inline const char* ConfName(int c) { return c == kHigh ? "high" : c == kMedium ? "medium" : "low"; }

inline bool Printable(unsigned c) { return (c >= 0x20 && c < 0x7F) || c == '\t' || c == '\r' || c == '\n'; }

// letter pairs that each make up at least 0.11% of the pairs in about 38,000 words and identifier parts: bit j of row i = pair (i, j)
inline bool CommonPair(char a, char b) {
    static const uint32_t k[26] = { 0x13eb94e,0x0144911,0x01edd95,0x00ec91f,0x0eef97f,0x0024931,0x0060110,0x0084111,0x22ef87f,0x0000000,0x0040010,0x11cc919,0x004d913,
                                    0x03c617d,0x07ef96f,0x01ed99d,0x0100000,0x11e595d,0x13ed995,0x11ed9bd,0x00eb912,0x0000111,0x0040101,0x0080000,0x0008000,0x0000010 };
    return k[(a | 32) - 'a'] >> ((b | 32) - 'a') & 1;
}
inline int CharClass(char c) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return 0;
    if (c >= '0' && c <= '9') return 1;
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' ? 2 : 3;
}
inline bool IsLetter(char c) { return CharClass(c) == 0; }

inline int Confidence(const std::string& s, bool start, bool nul) {
    const size_t n = s.size(); if (n < 2) return kNone;
    bool seen[128] = {}; int distinct = 0;
    for (char c : s) if (!seen[(unsigned char)c & 127]) { seen[(unsigned char)c & 127] = true; ++distinct; }
    if (distinct <= 2) return kNone;
    for (const char* k : { "uespemos", "modnarod", "arenegyl", "setybdet" }) if (s.find(k) != std::string::npos) return kNone;   // "somepseudorandomlygeneratedbytes" as integers
    int pairs = 0, good = 0, change = 0, sameStep = 0, oddCase = 0;
    for (size_t i = 1; i < n; ++i) {
        char a = s[i - 1], b = s[i];
        if (i > 1 && b - a == a - s[i - 2]) ++sameStep;
        if (CharClass(a) != CharClass(b)) ++change;
        if (IsLetter(a) && IsLetter(b)) {
            bool lowUp = (a & 32) && !(b & 32);
            if (!lowUp) { ++pairs; good += CommonPair(a, b); }              // camelCase begins a new word
            if (lowUp) ++oddCase;
        }
    }
    // a counting table ("!\"#$%&", "aceg"); a whole alphabet or digit row is real text in encoders, and it is long
    if (n >= 4 && sameStep * 10 >= (int)(n - 2) * 7) { int letters = 0; for (char c : s) letters += CharClass(c) <= 1; if (letters < (int)n || n < 10) return kNone; }
    int plainChars = 0; for (char c : s) plainChars += CharClass(c) != 3;
    const bool smooth = change * 100 <= (int)(n - 1) * 45 && oddCase * 4 <= (int)n;
    const bool wordy = pairs >= 2 && good * 100 >= pairs * 60 && pairs * 3 >= (int)(n - 1);
    bool digest = true; for (char c : s) digest &= (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'f') || c == '-';
    bool number = s.find_first_not_of("0123456789.+-eE") == std::string::npos && s.find_first_of("eE") != std::string::npos;
    int count[128] = {}, most = 0; for (char c : s) most = std::max(most, ++count[(unsigned char)c & 127]);   // an empty GUID; 0x66666667, the divide-by-ten constant, is "gfff"
    if ((digest && n >= 8) || number || (n >= 6 && most * 10 >= (int)n * 6)) return kLow;
    if (start && nul) {
        if (wordy && smooth && n >= 6) return kHigh;
        if (wordy && smooth && (n > 4 || good == pairs)) return kMedium;
        if ((n >= 12 || (smooth && n >= 8)) && plainChars * 10 >= (int)n * 6) return kMedium;
        return kLow;
    }
    return wordy && smooth && n >= 10 ? kMedium : kLow;
}

struct Run { uint32_t at = 0, bytes = 0; bool wide = false, start = false, nul = false; int conf = 0; std::string text; };

// Every text run in one piece of written memory. `before` / `after`: the neighbouring byte, -1 = not known / never written.
inline void FindRuns(const uint8_t* p, size_t n, int before, int after, size_t minLen, std::vector<Run>& out) {
    const size_t kMaxText = 4096;
    auto zeroAt = [&](size_t i) { return i < n ? p[i] == 0 : i == n && after == 0; };
    for (size_t i = 0; i < n;) {
        if (!Printable(p[i])) { ++i; continue; }
        // UTF-16LE first: its text is single printable bytes to the ASCII scan
        size_t j = i;
        while (j + 1 < n && Printable(p[j]) && p[j + 1] == 0) j += 2;
        bool tail = j < n && j + 1 == n && Printable(p[j]) && after == 0 && j > i;   // the last high byte was there already
        size_t units = (j - i) / 2 + (tail ? 1 : 0);
        if (units >= minLen && units <= kMaxText) {
            Run r; r.at = (uint32_t)i; r.wide = true; for (size_t k = i; k < i + units * 2; k += 2) r.text += (char)p[k];
            r.bytes = (uint32_t)(units * 2); r.start = i == 0 ? before <= 0 : p[i - 1] == 0; r.nul = tail || (zeroAt(j) && (j + 1 >= n || p[j + 1] == 0));
            r.conf = Confidence(r.text, r.start, r.nul); if (r.conf) out.push_back(r);
            i = j + (tail ? 1 : 0); continue;
        }
        j = i; while (j < n && Printable(p[j])) ++j;
        if (j - i >= minLen && j - i <= kMaxText) {
            Run r; r.at = (uint32_t)i; r.text.assign((const char*)p + i, j - i); r.bytes = (uint32_t)(j - i);
            r.start = i == 0 ? before <= 0 : p[i - 1] == 0; r.nul = zeroAt(j);
            r.conf = Confidence(r.text, r.start, r.nul); if (r.conf) out.push_back(r);
        }
        i = j;
    }
}

} // namespace strdec
