#include "PpcDiscover.h"
#include <algorithm>

namespace ppc {

namespace {

bool Printable(uint8_t c) { return (c >= 0x20 && c < 0x7F) || c == '\t' || c == '\n' || c == '\r'; }

void Utf8(std::string& o, uint32_t cp) {
    if (cp < 0x80) o += (char)cp;
    else if (cp < 0x800) { o += (char)(0xC0 | cp >> 6); o += (char)(0x80 | (cp & 0x3F)); }
    else { o += (char)(0xE0 | cp >> 12); o += (char)(0x80 | (cp >> 6 & 0x3F)); o += (char)(0x80 | (cp & 0x3F)); }
}

}  // namespace

void ScanStrings(Analysis& A) {
    const Image& im = *A.img;
    const size_t kMin = 4;
    for (auto& s : im.secs) {
        if (s.exec() || s.name == ".pdata" || s.name == ".reloc") continue;
        uint32_t n = std::min(s.rawsize, s.vsize ? s.vsize : s.rawsize);
        const uint8_t* p = im.at(s.va, 1); if (!p) continue;
        for (uint32_t i = 0; i + 1 < n;) {
            // UTF-16BE: 00 xx pairs, xx printable ASCII or any BMP letter; require >= kMin chars and a 00 00 end
            size_t j = i; std::string u;
            while (j + 1 < n) {
                uint32_t cu = p[j] << 8 | p[j + 1];
                if (cu == 0 || !(cu == '\t' || cu == '\n' || cu == '\r' || (cu >= 0x20 && cu < 0x7F) || (cu >= 0xA0 && cu < 0x3000))) break;
                Utf8(u, cu); j += 2;
            }
            bool wideOk = (j - i) / 2 >= kMin && j + 1 < n && p[j] == 0 && p[j + 1] == 0 && p[i] == 0;   // Latin-ish: high byte 0
            if (wideOk) {
                StringRef r; r.rva = s.va + i; r.wide = true; r.utf8 = u; A.strings.push_back(r);
                i = j + 2; continue;
            }
            if (Printable(p[i])) {
                size_t k = i; while (k < n && Printable(p[k])) k++;
                if (k - i >= kMin && (k == n || p[k] == 0)) {
                    StringRef r; r.rva = s.va + i; r.utf8.assign((const char*)p + i, k - i); A.strings.push_back(r);
                }
                i = k + 1; continue;
            }
            i++;
        }
    }
    std::sort(A.strings.begin(), A.strings.end(), [](const StringRef& a, const StringRef& b) { return a.rva < b.rva; });
}

}  // namespace ppc
