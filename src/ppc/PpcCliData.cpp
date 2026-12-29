#include "PpcCliCommon.h"
#include <algorithm>
#include <cmath>

namespace ppc {
namespace cli {

namespace {
std::string Lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
std::string Q(const std::string& s) {
    std::string o;
    for (unsigned char ch : s) { if (ch == '\n') o += "\\n"; else if (ch == '\r') o += "\\r"; else if (ch == '\t') o += "\\t"; else if (ch == '"' || ch == '\\') { o += '\\'; o += (char)ch; } else o += (char)ch; }
    return o;
}
std::string SecName(Ctx& c, uint32_t rva) { auto s = c.A->img->sectionOf(rva); return s ? s->name : "?"; }
}  // namespace

int RunStrings(Ctx& c, const Args& a) {
    std::string pat = a.pos.size() > 1 ? Lower(a.pos[1]) : "";
    long minLen = a.num("--min", 4), max = a.has("--all") ? 0 : a.num("--max", 0), n = 0, total = 0;
    for (auto& s : c.A->strings) if ((long)s.utf8.size() >= minLen && (pat.empty() || Lower(s.utf8).find(pat) != std::string::npos)) total++;
    bool json = a.has("--json");
    if (json) printf("{\"module\":\"%s\",\"strings\":[", JsonEscape(c.mod).c_str());
    else printf("// strings %s : %ld literal(s) (min %ld, ASCII + UTF-16BE)\n", c.mod.c_str(), total, minLen);
    bool first = true;
    for (auto& s : c.A->strings) {
        if ((long)s.utf8.size() < minLen || (!pat.empty() && Lower(s.utf8).find(pat) == std::string::npos)) continue;
        if (max && n++ >= max) break;
        if (json) { printf("%s{\"rva\":\"0x%X\",\"va\":\"%s\",\"wide\":%s,\"text\":\"%s\"}", first ? "" : ",", s.rva, HexStr(c.va(s.rva)).c_str(), s.wide ? "true" : "false", JsonEscape(s.utf8).c_str()); first = false; }
        else printf("  %-5s RVA 0x%-7X (VA %s, %-7s)  \"%s\"\n", s.wide ? "wide" : "ascii", s.rva, HexStr(c.va(s.rva)).c_str(), SecName(c, s.rva).c_str(), Q(s.utf8).c_str());
    }
    if (json) printf("]}\n");
    return 0;
}

int RunFindStr(Ctx& c, const Args& a) {
    if (a.pos.size() < 2) { std::cerr << "usage: reverseme findstr <module> <pattern>\n"; return 2; }
    std::string pat = Lower(a.pos[1]);
    long minLen = a.num("--min", 3);
    const Analysis& A = *c.A;
    std::vector<const StringRef*> hit;
    for (auto& s : A.strings) if ((long)s.utf8.size() >= minLen && Lower(s.utf8).find(pat) != std::string::npos) hit.push_back(&s);
    size_t code = 0, ind = 0;
    for (auto* s : hit) { auto rg = A.refsTo(s->rva); for (auto p = rg.first; p != rg.second; ++p) (p->kind == RK_ADDR ? code : ind)++; }
    printf("// findstr %s ~ \"%s\": %zu string(s), %zu code reference(s), %zu indirect via data record(s)\n", c.mod.c_str(), pat.c_str(), hit.size(), code, ind);
    long max = a.has("--all") ? 0 : a.num("--max", 200), n = 0;
    for (auto* s : hit) {
        if (max && n++ >= max) { printf("// ... more (--max N or --all)\n"); break; }
        printf("  %s  \"%s\"   [%s %s]\n", HexStr(c.va(s->rva)).c_str(), Q(s->utf8).c_str(), s->wide ? "utf16be" : "ascii", c.modOff(s->rva).c_str());
        auto rg = A.refsTo(s->rva);
        for (auto p = rg.first; p != rg.second; ++p) {
            const Fn* f = A.ownerAt(p->site);
            if (p->kind == RK_ADDR) printf("      <- %s  in  %s   [lis/addi]\n", HexStr(c.va(p->site)).c_str(), f ? c.name(f->b).c_str() : "?");
            else if (p->kind == RK_DATA) printf("      <~ %s  data pointer in %s\n", HexStr(c.va(p->site)).c_str(), SecName(c, p->site).c_str());
        }
        printf("\n");
    }
    return 0;
}

int RunReadStatic(Ctx& c, const Args& a) {
    if (a.pos.size() < 2) { std::cerr << "usage: reverseme readstatic <module> <addr> [size]\n"; return 2; }
    uint32_t r; if (!c.resolve(a.pos[1], r)) return 2;
    uint64_t n = 64; if (a.pos.size() > 2) ParseNum(a.pos[2], n);
    if (n > 0x100000) n = 0x100000;
    const Image& im = *c.A->img;
    const Sec* s = im.sectionOf(r);
    const uint8_t* p = im.at(r, 1);
    uint32_t avail = 0; p = im.span(r, avail);
    if (!p) { std::cerr << "[ERROR] " << c.modOff(r) << " is not backed by file data (BSS or outside the image)\n"; return 2; }
    if (n > avail) n = avail;
    long long off = im.offOf(r);
    printf("// %s  read %llu bytes @ va %s (rva 0x%X, %s, file off 0x%llX; big-endian target)\n", c.mod.c_str(), (unsigned long long)n, HexStr(c.va(r)).c_str(), r,
           s ? s->name.c_str() : "?", (unsigned long long)(off < 0 ? 0 : off));
    for (uint64_t i = 0; i < n; i += 16) {
        printf("0x%08X  ", c.va(r) + (uint32_t)i);
        for (int j = 0; j < 16; j++) { if (i + j < n) printf("%02X ", p[i + j]); else printf("   "); if (j == 7) printf(" "); }
        printf(" |");
        for (int j = 0; j < 16 && i + j < n; j++) putchar(p[i + j] >= 0x20 && p[i + j] < 0x7F ? p[i + j] : '.');
        printf("|\n");
    }
    std::string fl;
    for (uint64_t i = 0; i + 4 <= n; i += 4) {
        uint32_t w = Be32(p + i); float f; memcpy(&f, &w, 4);
        if (std::isfinite(f) && f != 0 && std::fabs(f) >= 1e-4f && std::fabs(f) < 1e7f && (w >> 23 & 0xFF) != 0) { char b[48]; snprintf(b, sizeof b, "  +0x%llX %g", (unsigned long long)i, f); fl += b; }
    }
    if (!fl.empty()) printf("floats (big-endian):%s\n", fl.c_str());
    std::string pt;
    for (uint64_t i = 0; i + 4 <= n; i += 4) {
        uint32_t w = Be32(p + i), rv;
        if (im.rvaOfVa(w, rv)) { std::string d = DescribeAddress(*c.A, rv); if (!d.empty()) { char b[24]; snprintf(b, sizeof b, "  +0x%llX ", (unsigned long long)i); pt += b + HexStr(w) + " " + d + "\n"; } }
    }
    if (!pt.empty()) printf("pointers (32-bit big-endian):\n%s", pt.c_str());
    return 0;
}

int RunImports(Ctx& c, const Args& a) {
    const Analysis& A = *c.A;
    printf("\nXEX import thunks  (%zu)\n", A.thunks.size());
    printf("// Xbox 360 imports are resolved by the loader from the XEX import table: each thunk is {0x01xxOOOO, 0x02xxOOOO, mtctr r11, bctr}.\n");
    printf("// The record carries the library index (#n, the position in the XEX import table) and the ordinal; library names live in the XEX header, function names in an imported linker map.\n");
    bool sites = a.has("--sites");
    for (auto& t : A.thunks) {
        auto rg = A.refsTo(t.rva);
        size_t n = 0; for (auto p = rg.first; p != rg.second; ++p) if (p->kind == RK_CALL || p->kind == RK_TAIL) n++;
        printf("  thunk %s  %-40s lib #%u ordinal %-5u %zu call site(s)\n", HexStr(c.va(t.rva)).c_str(), c.name(t.rva).c_str(), t.flags, t.ordinal, n);
        if (sites) for (auto p = rg.first; p != rg.second; ++p) { const Fn* f = A.ownerAt(p->site); printf("      %s  in %s\n", HexStr(c.va(p->site)).c_str(), f ? c.name(f->b).c_str() : "?"); }
    }
    return 0;
}

}  // namespace cli
}  // namespace ppc
