#pragma once
// dwarf/DwFile.h -- the container side of the DWARF reader: an ELF, Mach-O or PE file mapped into memory, its debug
// sections (unpacked when they are compressed), what identifies the build, and where the machine code lies.
// Nothing here trusts the file: every offset is checked against the mapping.
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace rmdwarf {

// Bounds-checked cursor. Reading past the end sets `bad` and yields zeros, so a loop only has to look at `bad`.
struct Cur {
    const uint8_t* b = nullptr; uint64_t p = 0, e = 0; bool be = false, bad = false;
    bool need(uint64_t n) { if (bad || p > e || n > e - p) { bad = true; return false; } return true; }
    uint64_t un(unsigned n) {
        if (!need(n)) return 0;
        uint64_t v = 0;
        if (be) for (unsigned i = 0; i < n; ++i) v = v << 8 | b[p + i];
        else if (n == 8) memcpy(&v, b + p, 8);
        else for (unsigned i = 0; i < n; ++i) v |= (uint64_t)b[p + i] << (8 * i);
        p += n; return v;
    }
    uint8_t u8() { if (!need(1)) return 0; return b[p++]; }
    uint16_t u16() { return (uint16_t)un(2); }
    uint32_t u32() { return (uint32_t)un(4); }
    uint64_t u64() { return un(8); }
    int64_t sn(unsigned n) { const uint64_t v = un(n); return n >= 8 ? (int64_t)v : (int64_t)(v << (64 - 8 * n)) >> (64 - 8 * n); }
    uint64_t uleb() {
        if (p < e && !bad && b[p] < 0x80) return b[p++];
        uint64_t v = 0; for (unsigned s = 0;; s += 7) { const uint8_t c = u8(); if (bad) return 0; if (s < 64) v |= (uint64_t)(c & 0x7F) << s; if (!(c & 0x80)) return v; }
    }
    int64_t sleb() {
        uint64_t v = 0; unsigned s = 0; uint8_t c;
        do { c = u8(); if (bad) return 0; if (s < 64) v |= (uint64_t)(c & 0x7F) << s; s += 7; } while (c & 0x80);
        if (s < 64 && (c & 0x40)) v |= ~0ull << s;
        return (int64_t)v;
    }
    std::string str() {            // zero-terminated; an unterminated one is bad
        if (bad || p >= e) { bad = true; return ""; }
        const void* z = memchr(b + p, 0, (size_t)(e - p)); if (!z) { bad = true; return ""; }
        std::string s((const char*)b + p, (const char*)z - (const char*)(b + p)); p += s.size() + 1; return s;
    }
    void skip(uint64_t n) { if (need(n)) p += n; }
};

struct Span { const uint8_t* p = nullptr; uint64_t n = 0; };

enum Sect { S_INFO, S_TYPES, S_ABBREV, S_STR, S_LINESTR, S_LINE, S_STROFF, S_ADDR, S_RANGES, S_RNGLISTS, S_LOC, S_LOCLISTS, S_CUINDEX, S_TUINDEX, S_COUNT };

struct Region { uint64_t va = 0, size = 0; std::string name; };

class DwFile {
public:
    enum Kind { Elf, MachO, Pe };
    std::string path, err;
    Kind kind = Elf;
    bool be = false, is64 = true, relocatable = false;
    uint32_t machine = 0;                    // e_machine, cputype or the PE machine
    uint64_t base = 0;                       // address that becomes RVA 0 (ElfPe.h; ImageBase; __TEXT)
    std::string id;                          // build-id / UUID as hex ("" = none)
    std::string link; uint32_t linkCrc = 0;  // .gnu_debuglink
    std::string altLink, altId;              // .gnu_debugaltlink (shared debug data written by dwz)
    uint32_t timeStamp = 0;                  // PE
    bool debugMap = false;                   // Mach-O: the debug data stayed in the object files
    std::vector<Region> code;                // executable sections
    std::vector<std::string> notes;          // limits and oddities worth telling
    std::map<uint64_t, std::string> syms;    // filled by loadSymbols(): function symbols by address

    ~DwFile();
    bool open(const std::string& p, std::string& e);
    bool hasDwarf() const { return raw_[0][S_INFO].n || raw_[0][S_TYPES].n; }
    bool hasDwo() const { return raw_[1][S_INFO].n != 0; }
    // the section's bytes, unpacked on first use; dwo = its .dwo twin. Empty when absent or damaged (then a note says so).
    Span sect(Sect s, bool dwo = false);
    std::string sectionTable();              // for --sections: name, size in the file, size unpacked, compression
    bool isCode(uint64_t va) const;
    uint64_t fileSize() const { return size_; }
    uint32_t crc32() const;                  // of the whole file, as .gnu_debuglink wants it
    void loadSymbols();
    bool isX64() const { return kind == Elf ? machine == 62 : kind == MachO ? machine == 0x01000007 : machine == 0x8664; }
    bool isArm64() const { return kind == Elf ? machine == 183 : kind == MachO ? machine == 0x0100000C : machine == 0xAA64; }
    std::string what() const;                // "ELF x86-64"
private:
    struct Raw { uint64_t off = 0, n = 0; int z = 0; /* 0 plain, 1 zlib, 2 zstd */ uint64_t full = 0; bool done = false; std::string name; };
    int fd_ = -1; const uint8_t* m_ = nullptr; uint64_t size_ = 0, slice_ = 0, sliceEnd_ = 0;
    Raw raw_[2][S_COUNT]; std::vector<uint8_t> unpacked_[2][S_COUNT];
    uint64_t symOff_ = 0, symSize_ = 0, symStr_ = 0, symStrSize_ = 0;
    bool elf(std::string& e); bool macho(std::string& e); bool pe(std::string& e);
    void debugSection(std::string name, uint64_t off, uint64_t n, bool chdr);
    void note(const std::string& s) { for (auto& x : notes) if (x == s) return; if (notes.size() < 200) notes.push_back(s); }
    Cur at(uint64_t off, uint64_t n) const { Cur c; c.b = m_; c.be = be; c.p = off; c.e = off <= size_ && n <= size_ - off ? off + n : 0; if (c.p > c.e) c.bad = true; return c; }
    DwFile(const DwFile&) = delete; DwFile& operator=(const DwFile&) = delete;
public:
    DwFile() = default;
};

// ---- DwFind.cpp: the file that holds the debug data of a program ----------------------------------------------------
struct Found { std::shared_ptr<DwFile> file; std::string how; std::vector<std::string> tried; };
// The program itself when it carries DWARF, else what its build-id, .gnu_debuglink or dSYM bundle leads to. Only a file
// whose identity was checked is returned; `tried` says what was looked at and why it was not used.
Found FindDebug(const std::shared_ptr<DwFile>& prog);
// Is `dbg` made from the same build as `prog`? 1 yes (why = the proof), 0 cannot be told, -1 no.
int SameBuild(DwFile& prog, DwFile& dbg, std::string& why);
// dwz's shared file of `f` (null: none needed or not found; why)
std::shared_ptr<DwFile> FindAlt(const DwFile& f, std::string& why);
std::string DsymInside(const std::string& path);         // foo.dSYM -> the DWARF file in it ("" = not a bundle)
std::string OriginalOfConverted(const std::string& elfpe);   // the ELF a cached converted image was made from ("" = unknown)
std::string StoreKeyElf(const std::string& buildId);      // symbol store path below a root, symsrv's ELF layout

}  // namespace rmdwarf
