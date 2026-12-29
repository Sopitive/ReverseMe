// Mach-O 64-bit executable and dylib loader. File offsets in load commands
// are relative to the selected slice, including in universal binaries.
#include "ArmImage.h"
#include <cstring>
#include <limits>

namespace macho {
namespace {
constexpr uint32_t Arm64 = 0x0100000c, X64 = 0x01000007, Thin = 0xfeedfacf;
constexpr uint32_t Fat = 0xcafebabe, Fat64 = 0xcafebabf;
struct View {
    const uint8_t *p;
    size_t n;
    bool ok(uint64_t o, uint64_t len) const { return o <= n && len <= n - o; }
    uint32_t u32(size_t o, bool big = false) const {
        uint32_t v = 0;
        for (unsigned k = 0; k < 4; k++)
            v |= uint32_t(p[o + k]) << (8 * (big ? 3 - k : k));
        return v;
    }
    uint64_t u64(size_t o, bool big = false) const {
        return uint64_t(u32(o + (big ? 0 : 4), big)) << 32 | u32(o + (big ? 4 : 0), big);
    }
    bool name(size_t o, const char *s) const { return strncmp((const char *)p + o, s, 16) == 0; }
};
bool fat(uint32_t m) { return m == Fat || m == Fat64; }
struct Section {
    uint64_t va, size, off;
};
} // namespace

bool Recognized(const char *magic) {
    View v{(const uint8_t *)magic, 4};
    return v.u32(0) == Thin || fat(v.u32(0, true)) || fat(v.u32(0));
}

bool LoadImage(armanalysis::Image &img, std::string &err) {
    auto fail = [&](const char *why) {
        err = std::string("Mach-O: ") + why;
        return false;
    };
    View v{img.d.data(), img.d.size()};
    if (!v.ok(0, 8))
        return fail("truncated header");
    size_t base = 0;
    uint32_t selected = 0;
    if (v.u32(0) != Thin) {
        bool big = fat(v.u32(0, true));
        bool wide = v.u32(0, big) == Fat64;
        size_t stride = wide ? 32 : 20, count = v.u32(4, big);
        if (count > (v.n - 8) / stride)
            return fail("truncated universal architecture table");
        size_t length = 0;
        for (size_t i = 0; i < count; i++) {
            size_t o = 8 + i * stride;
            uint32_t cpu = v.u32(o, big);
            if (cpu != Arm64 && (cpu != X64 || selected))
                continue;
            uint64_t pos = wide ? v.u64(o + 8, big) : v.u32(o + 8, big);
            uint64_t len = wide ? v.u64(o + 16, big) : v.u32(o + 12, big);
            if (!v.ok(pos, len))
                return fail("invalid universal slice");
            selected = cpu;
            base = pos;
            length = len;
            if (cpu == Arm64)
                break;
        }
        if (!selected)
            return fail("no ARM64 or x86_64 slice");
        v = {v.p + base, length};
    }
    if (!v.ok(0, 32) || v.u32(0) != Thin)
        return fail("invalid 64-bit header");
    uint32_t cpu = v.u32(4);
    if ((selected && cpu != selected) || (cpu != Arm64 && cpu != X64))
        return fail("unsupported CPU");
    img.sliceOffset = base;
    img.sliceSize = v.n;
    img.format = "Mach-O";
    img.intel = cpu == X64;
    size_t count = v.u32(16), bytes = v.u32(20);
    if (!v.ok(32, bytes) || count > bytes / 8)
        return fail("invalid load commands");
    size_t starts = 0, startSize = 0, sym = 0, nsyms = 0, str = 0, strSize = 0;
    uint64_t entryOff = UINT64_MAX;
    bool text = false;
    std::vector<Section> code;
    std::vector<std::string> libraries;
    std::vector<size_t> segments;
    struct StubTable {
        Section section;
        uint32_t first, stride;
    };
    std::vector<StubTable> stubs;
    size_t indirect = 0, indirectCount = 0;
    size_t pos = 32;
    for (size_t k = 0; k < count; k++) {
        if (pos + 8 > 32 + bytes)
            return fail("truncated load command");
        uint32_t cmd = v.u32(pos), n = v.u32(pos + 4);
        if (n < 8 || n > 32 + bytes - pos)
            return fail("invalid load command length");
        if (cmd == 0x19) { // LC_SEGMENT_64
            if (n < 72 || v.u32(pos + 64) > (n - 72) / 80)
                return fail("invalid section table");
            segments.push_back(pos);
            if (v.name(pos + 8, "__TEXT")) {
                img.imageBase = v.u64(pos + 24);
                text = true;
            }
            if (v.u32(pos + 60) & 4) {
                for (size_t i = 0; i < v.u32(pos + 64); i++) {
                    size_t o = pos + 72 + i * 80;
                    if (!(v.u32(o + 64) & 0x80000400u) && !v.name(o, "__text"))
                        continue;
                    Section s{v.u64(o + 32), v.u64(o + 40), v.u32(o + 48)};
                    if (!v.ok(s.off, s.size))
                        return fail("truncated code section");
                    if ((v.u32(o + 64) & 255) == 8 && v.u32(o + 72))
                        stubs.push_back({s, v.u32(o + 68), v.u32(o + 72)});
                    if (s.size)
                        code.push_back(s);
                }
            }
        } else if (cmd == 0xc || cmd == 0x80000018 || cmd == 0x8000001f || cmd == 0x80000023 || cmd == 0x20) {
            if (n < 24 || v.u32(pos + 8) >= n)
                return fail("invalid dylib name");
            auto off = v.u32(pos + 8);
            auto name = (const char *)v.p + pos + off;
            libraries.emplace_back(name, strnlen(name, n - off));
        } else if (cmd == 0x80000028) { // LC_MAIN
            if (n < 24)
                return fail("truncated LC_MAIN");
            entryOff = v.u64(pos + 8);
        } else if (cmd == 0x26) { // LC_FUNCTION_STARTS
            if (n < 16)
                return fail("truncated LC_FUNCTION_STARTS");
            starts = v.u32(pos + 8);
            startSize = v.u32(pos + 12);
            if (!v.ok(starts, startSize))
                return fail("invalid function starts");
        } else if (cmd == 0xb) { // LC_DYSYMTAB
            if (n < 80)
                return fail("truncated LC_DYSYMTAB");
            indirect = v.u32(pos + 56);
            indirectCount = v.u32(pos + 60);
            if (!v.ok(indirect, indirectCount * 4ull))
                return fail("invalid indirect symbols");
        } else if (cmd == 2) { // LC_SYMTAB
            if (n < 24)
                return fail("truncated LC_SYMTAB");
            sym = v.u32(pos + 8);
            nsyms = v.u32(pos + 12);
            str = v.u32(pos + 16);
            strSize = v.u32(pos + 20);
            if (!v.ok(sym, nsyms * 16ull) || !v.ok(str, strSize))
                return fail("invalid symbol table");
        }
        pos += n;
    }
    if (!text || code.empty())
        return fail("expected a linked image with executable __TEXT sections");
    std::multimap<uint32_t, uint32_t> pointers;
    for (size_t seg : segments) {
        for (size_t i = 0; i < v.u32(seg + 64); ++i) {
            size_t o = seg + 72 + i * 80;
            auto label = [&](size_t at) {
                auto value = (const char *)v.p + at;
                return std::string(value, strnlen(value, 16));
            };
            uint64_t r = v.u64(o + 32) - img.imageBase, size = v.u64(o + 40);
            uint32_t off = v.u32(o + 48), flags = v.u32(o + 64), type = flags & 255;
            if (!size || r > UINT32_MAX || size - 1 > UINT32_MAX - r)
                continue;
            bool zero = type == 1 || type == 12 || type == 18;
            if (!zero && !v.ok(off, size))
                return fail("section outside slice");
            // S_NON_LAZY_SYMBOL_POINTERS uses the same indirect symbol
            // table as the code stubs, with one 64-bit pointer per slot.
            if (type == 6 && !img.intel) {
                size_t first = v.u32(o + 68);
                for (size_t j = 0; j < size / 8 && first + j < indirectCount; ++j) {
                    auto index = v.u32(indirect + 4 * (first + j));
                    if (index < nsyms)
                        pointers.emplace(index, uint32_t(r + 8 * j));
                }
            }
            bool instructions = (v.u32(seg + 60) & 4) && ((flags & 0x80000400u) || v.name(o, "__text"));
            img.sections.push_back({label(o),
                                    label(o + 16),
                                    uint32_t(r),
                                    size,
                                    {zero ? 0 : base + off, zero ? 0 : size_t(size)},
                                    instructions,
                                    bool(v.u32(seg + 60) & 2)});
        }
    }
    for (auto &s : code) {
        uint64_t r = s.va - img.imageBase;
        if (r > UINT32_MAX || s.size - 1 > UINT32_MAX - r || s.size - 1 > UINT64_MAX - s.va)
            return fail("invalid code range");
        img.code[uint32_t(r)] = {base + size_t(s.off), size_t(s.size)};
        if (entryOff >= s.off && entryOff - s.off < s.size) {
            img.entry = uint32_t(r + (entryOff - s.off));
            img.functions[img.entry].name = "entry";
        }
    }
    // ULEB128 deltas from __TEXT, terminated by zero, survive symbol stripping.
    uint32_t r = 0;
    for (size_t i = starts; i < starts + startSize;) {
        uint64_t delta = 0;
        for (unsigned shift = 0;; shift += 7) {
            if (i >= starts + startSize || shift > 28)
                return fail("invalid function start delta");
            uint8_t b = v.p[i++];
            delta |= uint64_t(b & 127) << shift;
            if (!(b & 128))
                break;
        }
        if (!delta)
            break;
        if (delta > UINT32_MAX - r)
            return fail("function start overflow");
        r += uint32_t(delta);
        if (img.region(r).bytes)
            img.functions.try_emplace(r);
    }
    // Import stubs have fixed widths. Keep these separate from real
    // function starts so symbol counts and inferred lengths remain stable.
    for (const auto &t : stubs) {
        if (t.first >= indirectCount)
            continue;
        size_t n = std::min<size_t>(t.section.size / t.stride, indirectCount - t.first);
        for (size_t k = 0; k < n; k++) {
            uint32_t index = v.u32(indirect + 4 * (t.first + k));
            if (index >= nsyms)
                continue;
            uint32_t offset = v.u32(sym + 16ull * index);
            if (offset >= strSize)
                continue;
            auto name = (const char *)v.p + str + offset;
            size_t limit = std::min<size_t>(strSize - offset, 4096), len = strnlen(name, limit);
            if (!len || len == limit)
                continue;
            uint32_t r = uint32_t(t.section.va - img.imageBase + k * t.stride);
            img.stubs[r] = std::string(name, len);
            img.aliases.emplace(img.stubs[r], r);
        }
    }
    for (size_t i = 0; i < nsyms; i++) {
        size_t o = sym + i * 16;
        unsigned kind = v.p[o + 4];
        if (kind & 0xe0)
            continue;
        uint64_t rel = v.u64(o + 8) - img.imageBase;
        uint32_t idx = v.u32(o);
        if (idx >= strSize)
            continue;
        const char *name = (const char *)v.p + str + idx;
        size_t limit = std::min<size_t>(strSize - idx, 4096), len = strnlen(name, limit);
        if (!len || len == limit)
            continue;
        std::string raw(name, len);
        if ((kind & 0xf) == 1 && !v.u64(o + 8)) {
            size_t ord = v.p[o + 7];
            auto stub = img.aliases.find(raw);
            auto [slot, end] = pointers.equal_range(i);
            for (auto it = slot; it != end; ++it)
                img.importSlots.emplace(it->second, raw);
            uint32_t address = stub != img.aliases.end() ? stub->second
                               : slot != end             ? slot->second
                                                         : 0;
            img.imports.push_back({raw, ord && ord <= libraries.size() ? libraries[ord - 1] : "", address});
        }
        if ((kind & 0xe) != 0xe || rel > UINT32_MAX)
            continue;
        if ((kind & 0x11) == 1)
            img.exports.push_back({raw, "", uint32_t(rel)});
        if (!img.region(uint32_t(rel)).bytes)
            continue;
        auto &fn = img.functions[uint32_t(rel)];
        if (fn.name.empty() || fn.name == "entry" || (v.p[o + 4] & 1))
            fn.name = raw;
        img.aliases.emplace(raw, uint32_t(rel));
        if (raw.size() > 1 && raw.front() == '_')
            img.aliases.emplace(raw.substr(1), uint32_t(rel));
    }
    for (auto it = img.functions.begin(); it != img.functions.end(); ++it) {
        size_t length = img.region(it->first).bytes;
        auto next = std::next(it);
        if (next != img.functions.end())
            length = std::min<size_t>(length, next->first - it->first);
        if (length <= UINT32_MAX)
            it->second.size = uint32_t(length);
    }
    return true;
}
} // namespace macho
