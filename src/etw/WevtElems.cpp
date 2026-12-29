// etw/WevtElems.cpp -- the small element lists: channels, levels, opcodes, tasks, keywords, provider name.
#include "etw/WevtElems.h"

namespace etw {

static uint32_t Count(const Rd& r, uint32_t o, uint32_t entry, uint32_t hdr) {
    uint32_t n = r.u32(o + 8);
    uint64_t avail = r.n > o + hdr ? (r.n - o - hdr) / entry : 0;
    return n > avail ? (uint32_t)avail : n;
}

void ParseChan(const Rd& r, uint32_t o, Provider& p) {          // 16 bytes: flags, name offset, value, message id
    uint32_t n = Count(r, o, 16, 12);
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t e = o + 12 + i * 16; Chan c; c.off = e;
        c.flags = r.u32(e); c.value = r.u32(e + 8); c.msgId = r.u32(e + 12);
        uint32_t no = r.u32(e + 4); if (no) c.name = r.mstr(no);
        p.channels.push_back(c);
    }
}

void ParseLevl(const Rd& r, uint32_t o, Provider& p) {          // 12 bytes: value, message id, name offset
    uint32_t n = Count(r, o, 12, 12);
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t e = o + 12 + i * 12; Level l; l.off = e;
        l.value = r.u32(e); l.msgId = r.u32(e + 4); uint32_t no = r.u32(e + 8); if (no) l.name = r.mstr(no);
        p.levels.push_back(l);
    }
}

void ParseOpco(const Rd& r, uint32_t o, Provider& p) {          // 12 bytes: (opcode << 16 | task), message id, name offset
    uint32_t n = Count(r, o, 12, 12);
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t e = o + 12 + i * 12; Opcode c; c.off = e;
        c.value = r.u32(e); c.opcode = (uint16_t)(c.value >> 16); c.task = (uint16_t)(c.value & 0xFFFF);
        c.msgId = r.u32(e + 4); uint32_t no = r.u32(e + 8); if (no) c.name = r.mstr(no);
        p.opcodes.push_back(c);
    }
}

void ParseTask(const Rd& r, uint32_t o, Provider& p) {          // 28 bytes: value, message id, MUI GUID, name offset
    uint32_t n = Count(r, o, 28, 12);
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t e = o + 12 + i * 28; Task t; t.off = e;
        t.value = r.u32(e); t.msgId = r.u32(e + 4);
        if (r.ok(e + 8, 16)) t.mui = FormatGuid(r.d + e + 8);
        uint32_t no = r.u32(e + 24); if (no) t.name = r.mstr(no);
        p.tasks.push_back(t);
    }
}

void ParseKeyw(const Rd& r, uint32_t o, Provider& p) {          // 16 bytes: mask (u64), message id, name offset
    if (!r.u32(o + 4)) return;                                    // an empty list is written with size 0
    uint32_t n = Count(r, o, 16, 12);
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t e = o + 12 + i * 16; Keyword k; k.off = e;
        k.mask = r.u64(e); k.msgId = r.u32(e + 8); uint32_t no = r.u32(e + 12); if (no) k.name = r.mstr(no);
        p.keywords.push_back(k);
    }
}

void ParsePrva(const Rd& r, uint32_t o, Provider& p) {          // count, then {message id, name offset}; the name is the provider's
    if (r.u32(o + 8) < 1) return;
    uint32_t no = r.u32(o + 16);
    if (no) p.name = r.mstr(no);
}

} // namespace etw
