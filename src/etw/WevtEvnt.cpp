// etw/WevtEvnt.cpp -- value/bit maps, the template table and the event list of a WEVT provider.
#include "etw/WevtElems.h"

namespace etw {

void ParseMaps(const Rd& r, uint32_t o, Provider& p) {          // MAPS: count, then offsets of VMAP / BMAP elements
    uint32_t n = r.u32(o + 8); if (n > 100000) return;
    for (uint32_t i = 0; i < n && r.ok(o + 12 + i * 4, 4); ++i) {
        uint32_t mo = r.u32(o + 12 + i * 4);
        bool v = r.sig(mo, "VMAP"), b = r.sig(mo, "BMAP"); if (!v && !b) continue;
        Map m; m.off = mo; m.bitmap = b;
        uint32_t no = r.u32(mo + 8); if (no) m.name = r.mstr(no);
        uint32_t cnt = r.u32(mo + 16); if (cnt > 100000) cnt = 0;
        for (uint32_t k = 0; k < cnt && r.ok(mo + 20 + k * 8, 8); ++k) {
            MapEntry e; e.value = r.u32(mo + 20 + k * 8); e.msgId = r.u32(mo + 24 + k * 8); m.entries.push_back(e);
        }
        p.maps.push_back(std::move(m));
    }
}

// TEMP: "TEMP" size nitems nnames items-offset flags GUID[16] <binary XML> items[20 each] names
static void ParseTemp(const Rd& r, uint32_t o, Provider& p) {
    Template t; t.off = o; if (r.ok(o + 24, 16)) t.guid = FormatGuid(r.d + o + 24);
    uint32_t ni = r.u32(o + 8), io = r.u32(o + 16); if (ni > 4096) ni = 0;
    for (uint32_t i = 0; i < ni && r.ok(io + i * 20, 20); ++i) {
        uint32_t e = io + i * 20; Field f;
        f.flags = r.u32(e); f.inType = r.u8(e + 4); f.outType = r.u8(e + 5); f.mapOff = r.u32(e + 8);
        f.count = r.u16(e + 12); f.length = r.u16(e + 14);
        uint32_t no = r.u32(e + 16); if (no) f.name = r.mstr(no);
        t.fields.push_back(f);
    }
    p.templates.push_back(std::move(t));
}

void ParseTtbl(const Rd& r, uint32_t o, Provider& p) {
    uint32_t n = r.u32(o + 8), at = o + 12;
    for (uint32_t i = 0; i < n && r.sig(at, "TEMP"); ++i) {
        uint32_t sz = r.u32(at + 4); if (sz < 40 || !r.ok(at, sz)) break;
        ParseTemp(r, at, p); at += sz;
    }
}

void ParseEvnt(const Rd& r, uint32_t o, Provider& p) {          // 16-byte header, 48 bytes per event
    uint32_t n = r.u32(o + 8); uint64_t avail = r.n > o + 16 ? (r.n - o - 16) / 48 : 0; if (n > avail) n = (uint32_t)avail;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t e = o + 16 + i * 48; Event v;
        v.id = r.u16(e); v.version = r.u8(e + 2); v.channel = r.u8(e + 3);
        v.level = r.u8(e + 4); v.opcode = r.u8(e + 5); v.task = r.u16(e + 6); v.keywords = r.u64(e + 8);
        v.msgId = r.u32(e + 16); v.tmplOff = r.u32(e + 20); v.opcodeOff = r.u32(e + 24); v.levelOff = r.u32(e + 28);
        v.taskOff = r.u32(e + 32); v.keywordOff = r.u32(e + 36); v.flags = r.u32(e + 40); v.chanOff = r.u32(e + 44);
        p.events.push_back(v);
    }
}

} // namespace etw
