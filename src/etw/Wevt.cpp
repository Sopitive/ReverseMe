// etw/Wevt.cpp -- CRIM / WEVT provider manifest decoder (layout verified against shipped Windows binaries).
//
//   CRIM  "CRIM" size major minor nproviders, then {GUID[16], offset}
//   WEVT  "WEVT" size msgid ndesc, then ndesc x {type, offset}; each offset is an element list with a 4-byte signature:
//         CHAN LEVL OPCO TASK KEYW EVNT MAPS TTBL PRVA (all offsets are relative to the start of the resource)
//   strings are {u32 length-including-itself, UTF-16}
#include "etw/Wevt.h"
#include "etw/Rd.h"
#include "etw/WevtElems.h"

namespace etw {

static void ParseProvider(const Rd& r, uint32_t po, Provider& p) {
    p.off = po; p.msgId = r.u32(po + 8);
    uint32_t nd = r.u32(po + 12); if (nd > 64) nd = 64;
    for (uint32_t i = 0; i < nd; ++i) {
        uint32_t eo = r.u32(po + 16 + i * 8 + 4);
        if (!eo || !r.ok(eo, 12)) continue;
        if (r.sig(eo, "CHAN")) ParseChan(r, eo, p);
        else if (r.sig(eo, "LEVL")) ParseLevl(r, eo, p);
        else if (r.sig(eo, "OPCO")) ParseOpco(r, eo, p);
        else if (r.sig(eo, "TASK")) ParseTask(r, eo, p);
        else if (r.sig(eo, "KEYW")) ParseKeyw(r, eo, p);
        else if (r.sig(eo, "MAPS")) ParseMaps(r, eo, p);
        else if (r.sig(eo, "TTBL")) ParseTtbl(r, eo, p);
        else if (r.sig(eo, "PRVA")) ParsePrva(r, eo, p);
    }
    for (uint32_t i = 0; i < nd; ++i) {            // events last: they point at everything above
        uint32_t eo = r.u32(po + 16 + i * 8 + 4);
        if (eo && r.ok(eo, 12) && r.sig(eo, "EVNT")) ParseEvnt(r, eo, p);
    }
    for (auto& t : p.templates) for (auto& f : t.fields) if (f.mapOff) for (auto& m : p.maps) if (m.off == f.mapOff) f.mapName = m.name;
}

bool ParseWevt(const uint8_t* d, size_t n, const std::string& source, std::vector<Provider>& out, std::string& err) {
    Rd r(d, n);
    if (!r.sig(0, "CRIM")) { err = "not a WEVT_TEMPLATE resource (no CRIM signature)"; return false; }
    uint32_t np = r.u32(12); if (np > 4096 || !r.ok(16, (uint64_t)np * 20)) { err = "CRIM provider count is outside the resource"; return false; }
    for (uint32_t i = 0; i < np; ++i) {
        Provider p; p.source = source; p.guid = FormatGuid(d + 16 + i * 20);
        uint32_t po = r.u32(16 + i * 20 + 16);
        if (!r.sig(po, "WEVT") && !r.sig(po, "PROV")) { p.name = "(provider header damaged)"; out.push_back(p); continue; }
        ParseProvider(r, po, p);
        out.push_back(std::move(p));
    }
    return true;
}

} // namespace etw
