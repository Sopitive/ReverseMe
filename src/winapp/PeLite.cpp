// winapp/PeLite.cpp -- ReadPe: headers, sections, directories, exports.
#include "winapp/PeLite.h"

namespace wa {

uint64_t RvaToOff(const PeInfo& p, uint32_t rva) {
    for (auto& s : p.sections) {
        uint32_t span = std::max(s.vsize, s.rawsize);
        if (rva >= s.vaddr && rva < s.vaddr + span) { uint32_t d = rva - s.vaddr; return d < s.rawsize ? (uint64_t)s.rawptr + d : 0; }
    }
    return rva < 0x400 ? rva : 0;                       // header area
}

std::string PeInfo::machineName() const {
    switch (machine) { case 0x8664: return "x64"; case 0x14c: return "x86"; case 0xAA64: return "arm64"; case 0xA641: return "arm64ec";
                       case 0x1C4: return "arm"; case 0x200: return "ia64"; case 0x1C0: return "arm-le"; default: return Fmt("0x%04X", machine); }
}
std::string PeInfo::subsystemName() const {
    switch (subsystem) { case 1: return "native"; case 2: return "gui"; case 3: return "console"; case 7: return "posix"; case 9: return "wince"; case 10: return "efi-app";
                         case 11: return "efi-boot-driver"; case 12: return "efi-runtime-driver"; case 14: return "xbox"; default: return Fmt("%u", subsystem); }
}
std::string PeInfo::kind() const { return isDriver ? "driver" : winmd ? "winmd" : dotnet ? (isDll ? "dotnet-dll" : "dotnet-exe") : isDll ? "dll" : "exe"; }

static void ReadExports(FileCache& fc, PeInfo& p) {
    uint32_t rva = p.dir[0][0], sz = p.dir[0][1]; uint64_t off = rva ? RvaToOff(p, rva) : 0; if (!off) return;
    uint8_t h[40]; if (!fc.read(off, h, 40)) return;
    p.exportCount = R32(h + 20); p.exportNames = R32(h + 24); p.exportDll = fc.cstr(RvaToOff(p, R32(h + 12)), 128);
    uint64_t np = RvaToOff(p, R32(h + 32)); uint32_t n = std::min<uint32_t>(p.exportNames, 4000);
    for (uint32_t i = 0; np && i < n; ++i) {
        uint8_t r[4]; if (!fc.read(np + 4ull * i, r, 4)) break;
        uint64_t so = RvaToOff(p, R32(r)); if (so) p.exports.push_back(fc.cstr(so, 200));
    }
    (void)sz;
}

bool ReadPe(const std::string& path, PeInfo& p) {
    FileCache fc; if (!fc.open(path)) { p.err = "cannot open"; return false; }
    p.fileSize = fc.size(); uint8_t dos[64];
    if (!fc.read(0, dos, 64) || dos[0] != 'M' || dos[1] != 'Z') { p.err = "not a PE (no MZ)"; return false; }
    uint32_t pe = R32(dos + 0x3C); uint8_t h[0x18 + 0xF0];
    uint8_t sig[4]; if (!fc.read(pe, sig, 4) || memcmp(sig, "PE\0\0", 4)) { p.err = "not a PE (no PE signature)"; return false; }
    memset(h, 0, sizeof h); if (!fc.read(pe + 4, h, 20 + 0x70)) { p.err = "truncated headers"; return false; }
    p.machine = R16(h); uint16_t ns = R16(h + 2); p.timestamp = R32(h + 4); uint16_t osz = R16(h + 16); p.characteristics = R16(h + 18);
    if (osz < 0x60 || osz > 0x400) { p.err = "bad optional header"; return false; }
    std::vector<uint8_t> o(osz); if (!fc.read(pe + 24, o.data(), osz)) { p.err = "truncated optional header"; return false; }
    uint16_t magic = R16(o.data()); p.is64 = magic == 0x20b; if (magic != 0x20b && magic != 0x10b) { p.err = "bad optional magic"; return false; }
    p.entryRva = R32(&o[16]); p.imageBase = p.is64 ? R64(&o[24]) : R32(&o[28]); p.sizeOfImage = R32(&o[56]); p.checksum = R32(&o[64]);
    p.subsystem = R16(&o[68]); p.dllChars = R16(&o[70]);
    size_t dd = p.is64 ? 112 : 96, nd = R32(&o[dd - 4]);
    for (size_t i = 0; i < 16 && i < nd && dd + 8 * i + 8 <= o.size(); ++i) { p.dir[i][0] = R32(&o[dd + 8 * i]); p.dir[i][1] = R32(&o[dd + 8 * i + 4]); }
    p.isDll = (p.characteristics & 0x2000) != 0;
    for (uint16_t i = 0; i < ns && i < 96; ++i) {
        uint8_t s[40]; if (!fc.read(pe + 24 + osz + 40ull * i, s, 40)) break;
        PeSection sec{}; memcpy(sec.name, s, 8); sec.name[8] = 0;
        sec.vsize = R32(s + 8); sec.vaddr = R32(s + 12); sec.rawsize = R32(s + 16); sec.rawptr = R32(s + 20); sec.chars = R32(s + 36); p.sections.push_back(sec);
    }
    p.signedEmbedded = p.dir[4][0] && p.dir[4][1];
    p.dotnet = p.dir[14][0] != 0;
    ReadExports(fc, p); ReadImports(fc, p); ReadVersion(fc, p);
    uint32_t dbg = p.dir[6][0], dsz = p.dir[6][1];                   // CodeView PDB path
    for (uint32_t i = 0; dbg && i * 28 + 28 <= dsz && i < 8; ++i) {
        uint64_t o2 = RvaToOff(p, dbg + i * 28); uint8_t e[28];
        if (!o2 || !fc.read(o2, e, 28) || R32(e + 12) != 2) continue;
        uint8_t cv[4]; uint32_t ptr = R32(e + 24); if (fc.read(ptr, cv, 4) && !memcmp(cv, "RSDS", 4)) { p.pdb = fc.cstr(ptr + 24, 260); break; }
    }
    size_t sl = path.find_last_of("/\\"); ComputeTags(p, sl == std::string::npos ? path : path.substr(sl + 1));
    p.ok = true; return true;
}

} // namespace wa
