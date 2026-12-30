#pragma once
// pdb/Pdb.h -- the PDB streams on top of the MSF container (Msf.h): the PDB info stream, the DBI
// stream (module list + symbol-record stream + section headers), and CodeView symbol-record walking.
// Addresses in a PDB are (segment, offset); we map them to RVA via the image's section headers.
// Refs: llvm.org/docs/PDB + microsoft/microsoft-pdb (cvinfo.h, dbi.h).
#include "Msf.h"
#include "Tpi.h"
#include <cstdint>
#include <string>
#include <vector>
#include <algorithm>

namespace rmpdb {

// A CodeView symbol-record kind (cvinfo.h SYM_ENUM_e), the ones we read.
enum {
    S_LDATA32 = 0x110C, S_GDATA32 = 0x110D, S_PUB32 = 0x110E,
    S_LPROC32 = 0x110F, S_GPROC32 = 0x1110, S_REGREL32 = 0x1111,
    S_LPROCREF = 0x1127, S_PROCREF = 0x1125, S_DATAREF = 0x1126,
    S_UDT = 0x1108, S_CONSTANT = 0x1107, S_END = 0x0006, S_FRAMEPROC = 0x1012,
    S_BLOCK32 = 0x1103, S_LABEL32 = 0x0007, S_LOCAL = 0x113E, S_DEFRANGE_REGREL = 0x1145,
    S_INLINESITE = 0x114D, S_INLINESITE_END = 0x114E, S_PROC_ID_END = 0x114F,
};

struct PdbLocal { std::string name, type; bool param = false; };

struct Section { uint32_t rva = 0, vsize = 0, ch = 0; std::string name; };   // ch = IMAGE_SCN_* characteristics

struct PdbFunc {
    std::string name;
    uint32_t rva = 0, len = 0;
    uint32_t typeIndex = 0;           // LF_PROCEDURE/LF_MFUNCTION (0 = unknown)
    bool isStatic = false;
};
struct PdbGlobal {
    std::string name;
    uint32_t rva = 0, typeIndex = 0;
    bool isStatic = false;
};
struct PdbUdtSym { std::string name; uint32_t typeIndex = 0; };   // S_UDT: a named typedef/struct binding

struct Pdb {
    std::string err;
    Msf msf;
    // PDB info stream
    uint32_t pdbVersion = 0, pdbSig = 0, pdbAge = 0;
    uint8_t  pdbGuid[16] = {0};        // PDB 7.0 GUID (info stream +12); matches the PE debug RSDS GUID
    bool     hasGuid = false;
    // DBI
    uint16_t globalStream = 0xFFFF, publicStream = 0xFFFF, symRecordStream = 0xFFFF;
    uint16_t sectionHdrStream = 0xFFFF;
    struct Module { std::string name, obj; uint16_t symStream = 0xFFFF; uint32_t symByteSize = 0, c11ByteSize = 0, c13ByteSize = 0; };
    std::vector<Module> modules;
    std::vector<Section> sections;
    Tpi tpi;

    bool load(const std::string& path){
        if(!msf.load(path)){ err = msf.err; return false; }
        if(!parseInfo())  return false;
        if(!parseDbi())   return false;
        parseSections();
        tpi.load(msf);
        return true;
    }

    uint32_t rvaOf(uint16_t seg, uint32_t off) const {
        if(seg == 0 || seg > sections.size()) return 0;
        return sections[seg-1].rva + off;
    }

    // --- stream 1: PDB info (version/sig/age; named-stream map not needed yet) ---
    bool parseInfo(){
        std::vector<uint8_t> s;
        if(!msf.read(1, s) || s.size() < 28){ err = "no PDB info stream"; return false; }
        pdbVersion = rd32(&s[0]); pdbSig = rd32(&s[4]); pdbAge = rd32(&s[8]);
        // PDB 7.0 (version 20000404): a 16-byte GUID follows age, identifying the exact build.
        if(s.size() >= 28){ for(int i=0;i<16;++i) pdbGuid[i] = s[12+i]; hasGuid = true; }
        return true;
    }

    // --- stream 3: DBI (header + ModInfo substream + DbgHeader) ---
    bool parseDbi(){
        std::vector<uint8_t> s;
        if(!msf.read(3, s) || s.size() < 64){ err = "no DBI stream"; return false; }
        globalStream    = rd16(&s[12]);
        publicStream    = rd16(&s[16]);
        symRecordStream = rd16(&s[20]);
        int32_t modInfoSize   = rdi32(&s[24]);
        int32_t secContrSize  = rdi32(&s[28]);
        int32_t secMapSize    = rdi32(&s[32]);
        int32_t srcInfoSize   = rdi32(&s[36]);
        int32_t tsMapSize     = rdi32(&s[40]);
        int32_t dbgHdrSize    = rdi32(&s[48]);
        int32_t ecSize        = rdi32(&s[52]);
        size_t p = 64;
        // ModInfo substream
        size_t modEnd = p + (modInfoSize > 0 ? modInfoSize : 0);
        if(modEnd > s.size()) modEnd = s.size();
        while(p + 64 <= modEnd){
            Module m;
            m.symStream   = rd16(&s[p + 34]);
            m.symByteSize = rd32(&s[p + 36]);
            m.c11ByteSize = rd32(&s[p + 40]);       // C11 line info follows the symbols
            m.c13ByteSize = rd32(&s[p + 44]);       // then the C13 debug subsections (lines, checksums, inlinee lines)
            size_t np = p + 64;
            std::string name = zstr(s, np), obj = zstr(s, np);
            m.name = name; m.obj = obj;
            np = (np + 3) & ~size_t(3);                       // 4-byte align to next entry
            modules.push_back(std::move(m));
            if(np <= p) break;
            p = np;
        }
        // Skip to the OptionalDbgHeader substream (last, after the others).
        size_t dbgOff = 64 + (size_t)std::max(0, modInfoSize) + (size_t)std::max(0, secContrSize)
                      + (size_t)std::max(0, secMapSize) + (size_t)std::max(0, srcInfoSize)
                      + (size_t)std::max(0, tsMapSize) + (size_t)std::max(0, ecSize);
        if(dbgHdrSize > 0 && dbgOff + (size_t)dbgHdrSize <= s.size()){
            int n = dbgHdrSize / 2;
            // index 5 = section-header stream (IMAGE_SECTION_HEADER array)
            if(n > 5) sectionHdrStream = rd16(&s[dbgOff + 5*2]);
        }
        return true;
    }

    // --- section headers stream: IMAGE_SECTION_HEADER[] (40 bytes each) -> seg->rva ---
    void parseSections(){
        if(sectionHdrStream == 0xFFFF) return;
        std::vector<uint8_t> s;
        if(!msf.read(sectionHdrStream, s)) return;
        for(size_t p = 0; p + 40 <= s.size(); p += 40){
            Section sec;
            sec.name.assign((const char*)&s[p], strnlen((const char*)&s[p], 8));
            sec.vsize = rd32(&s[p + 8]);
            sec.rva   = rd32(&s[p + 12]);
            sec.ch    = rd32(&s[p + 36]);
            sections.push_back(std::move(sec));
        }
    }

    static std::string zstr(const std::vector<uint8_t>& b, size_t& p){
        size_t s = p; while(p < b.size() && b[p] != 0) p++;
        std::string r((const char*)&b[s], p - s);
        if(p < b.size()) p++;
        return r;
    }

    struct Collected { std::vector<PdbFunc> funcs; std::vector<PdbGlobal> globals; std::vector<PdbUdtSym> udts; };

    // Functions (module S_(G/L)PROC32, with type + length), globals (S_(G/L)DATA32), S_UDT bindings.
    Collected collect(){
        Collected out;
        for(auto& m : modules){
            if(m.symStream == 0xFFFF || m.symByteSize < 4) continue;
            std::vector<uint8_t> s;
            if(!msf.read(m.symStream, s)) continue;
            size_t endp = m.symByteSize <= s.size() ? m.symByteSize : s.size();
            walkSyms(s, 4, endp, [&](uint16_t kind, const uint8_t* d, size_t n){
                if((kind == S_GPROC32 || kind == S_LPROC32) && n >= 35){
                    PdbFunc f; f.len = rd32(d + 12); f.typeIndex = rd32(d + 24);
                    uint32_t off = rd32(d + 28); uint16_t seg = rd16(d + 32);
                    f.rva = rvaOf(seg, off); f.isStatic = (kind == S_LPROC32);
                    size_t p = (size_t)(d - s.data()) + 35; f.name = zstr(s, p);
                    if(f.rva) out.funcs.push_back(std::move(f));
                } else if((kind == S_GDATA32 || kind == S_LDATA32) && n >= 11){
                    PdbGlobal g; g.typeIndex = rd32(d + 0);
                    uint32_t off = rd32(d + 4); uint16_t seg = rd16(d + 8);
                    g.rva = rvaOf(seg, off); g.isStatic = (kind == S_LDATA32);
                    size_t p = (size_t)(d - s.data()) + 10; g.name = zstr(s, p);
                    if(g.rva) out.globals.push_back(std::move(g));
                }
            });
        }
        if(symRecordStream != 0xFFFF){
            std::vector<uint8_t> s;
            if(msf.read(symRecordStream, s)){
                walkSyms(s, 0, s.size(), [&](uint16_t kind, const uint8_t* d, size_t n){
                    if(kind == S_GDATA32 && n >= 11){
                        PdbGlobal g; g.typeIndex = rd32(d + 0);
                        uint32_t off = rd32(d + 4); uint16_t seg = rd16(d + 8);
                        g.rva = rvaOf(seg, off);
                        size_t p = (size_t)(d - s.data()) + 10; g.name = zstr(s, p);
                        if(g.rva) out.globals.push_back(std::move(g));
                    } else if(kind == S_UDT && n >= 5){
                        PdbUdtSym u; u.typeIndex = rd32(d + 0);
                        size_t p = (size_t)(d - s.data()) + 4; u.name = zstr(s, p);
                        if(!u.name.empty()) out.udts.push_back(std::move(u));
                    }
                });
            }
        }
        return out;
    }

    // Local variables of one function (its S_LOCAL / S_REGREL32 records, up to the proc's S_END).
    std::vector<PdbLocal> localsOf(const std::string& fname){
        std::vector<PdbLocal> out;
        for(auto& m : modules){
            if(m.symStream == 0xFFFF || m.symByteSize < 4) continue;
            std::vector<uint8_t> s; if(!msf.read(m.symStream, s)) continue;
            size_t endp = m.symByteSize <= s.size() ? m.symByteSize : s.size();
            bool in = false; int depth = 0;
            walkSyms(s, 4, endp, [&](uint16_t kind, const uint8_t* d, size_t n){
                if(!in){
                    if((kind == S_GPROC32 || kind == S_LPROC32) && n >= 35){
                        size_t p = (size_t)(d - s.data()) + 35; std::string nm = zstr(s, p);
                        if(nm == fname){ in = true; depth = 1; }
                    }
                    return;
                }
                if(kind == S_GPROC32 || kind == S_LPROC32 || kind == S_BLOCK32 || kind == S_INLINESITE){ depth++; return; }
                if(kind == S_END || kind == S_PROC_ID_END || kind == S_INLINESITE_END){ if(--depth <= 0) in = false; return; }
                if(kind == S_LOCAL && n >= 7){
                    PdbLocal L; L.type = tpi.typeName(rd32(d)); L.param = (rd16(d + 4) & 1) != 0;
                    size_t p = (size_t)(d - s.data()) + 6; L.name = zstr(s, p);
                    if(!L.name.empty()) out.push_back(std::move(L));
                } else if(kind == S_REGREL32 && n >= 11){
                    PdbLocal L; L.type = tpi.typeName(rd32(d + 4));
                    size_t p = (size_t)(d - s.data()) + 10; L.name = zstr(s, p);
                    if(!L.name.empty()) out.push_back(std::move(L));
                }
            });
            if(!out.empty()) break;
        }
        return out;
    }

    // Walk CodeView symbol records in a buffer [start,end), calling fn(kind, data, len).
    template<class F>
    static void walkSyms(const std::vector<uint8_t>& b, size_t start, size_t end, F fn){
        size_t p = start;
        while(p + 4 <= end){
            uint16_t len = rd16(&b[p]);
            if(len < 2) break;
            size_t recEnd = p + 2 + len;
            if(recEnd > end) break;
            uint16_t kind = rd16(&b[p + 2]);
            fn(kind, &b[p + 4], (size_t)(len - 2));
            p = recEnd;
        }
    }
};

} // namespace rmpdb
