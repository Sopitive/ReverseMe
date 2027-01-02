#pragma once
// pdb/Tpi.h -- the TPI stream (stream 2): CodeView type records (LF_* leaves). Resolves a type
// index to a C spelling, a struct/union/enum definition (members WITH explicit offsets -- PDB stores
// them, unlike IDA), and a function prototype. Refs: microsoft/microsoft-pdb cvinfo.h, llvm PDB docs.
#include "Msf.h"
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <cstdlib>
#include <cstdio>

namespace rmpdb {

enum {   // LEAF_ENUM_e (the leaves we decode)
    LF_MODIFIER = 0x1001, LF_POINTER = 0x1002, LF_PROCEDURE = 0x1008, LF_MFUNCTION = 0x1009,
    LF_ARGLIST = 0x1201, LF_FIELDLIST = 0x1203, LF_BITFIELD = 0x1205, LF_METHODLIST = 0x1206,
    LF_BCLASS = 0x1400, LF_VBCLASS = 0x1401, LF_IVBCLASS = 0x1402, LF_INDEX = 0x1404, LF_VFUNCTAB = 0x1409,
    LF_ENUMERATE = 0x1502, LF_ARRAY = 0x1503, LF_CLASS = 0x1504, LF_STRUCTURE = 0x1505,
    LF_UNION = 0x1506, LF_ENUM = 0x1507, LF_MEMBER = 0x150D, LF_STMEMBER = 0x150E,
    LF_METHOD = 0x150F, LF_NESTTYPE = 0x1510, LF_ONEMETHOD = 0x1511,
    LF_CHAR = 0x8000, LF_SHORT = 0x8001, LF_USHORT = 0x8002, LF_LONG = 0x8003, LF_ULONG = 0x8004,
    LF_QUADWORD = 0x8009, LF_UQUADWORD = 0x800A,
};

struct TpiMember { std::string name, type; int64_t off = 0, size = 0; bool bitfield = false; int bitSize = 0; };
// a virtual method of a class: its name, the byte offset of its slot in the vtable, and its function type.
struct TpiVMethod { std::string name; int64_t slot = 0; uint32_t typeIndex = 0; };
struct TpiStruct { std::string name; bool isUnion = false, isEnum = false; int64_t size = 0; std::vector<TpiMember> members;
                   std::vector<std::pair<std::string,int64_t>> evals; std::string enumBase;
                   std::vector<TpiVMethod> vmethods; };
struct TpiProc   { std::string ret; std::vector<std::string> args; bool ok = false;
                   bool isMethod = false;        // came from an LF_MFUNCTION
                   std::string thisType; };      // the `this` pointer type (empty for free functions and static methods)

struct Tpi {
    std::vector<uint8_t> buf;
    uint32_t begin = 0x1000, end = 0;
    struct Rec { uint32_t off = 0; uint16_t len = 0, leaf = 0; };   // off = leaf position; data = off+2, n = len-2
    std::vector<Rec> recs;                         // indexed [begin..end)
    std::map<std::string, uint32_t> fullDef;       // udt name -> non-forwardref definition index

    // stream 2 = TPI (types); stream 4 = IPI (LF_FUNC_ID / LF_MFUNC_ID / LF_STRING_ID: inlinee names). Same layout.
    bool load(const Msf& msf, uint32_t stream = 2){
        if(!msf.read(stream, buf) || buf.size() < 56) return false;
        uint32_t headerSize = rd32(&buf[4]);
        begin = rd32(&buf[8]); end = rd32(&buf[12]);
        size_t p = headerSize;
        while(p + 4 <= buf.size()){
            uint16_t len = rd16(&buf[p]); if(len < 2) break;
            Rec r; r.off = (uint32_t)(p + 2); r.len = len; r.leaf = rd16(&buf[p + 2]);
            if(r.off + (len - 2) > buf.size()) break;
            recs.push_back(r);
            p += 2 + len;
        }
        indexNames();
        return true;
    }

    const Rec* rec(uint32_t idx) const {
        if(idx < begin) return nullptr;
        uint32_t i = idx - begin;
        return i < recs.size() ? &recs[i] : nullptr;
    }

    // Record a name -> its real definition (non-forward-ref AND carrying a field list), so a reference
    // to a forward ref resolves to the version that actually has members. Some PDBs emit a second,
    // hollow non-fwdref record (field = 0) for the same name; it must not win.
    void indexNames(){
        for(uint32_t idx = begin; idx < begin + recs.size(); idx++){
            const Rec* r = rec(idx); if(!r) continue;
            if(r->leaf != LF_STRUCTURE && r->leaf != LF_CLASS && r->leaf != LF_UNION && r->leaf != LF_ENUM) continue;
            const uint8_t* d = &buf[r->off + 2]; size_t n = r->len - 2;
            if(n < 8) continue;
            bool fwd = (rd16(d + 2) & 0x0080) != 0;                              // CV_prop bit 7 = forward ref
            uint32_t field = (r->leaf == LF_ENUM) ? rd32(d + 8) : rd32(d + 4);   // field list index
            if(fwd || field == 0) continue;
            std::string nm = udtName(idx);
            if(!nm.empty() && !fullDef.count(nm)) fullDef[nm] = idx;             // first real def wins
        }
    }

    // numeric leaf starting at d; returns value, advances *consumed.
    static int64_t numeric(const uint8_t* d, size_t n, size_t& used){
        if(n < 2){ used = 0; return 0; }
        uint16_t lf = rd16(d);
        if(lf < 0x8000){ used = 2; return lf; }
        used = 2;
        switch(lf){
            case LF_CHAR:      if(n>=3){ used=3; return (int8_t)d[2]; } break;
            case LF_SHORT:     if(n>=4){ used=4; int16_t v; memcpy(&v,d+2,2); return v; } break;
            case LF_USHORT:    if(n>=4){ used=4; return rd16(d+2); } break;
            case LF_LONG:      if(n>=6){ used=6; return rdi32(d+2); } break;
            case LF_ULONG:     if(n>=6){ used=6; return (uint32_t)rd32(d+2); } break;
            case LF_QUADWORD:
            case LF_UQUADWORD: if(n>=10){ used=10; int64_t v; memcpy(&v,d+2,8); return v; } break;
        }
        return 0;
    }
    static std::string zstr(const uint8_t* d, size_t n, size_t& used){
        size_t i = 0; while(i < n && d[i] != 0) i++;
        std::string r((const char*)d, i);
        used = (i < n) ? i + 1 : i;
        return r;
    }

    static const char* prim(uint32_t kind){
        switch(kind){
            case 0x00: case 0x03: return "void";
            case 0x10: return "signed char"; case 0x20: return "unsigned char";
            case 0x68: return "__int8";       case 0x69: return "unsigned __int8";
            case 0x70: return "char";         case 0x71: return "wchar_t";
            case 0x11: return "short";        case 0x21: return "unsigned short";
            case 0x72: return "__int16";      case 0x73: return "unsigned __int16";
            case 0x12: return "long";         case 0x22: return "unsigned long";
            case 0x74: return "int";          case 0x75: return "unsigned int";
            case 0x13: return "__int64";      case 0x23: return "unsigned __int64";
            case 0x76: return "__int64";      case 0x77: return "unsigned __int64";
            case 0x40: return "float";        case 0x41: return "double";   case 0x42: return "long double";
            case 0x30: return "bool";
        }
        return nullptr;
    }

    std::string udtName(uint32_t idx) const {
        const Rec* r = rec(idx); if(!r) return "";
        const uint8_t* d = &buf[r->off + 2]; size_t n = r->len - 2;
        if(r->leaf == LF_ENUM){                        // count u16, prop u16, utype u32, field u32, name
            if(n < 12) return ""; size_t u; return zstr(d + 12, n - 12, u);
        }
        if(r->leaf == LF_STRUCTURE || r->leaf == LF_CLASS){  // count u16, prop u16, field u32, derived u32, vshape u32, size(numeric), name
            if(n < 16) return ""; size_t u; (void)numeric(d + 16, n - 16, u);
            size_t u2; return zstr(d + 16 + u, n - 16 - u, u2);
        }
        if(r->leaf == LF_UNION){                       // count u16, prop u16, field u32, size(numeric), name
            if(n < 8) return ""; size_t u; (void)numeric(d + 8, n - 8, u);
            size_t u2; return zstr(d + 8 + u, n - 8 - u, u2);
        }
        return "";
    }

    // C spelling of a type index (names for udts; "*"/"[N]" for ptr/array; underlying for modifiers).
    std::string typeName(uint32_t idx, int depth = 0) const {
        if(depth > 32) return "void";
        if(idx < begin){                                // primitive
            uint32_t kind = idx & 0xFF, mode = (idx >> 8) & 0x7;
            const char* b = prim(kind); std::string s = b ? b : "int";
            if(mode != 0) s += " *";
            return s;
        }
        const Rec* r = rec(idx); if(!r) return "void";
        const uint8_t* d = &buf[r->off + 2]; size_t n = r->len - 2;
        switch(r->leaf){
            case LF_STRUCTURE: case LF_CLASS: case LF_UNION: case LF_ENUM: {
                std::string nm = udtName(idx); return nm.empty() ? "void" : nm;
            }
            case LF_POINTER: {                          // utype u32, attr u32
                if(n < 4) return "void *";
                return typeName(rd32(d), depth + 1) + " *";
            }
            case LF_MODIFIER: {                         // modtype u32, attr u16  (drop const/volatile)
                if(n < 4) return "void";
                return typeName(rd32(d), depth + 1);
            }
            case LF_ARRAY: {                            // elemtype u32, idxtype u32, size(numeric), name
                if(n < 8) return "void";
                std::string el = typeName(rd32(d), depth + 1);
                size_t u; int64_t bytes = numeric(d + 8, n - 8, u);
                int64_t es = sizeOf(rd32(d)); int64_t cnt = es > 0 ? bytes / es : 0;
                const size_t br = el.find('[');                 // an array of arrays: the outer dimension comes first, as in C
                return br == std::string::npos ? el + "[" + std::to_string(cnt) + "]" : el.substr(0, br) + "[" + std::to_string(cnt) + "]" + el.substr(br);
            }
            case LF_BITFIELD: { if(n < 4) return "int"; return typeName(rd32(d), depth + 1); }
            case LF_PROCEDURE: case LF_MFUNCTION: return "void *";   // function pointer slot
        }
        return "void";
    }

    int64_t sizeOf(uint32_t idx, int depth = 0) const {
        if(depth > 32) return 0;
        if(idx < begin){
            uint32_t kind = idx & 0xFF, mode = (idx >> 8) & 0x7;
            if(mode != 0) return 8;
            switch(kind){
                case 0x10: case 0x20: case 0x68: case 0x69: case 0x70: case 0x30: return 1;
                case 0x71: case 0x11: case 0x21: case 0x72: case 0x73: return 2;
                case 0x12: case 0x22: case 0x74: case 0x75: case 0x40: return 4;
                case 0x13: case 0x23: case 0x76: case 0x77: case 0x41: return 8;
                case 0x42: return 10;
                default: return 0;
            }
        }
        const Rec* r = rec(idx); if(!r) return 0;
        const uint8_t* d = &buf[r->off + 2]; size_t n = r->len - 2;
        switch(r->leaf){
            case LF_POINTER: return 8;
            case LF_MODIFIER: return n >= 4 ? sizeOf(rd32(d), depth + 1) : 0;
            case LF_BITFIELD: return n >= 4 ? sizeOf(rd32(d), depth + 1) : 0;
            case LF_ARRAY: { if(n < 8) return 0; size_t u; return numeric(d + 8, n - 8, u); }
            case LF_STRUCTURE: case LF_CLASS: {
                if(n < 16) return 0; size_t u; return numeric(d + 16, n - 16, u);
            }
            case LF_UNION: { if(n < 8) return 0; size_t u; return numeric(d + 8, n - 8, u); }
            case LF_ENUM: { if(n < 4) return 0; return sizeOf(rd32(d + 4), depth + 1); }  // utype
        }
        return 0;
    }

    // Decode a struct/union/enum (resolving a forward ref to its full definition). ok via !name.empty().
    TpiStruct decodeUdt(uint32_t idx) const {
        TpiStruct out;
        const Rec* r0 = rec(idx); if(!r0) return out;
        std::string nm = udtName(idx);
        // resolve forward ref to the real definition
        uint32_t def = idx; auto it = fullDef.find(nm);
        if(it != fullDef.end()) def = it->second;
        const Rec* r = rec(def); if(!r) return out;
        const uint8_t* d = &buf[r->off + 2]; size_t n = r->len - 2;
        out.name = nm;
        if(r->leaf == LF_UNION) out.isUnion = true;
        if(r->leaf == LF_ENUM) out.isEnum = true;
        uint32_t field;
        if(r->leaf == LF_ENUM){ if(n < 12) return out; out.enumBase = typeName(rd32(d + 4)); field = rd32(d + 8); out.size = sizeOf(rd32(d + 4)); }
        else if(r->leaf == LF_UNION){ if(n < 8) return out; field = rd32(d + 4); size_t u; out.size = numeric(d + 8, n - 8, u); }
        else { if(n < 16) return out; field = rd32(d + 4); size_t u; out.size = numeric(d + 16, n - 16, u); }
        if(field) decodeFieldList(field, out);
        // some compilers write a negative value of a signed enum as its unsigned bits (-4 as 4294967292)
        if(out.isEnum && out.size > 0 && out.size < 8 && out.enumBase.compare(0, 8, "unsigned") != 0 && out.enumBase != "bool")
            for(auto& e : out.evals){ const int sh = (int)(64 - out.size * 8); if(e.second > 0) e.second = (int64_t)((uint64_t)e.second << sh) >> sh; }
        return out;
    }

    // LF_METHODLIST: a list of overloads {attr u16, pad u16, type u32, [vbaseoff u32 if intro-virtual]}.
    // Each intro-virtual overload contributes a vtable slot for `name`.
    void decodeMethodList(uint32_t idx, const std::string& name, TpiStruct& out) const {
        const Rec* r = rec(idx); if(!r || r->leaf != LF_METHODLIST) return;
        const uint8_t* d = &buf[r->off + 2]; size_t n = r->len - 2; size_t p = 0;
        while(p + 8 <= n){
            uint16_t attr = rd16(d + p); int mprop = (attr >> 2) & 0x7;
            uint32_t mtype = rd32(d + p + 4);
            size_t q = p + 8;
            if(mprop == 4 || mprop == 6){ if(q + 4 > n) break; out.vmethods.push_back({ name, (int64_t)rd32(d + q), mtype }); q += 4; }
            p = q;
        }
    }

    void decodeFieldList(uint32_t fieldIdx, TpiStruct& out) const {
        const Rec* r = rec(fieldIdx); if(!r || r->leaf != LF_FIELDLIST) return;
        const uint8_t* d = &buf[r->off + 2]; size_t n = r->len - 2; size_t p = 0;
        while(p + 2 <= n){
            uint16_t leaf = rd16(d + p); p += 2;
            if(leaf == LF_MEMBER){
                if(p + 6 > n) break;
                uint32_t type = rd32(d + p + 2);          // attr u16, type u32, offset(numeric), name
                size_t u; int64_t off = numeric(d + p + 6, n - p - 6, u);
                size_t un; std::string name = zstr(d + p + 6 + u, n - p - 6 - u, un);
                TpiMember m; m.name = name; m.off = off;
                const Rec* tr = rec(type);
                if(tr && tr->leaf == LF_BITFIELD){        // bitfield: underlying type + width
                    const uint8_t* bd = &buf[tr->off + 2];
                    m.type = typeName(rd32(bd)); m.size = sizeOf(rd32(bd));
                    m.bitfield = true; m.bitSize = (tr->len - 2) >= 6 ? bd[4] : 0;
                } else { m.type = typeName(type); m.size = sizeOf(type); }
                out.members.push_back(std::move(m));
                p = p + 6 + u + un;
            } else if(leaf == LF_ENUMERATE){
                if(p + 2 > n) break;
                size_t u; int64_t val = numeric(d + p + 2, n - p - 2, u);
                size_t un; std::string name = zstr(d + p + 2 + u, n - p - 2 - u, un);
                out.evals.push_back({name, val});
                p = p + 2 + u + un;
            } else if(leaf == LF_INDEX){                  // continuation to another fieldlist
                if(p + 6 > n) break;
                uint32_t cont = rd32(d + p + 2);
                decodeFieldList(cont, out);
                p = p + 6;
            } else if(leaf == LF_BCLASS){                 // base class: attr u16, type u32, offset(numeric)
                if(p + 6 > n) break; size_t u; numeric(d + p + 6, n - p - 6, u); p = p + 6 + u;
            } else if(leaf == LF_VFUNCTAB){ if(p + 6 > n) break; p += 6; }
            else if(leaf == LF_NESTTYPE){                 // pad u16, type u32, name
                if(p + 6 > n) break; size_t un; zstr(d + p + 6, n - p - 6, un); p = p + 6 + un;
            } else if(leaf == LF_STMEMBER){               // static data member: attr u16, type u32, name
                if(p + 6 > n) break; size_t un; zstr(d + p + 6, n - p - 6, un); p = p + 6 + un;
            } else if(leaf == LF_METHOD){                 // overloaded method set: count u16, mList u32, name
                if(p + 6 > n) break; uint32_t mlist = rd32(d + p + 2);
                size_t un; std::string name = zstr(d + p + 6, n - p - 6, un);
                decodeMethodList(mlist, name, out);        // capture the intro-virtual overloads' slots
                p = p + 6 + un;
            } else if(leaf == LF_ONEMETHOD){              // single method: attr u16, type u32, [vtaboff u32 if intro-virtual], name
                if(p + 6 > n) break; uint16_t attr = rd16(d + p); int mprop = (attr >> 2) & 0x7;
                uint32_t mtype = rd32(d + p + 2);
                size_t q = p + 6; int64_t slot = -1;
                if((mprop == 4 || mprop == 6) && q + 4 <= n) { slot = (int64_t)rd32(d + q); q += 4; }   // MTintro / MTpureintro carry the vtable byte offset
                size_t un; std::string name = zstr(d + q, q <= n ? n - q : 0, un);
                if(slot >= 0) out.vmethods.push_back({ name, slot, mtype });
                p = q + un;
            } else if(leaf == LF_VBCLASS || leaf == LF_IVBCLASS){   // virtual base: attr u16, btype u32, vbptr u32, vbpoff(numeric), vboff(numeric)
                if(p + 10 > n) break; size_t u1; numeric(d + p + 10, n - p - 10, u1);
                size_t u2; numeric(d + p + 10 + u1, n - p - 10 - u1, u2); p = p + 10 + u1 + u2;
            } else break;                                 // unknown subrecord -> stop (safe)
            while(p < n && d[p] >= 0xF0){ p += (d[p] & 0x0F); }   // LF_PAD alignment bytes
        }
    }

    // A function prototype from an LF_PROCEDURE / LF_MFUNCTION index.
    TpiProc decodeProc(uint32_t idx) const {
        TpiProc out; const Rec* r = rec(idx); if(!r) return out;
        const uint8_t* d = &buf[r->off + 2]; size_t n = r->len - 2;
        uint32_t rvtype = 0, arglist = 0;
        if(r->leaf == LF_PROCEDURE){ if(n < 12) return out; rvtype = rd32(d); arglist = rd32(d + 8); }
        else if(r->leaf == LF_MFUNCTION){ if(n < 24) return out; rvtype = rd32(d); arglist = rd32(d + 16);
            // MFUNCTION: rvtype@0 classtype@4 thistype@8 calltype@12 funcattr@13 parmcount@14 arglist@16.
            out.isMethod = true; uint32_t thistype = rd32(d + 8);   // 0 = static member (no `this`)
            if(thistype) out.thisType = typeName(thistype); }
        else return out;
        out.ret = typeName(rvtype);
        const Rec* a = rec(arglist);
        if(a && a->leaf == LF_ARGLIST){
            const uint8_t* ad = &buf[a->off + 2]; size_t an = a->len - 2;
            if(an >= 4){ uint32_t cnt = rd32(ad); for(uint32_t i = 0; i < cnt && 4 + 4*(i+1) <= an; i++) out.args.push_back(typeName(rd32(ad + 4 + 4*i))); }
        }
        out.ok = true; return out;
    }
};

} // namespace rmpdb
