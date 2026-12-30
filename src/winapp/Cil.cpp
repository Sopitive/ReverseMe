// winapp/Cil.cpp -- disassemble the CIL (MSIL) bytecode of .NET method bodies.
//
// Builds on the ECMA-335 metadata reader (MdMeta) + the lite PE reader (PeLite): a MethodDef row's
// RVA points at its method body (tiny or fat header + IL stream); this decodes the opcode stream and
// resolves inline tokens (methods/fields/types/strings) to readable names. The `cil` verb uses it.
//
#include "winapp/MdMeta.h"
#include "winapp/PeLite.h"
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace wa {

namespace {
inline uint32_t rd_le(const uint8_t* p, int n){ uint32_t v=0; for(int i=0;i<n;i++) v|=(uint32_t)p[i]<<(8*i); return v; }

enum OpArg { A_None, A_Int8, A_Int32, A_Int64, A_R4, A_R8, A_Br8, A_Br32, A_Var8, A_Var16,
             A_Tok, A_Method, A_Field, A_Type, A_Str, A_Sig, A_Switch };
struct Op { const char* name; OpArg arg; };

// Single-byte opcodes [0x00..0xE0]; two-byte (0xFE xx) in op2[].
const Op op1[0x100] = {
  /*00*/{"nop",A_None},{"break",A_None},{"ldarg.0",A_None},{"ldarg.1",A_None},{"ldarg.2",A_None},{"ldarg.3",A_None},
  {"ldloc.0",A_None},{"ldloc.1",A_None},{"ldloc.2",A_None},{"ldloc.3",A_None},{"stloc.0",A_None},{"stloc.1",A_None},
  {"stloc.2",A_None},{"stloc.3",A_None},{"ldarg.s",A_Var8},{"ldarga.s",A_Var8},
  /*10*/{"starg.s",A_Var8},{"ldloc.s",A_Var8},{"ldloca.s",A_Var8},{"stloc.s",A_Var8},{"ldnull",A_None},{"ldc.i4.m1",A_None},
  {"ldc.i4.0",A_None},{"ldc.i4.1",A_None},{"ldc.i4.2",A_None},{"ldc.i4.3",A_None},{"ldc.i4.4",A_None},{"ldc.i4.5",A_None},
  {"ldc.i4.6",A_None},{"ldc.i4.7",A_None},{"ldc.i4.8",A_None},{"ldc.i4.s",A_Int8},
  /*20*/{"ldc.i4",A_Int32},{"ldc.i8",A_Int64},{"ldc.r4",A_R4},{"ldc.r8",A_R8},{"?",A_None},{"dup",A_None},{"pop",A_None},{"jmp",A_Method},
  {"call",A_Method},{"calli",A_Sig},{"ret",A_None},{"br.s",A_Br8},{"brfalse.s",A_Br8},{"brtrue.s",A_Br8},{"beq.s",A_Br8},{"bge.s",A_Br8},
  /*30*/{"bgt.s",A_Br8},{"ble.s",A_Br8},{"blt.s",A_Br8},{"bne.un.s",A_Br8},{"bge.un.s",A_Br8},{"bgt.un.s",A_Br8},{"ble.un.s",A_Br8},{"blt.un.s",A_Br8},
  {"br",A_Br32},{"brfalse",A_Br32},{"brtrue",A_Br32},{"beq",A_Br32},{"bge",A_Br32},{"bgt",A_Br32},{"ble",A_Br32},{"blt",A_Br32},
  /*40*/{"bne.un",A_Br32},{"bge.un",A_Br32},{"bgt.un",A_Br32},{"ble.un",A_Br32},{"blt.un",A_Br32},{"switch",A_Switch},{"ldind.i1",A_None},{"ldind.u1",A_None},
  {"ldind.i2",A_None},{"ldind.u2",A_None},{"ldind.i4",A_None},{"ldind.u4",A_None},{"ldind.i8",A_None},{"ldind.i",A_None},{"ldind.r4",A_None},{"ldind.r8",A_None},
  /*50*/{"ldind.ref",A_None},{"stind.ref",A_None},{"stind.i1",A_None},{"stind.i2",A_None},{"stind.i4",A_None},{"stind.i8",A_None},{"stind.r4",A_None},{"stind.r8",A_None},
  {"add",A_None},{"sub",A_None},{"mul",A_None},{"div",A_None},{"div.un",A_None},{"rem",A_None},{"rem.un",A_None},{"and",A_None},
  /*60*/{"or",A_None},{"xor",A_None},{"shl",A_None},{"shr",A_None},{"shr.un",A_None},{"neg",A_None},{"not",A_None},{"conv.i1",A_None},
  {"conv.i2",A_None},{"conv.i4",A_None},{"conv.i8",A_None},{"conv.r4",A_None},{"conv.r8",A_None},{"conv.u4",A_None},{"conv.u8",A_None},{"callvirt",A_Method},
  /*70*/{"cpobj",A_Type},{"ldobj",A_Type},{"ldstr",A_Str},{"newobj",A_Method},{"castclass",A_Type},{"isinst",A_Type},{"conv.r.un",A_None},{"?",A_None},
  {"?",A_None},{"unbox",A_Type},{"throw",A_None},{"ldfld",A_Field},{"ldflda",A_Field},{"stfld",A_Field},{"ldsfld",A_Field},{"ldsflda",A_Field},
  /*80*/{"stsfld",A_Field},{"stobj",A_Type},{"conv.ovf.i1.un",A_None},{"conv.ovf.i2.un",A_None},{"conv.ovf.i4.un",A_None},{"conv.ovf.i8.un",A_None},{"conv.ovf.u1.un",A_None},{"conv.ovf.u2.un",A_None},
  {"conv.ovf.u4.un",A_None},{"conv.ovf.u8.un",A_None},{"conv.ovf.i.un",A_None},{"conv.ovf.u.un",A_None},{"box",A_Type},{"newarr",A_Type},{"ldlen",A_None},{"ldelema",A_Type},
  /*90*/{"ldelem.i1",A_None},{"ldelem.u1",A_None},{"ldelem.i2",A_None},{"ldelem.u2",A_None},{"ldelem.i4",A_None},{"ldelem.u4",A_None},{"ldelem.i8",A_None},{"ldelem.i",A_None},
  {"ldelem.r4",A_None},{"ldelem.r8",A_None},{"ldelem.ref",A_None},{"stelem.i",A_None},{"stelem.i1",A_None},{"stelem.i2",A_None},{"stelem.i4",A_None},{"stelem.i8",A_None},
  /*a0*/{"stelem.r4",A_None},{"stelem.r8",A_None},{"stelem.ref",A_None},{"ldelem",A_Type},{"stelem",A_Type},{"unbox.any",A_Type},{"?",A_None},{"?",A_None},
  {"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},
  /*b0*/{"?",A_None},{"?",A_None},{"?",A_None},{"conv.ovf.i1",A_None},{"conv.ovf.u1",A_None},{"conv.ovf.i2",A_None},{"conv.ovf.u2",A_None},{"conv.ovf.i4",A_None},
  {"conv.ovf.u4",A_None},{"conv.ovf.i8",A_None},{"conv.ovf.u8",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},
  /*c0*/{"?",A_None},{"?",A_None},{"refanyval",A_Type},{"ckfinite",A_None},{"?",A_None},{"?",A_None},{"mkrefany",A_Type},{"?",A_None},
  {"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},
  /*d0*/{"ldtoken",A_Tok},{"conv.u2",A_None},{"conv.u1",A_None},{"conv.i",A_None},{"conv.ovf.i",A_None},{"conv.ovf.u",A_None},{"add.ovf",A_None},{"add.ovf.un",A_None},
  {"mul.ovf",A_None},{"mul.ovf.un",A_None},{"sub.ovf",A_None},{"sub.ovf.un",A_None},{"endfinally",A_None},{"leave",A_Br32},{"leave.s",A_Br8},{"stind.i",A_None},
  /*e0*/{"conv.u",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},
  {"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},
  {"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},
  {"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"?",A_None},{"prefix1",A_None},{"?",A_None},
};
// two-byte 0xFE xx
Op op2(uint8_t x){
  switch(x){
    case 0x00:return{"arglist",A_None}; case 0x01:return{"ceq",A_None}; case 0x02:return{"cgt",A_None}; case 0x03:return{"cgt.un",A_None};
    case 0x04:return{"clt",A_None}; case 0x05:return{"clt.un",A_None}; case 0x06:return{"ldftn",A_Method}; case 0x07:return{"ldvirtftn",A_Method};
    case 0x09:return{"ldarg",A_Var16}; case 0x0A:return{"ldarga",A_Var16}; case 0x0B:return{"starg",A_Var16}; case 0x0C:return{"ldloc",A_Var16};
    case 0x0D:return{"ldloca",A_Var16}; case 0x0E:return{"stloc",A_Var16}; case 0x0F:return{"localloc",A_None}; case 0x11:return{"endfilter",A_None};
    case 0x12:return{"unaligned.",A_Int8}; case 0x13:return{"volatile.",A_None}; case 0x14:return{"tail.",A_None}; case 0x15:return{"initobj",A_Type};
    case 0x16:return{"constrained.",A_Type}; case 0x17:return{"cpblk",A_None}; case 0x18:return{"initblk",A_None}; case 0x1A:return{"rethrow",A_None};
    case 0x1C:return{"sizeof",A_Type}; case 0x1D:return{"refanytype",A_None}; case 0x1E:return{"readonly.",A_None};
    default:return{"?",A_None};
  }
}

// token table id -> metadata table (for name resolution)
int tokTable(uint32_t tok){ return (int)(tok>>24); }
uint32_t tokRow(uint32_t tok){ return tok&0x00FFFFFF; }

// #US user-string heap: locate it from the file (MdMeta does not expose it).
struct UsHeap { const uint8_t* p=nullptr; size_t n=0;
  bool find(const PeInfo& pe, const std::vector<uint8_t>& file){
    uint32_t corRva=pe.dir[14][0]; if(!corRva) return false;
    uint64_t corOff=RvaToOff(pe,corRva); if(!corOff||corOff+16>file.size()) return false;
    uint32_t metaRva=rd_le(&file[corOff+8],4); uint64_t metaOff=RvaToOff(pe,metaRva);
    if(!metaOff||metaOff+20>file.size()||memcmp(&file[metaOff],"BSJB",4)!=0) return false;
    uint32_t verLen=rd_le(&file[metaOff+12],4); size_t q=metaOff+16+verLen; if(q+4>file.size()) return false;
    q+=2; uint16_t streams=rd_le(&file[q],2); q+=2;
    for(int i=0;i<streams && q+8<=file.size();i++){
      uint32_t soff=rd_le(&file[q],4), ssize=rd_le(&file[q+4],4); q+=8;
      const char* nm=(const char*)&file[q]; size_t nlen=strnlen(nm, file.size()-q);
      std::string name(nm,nlen); q+=((nlen+1)+3)&~3u;
      if(name=="#US"){ p=&file[metaOff+soff]; n=ssize; return true; }
    }
    return false;
  }
  // decode the UTF-16 user string at index idx into a short ASCII preview.
  std::string str(uint32_t idx) const {
    if(!p||idx>=n) return "";
    size_t q=idx; uint32_t len=p[q]; // compressed length
    if(len&0x80){ if(len&0x40) { if(q+4>n) return ""; len=((p[q]&0x1F)<<24)|(p[q+1]<<16)|(p[q+2]<<8)|p[q+3]; q+=4; }
                  else { if(q+2>n) return ""; len=((p[q]&0x3F)<<8)|p[q+1]; q+=2; } }
    else q+=1;
    std::string s; size_t chars=(len>0)?(len-1)/2:0;        // last byte is a flags byte
    for(size_t i=0;i<chars && q+1<n;i++){ uint16_t c=p[q]|(p[q+1]<<8); q+=2; if(c>=32&&c<127) s+=(char)c; else s+='.'; if(s.size()>=64){ s+="..."; break; } }
    return s;
  }
};

} // namespace

// forward-declared in a small header below; implemented here.
struct CilMethodRef { uint32_t rva; std::string name, sig; uint32_t typeRow; };

// Resolve a metadata token to a readable name.
static std::string resolveToken(const Metadata& md, const UsHeap& us, uint32_t tok){
    int tb=tokTable(tok); uint32_t row=tokRow(tok);
    char buf[32];
    switch(tb){
        case 0x70: { std::string s=us.str(row? row:0); // #US uses the 24-bit offset as index? token row is offset for strings
                     // for ldstr the low 24 bits ARE the #US offset
                     return "\""+us.str(tok&0x00FFFFFF)+"\""; }
        case 0x02: return md.typeName(T_TypeDef, row);
        case 0x01: return md.typeName(T_TypeRef, row);
        case 0x1B: return md.typeName(T_TypeSpec, row);
        case 0x04: { if(row&&row<=md.rows(T_Field)) return md.str(md.cell(T_Field,row,1)); break; }
        case 0x06: { if(row&&row<=md.rows(T_MethodDef)) return md.str(md.cell(T_MethodDef,row,3)); break; }
        case 0x0A: { if(row&&row<=md.rows(T_MemberRef)){ // Class::Name
                       int ct; uint32_t cr; md.decode(/*MemberRefParent*/3, md.cell(T_MemberRef,row,0), ct, cr);
                       std::string cls = ct>=0? md.typeName(ct,cr) : "";
                       std::string nm = md.str(md.cell(T_MemberRef,row,1));
                       return cls.empty()? nm : cls+"::"+nm; } break; }
        case 0x2B: return "methodspec#"+std::to_string(row);
        case 0x11: return "sig#"+std::to_string(row);
    }
    snprintf(buf,sizeof buf,"token(%08X)",tok); return buf;
}

// Disassemble one method body (at file offset derived from rva). Returns the listing text.
std::string CilDisasm(const Metadata& md, const PeInfo& pe, const UsHeap& us, uint32_t rva, int indent){
    std::string out; const std::vector<uint8_t>& file=md.data();
    if(!rva) return "    (no body: abstract, extern, or pinvoke)\n";
    uint64_t off=RvaToOff(pe,rva); if(!off||off>=file.size()) return "    (body RVA unmapped)\n";
    const uint8_t* b=&file[off]; size_t avail=file.size()-off;
    uint32_t codeSize=0; size_t ilStart=0;
    if((b[0]&3)==2){ codeSize=b[0]>>2; ilStart=1; }               // tiny header
    else if((b[0]&3)==3){ if(avail<12) return "    (truncated fat header)\n";
        uint16_t flags=rd_le(b,2); uint32_t hdr=(flags>>12); codeSize=rd_le(b+4,4); ilStart=hdr*4; }
    else return "    (unknown method header)\n";
    if(ilStart+codeSize>avail) codeSize=(uint32_t)(avail>ilStart?avail-ilStart:0);
    const uint8_t* il=b+ilStart; size_t p=0; std::string pad(indent,' ');
    char line[64];
    while(p<codeSize){
        size_t ip=p; uint8_t oc=il[p++]; Op o;
        if(oc==0xFE && p<codeSize){ uint8_t x=il[p++]; o=op2(x); }
        else o=op1[oc];
        snprintf(line,sizeof line,"%sIL_%04zX:  ",pad.c_str(),ip); out+=line; out+=o.name;
        switch(o.arg){
            case A_None: break;
            case A_Int8: { int8_t v=(int8_t)il[p]; p+=1; out+=" "+std::to_string((int)v); } break;
            case A_Var8: { out+=" "+std::to_string((int)il[p]); p+=1; } break;
            case A_Var16:{ out+=" "+std::to_string((int)rd_le(il+p,2)); p+=2; } break;
            case A_Int32: { int32_t v=(int32_t)rd_le(il+p,4); p+=4; out+=" "+std::to_string(v); } break;
            case A_Int64: { uint64_t v=rd_le(il+p,4)|((uint64_t)rd_le(il+p+4,4)<<32); p+=8; out+=" "+std::to_string((long long)v); } break;
            case A_R4: { p+=4; out+=" <float>"; } break;
            case A_R8: { p+=8; out+=" <double>"; } break;
            case A_Br8: { int8_t d=(int8_t)il[p]; p+=1; snprintf(line,sizeof line," IL_%04zX",p+d); out+=line; } break;
            case A_Br32:{ int32_t d=(int32_t)rd_le(il+p,4); p+=4; snprintf(line,sizeof line," IL_%04zX",(size_t)((long)p+d)); out+=line; } break;
            case A_Method: case A_Field: case A_Type: case A_Tok: case A_Sig:
                { uint32_t tok=rd_le(il+p,4); p+=4; out+=" "+resolveToken(md,us,tok); } break;
            case A_Str: { uint32_t tok=rd_le(il+p,4); p+=4; out+=" "+resolveToken(md,us,tok); } break;
            case A_Switch:{ uint32_t n=rd_le(il+p,4); p+=4; out+=" ("+std::to_string(n)+")"; p+=4*n; } break;
        }
        out+="\n";
    }
    return out;
}

bool CilLoadUs(const PeInfo& pe, const Metadata& md, UsHeap& us){ return us.find(pe, md.data()); }

// ---- `cil` verb ----
namespace {
bool icontains(const std::string& hay, const std::string& needle){
    if(needle.empty()) return true;
    auto lower=[](std::string s){ for(char&c:s) if(c>='A'&&c<='Z') c+=32; return s; };
    return lower(hay).find(lower(needle))!=std::string::npos;
}
// owner TypeDef row for each MethodDef row (1-based), via TypeDef MethodList ranges.
std::vector<uint32_t> methodOwners(const Metadata& md){
    std::vector<uint32_t> owner(md.rows(T_MethodDef)+2, 0);
    uint32_t nt=md.rows(T_TypeDef), nm=md.rows(T_MethodDef);
    for(uint32_t ti=1; ti<=nt; ti++){
        uint32_t lo=md.cell(T_TypeDef,ti,5);
        uint32_t hi=(ti<nt)? md.cell(T_TypeDef,ti+1,5) : nm+1;
        for(uint32_t mi=lo; mi<hi && mi<=nm; mi++) owner[mi]=ti;
    }
    return owner;
}
}

int RunCil(int argc, char** argv){
    std::string path, type, method; long limit=200; bool list=false;
    for(int i=2;i<argc;i++){ std::string a=argv[i];
        if(a=="--type"&&i+1<argc) type=argv[++i];
        else if(a=="--method"&&i+1<argc) method=argv[++i];
        else if(a=="--limit"&&i+1<argc) limit=strtol(argv[++i],0,0);
        else if(a=="--list") list=true;
        else if(a.size()&&a[0]!='-') path=a;
    }
    if(path.empty()){ fprintf(stderr,"usage: reverseme cil <assembly.dll> [--type T] [--method M] [--list] [--limit N]\n"); return 1; }
    PeInfo pe; if(!ReadPe(path,pe)||!pe.ok){ fprintf(stderr,"[ERROR] not a PE: %s (%s)\n",path.c_str(),pe.err.c_str()); return 2; }
    if(!pe.dotnet){ fprintf(stderr,"[ERROR] %s has no .NET metadata (not a managed assembly)\n",path.c_str()); return 2; }
    Metadata md; std::string err; if(!md.load(path,err)){ fprintf(stderr,"[ERROR] metadata: %s\n",err.c_str()); return 2; }
    UsHeap us; CilLoadUs(pe, md, us);
    std::vector<uint32_t> owner=methodOwners(md);
    uint32_t nm=md.rows(T_MethodDef);
    long shown=0, matched=0;
    for(uint32_t mi=1; mi<=nm; mi++){
        std::string mname=md.str(md.cell(T_MethodDef,mi,3));
        uint32_t ti=owner[mi];
        std::string tname = ti? md.typeName(T_TypeDef,ti) : "<global>";
        if(!type.empty() && !icontains(tname,type)) continue;
        if(!method.empty() && !icontains(mname,method)) continue;
        matched++;
        uint32_t rva=md.cell(T_MethodDef,mi,0);
        auto sig=md.methodSig(md.blob(md.cell(T_MethodDef,mi,4)));
        std::string proto=(sig.ok?sig.ret:"?")+" "+tname+"::"+mname+"(";
        for(size_t k=0;k<sig.params.size();k++){ if(k) proto+=", "; proto+=sig.params[k]; }
        proto+=")";
        if(list){ printf("%s  [rva 0x%X]\n", proto.c_str(), rva); continue; }
        if(shown>=limit) continue;
        printf("\n// %s   (MethodDef 0x06%06X, rva 0x%X)\n", proto.c_str(), mi, rva);
        fputs(CilDisasm(md,pe,us,rva,2).c_str(), stdout);
        shown++;
    }
    if(list) printf("// %ld method(s) matched\n", matched);
    else if(matched>shown) printf("\n// %ld of %ld matching methods shown (raise --limit)\n", shown, matched);
    else if(!matched) printf("// no methods matched (types: %u, methods: %u)\n", md.rows(T_TypeDef), nm);
    return 0;
}

} // namespace wa
