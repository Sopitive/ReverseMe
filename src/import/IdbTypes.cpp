// import/IdbTypes.cpp -- see IdbTypes.h. Ported from the idasdk typeinf serialization
// (and aerosoul94/tilutil), verified against ida-pro-mcp ground truth on a real IDA 9.1 i64.
#include "IdbTypes.h"
#include <cstring>
#include <memory>
#include <algorithm>
#include <utility>

namespace rmimport {
namespace {

inline uint64_t rd_le(const uint8_t* p, int n){ uint64_t v=0; for(int i=0;i<n;i++) v|=(uint64_t)p[i]<<(8*i); return v; }

enum {
  TYPE_BASE_MASK=0x0F, TYPE_FLAGS_MASK=0x30, TYPE_MODIF_MASK=0xC0, TYPE_FULL_MASK=0x3F,
  BT_UNK=0x00, BT_VOID=0x01, BT_INT8=0x02, BT_INT16=0x03, BT_INT32=0x04, BT_INT64=0x05,
  BT_INT128=0x06, BT_INT=0x07, BT_BOOL=0x08, BT_FLOAT=0x09, _BT_LAST_BASIC=BT_FLOAT,
  BT_PTR=0x0A, BT_ARRAY=0x0B, BT_FUNC=0x0C, BT_COMPLEX=0x0D, BT_BITFIELD=0x0E, BT_RESERVED=0x0F,
  BTMT_USIGNED=0x20, BTMT_CHAR=0x30, BTMT_DOUBLE=0x10, BTMT_LNGDBL=0x20, BTMT_SPECFLT=0x30,
  BTMT_CLOSURE=0x30, BTMT_NONBASED=0x10,
  BTF_VOID=BT_VOID, BTF_STRUCT=BT_COMPLEX|0x00, BTF_UNION=BT_COMPLEX|0x10,
  BTF_ENUM=BT_COMPLEX|0x20, BTF_TYPEDEF=BT_COMPLEX|0x30,
  CM_CC_MASK=0xF0, CM_CC_VOIDARG=0x20, CM_CC_CDECL=0x30, CM_CC_ELLIPSIS=0x40, CM_CC_STDCALL=0x50,
  CM_CC_PASCAL=0x60, CM_CC_FASTCALL=0x70, CM_CC_THISCALL=0x80, CM_CC_SPOILED=0xA0,
  CM_CC_SPECIALE=0xD0, CM_CC_SPECIALP=0xE0, CM_CC_SPECIAL=0xF0,
  TAH_BYTE=0xFE, FAH_BYTE=0xFF, TAH_HASATTRS=0x0010, RESERVED_BYTE=0xFF,
  TAENUM_64BIT=0x20, BTE_SIZE_MASK=0x07, BTE_BITFIELD=0x10, TAFLD_BASECLASS=0x20,
};
inline int base_t(int t){ return t&TYPE_BASE_MASK; }
inline int flags_t(int t){ return t&TYPE_FLAGS_MASK; }
inline int full_t(int t){ return t&TYPE_FULL_MASK; }
inline bool typeid_last(int t){ return base_t(t)<=_BT_LAST_BASIC; }
inline bool is_ptr(int t){ return base_t(t)==BT_PTR; }
inline bool is_func(int t){ return base_t(t)==BT_FUNC; }
inline bool is_array(int t){ return base_t(t)==BT_ARRAY; }
inline bool is_tdef(int t){ return full_t(t)==BTF_TYPEDEF; }
inline bool is_struni(int t){ int f=full_t(t); return f==BTF_STRUCT||f==BTF_UNION; }
inline bool is_union(int t){ return full_t(t)==BTF_UNION; }
inline bool is_enum(int t){ return full_t(t)==BTF_ENUM; }
inline bool is_bitfld(int t){ return base_t(t)==BT_BITFIELD; }
inline bool is_tah(int t){ return t==TAH_BYTE; }
inline bool is_sdacl(int t){ return (((t&~TYPE_FLAGS_MASK)^TYPE_MODIF_MASK)&0xFF)<=BT_VOID; }
inline bool is_closure(int t){ return flags_t(t)==BTMT_CLOSURE; }
inline int  get_cc(int cm){ return cm&CM_CC_MASK; }
inline bool cc_voidarg(int t){ return (t&CM_CC_MASK)==CM_CC_VOIDARG; }
inline bool cc_spoiled(int t){ return get_cc(t)==CM_CC_SPOILED; }
inline bool cc_special_pe(int t){ int c=t&CM_CC_MASK; return c==CM_CC_SPECIAL||c==CM_CC_SPECIALP||c==CM_CC_SPECIALE; }

// ---- type-string reader ----
struct TR {
    const uint8_t* b; size_t n, pos=0;
    TR(const uint8_t* p, size_t len, size_t o=0):b(p),n(len),pos(o){}
    bool hasNext() const { return pos<n; }
    uint8_t peek() const { return pos<n? b[pos]:0; }
    void seek(size_t k){ pos+=k; if(pos>n) pos=n; }
    uint8_t u8(){ uint8_t v=pos<n?b[pos]:0; pos++; return v; }
    int dt(){ int v=u8(); if(v&0x80) v=(v&0x7F)|(u8()<<7); return v-1; }
    uint64_t de(){ uint64_t val=0; int guard=0; while(guard++<10){ uint64_t hi=val<<6; uint8_t c=u8(); if(!(c&0x80)){ val=(c&0x3F)|hi; break; } uint64_t lo=2*hi; hi=c&0x7F; val=lo|hi; } return val; }
    void da(uint32_t& nelem, uint32_t& base){ uint32_t a=0,b2=0,dav=0; nelem=0; base=0;
        while(true){ uint8_t typ=peek(); if(!(typ&0x80)) break; seek(1); dav=(dav<<7)|(typ&0x7F); b2++;
            if(b2>=4){ uint8_t z=peek(); if(z) base=0x10*dav|(z&0xF); nelem=(u8()>>4)&7;
                while(true){ uint8_t y=peek(); if(!(y&0x80)) break; seek(1); nelem=(nelem<<7)|(y&0x7F); a++; if(a>=4) return; } } } }
    std::string pbytes(){ int len=dt(); if(len<0) len=0; std::string s((const char*)b+pos, (size_t)len<=n-pos?(size_t)len:n-pos); seek(len); return s; }
    uint32_t type_attr(){ uint8_t tah=u8(); int tmp=((tah&1)|((tah>>3)&6))+1; uint32_t val=0;
        if(is_tah(tah)||tmp==8){ if(tmp==8) val=tmp; int shift=0; int g=0; while(g++<10){ uint8_t nb=u8(); if(nb==0) break; val|=(uint32_t)(nb&0x7F)<<shift; if(!(nb&0x80)) break; shift+=7; } }
        if(val&TAH_HASATTRS){ int cnt=dt(); for(int i=0;i<cnt;i++){ int l=dt(); seek(l<0?0:l); seek(dt()); } }
        return val; }
    uint32_t tah_attr(){ if(hasNext()&&is_tah(peek())) return type_attr(); return 0; }
    uint32_t sdacl_attr(){ if(hasNext()&&is_sdacl(peek())) return type_attr(); return 0; }
    // --- IDA struct member-"extra" readers (ported from ida.dll 9.3; see docs/ida-til-format.md) ---
    // sub_10025F730: a "typed value" reader. Consumes 1-2 code bytes then a per-bit byte mask.
    bool read_tv(uint64_t& out){ out=0;
        if(pos>=n) return false;
        int v3=(int8_t)b[pos];
        if(v3==0) return false;                                  // first byte 0 -> not consumed, no value
        size_t p=pos+1;
        if(v3<0){ uint8_t b2=p<n?b[p]:0;
            if(b2!=0){ ++p; int v6=v3&0x7F; v3=(int)(((unsigned)b2<<7)|(unsigned)v6); }
            else { pos=p; return false; } }
        pos=p;
        if(v3==0) return false;
        if(v3==0x201){ out=0xFFFFFFFFu; return true; }
        if(v3==0x401){ out=~0ull; return true; }
        uint64_t v5=0; unsigned v7=0; int v8=0;
        while(true){
            if(((unsigned)(v3-1)>>(v7&63))&1u){
                if(pos>=n) return false;
                uint8_t v9=b[pos]; if(v9==0) return false;       // stops at the 0, leaves it
                ++pos; v5|=(uint64_t)v9<<(v8&63); }
            ++v7; v8+=8;
            if(v8>=0x40){ out=((v3-1)&0x100)?~v5:v5; return true; } } }
    // sub_10025F6E0: a de()-style LEB (6-bit groups, high-bit continuation).
    bool read_de(uint64_t& out){ out=0; uint64_t v1=0;
        while(true){ if(pos>=n) return false; uint8_t v3=b[pos];
            if(v3==0) return false; ++pos;
            uint64_t v4=(uint64_t)((uint32_t)v1<<6); v1=((uint64_t)(v3&0x7F))|(v4+v4);
            if(!(v3&0x80)){ out=((uint64_t)(v3&0x3F))|v4; return true; } } }
};

struct TI; using TIp=std::shared_ptr<TI>;
struct Arg { TIp type; std::string name; };
struct Mem { TIp type; std::string name; bool base=false; };
struct TI {
    uint8_t t=BT_UNK;
    TIp obj; uint32_t nelems=0; int ptrBytes=0;   // ptrBytes: 4 if TAPTR_PTR32, 8 if PTR64, 0 = natural word size
    uint8_t cc=0; std::vector<Arg> args; bool voidarg=false;
    std::string name; bool isOrd=false; uint32_t ord=0;
    int bf_bytes=0; bool bf_uns=false; int bf_bits=0;
    bool isUnion=false; std::vector<Mem> members; int declAlign=0;   // struct's declared alignment (0 = natural)
    std::vector<std::pair<std::string,uint64_t>> evals; int enumBytes=4; bool enumBitmask=false;
};

TIp decode(TR& ts, const std::vector<std::string>* fields);
static bool memberExtra(TR& ts);   // sub_100185CC0: one member's "extra" block (struct TAH flag 0x200)
static TIp ref(TR& parent, const std::vector<std::string>* fields){
    TR sub(parent.b, parent.n, parent.pos); TIp r=decode(sub, fields); parent.pos=sub.pos; return r;
}

TIp decode(TR& ts, const std::vector<std::string>* fields){
    auto ti=std::make_shared<TI>(); uint8_t typ=ts.peek(); ti->t=typ;
    if(typeid_last(typ)||base_t(typ)==BT_RESERVED){ ts.seek(1); return ti; }
    if(is_ptr(typ)){
        ts.u8(); if(is_closure(typ)){ if(ts.u8()==RESERVED_BYTE) ref(ts,fields); else ts.u8(); }
        uint32_t pf=ts.tah_attr(); if((pf&0x60)==0x20) ti->ptrBytes=4; else if((pf&0x60)==0x40) ti->ptrBytes=8;  // TAPTR_PTR32/PTR64
        ti->obj=ref(ts,fields);
    } else if(is_func(typ)){
        ts.u8(); uint8_t cm=ts.peek();
        if(cc_spoiled(cm)){ while(cc_spoiled(cm)){ ts.seek(1); int nsp=cm&~CM_CC_MASK;
            if(nsp==15) ts.u8(); else for(int k=0;k<nsp;k++){ uint8_t bb=ts.u8(); if(bb&0x80) ts.u8(); } cm=ts.peek(); } }
        ti->cc=ts.u8(); ts.tah_attr(); ti->obj=ref(ts,fields);
        if(cc_voidarg(ti->cc)){ ti->voidarg=true; return ti; }
        if(cc_special_pe(ti->cc)) return ti;   // user-cc arglocs not rendered
        int nn=ts.dt();
        for(int i=0;i<nn && i<4096;i++){ Arg a;
            if(ts.hasNext()&&ts.peek()==FAH_BYTE){ ts.seek(1); ts.de(); }
            if(fields&&i<(int)fields->size()) a.name=(*fields)[i];
            a.type=ref(ts,fields); ti->args.push_back(std::move(a)); }
    } else if(is_array(typ)){
        ts.u8(); if(flags_t(typ)&BTMT_NONBASED){ ti->nelems=ts.dt(); } else { uint32_t ne=0,ba=0; ts.da(ne,ba); ti->nelems=ne; }
        ts.tah_attr(); ti->obj=ref(ts,fields);
    } else if(is_tdef(typ)){
        ts.u8(); std::string buf=ts.pbytes();
        if(!buf.empty()&&buf[0]=='#'){ ti->isOrd=true; TR o((const uint8_t*)buf.data()+1,buf.size()-1); ti->ord=(uint32_t)o.de(); }
        else ti->name=buf;
    } else if(is_struni(typ)){
        ts.u8(); ti->isUnion=is_union(typ); int nn=ts.dt();
        if(nn==0){ std::string nm=ts.pbytes();       // nn==0: this UDT is really a reference (typedef) to another type
            if(!nm.empty()&&nm[0]=='#'){ ti->isOrd=true; TR o((const uint8_t*)nm.data()+1,nm.size()-1); ti->ord=(uint32_t)o.de(); }
            else ti->name= nm.size()&&nm[0]=='='? nm.substr(1):nm;
            ts.sdacl_attr(); }
        else { if(nn!=0x7FFE && (nn&7)!=0) ti->declAlign=1<<((nn&7)-1);   // low 3 bits = declared alignment (#pragma pack / align)
            if(nn==0x7FFE) nn=(int)ts.de(); int mc=nn>>3; uint32_t sflags=ts.sdacl_attr(); int fi=0;
            for(int i=0;i<mc && i<8192;i++){ Mem m; m.type=ref(ts,nullptr); ts.sdacl_attr();
                // IDA serializes a per-member "extra" block when the struct TAH carries flag 0x200
                // (shifted/RVA members etc.); flag 0x400 instead carries an explicit member offset.
                if(sflags&0x200){ if(!memberExtra(ts)) break; }
                else if(sflags&0x400){ uint64_t dummy; if(!ts.read_tv(dummy)) break; }   // explicit member offset
                if(fields&&fi<(int)fields->size()) m.name=(*fields)[fi]; fi++; ti->members.push_back(std::move(m)); } }
    } else if(is_enum(typ)){
        ts.u8(); int nn=ts.dt();
        if(nn==0){ std::string nm=ts.pbytes(); ti->name= nm.size()&&nm[0]=='='? nm.substr(1):nm; ts.sdacl_attr(); }
        else { if(nn==0x7FFE) nn=(int)ts.de();
            // taenum bits via tah
            uint8_t save=ts.peek(); uint32_t taenum=0; if(is_tah(save)){ size_t p0=ts.pos; ts.type_attr(); taenum=(ts.pos>p0)?0:0; }
            uint8_t bte=ts.u8(); ti->enumBitmask=(bte&BTE_BITFIELD)!=0; int em=bte&BTE_SIZE_MASK; ti->enumBytes= em?(1<<(em-1)):4;
            uint64_t cur=0; (void)taenum;
            for(int i=0;i<nn && i<65536;i++){ uint64_t lo=ts.de(); if(ti->enumBitmask) ts.dt(); cur+=lo;
                std::string nm; if(fields&&i<(int)fields->size()) nm=(*fields)[i]; ti->evals.push_back({nm,cur}); } }
    } else if(is_bitfld(typ)){
        ts.u8(); ti->bf_bytes=1<<(flags_t(typ)>>4); int d=ts.dt(); ti->bf_bits=d>>1; ti->bf_uns=d&1; ts.tah_attr();
    } else ts.seek(1);
    return ti;
}

// sub_100185CC0 — consume one struct member's "extra" block. Returns false on a byte we can't
// account for (an undecodable code or a short read); the caller then stops, and the whole-type
// under-consumption gate (DecodeStruct) defers the struct rather than landing a desynced layout.
static bool memberExtra(TR& ts){
    uint64_t code;
    if(!ts.read_tv(code)) return false;          // in a 0x200 struct every member carries a code
    uint64_t tmp;
    switch(code & 0xF){
        case 0: case 1: case 2: case 3: case 4: case 5: case 6: case 7: break;
        case 8: case 0xB:                         // nested complex-type ref for bitfield/complex members
            if(ts.hasNext() && base_t(ts.peek())==BT_COMPLEX) ref(ts,nullptr);
            if((code&0xF)==0xB){ if(!ts.read_tv(tmp)) return false; }
            break;
        case 9:                                   // shifted pointer: delta + parent type ref(s)
            if(!ts.read_de(tmp)) return false;
            if(!ts.read_tv(tmp)) return false;
            if(!ts.read_tv(tmp)) return false;
            break;
        case 0xA: case 0xC:
            if(!ts.read_de(tmp)) return false;
            break;
        default: return false;                    // IDA __debugbreak(interr 0xB6F): not a member extra
    }
    if(code & 0x1000){ if(!ts.read_de(tmp)||!ts.read_de(tmp)||!ts.read_de(tmp)) return false; }
    return true;
}

const std::map<uint64_t,std::string>* g_ord=nullptr;

std::string ccName(int cm){ switch(get_cc(cm)){
    case CM_CC_CDECL: case CM_CC_ELLIPSIS: return "__cdecl"; case CM_CC_STDCALL: return "__stdcall";
    case CM_CC_PASCAL: return "__pascal"; case CM_CC_FASTCALL: return "__fastcall"; case CM_CC_THISCALL: return "__thiscall";
    default: return ""; } }

std::string nameOf(const TI& ti);
std::string baseName(const TI& ti){
    int base=base_t(ti.t), fl=flags_t(ti.t);
    if(base==BT_VOID||base==BT_UNK) return "void";
    if(base==BT_BOOL) return "bool";
    if(base>=BT_INT8 && base<=BT_INT){ std::string s; if(fl==BTMT_USIGNED) s="unsigned "; else if(fl==BTMT_CHAR) return base==BT_INT8?"char":"int";
        switch(base){ case BT_INT8:s+="__int8";break; case BT_INT16:s+="__int16";break; case BT_INT32:s+="int";break;
            case BT_INT64:s+="__int64";break; case BT_INT128:s+="__int128";break; default:s+="int"; } return s; }
    if(base==BT_FLOAT){ if(fl==BTMT_DOUBLE) return "double"; if(fl==BTMT_LNGDBL) return "long double"; if(fl==BTMT_SPECFLT) return "__tbyte"; return "float"; }
    return "";
}
std::string nameOf(const TI& ti){
    uint8_t t=ti.t;
    if(typeid_last(t)) return baseName(ti);
    if(is_func(t)){ std::string s=(ti.obj?nameOf(*ti.obj):"void"); std::string cc=ccName(ti.cc);
        s+=" ("+cc+(cc.empty()?"":" ")+")("; for(size_t i=0;i<ti.args.size();i++){ if(i) s+=", "; s+=nameOf(*ti.args[i].type); if(!ti.args[i].name.empty()) s+=" "+ti.args[i].name; } s+=")"; return s; }
    if(is_ptr(t)) return (ti.obj?nameOf(*ti.obj):"void")+" *";
    if(is_array(t)){ std::string e=ti.obj?nameOf(*ti.obj):"void"; return ti.nelems? e+"["+std::to_string(ti.nelems)+"]" : e+"[]"; }
    if(is_tdef(t)){ if(ti.isOrd){ if(g_ord){ auto it=g_ord->find(ti.ord); if(it!=g_ord->end()) return it->second; } return "#"+std::to_string(ti.ord); } return ti.name; }
    if(is_struni(t)||is_enum(t)){ if(ti.isOrd){ if(g_ord){ auto it=g_ord->find(ti.ord); if(it!=g_ord->end()) return it->second; } return "#"+std::to_string(ti.ord); } return ti.name; }
    if(is_bitfld(t)) return (ti.bf_uns?"unsigned ":"")+std::string("__int")+std::to_string(ti.bf_bytes*8);
    return ti.name.empty()?"void":ti.name;
}

// ---- TIL bucket parsing ----
std::string zbytes(const uint8_t* p, size_t n, size_t& pos){ size_t s=pos; while(pos<n && p[pos]!=0) pos++; std::string r((const char*)p+s,pos-s); if(pos<n) pos++; return r; }
void parseBucket(const uint8_t* p, size_t n, size_t& pos, uint32_t tilFlags, uint32_t format, std::vector<TilTypes::Def>& out){
    if(pos+8>n) return;
    uint32_t ndefs=(uint32_t)rd_le(p+pos,4); pos+=4;
    uint32_t size =(uint32_t)rd_le(p+pos,4); pos+=4;
    const uint8_t* buf=p+pos; size_t blen=size;
    if(tilFlags&0x0001){ /* TIL_ZIP: not handled */ return; }
    if(pos+size>n){ blen=n-pos; } pos+=size;
    size_t bp=0;
    for(uint32_t i=0;i<ndefs && bp<blen;i++){ TilTypes::Def d; if(bp+4>blen) break;
        uint32_t fl=(uint32_t)rd_le(buf+bp,4); bp+=4; if(format<0x12) fl&=0x7FFFFFFF; bool o64=(fl>>31)!=0;
        d.name=zbytes(buf,blen,bp);
        if(o64){ if(bp+8>blen) break; d.ordinal=rd_le(buf+bp,8); bp+=8; } else { if(bp+4>blen) break; d.ordinal=(uint32_t)rd_le(buf+bp,4); bp+=4; }
        d.typeInfo=zbytes(buf,blen,bp); zbytes(buf,blen,bp); d.fields=zbytes(buf,blen,bp); zbytes(buf,blen,bp);
        if(bp<blen) bp++; out.push_back(std::move(d)); }
}

} // namespace

std::vector<std::string> SplitFieldNames(const std::string& buf){
    std::vector<std::string> f; size_t pos=0;
    while(pos<buf.size()){ uint8_t len=(uint8_t)buf[pos]; if(len==0){ pos++; continue; }
        size_t take=(len>=1)?(size_t)(len-1):0; if(pos+1+take>buf.size()) take=buf.size()-pos-1;
        f.push_back(buf.substr(pos+1, take)); pos+=len; }
    return f;
}

bool TilTypes::parse(const uint8_t* p, size_t n){
    if(n<16||memcmp(p,"IDATIL",6)!=0) return false;
    size_t pos=6; format=(uint32_t)rd_le(p+pos,4); pos+=4; flags=(uint32_t)rd_le(p+pos,4); pos+=4;
    uint8_t tl=p[pos++]; title=std::string((const char*)p+pos, tl<=n-pos?tl:0); pos+=tl;
    uint8_t bl=p[pos++]; base=std::string((const char*)p+pos, bl<=n-pos?bl:0); pos+=bl;
    pos+=6;                                    // id,cm,size_i,size_b,size_e,def_align
    if(flags&0x0004) pos+=3;                   // TIL_ESI
    if(flags&0x0100) pos+=1;                   // TIL_SLD
    std::vector<Def> syms; parseBucket(p,n,pos,flags,format,syms);
    if(flags&0x0010) pos+=4;                   // TIL_ORD
    parseBucket(p,n,pos,flags,format,defs);
    for(auto& d:defs) if(d.ordinal) ord2name[d.ordinal]=d.name;
    return true;
}

std::string RenderType(const uint8_t* bytes, size_t n, const std::vector<std::string>& fields,
                       int wordsize, const std::map<uint64_t,std::string>& ord2name, DecodedFunc* fn){
    (void)wordsize;
    g_ord=&ord2name;
    TR ts(bytes,n); TIp ti=decode(ts,&fields);
    if(fn && is_func(ti->t)){
        fn->isFunc=true; fn->voidArg=ti->voidarg; fn->ret=ti->obj?nameOf(*ti->obj):"void"; fn->cc=ccName(ti->cc);
        for(auto& a:ti->args) fn->params.push_back({nameOf(*a.type), a.name});
    }
    std::string s=nameOf(*ti); g_ord=nullptr; return s;
}

bool IsEnumDef(const std::string& ti){ return !ti.empty() && is_enum((uint8_t)ti[0]); }
bool IsTypedefDef(const std::string& ti){ return !ti.empty() && is_tdef((uint8_t)ti[0]); }
bool IsUdtDef(const std::string& ti){ return !ti.empty() && is_struni((uint8_t)ti[0]); }

DecodedTypedef DecodeTypedef(const TilTypes::Def& d, int wordsize, const std::map<uint64_t,std::string>& ord2name){
    DecodedTypedef r; r.name=d.name; if(!IsTypedefDef(d.typeInfo)) return r;
    r.target=RenderType((const uint8_t*)d.typeInfo.data(), d.typeInfo.size(), {}, wordsize, ord2name, nullptr);
    r.ok = !r.target.empty() && r.target!=r.name; return r;
}
DecodedEnum DecodeEnum(const TilTypes::Def& d, int wordsize){
    DecodedEnum r; r.name=d.name; if(!IsEnumDef(d.typeInfo)) return r;
    std::vector<std::string> flds=SplitFieldNames(d.fields);
    std::map<uint64_t,std::string> none;
    g_ord=&none; TR ts((const uint8_t*)d.typeInfo.data(), d.typeInfo.size()); TIp ti=decode(ts,&flds); g_ord=nullptr;
    (void)wordsize; r.bytes=ti->enumBytes; r.bitmask=ti->enumBitmask;
    for(auto& ev:ti->evals) r.values.push_back(ev);
    r.ok = !ti->enumBitmask && !r.values.empty();   // bitmask enums deliberately not emitted (value edge case)
    return r;
}

// ---- struct / union member layout ----
// IDA serializes a struct as member types only (no offsets); the offsets are whatever the compiler
// would lay out. We recompute them with natural (compiler-default) alignment, resolving each member
// type's size through the TIL. Validated byte-for-byte against ida-pro-mcp ground truth.
static int64_t alignUp(int64_t off, int64_t a){ if(a<1) a=1; return (off + a - 1) / a * a; }
static std::pair<int64_t,int64_t> typeMetrics(const TI& ti, TypeDB& db);

static std::pair<int64_t,int64_t> computeLayout(const TI& ti, TypeDB& db, std::vector<DecMember>* out){
    bool uni = ti.isUnion;
    int64_t cap = ti.declAlign > 0 ? ti.declAlign : 0;        // #pragma pack caps each member's alignment
    int64_t off = 0, structAlign = 1, unionMax = 0;
    int64_t bfUnitOff = -1, bfUnitSz = 0, bfBits = 0;      // open bitfield storage unit
    for(const Mem& mm : ti.members){
        if(!mm.type) return {-1,-1};
        const TI& mt = *mm.type;
        auto met = typeMetrics(mt, db);
        if(met.first < 0) return {-1,-1};                 // unresolvable member -> unreliable layout, skip the type
        int64_t msz = met.first, mal = met.second < 1 ? 1 : met.second;
        if(cap > 0 && mal > cap) mal = cap;               // pack(n): member alignment can't exceed n
        if(is_bitfld(mt.t)){                              // MSVC-style bitfield packing into a unit
            int64_t usz = mt.bf_bytes ? mt.bf_bytes : 4; int bits = mt.bf_bits;
            if(bfUnitOff < 0 || bfUnitSz != usz || (bits > 0 && bfBits + bits > usz * 8)){
                if(uni){ bfUnitOff = 0; unionMax = std::max(unionMax, usz); }
                else { off = alignUp(off, usz); bfUnitOff = off; off += usz; }
                bfUnitSz = usz; bfBits = 0; structAlign = std::max(structAlign, usz);
            }
            bfBits += bits > 0 ? bits : 0;
            if(out) out->push_back({mm.name, mt.bf_uns ? "unsigned int" : "int", bfUnitOff, usz, true, bits});
            continue;
        }
        bfUnitOff = -1; bfUnitSz = 0; bfBits = 0;         // a non-bitfield closes any open unit
        int64_t moff;
        if(uni){ moff = 0; unionMax = std::max(unionMax, msz); }
        else { off = alignUp(off, mal); moff = off; off += msz; }
        structAlign = std::max(structAlign, mal);
        if(out){
            g_ord = db.ord2name; std::string sp = nameOf(mt);
            if(sp.empty()) return {-1,-1};
            out->push_back({mm.name, sp, moff, msz, false, 0});
        }
    }
    int64_t total = alignUp(uni ? unionMax : off, structAlign);
    return {total, structAlign};
}

static std::pair<int64_t,int64_t> metricsOfDef(const std::string& name, TypeDB& db){
    auto m = db.memo.find(name); if(m != db.memo.end()) return m->second;
    if(db.inProg.count(name)) return {-1,-1};             // cycle guard (value types don't recurse)
    auto d = db.byName.find(name); if(d == db.byName.end()) return {-1,-1};
    db.inProg.insert(name);
    std::vector<std::string> flds = SplitFieldNames(d->second->fields);
    g_ord = db.ord2name;
    TR ts((const uint8_t*)d->second->typeInfo.data(), d->second->typeInfo.size());
    TIp ti = decode(ts, &flds);
    auto r = typeMetrics(*ti, db);
    db.inProg.erase(name); db.memo[name] = r; return r;
}

static std::pair<int64_t,int64_t> typeMetrics(const TI& ti, TypeDB& db){
    uint8_t t = ti.t;
    if(typeid_last(t)){
        switch(base_t(t)){
            case BT_VOID:   return {1,1};
            case BT_INT8:   return {1,1};
            case BT_INT16:  return {2,2};
            case BT_INT32:  return {4,4};
            case BT_INT64:  return {8,8};
            case BT_INT128: return {16,16};
            case BT_INT:    return {4,4};
            case BT_BOOL:   return {1,1};
            case BT_FLOAT:  { int f=flags_t(t); if(f==BTMT_DOUBLE||f==BTMT_LNGDBL) return {8,8}; if(f==BTMT_SPECFLT) return {10,2}; return {4,4}; }
        }
        return {-1,-1};
    }
    if(is_ptr(t)){ int pb = ti.ptrBytes ? ti.ptrBytes : db.wordsize; return {pb,pb}; }
    if(is_func(t)) return {db.wordsize, db.wordsize};
    if(is_array(t)){ if(!ti.obj) return {-1,-1}; auto e=typeMetrics(*ti.obj, db); if(e.first<0) return {-1,-1};
        int64_t n=(int64_t)ti.nelems; return {e.first * (n>0?n:0), e.second}; }
    if(is_bitfld(t)) return {ti.bf_bytes?ti.bf_bytes:4, ti.bf_bytes?ti.bf_bytes:4};
    if(is_enum(t))   return {ti.enumBytes?ti.enumBytes:4, ti.enumBytes?ti.enumBytes:4};
    if(is_tdef(t)){
        std::string nm;
        if(ti.isOrd){ if(db.ord2name){ auto it=db.ord2name->find(ti.ord); if(it!=db.ord2name->end()) nm=it->second; } }
        else nm = ti.name;
        if(nm.empty()) return {-1,-1};
        return metricsOfDef(nm, db);
    }
    if(is_struni(t)){
        if(ti.members.empty() && (ti.isOrd || !ti.name.empty())){   // UDT that is a typedef to another type
            std::string nm;
            if(ti.isOrd){ if(db.ord2name){ auto it=db.ord2name->find(ti.ord); if(it!=db.ord2name->end()) nm=it->second; } }
            else nm = ti.name;
            if(nm.empty()) return {-1,-1};
            return metricsOfDef(nm, db);
        }
        return computeLayout(ti, db, nullptr);
    }
    return {-1,-1};
}

TypeDB BuildTypeDB(const TilTypes& til, int wordsize){
    TypeDB db; db.ord2name = &til.ord2name; db.wordsize = wordsize;
    for(const auto& d : til.defs) if(!d.name.empty()) db.byName.emplace(d.name, &d);
    return db;
}

DecodedStruct DecodeStruct(const TilTypes::Def& d, TypeDB& db){
    DecodedStruct r; r.name = d.name;
    if(const char* want=getenv("RM_IDB_DUMP"); want && r.name==want){
        fprintf(stderr, "[idb-dump] %s  typeInfo(%zu):", r.name.c_str(), d.typeInfo.size());
        for(size_t q=0;q<d.typeInfo.size();++q) fprintf(stderr," %02X",(unsigned char)d.typeInfo[q]);
        fprintf(stderr, "\n  fields: %s\n", d.fields.c_str());
    }
    if(!IsUdtDef(d.typeInfo)) return r;
    std::vector<std::string> flds = SplitFieldNames(d.fields);
    g_ord = db.ord2name;
    TR ts((const uint8_t*)d.typeInfo.data(), d.typeInfo.size());
    TIp ti = decode(ts, &flds);
    g_ord = nullptr;
    if(!is_struni(ti->t)) return r;
    r.isUnion = ti->isUnion;
    if(ti->members.empty() && (ti->isOrd || !ti->name.empty())){   // a typedef-to-type, not a real UDT body
        if(ti->isOrd){ if(db.ord2name){ auto it=db.ord2name->find(ti->ord); if(it!=db.ord2name->end()) r.alias=it->second; } }
        else r.alias = ti->name;
        return r;
    }
    if(ts.pos != d.typeInfo.size()){                      // decode left bytes unconsumed -> an attribute we
                                                          // don't model (e.g. image-base pointers, some bitfields)
        if(getenv("RM_IDB_DEBUG")){ fprintf(stderr, "[idb-skip underconsume %zu/%zu] %s  rest:", ts.pos, d.typeInfo.size(), r.name.c_str());
            for(size_t q=ts.pos; q<d.typeInfo.size() && q<ts.pos+12; ++q) fprintf(stderr, " %02X", (unsigned char)d.typeInfo[q]); fprintf(stderr, "\n"); }
        return r;
    }
    auto sz = computeLayout(*ti, db, &r.members);
    if(sz.first < 0){                                     // unresolved size -> caller falls back
        if(getenv("RM_IDB_DEBUG")) fprintf(stderr, "[idb-skip layout] %s\n", r.name.c_str());
        r.members.clear(); return r;
    }
    r.size = sz.first; r.ok = true;
    if(const char* want=getenv("RM_IDB_DUMP"); want && r.name==want){
        fprintf(stderr, "[idb-dump] %s  computed size=%lld align=%lld, %zu members:\n", r.name.c_str(),
                (long long)sz.first, (long long)sz.second, r.members.size());
        for(auto& m : r.members) fprintf(stderr, "    +%lld  %s %s (sz %lld)\n", (long long)m.off, m.type.c_str(), m.name.c_str(), (long long)m.size);
    }
    return r;
}

} // namespace rmimport
