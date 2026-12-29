// import/IdbNative.cpp -- native reader for IDA .idb/.i64 (see IdbNative.h).
//
// Layered exactly like IDA's on-disk format:
//   1. container  -- the v910 file header: section table {offset, length<<8|compression}.
//   2. ID0        -- a "B-tree v2" key/value store (8KiB pages, prefix-compressed keys).
//   3. netnodes   -- keys are '.' + nodeid[BE] + tag + index[BE]; values little-endian.
//   4. packed ints-- IDA's big-endian varint family (unpack_dd/dw/dq) for func_t etc.
// From those we fill the neutral rm-import Doc: image base, input sha256/md5, named addresses,
// function boundaries, and line comments. Verified byte-for-byte against a real IDA 9.1 i64.
//
#include "Doc.h"
#include "IdbNative.h"
#include "IdbTypes.h"

#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <vector>
#include <unordered_map>
#include <unordered_set>

#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

namespace rmimport {
namespace {

inline uint64_t rd_le(const uint8_t* p, int n){ uint64_t v=0; for(int i=0;i<n;i++) v|=(uint64_t)p[i]<<(8*i); return v; }
inline uint64_t rd_be(const uint8_t* p, int n){ uint64_t v=0; for(int i=0;i<n;i++) v=(v<<8)|p[i]; return v; }

struct Section { uint64_t off=0, len=0; uint8_t comp=0; bool ok=false; };

// ---- the database file + v910 container ----
struct IdbFile {
    int fd=-1; const uint8_t* base=nullptr; size_t size=0; int wordsize=8;
    Section id0, id1, nam, til;

    bool open(const std::string& path, std::string& err){
        fd=::open(path.c_str(), O_RDONLY);
        if(fd<0){ err="cannot open "+path; return false; }
        struct stat st; if(fstat(fd,&st)){ err="fstat failed"; return false; }
        size=(size_t)st.st_size;
        base=(const uint8_t*)mmap(nullptr,size,PROT_READ,MAP_PRIVATE,fd,0);
        if(base==MAP_FAILED){ base=nullptr; err="mmap failed"; return false; }
        return parseHeader(err);
    }
    ~IdbFile(){ if(base) munmap((void*)base,size); if(fd>=0) ::close(fd); }

    bool parseHeader(std::string& err){
        if(size<0x60){ err="file too small to be an IDB"; return false; }
        if(!memcmp(base,"IDA0",4)||!memcmp(base,"IDA1",4)) wordsize=4;
        else if(!memcmp(base,"IDA2",4)) wordsize=8;
        else { err="not an IDA database (bad signature)"; return false; }
        if((uint32_t)rd_le(base+0x1A,4)!=0xAABBCCDDu){ err="not an IDA database (bad sig2)"; return false; }
        uint16_t ver=(uint16_t)rd_le(base+0x1E,2);
        if(ver<0x100){ err="this IDB is an older (IDA <=8.x) container the native reader does not yet "
                           "support (version "+std::to_string(ver)+"); use idalib (`import --from ida --idalib`)"; return false; }
        // v910: offset2@0x0E = first section data offset; offset3@0x20/4@0x28/5@0x30/6@0x4C encode
        // (length<<8 | compression) for the contiguous sections; a zero field => final section to EOF.
        uint64_t cur = rd_le(base+0x0E,8);
        const int fo[4]={0x20,0x28,0x30,0x4C};
        Section* secs[4]={&id0,&id1,&nam,&til};
        for(int i=0;i<4;i++){
            uint64_t field=rd_le(base+fo[i],8);
            if(field==0){ if(cur<size){ secs[i]->off=cur; secs[i]->len=size-cur; secs[i]->comp=0; secs[i]->ok=true; } break; }
            secs[i]->off=cur; secs[i]->len=field>>8; secs[i]->comp=(uint8_t)(field&0xFF); secs[i]->ok=true;
            cur+=secs[i]->len;
            if(cur>size){ err="section "+std::to_string(i)+" runs past end of file (corrupt header)"; return false; }
        }
        if(!id0.ok){ err="no ID0 section"; return false; }
        return true;
    }
};

// ---- ID1: the per-byte flags ----
// "VA*\0", u32 version 3, u32 segment count, ..., then (start, end) address pairs from +20; the flags of every
// segment follow from 0x2000, one u32 per byte, segment after segment. Checked against reach_tag_test.exe.i64
// (IDA 9.3): function starts carry FF_FUNC|FF_CODE, and the name bits split as the SDK's has_user_name /
// has_auto_name do (idalib's export skipped 86601 non-user data names, these flags mark 86563). Anything that does
// not fit that shape (another version, a compressed ID1, sizes that do not add up) -> no flags (Valid() false).
struct ID1 {
    const uint8_t* buf=nullptr; size_t size=0;
    struct Seg { uint64_t start, end, off; };
    std::vector<Seg> segs;
    bool Valid() const { return !segs.empty(); }
    void init(const IdbFile& f){
        const Section& s=f.id1;
        if(!s.ok || s.comp!=0 || s.len<0x2000 || memcmp(f.base+s.off,"VA*\0",4)!=0) return;
        const uint8_t* b=f.base+s.off; int ws=f.wordsize;
        if(rd_le(b+4,4)!=3) return;
        uint32_t n=(uint32_t)rd_le(b+8,4);
        if(!n || 20+(size_t)n*2*ws>0x2000) return;
        uint64_t off=0x2000; std::vector<Seg> v;
        for(uint32_t i=0;i<n;i++){
            uint64_t a=rd_le(b+20+(size_t)i*2*ws,ws), e=rd_le(b+20+(size_t)i*2*ws+ws,ws);
            if(e<=a) return;
            v.push_back({a,e,off}); off+=4*(e-a);
            if(off>s.len) return;
        }
        buf=b; size=s.len; segs=std::move(v);
    }
    bool flags(uint64_t ea, uint32_t& fl) const {
        for(auto& g:segs) if(ea>=g.start && ea<g.end){ fl=(uint32_t)rd_le(buf+g.off+4*(ea-g.start),4); return true; }
        return false;
    }
};

// ---- B-tree v2 over ID0 ----
struct ID0 {
    const uint8_t* buf=nullptr; size_t size=0; int ws=8;
    uint16_t page_size=0; uint32_t root_page=0, record_count=0;

    bool init(const IdbFile& f, std::string& err){
        const Section& s=f.id0;
        if(s.comp!=0){ err="ID0 section is compressed (method "+std::to_string(s.comp)+
                           "); compressed databases are not yet supported by the native reader"; return false; }
        buf=f.base+s.off; size=s.len; ws=f.wordsize;
        if(size<0x20){ err="ID0 too small"; return false; }
        page_size=(uint16_t)rd_le(buf+0x4,2);
        root_page=(uint32_t)rd_le(buf+0x6,4);
        record_count=(uint32_t)rd_le(buf+0xA,4);
        if(memcmp(buf+0x13,"B-tree v",8)!=0){ err="unexpected ID0 signature (not a B-tree v2 index)"; return false; }
        if(!page_size){ err="ID0 page size is zero"; return false; }
        return true;
    }
    const uint8_t* page(uint32_t n) const { return buf+(size_t)page_size*n; }

    struct Entry { uint32_t page=0; std::string key, val; };

    // parse one page's entries in stored order; returns the preceding-page pointer (0 => leaf).
    uint32_t pageEntries(uint32_t pn, std::vector<Entry>& out) const {
        const uint8_t* pg=page(pn);
        uint32_t pp=(uint32_t)rd_le(pg,4);
        uint16_t cnt=(uint16_t)rd_le(pg+4,2);
        bool leaf=(pp==0);
        std::string pk;
        for(uint16_t i=0;i<cnt;i++){
            const uint8_t* ptr=pg+6+(size_t)i*6;
            Entry e;
            if(leaf){
                uint16_t common=(uint16_t)rd_le(ptr,2);
                uint16_t eoff=(uint16_t)rd_le(ptr+4,2);
                const uint8_t* ep=pg+eoff;
                uint16_t klen=(uint16_t)rd_le(ep,2);
                const uint8_t* kp=ep+2;
                uint16_t vlen=(uint16_t)rd_le(kp+klen,2);
                const uint8_t* vp=kp+klen+2;
                std::string key=pk.substr(0, common>pk.size()?pk.size():common)+std::string((const char*)kp,klen);
                e.val.assign((const char*)vp,vlen);
                e.key=key; pk=key;
            } else {
                e.page=(uint32_t)rd_le(ptr,4);
                uint16_t eoff=(uint16_t)rd_le(ptr+4,2);
                const uint8_t* ep=pg+eoff;
                uint16_t klen=(uint16_t)rd_le(ep,2);
                const uint8_t* kp=ep+2;
                uint16_t vlen=(uint16_t)rd_le(kp+klen,2);
                const uint8_t* vp=kp+klen+2;
                e.key.assign((const char*)kp,klen);
                e.val.assign((const char*)vp,vlen);
            }
            out.push_back(std::move(e));
        }
        return pp;
    }

    void walk(const std::function<void(const std::string&,const std::string&)>& cb) const {
        if(root_page) walkPage(root_page, cb);
    }
    void walkPage(uint32_t pn, const std::function<void(const std::string&,const std::string&)>& cb) const {
        std::vector<Entry> ents;
        uint32_t pp=pageEntries(pn, ents);
        if(pp==0){ for(auto&e:ents) cb(e.key,e.val); return; }
        walkPage(pp, cb);
        for(auto&e:ents){ cb(e.key,e.val); if(e.page) walkPage(e.page, cb); }
    }

    bool find(const std::string& key, std::string& val) const {
        uint32_t pn=root_page;
        for(int g=0; g<64 && pn; g++){
            std::vector<Entry> ents;
            uint32_t pp=pageEntries(pn, ents);
            if(pp==0){ for(auto&e:ents) if(e.key==key){ val=e.val; return true; } return false; }
            size_t i=0; bool between=false;
            for(; i<ents.size(); i++){
                if(key==ents[i].key){ val=ents[i].val; return true; }
                if(key<ents[i].key){ between=true; break; }
            }
            if(i==0) pn=pp;
            else if(between) pn=ents[i-1].page;
            else pn=ents.back().page;
        }
        return false;
    }
};

// ---- IDA packed-int decoders (big-endian varints) ----
struct Unp {
    const uint8_t* b; size_t n, o=0;
    Unp(const uint8_t* p, size_t len):b(p),n(len){}
    uint8_t g(size_t i){ return i<n?b[i]:0; }
    uint32_t dd(){
        uint8_t h=g(o);
        if(!(h&0x80)){ o+=1; return h; }
        if((h&0xC0)!=0xC0){ uint32_t v=((h&0x7F)<<8)+g(o+1); o+=2; return v; }
        if((h&0xE0)==0xE0){ uint32_t hi=(g(o+1)<<8)+g(o+2),lo=(g(o+3)<<8)+g(o+4); o+=5; return (hi<<16)+lo; }
        uint32_t hi=((h&0x3F)<<8)+g(o+1),lo=(g(o+2)<<8)+g(o+3); o+=4; return (hi<<16)+lo;
    }
    uint16_t dw(){
        uint8_t h=g(o);
        if(!(h&0x80)){ o+=1; return h; }
        if((h&0xC0)!=0xC0){ uint16_t v=((h<<8)+g(o+1))&0x7FFF; o+=2; return v; }
        uint16_t v=(g(o+1)<<8)+g(o+2); o+=3; return v;
    }
    uint64_t dq(){ uint64_t lo=dd(), hi=dd(); return (hi<<32)|lo; }
    uint64_t addr(int ws){ return ws==8?dq():dd(); }
};

// netnode key: '.' + nodeid[BE,ws] + tag + (index[BE,ws])
std::string nodeKey(uint64_t id, int ws, char tag, bool hasIdx=false, uint64_t idx=0){
    std::string k(1,'.'); uint8_t b[8];
    for(int i=0;i<ws;i++) b[i]=(uint8_t)(id>>(8*(ws-1-i))); k.append((char*)b,ws);
    k.push_back(tag);
    if(hasIdx){ for(int i=0;i<ws;i++) b[i]=(uint8_t)(idx>>(8*(ws-1-i))); k.append((char*)b,ws); }
    return k;
}

// a displayed line without IDA's colour codes (1 X = on, 2 X = off, 1 '(' = on + a 16-digit address, 3 = quote the next, 4 = invert)
std::string untag(const std::string& v){
    std::string o;
    for(size_t i=0;i<v.size();++i){
        if(v[i]==1){ if(++i<v.size() && v[i]=='(') i+=16; }
        else if(v[i]==2) ++i;
        else if(v[i]==3){ if(++i<v.size()) o+=v[i]; }
        else if(v[i]!=4) o+=v[i];
    }
    return o;
}

std::string toHex(const std::string& v){ static const char* h="0123456789abcdef"; std::string s; s.reserve(v.size()*2);
    for(unsigned char c:v){ s.push_back(h[c>>4]); s.push_back(h[c&0xF]); } return s; }

// trailing-NUL-stripped view of a netnode string value; empty if blob-indirected (leading NUL).
std::string netStr(const std::string& v){
    if(v.empty()) return "";
    if((unsigned char)v[0]==0) return "";           // long-name blob reference: not resolved here
    size_t n=v.size(); while(n && v[n-1]=='\0') n--;
    return v.substr(0,n);
}

// IDA dummy/auto names we do not import as real symbols (function boundaries are kept regardless).
bool isAutoName(const std::string& s){
    static const char* pfx[]={ "sub_","locret_","loc_","off_","seg_","asc_","byte_","word_","dword_",
        "qword_","tbyte_","xmmword_","ymmword_","zmmword_","packreal_","flt_","dbl_","unk_","def_",
        "jpt_","jptoff_","algn_","stru_","custom_","j_","nullsub_","unknown_libname_","sub","SEH_",0 };
    for(int i=0;pfx[i];i++){ size_t L=strlen(pfx[i]);
        if(s.size()>L && s.compare(0,L,pfx[i])==0){
            bool hex=true; for(size_t k=L;k<s.size();k++){ char c=s[k];
                if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F'))){ hex=false; break; } }
            if(hex) return true;
        }
    }
    return false;
}

} // namespace

bool IsIdbFile(const std::string& path){
    int fd=::open(path.c_str(),O_RDONLY); if(fd<0) return false;
    uint8_t m[4]={0}; ssize_t r=::read(fd,m,4); ::close(fd);
    return r==4 && (!memcmp(m,"IDA0",4)||!memcmp(m,"IDA1",4)||!memcmp(m,"IDA2",4));
}

bool ParseIdbNative(const std::string& path, Doc& d, std::string& err){
    IdbFile f;
    if(!f.open(path,err)) return false;
    ID0 id0;
    if(!id0.init(f,err)) return false;
    int ws=f.wordsize;
    const uint64_t ROOT=(ws==8)?0xFF00000000000002ULL:0xFF000002ULL;
    const uint64_t HIMASK=(ws==8)?0xFF00000000000000ULL:0xFF000000ULL;

    d.format="rm-import-v1"; d.tool="ReverseMe native IDB reader"; d.from="ida";
    d.database=path;

    // image base: Root Node altval[-6]
    uint64_t imgbase=0; { std::string v;
        if(id0.find(nodeKey(ROOT,ws,'A',true,(uint64_t)-6),v) && !v.empty())
            imgbase=rd_le((const uint8_t*)v.data(),(int)v.size()); }
    if(imgbase){ d.imageBase=imgbase; d.haveBase=true; }

    // input sha256 (Root supval 0x545) and md5 (0x516)
    { std::string v; if(id0.find(nodeKey(ROOT,ws,'S',true,0x545),v) && v.size()==32) d.sha=toHex(v); }
    { std::string v; if(id0.find(nodeKey(ROOT,ws,'S',true,0x516),v) && v.size()==16) d.md5=toHex(v); }

    // $ funcs nodeid
    uint64_t funcsNode=0; { std::string v; if(id0.find(std::string("N$ funcs"),v) && !v.empty())
        funcsNode=rd_le((const uint8_t*)v.data(),(int)v.size()); }
    std::string funcPfx = funcsNode? nodeKey(funcsNode,ws,'S') : std::string();

    // single in-order pass: collect named addresses, function boundaries, and line comments.
    std::unordered_map<uint64_t,std::string> addrName;   // ea -> name
    struct RawFunc { uint64_t ea, end; };
    std::vector<RawFunc> rawFuncs;
    std::unordered_set<uint64_t> funcStart;              // ea of function heads
    struct Cmt { uint64_t ea; std::string text; const char* kind; };
    std::vector<Cmt> cmts;
    std::unordered_map<uint64_t,std::string> typeStr, fieldStr;   // ea -> S,0x3000 / S,0x3001
    size_t funcTails=0;
    std::map<uint64_t,std::pair<std::vector<std::string>,std::vector<std::string>>> extraLines;   // ea -> lines before / after the item
    // bookmarks of the disassembly view: `$ BMARKS`, hash "idaplace_t" -> a node with one packed place ('S') and one description ('R') per slot
    uint64_t bmarkNode=0; { std::string v; if(id0.find(std::string("N$ BMARKS "),v) && !v.empty()){
        uint64_t root=rd_le((const uint8_t*)v.data(),(int)v.size());
        if(id0.find(nodeKey(root,ws,'H')+"idaplace_t",v) && !v.empty()) bmarkNode=rd_le((const uint8_t*)v.data(),(int)v.size()); } }
    std::map<uint64_t,uint64_t> bmarkEa; std::map<uint64_t,std::string> bmarkText;   // slot -> address / description
    size_t nHexLvars=0, nHexCmts=0;                      // functions with Hex-Rays variable settings / pseudocode comments (counted, not decoded)

    const size_t nameKeyLen=(size_t)(1+ws+1);            // '.' + id + 'N'
    const size_t supKeyLen =(size_t)(1+ws+1+ws);         // '.' + id + tag + index

    id0.walk([&](const std::string& key, const std::string& val){
        if(key.empty()||key[0]!='.') return;
        // named address: ('.' + addr + 'N')
        if(key.size()==nameKeyLen && (uint8_t)key[1+ws]=='N'){
            uint64_t id=rd_be((const uint8_t*)key.data()+1,ws);
            if((id&HIMASK)!=HIMASK){ std::string nm=netStr(val); if(!nm.empty()) addrName[id]=nm; }
            return;
        }
        if(key.size()==supKeyLen){
            uint64_t id=rd_be((const uint8_t*)key.data()+1,ws);
            char tag=key[1+ws];
            uint64_t idx=rd_be((const uint8_t*)key.data()+1+ws+1,ws);
            // function record: ($ funcs, 'S', ea) -> packed func_t {start, size, flags}
            if(!funcPfx.empty() && tag=='S' && id==funcsNode && key.compare(0,funcPfx.size(),funcPfx)==0){
                Unp u((const uint8_t*)val.data(),val.size());
                uint64_t start=u.addr(ws); uint64_t end=start+u.addr(ws); uint16_t flags=u.dw();
                (void)start;
                if(flags&0x8000u){ funcTails++; }
                else { rawFuncs.push_back({idx,end}); funcStart.insert(idx); }
                return;
            }
            // function comments: ($ funcs, 'C' regular / 'R' repeatable, ea)
            if(funcsNode && id==funcsNode && (tag=='C'||tag=='R')){
                std::string t=netStr(val); if(!t.empty()) cmts.push_back({idx,t,tag=='C'?"function":"function-repeatable"});
            }
            else if(bmarkNode && id==bmarkNode && tag=='S'){   // idaplace_t: one leading byte, then the packed address
                if(val.size()>1){ Unp u((const uint8_t*)val.data()+1,val.size()-1); bmarkEa[idx]=u.addr(ws); }
            }
            else if(bmarkNode && id==bmarkNode && tag=='R') bmarkText[idx]=netStr(val);
            // Hex-Rays keeps a function's user edits in blobs of a node of its own: 'v' variables, 'c' pseudocode comments
            else if(idx==0 && (id&HIMASK)==HIMASK && val.size()>4 && (tag=='v'||tag=='c')) ++(tag=='v'?nHexLvars:nHexCmts);
            // line comments on a real address: ('.' + addr + 'S' + {0,1})
            else if(tag=='S' && (idx==0||idx==1) && (id&HIMASK)!=HIMASK){
                std::string t=netStr(val); if(!t.empty()) cmts.push_back({id,t,idx==1?"repeatable":"regular"});
            }
            // the lines before (1000...) and after (2000...) an item, one entry a line, up to the first gap
            else if(tag=='S' && idx>=1000 && idx<3000 && (id&HIMASK)!=HIMASK){
                auto& v=idx<2000? extraLines[id].first : extraLines[id].second;
                if(idx%1000==v.size()) v.push_back(untag(netStr(val)));
            }
            // serialized type (0x3000) and its field-name list (0x3001) on a real address
            else if(tag=='S' && (id&HIMASK)!=HIMASK){
                if(idx==0x3000 && !val.empty()) typeStr[id]=val;
                else if(idx==0x3001 && !val.empty()) fieldStr[id]=val;
            }
        }
    });

    // TIL "Local type definitions": ordinal->name map (for #N refs) + typedef/enum defs.
    TilTypes til; bool haveTil=false;
    if(f.til.ok && f.til.comp==0 && f.til.len>=16) haveTil=til.parse(f.base+f.til.off, f.til.len);

    auto renderType=[&](uint64_t ea, DecodedFunc* fn)->std::string{
        auto ti=typeStr.find(ea); if(ti==typeStr.end()) return "";
        std::vector<std::string> flds; auto fs=fieldStr.find(ea); if(fs!=fieldStr.end()) flds=SplitFieldNames(fs->second);
        return RenderType((const uint8_t*)ti->second.data(), ti->second.size(), flds, ws, til.ord2name, fn);
    };

    // build function records (name + prototype from the collected type info)
    size_t nProto=0;
    for(auto& rf:rawFuncs){
        if(rf.ea<imgbase) continue;
        FuncRec fr; fr.start=(uint32_t)(rf.ea-imgbase); fr.end=(uint32_t)(rf.end-imgbase);
        auto it=addrName.find(rf.ea);
        if(it!=addrName.end() && !isAutoName(it->second)){ fr.name=it->second; fr.hasName=true; fr.userName=true; }
        DecodedFunc fn; std::string spelling=renderType(rf.ea,&fn);
        if(fn.isFunc){
            fr.ret=fn.ret; fr.cc=fn.cc; fr.hasProto=true; fr.userProto=true;
            for(auto& p:fn.params){ Param pr; pr.type=p.first; pr.name=p.second; fr.params.push_back(std::move(pr)); }
            std::string proto=fn.ret+" "+(fn.cc.empty()?"":fn.cc+" ")+(fr.name.empty()?"sub":fr.name)+"(";
            if(fn.voidArg) proto+="void";
            for(size_t i=0;i<fn.params.size();i++){ if(i) proto+=", "; proto+=fn.params[i].first; if(!fn.params[i].second.empty()) proto+=" "+fn.params[i].second; }
            proto+=")"; fr.prototype=proto; nProto++;
        }
        d.funcs.push_back(std::move(fr));
    }
    // typed globals: data addresses that carry a serialized type (and are not function heads)
    size_t nGlobal=0;
    for(auto& kv:typeStr){
        uint64_t ea=kv.first; if(ea<imgbase || funcStart.count(ea)) continue;
        DecodedFunc fn; std::string spelling=renderType(ea,&fn); if(spelling.empty()||fn.isFunc) continue;
        GlobalRec g; g.rva=(uint32_t)(ea-imgbase); g.type=spelling;
        auto it=addrName.find(ea); if(it!=addrName.end() && !isAutoName(it->second)) g.name=it->second;
        d.globals.push_back(std::move(g)); nGlobal++;
    }
    // typedefs, enums, and struct/union layouts from the TIL. (Bitmask enums are still left to --idalib.)
    size_t nTypedef=0, nEnum=0, nStruct=0, nUdtSkip=0, nBitEnumSkip=0;
    if(haveTil){
        TypeDB tdb=BuildTypeDB(til, ws);
        for(auto& def:til.defs){
            if(IsTypedefDef(def.typeInfo)){
                DecodedTypedef td=DecodeTypedef(def, ws, til.ord2name);
                if(td.ok){ TypedefRec t; t.name=td.name; t.type=td.target; d.typedefs.push_back(std::move(t)); nTypedef++; }
            } else if(IsEnumDef(def.typeInfo)){
                DecodedEnum en=DecodeEnum(def, ws);
                if(en.bitmask){ nBitEnumSkip++; continue; }
                if(en.ok){ EnumRec e; e.name=en.name; e.width=en.bytes; for(auto& v:en.values){ EnumVal ev; ev.name=v.first; ev.value=v.second; e.values.push_back(std::move(ev)); } d.enums.push_back(std::move(e)); nEnum++; }
            } else if(IsUdtDef(def.typeInfo)){
                DecodedStruct ds=DecodeStruct(def, tdb);
                if(ds.ok){
                    StructRec s; s.name=ds.name; s.isUnion=ds.isUnion; s.size=ds.size;
                    for(auto& m:ds.members){ Member mm; mm.name=m.name; mm.type=m.type; mm.off=m.off; mm.size=m.size; mm.bitfield=m.bitfield; mm.bitSize=m.bitSize; s.members.push_back(std::move(mm)); }
                    d.structs.push_back(std::move(s)); nStruct++;
                } else if(!ds.alias.empty()){           // `typedef <alias> <name>;` -- emit a typedef, not a struct
                    TypedefRec t; t.name=ds.name; t.type=ds.alias; d.typedefs.push_back(std::move(t)); nTypedef++;
                } else nUdtSkip++;
            }
        }
    }
    // names: emit real (non-auto) names as rva-relative records. `user`: the byte's flags say a user-given name
    // (FF_NAME without FF_LABL, IDA's has_user_name); a name IDA generated (string literals `aFoo`, type-derived
    // names) has both bits. No readable ID1 -> every name counts as a user name.
    ID1 id1; id1.init(f);
    for(auto& kv:addrName){
        if(kv.first<imgbase) continue;
        if(isAutoName(kv.second)) continue;
        NameRec nr; nr.rva=(uint32_t)(kv.first-imgbase); nr.name=kv.second;
        uint32_t fl=0; bool haveFl = id1.Valid() && id1.flags(kv.first,fl);
        // kind as idalib reports it: a function start, data (MS_CLS == FF_DATA), else a label (code inside a function, ...)
        nr.kind = funcStart.count(kv.first)? "function" : (!haveFl || (fl & 0x600u)==0x400u)? "data" : "label";
        nr.user = !haveFl || (fl & 0xC000u)==0x4000u;
        d.names.push_back(std::move(nr));
    }
    if(!id1.Valid()) d.notes.push_back("native IDB reader: no per-byte flags (ID1) read; every name counts as user-given");
    // comments
    for(auto& c:cmts){
        if(c.ea<imgbase) continue;
        CommentRec cr; cr.rva=(uint32_t)(c.ea-imgbase); cr.text=c.text; cr.kind=c.kind;
        d.comments.push_back(std::move(cr));
    }
    for(auto& [ea,lines]:extraLines){
        if(ea<imgbase) continue;
        for(int after=0;after<2;++after){
            auto& v=after? lines.second : lines.first; if(v.empty()) continue;
            CommentRec cr; cr.rva=(uint32_t)(ea-imgbase); cr.kind=after?"posterior":"anterior";
            for(size_t i=0;i<v.size();++i) cr.text+=(i?"\n":"")+v[i];
            if(!cr.text.empty()) d.comments.push_back(std::move(cr));
        }
    }
    for(auto& [slot,ea]:bmarkEa){
        if(ea<imgbase) continue;
        BookmarkRec b; b.rva=(uint32_t)(ea-imgbase); auto t=bmarkText.find(slot); if(t!=bmarkText.end()) b.description=t->second;
        d.bookmarks.push_back(std::move(b));
    }

    d.parts.insert("names"); d.parts.insert("funcs"); d.parts.insert("comments"); d.parts.insert("bookmarks");
    if(nProto||nGlobal) d.parts.insert("protos");
    if(nTypedef||nEnum||nStruct) d.parts.insert("types");
    if(!imgbase) d.notes.push_back("native IDB reader: image base not found; addresses left as absolute");
    d.notes.push_back("native IDB reader: "+std::to_string(d.funcs.size())+" functions ("+std::to_string(nProto)+" with prototype), "+
                      std::to_string(d.names.size())+" names, "+std::to_string(d.comments.size())+" comments, "+std::to_string(d.bookmarks.size())+" bookmarks, "+
                      std::to_string(nGlobal)+" typed globals, "+std::to_string(nStruct)+" structs/unions, "+std::to_string(nTypedef)+" typedefs, "+
                      std::to_string(nEnum)+" enums ("+std::to_string(funcTails)+" tail chunks skipped)");
    if(haveTil && (nUdtSkip||nBitEnumSkip))
        d.notes.push_back("native IDB reader: "+std::to_string(nUdtSkip)+" struct/union (member size unresolved) + "+std::to_string(nBitEnumSkip)+
                          " bitmask-enum definitions not imported; use --idalib for those");
    // say what stays behind, or a user finds out only after the database is gone
    if(nHexLvars||nHexCmts)
        d.notes.push_back("native IDB reader: NOT imported: your Hex-Rays edits -- renamed / retyped local variables in "+std::to_string(nHexLvars)+
                          " function(s), pseudocode comments in "+std::to_string(nHexCmts)+"; use --idalib for those");
    return true;
}

} // namespace rmimport
