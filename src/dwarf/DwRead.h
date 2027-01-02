#pragma once
// dwarf/DwRead.h -- DWARF 2 to 5 read in place: units, entries (DIEs), strings, addresses, ranges and line programs.
// Nothing is kept per entry. A unit is walked when it is needed, so the size of the file does not decide the memory used.
#include "dwarf/DwFile.h"
#include <functional>
#include <tuple>
#include <unordered_map>

namespace rmdwarf {

// An entry anywhere: the section it is in (16 bits, a number given by Dwarf) and its offset there.
using Ref = uint64_t; constexpr Ref kNone = ~0ull;
inline Ref MakeRef(uint32_t space, uint64_t off) { return off >> 48 ? kNone : (uint64_t)space << 48 | off; }

enum : uint16_t { T_array = 1, T_class = 2, T_enum = 4, T_param = 5, T_lexical = 0xB, T_member = 0xD, T_pointer = 0xF, T_reference = 0x10, T_cu = 0x11,
    T_string = 0x12, T_struct = 0x13, T_subroutine = 0x15, T_typedef = 0x16, T_union = 0x17, T_variadic = 0x18, T_variant = 0x19, T_inherit = 0x1C,
    T_inlined = 0x1D, T_ptrmember = 0x1F, T_subrange = 0x21, T_base = 0x24, T_const = 0x26, T_enumerator = 0x28, T_subprogram = 0x2E, T_variantpart = 0x33,
    T_variable = 0x34, T_volatile = 0x35, T_restrict = 0x37, T_interface = 0x38, T_namespace = 0x39, T_module = 0x1E, T_unspecified = 0x3B, T_partial = 0x3C,
    T_typeunit = 0x41, T_rvalue = 0x42, T_atomic = 0x47, T_immutable = 0x4B };
enum : uint16_t { A_sibling = 1, A_location = 2, A_name = 3, A_byte_size = 0xB, A_bit_offset = 0xC, A_bit_size = 0xD, A_stmt_list = 0x10, A_low_pc = 0x11,
    A_high_pc = 0x12, A_language = 0x13, A_discr = 0x15, A_discr_value = 0x16, A_import = 0x18, A_comp_dir = 0x1B, A_const_value = 0x1C, A_lower = 0x22,
    A_producer = 0x25, A_prototyped = 0x27, A_upper = 0x2F, A_origin = 0x31, A_artificial = 0x34, A_callconv = 0x36, A_count = 0x37, A_member_loc = 0x38,
    A_decl_file = 0x3A, A_decl_line = 0x3B, A_declaration = 0x3C, A_encoding = 0x3E, A_external = 0x3F, A_frame_base = 0x40, A_specification = 0x47,
    A_type = 0x49, A_virtuality = 0x4C, A_vtable_loc = 0x4D, A_ranges = 0x55, A_call_file = 0x58, A_call_line = 0x59, A_object_ptr = 0x64, A_signature = 0x69,
    A_data_bit_offset = 0x6B, A_enum_class = 0x6D, A_linkage = 0x6E, A_str_off_base = 0x72, A_addr_base = 0x73, A_rngl_base = 0x74, A_dwo_name = 0x76,
    A_noreturn = 0x87, A_loc_base = 0x8C, A_mips_linkage = 0x2007, A_gnu_vector = 0x2107, A_gnu_dwo_name = 0x2130, A_gnu_dwo_id = 0x2131,
    A_gnu_ranges_base = 0x2132, A_gnu_addr_base = 0x2133 };

struct Attr { uint16_t at = 0, form = 0; uint64_t u = 0; const uint8_t* blk = nullptr; uint64_t len = 0; };   // u: number, offset or index; blk: bytes of a block or inline string

struct Die {
    uint64_t off = 0, next = 0; uint16_t tag = 0; bool kids = false; std::vector<Attr> a;
    const Attr* get(uint16_t at) const { for (auto& x : a) if (x.at == at) return &x; return nullptr; }
    bool flag(uint16_t at) const { const Attr* x = get(at); return x && x->u; }
};

struct AbbrevAttr { uint16_t at, form; int64_t k; };
struct Abbrev { uint16_t tag = 0; bool kids = false; uint32_t first = 0, n = 0; int fixed = -1; /* bytes, when every form has a fixed size */ };
struct AbbrevTab { std::vector<AbbrevAttr> a; std::vector<Abbrev> v; std::unordered_map<uint64_t, Abbrev> far; const Abbrev* find(uint64_t code) const; };

struct Unit {
    uint32_t space = 0; uint64_t off = 0, end = 0, die = 0; uint16_t ver = 0; uint8_t addr = 8, osz = 4, kind = 1; uint64_t abbrev = 0, sig = 0, typeDie = 0, dwoId = 0;
    // from the first entry, filled by Dwarf::root()
    bool rooted = false, hasLine = false, hasLow = false, bad = false, hasDwoId = false, lost = false; uint16_t lang = 0, tag = 0;
    uint64_t strOff = 0, addrBase = 0, rngl = 0, locl = 0, gnuRanges = 0, low = 0, line = 0;
    uint64_t cStr = 0, cLoc = 0, cRng = 0, cLine = 0;         // this unit's part of each section of a .dwp package
    std::string name, dir, producer, dwo; Unit* skel = nullptr;
    std::shared_ptr<AbbrevTab> tab;
    bool cxx() const { switch (lang) { case 4: case 0x11: case 0x1A: case 0x21: case 0x2B: case 0x3A: case 0x3B: return true; } return false; }
    bool rust() const { return lang == 0x1C || lang == 0x9000; }
};

struct Range { uint64_t lo, hi; };
struct LineFile { std::string name; uint64_t dir = 0; };
struct LineHead { uint16_t ver = 0; uint8_t minInst = 1, maxOps = 1, range = 1, opBase = 1, addr = 8; int8_t base = 0; bool stmt = true, be = false; std::vector<uint8_t> lens; std::vector<std::string> dirs; std::vector<LineFile> files; Span prog; };
struct Row { uint64_t addr; uint32_t file, line, col; bool stmt, end; };

class Dwarf {
public:
    std::shared_ptr<DwFile> file, prog;              // the file with the debug data, and the program it describes (may be the same)
    std::vector<std::string> notes;
    size_t dwoMissing = 0, dwoRead = 0;
    bool open(std::shared_ptr<DwFile> dbg, std::shared_ptr<DwFile> program, std::string& err);
    void note(const std::string& s);
    std::vector<std::string> allNotes() const;       // ours and those of every file used

    size_t unitCount() const;
    Unit& unitAt(size_t i);                          // main units first, then .debug_types, then dwz's file
    Unit* unitOf(Ref r);                             // null: no such place
    bool root(Unit& u);                              // read the first entry once; false = damaged
    // The unit that holds the contents: the .dwo twin of a skeleton (loaded, and dropped with the next one), else u. Null: twin missing.
    Unit* full(Unit& u);

    bool parse(Unit& u, uint64_t off, Die& d);       // false: end of a sibling list, or damaged (u.bad)
    bool dieAt(Ref r, Die& d, Unit*& u) { u = r == kNone ? nullptr : unitOf(r); return u && parse(*u, r & 0xFFFFFFFFFFFFull, d) && d.tag; }
    uint64_t skip(Unit& u, const Die& d);            // the entry after d and everything below it
    // children of d, in order; fn returns false to stop
    void children(Unit& u, const Die& d, const std::function<bool(Die&)>& fn);

    std::string str(Unit& u, const Attr& a);
    bool address(Unit& u, const Attr& a, uint64_t& v);
    Ref ref(Unit& u, const Attr& a);
    static bool isConst(const Attr& a); static int64_t svalue(const Attr& a);
    static bool isBlock(const Attr& a) { return a.blk && a.form != 8; }
    bool ranges(Unit& u, const Die& d, std::vector<Range>& r);      // low/high or a range list; false: none
    bool addrIndex(Unit& u, uint64_t i, uint64_t& v);
    // the location list `a` of u: fn(lo, hi, expression); an entry without bounds gets 0..~0
    void locations(Unit& u, const Attr& a, const std::function<bool(uint64_t, uint64_t, Cur)>& fn);
    Cur block(Unit& u, const Attr& a) const { Cur c; c.b = a.blk; c.e = a.len; c.be = spaces_[u.space].f->be; return c; }

    bool lineHead(Unit& u, LineHead& h);
    void lineRows(const LineHead& h, const std::function<void(const Row&)>& fn);
    std::string filePath(Unit& u, const LineHead& h, uint64_t file, bool withCompDir) const;
private:
    struct Space { std::shared_ptr<DwFile> f; bool dwo = false; Sect sec = S_INFO; Span info; std::vector<Unit> units; };
    std::vector<Space> spaces_; std::vector<uint32_t> order_; uint32_t alt_ = 0;
    std::unordered_map<uint64_t, Ref> sigs_;
    std::map<std::tuple<const DwFile*, uint64_t, int>, std::shared_ptr<AbbrevTab>> tabs_;
    std::shared_ptr<DwFile> dwp_; bool dwpTried_ = false; uint32_t dwpSpace_ = 0; std::unordered_map<uint64_t, size_t> dwpIds_;
    uint32_t twin_ = 0; uint32_t twinTypes_ = 0;
    uint32_t addSpace(std::shared_ptr<DwFile> f, bool dwo, Sect s);
    void readUnits(uint32_t space); void readIndex(uint32_t space, bool types);
    std::shared_ptr<AbbrevTab> table(const DwFile* f, bool dwo, const Unit& u);
    Span sect(const Unit& u, Sect s) { auto& sp = spaces_[u.space]; return sp.f->sect(s, sp.dwo); }
    Cur cur(const Unit& u, Sect s, uint64_t at) { const Span x = sect(u, s); Cur c; c.b = x.p; c.e = x.n; c.p = at; c.be = spaces_[u.space].f->be; if (at > x.n) c.bad = true; return c; }
    bool form(Unit& u, Cur& c, Attr& a, int64_t k, int depth = 0);
    std::string strAt(const DwFile* f, bool dwo, Sect s, uint64_t off);
    void rangeList(Unit& u, uint64_t at, bool v5, std::vector<Range>& r);
};

}  // namespace rmdwarf
