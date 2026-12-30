#pragma once
//
// ppc/PpcAnalysis.h -- module-level analysis of an Xbox 360 image: function discovery, call graph,
// import thunks, jump tables, address-formation xrefs, strings, vtables.  Result is cached per path.
//
#include "Ppc.h"
#include "PpcImage.h"
#include <functional>
#include <map>
#include <string>

namespace ppc {

// Provenance bits of a discovered function start.
enum : uint32_t { DF_PDATA = 1, DF_CALL = 2, DF_TAIL = 4, DF_PTR = 8, DF_ENTRY = 16, DF_GAP = 32, DF_THUNK = 64,
                  DF_FUNCLET = 128 /* __unwind$/__catch$ style: a pdata entry owned by another function */,
                  DF_MAP = 256 /* named by an imported linker map */,
                  DF_ALT = 512 /* an extra entry point inside a .pdata function (__savegprlr_N chains) */ };

struct Fn {
    uint32_t b = 0, e = 0, how = 0;
    uint32_t parent = 0;     // funclet owner (0 = a function in its own right)
    uint8_t prolog = 0;      // .pdata prolog length (instructions)
    bool eh = false;         // .pdata ExceptionFlag
    bool leaf() const { return !(how & DF_PDATA); }
};

enum : uint8_t { EK_CALL = 0 /* bl */, EK_TAIL = 1 /* b out of the function */, EK_COND = 2 /* bc/b* to another function */ };
struct Edge { uint32_t site = 0, target = 0; uint8_t kind = EK_CALL; };

struct JumpTable {
    uint32_t jmp = 0;                // rva of the bctr
    uint32_t table = 0;              // rva of the first entry
    uint32_t fn = 0;                 // function begin
    std::vector<uint32_t> targets;   // code rvas, in table order
};

struct Thunk { uint32_t rva = 0; uint32_t ordinal = 0; uint32_t flags = 0; };   // XEX import thunk record

// Exception-handling record of a .pdata function with ExceptionFlag: {handler fn at begin-8, data at begin-4}.
enum : uint8_t { EH_UNKNOWN = 0, EH_CXX = 1 /* FuncInfo magic 0x1993052x */, EH_SEH = 2 /* scope table */ };
struct EhInfo {
    uint32_t fn = 0, handler = 0, data = 0;     // data = rva of FuncInfo / scope table
    uint8_t kind = EH_UNKNOWN;
    std::vector<uint32_t> funclets;             // unwind / catch / filter funclet rvas
    uint32_t maxState = 0;
};

enum : uint8_t { RK_CALL = 0, RK_TAIL, RK_JUMP /* conditional branch out of the function */, RK_ADDR /* address formed in a register */,
                 RK_READ, RK_WRITE, RK_DATA /* a pointer stored in a data section */ };
inline const char* RefKindName(uint8_t k) {
    static const char* n[] = {"call", "tail", "jump", "addr", "read", "write", "data"};
    return k < 7 ? n[k] : "?";
}
struct Ref { uint32_t site = 0, target = 0; uint8_t kind = RK_CALL, size = 0; };

// A run of >= 2 function pointers in a data section (C++ virtual-function tables, callback tables).
struct Vtable {
    uint32_t rva = 0;
    std::vector<uint32_t> fns;         // slot targets (function begins)
    uint32_t col = 0;                  // MSVC complete-object-locator rva when the word before the table is one
    std::string rtti;                  // ".?AVname@@" when RTTI is present
    std::vector<uint32_t> ctors;       // functions that store this table's address (ADDR ref followed by `stw rX, 0(rY)`)
};

// An indirect call (`mtctr rX; bctrl`, `mtlr rX; blrl`) and what could be seen of its target.
enum : uint8_t { IC_REG = 0 /* unknown register */, IC_VCALL = 1 /* [[obj]+slot]: a virtual call */, IC_PTR = 2 /* [global]: a function pointer cell */ };
struct IndCall {
    uint32_t site = 0;
    uint8_t kind = IC_REG;
    uint32_t slot = 0;          // IC_VCALL: byte offset into the vtable;  IC_PTR: rva of the cell
    uint32_t target = 0;        // IC_PTR: the function the cell holds (0 = not a function start)
    bool onThis = false;        // IC_VCALL: the object is the function's own r3 (`this`)
};

struct StringRef { uint32_t rva = 0; bool wide = false; std::string utf8; };

struct Analysis {
    std::shared_ptr<const Image> img;
    std::vector<Fn> fns;               // sorted by b; funclets included (parent != 0)
    std::vector<Edge> edges;           // sorted by site
    std::vector<JumpTable> tables;
    std::vector<Thunk> thunks;
    std::vector<EhInfo> eh;
    std::vector<Ref> refs;                 // sorted by (target, site)
    std::vector<StringRef> strings;        // sorted by rva
    std::vector<Vtable> vtables;           // sorted by rva
    std::vector<IndCall> indirect;         // sorted by site
    std::map<uint32_t, std::string> names;   // rva -> symbol (imported map / thunk names)
    mutable std::function<std::string(uint32_t)> nameHook;   // the CLI's annotation-store names, consulted first
    std::pair<const Ref*, const Ref*> refsTo(uint32_t rva) const;   // all references to exactly rva
    const StringRef* stringAt(uint32_t rva) const;
    const Vtable* vtableAt(uint32_t rva) const;      // exact start, or a table containing rva
    const Fn* fnAt(uint32_t rva) const;      // function (or funclet) whose range holds rva
    const Fn* fnStart(uint32_t rva) const;   // exact begin
    const Fn* ownerAt(uint32_t rva) const;   // fnAt, resolved through funclet / alternate-entry parents
    const Thunk* thunkAt(uint32_t rva) const;
    std::string nameOf(uint32_t rva) const;  // names[], thunk "Ordinal_N", else "sub_<VA>"
};

std::shared_ptr<const Analysis> GetAnalysis(const std::string& path, std::string& err);
// Build without the cache (tests, bench).
std::shared_ptr<Analysis> BuildAnalysis(std::shared_ptr<const Image> img);

// Recover the jump table of the `bctr` at `bctr` (lis/addi base + lwzx + mtctr, bounded by a preceding cmplwi when
// present). Targets must be executable, 4-aligned and inside [lo, hi).  False when the idiom is not matched.
bool RecoverJumpTable(const Image& im, uint32_t lo, uint32_t bctr, uint32_t hi, JumpTable& out);

// helpers shared by the passes
bool Fetch(const Image& im, uint32_t rva, Insn& out);

}  // namespace ppc
