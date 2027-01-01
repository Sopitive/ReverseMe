#pragma once
//
// dc/RetUse.h — does any caller read a function's result? (machine level, module wide)
//
// A function whose rax (or xmm0) no caller reads returns nothing a C caller could see: its prototype is
// `void` (InferSignature). Every caller's code after `call f` is followed until rax / xmm0 is fully
// rewritten; a read is a use, a `ret` (or a tail jump) on the way passes the value to the caller's own
// caller (the use then depends on that function's result being used). A function whose address escapes
// (data pointers, rip-relative references, exports, the entry point, SEH tables) is always used.
//
#include <cstdint>
#include <string>
#include <vector>

namespace dc {

class Image;

struct RetUseInfo {
    bool intRead = true;    // some caller may read rax (includes a deliberately-computed return assumed used)
    bool intReallyRead = true;   // some caller ACTUALLY reads rax (U_R) -- stronger than intRead, which also counts a deliberate `mov eax,..;ret` nobody reads
    bool fltRead = true;    // some caller may read xmm0
    bool intWide = true;    // some caller may read all 64 bits of rax (false: every caller reads eax at most -- an int result)
    char why = '?';         // what made the result read (REVERSEME_DC_TRACE): e escaped, n no direct caller, d deliberate, c a caller reads it, ? unknown; a result no caller reads: a every direct caller ignores it, x the address escapes, u nothing calls it
    bool callersRead = true;      // a caller's code reads rax after the call (or hands it to one that does), or the callers are unknown --
                                  // unlike intReallyRead, a result the function computes on purpose but nobody reads is not counted
    bool callersReadWide = true;  // ... and some such read takes all 64 bits
    bool directRead = false;      // a direct caller's own code reads rax after calling it (no unknown callers, no deliberate seeding)
    bool onlyIntAtOnce = false;   // some direct caller reads rax in the straight code right after the call and none reads xmm0 there
    bool fltAtOnce = false;       // some direct caller reads xmm0 in the straight code right after the call and none reads rax there
    bool loadInit = false;  // in a CRT _initterm init/term table (long indirect fn-ptr run): runs at load, keep the signature void
};

// Computed once per image (thread-safe); unknown functions read as used.
RetUseInfo ReturnUse(const Image& im, uint32_t rva);

// Some direct caller puts an address (a string, a global, a frame address: `lea rdx, [rip+X]`) in argument register `slot`
// (0..3) of the function: the parameter is a pointer. Computed with ReturnUse's module scan.
bool ArgPtrEvidence(const Image& im, uint32_t rva, int slot);
// The rows of a __vectorcall HVA result direct callers read: n (2..4) when some caller reads xmm1 .. xmm(n-1) after the call
// before rewriting them (the plain x64 ABI leaves them undefined), 0 otherwise. XMMatrixMultiply returns 4.
int HvaRowsRead(const Image& im, uint32_t rva);
// The program holds code compiled by rustc (its standard library's source paths are in the panic locations). Decided once per image.
bool HasRust(const Image& im);
std::string RustLocation(const Image& im, uint32_t rva);   // "main.rs:12:5" for the record a panic passes; empty: not one
bool RustTemplate(const Image& im, uint32_t rva, std::string& out);   // the text of a format_args! as newer compilers store it: "hello {}\n"
// Rust returns a two-word value (`&str`, a slice, `Option<usize>`, `Result<u32, E>`) in rax AND rdx; C and C++ for Windows never leave
// anything in rdx. True when a caller reads rdx after the call, or hands it to its own caller and that one does,
// or when the function itself puts something in rdx and returns without reading it. Rust programs only.
bool ReturnsPair(const Image& im, uint32_t rva);
// Some direct caller writes argument register `slot` (0..3) right before calling the function (same straight-line run):
// the function really takes that parameter, even where it only passes it on.
bool CallerSetsArg(const Image& im, uint32_t rva, int slot);
// >= 75% of the direct call sites make argument `slot` by widening a `width`-byte value (`movzx r8d, byte ptr [..]`)
bool CallersExtendArgNarrow(const Image& im, uint32_t rva, int slot, int width);
// The width (1 / 2 / 4) >= 75% of the call sites write argument register `slot` with (a zero idiom fits any; at least one
// site writes exactly it), 0 when none: an UNREAD parameter's width (InferSignature)
int CallersArgWidth(const Image& im, uint32_t rva, int slot);
// Most direct callers (>= 75% of at least 2 sites) WRITE argument register `slot` right before the call and do not read it
// again before it: a value made only to be passed. The source passed that argument even where the callee ignores it (MSVC's
// sized `operator delete(p, 8)` jumps to free and never reads rdx; printed `delete(p)` the caller lost its `mov edx, 8`).
bool CallersSetArgFresh(const Image& im, uint32_t rva, int slot);
// Some direct caller passes a sixth argument: it writes [rsp+20h] and [rsp+28h] in the straight-line run before the call.
bool CallersPassSixArgs(const Image& im, uint32_t rva);
// The original's callers treat rva as noreturn: MSVC ends a call to a __declspec(noreturn) function with `int3`. True when
// most direct call sites (>= 75%, at least one) have 0xCC at the return address. (A function that merely never returns --
// Lua's luaL_error longjmps -- is called normally where its source did not declare it.)
bool CallersEndWithInt3(const Image& im, uint32_t rva);
// Most direct callers (>= 75% of at least 2 sites) write argument register `slot` with exactly `width` (1 or 2) bytes right
// before the call (`mov dl, 1`): the source's parameter is that narrow type -- the upper bits are garbage to the callee.
// The function's straight-line entry widens incoming argument register `slot` from `width` bytes (`movzx ebp, r8w`): MSVC
// does that for a char / short PARAMETER (the callee extends, x64 callers leave the upper bits); an int one is used as is.
int EntryExtendsArgNarrow(const Image& im, uint32_t rva, int slot, int width);   // 0 no, 1 movzx, 2 movsx
bool CallersSetArgNarrow(const Image& im, uint32_t rva, int slot, int width);
// Some direct call or tail jump in the module targets rva (a function reached only through pointers has none).
bool HasDirectCallers(const Image& im, uint32_t rva);
// How many direct calls of rva the module has.
size_t DirectCallSites(const Image& im, uint32_t rva);
// The function's straight-line entry copies the incoming argument register `slot` with a `width`-byte move (`mov r9b, r8b`):
// MSVC's copy of a char / short parameter (an int one is `mov r9d, r8d`; a `test dl, 1` on an int reads dl too, so a
// narrow READ is no evidence -- the scalar deleting destructors' `unsigned int flags`).
bool EntryCopiesArgNarrow(const Image& im, uint32_t rva, int slot, int width);
// The width direct callers give xmm argument `slot` (0..3) right before the call: 4 (only floats: movss / ..ss), 8 (only doubles),
// 0 (none seen, or both). A parameter the function only moves whole (passes on) has its callers' width.
int CallerXmmArgWidth(const Image& im, uint32_t rva, int slot);

// Every function whose result no caller reads although it is called and its address does not escape (why 'a' above): the
// readable-output void rule. One module scan (the one ReturnUse shares).
std::vector<uint32_t> ResultsCallersIgnore(const Image& im);

// Run the module scan now (decompile-all does it once before forking its workers, which then share the result copy-on-write
// instead of each repeating a scan that takes a quarter of a minute on a large binary).
void PrimeReturnUse(const Image& im);

// Compilable output (decompile-all, emit, func --compilable) applies the rule; readable output keeps the
// written return (as Hex-Rays prints it). Summaries differ by mode, so the on-disk cache is per mode.
void SetVoidUnreadReturns(bool on);
bool ReadableVoidAll();             // REVERSEME_DC_READABLE_VOID=1: readable output uses the compilable analysis for every function
bool ReadableVoidCallersIgnore();   // REVERSEME_DC_READABLE_VOID=a: readable output prints void where every direct caller ignores the result
bool VoidUnreadReturns();

} // namespace dc
