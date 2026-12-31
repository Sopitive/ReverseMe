#pragma once
//
// dc/Inline.h — detection of inlined functions (machine level, module wide).
//
// A function the compiler inlined leaves its instruction sequence inside the caller: the same operation
// shapes in the same order, with other registers, other stack slots and another immediate here and there.
// The scan decodes every function into a stream of shapes (opcode + operand kinds), takes each small
// function (and each region repeated across the module) as a template and finds it again in the other
// functions: anchored on its rarest two-instruction shapes, extended with a consistent register / stack-slot
// renaming, branch targets checked. Reported per site: the caller, the region, the template, the matched
// instructions and how the template's registers map onto the caller's.
// Pure analysis: it never changes the decompiler's output (docs/DECOMPILER.md, "Inlined functions").
//
#include <cstdint>
#include <string>
#include <vector>

namespace dc {

class Image;

// What replacing the matched region by a call of its template needs (Lift.cpp, REVERSEME_DC_COLLAPSE_INLINES). ok: the region is
// one straight run of instructions, every instruction matched with the same operand shapes, the template reads only its ABI argument
// registers and no stack slot, and no register the region writes (other than the result registers) is read afterwards.
struct InlineCollapse {
    bool ok = false;
    int8_t arg[8] = {-1, -1, -1, -1, -1, -1, -1, -1};   // caller register family holding ABI argument slot k (0..3: rcx rdx r8 r9; 4..7: xmm0..3)
    uint16_t retIntReg = 0, retFltReg = 0;               // capstone id of the caller register that receives the template's rax / xmm0 (0: none)
    uint8_t retIntSize = 0, retFltSize = 0;
    bool intLive = false, fltLive = false;               // that register is read after the region (the template must then return that kind)
    bool flagsWritten = false;
};

struct InlineSite {
    uint32_t func = 0;                 // the function containing the region (begin rva)
    uint32_t start = 0, end = 0;       // first matched instruction .. end of the last one
    uint32_t tmpl = 0;                 // the template function (begin rva)
    int tmplLen = 0, matched = 0;      // template instructions (prologue / epilogue stripped), matched ones
    int skipped = 0;                   // caller instructions inside the region that no template instruction matched
    int imms = 0, immsEq = 0;          // template immediates, of which the caller has the same value
    int calls = 0;                     // matched calls (the signal that outweighs a short body)
    uint32_t tstart = 0;               // kind c: rva of the first instruction of the region the template was taken from
    bool callerRule = true;            // conf() demands a caller of the template (InlineOptions::needCallers)
    int tcallers = 0;                  // direct calls / tail jumps to the template function plus code that takes its address (0: nothing in the code uses it, e.g. a script callback in a data table)
    int evMatched = 0, evTotal = 0;    // the template's memory / call events (field accesses, calls) the caller repeats, of all of them
    uint32_t cls = 0;                  // strict shape-sequence hash of the template (equal: interchangeable bodies)
    int exact = 0;                     // matched instructions whose operand shapes are identical (the rest only align)
    bool fuzzy = false;                // found by the event alignment (not the strict renaming match)
    char kind = 't';                   // t: function template, c: clone (a region repeated in the module, no out-of-line copy)
    std::string bindings;              // "rcx<-rsi rdx<-4 | rax->eax": template inputs / outputs in the caller's terms
    InlineCollapse col;
    std::vector<uint32_t> insns;       // rva of each matched caller instruction, in template order (0 = unmatched)
    // 2 high / 1 medium / 0 low: how many of the template's field accesses and calls the caller repeats (the best single signal
    // against the PDB ground truth: precision about 80% / 74% / 25% on the truthbench O2 build, docs/DECOMPILER.md)
    int conf() const {
        if (kind == 'c') return evTotal >= 4 && evMatched == evTotal ? 1 : 0;
        if (immsEq < imms) return 0;                 // another offset or constant: a sibling of the template (23% right against 60-97%, tools/inlines)
        if (callerRule && tcallers == 0) return 0;   // an out-of-line copy nothing calls (a script callback, a twin) was not what got inlined
        if (evTotal >= 2 && evMatched == evTotal && 2 * exact >= tmplLen) return 2;
        return evMatched * 10 >= evTotal * 7 ? 1 : 0;
    }
    double score() const { return tmplLen ? (double)matched / tmplLen : 0; }
};

struct InlineOptions {
    int minLen = 5;                    // shortest template (instructions) reported
    int maxLen = 80;                   // longest function used as a template
    double minFrac = 0.8;              // fraction of the template that must match
    int maxAnchor = 4000;              // a template whose rarest anchor occurs more often is too generic
    bool fuzzy = true;                 // also match by the alignment of memory / call events (survives constant folding and CSE)
    double minEvFrac = 0.7;            // fraction of the template's events the caller must repeat in order
    double ownFrac = 0.4;              // a site that re-uses more than this share of instructions a better site owns is dropped
    int cloneK = 6, cloneMin = 3, cloneMax = 400;   // clone mining: k-instruction windows seen cloneMin..cloneMax times seed regions
    int cloneEvK = 4;                  // clone mining by events: k consecutive memory / call events
    bool cloneEvents = true;           // mine by events (else by relaxed instruction shapes)
    bool needCallers = true;           // a template with no direct caller is not an inline origin (a linked-with-/OPT:REF build drops a function every caller inlined)
    bool clones = true;                // mine repeated regions as templates too
};

struct InlineScan {
    struct Cls { uint32_t fn, strict, relaxed; };
    std::vector<Cls> classes;          // per template function: hashes of its shape sequence (equal = interchangeable bodies)
    std::vector<InlineSite> sites;     // sorted by (func, start)
    size_t functions = 0, insns = 0, templates = 0, generic = 0, cloneTemplates = 0;
};

// Function extents [begin, end) of the image from .pdata (a chained fragment belongs to its owner).
std::vector<std::pair<uint32_t, uint32_t>> PdataExtents(const Image& im);

// Collapse mode (opt-in): a region whose InlineSite::col.ok holds is lifted as a call of its template (Lift.cpp). Off by default.
bool CollapseInlines();                 // REVERSEME_DC_COLLAPSE_INLINES=1, or SetCollapseInlines(true) (`--collapse-inlines`)
void SetCollapseInlines(bool on);

// One scan of the module. `fns` are the function extents.
InlineScan ScanInlines(const Image& im, const std::vector<std::pair<uint32_t, uint32_t>>& fns, const InlineOptions& o = {});

} // namespace dc
