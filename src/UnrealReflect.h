#pragma once
#include "platform_compat.h"   // P8: shim first (after pragma-once), per port rules
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
#include "rm_config.h"         // P8: source of RM_NO_UNREAL (defined under RM_LINUX)

// The Unreal reflection verbs are pure static PE analysis and build on Linux too.
// The body is guarded by RM_NO_UNREAL (rm_config.h; 0 = enabled) so a build can
// still drop it; Cli.cpp guards its #include + verb dispatch the same way.
#if !RM_NO_UNREAL

// =============================================================================
// UnrealReflect.h  —  STATIC recovery of Unreal Engine 5 reflection data
//                     straight out of the on-disk PE.  No attach, no Ghidra,
//                     no running game.
//
// WHY THIS EXISTS
//   Most public UE tools that recover class layouts
//   (Dumper-7, UE4SS's CXXHeaderGenerator, UEDumper) read the *runtime*
//   reflection graph out of a live process: GUObjectArray -> UClass -> FProperty
//   -> Offset_Internal.  They need the game running and a hooked/injected
//   process.  A .usmap carries names, types and reflected ordering but NO
//   byte offsets and NO sizes.
//
//   Everything those tools read at runtime was PUT THERE by a static table that
//   UnrealHeaderTool emitted into .rdata/.data at compile time.  This verb reads
//   that table directly.  It therefore recovers, from the file alone, exactly the
//   thing the usmap is missing: PROPERTY OFFSETS, CLASS AND
//   STRUCT SIZES, AND ALIGNMENTS — plus per-bitfield BIT MASKS, which even a
//   runtime FProperty walk does not hand you directly.
//
// WHAT UHT ACTUALLY EMITS (UE 5.5; confirmed against this binary, see below)
//   For every UCLASS, UHT generates:
//       UClass* Z_Construct_UClass_AActor() {
//           if (!Info.OuterSingleton)
//               UECodeGen_Private::ConstructUClass(Info.OuterSingleton, ClassParams);
//           return Info.OuterSingleton;
//       }
//   so a single `call ConstructUClass` site exists per class, preceded by
//   `lea rdx, ClassParams` / `lea rcx, Info.OuterSingleton`.  Same shape for
//   ConstructUScriptStruct and ConstructUEnum.  Enumerating the call sites of
//   those three functions enumerates EVERY reflected type in the image.
//
// LAYOUTS IMPLEMENTED  (UE 5.5.x, x64, WITH_METADATA=0, WITH_RELOAD=0)
//   Every offset below was DERIVED FROM THIS BINARY and then cross-checked
//   against types whose true layout is public knowledge (FVector 24/8,
//   FTransform 96/16, FGuid 16/4, FColor 4/4, FHitResult 256/8, AActor 0x2D8/8,
//   AActor::NetCullDistanceSquared float @0x184, AActor::Owner TObjectPtr @0x158).
//   They are NOT copied from a header; where the observed layout disagrees with
//   the published UE struct declaration the OBSERVED one is used and said so.
//
//   UECodeGen_Private::FClassParams                                  (0x40)
//     +0x00 UClass* (*ClassNoRegisterFunc)()      == X::StaticClass
//     +0x08 const char* ClassConfigNameUTF8
//     +0x10 const FCppClassTypeInfoStatic* CppClassInfo
//     +0x18 UObject* (*const *DependencySingletonFuncArray)()
//     +0x20 const FClassFunctionLinkInfo* FunctionLinkArray
//     +0x28 const FPropertyParamsBase* const* PropertyArray
//     +0x30 const FImplementedInterfaceParams* ImplementedInterfaceArray
//     +0x38 uint32 bitfield: NumDependencySingletons:4, NumFunctions:11,
//                            NumProperties:11, NumImplementedInterfaces:6
//     +0x3C uint32 ClassFlags
//   FClassParams carries NO class name and NO size.  Both come from
//   ClassNoRegisterFunc -> X::GetPrivateStaticClass(), which calls
//   GetPrivateStaticClassBody(L"/Script/Pkg", L"Actor", ..., size, align, flags)
//   with the size/alignment as `mov dword ptr [rsp+0x20/0x28], imm32`.
//
//   FClassFunctionLinkInfo                                           (0x10)
//     +0x00 UFunction* (*CreateFuncPtr)()      +0x08 const char* FuncNameUTF8
//
//   FStructParams                                                    (0x38)
//     +0x00 OuterFunc  +0x08 SuperFunc  +0x10 StructOpsFunc
//     +0x18 const char* NameUTF8
//     +0x20 const FPropertyParamsBase* const* PropertyArray
//     +0x28 uint16 NumProperties   +0x2A uint16 SizeOf
//     +0x2C uint8  AlignOf         +0x30 uint32 ObjectFlags   +0x34 uint32 StructFlags
//     (SizeOf and SizeOfOuter are uint16 IN UE ITSELF, so a >64KB type wraps in the
//      engine's own table too; the verb reports the recovered value and says this.)
//     (NumProperties/SizeOf pack into one dword here; the published declaration
//      shows two int32s.  The packed reading is the one that reproduces FVector
//      24/3, FTransform 96/3, FHitResult 256/20 — so it is the one used.)
//
//   FEnumParams                                                      (0x30)
//     +0x00 OuterFunc  +0x08 DisplayNameFunc
//     +0x10 const char* NameUTF8   +0x18 const char* CppTypeUTF8
//     +0x20 const FEnumeratorParam* EnumeratorParams
//     +0x28 uint32 ObjectFlags     +0x2C int16  NumEnumerators
//   FEnumeratorParam                                                 (0x10)
//     +0x00 const char* NameUTF8   +0x08 int64 Value
//
//   FPropertyParamsBase / ...WithOffset  — common prefix of EVERY property kind
//     +0x00 const char* NameUTF8          +0x08 const char* RepNotifyFuncUTF8
//     +0x10 uint64 EPropertyFlags         +0x18 uint32 EPropertyGenFlags
//     +0x1C uint32 EObjectFlags           +0x20 SetterFunc   +0x28 GetterFunc
//     +0x30 uint16 ArrayDim
//     +0x32 uint16 Offset          <-- every kind EXCEPT Bool
//     +0x38 type-resolver fn       <-- Object/Class/Struct/Enum/Byte/Interface/
//                                      Delegate/SoftObject/... (0 for POD kinds)
//     +0x40 second resolver        <-- Class properties only (MetaClass, Class)
//   Bool is the exception, and the reason bitfields are recoverable at all:
//     +0x32 uint16 ElementSize     +0x34 uint16 SizeOfOuter (== sizeof(owner)!)
//     +0x38 void (*SetBitFunc)(void*)
//   SetBitFunc is a 2-instruction generated thunk — `or byte ptr [rcx+D], M ; ret`
//   for a bitfield, `mov byte ptr [rcx+D], 1 ; ret` for a native bool — so
//   decoding it yields the bool's BYTE OFFSET and its BIT MASK exactly.
//   SizeOfOuter additionally gives sizeof(owning class) as a SECOND, independent
//   reader; `ueclasses` compares it with the GetPrivateStaticClassBody immediate
//   and REPORTS any disagreement rather than picking a winner.
//
// HONESTY INVARIANTS (docs/TOOLING_PLAN.md)
//   * Nothing here is hardcoded to one build.  The three Construct* entry points
//     are DISCOVERED (see FindConstructors) by majority vote over registration
//     descriptors and then structurally validated; if discovery fails the verb
//     says so and exits nonzero rather than emitting a plausible-looking lie.
//   * Class names come from TWO independent readers — the
//     FClassRegisterCompiledInInfo table (prefixed, e.g. "AActor") and the
//     L"Actor" literal inside GetPrivateStaticClass (unprefixed).  Agreement is
//     counted and disagreements are printed.  Same for class size.
//   * A property whose kind byte is unknown, or whose SetBitFunc thunk does not
//     match a decodable form, is emitted as `unresolved` WITH the raw value —
//     never dropped, never guessed.
//   * Totals are always true totals.  --max caps printing and says it did.
//
// -----------------------------------------------------------------------------
// UE4 (SECOND GENERATION, ADDED LATER — see kUE4 layouts below)
//   UE4's UECodeGen_Private param structs are DIFFERENT STRUCTS, not the same
//   structs with a couple of fields moved, and UE4 has no static registration
//   table in .rdata at all.  Everything below was derived from
//   MCC-Win64-Shipping.exe the same way the UE5 layouts were derived — read out
//   of the binary, then checked against types whose UE4 layout is public
//   knowledge (FVector 12/4, FRotator 12/4, FTransform 48/16, FQuat 16/16,
//   FMatrix 64/16, FGuid 16/4, FColor 4/4, FLinearColor 16/4, FBox 28/4,
//   FHitResult 136/8, FIntPoint 8/4, FPlane 16/16, ENetRole's five enumerators).
//
//   REGISTRATION.  UE4 has no FClassRegisterCompiledInInfo array.  Each
//   generated .gen.cpp instead constructs a static FCompiledInDefer, which
//   inlines to a CALL:
//       UObjectCompiledInDefer      (Z_Construct_UClass_X, X::StaticClass,
//                                    L"AActor", L"/Script/Engine", ...)
//       UObjectCompiledInDeferStruct(Z_Construct_UScriptStruct_FX,
//                                    L"/Script/Engine", L"HitResult", ...)
//       UObjectCompiledInDeferEnum  (Z_Construct_UEnum_X, L"/Script/Engine",
//                                    L"ENetRole", ...)
//   so the registration "table" is a CALL SITE SET, and the three registrars are
//   DISCOVERED the same way the constructors are: census every call that has a
//   L"/Script/..." operand, then keep the targets whose argument shape fits.
//   The same census also discovers GetPrivateStaticClassBody (rcx = package,
//   rdx = unprefixed name, r8 = &PrivateStaticClass), which is where UE4 class
//   size comes from.
//
//   Z_Construct_* has the identical shape in both generations, so once a
//   registration row exists the rest of the pipeline is shared:
//       mov rax,[rip+Singleton] ; test ; jnz ; lea rdx,Params ; lea rcx,Singleton ; call ConstructU*
//   (verified: 4011/4011 UE4 Construct* sites in MCC have `lea rcx` immediately
//   before the call and the opening `mov rax,[rip+X]` loads that same X.)
//
//   UECodeGen_Private::FClassParams  (UE4, 0x58)
//     +0x00 ClassNoRegisterFunc          +0x08 DependencySingletonFuncArray
//     +0x10 uint32 NumDependencySingletons   +0x14 uint32 ClassFlags
//     +0x18 FunctionLinkArray            +0x20 int32 NumFunctions
//     +0x28 PropertyArray                +0x30 int32 NumProperties
//     +0x38 const char* ClassConfigNameUTF8
//     +0x40 const FCppClassTypeInfoStatic* CppClassInfo
//     +0x48 ImplementedInterfaceArray    +0x50 int32 NumImplementedInterfaces
//   (UE5 packs the four counts into one bitfield dword at +0x38 and puts the
//    config name at +0x08; nothing lines up between the two.)
//
//   UE4 GetPrivateStaticClassBody has NO alignment parameter — the stack args are
//   [rsp+0x20] = sizeof(Class), [rsp+0x28] = StaticClassFlags.  So for UE4 the
//   verb reports class SIZE and reports class ALIGNMENT as NOT AVAILABLE rather
//   than printing the class-flags dword as if it were an alignment.
//
//   FStructParams (UE4, 0x48)
//     +0x00 OuterFunc  +0x08 SuperFunc  +0x10 StructOpsFunc  +0x18 NameUTF8
//     +0x20 uint32 ObjectFlags (always 0x45)  +0x24 uint32 StructFlags
//     +0x28 SIZE_T SizeOf      +0x30 SIZE_T AlignOf
//     +0x38 PropertyArray      +0x40 int32 NumProperties
//   SizeOf/AlignOf are full SIZE_T here, so unlike UE5 a >64KB struct does NOT
//   wrap.
//
//   FEnumParams (UE4, 0x48)
//     +0x00 OuterFunc  +0x08 DisplayNameFunc  +0x10 NameUTF8
//     +0x18 uint32 ObjectFlags (0x45)   +0x20 (unused, 0 in every enum seen)
//     +0x28 uint8 CppForm (0 Regular / 1 Namespaced / 2 EnumClass)
//     +0x30 CppTypeUTF8  +0x38 EnumeratorParams  +0x40 int32 NumEnumerators
//   FEnumeratorParam is { const char*, int64 } in both generations.
//
//   FPropertyParamsBase (UE4, 0x30) / ...WithOffset (0x38)
//     +0x00 uint32 EPropertyGenFlags     +0x08 const char* NameUTF8
//     +0x10 uint32 EObjectFlags (0x45)   +0x18 uint64 EPropertyFlags
//     +0x20 int32 ArrayDim               +0x28 const char* RepNotifyFuncUTF8
//     +0x30 uint16 Offset        <-- every kind EXCEPT Bool
//     +0x38 type-resolver fn     +0x40 second resolver (Class properties)
//   Bool again is the exception:
//     +0x30 uint32 ElementSize   +0x34 uint32 native-bool marker
//     +0x38 SIZE_T SizeOfOuter   +0x40 void (*SetBitFunc)(void*)
//   The kind numbering (EPropertyGenFlags) is the SAME in both generations, but
//   UE4 does not set the 0x40 bit for native bools — it uses the separate dword
//   at +0x34, and the verb cross-checks that dword against the decoded thunk.
//   UE4 additionally emits `bts dword [rcx+D], bit` for some bitfields, which the
//   UE5 thunk decoder never saw; that form is decoded here for both generations.
//
//   ORDERING.  UE5 walks PropertyArray in REVERSE, so container inners PRECEDE
//   their owner in file order.  UE4 walks it FORWARD, so inners FOLLOW their
//   owner (verified 530 owner-then-inner vs 1 the other way in MCC).  Getting
//   this backwards mislabels which property is the inner of which container, so
//   the pairing direction is per-generation, not a guess.
//
// Included from Cli.cpp AFTER PeGeom/LoadPeGeom exist.  Depends on nothing else
// (no capstone, no analyzer) so it cannot disagree with another verb by drifting.
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <sstream>
#include <iostream>

namespace uerefl {

// ---------------------------------------------------------------- image access
struct Img {
    const PeGeom* g = nullptr;
    uint64_t base = 0;
    uint32_t imgSize = 0;
    // segment ranges by class
    std::vector<std::pair<uint32_t, uint32_t>> exec, ro, rw;

    bool inAny(const std::vector<std::pair<uint32_t, uint32_t>>& v, uint32_t r) const {
        for (auto& s : v) if (r >= s.first && r < s.second) return true;
        return false;
    }
    bool isExec(uint32_t r) const { return inAny(exec, r); }
    bool isRo(uint32_t r)   const { return inAny(ro, r); }
    bool isRw(uint32_t r)   const { return inAny(rw, r); }
    bool isData(uint32_t r) const { return isRo(r) || isRw(r); }

    // read n bytes at rva; false if outside raw data (BSS or past end)
    bool rd(uint32_t rva, void* dst, size_t n) const {
        long long fo = g->fileOffOf(rva);
        if (fo < 0) return false;
        if ((size_t)fo + n > g->img.size()) return false;
        memcpy(dst, &g->img[(size_t)fo], n);
        return true;
    }
    uint8_t  u8 (uint32_t r) const { uint8_t  v = 0; rd(r, &v, 1); return v; }
    uint16_t u16(uint32_t r) const { uint16_t v = 0; rd(r, &v, 2); return v; }
    uint32_t u32(uint32_t r) const { uint32_t v = 0; rd(r, &v, 4); return v; }
    uint64_t u64(uint32_t r) const { uint64_t v = 0; rd(r, &v, 8); return v; }
    int32_t  i32(uint32_t r) const { int32_t  v = 0; rd(r, &v, 4); return v; }
    int64_t  i64(uint32_t r) const { int64_t  v = 0; rd(r, &v, 8); return v; }

    // qword at rva interpreted as an in-image pointer -> rva, or 0 (null) / UINT32_MAX (not ours)
    uint32_t ptr(uint32_t r) const {
        uint64_t v = 0;
        if (!rd(r, &v, 8)) return 0xFFFFFFFFu;
        if (v == 0) return 0;
        if (v >= base && v < base + imgSize) return (uint32_t)(v - base);
        return 0xFFFFFFFFu;
    }
    bool ptrOk(uint32_t p) const { return p != 0 && p != 0xFFFFFFFFu; }

    // NUL-terminated ANSI string; returns empty and false when not a clean C identifier-ish string
    bool ansi(uint32_t rva, std::string& out, size_t maxLen = 256) const {
        out.clear();
        if (!ptrOk(rva)) return false;
        long long fo = g->fileOffOf(rva);
        if (fo < 0) return false;
        for (size_t i = 0; i < maxLen && (size_t)fo + i < g->img.size(); ++i) {
            uint8_t c = g->img[(size_t)fo + i];
            if (c == 0) return true;
            if (c < 0x20 || c > 0x7e) { out.clear(); return false; }
            out.push_back((char)c);
        }
        out.clear(); return false;
    }
    bool wide(uint32_t rva, std::string& out, size_t maxLen = 256) const {
        out.clear();
        if (!ptrOk(rva)) return false;
        long long fo = g->fileOffOf(rva);
        if (fo < 0) return false;
        for (size_t i = 0; i < maxLen && (size_t)fo + i * 2 + 1 < g->img.size(); ++i) {
            uint16_t c = (uint16_t)(g->img[(size_t)fo + i * 2] | (g->img[(size_t)fo + i * 2 + 1] << 8));
            if (c == 0) return true;
            if (c < 0x20 || c > 0x7e) { out.clear(); return false; }
            out.push_back((char)c);
        }
        out.clear(); return false;
    }
};

static bool IsIdent(const std::string& s) {
    if (s.empty() || s.size() > 200) return false;
    if (!(isalpha((unsigned char)s[0]) || s[0] == '_')) return false;
    for (char c : s) if (!(isalnum((unsigned char)c) || c == '_')) return false;
    return true;
}

static void BuildSegs(Img& im, const PeGeom& g) {
    im.g = &g; im.base = g.base;
    uint32_t hi = 0;
    for (auto& s : g.secs) {
        uint32_t span = s.vs ? s.vs : s.rs;
        if (s.va > 0x7FFFFFFFu || span > 0x7FFFFFFFu - s.va) continue;      // a damaged table: no image is that large
        uint32_t a = s.va, b = s.va + span;
        hi = (std::max)(hi, b);
        if (!(s.ch & 0x80000000u) || (s.ch & 0x20000000u)) {                // code and constants are in the file; a cut file holds fewer
            const size_t have = s.rp < g.img.size() ? g.img.size() - s.rp : 0;
            if (have < span) b = a + (uint32_t)have;
            if (b == a) continue;
        }
        if (s.ch & 0x20000000u)      im.exec.push_back({ a, b });
        else if (s.ch & 0x80000000u) im.rw.push_back({ a, b });
        else                         im.ro.push_back({ a, b });
    }
    im.imgSize = hi;
}

// ---------------------------------------------------------------- x64 mini-decode
// We only need three idioms, so we pattern-match them instead of pulling in a
// disassembler.  Each returns false when the bytes are not that idiom — there is
// no "best effort" reading that could silently produce a wrong address.

// `lea reg, [rip+rel32]` for reg in {rcx=0x0d, rdx=0x15, r8=0x05|REX.WR, rax=0x05}
// Returns the target rva. modrmReg is the /r nibble encoding we matched.
struct RipLea { uint32_t at = 0, target = 0; uint8_t reg = 0xff; uint8_t len = 0; };
static bool DecodeRipLea(const Img& im, uint32_t rva, RipLea& out) {
    uint8_t b[7];
    if (!im.rd(rva, b, 7)) return false;
    uint8_t rex = 0, i = 0;
    if ((b[0] & 0xF0) == 0x40) { rex = b[0]; i = 1; if (!im.rd(rva, b, 7)) return false; }
    if (i + 6 > 7) return false;
    if (b[i] != 0x8D) return false;
    uint8_t modrm = b[i + 1];
    if ((modrm & 0xC7) != 0x05) return false;          // mod=00, rm=101 => RIP-relative
    int32_t rel = 0; memcpy(&rel, &b[i + 2], 4);
    out.at = rva;
    out.len = (uint8_t)(i + 6);
    out.reg = (uint8_t)(((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0));
    out.target = (uint32_t)((int64_t)rva + out.len + rel);
    return true;
}

// `mov rax, qword ptr [rip+rel32]`  (48 8B 05 rel32)
static bool DecodeRipMovLoad(const Img& im, uint32_t rva, uint32_t& target) {
    uint8_t b[7];
    if (!im.rd(rva, b, 7)) return false;
    if (b[0] != 0x48 || b[1] != 0x8B || (b[2] & 0xC7) != 0x05) return false;
    int32_t rel = 0; memcpy(&rel, &b[3], 4);
    target = (uint32_t)((int64_t)rva + 7 + rel);
    return true;
}

// `call rel32` / `jmp rel32`
static bool DecodeRel32(const Img& im, uint32_t rva, uint8_t opcode, uint32_t& target) {
    uint8_t b[5];
    if (!im.rd(rva, b, 5)) return false;
    if (b[0] != opcode) return false;
    int32_t rel = 0; memcpy(&rel, &b[1], 4);
    target = (uint32_t)((int64_t)rva + 5 + rel);
    return true;
}

// ---------------------------------------------------------------- model
enum PropKind : uint8_t {
    PK_Byte = 0x00, PK_Int8, PK_Int16, PK_Int, PK_Int64, PK_UInt16, PK_UInt32, PK_UInt64,
    PK_UnsizedInt, PK_UnsizedUInt, PK_Float, PK_Double, PK_Bool, PK_SoftClass, PK_WeakObject,
    PK_LazyObject, PK_SoftObject, PK_Class, PK_Object, PK_Interface, PK_Name, PK_Str,
    PK_Array, PK_Map, PK_Set, PK_Struct, PK_Delegate, PK_InlineMulticastDelegate,
    PK_SparseMulticastDelegate, PK_Text, PK_Enum, PK_FieldPath,
    PK_LWCReal = 0x20, PK_Optional = 0x21, PK_VerseValue = 0x22
};
static const char* kPropKind[] = {
    "Byte","Int8","Int16","Int","Int64","UInt16","UInt32","UInt64","UnsizedInt","UnsizedUInt",
    "Float","Double","Bool","SoftClass","WeakObject","LazyObject","SoftObject","Class","Object",
    "Interface","Name","Str","Array","Map","Set","Struct","Delegate","InlineMulticastDelegate",
    "SparseMulticastDelegate","Text","Enum","FieldPath","LWCReal","Optional","VerseValue"
};
static const uint32_t kPropKindCount = (uint32_t)(sizeof(kPropKind) / sizeof(kPropKind[0]));
// 0x40 is NativeBool on a Bool descriptor and ObjectPtr on an object-ish one.
static const uint32_t kGenFlagMask = 0x3Fu;
static const uint32_t kGenFlagPtrBit = 0x40u;

// how many following descriptors a container consumes as its inner property(ies).
// UE walks PropertyArray in REVERSE, so in file order the inners PRECEDE their owner.
// Which kinds carry a type-resolver function pointer at +0x38.  Reading +0x38 on a
// kind that has none reads the NEXT descriptor and invents a type reference — that
// bug shipped for about ten minutes and is exactly what this table prevents.
static bool HasResolver(uint32_t kind) {
    switch (kind) {
    case PK_Byte: case PK_SoftClass: case PK_WeakObject: case PK_LazyObject:
    case PK_SoftObject: case PK_Class: case PK_Object: case PK_Interface:
    case PK_Struct: case PK_Delegate: case PK_InlineMulticastDelegate:
    case PK_SparseMulticastDelegate: case PK_Enum: case PK_FieldPath: return true;
    default: return false;
    }
}
static int InnerCount(uint32_t kind) {
    switch (kind) {
    case PK_Array: case PK_Set: case PK_Optional: case PK_Enum: return 1;
    case PK_Map: return 2;
    default: return 0;
    }
}

// which UECodeGen_Private generation the image was built with
enum EngineGen : int { GEN_UE5 = 0, GEN_UE4 = 1 };

// UE5's records changed twice. Where each field sits, for the three forms; a "w" is the field's width in bytes.
// 5.5 was checked on a real game; 5.0 and 5.1 follow the engine's published declarations and were checked on test files
// built from them (tests/unreal.sh), which the notes say when such a file is read.
struct Ue5Layout {
    const char* name; bool checked;
    uint32_t dim, off, offW, type, type2;                          // FPropertyParams; accessors when acc != 0
    uint32_t acc, elem, outer, outerW, setBit;                     // ... and FBoolPropertyParams
    bool counts32; uint32_t classFlags;                            // FClassParams: four int32 counts, or one bitfield
    uint32_t sSize, sSizeW, sAlign, sAlignW, sProps, sN, sNW, sObj, sFlags;   // FStructParams
    uint32_t eN, eObj;                                             // FEnumParams
};
static const Ue5Layout kUe5Layouts[] = {
    { "5.3 and later", true,  0x30, 0x32, 2, 0x38, 0x40,  0x20, 0x32, 0x34, 2, 0x38,  false, 0x3C,
      0x2A, 2, 0x2C, 1, 0x20, 0x28, 2, 0x30, 0x34,  0x2C, 0x28 },
    { "5.1 and 5.2",   false, 0x20, 0x38, 4, 0x40, 0x48,  0x28, 0x38, 0x40, 8, 0x48,  true, 0x48,
      0x20, 8, 0x28, 8, 0x30, 0x38, 4, 0x3C, 0x40,  0x28, 0x2C },
    { "5.0",           false, 0x20, 0x24, 4, 0x28, 0x30,  0,    0x24, 0x28, 8, 0x30,  true, 0x48,
      0x20, 8, 0x28, 8, 0x30, 0x38, 4, 0x3C, 0x40,  0x28, 0x2C },
};
// FFunctionParams changes on its own: 5.7 dropped two name pointers.
struct FnLayout { uint32_t name, flags, props, n, nW, obj; };
static const FnLayout kUe5Fn[] = { { 0x10, 0x38, 0x28, 0x30, 2, 0x34 }, { 0x10, 0x40, 0x30, 0x38, 4, 0x3C }, { 0x10, 0x28, 0x18, 0x20, 2, 0x24 } };
static const FnLayout kUe4Fn = { 0x08, 0x20, 0x30, 0x38, 4, 0x10 };
static const char* GenLabel(int g) { return g == GEN_UE4 ? "UE4" : "UE5"; }

// ---- flag decoding -------------------------------------------------------
// The EFunctionFlags / EClassFlags / EStructFlags / EPropertyFlags values are
// stable across every modern UE version, so the names are safe to print. Unknown
// bits are never dropped: whatever is left over after the named bits is appended
// as `|0x...` so the raw value is always reconstructable from the decoded string.
struct FlagName { uint64_t bit; const char* name; };
static std::string JoinFlags(uint64_t v, const FlagName* tbl, size_t n) {
    std::string s; uint64_t left = v;
    for (size_t i = 0; i < n; ++i)
        if (v & tbl[i].bit) { if (!s.empty()) s += "|"; s += tbl[i].name; left &= ~tbl[i].bit; }
    if (left) { char t[24]; snprintf(t, sizeof(t), "%s0x%llX", s.empty() ? "" : "|", (unsigned long long)left); s += t; }
    if (s.empty()) s = "none";
    return s;
}
// EPropertyFlags bits the signature logic needs (also used by the decoder below).
enum : uint64_t {
    CPF_ConstParm = 0x2, CPF_Parm = 0x80, CPF_OutParm = 0x100, CPF_ReturnParm = 0x400,
    CPF_ReferenceParm = 0x8000000,
};
static const FlagName kFuncFlags[] = {
    {0x1,"Final"},{0x2,"RequiredAPI"},{0x4,"BlueprintAuthorityOnly"},{0x8,"BlueprintCosmetic"},
    {0x40,"Net"},{0x80,"NetReliable"},{0x100,"NetRequest"},{0x200,"Exec"},{0x400,"Native"},
    {0x800,"Event"},{0x1000,"NetResponse"},{0x2000,"Static"},{0x4000,"NetMulticast"},
    {0x8000,"UbergraphFunction"},{0x10000,"MulticastDelegate"},{0x20000,"Public"},{0x40000,"Private"},
    {0x80000,"Protected"},{0x100000,"Delegate"},{0x200000,"NetServer"},{0x400000,"HasOutParms"},
    {0x800000,"HasDefaults"},{0x1000000,"NetClient"},{0x2000000,"DLLImport"},{0x4000000,"BlueprintCallable"},
    {0x8000000,"BlueprintEvent"},{0x10000000,"BlueprintPure"},{0x20000000,"EditorOnly"},{0x40000000,"Const"},
    {0x80000000,"NetValidate"},
};
static const FlagName kClassFlags[] = {
    {0x1,"Abstract"},{0x2,"DefaultConfig"},{0x4,"Config"},{0x8,"Transient"},{0x10,"Optional"},
    {0x20,"MatchedSerializers"},{0x40,"ProjectUserConfig"},{0x80,"Native"},{0x200,"NotPlaceable"},
    {0x400,"PerObjectConfig"},{0x800,"ReplicationDataIsSetUp"},{0x1000,"EditInlineNew"},
    {0x2000,"CollapseCategories"},{0x4000,"Interface"},{0x10000,"Const"},{0x20000,"NeedsDeferredDependencyLoading"},
    {0x40000,"CompiledFromBlueprint"},{0x80000,"MinimalAPI"},{0x100000,"RequiredAPI"},{0x200000,"DefaultToInstanced"},
    {0x400000,"TokenStreamAssembled"},{0x800000,"HasInstancedReference"},{0x1000000,"Hidden"},{0x2000000,"Deprecated"},
    {0x4000000,"HideDropDown"},{0x8000000,"GlobalUserConfig"},{0x10000000,"Intrinsic"},{0x20000000,"Constructed"},
    {0x40000000,"ConfigDoNotCheckDefaults"},{0x80000000,"NewerVersionExists"},
};
static const FlagName kStructFlags[] = {
    {0x1,"Native"},{0x2,"IdenticalNative"},{0x4,"HasInstancedReference"},{0x8,"NoExport"},{0x10,"Atomic"},
    {0x20,"Immutable"},{0x40,"AddStructReferencedObjects"},{0x200,"RequiredAPI"},{0x400,"NetSerializeNative"},
    {0x800,"SerializeNative"},{0x1000,"CopyNative"},{0x2000,"IsPlainOldData"},{0x4000,"NoDestructor"},
    {0x8000,"ZeroConstructor"},{0x10000,"ExportTextItemNative"},{0x20000,"ImportTextItemNative"},
    {0x40000,"PostSerializeNative"},{0x80000,"SerializeFromMismatchedTag"},{0x100000,"NetDeltaSerializeNative"},
    {0x200000,"PostScriptConstruct"},{0x400000,"NetSharedSerialization"},{0x800000,"Trashed"},
};
static const FlagName kPropFlags[] = {
    {0x1,"Edit"},{0x2,"ConstParm"},{0x4,"BlueprintVisible"},{0x8,"ExportObject"},{0x10,"BlueprintReadOnly"},
    {0x20,"Net"},{0x40,"EditFixedSize"},{0x80,"Parm"},{0x100,"OutParm"},{0x200,"ZeroConstructor"},
    {0x400,"ReturnParm"},{0x800,"DisableEditOnTemplate"},{0x2000,"Transient"},{0x4000,"Config"},
    {0x10000,"DisableEditOnInstance"},{0x20000,"EditConst"},{0x40000,"GlobalConfig"},{0x80000,"InstancedReference"},
    {0x200000,"DuplicateTransient"},{0x1000000,"SaveGame"},{0x2000000,"NoClear"},{0x8000000,"ReferenceParm"},
    {0x10000000,"BlueprintAssignable"},{0x20000000,"Deprecated"},{0x40000000,"IsPlainOldData"},{0x80000000,"RepSkip"},
    {0x100000000ull,"RepNotify"},{0x200000000ull,"Interp"},{0x400000000ull,"NonTransactional"},{0x800000000ull,"EditorOnly"},
    {0x1000000000ull,"NoDestructor"},{0x4000000000ull,"AutoWeak"},{0x8000000000ull,"ContainsInstancedReference"},
    {0x10000000000ull,"AssetRegistrySearchable"},{0x20000000000ull,"SimpleDisplay"},{0x40000000000ull,"AdvancedDisplay"},
    {0x80000000000ull,"Protected"},{0x100000000000ull,"BlueprintCallable"},{0x200000000000ull,"BlueprintAuthorityOnly"},
    {0x400000000000ull,"TextExportTransient"},{0x800000000000ull,"NonPIEDuplicateTransient"},{0x1000000000000ull,"ExposeOnSpawn"},
    {0x2000000000000ull,"PersistentInstance"},{0x4000000000000ull,"UObjectWrapper"},{0x8000000000000ull,"HasGetValueTypeHash"},
    {0x10000000000000ull,"NativeAccessSpecifierPublic"},{0x20000000000000ull,"NativeAccessSpecifierProtected"},
    {0x40000000000000ull,"NativeAccessSpecifierPrivate"},{0x80000000000000ull,"SkipSerialization"},
};
static std::string FuncFlagsStr(uint32_t f)  { return JoinFlags(f, kFuncFlags,  sizeof(kFuncFlags)/sizeof(*kFuncFlags)); }
static std::string ClassFlagsStr(uint32_t f) { return JoinFlags(f, kClassFlags, sizeof(kClassFlags)/sizeof(*kClassFlags)); }
static std::string StructFlagsStr(uint32_t f){ return JoinFlags(f, kStructFlags,sizeof(kStructFlags)/sizeof(*kStructFlags)); }
static std::string PropFlagsStr(uint64_t f)  { return JoinFlags(f, kPropFlags, sizeof(kPropFlags)/sizeof(*kPropFlags)); }

struct Prop {
    uint32_t rva = 0;
    std::string name;
    std::string repNotify;
    uint64_t propFlags = 0;
    uint32_t gen = 0;             // raw EPropertyGenFlags
    uint32_t kind = 0;            // gen & 0x3F
    bool     ptrBit = false;
    uint32_t objFlags = 0;
    uint16_t arrayDim = 1;
    bool     offsetKnown = false;
    uint32_t offset = 0;
    // bool-only
    bool     isBool = false;
    uint16_t elemSize = 0;
    uint32_t sizeOfOuter = 0;
    uint32_t setBitFn = 0;
    uint8_t  bitMask = 0;
    bool     nativeBool = false;
    uint32_t nativeBoolField = 0;  // UE4 only: the +0x34 dword that marks a native bool
    const char* boolHow = "unresolved";   // "or-thunk" | "mov-thunk" | "unresolved"
    // type reference
    uint32_t typeFn = 0, typeFn2 = 0;
    std::string typeName, typeName2;
    bool     unresolvedKind = false;
    int      innerOf = -1;        // index of the container that owns this inner, else -1
};

struct UFunc {
    uint32_t ctor = 0;            // Z_Construct_UFunction_X  (CreateFuncPtr)
    std::string name;
    uint32_t params = 0;          // FFunctionParams rva (0 = signature not recovered)
    uint32_t funcFlags = 0;       // EFunctionFlags
    bool haveSig = false;
    std::vector<Prop> sig;        // parameters + return (return carries CPF_ReturnParm)
    uint32_t nativeFn = 0;        // UFunction::Func, the native exec thunk (for hooking); 0 if not found
    bool nativeAmbiguous = false; // name string is pooled across classes -> exec could not be disambiguated
};

// One implemented interface: the interface class name and the offset of its vtable
// pointer inside the owning object (FImplementedInterfaceParams).
struct UIface { std::string name; uint32_t typeFn = 0; int32_t offset = 0; bool offsetKnown = false; };

struct UClassRec {
    uint32_t site = 0;            // the `call ConstructUClass`
    uint32_t ctor = 0;            // Z_Construct_UClass_X  (owning fn start)
    uint32_t params = 0;          // FClassParams
    uint32_t infoRva = 0;         // &Info.OuterSingleton in .data
    uint32_t staticClassFn = 0;   // X::StaticClass
    std::string name;             // prefixed, from the registration table
    const char* nameHow = "none"; // "regtable" | "staticclass-literal" | "none"
    std::string nameFromLiteral;  // unprefixed, from GetPrivateStaticClassBody
    std::string package;
    std::string config;
    uint32_t classFlags = 0;
    uint32_t nDeps = 0, nFuncs = 0, nProps = 0, nIfaces = 0;
    uint32_t depsArr = 0, funcArr = 0, propArr = 0, ifaceArr = 0;
    std::string super;            // from DependencySingletonFuncArray[0]
    uint32_t superCtor = 0;
    // size / alignment, two independent readers
    bool sizeFromBody = false;  uint32_t sizeBody = 0, alignBody = 0;
    bool sizeFromBool = false;  uint32_t sizeBool = 0;
    bool sizeDisagree = false;
    bool alignKnown = false;      // false on UE4: GetPrivateStaticClassBody has no align arg
    std::vector<Prop>  props;
    std::vector<UFunc> funcs;
    std::vector<UIface> ifaces;
};

struct UStructRec {
    uint32_t site = 0, ctor = 0, params = 0;
    std::string name;
    uint32_t superFn = 0; std::string super;
    uint32_t sizeOf = 0, alignOf = 0, structFlags = 0, objFlags = 0;
    uint32_t nProps = 0, propArr = 0;
    std::vector<Prop> props;
};

struct UEnumRec {
    uint32_t site = 0, ctor = 0, params = 0;
    std::string name, cppType;
    uint32_t objFlags = 0, n = 0, arr = 0;
    std::vector<std::pair<std::string, int64_t>> values;
};

// ---------------------------------------------------------------- context
struct Ctx {
    PeGeom g;
    Img im;
    // .pdata function starts (sorted) for site -> owning function
    std::vector<uint32_t> fnStarts;
    // discovered entry points
    uint32_t ctorClass = 0, ctorStruct = 0, ctorEnum = 0;
    std::string discoveryNote;
    // engine generation + the UE4-only discovered helpers
    int gen = GEN_UE5;
    const Ue5Layout* lay = &kUe5Layouts[0];
    const FnLayout* fn = &kUe5Fn[0];
    std::string genNote;
    uint32_t gpscb = 0;              // UE4: GetPrivateStaticClassBody
    uint32_t deferCls = 0, deferSE = 0;   // UE4: the two registrar shapes
    // EPropertyGenFlags gained SparseMulticastDelegate at value 28 partway through UE4's
    // life, which slides Text/Enum/FieldPath by one.  Which numbering this image uses is
    // DETECTED (see DetectKindShift) — getting it wrong renames every enum property "Text".
    int kindShift = 0;
    std::string kindNote;
    // name maps
    std::map<uint32_t, std::string> fnToType;   // Z_Construct_* / StaticClass -> type name
    std::map<uint32_t, std::string> infoToType; // registration info .data rva -> type name
    // native exec thunks (UFunction::Func), recovered from FNameNativePtrPair arrays and keyed by
    // the shared name-string rva; a name string pooled across classes maps to >1 exec and is dropped.
    std::map<uint32_t, uint32_t> nativeByNameRva;
    std::set<uint32_t> nativeAmbiguous;
    bool nativeMapBuilt = false;
    // results
    std::vector<UClassRec>  classes;
    std::vector<UStructRec> structs;
    std::vector<UEnumRec>   enums;
    // stats
    uint32_t classSitesNoParams = 0, structSitesNoParams = 0, enumSitesNoParams = 0;
    uint32_t namedByRegTable = 0, namedByLiteral = 0, unnamedClasses = 0;
    uint32_t nameAgree = 0, nameDisagree = 0;
    uint32_t sizeBoth = 0, sizeAgree = 0;
    uint32_t propsUnresolvedKind = 0, boolsUnresolved = 0;
    uint32_t boolNativeAgree = 0, boolNativeDisagree = 0;   // UE4: +0x34 marker vs decoded thunk
    std::vector<std::string> nameDisagreements;
    // internal-consistency audit (computed for every generation, see AuditCounts)
    uint32_t auOffChecked = 0, auOffOverflow = 0;
    uint32_t auOrderChecked = 0, auOrderBroken = 0;
    uint32_t auMaskChecked = 0, auMaskMulti = 0;
    uint32_t auSuperChecked = 0, auSuperUnresolved = 0;
    uint32_t auStructChecked = 0, auStructOverflow = 0;
    std::vector<std::string> auExamples;
};

// ---- .pdata --------------------------------------------------------------
static void LoadPdata(Ctx& c) {
    const PeGeom& g = c.g;
    if (g.img.size() < 0x200) return;
    uint32_t e_lfanew = 0; memcpy(&e_lfanew, &g.img[0x3C], 4);
    if ((size_t)e_lfanew + 0xF8 > g.img.size()) return;
    size_t opt = (size_t)e_lfanew + 0x18;
    uint16_t magic = 0; memcpy(&magic, &g.img[opt], 2);
    if (magic != 0x20B) return;
    size_t dd = opt + 112;               // DataDirectory[0] for PE32+
    uint32_t excRva = 0, excSz = 0;
    memcpy(&excRva, &g.img[dd + 3 * 8 + 0], 4);
    memcpy(&excSz, &g.img[dd + 3 * 8 + 4], 4);
    if (!excRva || !excSz) return;
    long long fo = g.fileOffOf(excRva);
    if (fo < 0) return;
    size_t n = excSz / 12;
    c.fnStarts.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        size_t p = (size_t)fo + i * 12;
        if (p + 12 > g.img.size()) break;
        uint32_t b = 0; memcpy(&b, &g.img[p], 4);
        if (b) c.fnStarts.push_back(b);
    }
    std::sort(c.fnStarts.begin(), c.fnStarts.end());
    c.fnStarts.erase(std::unique(c.fnStarts.begin(), c.fnStarts.end()), c.fnStarts.end());
}
static uint32_t OwnerFn(const Ctx& c, uint32_t rva) {
    if (c.fnStarts.empty()) return 0;
    auto it = std::upper_bound(c.fnStarts.begin(), c.fnStarts.end(), rva);
    if (it == c.fnStarts.begin()) return 0;
    return *(--it);
}

// ---- scan every `call rel32` in executable sections -----------------------
static void ScanCalls(const Ctx& c, std::map<uint32_t, std::vector<uint32_t>>& out,
    const std::set<uint32_t>& wanted) {
    const Img& im = c.im;
    for (auto& s : im.exec) {
        long long fo = c.g.fileOffOf(s.first);
        if (fo < 0) continue;
        size_t span = (size_t)(s.second - s.first);
        if ((size_t)fo + span > c.g.img.size()) span = c.g.img.size() - (size_t)fo;
        const uint8_t* p = &c.g.img[(size_t)fo];
        for (size_t i = 0; i + 5 <= span; ++i) {
            if (p[i] != 0xE8) continue;
            int32_t rel = 0; memcpy(&rel, &p[i + 1], 4);
            uint32_t site = s.first + (uint32_t)i;
            uint32_t tgt = (uint32_t)((int64_t)site + 5 + rel);
            if (wanted.count(tgt)) out[tgt].push_back(site);
        }
    }
}

// ---- recover (params, info) from a Construct* call site -------------------
// The two `lea`s immediately precede the call.  We walk forward from a small
// window start so instruction boundaries are honest rather than scanning back.
static void RecoverArgs(const Img& im, uint32_t site, uint32_t& params, uint32_t& info) {
    params = 0; info = 0;
    uint32_t lo = site > 0x40 ? site - 0x40 : 0;
    for (uint32_t r = lo; r < site; ) {
        RipLea L;
        if (DecodeRipLea(im, r, L) && L.at + L.len <= site) {
            if (L.reg == 2)      params = L.target;   // rdx
            else if (L.reg == 1) info = L.target;     // rcx
            r += L.len; continue;
        }
        ++r;
    }
}

// Same walk, but also recovering r8 / r9 — UE4's registrars pass the type name
// and the package there.  Registers are the /r encoding widened by REX.R, so
// rcx=1, rdx=2, r8=8, r9=9.
static void RecoverArgs4(const Img& im, uint32_t site, uint32_t reg[16], uint32_t window = 0x60) {
    for (int i = 0; i < 16; ++i) reg[i] = 0;
    uint32_t lo = site > window ? site - window : 0;
    for (uint32_t r = lo; r < site; ) {
        RipLea L;
        if (DecodeRipLea(im, r, L) && L.at + L.len <= site) {
            if (L.reg < 16) reg[L.reg] = L.target;
            r += L.len; continue;
        }
        ++r;
    }
}

// ---- discover the three Construct* entry points --------------------------
// Registration descriptors are laid out by UHT as
//   FClassRegisterCompiledInInfo  { OuterRegister, InnerRegister, TCHAR* Name, Info*, Version } (0x30)
//   FStructRegisterCompiledInInfo { OuterRegister, CreateCppStructOps, TCHAR* Name, Info*, Version } (0x30)
//   FEnumRegisterCompiledInInfo   { OuterRegister, TCHAR* Name, Info*, Version } (0x20)
// We scan read-only data for both shapes, take each OuterRegister's single
// `call rel32`, and let the majority decide which target is which Construct*.
// Then we CONFIRM by structurally validating the descriptor each caller passes.
struct RegRow { uint32_t at = 0, outer = 0, inner = 0, info = 0; std::string name, pkg; bool enumShape = false; };

static void ScanRegRows(const Ctx& c, std::vector<RegRow>& rows) {
    const Img& im = c.im;
    for (auto& s : im.ro) {
        for (uint32_t r = (s.first + 7) & ~7u; r + 0x30 <= s.second; r += 8) {
            uint32_t p0 = im.ptr(r), p1 = im.ptr(r + 8), p2 = im.ptr(r + 0x10), p3 = im.ptr(r + 0x18);
            std::string w;
            if (im.ptrOk(p0) && im.isExec(p0) && im.ptrOk(p1) && im.isExec(p1) &&
                im.ptrOk(p2) && im.isRo(p2) && im.ptrOk(p3) && im.isRw(p3) &&
                im.wide(p2, w) && IsIdent(w)) {
                RegRow rr; rr.at = r; rr.outer = p0; rr.inner = p1; rr.info = p3; rr.name = w;
                rows.push_back(rr); r += 0x28; continue;
            }
            if (im.ptrOk(p0) && im.isExec(p0) && im.ptrOk(p1) && im.isRo(p1) &&
                im.ptrOk(p2) && im.isRw(p2) && im.wide(p1, w) && IsIdent(w)) {
                RegRow rr; rr.at = r; rr.outer = p0; rr.info = p2; rr.name = w; rr.enumShape = true;
                rows.push_back(rr); r += 0x18; continue;
            }
        }
    }
}

// Find the `call ConstructU*` inside a tiny Z_Construct_* function.
// Anchoring on a bare 0xE8 byte is WRONG — a rel32 displacement inside a
// preceding `lea` contains 0xE8 often enough to pick the wrong call and it did.
// The reliable anchor is the second argument: `lea rcx, [rip+Info(+8)]` is
// immediately followed by the call, and Info comes from the registration row,
// so there is nothing to guess.
static bool CtorCallIn(const Img& im, uint32_t fn, uint32_t info, uint32_t limit,
    uint32_t& site, uint32_t& target) {
    for (uint32_t r = fn; r < fn + limit; ) {
        RipLea L;
        if (DecodeRipLea(im, r, L)) {
            if (L.reg == 1 && (L.target == info || L.target == info + 8)) {
                uint32_t s = r + L.len;
                if (im.u8(s) == 0xE8 && DecodeRel32(im, s, 0xE8, target) && im.isExec(target)) {
                    site = s; return true;
                }
            }
            r += L.len; continue;
        }
        ++r;
    }
    return false;
}

// A UHT property descriptor always carries RF_Public|RF_MarkAsNative|RF_Transient
// (0x45) at +0x1C and a kind byte inside the 6-bit type mask.  That pair is the
// cheapest reliable "this really is an FPropertyParams" test.
static bool LooksLikePropDesc(const Img& im, uint32_t d) {
    if (!im.ptrOk(d) || !im.isData(d)) return false;
    std::string n;
    if (!im.ansi(im.ptr(d), n) || n.empty()) return false;
    if (im.u32(d + 0x1C) != 0x45) return false;
    return (im.u32(d + 0x18) & ~(kGenFlagMask | kGenFlagPtrBit)) == 0;
}
static uint64_t Field(const Img& im, uint32_t at, uint32_t width) { return width == 1 ? im.u8(at) : width == 2 ? im.u16(at) : width == 4 ? im.u32(at) : im.u64(at); }
struct ClassCounts { uint32_t deps, funcs, props, ifaces; };
static ClassCounts CountsOf(const Img& im, uint32_t p, const Ue5Layout& L) {
    if (L.counts32) return { im.u32(p + 0x38), im.u32(p + 0x3C), im.u32(p + 0x40), im.u32(p + 0x44) };
    uint32_t b = im.u32(p + 0x38);
    return { b & 0xF, (b >> 4) & 0x7FF, (b >> 15) & 0x7FF, (b >> 26) & 0x3F };
}
// Every field of a property record fits this form. The test above holds for all of them; this one tells them apart.
static bool PropFits(const Img& im, uint32_t d, const Ue5Layout& L) {
    if (!LooksLikePropDesc(im, d)) return false;
    auto codeOrNull = [&](uint32_t at) { if (!im.u64(at)) return true; uint32_t t = im.ptr(at); return im.ptrOk(t) && im.isExec(t); };
    uint64_t dim = Field(im, d + L.dim, L.offW);
    if (dim == 0 || dim > 0x10000) return false;
    if (L.acc && !(codeOrNull(d + L.acc) && codeOrNull(d + L.acc + 8))) return false;
    uint32_t kind = im.u32(d + 0x18) & kGenFlagMask;
    if (kind == PK_Bool) return Field(im, d + L.elem, L.offW) <= 8 && codeOrNull(d + L.setBit);
    if (Field(im, d + L.off, L.offW) > 0x1000000) return false;
    return !HasResolver(kind) || codeOrNull(d + L.type);
}
static bool LooksLikeClassParams(const Img& im, uint32_t p, const Ue5Layout& L) {
    if (!im.ptrOk(p) || !im.isData(p)) return false;
    uint32_t noreg = im.ptr(p);
    if (!im.ptrOk(noreg) || !im.isExec(noreg)) return false;
    uint32_t cpp = im.ptr(p + 0x10);
    if (!im.ptrOk(cpp) || !im.isData(cpp)) return false;
    const ClassCounts n = CountsOf(im, p, L);
    if (n.deps > 0x40 || n.ifaces > 0x40 || n.funcs > 0x4000 || n.props > 0x4000) return false;
    uint32_t propArr = im.ptr(p + 0x28), funcArr = im.ptr(p + 0x20);
    if (n.funcs && !(im.ptrOk(funcArr) && im.isData(funcArr))) return false;
    if (n.props) {
        if (!(im.ptrOk(propArr) && im.isData(propArr))) return false;
        if (!LooksLikePropDesc(im, im.ptr(propArr))) return false;
    }
    return true;
}
static bool LooksLikeStructParams(const Img& im, uint32_t p, const Ue5Layout& L) {
    if (!im.ptrOk(p) || !im.isData(p)) return false;
    uint32_t outer = im.ptr(p);
    if (!im.ptrOk(outer) || !im.isExec(outer)) return false;
    std::string n;
    if (!im.ansi(im.ptr(p + 0x18), n) || !IsIdent(n)) return false;
    uint64_t align = Field(im, p + L.sAlign, L.sAlignW);
    if (align != 1 && align != 2 && align != 4 && align != 8 && align != 16 && align != 32) return false;
    if (im.u32(p + L.sObj) != 0x45) return false;              // EObjectFlags on every UHT struct
    uint32_t nProps = (uint32_t)Field(im, p + L.sN, L.sNW), propArr = im.ptr(p + L.sProps);
    if (nProps > 0xFFFF) return false;
    if (nProps) {
        if (!(im.ptrOk(propArr) && im.isData(propArr))) return false;
        if (!LooksLikePropDesc(im, im.ptr(propArr))) return false;
    }
    return true;
}
static bool LooksLikeEnumParams(const Img& im, uint32_t p, const Ue5Layout& L) {
    if (!im.ptrOk(p) || !im.isData(p)) return false;
    uint32_t outer = im.ptr(p);
    if (!im.ptrOk(outer) || !im.isExec(outer)) return false;
    std::string n, t, e0;
    if (!im.ansi(im.ptr(p + 0x10), n) || !IsIdent(n)) return false;
    if (!im.ansi(im.ptr(p + 0x18), t) || t.empty()) return false;
    if (im.u32(p + L.eObj) != 0x45) return false;              // EObjectFlags
    uint32_t arr = im.ptr(p + 0x20), cnt = im.u16(p + L.eN);
    if (!im.ptrOk(arr) || !im.isData(arr)) return false;
    if (cnt == 0 || cnt > 0x4000) return false;
    if (!im.ansi(im.ptr(arr), e0) || e0.empty()) return false;
    return true;
}

// =============================== UE4 =========================================
// UE4 has no registration table, so the "rows" are recovered from the call sites
// of UObjectCompiledInDefer{,Struct,Enum}.  Those three registrars — and
// GetPrivateStaticClassBody, which is where UE4 class size lives — are found by
// the same kind of census: every call that has a L"/Script/..." operand in its
// argument set-up, grouped by target, and a target is only given a role when
// ~all of its own call sites carry the argument shape that role requires.

// every UTF-16LE literal in read-only data that begins with "/Script/"
static void FindScriptPkgStrings(const Ctx& c, std::set<uint32_t>& out) {
    static const char kPat[] = "/\0S\0c\0r\0i\0p\0t\0/\0";
    std::string pat(kPat, sizeof(kPat) - 1);
    for (auto& sec : c.im.ro) {
        long long fo = c.g.fileOffOf(sec.first);
        if (fo < 0) continue;
        size_t span = (size_t)(sec.second - sec.first);
        if ((size_t)fo + span > c.g.img.size()) span = c.g.img.size() - (size_t)fo;
        std::string hay((const char*)&c.g.img[(size_t)fo], span);
        for (size_t k = hay.find(pat); k != std::string::npos; k = hay.find(pat, k + 2))
            if ((k & 1) == 0) out.insert(sec.first + (uint32_t)k);
    }
}

// every `lea r64, [rip+rel32]` in executable sections whose target is in `want`
static void LeaSitesToSet(const Ctx& c, const std::set<uint32_t>& want, std::vector<uint32_t>& sites) {
    for (auto& s : c.im.exec) {
        long long fo = c.g.fileOffOf(s.first);
        if (fo < 0) continue;
        size_t span = (size_t)(s.second - s.first);
        if ((size_t)fo + span > c.g.img.size()) span = c.g.img.size() - (size_t)fo;
        const uint8_t* p = &c.g.img[(size_t)fo];
        for (size_t i = 1; i + 7 <= span; ++i) {
            if (p[i] != 0x8D) continue;
            if ((p[i - 1] & 0xF8) != 0x48) continue;        // REX.W (+ optional .R)
            if ((p[i + 1] & 0xC7) != 0x05) continue;
            int32_t rel = 0; memcpy(&rel, &p[i + 2], 4);
            uint32_t site = s.first + (uint32_t)(i - 1);
            if (want.count((uint32_t)((int64_t)site + 7 + rel))) sites.push_back(site);
        }
    }
}

// the `mov rax,[rip+Singleton]` that opens every Z_Construct_* body.  That
// operand is exactly the value the Construct* call puts in rcx, which is what
// CtorCallIn anchors on — so UE4 rows carry the same `info` UE5 rows read out
// of the registration table, and the rest of the pipeline is shared.
static uint32_t FirstSingletonLoad(const Img& im, uint32_t fn, uint32_t limit = 0x20) {
    for (uint32_t r = fn; r < fn + limit; ++r) {
        uint32_t d = 0;
        if (DecodeRipMovLoad(im, r, d) && im.isRw(d)) return d;
    }
    return 0;
}

static bool WideStartsScript(const Img& im, uint32_t rva) {
    std::string w;
    return im.wide(rva, w) && w.size() > 8 && w.compare(0, 8, "/Script/") == 0;
}
static bool WideIdent(const Img& im, uint32_t rva, std::string& out) {
    return im.wide(rva, out) && IsIdent(out);
}

static void ScanRegRowsUE4(Ctx& c, std::vector<RegRow>& rows) {
    const Img& im = c.im;
    std::set<uint32_t> pkgs;
    FindScriptPkgStrings(c, pkgs);
    if (pkgs.empty()) return;
    std::vector<uint32_t> leas;
    LeaSitesToSet(c, pkgs, leas);
    if (leas.empty()) return;

    // the first `call rel32` reachable from each such lea, keeping instruction
    // sync through the (decodable) leas rather than hunting for a raw 0xE8
    std::set<uint32_t> siteSet;
    std::map<uint32_t, std::vector<uint32_t>> byTarget;
    for (uint32_t s : leas) {
        for (uint32_t r = s; r < s + 0x70; ) {
            RipLea L;
            if (DecodeRipLea(im, r, L)) { r += L.len; continue; }
            if (im.u8(r) == 0xE8) {
                uint32_t t = 0;
                if (DecodeRel32(im, r, 0xE8, t) && im.isExec(t) && siteSet.insert(r).second)
                    byTarget[t].push_back(r);
                break;
            }
            ++r;
        }
    }

    struct Cand { uint32_t n = 0, cls = 0, se = 0, gp = 0; };
    std::map<uint32_t, Cand> cand;
    for (auto& kv : byTarget) {
        if (kv.second.size() < 16) continue;
        Cand k;
        for (size_t i = 0; i < kv.second.size() && k.n < 128; ++i) {
            uint32_t reg[16]; RecoverArgs4(im, kv.second[i], reg, 0x100);
            k.n++;
            std::string nm;
            // UObjectCompiledInDefer(Z_Construct, StaticClass, L"AActor", L"/Script/Engine", ...)
            if (im.isExec(reg[1]) && im.isExec(reg[2]) && WideIdent(im, reg[8], nm) && WideStartsScript(im, reg[9])) k.cls++;
            // UObjectCompiledInDeferStruct/Enum(Z_Construct, L"/Script/Engine", L"HitResult", ...)
            else if (im.isExec(reg[1]) && WideStartsScript(im, reg[2]) && WideIdent(im, reg[8], nm)) k.se++;
            // GetPrivateStaticClassBody(L"/Script/Engine", L"Actor", PrivateStaticClass, RegNatives,
            //                           sizeof(Class) /* [rsp+0x20], an IMMEDIATE */, ...)
            // The immediate size store is what separates it from an ordinary config getter,
            // which also takes (L"/Script/Pkg.Class", L"Field") in rcx/rdx.
            if (WideStartsScript(im, reg[1]) && WideIdent(im, reg[2], nm)) {
                uint32_t at = kv.second[i];
                uint32_t lo = at > 0x100 ? at - 0x100 : 0;
                for (uint32_t r = lo; r + 8 <= at; ++r) {
                    uint8_t b[4];
                    if (im.rd(r, b, 4) && b[0] == 0xC7 && b[1] == 0x44 && b[2] == 0x24 && b[3] == 0x20) { k.gp++; break; }
                }
            }
        }
        cand[kv.first] = k;
    }
    // roles: a target must carry its shape on >=90% of its own sites
    uint32_t bestGp = 0, bestGpN = 0;
    std::vector<uint32_t> registrars;
    for (auto& kv : cand) {
        const Cand& k = kv.second;
        if (k.n < 16) continue;
        if ((k.cls + k.se) * 10 >= k.n * 9) registrars.push_back(kv.first);
        else if (k.gp * 10 >= k.n * 9 && k.gp > bestGpN) { bestGpN = k.gp; bestGp = kv.first; }
    }
    c.gpscb = bestGp;
    if (registrars.size() > 4) registrars.resize(4);   // three expected; never a wide net

    for (uint32_t t : registrars) {
        for (uint32_t s : byTarget[t]) {
            uint32_t reg[16]; RecoverArgs4(im, s, reg);
            RegRow rr; rr.at = s;
            std::string nm, pk;
            if (im.isExec(reg[1]) && im.isExec(reg[2]) && WideIdent(im, reg[8], nm) && im.wide(reg[9], pk) && WideStartsScript(im, reg[9])) {
                rr.outer = reg[1]; rr.inner = reg[2]; rr.name = nm; rr.pkg = pk;
            }
            else if (im.isExec(reg[1]) && WideStartsScript(im, reg[2]) && WideIdent(im, reg[8], nm)) {
                im.wide(reg[2], pk);
                rr.outer = reg[1]; rr.name = nm; rr.pkg = pk; rr.enumShape = true;
            }
            else continue;
            rr.info = FirstSingletonLoad(im, rr.outer);
            if (!rr.info) continue;
            rows.push_back(rr);
        }
    }
    // the same Z_Construct can be registered from more than one translation unit
    std::sort(rows.begin(), rows.end(), [](const RegRow& a, const RegRow& b) { return a.outer < b.outer; });
    rows.erase(std::unique(rows.begin(), rows.end(),
        [](const RegRow& a, const RegRow& b) { return a.outer == b.outer; }), rows.end());
}

// ---- UE4 structural validators (see the layout block at the top of the file)
static bool LooksLikePropDescUE4(const Img& im, uint32_t d) {
    if (!im.ptrOk(d) || !im.isData(d)) return false;
    std::string n;
    if (!im.ansi(im.ptr(d + 8), n) || n.empty()) return false;
    if (im.u32(d + 0x10) != 0x45) return false;                  // EObjectFlags
    return (im.u32(d) & ~(kGenFlagMask | kGenFlagPtrBit)) == 0;  // EPropertyGenFlags
}
static bool LooksLikeClassParamsUE4(const Img& im, uint32_t p) {
    if (!im.ptrOk(p) || !im.isData(p)) return false;
    uint32_t noreg = im.ptr(p);
    if (!im.ptrOk(noreg) || !im.isExec(noreg)) return false;
    uint32_t cpp = im.ptr(p + 0x40);
    if (!im.ptrOk(cpp) || !im.isData(cpp)) return false;
    uint32_t nDeps = im.u32(p + 0x10), nFuncs = im.u32(p + 0x20);
    uint32_t nProps = im.u32(p + 0x30), nIf = im.u32(p + 0x50);
    if (nDeps > 0x40 || nIf > 0x40 || nFuncs > 0x4000 || nProps > 0x4000) return false;
    uint32_t funcArr = im.ptr(p + 0x18), propArr = im.ptr(p + 0x28);
    if (nFuncs && !(im.ptrOk(funcArr) && im.isData(funcArr))) return false;
    if (nProps) {
        if (!(im.ptrOk(propArr) && im.isData(propArr))) return false;
        if (!LooksLikePropDescUE4(im, im.ptr(propArr))) return false;
    }
    return true;
}
static bool LooksLikeStructParamsUE4(const Img& im, uint32_t p) {
    if (!im.ptrOk(p) || !im.isData(p)) return false;
    uint32_t outer = im.ptr(p);
    if (!im.ptrOk(outer) || !im.isExec(outer)) return false;
    std::string n;
    if (!im.ansi(im.ptr(p + 0x18), n) || !IsIdent(n)) return false;
    if (im.u32(p + 0x20) != 0x45) return false;                  // EObjectFlags
    uint64_t align = im.u64(p + 0x30);
    if (align != 1 && align != 2 && align != 4 && align != 8 && align != 16 && align != 32) return false;
    uint32_t nProps = im.u32(p + 0x40), propArr = im.ptr(p + 0x38);
    if (nProps > 0x4000) return false;
    if (nProps) {
        if (!(im.ptrOk(propArr) && im.isData(propArr))) return false;
        if (!LooksLikePropDescUE4(im, im.ptr(propArr))) return false;
    }
    return true;
}
static bool LooksLikeEnumParamsUE4(const Img& im, uint32_t p) {
    if (!im.ptrOk(p) || !im.isData(p)) return false;
    uint32_t outer = im.ptr(p);
    if (!im.ptrOk(outer) || !im.isExec(outer)) return false;
    std::string n, t, e0;
    if (!im.ansi(im.ptr(p + 0x10), n) || !IsIdent(n)) return false;
    if (im.u32(p + 0x18) != 0x45) return false;                  // EObjectFlags
    if (im.u64(p + 0x28) > 2) return false;                      // EEnumCppForm
    if (!im.ansi(im.ptr(p + 0x30), t) || t.empty()) return false;
    uint32_t arr = im.ptr(p + 0x38), cnt = im.u32(p + 0x40);
    if (!im.ptrOk(arr) || !im.isData(arr)) return false;
    if (cnt == 0 || cnt > 0x4000) return false;
    if (!im.ansi(im.ptr(arr), e0) || e0.empty()) return false;
    return true;
}

// A complete, registration-independent census of Construct* call sites.
// EVERY Z_Construct_* body — UCLASS, USTRUCT and UENUM alike — closes its guarded
// branch with exactly this 17-byte shape:
//     48 8D 15 rel32   lea rdx, [rip+Params]
//     48 8D 0D rel32   lea rcx, [rip+Singleton]
//     E8 rel32         call UECodeGen_Private::ConstructU*
// Matching the fixed shape (rather than hunting bare 0xE8 bytes) means both operands
// are read at real instruction boundaries.  This is what UE4 discovery votes over,
// because UE4 registers FX::StaticStruct()/StaticEnum<T>() rather than the
// Z_Construct_* function itself, so the registration rows do not reach struct and
// enum constructors at all.
struct ZSite { uint32_t site = 0, target = 0, params = 0, info = 0; };
static void ScanZConstructIdiom(const Ctx& c, std::vector<ZSite>& out) {
    for (auto& s : c.im.exec) {
        long long fo = c.g.fileOffOf(s.first);
        if (fo < 0) continue;
        size_t span = (size_t)(s.second - s.first);
        if ((size_t)fo + span > c.g.img.size()) span = c.g.img.size() - (size_t)fo;
        const uint8_t* p = &c.g.img[(size_t)fo];
        for (size_t i = 0; i + 19 <= span; ++i) {
            if (p[i] != 0x48 || p[i + 1] != 0x8D || p[i + 2] != 0x15) continue;
            if (p[i + 7] != 0x48 || p[i + 8] != 0x8D || p[i + 9] != 0x0D) continue;
            if (p[i + 14] != 0xE8) continue;
            int32_t r1 = 0, r2 = 0, r3 = 0;
            memcpy(&r1, &p[i + 3], 4); memcpy(&r2, &p[i + 10], 4); memcpy(&r3, &p[i + 15], 4);
            uint32_t at = s.first + (uint32_t)i;
            ZSite z;
            z.params = (uint32_t)((int64_t)at + 7 + r1);
            z.info = (uint32_t)((int64_t)at + 14 + r2);
            z.site = at + 14;
            z.target = (uint32_t)((int64_t)z.site + 5 + r3);
            if (!c.im.isExec(z.target)) continue;
            if (!c.im.ptrOk(z.params) || !c.im.isData(z.params)) continue;
            if (!c.im.isRw(z.info)) continue;
            out.push_back(z);
        }
    }
}

static bool LooksLikeClassParamsG(const Ctx& c, uint32_t p, int gen) { return gen == GEN_UE4 ? LooksLikeClassParamsUE4(c.im, p) : LooksLikeClassParams(c.im, p, *c.lay); }
static bool LooksLikeStructParamsG(const Ctx& c, uint32_t p, int gen) { return gen == GEN_UE4 ? LooksLikeStructParamsUE4(c.im, p) : LooksLikeStructParams(c.im, p, *c.lay); }
static bool LooksLikeEnumParamsG(const Ctx& c, uint32_t p, int gen) { return gen == GEN_UE4 ? LooksLikeEnumParamsUE4(c.im, p) : LooksLikeEnumParams(c.im, p, *c.lay); }

// A candidate call target is scored by how many of ITS OWN sample descriptors
// pass each structural test.  We then hand each role to its best scorer and
// require a supermajority, so an accidental match cannot claim a role from the
// real constructor and a role is left UNASSIGNED rather than filled with a guess.
struct CtorCand { uint32_t target = 0, votes = 0, nSample = 0, sClass = 0, sStruct = 0, sEnum = 0; };

// (target, FParams) samples, however they were sourced
static bool VoteConstructorsFrom(Ctx& c, const std::vector<std::pair<uint32_t, uint32_t>>& samples, int gen) {
    c.ctorClass = c.ctorStruct = c.ctorEnum = 0;
    std::map<uint32_t, CtorCand> cand;
    for (auto& sp : samples) {
        CtorCand& k = cand[sp.first];
        k.target = sp.first; k.votes++;
        if (k.nSample >= 64) continue;
        if (!c.im.ptrOk(sp.second)) continue;
        k.nSample++;
        if (LooksLikeClassParamsG(c, sp.second, gen))  k.sClass++;
        if (LooksLikeStructParamsG(c, sp.second, gen)) k.sStruct++;
        if (LooksLikeEnumParamsG(c, sp.second, gen))   k.sEnum++;
    }
    auto pick = [&](uint32_t CtorCand::* score) -> uint32_t {
        uint32_t best = 0, bestN = 0;
        for (auto& kv : cand) {
            const CtorCand& k = kv.second;
            if (k.nSample < 4) continue;
            if (k.*score * 10 < k.nSample * 9) continue;      // >=90% of its own samples must fit
            if (k.*score > bestN) { bestN = k.*score; best = k.target; }
        }
        return best;
    };
    c.ctorClass = pick(&CtorCand::sClass);
    c.ctorStruct = pick(&CtorCand::sStruct);
    c.ctorEnum = pick(&CtorCand::sEnum);
    // a target can only hold one role; the strongest structural test wins
    if (c.ctorStruct == c.ctorClass) c.ctorStruct = 0;
    if (c.ctorEnum == c.ctorClass || c.ctorEnum == c.ctorStruct) c.ctorEnum = 0;
    return c.ctorClass || c.ctorStruct || c.ctorEnum;
}

// UE5: the samples come from the registration table's OuterRegister functions.
static bool VoteConstructors(Ctx& c, const std::vector<RegRow>& rows, int gen) {
    std::vector<std::pair<uint32_t, uint32_t>> samples;
    samples.reserve(rows.size());
    for (auto& rr : rows) {
        uint32_t site = 0, tgt = 0;
        if (!CtorCallIn(c.im, rr.outer, rr.info, 0x60, site, tgt)) continue;
        uint32_t pp = 0, ii = 0;
        RecoverArgs(c.im, site, pp, ii);
        samples.push_back({ tgt, pp });
    }
    return VoteConstructorsFrom(c, samples, gen);
}

// Which UE5 form is it? Counted over the property records the sampled constructors lead to: nearly all of them must fit.
// False when none does, so that an unknown engine version is refused instead of read with the wrong offsets.
static bool PickUe5Layout(Ctx& c, const std::vector<RegRow>& rows, std::string& why) {
    std::vector<uint32_t> recs;
    for (auto& rr : rows) {
        uint32_t site = 0, tgt = 0, pp = 0, ii = 0;
        if (recs.size() > 4000) break;
        if (!CtorCallIn(c.im, rr.outer, rr.info, 0x60, site, tgt)) continue;
        RecoverArgs(c.im, site, pp, ii);
        if (c.im.ptrOk(pp) && c.im.isData(pp)) recs.push_back(pp);
    }
    size_t best = 0, bestAll = 0; const Ue5Layout* pick = nullptr;
    for (auto& L : kUe5Layouts) {
        size_t fit = 0, all = 0;
        for (uint32_t p : recs) {
            uint32_t arr = 0, n = 0;
            if (LooksLikeStructParams(c.im, p, L)) { arr = c.im.ptr(p + L.sProps); n = (uint32_t)Field(c.im, p + L.sN, L.sNW); }
            else if (!LooksLikeEnumParams(c.im, p, L) && LooksLikeClassParams(c.im, p, L)) { arr = c.im.ptr(p + 0x28); n = CountsOf(c.im, p, L).props; }
            for (uint32_t i = 0; i < n && i < 32; ++i, ++all) if (PropFits(c.im, c.im.ptr(arr + i * 8), L)) ++fit;
        }
        if (fit > best) { best = fit; bestAll = all; pick = &L; }
    }
    char b[300];
    if (!pick || best < 4 || best * 20 < bestAll * 19) {
        snprintf(b, sizeof b, "this looks like Unreal Engine 5, but its property records fit none of the known forms (best: %zu of %zu). "
                              "Nothing is printed, because the offsets would be wrong", best, bestAll);
        why = b; return false;
    }
    c.lay = pick;
    snprintf(b, sizeof b, "; records in the form of UE %s (%zu of %zu sampled properties fit)%s", pick->name, best, bestAll,
             pick->checked ? "" : ". That form was checked on test files only, not on a real game: compare a few offsets you know");
    why = b; return true;
}

// The engine generation is DETECTED, not asked for: whichever registration
// mechanism actually yields Construct* entry points that structurally validate
// under ITS OWN layout wins.  If neither does, the verb says so and stops — it
// never falls back on the other generation's field offsets.
static bool FindConstructors(Ctx& c, std::vector<RegRow>& rows, std::string& err) {
    char note[640];
    // UE5: a static FClassRegisterCompiledInInfo table in read-only data
    std::vector<RegRow> rows5;
    ScanRegRows(c, rows5);
    size_t n5 = rows5.size();
    std::string form; bool five = false, known = false;
    if (!rows5.empty()) {
        known = PickUe5Layout(c, rows5, form);
        five = VoteConstructors(c, rows5, GEN_UE5);
        if (five && !known) { err = form; return false; }
    }
    if (five) {
        c.gen = GEN_UE5; rows = rows5;
        snprintf(note, sizeof(note),
            "detected UE5 layout: %zu FClassRegisterCompiledInInfo / FStructRegisterCompiledInInfo / "
            "FEnumRegisterCompiledInInfo rows in read-only data, and their OuterRegister functions "
            "call descriptors that validate as UE5 F*Params", n5);
        c.genNote = note + form;
    }
    else {
        // UE4: registration is a call to UObjectCompiledInDefer{,Struct,Enum}
        std::vector<RegRow> rows4;
        ScanRegRowsUE4(c, rows4);
        if (rows4.empty()) {
            err = n5 ? "found UE5-shaped registration rows but no UECodeGen_Private::ConstructU* validated, "
                       "and no UE4 UObjectCompiledInDefer call sites either — unrecognised Unreal layout"
                     : "no UHT registration descriptors found: no UE5 FClassRegisterCompiledInInfo table in "
                       "read-only data and no UE4 UObjectCompiledInDefer call sites — is this an Unreal binary?";
            return false;
        }
        // UE4 registers FX::StaticStruct()/StaticEnum<T>() rather than the Z_Construct_*
        // function itself, so the registration rows only reach ConstructUClass.  Vote over
        // the complete `lea rdx,Params ; lea rcx,Singleton ; call` census instead.
        std::vector<ZSite> zs;
        ScanZConstructIdiom(c, zs);
        std::vector<std::pair<uint32_t, uint32_t>> samples;
        samples.reserve(zs.size());
        for (auto& z : zs) samples.push_back({ z.target, z.params });
        if (!VoteConstructorsFrom(c, samples, GEN_UE4)) {
            err = "found UE4 UObjectCompiledInDefer registration call sites but could not identify "
                  "UECodeGen_Private::ConstructU* under the UE4 F*Params layout";
            return false;
        }
        c.gen = GEN_UE4; rows = rows4;
        snprintf(note, sizeof(note),
            "detected UE4 layout: no UE5 registration table in read-only data (%zu candidate rows); "
            "%zu UObjectCompiledInDefer{,Struct,Enum} call sites recovered, GetPrivateStaticClassBody=+0x%X; "
            "%zu `lea rdx,Params ; lea rcx,Singleton ; call` Z_Construct_* sites, whose descriptors validate "
            "as UE4 F*Params",
            n5, rows4.size(), c.gpscb, zs.size());
        c.genNote = note;
    }
    snprintf(note, sizeof(note),
        "ConstructUClass=+0x%X ConstructUScriptStruct=+0x%X ConstructUEnum=+0x%X  (majority vote over %zu %s registration descriptors)",
        c.ctorClass, c.ctorStruct, c.ctorEnum, rows.size(), GenLabel(c.gen));
    c.discoveryNote = note;
    return true;
}

// ---- resolve a type-resolver function pointer to a type name -------------
static std::string ResolveTypeFn(const Ctx& c, uint32_t fn) {
    if (!c.im.ptrOk(fn) || !c.im.isExec(fn)) return std::string();
    auto it = c.fnToType.find(fn);
    if (it != c.fnToType.end()) return it->second;
    // thunk chain: Z_Construct_UClass_X_NoRegister -> X::StaticClass -> X::GetPrivateStaticClass.
    // UE5 needs one hop, UE4 can need two; a bounded walk of `jmp rel32` costs nothing
    // and cannot invent a name — it only ever looks the target up in the same map.
    uint32_t t = fn;
    for (int hop = 0; hop < 3; ++hop) {
        uint32_t nx = 0;
        if (c.im.u8(t) != 0xE9 || !DecodeRel32(c.im, t, 0xE9, nx) || !c.im.isExec(nx)) break;
        t = nx;
        auto j = c.fnToType.find(t);
        if (j != c.fnToType.end()) return j->second;
    }
    // otherwise the type is named by the lazy-singleton load that opens every
    // Z_Construct_* body: `mov rax, qword ptr [rip + &Info.OuterSingleton]`.
    // ONLY that form is accepted — matching any rip-relative operand in the window
    // will happily name a property after whatever global happened to be nearby.
    for (uint32_t r = fn; r < fn + 0x20; ++r) {
        uint32_t d = 0;
        if (DecodeRipMovLoad(c.im, r, d)) {
            auto j = c.infoToType.find(d);
            if (j != c.infoToType.end()) return j->second;
        }
    }
    return std::string();
}

// ---- decode a UHT-generated SetBitFunc thunk -----------------------------
// Two instructions, always: a write of the bit into the owner, then `ret`.  Every
// form the generator emits is enumerated here; anything else leaves the caller's
// offset UNRESOLVED rather than being approximated.
static bool DecodeSetBitThunk(const Img& im, uint32_t fn, uint32_t& off, uint8_t& mask, const char*& how) {
    uint8_t b[12];
    if (!im.rd(fn, b, 12)) return false;
    // 8-bit bitfield container:  or byte ptr [rcx+D], M
    if (b[0] == 0x80 && b[1] == 0x09) { off = 0;  mask = b[2]; how = "or8-thunk"; return true; }
    if (b[0] == 0x80 && b[1] == 0x49) { off = b[2]; mask = b[3]; how = "or8-thunk"; return true; }
    if (b[0] == 0x80 && b[1] == 0x89) { memcpy(&off, &b[2], 4); mask = b[6]; how = "or8-thunk"; return true; }
    // native bool:  mov byte ptr [rcx+D], 1
    if (b[0] == 0xC6 && b[1] == 0x01) { off = 0;  mask = 0xFF; how = "mov-thunk"; return true; }
    if (b[0] == 0xC6 && b[1] == 0x41) { off = b[2]; mask = 0xFF; how = "mov-thunk"; return true; }
    if (b[0] == 0xC6 && b[1] == 0x81) { memcpy(&off, &b[2], 4); mask = 0xFF; how = "mov-thunk"; return true; }
    // 32-bit bitfield container: or dword ptr [rcx+D], MASK.  The engine itself derives
    // the byte offset by finding the first non-zero byte of the mask it wrote, so we
    // normalise the same way and say we did.
    {
        uint32_t disp = 0, m = 0; bool got = false;
        if (b[0] == 0x83 && b[1] == 0x09) { disp = 0;               m = (uint32_t)(int32_t)(int8_t)b[2]; got = true; }
        else if (b[0] == 0x83 && b[1] == 0x49) { disp = b[2];             m = (uint32_t)(int32_t)(int8_t)b[3]; got = true; }
        else if (b[0] == 0x83 && b[1] == 0x89) { memcpy(&disp, &b[2], 4); m = (uint32_t)(int32_t)(int8_t)b[6]; got = true; }
        else if (b[0] == 0x81 && b[1] == 0x09) { disp = 0;               memcpy(&m, &b[2], 4); got = true; }
        else if (b[0] == 0x81 && b[1] == 0x49) { disp = b[2];             memcpy(&m, &b[3], 4); got = true; }
        else if (b[0] == 0x81 && b[1] == 0x89) { memcpy(&disp, &b[2], 4); memcpy(&m, &b[6], 4); got = true; }
        if (got && m) {
            int byteIdx = 0;
            while (byteIdx < 4 && ((m >> (byteIdx * 8)) & 0xFF) == 0) ++byteIdx;
            off = disp + (uint32_t)byteIdx;
            mask = (uint8_t)((m >> (byteIdx * 8)) & 0xFF);
            how = "or32-thunk";
            return true;
        }
    }
    // MSVC also emits `bts dword ptr [rcx+D], bit` (0F BA /5 ib) for a single-bit
    // set.  Seen only in UE4 output so far, but the form is decoded for both.
    {
        uint32_t i = 0, wide = 0;
        if (b[0] == 0x48) { i = 1; wide = 1; }
        if (b[i] == 0x0F && b[i + 1] == 0xBA && ((b[i + 2] >> 3) & 7) == 5 && (b[i + 2] & 7) == 1) {
            uint8_t mod = (uint8_t)(b[i + 2] >> 6);
            uint32_t disp = 0, bitAt = 0;
            if (mod == 0) { bitAt = i + 3; }
            else if (mod == 1) { disp = b[i + 3]; bitAt = i + 4; }
            else if (mod == 2) { memcpy(&disp, &b[i + 3], 4); bitAt = i + 7; }
            else return false;
            uint32_t bit = b[bitAt];
            if (bit < (wide ? 64u : 32u)) {
                off = disp + (bit >> 3);
                mask = (uint8_t)(1u << (bit & 7));
                how = "bts-thunk";
                return true;
            }
        }
    }
    return false;
}

// ---- decode one FPropertyParams ------------------------------------------
static Prop ReadProp(const Ctx& c, uint32_t p) {
    const Img& im = c.im;
    const bool ue4 = (c.gen == GEN_UE4);
    Prop d; d.rva = p;
    im.ansi(im.ptr(p + (ue4 ? 8 : 0)), d.name);
    im.ansi(im.ptr(p + (ue4 ? 0x28 : 8)), d.repNotify);
    d.propFlags = im.u64(p + (ue4 ? 0x18 : 0x10));
    d.gen = im.u32(p + (ue4 ? 0x00 : 0x18));
    d.kind = d.gen & kGenFlagMask;
    // normalise to the UE5 numbering so every downstream table stays single-sourced
    if (c.kindShift && d.kind >= 28) d.kind += (uint32_t)c.kindShift;
    d.ptrBit = (d.gen & kGenFlagPtrBit) != 0;
    d.objFlags = im.u32(p + (ue4 ? 0x10 : 0x1C));
    const Ue5Layout& L = *c.lay;
    d.arrayDim = (uint16_t)(ue4 ? im.u32(p + 0x20) : Field(im, p + L.dim, L.offW));
    if (d.kind >= kPropKindCount) d.unresolvedKind = true;

    if (d.kind == PK_Bool) {
        d.isBool = true;
        if (ue4) {
            d.elemSize = (uint16_t)im.u32(p + 0x30);
            d.nativeBoolField = im.u32(p + 0x34);
            uint64_t so = im.u64(p + 0x38);          // SIZE_T here: no 64KB wrap
            d.sizeOfOuter = (uint32_t)(so > 0xFFFFFFFFull ? 0 : so);
            d.setBitFn = im.ptr(p + 0x40);
        } else {
            d.nativeBool = d.ptrBit;
            d.elemSize = (uint16_t)Field(im, p + L.elem, L.offW);
            d.sizeOfOuter = (uint32_t)Field(im, p + L.outer, L.outerW);   // uint16 since 5.3: a class >64KB wraps there
            d.setBitFn = im.ptr(p + L.setBit);
        }
        if (im.ptrOk(d.setBitFn) && im.isExec(d.setBitFn))
            d.offsetKnown = DecodeSetBitThunk(im, d.setBitFn, d.offset, d.bitMask, d.boolHow);
        // UE4 does not set EPropertyGenFlags::NativeBool; it carries a separate dword,
        // so the thunk form is the reader and the dword is the cross-check.
        if (ue4 && d.offsetKnown) d.nativeBool = (d.bitMask == 0xFF);
    } else {
        d.offset = ue4 ? im.u16(p + 0x30) : (uint32_t)Field(im, p + L.off, L.offW);
        d.offsetKnown = true;
        if (HasResolver(d.kind)) {
            d.typeFn = im.ptr(p + (ue4 ? 0x38 : L.type));
            if (im.ptrOk(d.typeFn) && im.isExec(d.typeFn)) d.typeName = ResolveTypeFn(c, d.typeFn);
            else d.typeFn = 0;
            // FClassPropertyParams is ClassFunc then MetaClassFunc; the meta class is
            // the "must derive from" constraint and is the interesting one to print.
            if (d.kind == PK_Class) {
                d.typeFn2 = im.ptr(p + (ue4 ? 0x40 : L.type2));
                if (im.ptrOk(d.typeFn2) && im.isExec(d.typeFn2)) d.typeName2 = ResolveTypeFn(c, d.typeFn2);
                else d.typeFn2 = 0;
            }
        }
    }
    return d;
}

// The element properties of a container, key before value: UE5 stores the array back to front, so there the nearest one comes first.
static std::vector<size_t> InnersOf(const std::vector<Prop>& ps, size_t of) {
    std::vector<size_t> in;
    for (size_t j = 0; j < ps.size(); ++j) if (ps[j].innerOf == (int)of) in.push_back(j);
    if (!in.empty() && in.front() < of) std::reverse(in.begin(), in.end());
    return in;
}

static void ReadPropArray(const Ctx& c, uint32_t arr, uint32_t n, std::vector<Prop>& out) {
    out.clear();
    if (!c.im.ptrOk(arr) || !n) return;
    out.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t p = c.im.ptr(arr + i * 8);
        if (!c.im.ptrOk(p)) { Prop d; d.unresolvedKind = true; d.name = "<null descriptor>"; out.push_back(d); continue; }
        out.push_back(ReadProp(c, p));
    }
    // Pair inners with their container.  UE5 walks PropertyArray in REVERSE, so an
    // owner's inner(s) PRECEDE it in file order; UE4 walks it FORWARD, so they
    // FOLLOW it.  Scanning the wrong way round silently attributes the wrong
    // descriptor as the inner, so the direction is per-generation.
    if (c.gen == GEN_UE4) {
        for (int i = 0; i < (int)out.size(); ++i) {
            int need = InnerCount(out[(size_t)i].kind);
            int j = i + 1;
            while (need > 0 && j < (int)out.size()) {
                if (out[(size_t)j].innerOf < 0) { out[(size_t)j].innerOf = i; --need; }
                ++j;
            }
        }
    } else {
        for (int i = (int)out.size() - 1; i >= 0; --i) {
            int need = InnerCount(out[(size_t)i].kind);
            int j = i - 1;
            while (need > 0 && j >= 0) {
                if (out[(size_t)j].innerOf < 0) { out[(size_t)j].innerOf = i; --need; }
                --j;
            }
        }
    }
}

// ---- parse GetPrivateStaticClassBody arguments ---------------------------
// Inside X::GetPrivateStaticClass, before the call:
//   lea rcx, L"/Script/Pkg" ; lea rdx, L"Actor"
//   mov dword ptr [rsp+0x20], size ; mov [rsp+0x28], align ; mov [rsp+0x30], classFlags
static void ParseStaticClassBody(const Ctx& c, uint32_t fn, UClassRec& rec) {
    if (!c.im.ptrOk(fn) || !c.im.isExec(fn)) return;
    // Deliberately NOT stopping at the first 0xE8 byte: a displacement byte can be
    // 0xE8 and cutting the window there loses the literals.  Each field is
    // first-wins instead, and the window is short enough to stay inside the thunk.
    for (uint32_t r = fn; r < fn + 0x100; ) {
        RipLea L;
        if (DecodeRipLea(c.im, r, L)) {
            std::string w;
            if (c.im.wide(L.target, w)) {
                if (L.reg == 1 && w.size() > 1 && w[0] == '/' && rec.package.empty()) rec.package = w;
                else if (L.reg == 2 && IsIdent(w) && rec.nameFromLiteral.empty()) rec.nameFromLiteral = w;
            }
            r += L.len; continue;
        }
        // C7 44 24 <disp8> imm32   =  mov dword ptr [rsp+disp8], imm32
        uint8_t b[8];
        if (c.im.rd(r, b, 8) && b[0] == 0xC7 && b[1] == 0x44 && b[2] == 0x24) {
            uint32_t imm = 0; memcpy(&imm, &b[4], 4);
            if (b[3] == 0x20 && !rec.sizeFromBody) { rec.sizeBody = imm; rec.sizeFromBody = true; }
            else if (b[3] == 0x28 && !rec.alignBody) rec.alignBody = imm;
            r += 8; continue;
        }
        ++r;
    }
    rec.alignKnown = true;
}

// UE4's X::StaticClass is a `jmp` thunk to X::GetPrivateStaticClass, whose single
// call to the DISCOVERED GetPrivateStaticClassBody carries
//   rcx = L"/Script/Pkg", rdx = L"Actor" (TEXT("AActor")+1, so the UNPREFIXED name),
//   [rsp+0x20] = sizeof(Class), [rsp+0x28] = StaticClassFlags
// There is NO alignment argument in UE4, so alignment stays unknown rather than
// being filled with the class-flags dword sitting where UE5 keeps the alignment.
// Values are LAST-wins up to the call (the window can contain set-up for an
// earlier, unrelated call; first-wins picked those up and reported a wrong size).
static void ParseStaticClassBodyUE4(const Ctx& c, uint32_t fn, UClassRec& rec) {
    if (!c.gpscb || !c.im.ptrOk(fn) || !c.im.isExec(fn)) return;
    uint32_t f = fn;
    for (int hop = 0; hop < 3 && c.im.u8(f) == 0xE9; ++hop) {
        uint32_t t = 0;
        if (!DecodeRel32(c.im, f, 0xE9, t) || !c.im.isExec(t)) break;
        f = t;
    }
    uint32_t site = 0;
    for (uint32_t r = f; r < f + 0x400; ++r) {
        uint32_t t = 0;
        if (c.im.u8(r) == 0xE8 && DecodeRel32(c.im, r, 0xE8, t) && t == c.gpscb) { site = r; break; }
    }
    if (!site) return;
    uint32_t lo = site > 0x180 ? site - 0x180 : 0;
    if (lo < f) lo = f;
    for (uint32_t r = lo; r < site; ) {
        RipLea L;
        if (DecodeRipLea(c.im, r, L) && L.at + L.len <= site) {
            std::string w;
            if (c.im.wide(L.target, w)) {
                if (L.reg == 1 && w.size() > 1 && w[0] == '/') rec.package = w;
                else if (L.reg == 2 && IsIdent(w)) rec.nameFromLiteral = w;
            }
            r += L.len; continue;
        }
        uint8_t b[8];
        if (c.im.rd(r, b, 8) && b[0] == 0xC7 && b[1] == 0x44 && b[2] == 0x24 && b[3] == 0x20) {
            memcpy(&rec.sizeBody, &b[4], 4); rec.sizeFromBody = true;
            r += 8; continue;
        }
        ++r;
    }
    rec.alignBody = 0;
    rec.alignKnown = false;
}

// ---------------------------------------------------------------- function signatures
// A Z_Construct_UFunction_X body closes with the SAME 17-byte Construct idiom every
// other Z_Construct_* uses (lea rdx,FFunctionParams / lea rcx,Singleton / call
// ConstructUFunction), so the FFunctionParams pointer is the rdx operand. Matching the
// fixed shape (not a bare 0xE8) keeps both operands on real instruction boundaries.
static uint32_t FuncParamsOf(const Ctx& c, uint32_t fn, uint32_t limit = 0x100) {
    long long fo = c.g.fileOffOf(fn);
    if (fo < 0 || (size_t)fo >= c.g.img.size()) return 0;
    size_t avail = c.g.img.size() - (size_t)fo;
    size_t span = limit < avail ? limit : avail;
    const uint8_t* p = &c.g.img[(size_t)fo];
    for (size_t i = 0; i + 19 <= span; ++i) {
        if (p[i] != 0x48 || p[i + 1] != 0x8D || p[i + 2] != 0x15) continue;
        if (p[i + 7] != 0x48 || p[i + 8] != 0x8D || p[i + 9] != 0x0D) continue;
        if (p[i + 14] != 0xE8) continue;
        int32_t r1 = 0; memcpy(&r1, &p[i + 3], 4);
        uint32_t at = fn + (uint32_t)i;
        uint32_t params = (uint32_t)((int64_t)at + 7 + r1);
        if (c.im.ptrOk(params) && c.im.isData(params)) return params;
    }
    return 0;
}

// FFunctionParams field offsets. The struct differs between generations exactly like the other
// param structs do. UE5 confirmed on HaloCampaignEvolved.exe (GetBarrel), UE4 on
// MCC-Win64-Shipping.exe (AActor::ActorHasTag: NameUTF8@+0x08, FunctionFlags@+0x20 == 0x54020401,
// PropertyArray@+0x30, NumProperties@+0x38).

// A lazy-singleton thunk opens with `mov rax,[rip+X] ; test rax,rax` (48 8B 05 ?? ?? ?? ?? 48 85 C0).
// The FNameNativePtrPair arrays and the Z_Construct_* function-pointer arrays share the same
// {const char* name, void(*)()} shape and the same name strings, so this is how a native exec thunk
// (a real function) is told apart from a reflection-registration singleton.
static bool IsSingletonThunk(const Img& im, uint32_t fn) {
    // The guard is `mov rax,[rip+X] ; test rax,rax` = 48 8B 05 ?? ?? ?? ?? 48 85 C0. UE4's thunk is a
    // leaf and opens with it directly; UE5's opens with `sub rsp,0x28` (48 83 EC 28) first, so scan a
    // small window rather than only offset 0.
    uint8_t b[20];
    for (int i = 0; i < 20; ++i) b[i] = im.u8(fn + (uint32_t)i);
    for (int o = 0; o + 10 <= 20; ++o)
        if (b[o] == 0x48 && b[o + 1] == 0x8B && b[o + 2] == 0x05 && b[o + 7] == 0x48 && b[o + 8] == 0x85 && b[o + 9] == 0xC0)
            return true;
    return false;
}

// Build the name-string-rva -> native exec thunk map from every FNameNativePtrPair array UHT
// emitted. Scan aligned qwords: a {name-ptr, code-ptr} pair whose name is a .rdata identifier and
// whose code target is NOT a singleton is a native function registration. A name string pooled
// across classes maps to more than one exec, so it is recorded as ambiguous and never reported.
static void BuildNativeFuncMap(Ctx& c) {
    if (c.nativeMapBuilt) return;
    c.nativeMapBuilt = true;
    const Img& im = c.im;
    for (auto& s : im.ro) {               // read-only + read-write data both carry these arrays
        for (uint32_t r = (s.first + 7) & ~7u; r + 16 <= s.second; r += 8) {
            uint32_t nameRva = im.ptr(r), code = im.ptr(r + 8);
            if (!im.ptrOk(nameRva) || !im.isRo(nameRva)) continue;
            if (!im.ptrOk(code) || !im.isExec(code)) continue;
            std::string w;
            if (!im.ansi(nameRva, w) || w.empty() || !IsIdent(w)) continue;
            if (IsSingletonThunk(im, code)) continue;   // a Z_Construct registrar, not a native exec
            auto it = c.nativeByNameRva.find(nameRva);
            if (it == c.nativeByNameRva.end()) c.nativeByNameRva[nameRva] = code;
            else if (it->second != code) c.nativeAmbiguous.insert(nameRva);
        }
    }
}

// FFunctionParams: recover NumProperties, FunctionFlags and the PropertyArray, then read the
// property array the same way class/struct props are read. Parameters carry CPF_Parm; the return
// value additionally carries CPF_ReturnParm. Also resolve the native exec thunk (UFunction::Func)
// by the function's name string, which FNameNativePtrPair shares with FFunctionParams.
static void ReadFuncSig(Ctx& c, UFunc& f) {
    uint32_t p = FuncParamsOf(c, f.ctor);
    if (!p) return;
    f.params = p;
    const FnLayout& L = (c.gen == GEN_UE4) ? kUe4Fn : *c.fn;
    f.funcFlags = c.im.u32(p + L.flags);
    uint32_t propArr = c.im.ptr(p + L.props);
    uint32_t nProps  = (uint32_t)Field(c.im, p + L.n, L.nW);
    if (c.im.ptrOk(propArr) && c.im.isData(propArr) && nProps && nProps < 0x200) {
        ReadPropArray(c, propArr, nProps, f.sig);
        f.haveSig = true;
    }
    uint32_t nameRva = c.im.ptr(p + L.name);
    if (c.im.ptrOk(nameRva)) {
        if (c.nativeAmbiguous.count(nameRva)) f.nativeAmbiguous = true;
        else { auto it = c.nativeByNameRva.find(nameRva); if (it != c.nativeByNameRva.end()) f.nativeFn = it->second; }
    }
}

// The form of UE5's function records: the one whose object flags and property array fit most functions.
static void PickFnLayout(Ctx& c) {
    if (c.gen != GEN_UE5) return;
    size_t fit[3] = {}, seen = 0;
    for (auto& r : c.classes) for (uint32_t k = 0; k < r.nFuncs && seen < 2000 && c.im.ptrOk(r.funcArr); ++k) {
        uint32_t p = FuncParamsOf(c, c.im.ptr(r.funcArr + k * 16));
        if (!p) continue;
        ++seen;
        for (int i = 0; i < 3; ++i) {
            const FnLayout& L = kUe5Fn[i];
            uint32_t n = (uint32_t)Field(c.im, p + L.n, L.nW), arr = c.im.ptr(p + L.props);
            if (c.im.u32(p + L.obj) == 0x45 && (n ? n < 0x200 && c.im.ptrOk(arr) && LooksLikePropDesc(c.im, c.im.ptr(arr)) : !c.im.u64(p + L.props))) ++fit[i];
        }
    }
    int b = 0; for (int i = 1; i < 3; ++i) if (fit[i] > fit[b]) b = i;
    c.fn = &kUe5Fn[b];
}

// ---------------------------------------------------------------- build
static bool Build(Ctx& c, std::string& err, bool wantProps) {
    BuildSegs(c.im, c.g);
    LoadPdata(c);

    std::vector<RegRow> rows;
    if (!FindConstructors(c, rows, err)) return false;

    std::set<uint32_t> wanted;
    if (c.ctorClass)  wanted.insert(c.ctorClass);
    if (c.ctorStruct) wanted.insert(c.ctorStruct);
    if (c.ctorEnum)   wanted.insert(c.ctorEnum);
    std::map<uint32_t, std::vector<uint32_t>> sites;
    ScanCalls(c, sites, wanted);

    // ---- which EPropertyGenFlags numbering is this?  UHT names the underlying byte
    // property of an FEnumPropertyParams "UnderlyingType" and emits it as the enum's
    // inner; nothing else does that.  So tally, for the two candidate Enum values, how
    // often the neighbouring descriptor is a Byte property called UnderlyingType and let
    // the evidence pick.  A wrong choice here silently renames every enum property.
    {
        const bool ue4 = (c.gen == GEN_UE4);
        const uint32_t kOffKind = ue4 ? 0x00u : 0x18u;
        const uint32_t kOffName = ue4 ? 0x08u : 0x00u;
        uint32_t vote29 = 0, vote30 = 0, sampled = 0;
        auto kindAt = [&](uint32_t d) { return c.im.u32(d + kOffKind) & kGenFlagMask; };
        auto nameAt = [&](uint32_t d) { std::string n; c.im.ansi(c.im.ptr(d + kOffName), n); return n; };
        if (c.ctorClass) {
            for (uint32_t s : sites[c.ctorClass]) {
                if (sampled > 4000) break;
                uint32_t p = 0, i = 0; RecoverArgs(c.im, s, p, i);
                if (!c.im.ptrOk(p) || !LooksLikeClassParamsG(c, p, c.gen)) continue;
                uint32_t arr = c.im.ptr(p + 0x28u);
                uint32_t n = ue4 ? c.im.u32(p + 0x30) : CountsOf(c.im, p, *c.lay).props;
                if (!c.im.ptrOk(arr) || n < 2 || n > 0x1000) continue;
                for (uint32_t k = 0; k + 1 < n; ++k) {
                    uint32_t a = c.im.ptr(arr + k * 8), b = c.im.ptr(arr + (k + 1) * 8);
                    if (!c.im.ptrOk(a) || !c.im.ptrOk(b)) continue;
                    // UE4 walks forward (owner then inner), UE5 backwards (inner then owner)
                    uint32_t owner = ue4 ? a : b, inner = ue4 ? b : a;
                    if (kindAt(inner) != PK_Byte || nameAt(inner) != "UnderlyingType") continue;
                    uint32_t ok = kindAt(owner);
                    if (ok == 29) vote29++; else if (ok == 30) vote30++;
                    sampled++;
                }
            }
        }
        char kn[300];
        if (vote29 || vote30) {
            c.kindShift = (vote29 > vote30) ? 1 : 0;
            snprintf(kn, sizeof(kn),
                "EPropertyGenFlags numbering: Enum=%u (%u enum properties carry an \"UnderlyingType\" Byte inner at %u, %u at the other value)%s",
                c.kindShift ? 29u : 30u, c.kindShift ? vote29 : vote30, c.kindShift ? 29u : 30u,
                c.kindShift ? vote30 : vote29,
                c.kindShift ? " — this build predates SparseMulticastDelegate, so Text/Enum/FieldPath sit one lower" : "");
        } else {
            snprintf(kn, sizeof(kn),
                "EPropertyGenFlags numbering: no enum property with an \"UnderlyingType\" inner was found, so the "
                "modern numbering (Enum=30) is assumed and NOT confirmed");
        }
        c.kindNote = kn;
    }

    // ---- strict name maps.  A registration row is only trusted once we have
    // confirmed that its OuterRegister really does call one of the three
    // constructors we identified — that removes every false positive the loose
    // .rdata shape scan produces.  The row is then keyed by its Info pointer,
    // which is the SAME value the call site loads into rcx, so the association
    // never depends on .pdata function bounds being right.
    for (auto& rr : rows) {
        uint32_t site = 0, tgt = 0;
        if (!CtorCallIn(c.im, rr.outer, rr.info, 0x60, site, tgt)) continue;
        if (tgt != c.ctorClass && tgt != c.ctorStruct && tgt != c.ctorEnum) continue;
        c.fnToType[rr.outer] = rr.name;
        if (rr.inner) {
            c.fnToType[rr.inner] = rr.name;
            // UE4's X::StaticClass is itself a jmp to X::GetPrivateStaticClass, and some
            // property resolvers land on the latter; publish both spellings.
            uint32_t t = 0;
            if (c.im.u8(rr.inner) == 0xE9 && DecodeRel32(c.im, rr.inner, 0xE9, t) && c.im.isExec(t))
                c.fnToType.insert({ t, rr.name });
        }
        c.infoToType[rr.info] = rr.name;
        c.infoToType[rr.info + 8] = rr.name;
    }

    // ---- structs (names live in the descriptor, so no map needed)
    if (c.ctorStruct) {
        for (uint32_t s : sites[c.ctorStruct]) {
            uint32_t p = 0, i = 0; RecoverArgs(c.im, s, p, i);
            if (!c.im.ptrOk(p) || !LooksLikeStructParamsG(c, p, c.gen)) { c.structSitesNoParams++; continue; }
            UStructRec r; r.site = s; r.ctor = OwnerFn(c, s); r.params = p;
            r.superFn = c.im.ptr(p + 8);
            if (c.gen == GEN_UE4) {
                c.im.ansi(c.im.ptr(p + 0x18), r.name);
                r.objFlags = c.im.u32(p + 0x20);
                r.structFlags = c.im.u32(p + 0x24);
                r.sizeOf = (uint32_t)c.im.u64(p + 0x28);   // SIZE_T: no 64KB wrap here
                r.alignOf = (uint32_t)c.im.u64(p + 0x30);
                r.propArr = c.im.ptr(p + 0x38);
                r.nProps = c.im.u32(p + 0x40);
            } else {
            c.im.ansi(c.im.ptr(p + 0x18), r.name);
            const Ue5Layout& L = *c.lay;
            r.propArr = c.im.ptr(p + L.sProps);
            r.nProps = (uint32_t)Field(c.im, p + L.sN, L.sNW);
            r.sizeOf = (uint32_t)Field(c.im, p + L.sSize, L.sSizeW);
            r.alignOf = (uint32_t)Field(c.im, p + L.sAlign, L.sAlignW);
            r.objFlags = c.im.u32(p + L.sObj);
            r.structFlags = c.im.u32(p + L.sFlags);
            }
            if (!r.name.empty()) {
                if (r.ctor) c.fnToType[r.ctor] = r.name;
                if (c.im.ptrOk(i)) { c.infoToType[i] = r.name; c.infoToType[i - 8] = r.name; }
            }
            c.structs.push_back(std::move(r));
        }
    }
    // ---- enums
    if (c.ctorEnum) {
        for (uint32_t s : sites[c.ctorEnum]) {
            uint32_t p = 0, i = 0; RecoverArgs(c.im, s, p, i);
            if (!c.im.ptrOk(p) || !LooksLikeEnumParamsG(c, p, c.gen)) { c.enumSitesNoParams++; continue; }
            UEnumRec r; r.site = s; r.ctor = OwnerFn(c, s); r.params = p;
            if (c.gen == GEN_UE4) {
                c.im.ansi(c.im.ptr(p + 0x10), r.name);
                c.im.ansi(c.im.ptr(p + 0x30), r.cppType);
                r.objFlags = c.im.u32(p + 0x18);
                r.arr = c.im.ptr(p + 0x38);
                r.n = c.im.u32(p + 0x40);    // int32 NumEnumerators
            } else {
            c.im.ansi(c.im.ptr(p + 0x10), r.name);
            c.im.ansi(c.im.ptr(p + 0x18), r.cppType);
            r.arr = c.im.ptr(p + 0x20);
            r.objFlags = c.im.u32(p + c.lay->eObj);
            r.n = c.im.u16(p + c.lay->eN);
            }
            if (!r.name.empty()) {
                if (r.ctor) c.fnToType[r.ctor] = r.name;
                if (c.im.ptrOk(i)) { c.infoToType[i] = r.name; c.infoToType[i - 8] = r.name; }
            }
            c.enums.push_back(std::move(r));
        }
    }
    // ---- classes
    if (c.ctorClass) {
        for (uint32_t s : sites[c.ctorClass]) {
            uint32_t p = 0, i = 0; RecoverArgs(c.im, s, p, i);
            if (!c.im.ptrOk(p) || !LooksLikeClassParamsG(c, p, c.gen)) { c.classSitesNoParams++; continue; }
            UClassRec r; r.site = s; r.ctor = OwnerFn(c, s); r.params = p; r.infoRva = i;
            r.staticClassFn = c.im.ptr(p);
            if (c.gen == GEN_UE4) {
                r.depsArr = c.im.ptr(p + 0x08);
                r.nDeps = c.im.u32(p + 0x10);
                r.classFlags = c.im.u32(p + 0x14);
                r.funcArr = c.im.ptr(p + 0x18);
                r.nFuncs = c.im.u32(p + 0x20);
                r.propArr = c.im.ptr(p + 0x28);
                r.nProps = c.im.u32(p + 0x30);
                c.im.ansi(c.im.ptr(p + 0x38), r.config);
                r.ifaceArr = c.im.ptr(p + 0x48);
                r.nIfaces = c.im.u32(p + 0x50);
                ParseStaticClassBodyUE4(c, r.staticClassFn, r);
            } else {
            c.im.ansi(c.im.ptr(p + 8), r.config);
            r.depsArr = c.im.ptr(p + 0x18);
            r.funcArr = c.im.ptr(p + 0x20);
            r.propArr = c.im.ptr(p + 0x28);
            r.ifaceArr = c.im.ptr(p + 0x30);
            const ClassCounts n = CountsOf(c.im, p, *c.lay);
            r.nDeps = n.deps; r.nFuncs = n.funcs; r.nProps = n.props; r.nIfaces = n.ifaces;
            r.classFlags = c.im.u32(p + c.lay->classFlags);
            ParseStaticClassBody(c, r.staticClassFn, r);
            }
            c.classes.push_back(std::move(r));
        }
    }

    // ---- names + supers (needs fnToType fully populated, so a second pass)
    for (auto& r : c.classes) {
        auto it = c.infoToType.find(r.infoRva);
        if (it == c.infoToType.end() && r.ctor) {
            auto j = c.fnToType.find(r.ctor);
            if (j != c.fnToType.end()) it = c.infoToType.insert({ r.infoRva, j->second }).first;
        }
        if (it != c.infoToType.end()) { r.name = it->second; r.nameHow = "regtable"; c.namedByRegTable++; }
        else if (!r.nameFromLiteral.empty()) { r.name = r.nameFromLiteral; r.nameHow = "staticclass-literal"; c.namedByLiteral++; }
        else c.unnamedClasses++;
        // cross-check the two readers.  The registration table carries the prefixed
        // name ("AActor"); the literal inside GetPrivateStaticClass is unprefixed.
        if (!strcmp(r.nameHow, "regtable") && !r.nameFromLiteral.empty()) {
            // Known UHT conventions that are agreement, not disagreement:
            //   registration table has the class PREFIX ("AActor" vs literal "Actor")
            //   deprecated classes register as "UDEPRECATED_X" for the literal "X"
            std::string reg = r.name;
            if (reg.size() > 1 && (reg[0] == 'A' || reg[0] == 'U' || reg[0] == 'I' || reg[0] == 'F')
                && reg.compare(1, 11, "DEPRECATED_") == 0) reg = reg.substr(12);
            else if (reg.rfind("DEPRECATED_", 0) == 0) reg = reg.substr(11);
            bool ok = (reg == r.nameFromLiteral) ||
                (reg.size() == r.nameFromLiteral.size() + 1 && reg.compare(1, std::string::npos, r.nameFromLiteral) == 0);
            if (ok) c.nameAgree++;
            else {
                c.nameDisagree++;
                if (c.nameDisagreements.size() < 25)
                    c.nameDisagreements.push_back(r.name + " (regtable) vs " + r.nameFromLiteral + " (StaticClass literal)");
            }
        }
        // publish this class's identity under BOTH keys a type reference can arrive
        // as, so a class named only by its StaticClass literal is still resolvable as
        // somebody else's super or property type.
        if (!r.name.empty()) {
            if (c.im.ptrOk(r.infoRva)) { c.infoToType[r.infoRva] = r.name; c.infoToType[r.infoRva - 8] = r.name; }
            if (c.im.ptrOk(r.staticClassFn)) c.fnToType[r.staticClassFn] = r.name;
            if (r.ctor) c.fnToType[r.ctor] = r.name;
        }
    }
    // ---- supers (a separate pass: every class must already be named)
    // The dependency array also carries the package singleton, and resolving THAT can
    // land on a neighbouring type's Info (the infoToType map deliberately aliases
    // +-8 to catch both spellings of a registration Info).  A super must therefore be
    // a type we actually recovered as a UCLASS; anything else is left unresolved
    // rather than reported.  On the UE5 image this rejects nothing.
    std::set<std::string> classNames;
    for (auto& r : c.classes) if (!r.name.empty()) classNames.insert(r.name);
    for (auto& r : c.classes) {
        for (uint32_t k = 0; k < r.nDeps && c.im.ptrOk(r.depsArr); ++k) {
            uint32_t fn = c.im.ptr(r.depsArr + k * 8);
            if (!c.im.ptrOk(fn)) continue;
            std::string s2 = ResolveTypeFn(c, fn);
            if (!s2.empty() && s2 != r.name && classNames.count(s2)) { r.super = s2; r.superCtor = fn; break; }
        }
    }
    for (auto& r : c.structs) {
        if (c.im.ptrOk(r.superFn)) {
            std::string s2 = ResolveTypeFn(c, r.superFn);
            if (s2 != r.name) r.super = s2;
        }
    }

    // ---- properties
    if (wantProps) {
        PickFnLayout(c);
        BuildNativeFuncMap(c);   // name-rva -> native exec thunk (UFunction::Func), one pass
        for (auto& r : c.classes) {
            ReadPropArray(c, r.propArr, r.nProps, r.props);
            for (auto& d : r.props) {
                if (d.unresolvedKind) c.propsUnresolvedKind++;
                if (d.isBool) {
                    if (!d.offsetKnown) { c.boolsUnresolved++; }
                    if (d.sizeOfOuter && !r.sizeFromBool) { r.sizeFromBool = true; r.sizeBool = d.sizeOfOuter; }
                    // UE4 carries a native-bool marker dword next to ElementSize; it must
                    // agree with the thunk form we decoded, and disagreements are counted.
                    if (c.gen == GEN_UE4 && d.offsetKnown) {
                        if ((d.nativeBoolField != 0) == d.nativeBool) c.boolNativeAgree++;
                        else c.boolNativeDisagree++;
                    }
                }
            }
            if (r.sizeFromBody && r.sizeFromBool) {
                c.sizeBoth++;
                if (r.sizeBody == r.sizeBool) c.sizeAgree++; else r.sizeDisagree = true;
            }
            // function link array
            if (c.im.ptrOk(r.funcArr)) {
                for (uint32_t k = 0; k < r.nFuncs; ++k) {
                    UFunc f; f.ctor = c.im.ptr(r.funcArr + k * 16);
                    c.im.ansi(c.im.ptr(r.funcArr + k * 16 + 8), f.name);
                    ReadFuncSig(c, f);   // params + return, flags, and the native exec thunk
                    r.funcs.push_back(std::move(f));
                }
            }
            // implemented interfaces: FImplementedInterfaceParams { UClass*(*Class)(); int32 Offset; bool K2 }
            // at 0x10 stride. Class resolves to the interface type the same way a property's type fn does.
            if (c.im.ptrOk(r.ifaceArr) && r.nIfaces && r.nIfaces < 0x80) {
                for (uint32_t k = 0; k < r.nIfaces; ++k) {
                    uint32_t e = r.ifaceArr + k * 0x10;
                    UIface uif; uif.typeFn = c.im.ptr(e);
                    uif.offset = (int32_t)c.im.u32(e + 8); uif.offsetKnown = true;
                    if (c.im.ptrOk(uif.typeFn) && c.im.isExec(uif.typeFn)) uif.name = ResolveTypeFn(c, uif.typeFn);
                    r.ifaces.push_back(std::move(uif));
                }
            }
        }
        for (auto& r : c.structs) {
            ReadPropArray(c, r.propArr, r.nProps, r.props);
            for (auto& d : r.props) if (d.unresolvedKind) c.propsUnresolvedKind++;
        }
    }
    for (auto& r : c.enums) {
        if (!c.im.ptrOk(r.arr)) continue;
        for (uint32_t k = 0; k < r.n && k < 0x10000; ++k) {
            std::string nm; c.im.ansi(c.im.ptr(r.arr + k * 16), nm);
            r.values.push_back({ nm, c.im.i64(r.arr + k * 16 + 8) });
        }
    }
    // ---- internal consistency audit.  These are not "sanity checks" for the
    // reader's comfort: they are the only evidence available for a binary with no
    // published UHT dump, so the counts are always computed and always printed.
    {
        char buf[256];
        for (auto& r : c.classes) {
            uint32_t sz = r.sizeFromBody ? r.sizeBody : (r.sizeFromBool ? r.sizeBool : 0);
            if (sz) {
                for (auto& d : r.props) {
                    if (!d.offsetKnown || d.innerOf >= 0) continue;   // inners are relative to the container
                    c.auOffChecked++;
                    if (d.offset >= sz) {
                        c.auOffOverflow++;
                        if (c.auExamples.size() < 20) {
                            snprintf(buf, sizeof(buf), "offset >= class size: %s::%s @0x%X, size 0x%X",
                                r.name.c_str(), d.name.c_str(), d.offset, sz);
                            c.auExamples.push_back(buf);
                        }
                    }
                }
            }
            // declaration order: UHT emits PropertyArray in the order the engine walks it,
            // so offsets must be monotonic across the non-inner descriptors (increasing for
            // UE5's reverse walk, decreasing for UE4's forward walk).
            std::vector<uint32_t> seq;
            for (auto& d : r.props) if (d.offsetKnown && d.innerOf < 0 && !(d.isBool && !d.nativeBool)) seq.push_back(d.offset);
            for (size_t k = 1; k < seq.size(); ++k) {
                c.auOrderChecked++;
                bool ok = (c.gen == GEN_UE4) ? (seq[k] <= seq[k - 1]) : (seq[k] >= seq[k - 1]);
                if (!ok) {
                    c.auOrderBroken++;
                    if (c.auExamples.size() < 20) {
                        snprintf(buf, sizeof(buf), "declaration order broken in %s: 0x%X then 0x%X", r.name.c_str(), seq[k - 1], seq[k]);
                        c.auExamples.push_back(buf);
                    }
                }
            }
            for (auto& d : r.props) {
                if (!d.isBool || !d.offsetKnown || d.nativeBool) continue;
                c.auMaskChecked++;
                if (d.bitMask == 0 || (d.bitMask & (d.bitMask - 1))) {
                    c.auMaskMulti++;
                    if (c.auExamples.size() < 20) {
                        snprintf(buf, sizeof(buf), "bitfield mask is not a single bit: %s::%s = 0x%02X", r.name.c_str(), d.name.c_str(), d.bitMask);
                        c.auExamples.push_back(buf);
                    }
                }
            }
            if (!r.name.empty() && r.name != "UObject") {
                c.auSuperChecked++;
                if (r.super.empty()) c.auSuperUnresolved++;
            }
        }
        for (auto& r : c.structs) {
            if (!r.sizeOf) continue;
            for (auto& d : r.props) {
                if (!d.offsetKnown || d.innerOf >= 0) continue;
                c.auStructChecked++;
                if (d.offset >= r.sizeOf) {
                    c.auStructOverflow++;
                    if (c.auExamples.size() < 20) {
                        snprintf(buf, sizeof(buf), "offset >= struct size: F%s::%s @0x%X, size 0x%X",
                            r.name.c_str(), d.name.c_str(), d.offset, r.sizeOf);
                        c.auExamples.push_back(buf);
                    }
                }
            }
        }
    }

    std::sort(c.classes.begin(), c.classes.end(), [](const UClassRec& a, const UClassRec& b) { return a.name < b.name; });
    std::sort(c.structs.begin(), c.structs.end(), [](const UStructRec& a, const UStructRec& b) { return a.name < b.name; });
    std::sort(c.enums.begin(), c.enums.end(), [](const UEnumRec& a, const UEnumRec& b) { return a.name < b.name; });
    return true;
}

// ---------------------------------------------------------------- rendering
static std::string KindName(const Prop& d) {
    if (d.kind < kPropKindCount) return kPropKind[d.kind];
    char t[48]; snprintf(t, sizeof(t), "UNRESOLVED(0x%02X)", d.kind);
    return t;
}
static std::string TypeText(const Prop& d) {
    std::string s = KindName(d);
    if (d.ptrBit) s += (d.kind == PK_Bool) ? "" : "Ptr";
    if (!d.typeName.empty()) { s += "<"; s += d.typeName; if (!d.typeName2.empty()) { s += ","; s += d.typeName2; } s += ">"; }
    else if (d.typeFn) { char t[32]; snprintf(t, sizeof(t), "<fn+0x%X>", d.typeFn); s += t; }
    if (d.arrayDim > 1) { char t[32]; snprintf(t, sizeof(t), "[%u]", d.arrayDim); s += t; }
    return s;
}
static std::string OffText(const Prop& d) {
    char t[64];
    if (!d.offsetKnown) return "unresolved";
    if (d.isBool && !d.nativeBool) { snprintf(t, sizeof(t), "0x%X:%02X", d.offset, d.bitMask); return t; }
    snprintf(t, sizeof(t), "0x%X", d.offset);
    return t;
}
static void PrintProps(const std::vector<Prop>& props, const char* indent, bool showFlags = false) {
    for (size_t i = 0; i < props.size(); ++i) {
        const Prop& d = props[i];
        char lead[16] = "";
        if (d.innerOf >= 0) snprintf(lead, sizeof(lead), "  ^inner ");
        printf("%s%-8s%-10s %-40s %s%s%s\n", indent, lead, OffText(d).c_str(),
            d.name.empty() ? "<unnamed>" : d.name.c_str(), TypeText(d).c_str(),
            d.repNotify.empty() ? "" : "  repnotify=", d.repNotify.c_str());
        if (showFlags && d.propFlags) printf("%s            [%s]\n", indent, PropFlagsStr(d.propFlags).c_str());
    }
}
// `ReturnType Name(Type param, ...)` from a recovered FFunctionParams property array.
// Parameters carry CPF_Parm; the single CPF_ReturnParm property is the return type (void if none).
// Falls back to the bare name when the signature could not be recovered.
static std::string FuncSigText(const UFunc& f) {
    if (!f.haveSig) return f.name + "(?)";
    const Prop* ret = nullptr;
    std::vector<const Prop*> params;
    for (auto& d : f.sig) {
        if (d.innerOf >= 0) continue;                      // container element props are not parameters
        if (d.propFlags & CPF_ReturnParm) ret = &d;
        else if (d.propFlags & CPF_Parm)  params.push_back(&d);
    }
    std::string s = (ret ? TypeText(*ret) : "void");
    s += " " + f.name + "(";
    for (size_t i = 0; i < params.size(); ++i) {
        if (i) s += ", ";
        if (params[i]->propFlags & CPF_ConstParm) s += "const ";
        s += TypeText(*params[i]);
        if (params[i]->propFlags & (CPF_ReferenceParm | CPF_OutParm)) s += "&";
        if (!params[i]->name.empty()) s += " " + params[i]->name;
    }
    s += ")";
    return s;
}
// One UFUNCTION row for the detailed `ueclass` view: signature, native exec thunk, decoded flags.
static void PrintFuncs(const std::vector<UFunc>& funcs, const char* indent) {
    for (auto& f : funcs) {
        char nat[48] = "";
        if (f.nativeFn) snprintf(nat, sizeof(nat), "   native +0x%X", f.nativeFn);
        else if (f.nativeAmbiguous) snprintf(nat, sizeof(nat), "   native=(ambiguous name)");
        printf("%sz+0x%-9X %s%s\n", indent, f.ctor, FuncSigText(f).c_str(), nat);
        if (f.funcFlags) printf("%s            [%s]\n", indent, FuncFlagsStr(f.funcFlags).c_str());
    }
}

// ---------------------------------------------------------------- C++ SDK emit
// Map a reflected property to a C++ type. Container element types come from the paired inner
// properties (innerOf == the container's index). This produces a readable, offset-annotated header;
// it is a reference for reading memory and declaring structs, not guaranteed to compile untouched
// (no forward-declaration ordering, and struct/enum names are the reflected names as-is).
static std::string CppScalar(const Prop& d) {
    auto obj = [&](const char* dflt) { return d.typeName.empty() ? std::string(dflt) : d.typeName; };
    switch (d.kind) {
        case PK_Byte: return "uint8_t"; case PK_Int8: return "int8_t"; case PK_Int16: return "int16_t";
        case PK_Int: return "int32_t"; case PK_Int64: return "int64_t"; case PK_UInt16: return "uint16_t";
        case PK_UInt32: return "uint32_t"; case PK_UInt64: return "uint64_t";
        case PK_UnsizedInt: return "intptr_t"; case PK_UnsizedUInt: return "uintptr_t";
        case PK_Float: return "float"; case PK_Double: return "double"; case PK_Bool: return "bool";
        case PK_Name: return "FName"; case PK_Str: return "FString"; case PK_Text: return "FText";
        case PK_Object: return obj("UObject") + "*";
        case PK_Class: return d.typeName.empty() ? "UClass*" : ("TSubclassOf<" + d.typeName + ">");
        case PK_SoftClass: return "TSoftClassPtr<" + obj("UObject") + ">";
        case PK_WeakObject: return "TWeakObjectPtr<" + obj("UObject") + ">";
        case PK_LazyObject: return "TLazyObjectPtr<" + obj("UObject") + ">";
        case PK_SoftObject: return "TSoftObjectPtr<" + obj("UObject") + ">";
        case PK_Interface: return "TScriptInterface<" + obj("IInterface") + ">";
        case PK_Struct: return obj("FStruct");
        case PK_Enum: return d.typeName.empty() ? "uint8_t" : d.typeName;
        case PK_Delegate: return obj("FScriptDelegate");
        case PK_InlineMulticastDelegate: case PK_SparseMulticastDelegate: return obj("FMulticastScriptDelegate");
        case PK_FieldPath: return "TFieldPath<FProperty>";
        default: return "uint8_t /*" + KindName(d) + "*/";
    }
}
static std::string CppType(const std::vector<Prop>& props, size_t idx) {
    const Prop& d = props[idx];
    if (d.kind == PK_Array || d.kind == PK_Set || d.kind == PK_Map || d.kind == PK_Optional) {
        std::vector<std::string> inners;
        for (size_t j : InnersOf(props, idx)) inners.push_back(CppType(props, j));
        const char* w = d.kind == PK_Array ? "TArray" : d.kind == PK_Set ? "TSet" : d.kind == PK_Map ? "TMap" : "TOptional";
        std::string s = w; s += "<";
        for (size_t i = 0; i < inners.size(); ++i) { if (i) s += ", "; s += inners[i]; }
        if (inners.empty()) s += "void";
        s += ">"; return s;
    }
    return CppScalar(d);
}
static void EmitSdkProps(const std::vector<Prop>& props) {
    // Emit in ascending offset order (UE4 stores the array forward, UE5 reversed; a header reads
    // best low-to-high). CppType still indexes the original vector, so inner pairing is unaffected.
    std::vector<size_t> order;
    for (size_t i = 0; i < props.size(); ++i) if (props[i].innerOf < 0) order.push_back(i);
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) { return props[a].offset < props[b].offset; });
    for (size_t i : order) {
        const Prop& d = props[i];
        std::string nm = d.name.empty() ? "field" : d.name;
        if (d.isBool && !d.nativeBool) {
            printf("    /*0x%-6X:%02X*/ uint8_t %s : 1;\n", d.offset, d.bitMask, nm.c_str());
            continue;
        }
        std::string ty = CppType(props, i);
        if (d.arrayDim > 1) { char a[16]; snprintf(a, sizeof(a), "[%u]", d.arrayDim); nm += a; }
        char off[16]; if (d.offsetKnown) snprintf(off, sizeof(off), "0x%-6X", d.offset); else snprintf(off, sizeof(off), "?     ");
        printf("    /*%s*/ %s %s;\n", off, ty.c_str(), nm.c_str());
    }
}
static void EmitSdk(const Ctx& c, const std::string& flt) {
    auto lc = [](std::string s) { for (auto& ch : s) ch = (char)tolower((unsigned char)ch); return s; };
    auto pass = [&](const std::string& n) { return flt.empty() || lc(n).find(flt) != std::string::npos; };
    printf("// ReverseMe Unreal SDK dump — %s (%s layout). Offsets, sizes and alignments are STATIC,\n", c.g.moduleName.c_str(), GenLabel(c.gen));
    printf("// recovered from the UnrealHeaderTool tables in the on-disk PE (no running game).\n");
    printf("// Reference/layout header: read-memory-at-offset accurate; not drop-in compilable (no\n");
    printf("// forward-decl ordering, names are the reflected names). #pragma once\n\n");
    printf("// ================================ enums ================================\n");
    for (auto& e : c.enums) {
        if (!pass(e.name)) continue;
        printf("enum class %s : uint8_t {   // %u enumerator(s)%s%s\n", e.name.c_str(), e.n,
            e.cppType.empty() ? "" : "   cpp=", e.cppType.c_str());
        std::string pfx = e.name + "::";
        for (auto& v : e.values) {
            std::string nm = (v.first.rfind(pfx, 0) == 0) ? v.first.substr(pfx.size()) : v.first;
            printf("    %-56s = %lld,\n", nm.c_str(), (long long)v.second);
        }
        printf("};\n\n");
    }
    printf("// ================================ structs ================================\n");
    for (auto& s : c.structs) {
        if (!pass(s.name)) continue;
        printf("struct %s%s {   // size 0x%X, align %u\n", (!s.name.empty() && s.name[0] == 'F') ? "" : "F",
            s.name.c_str(), s.sizeOf, s.alignOf);
        if (!s.super.empty()) printf("    // super: %s\n", s.super.c_str());
        EmitSdkProps(s.props);
        printf("};\n\n");
    }
    printf("// ================================ classes ================================\n");
    for (auto& cl : c.classes) {
        if (!pass(cl.name)) continue;
        uint32_t sz = cl.sizeFromBody ? cl.sizeBody : cl.sizeBool;
        printf("class %s", cl.name.c_str());
        if (!cl.super.empty()) printf(" : public %s", cl.super.c_str());
        printf(" {   // size 0x%X, package %s\n", sz, cl.package.c_str());
        for (auto& it : cl.ifaces) printf("    // implements %s (vtable @0x%X)\n", it.name.c_str(), (unsigned)it.offset);
        EmitSdkProps(cl.props);
        if (!cl.funcs.empty()) printf("    // --- functions ---\n");
        for (auto& f : cl.funcs) {
            printf("    %s;", FuncSigText(f).c_str());
            if (f.nativeFn) printf("   // native exec +0x%X", f.nativeFn);
            if (f.funcFlags) printf("%s[%s]", f.nativeFn ? "  " : "   // ", FuncFlagsStr(f.funcFlags).c_str());
            printf("\n");
        }
        printf("};\n\n");
    }
}
#include "UnrealUsmap.h"

static std::string JProps(const std::vector<Prop>& props) {
    std::ostringstream o; o << "[";
    for (size_t i = 0; i < props.size(); ++i) {
        const Prop& d = props[i];
        if (i) o << ",";
        char t[64];
        o << "{\"name\":\"" << JsonEsc(d.name) << "\",\"type\":\"" << JsonEsc(KindName(d)) << "\"";
        if (d.ptrBit) o << ",\"objptr\":true";
        if (!d.typeName.empty()) o << ",\"type_of\":\"" << JsonEsc(d.typeName) << "\"";
        if (!d.typeName2.empty()) o << ",\"type_of2\":\"" << JsonEsc(d.typeName2) << "\"";
        if (d.offsetKnown) { snprintf(t, sizeof(t), "0x%X", d.offset); o << ",\"offset\":\"" << t << "\""; }
        else o << ",\"offset\":null,\"offset_status\":\"unresolved\"";
        if (d.isBool && !d.nativeBool) { snprintf(t, sizeof(t), "0x%02X", d.bitMask); o << ",\"bitmask\":\"" << t << "\",\"bool_how\":\"" << d.boolHow << "\""; }
        snprintf(t, sizeof(t), "0x%llX", (unsigned long long)d.propFlags);
        o << ",\"prop_flags\":\"" << t << "\",\"prop_flags_decoded\":\"" << JsonEsc(PropFlagsStr(d.propFlags)) << "\"";
        if (d.arrayDim > 1) o << ",\"array_dim\":" << d.arrayDim;
        snprintf(t, sizeof(t), "0x%016llX", (unsigned long long)d.propFlags);
        o << ",\"property_flags\":\"" << t << "\"";
        snprintf(t, sizeof(t), "0x%X", d.rva); o << ",\"descriptor_rva\":\"" << t << "\"";
        if (d.innerOf >= 0) o << ",\"inner_of\":" << d.innerOf;
        if (d.unresolvedKind) o << ",\"unresolved\":true";
        o << "}";
    }
    o << "]"; return o.str();
}

// =============================================================================
// ueglobals — the classic UE engine globals, located STATICALLY, each with the
// evidence chain that identified it and an honest confidence.
//
// Every locator below is a RULE over the binary, not a stored address: an anchor
// string, the code that references it, and a structural idiom inside that code.
// If a rule does not fire the anchor is reported NOT PINNED with the reason — a
// plausible-looking address with no chain behind it is exactly the failure mode
// this whole tool exists to avoid.
//
// Note on this class of binary: a shipping UE build keeps only Fatal/checkf and
// localisation strings, so all four chains are anchored on a Fatal string.
// =============================================================================
struct GlobalHit {
    const char* name = "";
    uint32_t rva = 0;
    bool pinned = false;
    std::string evidence;
    const char* confidence = "none";
    std::string note;
    std::vector<std::pair<std::string, uint32_t>> extra;   // sub-fields
};

// every `lea r64, [rip+disp]` in executable sections whose target == want
static std::vector<uint32_t> LeaSitesTo(const Ctx& c, uint32_t want) {
    std::vector<uint32_t> out;
    for (auto& s : c.im.exec) {
        long long fo = c.g.fileOffOf(s.first);
        if (fo < 0) continue;
        size_t span = (size_t)(s.second - s.first);
        if ((size_t)fo + span > c.g.img.size()) span = c.g.img.size() - (size_t)fo;
        const uint8_t* p = &c.g.img[(size_t)fo];
        for (size_t i = 1; i + 7 <= span; ++i) {
            if (p[i] != 0x8D) continue;
            if ((p[i - 1] & 0xF8) != 0x48) continue;         // REX.W with optional .R
            if ((p[i + 1] & 0xC7) != 0x05) continue;
            int32_t rel = 0; memcpy(&rel, &p[i + 2], 4);
            uint32_t site = s.first + (uint32_t)(i - 1);
            if ((uint32_t)((int64_t)site + 7 + rel) == want) out.push_back(site);
        }
    }
    return out;
}
// every `call rel32` whose target == want
static std::vector<uint32_t> CallSitesTo(const Ctx& c, uint32_t want) {
    std::map<uint32_t, std::vector<uint32_t>> m; std::set<uint32_t> w{ want };
    ScanCalls(c, m, w);
    return m[want];
}
// Every UTF-16LE literal in read-only data starting with s.  `exact` also requires the
// NUL terminator, so searching for L"GameEngine" cannot match inside L"GameEngineClass"
// — the first version of this did exactly that and pinned GEngine to the wrong global.
static std::vector<uint32_t> FindWideAll(const Ctx& c, const char* s, bool exact) {
    std::vector<uint32_t> out;
    std::string pat;
    for (const char* q = s; *q; ++q) { pat.push_back(*q); pat.push_back('\0'); }
    if (exact) { pat.push_back('\0'); pat.push_back('\0'); }
    for (auto& sec : c.im.ro) {
        long long fo = c.g.fileOffOf(sec.first);
        if (fo < 0) continue;
        size_t span = (size_t)(sec.second - sec.first);
        if ((size_t)fo + span > c.g.img.size()) span = c.g.img.size() - (size_t)fo;
        std::string hay((const char*)&c.g.img[(size_t)fo], span);
        for (size_t k = hay.find(pat); k != std::string::npos; k = hay.find(pat, k + 2))
            if ((k & 1) == 0) out.push_back(sec.first + (uint32_t)k);
    }
    return out;
}
static uint32_t FindWide(const Ctx& c, const char* s) {
    std::vector<uint32_t> v = FindWideAll(c, s, false);
    return v.empty() ? 0u : v[0];
}
static uint32_t FnOwning(const Ctx& c, uint32_t rva) { return OwnerFn(c, rva); }

static void LocateGUObjectArray(const Ctx& c, GlobalHit& h) {
    h.name = "GUObjectArray";
    char buf[512];
    uint32_t str = FindWide(c, "Maximum number of UObjects");
    if (!str) { h.note = "anchor string L\"Maximum number of UObjects\" not present"; return; }
    auto leas = LeaSitesTo(c, str);
    if (leas.empty()) { h.note = "anchor string found at +0x" + std::to_string(str) + " but no code references it"; return; }
    uint32_t fn = FnOwning(c, leas[0]);
    if (!fn) { h.note = "no .pdata owner for the referencing site"; return; }
    // every caller of that function must pass the same global in rcx
    auto callers = CallSitesTo(c, fn);
    std::map<uint32_t, int> votes;
    for (uint32_t s : callers) { uint32_t p = 0, i = 0; RecoverArgs(c.im, s, p, i); if (c.im.ptrOk(i) && c.im.isRw(i)) votes[i]++; }
    uint32_t best = 0; int bestN = 0, second = 0;
    for (auto& kv : votes) { if (kv.second > bestN) { second = bestN; bestN = kv.second; best = kv.first; } else if (kv.second > second) second = kv.second; }
    if (!best || bestN < 2) { h.note = "found the reporting function but its callers do not agree on one rcx global"; return; }
    // FUObjectArray::ObjObjects sits at +0x10; the base is what callers want
    h.rva = best - 0x10; h.pinned = true; h.confidence = (second == 0 ? "high" : "medium");
    snprintf(buf, sizeof(buf),
        "L\"Maximum number of UObjects\" @+0x%X -> referenced by +0x%X (in fn +0x%X, FChunkedFixedUObjectArray::ExpandChunksToIndex) "
        "-> %d of %zu call site(s) pass rcx = &[+0x%X] (%d disagree) -> that is FUObjectArray::ObjObjects, base = -0x10",
        str, leas[0], fn, bestN, callers.size(), best, second);
    h.evidence = buf;
    h.extra.push_back({ "ObjObjects", best });
    h.extra.push_back({ "MaxElements", best + 0x10 });
    h.extra.push_back({ "NumElements", best + 0x14 });
    // corroborate with the on-disk initialiser  { 0, -1, ... }
    if (c.im.i32(h.rva + 4) == -1) h.note = "corroborated: on-disk initialiser has ObjLastNonGCIndex = INDEX_NONE (-1)";
    else h.note = "NOT corroborated by the on-disk initialiser (expected ObjLastNonGCIndex = -1); treat the base offset as inferred";
}

static void LocateFNamePool(const Ctx& c, GlobalHit& h) {
    h.name = "FNamePool / GNames";
    char buf[512];
    // GetNamePool() is inlined at thousands of sites as the lazy-singleton idiom
    //   cmp byte ptr [rip+Init], 0 ; je .. ; lea rax, [rip+Pool]
    // Frequency IS the corroboration here, so we tally and print the margin.
    std::map<std::pair<uint32_t, uint32_t>, int> votes;
    for (auto& s : c.im.exec) {
        long long fo = c.g.fileOffOf(s.first);
        if (fo < 0) continue;
        size_t span = (size_t)(s.second - s.first);
        if ((size_t)fo + span > c.g.img.size()) span = c.g.img.size() - (size_t)fo;
        const uint8_t* p = &c.g.img[(size_t)fo];
        for (size_t i = 0; i + 18 <= span; ++i) {
            if (p[i] != 0x80 || p[i + 1] != 0x3D || p[i + 6] != 0x00) continue;
            if (p[i + 7] != 0x74) continue;                                  // je
            if (p[i + 9] != 0x48 || p[i + 10] != 0x8D || (p[i + 11] & 0xC7) != 0x05) continue;
            int32_t r1 = 0, r2 = 0;
            memcpy(&r1, &p[i + 2], 4); memcpy(&r2, &p[i + 12], 4);
            uint32_t at = s.first + (uint32_t)i;
            uint32_t init = (uint32_t)((int64_t)at + 7 + r1);
            uint32_t pool = (uint32_t)((int64_t)at + 9 + 7 + r2);
            if (!c.im.isRw(init) || !c.im.isRw(pool)) continue;
            votes[{ pool, init }]++;
        }
    }
    std::pair<uint32_t, uint32_t> best{ 0,0 }; int bestN = 0, second = 0;
    for (auto& kv : votes) { if (kv.second > bestN) { second = bestN; bestN = kv.second; best = kv.first; } else if (kv.second > second) second = kv.second; }
    if (bestN < 50) { h.note = "the inlined GetNamePool() lazy-singleton idiom was not found often enough to be conclusive"; return; }
    h.rva = best.first; h.pinned = true;
    h.confidence = (bestN > second * 3) ? "high" : "medium";
    snprintf(buf, sizeof(buf),
        "the inlined GetNamePool() idiom `cmp byte [rip+Init],0 ; je ; lea r64,[rip+Pool]` occurs %d time(s) for "
        "Pool=+0x%X / Init=+0x%X; the next most frequent (Pool,Init) pair occurs %d time(s). "
        "Frequency is the corroboration: FName construction is inlined across the whole image.",
        bestN, best.first, best.second, second);
    h.evidence = buf;
    h.extra.push_back({ "bNamePoolInitialized", best.second });
    h.extra.push_back({ "FNameEntryAllocator.Blocks[]", best.first + 0x10 });
    h.note = "layout (UE 5.5): +0x00 FRWLock, +0x08 CurrentBlock, +0x0C CurrentByteCursor, +0x10 Blocks[8192], "
        "+0x10040 FNamePoolShard[256] stride 0x40. Those member offsets are the PUBLISHED layout, not re-derived here.";
}

// store-then-immediately-reload of the same .data qword inside a function that
// references <anchor> — the shape of `G = New...(); G->Init(...)`.
// GEngine, the tight way: it is the global loaded into rcx (`this`) immediately before a call to a
// UEngine member function. Anchor on the unique string inside UEngine::GetWorldFromContextObject, take
// that function, and vote the `mov rcx,[rip+G]` that precedes each of its call sites. Far more specific
// than the "/Script/Engine.Engine" config-name heuristic, which several functions reference (and which
// picked the wrong global — a sibling store — on MCC).
static bool LocateGEngineViaMethod(const Ctx& c, GlobalHit& h) {
    uint32_t str = FindWide(c, "No world was found for object");   // start of the GetWorldFromContextObject message
    if (!str) return false;
    auto leas = LeaSitesTo(c, str);
    if (leas.empty()) return false;
    uint32_t fn = FnOwning(c, leas[0]);
    if (!fn) return false;
    auto callers = CallSitesTo(c, fn);
    if (callers.empty()) return false;
    std::map<uint32_t, int> votes; uint32_t total = 0;
    for (uint32_t site : callers) {
        uint32_t lo = site > 0x28 ? site - 0x28 : 0, last = 0;
        for (uint32_t r = lo; r < site; ++r) {    // last `mov rcx,[rip+G]` (48/4C 8B 0D rel32) before the call sets `this`
            uint8_t b[7]; if (!c.im.rd(r, b, 7)) break;
            if (b[0] == 0x48 && b[1] == 0x8B && b[2] == 0x0D) { int32_t rel = 0; memcpy(&rel, &b[3], 4); uint32_t G = (uint32_t)((int64_t)r + 7 + rel); if (c.im.isRw(G)) last = G; }   // mov rcx,[rip+G]
        }
        if (last) { votes[last]++; total++; }
    }
    if (votes.empty()) return false;
    uint32_t best = 0; int bestN = 0, second = 0;
    for (auto& kv : votes) { if (kv.second > bestN) { second = bestN; bestN = kv.second; best = kv.first; } else if (kv.second > second) second = kv.second; }
    char buf[400];
    snprintf(buf, sizeof(buf),
        "L\"No world was found for object (%%s) passed in to UEngine::GetWorldFromContextObject().\" @+0x%X -> that UEngine method is +0x%X -> loaded as `this` (mov rcx,[rip+0x%X]) at %d of %u call site(s)",
        str, fn, best, bestN, total);
    h.name = "GEngine"; h.rva = best; h.pinned = true;
    h.confidence = (bestN >= 2 && bestN > second) ? "high" : "medium";
    h.evidence = buf;
    if (votes.size() > 1 && bestN == second) h.note = "two globals tie as `this`; reporting the first";
    return true;
}

static void LocateStoredGlobal(const Ctx& c, GlobalHit& h, const char* anchor,
    const char* what, uint32_t reloadWindow, const char* anchor2 = nullptr) {
    h.name = what;
    char buf[700];
    auto strs = FindWideAll(c, anchor, true);
    if (strs.empty()) { h.note = std::string("anchor string L\"") + anchor + "\" not present"; return; }
    uint32_t str = strs[0];
    std::vector<uint32_t> leas;
    for (uint32_t st : strs) { auto v = LeaSitesTo(c, st); if (!v.empty() && leas.empty()) str = st; leas.insert(leas.end(), v.begin(), v.end()); }
    if (leas.empty()) { h.note = "anchor string present but no code references it"; return; }
    uint32_t fn = 0, leaAt = 0;
    if (anchor2) {
        // A single anchor is not always unique to one function ("/Script/Engine.Engine" is
        // read by several config lookups).  Require BOTH strings inside the SAME function.
        auto all2 = FindWideAll(c, anchor2, true);
        if (all2.empty()) { h.note = std::string("second anchor L\"") + anchor2 + "\" not present"; return; }
        std::set<uint32_t> f2;
        for (uint32_t st2 : all2)
            for (uint32_t s2 : LeaSitesTo(c, st2)) { uint32_t f = FnOwning(c, s2); if (f) f2.insert(f); }
        std::vector<uint32_t> both;
        for (uint32_t s1 : leas) { uint32_t f = FnOwning(c, s1); if (f && f2.count(f)) { if (!fn) { fn = f; leaAt = s1; } both.push_back(f); } }
        if (!fn) { h.note = std::string("no single function references both L\"") + anchor + "\" and L\"" + anchor2 + "\""; return; }
        std::set<uint32_t> uniq(both.begin(), both.end());
        if (uniq.size() > 1) { h.note = "more than one function references both anchors; took the first — treat with care"; }
    } else {
        fn = FnOwning(c, leas[0]); leaAt = leas[0];
    }
    if (!fn) { h.note = "no .pdata owner for the referencing site"; return; }
    // walk the function looking for `mov [rip+G], r64` (48 89 /r, mod=00 rm=101)
    uint32_t bestG = 0, bestAt = 0; const char* how = nullptr;
    for (uint32_t r = fn; r < fn + 0x8000; ++r) {
        uint8_t b[16];
        if (!c.im.rd(r, b, 16)) break;
        if ((b[0] & 0xF8) != 0x48 || b[1] != 0x89 || (b[2] & 0xC7) != 0x05) continue;
        int32_t rel = 0; memcpy(&rel, &b[3], 4);
        uint32_t G = (uint32_t)((int64_t)r + 7 + rel);
        if (!c.im.isRw(G)) continue;
        // reload of the same global shortly after?
        for (uint32_t q = r + 7; q < r + 7 + reloadWindow; ++q) {
            uint32_t d = 0;
            uint8_t t[8];
            if (!c.im.rd(q, t, 8)) break;
            if ((t[0] & 0xF8) == 0x48 && t[1] == 0x8B && (t[2] & 0xC7) == 0x05) {
                int32_t r2 = 0; memcpy(&r2, &t[3], 4);
                d = (uint32_t)((int64_t)q + 7 + r2);
                if (d == G) { bestG = G; bestAt = r; how = "store then immediate reload of the same global"; break; }
            }
            // or a call right after the store (the LoadMap `GWorld = W; SetCurrentWorld(W)` shape)
            if (t[0] == 0xE8 && !bestG) { bestG = G; bestAt = r; how = "store immediately followed by a call"; }
        }
        if (how && bestG && !strcmp(how, "store then immediate reload of the same global")) break;
    }
    if (!bestG) { h.note = "found the anchor's function but no `mov [rip+global], reg` matching the expected idiom"; return; }
    h.rva = bestG; h.pinned = true;
    // a store followed by an immediate reload of the SAME global is a much tighter
    // fit than a store that merely precedes some call.
    h.confidence = (how && !strcmp(how, "store then immediate reload of the same global")) ? "high" : "medium";
    snprintf(buf, sizeof(buf),
        "L\"%s\"%s%s%s @+0x%X -> referenced by +0x%X (fn +0x%X) -> `mov [rip+0x%X], r64` at +0x%X (%s)",
        anchor, anchor2 ? " + L\"" : "", anchor2 ? anchor2 : "", anchor2 ? "\" in the SAME function" : "",
        str, leaAt, fn, bestG, bestAt, how);
    h.evidence = buf;
}

static int RunUeGlobals(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos; bool json = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else pos.push_back(a);
    }
    if (pos.empty()) { std::cerr << "usage: reverseme ueglobals <module> [--json] [--dll <path>]\nexit codes: 0 all pinned, 1 error, 3 nothing pinned\n"; return rmhelp::UsageHint("ueglobals"); }
    Ctx c;
    if (!LoadPeGeom(pos[0], dllOverride, c.g)) return 1;
    BuildSegs(c.im, c.g);
    LoadPdata(c);

    std::vector<GlobalHit> hits(4);
    LocateFNamePool(c, hits[0]);
    LocateGUObjectArray(c, hits[1]);
    if (!LocateGEngineViaMethod(c, hits[2]))
        LocateStoredGlobal(c, hits[2], "/Script/Engine.Engine", "GEngine", 24, "GameEngine");
    LocateStoredGlobal(c, hits[3], "Failed to load package '%s'", "GWorld", 24);

    int pinned = 0; for (auto& h : hits) if (h.pinned) pinned++;
    if (json) {
        std::ostringstream o; char t[64];
        o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"anchor_rules\":\"structural idioms, not a fixed engine version; the FNamePool member offsets in the note are the published UE5 layout\",\"pinned\":" << pinned
            << ",\"total\":" << hits.size() << ",\"anchors\":[";
        for (size_t i = 0; i < hits.size(); ++i) {
            const GlobalHit& h = hits[i];
            if (i) o << ",";
            o << "{\"name\":\"" << JsonEsc(h.name) << "\",\"pinned\":" << (h.pinned ? "true" : "false");
            if (h.pinned) {
                snprintf(t, sizeof(t), "0x%X", h.rva); o << ",\"rva\":\"" << t << "\"";
                snprintf(t, sizeof(t), "0x%llX", (unsigned long long)(c.g.base + h.rva)); o << ",\"va\":\"" << t << "\"";
            } else o << ",\"rva\":null,\"va\":null";
            o << ",\"confidence\":\"" << h.confidence << "\",\"evidence\":\"" << JsonEsc(h.evidence)
                << "\",\"note\":\"" << JsonEsc(h.note) << "\",\"fields\":[";
            for (size_t k = 0; k < h.extra.size(); ++k) {
                if (k) o << ",";
                snprintf(t, sizeof(t), "0x%X", h.extra[k].second);
                o << "{\"name\":\"" << JsonEsc(h.extra[k].first) << "\",\"rva\":\"" << t << "\"}";
            }
            o << "]}";
        }
        o << "]}";
        printf("%s\n", o.str().c_str());
        return pinned ? 0 : 3;
    }
    printf("// ueglobals %s   (image base 0x%llX)\n", c.g.moduleName.c_str(), (unsigned long long)c.g.base);
    printf("// Each anchor is located by a RULE over this binary — an anchor string, the code that\n"
        "// references it, and a structural idiom in that code. Nothing here is a stored address.\n"
        "// %d of %zu anchor(s) pinned.\n", pinned, hits.size());
    for (auto& h : hits) {
        printf("\n%-22s ", h.name);
        if (h.pinned) printf("+0x%-10X VA 0x%llX   confidence: %s\n", h.rva, (unsigned long long)(c.g.base + h.rva), h.confidence);
        else printf("NOT PINNED\n");
        if (!h.evidence.empty()) printf("   evidence : %s\n", h.evidence.c_str());
        if (!h.note.empty())     printf("   note     : %s\n", h.note.c_str());
        for (auto& e : h.extra) printf("   %-28s +0x%X  (VA 0x%llX)\n", e.first.c_str(), e.second, (unsigned long long)(c.g.base + e.second));
    }
    printf("\n// A pinned address is a STATIC inference. `readstatic` shows only the on-disk initialiser;\n"
        "// these globals are populated at run time, so the value they hold is not visible from the file.\n");
    return pinned ? 0 : 3;
}

// ---------------------------------------------------------------- verbs
static void UsageUE() {
    std::cerr <<
        "usage:\n"
        "  reverseme ueclasses <module> [--filter <substr>] [--props] [--max N] [--json] [--dll <p>]\n"
        "  reverseme ueclass   <module> <ClassName>   [--json] [--dll <p>]\n"
        "  reverseme uestructs <module> [--filter <substr>] [--props] [--max N] [--json]\n"
        "  reverseme uestruct  <module> <StructName>  [--json]\n"
        "  reverseme ueenums   <module> [--filter <substr>] [--max N] [--json]\n"
        "  reverseme ueenum    <module> <EnumName>    [--json]\n"
        "exit codes: 0 ok, 1 error, 3 no UE reflection data in this module\n";
}

// ---------------------------------------------------------------- class C++ vtable (uevtable)
// UE classes ship without RTTI (/GR-), so name->vtable can't go through rtti/FindVtables. Instead
// walk the reflection->constructor chain: UCLASS -> X::StaticClass (FClassParams+0) -> (jmp thunk)
// X::GetPrivateStaticClass -> its call to GetPrivateStaticClassBody is passed InternalConstructor<X>
// -> which calls X's C++ ctor -> whose first act is `lea reg,[vtable]; mov [this+0], reg`. Validated
// on MCC (UE4): UUserWidget vtable 0x2C38D40, UGameViewportClient vtable 0x2E68DE8.

// target in a data section whose first qword is a code pointer == a vtable.
static bool VtableLike(const Ctx& c, uint32_t t) {
    if (!c.im.isData(t)) return false;
    uint32_t p = c.im.ptr(t);
    return c.im.ptrOk(p) && c.im.isExec(p);
}
// First `lea reg,[rip+vt]` in the ctor whose value is immediately stored to [reg2+0] (the vtable install).
static uint32_t CtorVtable(const Ctx& c, uint32_t ctor) {
    if (!c.im.ptrOk(ctor) || !c.im.isExec(ctor)) return 0;
    for (uint32_t r = ctor; r < ctor + 0x80; ) {
        RipLea L;
        if (DecodeRipLea(c.im, r, L)) {
            if (VtableLike(c, L.target)) {
                uint8_t s0 = c.im.u8(L.at + L.len), s1 = c.im.u8(L.at + L.len + 1), m = c.im.u8(L.at + L.len + 2);
                if (s0 == 0x48 && s1 == 0x89) { uint8_t mod = m >> 6, rm = m & 7; if (mod == 0 && rm != 4 && rm != 5) return L.target; }   // mov [reg],rX disp0
            }
            r += L.len; continue;
        }
        ++r;
    }
    return 0;
}
// InternalConstructor<X> loads the object then calls/jmps X::X: `mov rcx,[rcx]` (48 8B 09) then E8/E9.
// Requiring the deref excludes the shared VTableHelperCtorCaller / other function-pointer args.
static uint32_t InternalCtorTarget(const Ctx& c, uint32_t fn) {
    if (!c.im.ptrOk(fn) || !c.im.isExec(fn)) return 0;
    bool deref = false;
    for (uint32_t r = fn; r < fn + 0x28; ) {
        uint8_t b0 = c.im.u8(r), b1 = c.im.u8(r + 1), b2 = c.im.u8(r + 2);
        if (b0 == 0x48 && b1 == 0x8B && b2 == 0x09) { deref = true; r += 3; continue; }
        uint32_t t = 0;
        if (b0 == 0xE8 && DecodeRel32(c.im, r, 0xE8, t)) return (deref && c.im.isExec(t)) ? t : 0;
        if (b0 == 0xE9 && DecodeRel32(c.im, r, 0xE9, t)) return (deref && c.im.isExec(t)) ? t : 0;
        ++r;
    }
    return 0;
}
// Recover a class's PRIMARY C++ vtable rva from its FClassParams.ClassNoRegisterFunc (X::StaticClass).
static uint32_t ClassVtable(const Ctx& c, uint32_t staticClassFn) {
    if (!c.im.ptrOk(staticClassFn) || !c.im.isExec(staticClassFn)) return 0;
    uint32_t f = staticClassFn;
    for (int hop = 0; hop < 4 && c.im.u8(f) == 0xE9; ++hop) { uint32_t t = 0; if (!DecodeRel32(c.im, f, 0xE9, t) || !c.im.isExec(t)) break; f = t; }
    // every `lea reg,[.text fn]` in GetPrivateStaticClass is a candidate ClassConstructor arg; the real
    // InternalConstructor<X> is the one with the deref-then-call shape reaching a ctor that installs a vtable.
    for (uint32_t r = f; r < f + 0x400; ) {
        RipLea L;
        if (DecodeRipLea(c.im, r, L)) {
            if (c.im.isExec(L.target)) {
                uint32_t ctor = InternalCtorTarget(c, L.target);
                if (ctor) { uint32_t vt = CtorVtable(c, ctor); if (vt) return vt; }
            }
            r += L.len; continue;
        }
        ++r;
    }
    return 0;
}

static int RunUnrealReflect(int argc, char** argv) {
    std::string cmd = argv[1];
    if (cmd == "ueglobals") return RunUeGlobals(argc, argv);
    std::string dllOverride, filter, usmap;
    std::vector<std::string> pos;
    bool json = false, wantProps = false;
    int maxN = 0;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--usmap" && i + 1 < argc && cmd == "uesdk") usmap = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--props") wantProps = true;
        else if (a == "--filter" && i + 1 < argc) filter = argv[++i];
        else if (a == "--max" && i + 1 < argc) maxN = atoi(argv[++i]);
        else pos.push_back(a);
    }
    bool single = (cmd == "ueclass" || cmd == "uestruct" || cmd == "ueenum");
    if (pos.empty() || ((single || cmd == "uevtable" || cmd == "uestaticclass") && pos.size() < 2)) { UsageUE(); return 1; }

    Ctx c;
    if (!LoadPeGeom(pos[0], dllOverride, c.g)) return 1;
    std::string err;
    bool needProps = wantProps || single || cmd == "ueclasses" || cmd == "uestructs" || cmd == "uesdk";
    if (!Build(c, err, needProps)) {
        std::cerr << "[ERROR] " << err << "\n";
        return 3;
    }

    auto lower = [](std::string s) { for (auto& ch : s) ch = (char)tolower((unsigned char)ch); return s; };
    std::string flt = lower(filter);

    // ---------- C++ SDK dump (all classes/structs/enums, offset-annotated) ----------
    if (cmd == "uesdk") { if (!usmap.empty()) return WriteUsmap(c, usmap); EmitSdk(c, flt); return 0; }

    // ---------- class C++ vtable + optional slot resolution ----------
    if (cmd == "uestaticclass") {
        std::string want = lower(pos[1]);
        const UClassRec* hit = nullptr;
        for (auto& r : c.classes) {
            std::string n = lower(r.name);
            if (n == want || (want.size() + 1 == n.size() && n.compare(1, std::string::npos, want) == 0)) { hit = &r; break; }
        }
        if (!hit) { std::cerr << "[ERROR] no UCLASS named '" << pos[1] << "' among " << c.classes.size() << " recovered classes\n"; return 1; }
        // StaticClass() = FClassParams.ClassNoRegisterFunc (the +0x00 field); the zero-arg accessor
        // that returns the live UClass* singleton. 0 if the class params had no such pointer.
        uint32_t sc = hit->staticClassFn;
        if (json) {
            char t[64]; printf("{\"module\":\"%s\",\"class\":\"%s\",\"class_params_rva\":\"0x%X\"", c.g.moduleName.c_str(), hit->name.c_str(), hit->params);
            if (sc) { snprintf(t, sizeof t, "0x%X", sc); printf(",\"static_class_rva\":\"%s\",\"static_class_va\":\"0x%llX\"}\n", t, (unsigned long long)(c.g.base + sc)); }
            else printf(",\"static_class_rva\":null}\n");
        } else if (sc) {
            printf("// uestaticclass %s %s\n", c.g.moduleName.c_str(), hit->name.c_str());
            printf("   StaticClass()  ->  +0x%X  (VA 0x%llX)   [FClassParams +0x%X, field +0x00]\n", sc, (unsigned long long)(c.g.base + sc), hit->params);
        } else { std::cerr << "[ERROR] " << hit->name << " has no recoverable StaticClass pointer (ClassParams +0x" << std::hex << hit->params << ")\n"; return 3; }
        return 0;
    }
    if (cmd == "uevtable") {
        std::string want = lower(pos[1]);
        const UClassRec* hit = nullptr;
        for (auto& r : c.classes) {   // match like ueclass: exact, or with the A/U/F/I prefix dropped
            std::string n = lower(r.name);
            if (n == want || (want.size() + 1 == n.size() && n.compare(1, std::string::npos, want) == 0)) { hit = &r; break; }
        }
        if (!hit) { std::cerr << "[ERROR] no UCLASS named '" << pos[1] << "' among " << c.classes.size() << " recovered classes\n"; return 1; }
        uint32_t vt = ClassVtable(c, hit->staticClassFn);
        if (!vt) {
            std::cerr << "[ERROR] could not recover the C++ vtable for " << hit->name
                      << " (StaticClass +0x" << std::hex << hit->staticClassFn << std::dec << ").\n";
            if (c.gen == GEN_UE5)
                std::cerr << "        UE5's X::StaticClass INLINES GetPrivateStaticClass, so the per-class\n"
                             "        InternalConstructor isn't a separate `mov rcx,[rcx]; call ctor` thunk the\n"
                             "        way it is in UE4. uevtable currently recovers UE4 vtables only; UE5's\n"
                             "        inlined-constructor chain is not yet decoded.\n";
            return 3;
        }
        uint64_t vtva = c.g.base + vt;
        // slot run: code pointers until the first non-code qword. This is an UPPER BOUND on the real
        // vtable length — vtables are packed contiguously in .rdata, so the run usually spills into the
        // next class's vtable. Fine for resolving a known slot; the full dump is capped and says so.
        uint32_t nslots = 0; for (; nslots < 0x400; ++nslots) { uint32_t t = c.im.ptr(vt + nslots * 8); if (!c.im.ptrOk(t) || !c.im.isExec(t)) break; }
        if (pos.size() >= 3) {
            // slot arg: 0x.. = byte offset, otherwise a decimal slot index
            std::string s = pos[2]; uint32_t off;
            if (s.rfind("0x", 0) == 0 || s.rfind("0X", 0) == 0) off = (uint32_t)strtoul(s.c_str(), nullptr, 16);
            else off = (uint32_t)strtoul(s.c_str(), nullptr, 10) * 8;
            uint32_t tgt = c.im.ptr(vt + off);
            if (json) {
                char t[64]; printf("{\"module\":\"%s\",\"class\":\"%s\",\"vtable_rva\":\"0x%X\"", c.g.moduleName.c_str(), hit->name.c_str(), vt);
                printf(",\"slot\":%u,\"slot_offset\":\"0x%X\"", off / 8, off);
                if (c.im.ptrOk(tgt) && c.im.isExec(tgt)) { snprintf(t, sizeof t, "0x%X", tgt); printf(",\"target_rva\":\"%s\",\"target_va\":\"0x%llX\"", t, (unsigned long long)(c.g.base + tgt)); }
                else printf(",\"target_rva\":null,\"target_status\":\"slot out of range / not a code pointer\"");
                printf("}\n");
            } else {
                printf("// uevtable %s %s   primary vtable +0x%X (VA 0x%llX), %u slot(s)\n", c.g.moduleName.c_str(), hit->name.c_str(), vt, (unsigned long long)vtva, nslots);
                if (c.im.ptrOk(tgt) && c.im.isExec(tgt))
                    printf("   slot %u (+0x%X)  ->  +0x%X  (VA 0x%llX)\n", off / 8, off, tgt, (unsigned long long)(c.g.base + tgt));
                else printf("   slot %u (+0x%X)  ->  (out of range / not a code pointer)\n", off / 8, off);
            }
            return 0;
        }
        // no slot: report the vtable and dump every slot
        if (json) {
            printf("{\"module\":\"%s\",\"class\":\"%s\",\"vtable_rva\":\"0x%X\",\"vtable_va\":\"0x%llX\",\"slots\":[", c.g.moduleName.c_str(), hit->name.c_str(), vt, (unsigned long long)vtva);
            for (uint32_t i = 0; i < nslots; ++i) { uint32_t t = c.im.ptr(vt + i * 8); char b[32]; snprintf(b, sizeof b, "0x%X", t); printf("%s\"%s\"", i ? "," : "", b); }
            printf("]}\n");
        } else {
            uint32_t cap = nslots < 256 ? nslots : 256;
            printf("// uevtable %s %s   primary C++ vtable +0x%X (VA 0x%llX)\n", c.g.moduleName.c_str(), hit->name.c_str(), vt, (unsigned long long)vtva);
            printf("//   <= %u code-pointer slot(s) before the first non-code qword (an UPPER BOUND: the run\n", nslots);
            printf("//   usually spills into the next class's vtable). Pass a slot index/offset to resolve one.\n");
            for (uint32_t i = 0; i < cap; ++i) { uint32_t t = c.im.ptr(vt + i * 8); printf("   [%3u]  +0x%-4X  +0x%X  (VA 0x%llX)\n", i, i * 8, t, (unsigned long long)(c.g.base + t)); }
            if (cap < nslots) printf("   // ... capped at %u\n", cap);
        }
        return 0;
    }

    // ---------- single-item views ----------
    if (cmd == "ueclass") {
        std::string want = lower(pos[1]);
        const UClassRec* hit = nullptr;
        for (auto& r : c.classes) {
            std::string n = lower(r.name);
            if (n == want || (n.size() == want.size() + 1 && n.compare(1, std::string::npos, want) == 0)) { hit = &r; break; }
        }
        if (!hit) { std::cerr << "[ERROR] no UCLASS named '" << pos[1] << "' among " << c.classes.size() << " recovered classes\n"; return 1; }
        if (json) {
            std::ostringstream o; char t[64];
            o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"name\":\"" << JsonEsc(hit->name) << "\"";
            o << ",\"name_evidence\":\"" << hit->nameHow << "\"";
            o << ",\"super\":\"" << JsonEsc(hit->super) << "\",\"package\":\"" << JsonEsc(hit->package) << "\"";
            o << ",\"config\":\"" << JsonEsc(hit->config) << "\"";
            snprintf(t, sizeof(t), "0x%X", hit->classFlags); o << ",\"class_flags\":\"" << t << "\"";
            if (hit->sizeFromBody) { snprintf(t, sizeof(t), "0x%X", hit->sizeBody); o << ",\"size\":\"" << t << "\",\"size_evidence\":\"GetPrivateStaticClassBody\""; }
            else if (hit->sizeFromBool) { snprintf(t, sizeof(t), "0x%X", hit->sizeBool); o << ",\"size\":\"" << t << "\",\"size_evidence\":\"FBoolPropertyParams.SizeOfOuter\""; }
            else o << ",\"size\":null,\"size_evidence\":\"unresolved\"";
            if (hit->sizeFromBool && hit->sizeFromBody) o << ",\"size_second_reader_agrees\":" << (hit->sizeDisagree ? "false" : "true");
            o << ",\"engine_layout\":\"" << GenLabel(c.gen) << "\"";
            if (hit->alignKnown) o << ",\"align\":" << hit->alignBody;
            else o << ",\"align\":null,\"align_status\":\"not available on UE4 (GetPrivateStaticClassBody has no alignment argument)\"";
            snprintf(t, sizeof(t), "0x%X", hit->params); o << ",\"class_params_rva\":\"" << t << "\"";
            snprintf(t, sizeof(t), "0x%X", hit->ctor);   o << ",\"z_construct_rva\":\"" << t << "\"";
            snprintf(t, sizeof(t), "0x%X", hit->classFlags);
            o << ",\"class_flags\":\"" << t << "\",\"class_flags_decoded\":\"" << JsonEsc(ClassFlagsStr(hit->classFlags)) << "\"";
            o << ",\"num_properties\":" << hit->nProps << ",\"num_functions\":" << hit->nFuncs
                << ",\"num_interfaces\":" << hit->nIfaces;
            o << ",\"interfaces\":[";
            for (size_t i = 0; i < hit->ifaces.size(); ++i) {
                if (i) o << ",";
                o << "{\"name\":\"" << JsonEsc(hit->ifaces[i].name) << "\"";
                if (hit->ifaces[i].offsetKnown) { snprintf(t, sizeof(t), "0x%X", (unsigned)hit->ifaces[i].offset); o << ",\"vtable_offset\":\"" << t << "\""; }
                o << "}";
            }
            o << "]";
            o << ",\"properties\":" << JProps(hit->props);
            o << ",\"functions\":[";
            for (size_t i = 0; i < hit->funcs.size(); ++i) {
                const UFunc& f = hit->funcs[i];
                if (i) o << ",";
                snprintf(t, sizeof(t), "0x%X", f.ctor);
                o << "{\"name\":\"" << JsonEsc(f.name) << "\",\"z_construct_rva\":\"" << t << "\"";
                o << ",\"signature\":\"" << JsonEsc(FuncSigText(f)) << "\"";
                snprintf(t, sizeof(t), "0x%X", f.funcFlags);
                o << ",\"func_flags\":\"" << t << "\",\"func_flags_decoded\":\"" << JsonEsc(FuncFlagsStr(f.funcFlags)) << "\"";
                if (f.nativeFn) { snprintf(t, sizeof(t), "0x%X", f.nativeFn); o << ",\"native_rva\":\"" << t << "\""; }
                else if (f.nativeAmbiguous) o << ",\"native_rva\":null,\"native_status\":\"ambiguous (pooled name)\"";
                else o << ",\"native_rva\":null";
                if (f.haveSig) o << ",\"params\":" << JProps(f.sig);
                o << "}";
            }
            o << "]}";
            printf("%s\n", o.str().c_str());
            return 0;
        }
        printf("// ueclass %s %s   (%s layout)\n", c.g.moduleName.c_str(), hit->name.c_str(), GenLabel(c.gen));
        printf("//   name evidence : %s", hit->nameHow);
        if (!hit->nameFromLiteral.empty()) printf("  (StaticClass literal: \"%s\")", hit->nameFromLiteral.c_str());
        printf("\n");
        printf("//   super         : %s\n", hit->super.empty() ? "(unresolved)" : hit->super.c_str());
        printf("//   package       : %s%s%s\n", hit->package.empty() ? "(unresolved)" : hit->package.c_str(),
            hit->config.empty() ? "" : "   config=", hit->config.c_str());
        if (hit->sizeFromBody || hit->sizeFromBool) {
            char alignTxt[80];
            if (hit->alignKnown) snprintf(alignTxt, sizeof(alignTxt), "align %u", hit->alignBody);
            else snprintf(alignTxt, sizeof(alignTxt), "align (not available on UE4)");
            printf("//   size          : 0x%X (%u)  %s   [%s]\n",
                hit->sizeFromBody ? hit->sizeBody : hit->sizeBool,
                hit->sizeFromBody ? hit->sizeBody : hit->sizeBool,
                alignTxt,
                hit->sizeFromBody ? "GetPrivateStaticClassBody immediate" : "FBoolPropertyParams.SizeOfOuter");
            if (hit->sizeFromBody && hit->sizeFromBool)
                printf("//   size 2nd read : 0x%X from FBoolPropertyParams.SizeOfOuter  -> %s\n",
                    hit->sizeBool, hit->sizeDisagree ? "!! DISAGREES" : "agrees");
        } else printf("//   size          : unresolved (no bitfield bool and no parseable GetPrivateStaticClassBody)\n");
        printf("//   ClassFlags    : 0x%08X (%s)\n", hit->classFlags, ClassFlagsStr(hit->classFlags).c_str());
        printf("//   ClassParams +0x%X   Z_Construct +0x%X\n", hit->params, hit->ctor);
        printf("//   %u propert%s (INCLUDING container inner properties), %u function(s), %u interface(s)\n",
            hit->nProps, hit->nProps == 1 ? "y" : "ies", hit->nFuncs, hit->nIfaces);
        if (!hit->ifaces.empty()) {
            printf("// interfaces (%zu):\n", hit->ifaces.size());
            for (auto& it : hit->ifaces) {
                char off[32] = "";
                if (it.offsetKnown) snprintf(off, sizeof(off), "vtable @0x%X", (unsigned)it.offset);
                printf("   %-48s %s\n", it.name.empty() ? "<unresolved>" : it.name.c_str(), off);
            }
        }
        printf("// offset    name                                     type\n");
        PrintProps(hit->props, "   ", /*showFlags*/true);
        if (!hit->funcs.empty()) {
            printf("// UFUNCTIONs (%zu):   z+ = Z_Construct (reflection), native + = UFunction::Func (exec thunk)\n", hit->funcs.size());
            PrintFuncs(hit->funcs, "   ");
        }
        return 0;
    }
    if (cmd == "uestruct") {
        std::string want = lower(pos[1]);
        const UStructRec* hit = nullptr;
        for (auto& r : c.structs) {
            std::string n = lower(r.name);
            if (n == want || (want.size() == n.size() + 1 && want[0] == 'f' && want.compare(1, std::string::npos, n) == 0)) { hit = &r; break; }
        }
        if (!hit) { std::cerr << "[ERROR] no USTRUCT named '" << pos[1] << "' among " << c.structs.size() << " recovered structs\n"; return 1; }
        if (json) {
            std::ostringstream o; char t[64];
            o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"engine_layout\":\"" << GenLabel(c.gen) << "\",\"name\":\"" << JsonEsc(hit->name) << "\"";
            o << ",\"super\":\"" << JsonEsc(hit->super) << "\"";
            snprintf(t, sizeof(t), "0x%X", hit->sizeOf); o << ",\"size\":\"" << t << "\",\"align\":" << hit->alignOf;
            snprintf(t, sizeof(t), "0x%X", hit->structFlags); o << ",\"struct_flags\":\"" << t << "\",\"struct_flags_decoded\":\"" << JsonEsc(StructFlagsStr(hit->structFlags)) << "\"";
            snprintf(t, sizeof(t), "0x%X", hit->params); o << ",\"struct_params_rva\":\"" << t << "\"";
            o << ",\"num_properties\":" << hit->nProps << ",\"properties\":" << JProps(hit->props) << "}";
            printf("%s\n", o.str().c_str()); return 0;
        }
        printf("// uestruct %s F%s   (%s layout)\n", c.g.moduleName.c_str(), hit->name.c_str(), GenLabel(c.gen));
        printf("//   super  : %s\n", hit->super.empty() ? "(none)" : hit->super.c_str());
        printf("//   size   : 0x%X (%u)   align %u   StructParams +0x%X\n",
            hit->sizeOf, hit->sizeOf, hit->alignOf, hit->params);
        printf("//   StructFlags : 0x%08X (%s)\n", hit->structFlags, StructFlagsStr(hit->structFlags).c_str());
        printf("//   %u propert%s (INCLUDING container inner properties)\n", hit->nProps, hit->nProps == 1 ? "y" : "ies");
        printf("// offset    name                                     type\n");
        PrintProps(hit->props, "   ", /*showFlags*/true);
        return 0;
    }
    if (cmd == "ueenum") {
        std::string want = lower(pos[1]);
        const UEnumRec* hit = nullptr;
        for (auto& r : c.enums) if (lower(r.name) == want) { hit = &r; break; }
        if (!hit) { std::cerr << "[ERROR] no UENUM named '" << pos[1] << "' among " << c.enums.size() << " recovered enums\n"; return 1; }
        if (json) {
            std::ostringstream o; char t[64];
            o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"engine_layout\":\"" << GenLabel(c.gen) << "\",\"name\":\"" << JsonEsc(hit->name)
                << "\",\"cpp_type\":\"" << JsonEsc(hit->cppType) << "\",\"count\":" << hit->n << ",\"values\":[";
            for (size_t i = 0; i < hit->values.size(); ++i) {
                if (i) o << ",";
                o << "{\"name\":\"" << JsonEsc(hit->values[i].first) << "\",\"value\":" << hit->values[i].second << "}";
            }
            snprintf(t, sizeof(t), "0x%X", hit->params);
            o << "],\"enum_params_rva\":\"" << t << "\"}";
            printf("%s\n", o.str().c_str()); return 0;
        }
        printf("// ueenum %s %s   (cpp type %s, %u enumerator(s), EnumParams +0x%X, %s layout)\n",
            c.g.moduleName.c_str(), hit->name.c_str(), hit->cppType.c_str(), hit->n, hit->params, GenLabel(c.gen));
        for (auto& v : hit->values) printf("   %-56s = %lld\n", v.first.c_str(), (long long)v.second);
        return 0;
    }

    // ---------- list views ----------
    auto pass = [&](const std::string& n) { return flt.empty() || lower(n).find(flt) != std::string::npos; };

    if (cmd == "ueenums") {
        size_t total = 0, shown = 0;
        for (auto& r : c.enums) if (pass(r.name)) total++;
        if (json) {
            std::ostringstream o; char t[64];
            o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"kind\":\"uenum\",\"engine_layout\":\"" << GenLabel(c.gen) << "\",\"total\":" << total << ",\"enums\":[";
            bool first = true;
            for (auto& r : c.enums) {
                if (!pass(r.name)) continue;
                if (maxN && (int)shown >= maxN) break;
                if (!first) o << ","; first = false; shown++;
                snprintf(t, sizeof(t), "0x%X", r.params);
                o << "{\"name\":\"" << JsonEsc(r.name) << "\",\"cpp_type\":\"" << JsonEsc(r.cppType)
                    << "\",\"count\":" << r.n << ",\"enum_params_rva\":\"" << t << "\"}";
            }
            o << "],\"shown\":" << shown << ",\"capped\":" << ((maxN && shown < total) ? "true" : "false") << "}";
            printf("%s\n", o.str().c_str()); return 0;
        }
        printf("// ueenums %s  — %zu UENUM(s)%s   (%s layout)\n", c.g.moduleName.c_str(), total, filter.empty() ? "" : " matching filter", GenLabel(c.gen));
        for (auto& r : c.enums) {
            if (!pass(r.name)) continue;
            if (maxN && (int)shown >= maxN) break;
            shown++;
            printf("  %-56s %4u value(s)   +0x%X\n", r.name.c_str(), r.n, r.params);
        }
        if (maxN && shown < total) printf("// ... %zu more (capped by --max %d)\n", total - shown, maxN);
        return 0;
    }

    if (cmd == "uestructs") {
        size_t total = 0, shown = 0;
        for (auto& r : c.structs) if (pass(r.name)) total++;
        if (json) {
            std::ostringstream o; char t[64];
            o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"kind\":\"ustruct\",\"engine_layout\":\"" << GenLabel(c.gen) << "\",\"total\":" << total << ",\"structs\":[";
            bool first = true;
            for (auto& r : c.structs) {
                if (!pass(r.name)) continue;
                if (maxN && (int)shown >= maxN) break;
                if (!first) o << ","; first = false; shown++;
                snprintf(t, sizeof(t), "0x%X", r.sizeOf);
                o << "{\"name\":\"" << JsonEsc(r.name) << "\",\"super\":\"" << JsonEsc(r.super)
                    << "\",\"size\":\"" << t << "\",\"align\":" << r.alignOf
                    << ",\"num_properties\":" << r.nProps;
                if (wantProps) o << ",\"properties\":" << JProps(r.props);
                o << "}";
            }
            o << "],\"shown\":" << shown << ",\"capped\":" << ((maxN && shown < total) ? "true" : "false") << "}";
            printf("%s\n", o.str().c_str()); return 0;
        }
        printf("// uestructs %s  — %zu USTRUCT(s)%s   (%s layout)\n", c.g.moduleName.c_str(), total, filter.empty() ? "" : " matching filter", GenLabel(c.gen));
        printf("// name                                                     size  align  props  super\n");
        for (auto& r : c.structs) {
            if (!pass(r.name)) continue;
            if (maxN && (int)shown >= maxN) break;
            shown++;
            printf("  %-54s %5X %5u %6u  %s\n", r.name.c_str(), r.sizeOf, r.alignOf, r.nProps, r.super.c_str());
            if (wantProps) PrintProps(r.props, "      ");
        }
        if (maxN && shown < total) printf("// ... %zu more (capped by --max %d)\n", total - shown, maxN);
        return 0;
    }

    // ueclasses
    {
        size_t total = 0, shown = 0, withSize = 0, propTotal = 0, offKnown = 0;
        for (auto& r : c.classes) {
            if (!pass(r.name)) continue;
            total++;
            if (r.sizeFromBody || r.sizeFromBool) withSize++;
            for (auto& d : r.props) { propTotal++; if (d.offsetKnown) offKnown++; }
        }
        if (json) {
            std::ostringstream o; char t[64];
            o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"kind\":\"uclass\""
                << ",\"engine_layout\":\"" << GenLabel(c.gen) << "\""
                << ",\"engine_layout_evidence\":\"" << JsonEsc(c.genNote) << "\""
                << ",\"property_kind_numbering\":\"" << JsonEsc(c.kindNote) << "\",\"total\":" << total
                << ",\"total_properties\":" << propTotal
                << ",\"properties_with_offset\":" << offKnown
                << ",\"classes_with_size\":" << withSize
                << ",\"class_align_available\":" << (c.gen == GEN_UE4 ? "false" : "true")
                << ",\"name_cross_check\":{\"agree\":" << c.nameAgree << ",\"disagree\":" << c.nameDisagree << "}"
                << ",\"size_cross_check\":{\"both_readers\":" << c.sizeBoth << ",\"agree\":" << c.sizeAgree << "}"
                << ",\"native_bool_cross_check\":{\"agree\":" << c.boolNativeAgree << ",\"disagree\":" << c.boolNativeDisagree << "}"
                << ",\"consistency\":{"
                << "\"offset_lt_class_size\":{\"checked\":" << c.auOffChecked << ",\"failed\":" << c.auOffOverflow << "}"
                << ",\"declaration_order\":{\"checked\":" << c.auOrderChecked << ",\"failed\":" << c.auOrderBroken << "}"
                << ",\"single_bit_masks\":{\"checked\":" << c.auMaskChecked << ",\"failed\":" << c.auMaskMulti << "}"
                << ",\"super_resolved\":{\"checked\":" << c.auSuperChecked << ",\"failed\":" << c.auSuperUnresolved << "}"
                << ",\"offset_lt_struct_size\":{\"checked\":" << c.auStructChecked << ",\"failed\":" << c.auStructOverflow << "}}"
                << ",\"unresolved_property_kinds\":" << c.propsUnresolvedKind
                << ",\"unresolved_bool_offsets\":" << c.boolsUnresolved
                << ",\"classes\":[";
            bool first = true;
            for (auto& r : c.classes) {
                if (!pass(r.name)) continue;
                if (maxN && (int)shown >= maxN) break;
                if (!first) o << ","; first = false; shown++;
                o << "{\"name\":\"" << JsonEsc(r.name) << "\",\"name_evidence\":\"" << r.nameHow
                    << "\",\"super\":\"" << JsonEsc(r.super)
                    << "\",\"package\":\"" << JsonEsc(r.package) << "\"";
                if (r.sizeFromBody || r.sizeFromBool) {
                    snprintf(t, sizeof(t), "0x%X", r.sizeFromBody ? r.sizeBody : r.sizeBool);
                    o << ",\"size\":\"" << t << "\",\"size_evidence\":\"" << (r.sizeFromBody ? "GetPrivateStaticClassBody" : "SizeOfOuter") << "\"";
                } else o << ",\"size\":null,\"size_evidence\":\"unresolved\"";
                o << ",\"align\":" << r.alignBody << ",\"num_properties\":" << r.nProps << ",\"num_functions\":" << r.nFuncs;
                snprintf(t, sizeof(t), "0x%X", r.params); o << ",\"class_params_rva\":\"" << t << "\"";
                if (wantProps) o << ",\"properties\":" << JProps(r.props);
                o << "}";
            }
            o << "],\"shown\":" << shown << ",\"capped\":" << ((maxN && shown < total) ? "true" : "false") << "}";
            printf("%s\n", o.str().c_str()); return 0;
        }
        printf("// ueclasses %s   (static %s reflection recovery from the on-disk PE)\n",
            c.g.moduleName.c_str(), GenLabel(c.gen));
        printf("// engine generation: %s   <- %s\n", GenLabel(c.gen), c.genNote.c_str());
        printf("// %s\n", c.kindNote.c_str());
        printf("// %s\n", c.discoveryNote.c_str());
        printf("// %zu UCLASS, %zu USTRUCT, %zu UENUM recovered from the image\n",
            c.classes.size(), c.structs.size(), c.enums.size());
        printf("// %zu propert%s across the listed classes; %zu with a recovered offset, %zu unresolved\n",
            propTotal, propTotal == 1 ? "y" : "ies", offKnown, propTotal - offKnown);
        printf("// class names: %u from the registration table, %u from a StaticClass literal, %u UNNAMED\n",
            c.namedByRegTable, c.namedByLiteral, c.unnamedClasses);
        printf("// name cross-check (registration table vs StaticClass literal): %u agree, %u DISAGREE\n",
            c.nameAgree, c.nameDisagree);
        for (auto& s : c.nameDisagreements) printf("//   !! %s\n", s.c_str());
        printf("// size  cross-check (GetPrivateStaticClassBody vs FBoolPropertyParams.SizeOfOuter): %u classes have both, %u agree\n",
            c.sizeBoth, c.sizeAgree);
        if (c.gen == GEN_UE4) {
            printf("// class alignment is NOT AVAILABLE on UE4: GetPrivateStaticClassBody has no alignment argument\n");
            printf("// native-bool cross-check (FBoolPropertyParams +0x34 marker vs decoded SetBitFunc): %u agree, %u DISAGREE\n",
                c.boolNativeAgree, c.boolNativeDisagree);
        }
        printf("// internal consistency: %u/%u property offsets inside the class size; %u/%u adjacent pairs in declaration order;\n"
            "//                       %u/%u bitfield masks are a single bit; %u/%u classes resolved a super; %u/%u struct offsets inside the struct size\n",
            c.auOffChecked - c.auOffOverflow, c.auOffChecked,
            c.auOrderChecked - c.auOrderBroken, c.auOrderChecked,
            c.auMaskChecked - c.auMaskMulti, c.auMaskChecked,
            c.auSuperChecked - c.auSuperUnresolved, c.auSuperChecked,
            c.auStructChecked - c.auStructOverflow, c.auStructChecked);
        for (auto& s : c.auExamples) printf("//   !! %s\n", s.c_str());
        if (c.propsUnresolvedKind) printf("// !! %u property descriptor(s) had an unrecognised kind byte — listed as UNRESOLVED, not dropped\n", c.propsUnresolvedKind);
        if (c.boolsUnresolved)     printf("// !! %u bool propert%s SetBitFunc thunk did not match a decodable form — offset UNRESOLVED\n", c.boolsUnresolved, c.boolsUnresolved == 1 ? "y's" : "ies'");
        if (c.classSitesNoParams)  printf("// !! %u ConstructUClass site(s) whose FClassParams could not be recovered\n", c.classSitesNoParams);
        printf("// %zu class(es)%s\n", total, filter.empty() ? "" : " matching filter");
        printf("// name                                                     size  props funcs  super\n");
        for (auto& r : c.classes) {
            if (!pass(r.name)) continue;
            if (maxN && (int)shown >= maxN) break;
            shown++;
            char sz[24];
            if (r.sizeFromBody || r.sizeFromBool) snprintf(sz, sizeof(sz), "%5X", r.sizeFromBody ? r.sizeBody : r.sizeBool);
            else snprintf(sz, sizeof(sz), "    ?");
            printf("  %-54s %s %6u %5u  %s%s\n", r.name.c_str(), sz, r.nProps, r.nFuncs,
                r.super.c_str(), r.sizeDisagree ? "   !! size readers disagree" : "");
            if (wantProps) PrintProps(r.props, "      ");
        }
        if (maxN && shown < total) printf("// ... %zu more (capped by --max %d)\n", total - shown, maxN);
        return 0;
    }
}

} // namespace uerefl

static int RunUnrealReflect(int argc, char** argv) { return uerefl::RunUnrealReflect(argc, argv); }

#endif // RM_NO_UNREAL (P8: whole-file drop guard)
