// HelpVerbsUnreal.cpp -- help entries (category: unreal): UE reflection from the file.
#include "help/HelpData.h"

namespace rmhelp {

#define RM_UE_DLL \
    "--dll <path>   analyse this file under the module name. WARNING: also records the path\n" \
    "               in .reverseme/dllpaths.txt, replacing what that module name means for\n" \
    "               later runs\n"
#define RM_UE_HEADER \
    "Every listing starts with `//` header lines: the engine layout detected and why, the\n" \
    "UECodeGen ConstructUClass/UScriptStruct/UEnum functions found (by majority vote), the\n" \
    "counts recovered, and cross-checks (names and sizes read two independent ways: `agree`\n" \
    "vs `DISAGREE`; offsets inside sizes). A `!!` line counts entries that could not be\n" \
    "decoded (printed UNRESOLVED, never dropped).\n"
#define RM_UE_EXIT "Exit 0 ok, 1 error (bad arguments, name not found), 3 no UE reflection data.\n"

void AddVerbsUnreal(std::vector<VerbDoc>& v) {
    v.push_back({"ueclasses", "", "unreal",
        "list UCLASSes recovered from an Unreal Engine executable",
        "reverseme ueclasses <module> [--filter <substr>] [--props] [--max N] [--json]\n",
        "<module>   the game executable (a UE 5.5 build, e.g. MyGame-Win64-Shipping.exe)\n",
        "--filter <substr>   only classes whose name contains it (case-insensitive)\n"
        "--props             also list every property under each class\n"
        "--max N             stop after N classes (default 0 = all)\n"
        "--json              one JSON document: {module, kind, engine_layout, total, ...}\n"
        RM_UE_DLL,
        "Reads the registration tables UnrealHeaderTool compiled into .rdata/.data and rebuilds\n"
        "the reflection graph without running the game: per class its super, package, size,\n"
        "alignment and every property with NAME, TYPE and BYTE OFFSET (plus the bit mask of\n"
        "bitfield bools). A .usmap has no offsets or sizes; other dumpers need the game to run.\n"
        "Implemented layout: UE 5.5 (WITH_METADATA=0); nothing is hard-coded to one build.\n",
        RM_UE_HEADER
        "Then one row per class:  <name>  <size>  <props>  <funcs>  <super>\n"
        "size is HEX (50 = 0x50 bytes); props/funcs are counts. With --props each class is\n"
        "followed by `<offset> <name> <type>` rows (same format as `ueclass`).\n"
        "`// ... N more (capped by --max M)` = the list was cut.\n" RM_UE_EXIT,
        "reverseme ueclasses MyGame.exe --filter Weapon\n"
        "reverseme ueclasses HaloCampaignEvolved.exe --filter Weapon --max 5\n"
        "    example on a real UE 5.5 game: 6 classes, e.g.\n"
        "    UBlamWeaponComponent   408   25   47  UBlamObjectTypeComponent\n",
        "ueclass uestructs ueenums ueglobals",
        "all"});

    v.push_back({"ueclass", "", "unreal",
        "one UCLASS: size, super, package, property offsets, functions",
        "reverseme ueclass <module> <ClassName> [--json]\n",
        "<module>     the game executable\n"
        "<ClassName>  as listed by ueclasses; case-insensitive, the U/A prefix may be left off\n"
        "             (UBlamWeaponComponent = BlamWeaponComponent)\n",
        "--json   the same data as JSON\n" RM_UE_DLL,
        "The full layout of one class, for reading objects in memory (live `read`/`chain`) or\n"
        "declaring a matching C struct.\n",
        "Header (`//`): name evidence, super class, package and config, size in hex and decimal\n"
        "with how it was read and a second independent read (`-> agrees`), ClassFlags and the\n"
        "addresses of ClassParams / Z_Construct. Then property rows:\n"
        "  <offset>  <name>  <type>     offset in hex from the object start\n"
        "Types: Bool, Int, Float, Object<Class>, Struct<Name>, Enum<Name>, Array<...>,\n"
        "InlineMulticastDelegate<...>, ... Rows marked `^inner` are a container's element\n"
        "property (offset relative to the element). Then `// UFUNCTIONs (N):`, one row per\n"
        "function: `z+0xRVA <ret> <name>(<params>)   native +0xRVA` where z+ is the\n"
        "Z_Construct reflection thunk and `native +` is UFunction::Func (the native exec thunk,\n"
        "the address to hook), followed by an indented `[EFunctionFlags...]` line. Property and\n"
        "class/struct flag words are decoded to names too. `// interfaces (N):` lists implemented\n"
        "interfaces with the vtable offset inside the object.\n"
        RM_UE_EXIT,
        "reverseme ueclass MyGame.exe MyPlayerController\n"
        "reverseme ueclass HaloCampaignEvolved.exe UBlamWeaponComponent\n"
        "    size 0x408; 0xB0 bHideWeaponOnZoom Bool; 0x388 WeaponDataAsset Object<...>\n",
        "ueclasses uestruct ueenum",
        "all"});

    v.push_back({"uestructs", "", "unreal",
        "list USTRUCTs (script structs) recovered from a UE executable",
        "reverseme uestructs <module> [--filter <substr>] [--props] [--max N] [--json]\n",
        "<module>   the game executable\n",
        "--filter <substr>   only structs whose name contains it (case-insensitive)\n"
        "--props             also list every property under each struct\n"
        "--max N             stop after N structs (default 0 = all)\n"
        "--json              the same data as JSON\n" RM_UE_DLL,
        "Like ueclasses, for USTRUCTs (value types embedded in classes and arrays).\n",
        RM_UE_HEADER
        "Then one row per struct:  <name>  <size>  <align>  <props>  <super>\n"
        "Names are shown without the F prefix; size is HEX (1C = 0x1C bytes).\n" RM_UE_EXIT,
        "reverseme uestructs MyGame.exe --filter Transform\n"
        "reverseme uestructs HaloCampaignEvolved.exe --filter Weapon --max 3\n"
        "    BlamWeaponBarrel   1C   4   10\n",
        "uestruct ueclasses",
        "all"});

    v.push_back({"uestruct", "", "unreal",
        "one USTRUCT: size, alignment, property offsets",
        "reverseme uestruct <module> <StructName> [--json]\n",
        "<module>      the game executable\n"
        "<StructName>  as listed by uestructs; case-insensitive, with or without the F prefix\n",
        "--json   the same data as JSON\n" RM_UE_DLL,
        "The layout of one script struct.\n",
        "Header: super (or none), size in hex and decimal, alignment, StructFlags, StructParams\n"
        "address, property count. Then `<offset> <name> <type>` rows as in `ueclass`; `^inner`\n"
        "rows are the element/underlying property of the row below (an enum's UnderlyingType,\n"
        "an array's element).\n" RM_UE_EXIT,
        "reverseme uestruct MyGame.exe FMyStruct\n"
        "reverseme uestruct HaloCampaignEvolved.exe BlamPlayerTraitWeapons\n"
        "    size 0x5, align 1; 0x0 DamageModifierPercentageSetting Enum<...>\n",
        "uestructs ueclass",
        "all"});

    v.push_back({"ueenums", "", "unreal",
        "list UENUMs recovered from a UE executable",
        "reverseme ueenums <module> [--filter <substr>] [--max N] [--json]\n",
        "<module>   the game executable\n",
        "--filter <substr>   only enums whose name contains it (case-insensitive)\n"
        "--max N             stop after N enums (default 0 = all)\n"
        "--json              the same data as JSON\n" RM_UE_DLL,
        "Lists the reflected enums; `ueenum` prints one with its values.\n",
        "`// ueenums <module> -- N UENUM(s) matching filter`, then per enum:\n"
        "  <name>   <count> value(s)   +0xRVA     (RVA of its EnumParams descriptor)\n"
        RM_UE_EXIT,
        "reverseme ueenums MyGame.exe --filter Weapon\n"
        "reverseme ueenums HaloCampaignEvolved.exe --filter Weapon --max 3\n",
        "ueenum",
        "all"});

    v.push_back({"ueenum", "", "unreal",
        "one UENUM with every enumerator name and value",
        "reverseme ueenum <module> <EnumName> [--json]\n",
        "<module>    the game executable\n"
        "<EnumName>  as listed by ueenums (case-insensitive)\n",
        "--json   the same data as JSON\n" RM_UE_DLL,
        "Prints the name -> value table, e.g. to read an enum field found with ueclass.\n",
        "Header: C++ type, enumerator count, EnumParams address. Then one line per value:\n"
        "  Enum::Name   = <decimal value>\n" RM_UE_EXIT,
        "reverseme ueenum MyGame.exe EMyState\n"
        "reverseme ueenum HaloCampaignEvolved.exe EBlamUnitWeaponIndex\n"
        "    EBlamUnitWeaponIndex::Primary = 0 ... ::None = 255\n",
        "ueenums ueclass",
        "all"});

    v.push_back({"ueglobals", "", "unreal",
        "locate GNames, GUObjectArray, GEngine and GWorld in the file",
        "reverseme ueglobals <module> [--json]\n",
        "<module>   the game executable\n",
        "--json   {module, pinned, total, anchors:[{name, pinned, rva, va, confidence, ...}]}\n"
        RM_UE_DLL,
        "Each global is located by a RULE over this binary (an anchor string, the code that\n"
        "references it, a structural idiom in that code), never a stored address. An anchor\n"
        "whose rule does not fire prints NOT PINNED and says what was missing. These globals are\n"
        "filled at run time: the file only gives their ADDRESS; read their values live\n"
        "(`attach`, `read`, `chain`).\n",
        "Per anchor: `<name>  +0xRVA  VA 0x...  confidence: high|medium` (or NOT PINNED), then\n"
        "`evidence :` the chain of facts that pinned it, `note :` caveats (e.g. published\n"
        "layout offsets, several candidate functions), and extra members (+0xRVA, VA).\n"
        "Exit 0 = all pinned, 1 = error, 3 = nothing pinned.\n",
        "reverseme ueglobals MyGame.exe\n"
        "reverseme ueglobals HaloCampaignEvolved.exe\n"
        "    // 4 of 4 anchor(s) pinned.  GUObjectArray +0xD0B1770 VA 0x14D0B1770 high\n",
        "ueclasses read chain",
        "all"});
    v.push_back({"uesdk", "", "unreal",
        "dump a C++ SDK header for the whole image (enums, structs, classes with offsets)",
        "reverseme uesdk <module> [--filter <substr>]\n"
        "reverseme uesdk <module> --usmap <file>\n",
        "<module>   the game executable\n",
        "--filter <substr>   only emit types whose name contains it (case-insensitive)\n"
        "--usmap <file>      write a .usmap mapping file instead: what FModel, CUE4Parse and UAssetGUI need to\n"
        "                    open the assets of a game that saves them without property names. Made from the\n"
        "                    program file alone; the game does not have to run\n"
        RM_UE_DLL,
        "Emits one offset-annotated C++ header for every recovered UENUM, USTRUCT and UCLASS: each\n"
        "enum with its enumerator values, each struct/class with per-field BYTE OFFSETS and C++\n"
        "types (fields in ascending offset order), the class size, implemented interfaces, and one\n"
        "declaration per UFUNCTION carrying its native exec address (UFunction::Func) and flags.\n"
        "With real offsets and sizes, which a .usmap lacks. Redirect to a file.\n",
        "A reference/layout header (read-memory-at-offset accurate), NOT drop-in compilable: there\n"
        "is no forward-declaration ordering and names are the reflected names. Each field prints as\n"
        "`/*0xOFFSET*/ Type Name;`; bitfield bools as `/*0xOFFSET:MASK*/ uint8_t Name : 1;`.\n"
        RM_UE_EXIT,
        "reverseme uesdk HaloCampaignEvolved.exe --filter Weapon > weapon_sdk.h\n"
        "reverseme uesdk MyGame.exe > sdk.h\n"
        "reverseme uesdk MyGame.exe --usmap MyGame.usmap\n",
        "ueclass ueclasses uestructs ueenums",
        "all"});
    v.push_back({"uestaticclass", "", "unreal",
        "report a UCLASS's StaticClass() accessor — the zero-arg fn returning its live UClass*",
        "reverseme uestaticclass <module> <ClassName> [--json]\n",
        "<module>     the game executable\n"
        "<ClassName>  as listed by ueclasses; case-insensitive, the U/A/F/I prefix may be left off\n",
        "--json   the same data as JSON\n" RM_UE_DLL,
        "Surfaces the StaticClass() accessor recovered from the class's FClassParams (field +0x00,\n"
        "the ClassNoRegister func pointer). This is the canonical `X::StaticClass()` that returns the\n"
        "singleton UClass* — the anchor for CreateWidget<X>, NewObject<X>, Cast<X> and the vtable walk\n"
        "that `uevtable` performs. Works on both UE4 and UE5 (it only reads the params pointer).\n",
        "`StaticClass()  ->  +0xRVA  (VA 0x...)   [FClassParams +0xP, field +0x00]`, or JSON with\n"
        "`static_class_rva`/`static_class_va` (both null/omitted if the class had no such pointer).\n" RM_UE_EXIT,
        "reverseme uestaticclass MCC-Win64-Shipping.exe UMCCTextChatOverlay\n",
        "uevtable ueclass vcalls",
        "all"});
    v.push_back({"uevtable", "", "unreal",
        "recover a UCLASS's native C++ vtable address, and resolve a slot to its function",
        "reverseme uevtable <module> <ClassName> [<slot>] [--json]\n",
        "<module>     the game executable\n"
        "<ClassName>  as listed by ueclasses; case-insensitive, the U/A prefix may be left off\n"
        "<slot>       optional: a decimal slot index (88) OR a byte offset (0x2C0). Resolves that\n"
        "             one slot to its target function; omitted, every slot is dumped\n",
        "--json   the same data as JSON\n" RM_UE_DLL,
        "UE ships without RTTI (/GR-), so `rtti`/`class` can't name a UObject class's vtable. This\n"
        "walks the reflection->constructor chain instead: X::StaticClass (FClassParams+0) -> (thunk)\n"
        "GetPrivateStaticClass -> the InternalConstructor<X> it passes to GetPrivateStaticClassBody\n"
        "-> X's C++ constructor -> its `lea reg,[vtable]; mov [this],reg` install. That gives the\n"
        "PRIMARY vtable; read slot N to get the native address of a virtual method (e.g. the target\n"
        "a `jmp [rax+0xNN]` tail-call dispatch — see `vcalls` — resolves to).\n"
        "NOTE: UE4 modules only for now. UE5 inlines GetPrivateStaticClass into X::StaticClass, so the\n"
        "constructor chain is shaped differently and is not yet decoded (the verb says so and exits 3).\n",
        "`// uevtable <module> <Class>  primary C++ vtable +0xRVA (VA 0x...)`, then either every slot\n"
        "(`[idx] +0xOFFSET +0xTARGET (VA ...)`) or, with <slot>, just that one row.\n" RM_UE_EXIT,
        "reverseme uevtable MCC-Win64-Shipping.exe UGameViewportClient 76\n"
        "    // slot 76 (+0x260) -> +0x19F966C  (UGameViewportClient::AddViewportWidgetContent)\n"
        "reverseme uevtable MCC-Win64-Shipping.exe UUserWidget 0x2C0\n",
        "vcalls devirt ueclass",
        "all"});
}

#undef RM_UE_DLL
#undef RM_UE_HEADER
#undef RM_UE_EXIT

} // namespace rmhelp
