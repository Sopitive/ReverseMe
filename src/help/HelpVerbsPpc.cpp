// HelpVerbsPpc.cpp -- help entry (category: navigate): ppc (Xbox 360 / PowerPC modules).
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsPpc(std::vector<VerbDoc>& v) {
    v.push_back({"ppc", "", "navigate",
        "Xbox 360 (Xenon PowerPC) modules: decode words, disassemble, module summary, ground-truth bench, Capstone cross-check",
        "reverseme ppc decode <hexword>... [--addr A] [--raw] [--verbose]\n"
        "reverseme ppc dis <module> <fn|addr> [count] [--to <addr>] [--no-words] [--no-annotate]\n"
        "reverseme ppc info <module>\n"
        "reverseme ppc lift <module> [--sample N | --all] [--print] [--top N]\n"
        "reverseme ppc semtest [<module>] [<mnemonic>] [--words N] [--seeds N] [--verbose]\n"
        "reverseme ppc bench <module> [--map <file.map>] [--verbose]\n"
        "reverseme ppc oracle <module> [--fuzz N] [--verbose]\n",
        "<hexword>   a 32-bit instruction word as stored in the file (big-endian value), e.g. 9421FFA0\n"
        "<module>    a PowerPC PE image (the flat PE32 a XEX unpacks to); a name known to the tool, or a path / --dll <path>\n"
        "<fn|addr>   a function name, or a VA / RVA / module+0xRVA\n",
        "--addr A       address of the first word (default 0x82000000; branch targets are relative to it)\n"
        "--raw          operands exactly as encoded: no extended mnemonics (li, mr, blr, slwi, cmpwi, beq ...)\n"
        "--verbose      decode: show base mnemonic, instruction form and the Rc / OE / LK / AA flags; bench / oracle: more samples\n"
        "--to ADDR      dis: stop before this address\n"
        "--no-words     dis: omit the raw word column;  --no-annotate  omit address / string comments\n"
        "--map FILE     bench: an MSVC linker .map to score function discovery against (function symbols only)\n"
        "--fuzz N       oracle: also compare N random words (shows the post-Xenon opcodes Capstone knows and Xenon does not)\n"
        "--sample N     lift: decompile every K-th function so about N are covered (default 300);  --all  every function;  --print  show them\n"
        "--words N      semtest: distinct encodings per opcode taken from the module's code (default 24);  --seeds N  random machine states per word (3)\n",
        "Xbox 360 titles are PowerPC (big-endian, 64-bit registers, 32-bit addressing, VMX128 vector unit). The decoder here is a\n"
        "table-driven one covering the base Power ISA, the 64-bit forms, AltiVec and the 128-register VMX128 extension that\n"
        "Capstone does not know; `oracle` cross-checks the base ISA against Capstone on every executable word of the image.\n"
        "Function discovery combines the packed .pdata table (prolog / length / exception flag), bl and tail-b targets, import\n"
        "thunks, pointer tables, jump-table-aware gap sweeping and the exception tables (unwind and catch funclets).\n"
        "The usual verbs - funcs, callers, callees, calltree, callpath, xref, entry, strings, findstr, readstatic, imports,\n"
        "digest, explain, vtable, classes, func --asm - answer for PowerPC modules automatically (docs/PPC.md).\n",
        "lift decompiles a sample and lists the instructions the lifter has no model for (they print as __asm). semtest lifts single instructions\n"
        "and compares them with Unicorn executing the same word (needs libunicorn; see docs/PPC.md).\n"
        "decode: one line per word. dis: address, raw word, assembler text; `loc_<VA>:` labels, `; ...` comments for formed addresses\n"
        "(lis + addi / ori), strings, function names and jump-table cases. bench: decoder coverage, discovery precision / recall.\n",
        "reverseme ppc decode 9421FFA0 7C0802A6 4E800020\n"
        "    stwu r1, -0x60(r1); mflr r0; blr\n"
        "reverseme ppc dis halo.pe sub_82531038 40\n"
        "    forty instructions from a function\n"
        "reverseme ppc bench halo.pe --map halo.map\n"
        "    how well function discovery matches the linker map\n",
        "funcs xref func sections",
        "all"});
}

} // namespace rmhelp
