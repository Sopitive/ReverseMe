// HelpVerbsWasm.cpp -- help entries (category: winapp): wasm, elf.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsWasm(std::vector<VerbDoc>& v) {
    v.push_back({"wasm", "", "winapp",
        "read a WebAssembly (.wasm) module: sections, imports, exports, function signatures, and bytecode disassembly",
        "reverseme wasm <file.wasm> [--dis <idx|name>] [--funcs [--match RE]] [--imports] [--exports] [--strings]\n",
        "<file.wasm>   a WebAssembly binary module (magic \\0asm, version 1)\n"
        "--dis F       disassemble one function, by index, export name, or name-section name\n"
        "--funcs       list every function (index, name, signature); --match RE filters by name\n"
        "--imports     just the imports (module.field and, for functions, the signature)\n"
        "--exports     just the exports (name -> kind, index, signature)\n"
        "--strings     printable runs (>= 5 chars) across the file -- a fast first look at the data\n",
        "(no flags)    a module overview: sections, counts, imports and exports\n",
        "Web games, Unity WebGL builds and ported titles ship WebAssembly. This parses the module\n"
        "sections -- types, imports, functions, tables, memories, globals, exports, code, data, and the\n"
        "\"name\" custom section -- and disassembles function bodies into the standard text opcodes with\n"
        "operands resolved: call targets print as `<name>` (from the name section, else the export or\n"
        "import name), block / loop / if nest with indentation, br_table targets, memory alignment and\n"
        "offset, and constants. Done natively -- no WABT or external toolchain (REA shells out to WABT\n"
        "for this; here it is built in). The core opcode set plus the 0xFC bulk-memory / saturating ops\n"
        "are decoded; a 0xFD SIMD or 0xFE atomic op is named and stops that function's listing (rare in\n"
        "compiled C / Rust). Read-only, offline; nothing is executed.\n"
        "Exit codes: 0 ok, 1 usage, 2 unreadable / not a wasm module / unsupported version.\n",
        "Overview: the section table (`id name size`), then `types / functions / exports / imports` counts,\n"
        "`memories / tables / globals / data / element` counts and the start function, then the import and\n"
        "export lists. --dis: a `// func N <name>  (params) -> results` header, then `OFFSET: opcode operand`\n"
        "lines. --funcs / --imports / --exports: one line each.\n",
        "reverseme wasm game.wasm\n"
        "    the module at a glance: what it imports from the host and what it exports\n"
        "reverseme wasm game.wasm --funcs --match update\n"
        "    every function whose name contains 'update'\n"
        "reverseme wasm game.wasm --dis tree_sitter_c\n"
        "    disassemble one function by its export name\n",
        "hermes lua cil",
        "all"});

    v.push_back({"elf", "", "winapp",
        "read an ELF binary (Linux, Android .so, firmware): sections, symbols, needed libraries; disassemble ARM / AArch64 / MIPS / x86 / PPC",
        "reverseme elf <file> [--dis <symbol|address>] [--funcs [--match TEXT]] [--sections] [--symbols]\n"
        "                     [--imports] [--strings]\n",
        "<file>        an ELF file: ELF32 or ELF64, little- or big-endian (executable, .so, object, firmware)\n"
        "--dis S       disassemble one function, by symbol name or address (0x...); a symbol's size bounds\n"
        "              it, else 256 bytes. ARM uses Thumb for odd addresses or inside a tagged Thumb function\n"
        "--funcs       list the function symbols (address, size, name); --match keeps names containing TEXT\n"
        "              (case-insensitive)\n"
        "--sections    the section table (name, type, address, size, X/W/A flags)\n"
        "--symbols     every function and object symbol (--match filters)\n"
        "--imports     the interpreter, soname and needed libraries (DT_NEEDED)\n"
        "--strings     printable runs (>= 5 chars) across the file\n",
        "(no flags)    an overview: class, endianness, type, machine, entry, counts, needed libraries\n",
        "Linux programs, Android native libraries and embedded firmware are ELF, often ARM or MIPS. This\n"
        "reads the header, sections, program headers, the symbol tables (.symtab and .dynsym) and the\n"
        "dynamic section, and disassembles through Capstone with branch and call targets resolved to\n"
        "symbol names. Machines: x86, x86-64, ARM (ARM and Thumb), AArch64, MIPS, PowerPC. Use func,\n"
        "funcs and xref with a direct path for linked little-endian ARM and AArch64 ELF images.\n"
        "A stripped binary has no function symbols: --funcs is empty and --dis needs an address.\n"
        "Exit codes: 0 ok, 1 usage or unknown symbol, 2 unreadable / not ELF / no disassembler for it.\n",
        "Overview: `// <file>`, `// ELF64 little-endian, shared object, machine: ...`, entry and counts,\n"
        "interpreter / soname / needs, whether a disassembler is available. --funcs: `0xADDR SIZE NAME`\n"
        "rows and `// N function(s)`. --dis: `// NAME 0xADDR N bytes [machine]`, then `ADDR: mnemonic\n"
        "operands` with `<symbol>` after resolved targets.\n",
        "reverseme elf libgame.so\n"
        "    what it is, which machine, which libraries it needs\n"
        "reverseme elf libgame.so --funcs --match jni\n"
        "    the JNI entry points of an Android native library\n"
        "reverseme elf firmware.elf --dis 0x8000\n"
        "    disassemble from an address in a stripped image\n",
        "wasm lua",
        "all"});
}

} // namespace rmhelp
