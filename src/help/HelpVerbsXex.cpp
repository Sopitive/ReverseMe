// HelpVerbsXex.cpp -- help entry (category: navigate): xex.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsXex(std::vector<VerbDoc>& v) {
    v.push_back({"xex", "", "navigate",
        "read an Xbox 360 XEX2 executable: header, imports, exports, static libraries; extract its PE image",
        "reverseme xex info <file.xex> [--json] [--no-image]\n"
        "reverseme xex extract <file.xex> --out FILE.pe [--raw] [--json]\n"
        "reverseme xex imports <file.xex> [--map FILE.map] [--json]\n"
        "reverseme xex exports <file.xex> [--json]\n",
        "<file.xex>   an Xbox 360 executable (magic XEX2: a title, DLL or system module). Every other verb also takes a .xex\n"
        "             file or its module name (`funcs halo3_tag_play.xex`): the image is extracted to the cache once\n",
        "--json         one JSON document instead of text\n"
        "--no-image     (info) read the headers only; skip decryption, so no import ordinals / exports / PE check\n"
        "--out FILE     (extract) write the PE image here (this verb owns --out: it is not the global stdout redirect)\n"
        "--map FILE     (imports) name the slots from the link map: `__imp_*` variable slots and the function thunks at the same ordinal\n"
        "--raw          (extract) keep the image exactly as decompressed (a memory image: section raw pointers are\n"
        "               stale). Default: the flat form, section PointerToRawData = VirtualAddress, so file offset = RVA\n",
        "A file-format loader for analysis, like the XEX loaders of IDA, Ghidra and Xenia. It reads the container (big-endian\n"
        "header, optional headers, security info), decrypts the AES-128-CBC payload with the file key the container carries\n"
        "(wrapped by one of the two publicly documented container keys, retail or devkit; whichever yields a PE is used) and\n"
        "decompresses it: none, basic (data/zero block list) and normal (LZX, 32 KiB frames). If neither documented key gives\n"
        "a valid PE it says so and stops; nothing else is attempted. The result is a PE32 image, machine 0x1F2 (PowerPC), whose\n"
        "header fields are little-endian while the code and data are big-endian.\n"
        "\n"
        "Transparent use: any verb taking a module accepts `name.xex`, a path to a .xex, or `--dll X.xex`. The image is\n"
        "extracted once to .reverseme/cache/<sha16>.xexpe (keyed by the file's SHA-256, so a changed file is re-extracted); the\n"
        "rest of the tool sees an ordinary PE with base 0x82000000. Function boundaries come from the PowerPC .pdata (8-byte\n"
        "entries: begin, prolog length, function length). Name it from the linker map with `names import-map` (docs/XEX.md).\n",
        "info: header, module flags, original name, base and entry, file format (encryption, compression), execution info (title\n"
        "  id, media id, versions, disc), TLS, resources, page descriptors, static libraries (name + version: the toolchain and\n"
        "  SDK libraries linked in), import libraries (name, version, slot count), exports, and the image check.\n"
        "imports: per library, the import slots: address, rva, kind (variable / function thunk) and ordinal.\n"
        "exports: the ordinals the module exports and the address each is bound to.\n",
        "reverseme xex info halo3_tag_play.xex\n"
        "    what the executable is, which libraries it imports and links\n"
        "reverseme xex extract halo3_tag_play.xex --out play.pe\n"
        "    the decrypted, decompressed PE image\n"
        "reverseme xex imports halo3_tag_play.xex --json\n"
        "    every import slot with its ordinal, as JSON\n",
        "names sections funcs strings db topic:modules",
        "all"});
}

} // namespace rmhelp
