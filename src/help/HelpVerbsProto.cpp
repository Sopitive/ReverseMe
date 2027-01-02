// HelpVerbsProto.cpp -- help entries: protobuf (category winapp), typediff (category compare).
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsProto(std::vector<VerbDoc>& v) {
    v.push_back({"protobuf", "", "winapp",
        "recover the Protocol Buffers definitions (.proto files) that a program was built from",
        "reverseme protobuf <module> [--list] [--match TEXT] [--json]\n"
        "reverseme protobuf <module> --out <folder> [--force] [--match TEXT] [--json]\n",
        "<module>        any file: a Windows, Linux or macOS program, a .NET assembly, a script bundle\n",
        "--out <folder>  write each file under the path it was compiled with, inside this folder\n"
        "--force         with --out: replace files that exist with other content\n"
        "--list          address, size and counts of each file, without the text\n"
        "--match TEXT    only files whose path or package contains TEXT\n"
        "--dll <path>    the program file, when it is not found by name\n"
        "--json          everything as JSON, the .proto text included (not with --list)\n",
        "Generated code usually carries the description of its .proto file, for reflection. This finds those\n"
        "descriptions and writes them as source again: messages, enums, services, extensions, oneofs, maps,\n"
        "groups, reserved numbers, default values, options, for proto2, proto3 and editions. protoc compiles\n"
        "the result to the same description. Comments are not in a program and do not come back.\n"
        "Read are plain bytes (C++, Go, Rust, Python), gzip (older Go), base64 text (JavaScript) and the string\n"
        "literals of C#. Java keeps its descriptions in another form, which is not read.\n"
        "A custom option is written only when the extension that defines it was found too; otherwise a comment\n"
        "gives its number and bytes. A description that reads only in part, or that contradicts itself, is\n"
        "listed as damaged and not printed.\n"
        "Lite builds leave the descriptions out. When the library is there but no description is, this is said.\n"
        "The paths come from the program: one that would leave the folder, or that Windows cannot store, goes\n"
        "to _renamed/<file offset>.proto instead.\n"
        "Exit codes: 0 found, 1 file not found or something not written, 2 wrong usage, 3 none found.\n",
        "Each file starts with a comment that gives its path and address. `note:` lines say what is missing or\n"
        "not certain. In JSON, `end_confirmed_by` says what proves that all of a description was read:\n"
        "`length` (the program states it), `checksum` (gzip), or only its own `structure`.\n",
        "reverseme protobuf server.exe --list\n"
        "    the files, with address and number of messages\n"
        "reverseme protobuf server.exe --out protos\n"
        "    write them, ready for protoc -I protos\n"
        "reverseme protobuf client.dll --match login\n"
        "    print only the files about login\n",
        "strings sdk rpc",
        "all"});

    v.push_back({"typediff", "", "compare",
        "compare the declared types of two builds and sort the changes by what they break",
        "reverseme typediff <old> <new> [--source unreal|il2cpp|dotnet|types] [--match TEXT] [--json]\n",
        "<old> <new>     two builds of one program, the old one first: files or module names\n",
        "--source S      only this source (default: every one that both builds have)\n"
        "--match TEXT    only types whose name contains TEXT\n"
        "--old-metadata <file>, --new-metadata <file>\n"
        "                global-metadata.dat of a Unity game, when it is not in its usual place\n"
        "--json          each change with grade, kind, type, member, old, new and its evidence\n",
        "For mods, trainers and tools made for the old build: what has to be changed for the new one.\n"
        "  silent  a field or virtual method moved, a type, size, signature or value changed: old code\n"
        "          goes on and reads, writes or calls something else\n"
        "  breaks  removed or renamed: what the old code asks for is not there\n"
        "  info    new, or without effect on code that exists\n"
        "Sources: Unreal reflection data, Unity IL2CPP metadata, .NET metadata, and types you imported\n"
        "with `types <module> import` for both builds (a C header is kept without its enum values).\n"
        ".NET code finds members by name when it loads, so most changes there are `breaks`.\n"
        "Inferred types are never compared: they change with the inference, not only with the program.\n"
        "Exit codes: 0 compared, 1 file not found, 2 wrong usage, 3 no declared types in both builds.\n",
        "`probably` marks a rename: no program says that a name changed, so this is a guess from the same\n"
        "place, type and neighbours, given with it. A class that moved because its base grew says so.\n",
        "reverseme typediff old/Game.exe new/Game.exe\n"
        "    every source both builds have\n"
        "reverseme typediff old/Game.exe new/Game.exe --match Character --json\n"
        "    a few types, for a script\n",
        "builddiff ueclasses il2cpp types",
        "all"});
}

} // namespace rmhelp
