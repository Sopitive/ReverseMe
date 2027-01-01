#pragma once
// autofix/Tree.h -- the emit tree as auto-fix reads and changes it: one function's C, the prototypes it is compiled against, the
// results of earlier runs. File contents are bytes; the emitter writes Latin-1.
#include "autofix/Edit.h"
#include "rm_json.h"
#include <filesystem>
#include <mutex>
#include <optional>

namespace autofix {

namespace fs = std::filesystem;
using Json = rmjson::Value;

std::optional<Str> ReadRaw(const fs::path& p);
std::optional<Str> ReadText(const fs::path& p);               // with \r\n and \r as \n
void WriteFile(const fs::path& p, const Str& text);           // through a temporary file; throws
bool MoveOver(const fs::path& from, const fs::path& to);   // a file already there is replaced, on Windows as well
Json ReadJson(const fs::path& p);                             // Null when it cannot be read

// A function's region: its annotation lines, its definition, what follows it (EmitWrite.cpp DefinitionOf).
struct Region { Lines before; Str definition; Lines after; };
Region SplitRegion(const Str& text);

struct Tree {
    fs::path dir;
    Str module, dll;                                          // dll: `--dll` of the command line
    Lines with(Lines argv) const { if (!dll.empty()) { argv.push_back("--dll"); argv.push_back(dll); } return argv; }
    unsigned long long base = 0; bool hasBase = false;
    Lines cflags; bool speedDefault = false;                  // the Makefile's CFLAGS; it builds for speed
    std::set<Str> cFiles;                                     // the source files (stems) it compiles as C
    Str context;                                              // what a result depends on besides the function's own C
    std::unordered_map<unsigned long long, Str> file;         // va -> source file
    Protos protos;                                            // externs.h

    bool open(const Str& path, const Str& mod, Str& err);
    Str sourceOf(unsigned long long va) const { auto i = file.find(va); return i == file.end() ? Str() : i->second; }
    // The function's region; throws when it has none. `text`: its source file, already read.
    Str region(unsigned long long va, const Str* text = nullptr) const;
    Externs externs(unsigned long long va) const;             // and the definitions in its own file
    Str key(const Str& text) const;                           // the C a result belongs to, and how it is compiled
};

// The changed C as it can stand in its file (its signature may no longer be the declared one). nullopt: it cannot.
std::optional<Str> Isolate(const Tree& t, const Str& original, const Str& text, const Str& own, const Str& ownFile);

bool Harmless(const Str& family);                             // an edit that cannot change what the C does
int BehaveRank(const Str& verdict);                           // differs 0, uncheckable 1, partial 2, ok 3; else -1
void Repair(const Tree& t);
std::set<unsigned long long> UndoWrong(const Tree& t, const Json& rows);
std::set<unsigned long long> Completed(const Tree& t, const fs::path& summary, bool review);

}   // namespace autofix
