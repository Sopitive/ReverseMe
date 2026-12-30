#pragma once
// live/AutoAsm.h -- Cheat Engine's auto assembler: a script with an [ENABLE] and a [DISABLE] section, run against a
// live process through a Host (memory, allocation, symbols, AOB scans) so the engine itself knows no process.
//
//   [ENABLE] / [DISABLE]     lines outside both run in both; a script with neither is all [ENABLE], and disabling it
//                            puts back every byte it wrote and frees what it allocated
//   alloc(name,size[,near])  executable memory; with near, within 2 GB of it (so jmp / call / [rip] reach both ways)
//   globalalloc(name,size[,near])  alloc + registersymbol
//   dealloc(name)            frees an alloc of the [ENABLE] section (the server waits a moment first: a thread may
//                            still be inside it)
//   label(name)              an address set by a "name:" line
//   define(name,text)        text substitution in the lines after it
//   aobscan(name,bytes)  aobscanmodule(name,module,bytes)  aobscanregion(name,start,end,bytes)
//                            the first match ("48 8B ?? 05" or "488B??05"); none = the script fails
//   registersymbol(a,b..)  unregistersymbol(a,b..)   names every expression in the process knows (address list,
//                            other scripts, the assembler)
//   assert(address,bytes)    the script fails unless the bytes there match
//   readmem(address,size)    (a code line) the bytes there now, as if written with db
//   fullaccess(address,size) accepted (writes go through the kernel and ignore page protection)
//   name: / address:         where the next lines go: a label, an alloc, or any address expression
//                            (game.exe+1234, "game.exe"+1234, [ptr]+8, a registered symbol)
//   code                     the assembler of live/Asm.h (hex numbers, #dec, $hex, (float)1.5, db/dw/dd/dq, nop N)
//   comments                 // to the end of the line, { ... } (several lines)
//
// Labels may be used before the line that places them: the lines are placed again until no address moves (an
// instruction never shrinks between passes; a shorter encoding later is padded with nops).
// Not supported (an error, never ignored): {$lua}, createthread, loadlibrary, luacall.
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace liveaa {

struct Host {
    std::function<size_t(uint64_t, void*, size_t)> read;
    std::function<bool(uint64_t, const void*, size_t, std::string&)> write;
    // dry: only where it would go (a Check): nothing is mapped
    std::function<bool(uint64_t size, bool hasNear, uint64_t near, bool dry, uint64_t& addr, std::string& err)> alloc;
    std::function<void(uint64_t addr, uint64_t size)> free;
    // a name the process knows: a registered symbol, a module, a number
    std::function<bool(const std::string&, uint64_t&)> resolve;
    // every match of pat/mask (mask 0 = any byte) in `module` ("" = every readable region) inside [lo, hi)
    std::function<bool(const std::string& module, uint64_t lo, uint64_t hi, const std::vector<uint8_t>& pat, const std::vector<uint8_t>& mask, std::vector<uint64_t>& hits, std::string& err)> aob;
    std::function<void(const std::string&, uint64_t)> reg;
    std::function<void(const std::string&)> unreg;
};

struct Alloc { std::string name; uint64_t addr = 0, size = 0; };
struct Write { uint64_t addr = 0; std::vector<uint8_t> orig, now; int line = 0; };

// What an enabled script holds until it is disabled.
struct State {
    std::vector<Alloc> allocs;
    std::map<std::string, uint64_t> syms;     // lower-case: its labels, allocations, AOB results, at the enable
    std::vector<Write> writes;
    std::vector<std::string> registered;
};

struct Diag { int line = 0; std::string msg; };
struct Block { uint64_t addr = 0; std::vector<uint8_t> bytes; int line = 0; };

struct Out {
    bool ok = false;
    std::vector<Diag> errors;      // 1-based script lines (0 = the script as a whole)
    std::vector<std::string> log;  // notes: several AOB matches, allocations kept, bytes that changed
    std::vector<Block> blocks;     // what it writes (dry) / wrote
    std::vector<Alloc> allocs;     // what it allocated (dry: where it would)
};

// Has the script an [ENABLE] / [DISABLE] section?
bool HasSections(const std::string& script);

// Run the [ENABLE] (enable) or [DISABLE] section. dry: assemble everything, write and map nothing.
// Enable fills `st`; disable reads it (the enable's names) and empties it. On a failure nothing stays written or
// allocated by this run.
bool Run(const std::string& script, bool enable, bool dry, const Host& h, State& st, Out& out);

// Check a script without touching the process: [ENABLE] dry, then [DISABLE] dry with the names that would exist.
bool Check(const std::string& script, const Host& h, Out& out);

} // namespace liveaa
