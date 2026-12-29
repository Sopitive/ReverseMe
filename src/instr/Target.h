// instr/Target.h — what `instrument` and `trace` share on top of a live::Session: the module
// table, symbolizing, backtraces, exports, pattern scans, name lookups and the static
// prototype of a hooked function (Proto.h). Single-threaded, like the session.
#pragma once
#include "LiveSession.h"
#include "instr/Instr.h"
#include "instr/Proto.h"

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace instr {

struct Module {
    std::string name, path;
    uint64_t base = 0, end = 0;
    bool secsRead = false;
    std::vector<std::pair<uint32_t, uint32_t>> exec;   // executable section rva ranges
};
struct ExportInfo { std::string name; uint64_t address = 0; bool isFunction = true; };

class Target {
public:
    Target(live::Session& s, const StaticHost& h) : s(s), host(h) {}
    live::Session& s;
    const StaticHost& host;
    live::HookContext* cur = nullptr;          // the hit being served (callbacks only)

    std::vector<Module>& modules(bool refresh = false);
    Module* moduleAt(uint64_t addr);
    Module* moduleByName(const std::string& name);     // case-insensitive; "" = the main .exe
    Module* mainModule();
    bool isCode(uint64_t addr);                // inside an executable section of a module
    bool read(uint64_t a, void* d, size_t n) { return s.readMemory(a, d, n); }
    bool write(uint64_t a, const void* src, size_t n) { return s.writeMemory(a, src, n); }
    live::CallResult call(uint64_t addr, const std::vector<live::CallArg>& args) {
        return cur ? cur->callFunction(addr, args) : s.callFunction(addr, args);
    }

    // "itarget.exe!it_fact+0x12", "itarget.exe+0x1234", or "0x7f..." outside every module.
    std::string symbolize(uint64_t addr);
    struct Sym { std::string module, name; uint64_t offset = 0; bool named = false; };
    Sym symbol(uint64_t addr);
    // Return addresses up the stack, innermost first. accurate: follow the rbp chain first
    // (falls back to the scan when it yields fewer than two frames); fuzzy: scan the stack
    // for values that point just after a call instruction in module code.
    std::vector<uint64_t> backtrace(uint64_t rsp, uint64_t rbp, bool accurate, size_t max = 16);

    std::vector<ExportInfo> exports(Module& m);        // from memory; the file when unreadable
    // Frida pattern syntax: "48 8b ?? 05", nibble wildcards "4?", optional " : <mask>".
    bool scan(uint64_t addr, uint64_t size, const std::string& pattern, std::vector<uint64_t>& hits,
              size_t& patLen, std::string& err, size_t limit = 100000);

    // Names: "module!name", "module+0x10", "name" (the main module first, then every other
    // module: a name found in two modules is refused), "0x...". false: err says why.
    bool resolve(const std::string& tok, uint64_t& addr, std::string& err);
    std::string nameAt(uint64_t addr);                  // "" = unnamed
    bool setName(uint64_t addr, const std::string& name, std::string& err);
    bool functionStart(uint64_t addr, uint64_t& start, bool cheap = false);
    bool decompile(uint64_t addr, std::string& out, std::string& err);
    const Proto& proto(uint64_t fnAddr);               // parsed static prototype (cached)
    bool structInfo(const std::string& type, const Module* m, StructInfo& out, std::string& err);

private:
    std::vector<Module> mods_;
    bool modsRead_ = false;
    std::map<uint64_t, Proto> protos_;
    std::map<std::string, StructInfo> structs_;
    void readSections(Module& m);
};

std::string Hex(uint64_t v);                   // "0x1a2b"
std::string Lower(std::string s);

} // namespace instr
