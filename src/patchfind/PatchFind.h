#pragma once
// patchfind/PatchFind.h -- where was this program patched? Three questions, one list:
//   Find     one file, no original: what the linker and the compiler would not have written (signs, each with a confidence)
//   Against  a file and its original: every changed byte, by function, with what the change does (exact)
//   Live     the code of a running process against its file, relocated and with the loader's own changes set aside (exact)
// Nothing here knows the command line: Verb.h reads the arguments and lends function names, Print.cpp writes text and JSON.
#include "dc/Image.h"
#include "capstone/capstone.h"
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace patchfind {

// ---- the program (Load.cpp) -------------------------------------------------------------------------------------------
struct SecInfo { uint32_t mapped = 0, fileEnd = 0; bool added = false; std::string why; };   // mapped: bytes the file gives it in memory
struct ImportDll { std::string name; uint32_t desc = 0, iat = 0, count = 0; bool delay = false; };
struct Mod {
    dc::Image im;
    std::vector<SecInfo> sec;                       // beside im.secs
    uint32_t entry = 0, stamp = 0, checksum = 0, checksumReal = 0, headers = 0, dir[16][2] = {};
    uint64_t fileSize = 0;
    std::vector<uint32_t> relocs;                   // places of 64-bit addresses
    std::vector<ImportDll> dlls;
    std::map<uint32_t, std::string> starts;         // known function starts without the calls: unwind data, exports, CFG table, entry
    std::set<uint32_t> loaderSites;                 // instructions Windows itself may rewrite at load (dynamic value relocations)
    bool hybrid = false;                            // ARM64 code inside an x64 file
    enum Sig { None, Matches, Differs, Unread } sig = None;
    std::vector<std::string> notes;                 // limits that were hit, damaged tables
};
bool Load(const std::string& path, Mod& m, std::string& err);
void Rebase(Mod& m, uint64_t base);                 // as the loader does it

// ---- what was found ---------------------------------------------------------------------------------------------------
enum class Conf { Low, Medium, High, Exact };       // Exact: compared with the original. The rest are signs.
struct Patch {
    uint32_t rva = 0, size = 0;
    std::string kind;                               // redirect call-redirect skip return branch constant address code added-code breakpoint pointer data import
    std::string text;                               // what it does, in short words
    Conf conf = Conf::Exact;
    uint32_t fn = 0; std::string fnName, section;   // fn 0: not in a known function
    std::vector<uint8_t> oldB, newB;                // oldB is empty when there is no original
    std::string oldAsm, newAsm;
    uint64_t target = 0; std::string targetText;    // where a redirect leads
    uint32_t back = 0;                              // where the added code returns to
    std::vector<uint32_t> from;                     // added-code: the patches that lead here
    std::vector<std::string> evidence;
};
struct FileChange { std::string kind, text; Conf conf = Conf::Exact; uint32_t rva = 0; };
struct Harmless { std::string key, text; uint32_t count = 0, example = 0; };
struct Report {
    std::string mode, file, other; int pid = 0; uint64_t base = 0;
    std::vector<Patch> patches;                     // by address
    std::vector<FileChange> changes;                // sections, imports, entry point, header
    std::vector<Harmless> harmless;                 // looked like patches and are not
    std::vector<std::string> notes;
    uint32_t functions = 0, insns = 0; uint64_t codeBytes = 0, unreadable = 0;
    void harm(const char* key, const char* text, uint32_t at) { for (auto& h : harmless) if (h.key == key) { ++h.count; return; } harmless.push_back({ key, text, 1, at }); }
};
using NameFn = std::function<std::string(uint32_t)>;   // rva -> name, "" when there is none

struct FindOptions { int jobs = 0; };
bool Find(const Mod& m, const NameFn& name, const FindOptions& o, Report& r, std::string& err);
bool Against(const Mod& now, Mod& orig, const NameFn& name, Report& r, std::string& err);

// The running side. Reads only; no thread is ever stopped.
bool Live(int pid, const std::string& module, const NameFn& name, Report& r, std::string& err, std::string* path = nullptr);
// The file a process mapped for `module` ("" = its program); false with the reason when it has none.
bool LiveFile(int pid, const std::string& module, std::string& path, uint64_t& base, std::string& err);

void PrintText(const Report& r, bool all);
std::string Json(const Report& r, const std::string& module, bool all);
const char* ConfName(Conf c);

// ---- shared pieces (Code.cpp) -----------------------------------------------------------------------------------------
struct Cs { csh h = 0; Cs(); ~Cs(); Cs(const Cs&) = delete; Cs& operator=(const Cs&) = delete; };
struct Ins { uint32_t rva = 0, len = 0; unsigned id = 0; std::string text; uint64_t to = 0; bool bad = false; };   // to: jmp / call / jcc with a fixed target
// Instructions of [b, e); data behind `jmp [rip+0]` and bytes that do not decode become a `dq` / `db` line (bad).
std::vector<Ins> Decode(const Cs& cs, const dc::Image& im, uint32_t b, uint32_t e);
std::string Join(const std::vector<Ins>& v, size_t most = 24);
std::string HexBytes(const std::vector<uint8_t>& b, size_t most = 0);
std::vector<uint8_t> BytesAt(const dc::Image& im, uint32_t rva, uint32_t n);
bool Filler(const dc::Image& im, uint32_t b, uint32_t e);   // only int3, nop or zero
// The function an address is in: unwind data, else the nearest known start before it with nothing else in between. 0: none.
uint32_t Owner(const Mod& m, uint32_t rva);
std::string Place(const Mod& m, const NameFn& name, uint32_t rva);   // "name+0x12", ".text+0x10"
std::string Num(uint64_t v);                                          // 12 or 0x1234
bool IsJcc(unsigned id);

// Compare the code and the data of two images of one layout (Diff.cpp; Against and Live).
struct DiffOptions {
    bool data = true;                                                  // sections without code too
    std::function<std::string(uint64_t)> outside;                     // names an address outside the image
    std::function<bool(const Patch&)> loader;                         // a change the loader made itself
};
void MarkAdded(Mod& m);
bool AddedCode(const Cs& cs, const Mod& m, size_t i, Patch& p);   // what an added section holds
void LinkCaves(Report& r, const dc::Image& now);
void DiffImages(Mod& orig, const dc::Image& now, const NameFn& name, const DiffOptions& o, Report& r);

} // namespace patchfind
