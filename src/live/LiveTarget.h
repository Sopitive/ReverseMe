#pragma once
// live/LiveTarget.h -- what the non-stopping live verbs (`whowrites`, `calllog`) share: the PE images of a
// Wine/Proton process (each mapping that starts with a PE32+ header, sized by SizeOfImage, as `profile` does),
// a symbolizer over them (profsym::Resolver: PDBs, the name store, exports, content auto-match of a
// loader-renamed image such as VIctory's victory-image-<hash>.dll), and "module!name+0xOFF" for any address.
#include "live/ProfSymbols.h"
#include "live/Unwind.h"

#include <cstdint>
#include <string>
#include <vector>

namespace livetgt {

struct Image { std::string name, path; uint64_t base = 0, end = 0; };

size_t Read(int pid, uint64_t a, void* b, size_t n);                 // process_vm_readv; bytes read
bool WriteForce(int pid, uint64_t a, const void* b, size_t n);       // /proc/<pid>/mem (also read-only pages)
std::vector<Image> Images(int pid);                                  // PE images, lowest first
int TaskCount(int pid);

struct Target {
    int pid = 0;
    std::vector<Image> images;
    std::vector<liveunwind::ModuleRange> ranges;
    profsym::Resolver res;
    liveunwind::WalkCache* wc = nullptr;
    // Fills images/ranges/res. `quiet` drops the resolver's notes (auto-pdb, auto-match) from stderr.
    bool open(int pid, bool quiet, std::string& err);
    ~Target();
    const Image* imageOf(uint64_t a) const;
    uint64_t funcStart(uint64_t pc);                                  // .pdata function start, 0 when none
    // "module!name+0xOFF" (PDB, name store, exports); native ELF code as lib!sym; else module+0xRVA / 0xADDR.
    std::string label(uint64_t pc, bool exact = false);
    liveunwind::ReadFn reader() const;
};

// "1.5s", "250ms", "12" (seconds) -> seconds; <0 on a bad value.
double Seconds(const std::string& s);

} // namespace livetgt
