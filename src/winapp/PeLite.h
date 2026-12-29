#pragma once
// winapp/PeLite.h -- a header-only-cost PE reader for batch inventory: reads only the headers, export/import
// directories, the VERSIONINFO resource and the debug/security/CLR directory entries through a block cache,
// so a directory of thousands of files costs a few KiB of I/O each.
#include "winapp/Wa.h"
#include <fstream>
#include <map>
#include <set>

namespace wa {

// Block-cached random access to one file (32 KiB blocks).
class FileCache {
public:
    bool open(const std::string& path);
    uint64_t size() const { return size_; }
    bool read(uint64_t off, void* dst, size_t n);                  // false if outside the file
    std::string cstr(uint64_t off, size_t max = 260);              // NUL-terminated ASCII at off
private:
    std::ifstream f_; uint64_t size_ = 0; std::map<uint64_t, std::vector<uint8_t>> blk_;
    const std::vector<uint8_t>* block(uint64_t idx);
};

struct PeSection { char name[9]; uint32_t vsize, vaddr, rawsize, rawptr, chars; };

struct PeInfo {
    bool ok = false; std::string err;
    uint64_t fileSize = 0;
    uint16_t machine = 0, subsystem = 0, characteristics = 0, dllChars = 0; bool is64 = false;
    uint32_t timestamp = 0, checksum = 0, entryRva = 0, sizeOfImage = 0; uint64_t imageBase = 0;
    bool isDll = false, isDriver = false, signedEmbedded = false, dotnet = false, winrtServer = false, winmd = false;
    uint32_t exportCount = 0, exportNames = 0; std::string exportDll;
    std::vector<std::string> exports;                  // names (capped at 4000)
    std::vector<std::string> importDlls, delayDlls;    // lower-case as written
    std::set<std::string> importFns;                   // function names of interest only (see PeImports.cpp)
    std::set<std::string> tags;
    std::string fileVersion, productVersion, product, company, description, originalName, internalName, copyright, fixedVersion;
    std::string pdb;
    std::vector<PeSection> sections;
    uint32_t dir[16][2] = {};                          // data directory rva,size
    std::string kind() const;                          // driver | dll | exe | dotnet-dll ...
    std::string machineName() const;
    std::string subsystemName() const;
};

bool ReadPe(const std::string& path, PeInfo& out);
uint64_t RvaToOff(const PeInfo& p, uint32_t rva);                       // 0 if unmapped
void ReadImports(FileCache& fc, PeInfo& p);                             // PeImports.cpp
void ReadVersion(FileCache& fc, PeInfo& p);                             // PeVersion.cpp
void ComputeTags(PeInfo& p, const std::string& fileName);               // PeImports.cpp

} // namespace wa
