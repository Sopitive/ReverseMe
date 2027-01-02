#pragma once
// pdb/PdbWrite.h -- writes a Microsoft PDB from names, types and sections (`export <module> --to pdb`, docs/release/PDB.md).
// Nothing of the rest of ReverseMe is needed here: the caller adds types (each call returns a CodeView type index), functions and
// data, then Write() lays out the streams. Format: llvm.org/docs/PDB and microsoft/microsoft-pdb.
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rmpdb {

struct WMember { std::string name; uint32_t type = 0; uint64_t off = 0; };
struct WFunc { std::string name; uint32_t rva = 0, len = 0, type = 0; };
struct WData { std::string name; uint32_t rva = 0, type = 0; };

class Writer {
public:
    // ---- the program file the PDB belongs to: a debugger accepts it only when these are equal ----
    uint8_t guid[16] = {0}; uint32_t age = 1, stamp = 0;
    std::vector<uint8_t> sectionHeaders;              // IMAGE_SECTION_HEADER[], as in the file
    std::vector<WFunc> funcs; std::vector<WData> data;

    // ---- types ----
    uint32_t pointer(uint32_t to);
    uint32_t array(uint32_t elem, uint64_t bytes);
    uint32_t forward(const std::string& name, bool isUnion);            // a reference to a struct that is defined (or not) elsewhere
    void define(const std::string& name, bool isUnion, uint64_t size, const std::vector<WMember>& m);
    uint32_t enumeration(const std::string& name, uint32_t base, const std::vector<std::pair<std::string, int64_t>>& v);
    uint32_t procedure(uint32_t ret, const std::vector<uint32_t>& args, bool variadic);
    void alias(const std::string& name, uint32_t type) { udts_.push_back({ name, type }); }
    size_t typeCount() const { return recs_.size(); }

    bool Write(const std::string& path, std::string& err);
private:
    std::vector<std::string> recs_; std::map<std::string, uint32_t> same_; std::vector<uint32_t> hash_;
    std::vector<std::pair<std::string, uint32_t>> udts_;
    uint32_t add(std::string rec, const std::string& udtName = "");     // rec = leaf + data, without the length
    std::string typeStream(uint16_t hashStream, bool ids, std::string& hashes) const;
};

} // namespace rmpdb
