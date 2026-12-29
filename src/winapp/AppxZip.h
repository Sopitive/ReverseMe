#pragma once
// winapp/AppxZip.h -- read-only zip (central directory) and raw DEFLATE, enough for .msix/.appx/.msixbundle.
#include "winapp/Wa.h"
#include <fstream>

namespace wa {

bool Inflate(const uint8_t* in, size_t n, std::vector<uint8_t>& out, size_t maxOut, std::string& err);   // RFC 1951

struct ZipEntry { std::string name; uint16_t method = 0; uint64_t csize = 0, usize = 0, off = 0; uint32_t crc = 0; };

class Zip {
public:
    std::vector<ZipEntry> entries;
    bool open(const std::string& path, std::string& err);
    const ZipEntry* find(const std::string& name) const;                 // case-insensitive, '/' or '\\'
    bool read(const ZipEntry& e, std::vector<uint8_t>& out, std::string& err, size_t maxOut = 64u << 20);
private:
    std::ifstream f_; uint64_t size_ = 0;
    bool at(uint64_t off, void* p, size_t n);
};

} // namespace wa
