#pragma once
// pdb/Msf.h -- Microsoft MSF (Multi-Stream File) container reader, the on-disk format of a PDB.
// A PDB is a set of numbered "streams" stored as scattered fixed-size blocks; this class reads the
// superblock, reconstructs the stream directory, and hands back each stream's bytes contiguously.
// Format: llvm.org/docs/PDB/MsfFile.html + microsoft/microsoft-pdb.
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace rmpdb {

inline uint32_t rd32(const uint8_t* p){ uint32_t v; memcpy(&v,p,4); return v; }
inline uint16_t rd16(const uint8_t* p){ uint16_t v; memcpy(&v,p,2); return v; }
inline int32_t  rdi32(const uint8_t* p){ int32_t v; memcpy(&v,p,4); return v; }

struct Msf {
    std::string err;
    std::vector<uint8_t> buf;                 // whole file
    uint32_t blockSize = 0, numBlocks = 0;
    std::vector<std::vector<uint32_t>> streamBlocks;   // per stream: its block indices
    std::vector<uint32_t> streamSize;                  // per stream: byte length (0xFFFFFFFF = nil)

    bool load(const std::string& path){
        FILE* f = fopen(path.c_str(), "rb");
        if(!f){ err = "cannot open " + path; return false; }
        fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
        if(n <= 0){ fclose(f); err = "empty file"; return false; }
        buf.resize((size_t)n);
        size_t got = fread(buf.data(), 1, (size_t)n, f); fclose(f);
        if(got != (size_t)n){ err = "short read"; return false; }
        return parse();
    }

    bool parse(){
        static const char MAGIC[] = "Microsoft C/C++ MSF 7.00\r\n\x1a""DS";   // 29 bytes, then \0\0\0
        if(buf.size() < 0x38 || memcmp(buf.data(), MAGIC, sizeof(MAGIC)-1) != 0){ err = "not an MSF/PDB (bad magic)"; return false; }
        blockSize            = rd32(&buf[0x20]);
        numBlocks            = rd32(&buf[0x28]);
        uint32_t numDirBytes = rd32(&buf[0x2C]);
        uint32_t blockMapAddr= rd32(&buf[0x34]);
        if(blockSize == 0 || (blockSize & (blockSize-1)) != 0){ err = "bad block size"; return false; }
        if((uint64_t)numBlocks * blockSize > buf.size() + blockSize){ err = "block count exceeds file"; return false; }

        // The stream directory is itself a stream: its block-index array lives at block `blockMapAddr`.
        if(numDirBytes > buf.size()){ err = "stream directory larger than the file"; return false; }
        uint32_t numDirBlocks = ceilDiv(numDirBytes, blockSize);
        std::vector<uint32_t> dirBlocks(numDirBlocks);
        const uint8_t* mapp = block(blockMapAddr);
        if(!mapp){ err = "bad block map address"; return false; }
        for(uint32_t i = 0; i < numDirBlocks; i++){
            if((size_t)(blockMapAddr*(uint64_t)blockSize) + 4*(i+1) > buf.size()){ err = "truncated block map"; return false; }
            dirBlocks[i] = rd32(block(blockMapAddr) + 4*i);
        }
        std::vector<uint8_t> dir;
        if(!gather(dirBlocks, numDirBytes, dir)){ err = "bad stream directory blocks"; return false; }

        // Directory: numStreams u32, streamSizes[numStreams] u32, then each stream's block indices.
        size_t p = 0;
        if(dir.size() < 4){ err = "empty directory"; return false; }
        uint32_t numStreams = rd32(&dir[p]); p += 4;
        if((uint64_t)numStreams * 4 + 4 > dir.size()){ err = "directory stream count too large"; return false; }
        streamSize.resize(numStreams);
        for(uint32_t i = 0; i < numStreams; i++){ streamSize[i] = rd32(&dir[p]); p += 4; }
        streamBlocks.resize(numStreams);
        for(uint32_t i = 0; i < numStreams; i++){
            uint32_t sz = streamSize[i];
            if(sz == 0xFFFFFFFFu){ continue; }                 // nil stream
            if(sz > buf.size()){ err = "a stream is larger than the file"; return false; }
            uint32_t nb = ceilDiv(sz, blockSize);
            streamBlocks[i].resize(nb);
            for(uint32_t j = 0; j < nb; j++){
                if(p + 4 > dir.size()){ err = "directory truncated in block list"; return false; }
                streamBlocks[i][j] = rd32(&dir[p]); p += 4;
            }
        }
        return true;
    }

    uint32_t numStreams() const { return (uint32_t)streamSize.size(); }

    // Read stream `idx` into `out` (contiguous). Returns false for nil/out-of-range streams.
    bool read(uint32_t idx, std::vector<uint8_t>& out) const {
        if(idx >= streamSize.size() || streamSize[idx] == 0xFFFFFFFFu) return false;
        return gather(streamBlocks[idx], streamSize[idx], out);
    }

private:
    static uint32_t ceilDiv(uint32_t a, uint32_t b){ return b ? (uint32_t)(((uint64_t)a + b - 1) / b) : 0; }
    const uint8_t* block(uint32_t b) const {
        uint64_t off = (uint64_t)b * blockSize;
        return off < buf.size() ? &buf[off] : nullptr;
    }
    bool gather(const std::vector<uint32_t>& blocks, uint32_t size, std::vector<uint8_t>& out) const {
        out.clear(); out.reserve(size);
        uint32_t left = size;
        for(uint32_t b : blocks){
            const uint8_t* p = block(b);
            if(!p) return false;
            uint32_t take = left < blockSize ? left : blockSize;
            if((uint64_t)b * blockSize + take > buf.size()) return false;
            out.insert(out.end(), p, p + take);
            left -= take;
            if(left == 0) break;
        }
        return out.size() == size;
    }
};

} // namespace rmpdb
