// winapp/PeCache.cpp -- FileCache.
#include "winapp/PeLite.h"

namespace wa {

static const uint64_t kBlk = 32768;

bool FileCache::open(const std::string& path) {
    f_.open(path, std::ios::binary | std::ios::ate); if (!f_) return false;
    size_ = (uint64_t)f_.tellg(); return true;
}

const std::vector<uint8_t>* FileCache::block(uint64_t idx) {
    auto it = blk_.find(idx); if (it != blk_.end()) return &it->second;
    uint64_t off = idx * kBlk; if (off >= size_) return nullptr;
    size_t n = (size_t)std::min<uint64_t>(kBlk, size_ - off);
    std::vector<uint8_t> v(n); f_.clear(); f_.seekg((std::streamoff)off);
    if (!f_.read((char*)v.data(), (std::streamsize)n)) return nullptr;
    if (blk_.size() > 64) blk_.clear();
    return &(blk_[idx] = std::move(v));
}

bool FileCache::read(uint64_t off, void* dst, size_t n) {
    if (off + n > size_ || off + n < off) return false;
    uint8_t* d = (uint8_t*)dst;
    while (n) {
        const std::vector<uint8_t>* b = block(off / kBlk); if (!b) return false;
        size_t in = (size_t)(off % kBlk), take = std::min(n, b->size() - in); if (!take) return false;
        memcpy(d, b->data() + in, take); d += take; off += take; n -= take;
    }
    return true;
}

std::string FileCache::cstr(uint64_t off, size_t max) {
    std::string s;
    for (size_t i = 0; i < max && off + i < size_; ++i) { uint8_t c; if (!read(off + i, &c, 1) || !c) break; s += (char)c; }
    return s;
}

} // namespace wa
