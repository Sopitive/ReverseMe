#pragma once
// winapp/Regf.h -- a minimal read-only reader of offline Windows registry hives (regf format): keys, values,
// path lookup, search. No external dependencies; the whole hive is read into memory.
#include "winapp/Wa.h"
#include <unordered_map>

namespace wa {

enum RegType : uint32_t { REG_NONE = 0, REG_SZ = 1, REG_EXPAND_SZ = 2, REG_BINARY = 3, REG_DWORD = 4, REG_DWORD_BE = 5,
                          REG_LINK = 6, REG_MULTI_SZ = 7, REG_QWORD = 11 };

struct RegValue {
    std::string name;                 // "" = the key's (Default) value
    uint32_t type = 0;
    std::vector<uint8_t> data;
    bool isString() const { return type == REG_SZ || type == REG_EXPAND_SZ || type == REG_LINK; }
    std::string str() const;                       // REG_SZ-like as UTF-8; MULTI_SZ joined with "; "; numbers in decimal
    std::vector<std::string> multi() const;        // MULTI_SZ items (one item for other string types)
    uint64_t num() const;                          // DWORD/QWORD (or the first 8 bytes of anything else)
    std::string display() const;                   // type-aware one-line rendering (hex for binary, truncated)
    const char* typeName() const;
};

class Hive {
public:
    typedef uint32_t Key;                          // offset of the key's cell; kNone = invalid
    static const Key kNone = 0xFFFFFFFFu;
    bool open(const std::string& path, std::string& err);
    Key root() const { return root_; }
    Key find(const std::string& path, Key from = kNone) const;      // "A\\B\\C", case-insensitive
    Key child(Key k, const std::string& name) const;
    std::string name(Key k) const;
    uint64_t lastWrite(Key k) const;               // FILETIME
    std::vector<Key> subkeys(Key k) const;
    size_t subkeyCount(Key k) const;
    std::vector<RegValue> values(Key k) const;
    bool value(Key k, const std::string& name, RegValue& out) const;
    std::string getStr(Key k, const std::string& name, const std::string& def = "") const;
    bool getNum(Key k, const std::string& name, uint64_t& out) const;
    std::string path(Key k) const;                 // from the root, backslash separated
    std::string hiveName, filePath; bool dirty = false; uint32_t seq1 = 0, seq2 = 0; uint64_t stamp = 0;
    size_t bytes() const { return d_.size(); }
    // Depth-first walk below `from`: fn(key) returns false to stop. maxDepth < 0 = unlimited.
    template <class F> bool walk(Key from, F&& fn, int maxDepth = -1) const {
        if (!fn(from)) return false;
        if (maxDepth == 0) return true;
        for (Key c : subkeys(from)) if (!walk(c, fn, maxDepth - 1)) return false;
        return true;
    }
private:
    std::vector<uint8_t> d_; Key root_ = kNone;
    mutable std::unordered_map<Key, std::unordered_map<std::string, Key>> idx_;     // lower-cased child names of keys with many subkeys
    const uint8_t* cell(uint32_t off, uint32_t& len) const;         // payload pointer of the cell at `off`
    bool nk(Key k, const uint8_t*& p, uint32_t& len) const;
    void listKeys(uint32_t off, std::vector<Key>& out, int depth) const;
    bool readData(const uint8_t* vk, std::vector<uint8_t>& out) const;
};

} // namespace wa
