#pragma once
// hybrid/Pe.h -- a small, exact PE32+ model (read, write, patch) with a byte-for-byte round trip.
// Direct port of tools/hybrid/rmh/peimg.py. The hybrid engine mutates this in place and PeWrite appends
// sections; output must be byte-identical to the python's, so this mirrors it exactly (little-endian,
// same field offsets). Throws PeError on a bad file / non-file-backed access (callers catch where the
// python caught ValueError).
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace hybrid {

struct PeError : std::runtime_error { using std::runtime_error::runtime_error; };

struct Sec {
    std::string name;
    uint32_t vsize = 0, rva = 0, rawsize = 0, rawptr = 0, chars = 0;
    size_t hdr = 0;   // file offset of this section header
    bool isExec() const { return (chars & 0x20000000u) != 0; }
    uint32_t end() const { return rva + (vsize > rawsize ? vsize : rawsize); }
};

inline uint32_t PeAlign(uint32_t v, uint32_t a) { return (v + a - 1) / a * a; }

class PE {
public:
    std::vector<uint8_t> d;
    size_t lf = 0, fh = 0, oh = 0, ddoff = 0, sechdr = 0;
    uint16_t nsec = 0, optsz = 0, machine = 0, dllchars = 0;
    uint32_t entry = 0, salign = 0, falign = 0, ndd = 0;
    uint64_t base = 0;
    std::vector<Sec> secs;

    explicit PE(const std::vector<uint8_t>& data) : d(data) { parse(); }
    explicit PE(std::vector<uint8_t>&& data) : d(std::move(data)) { parse(); }

    // ---- little-endian accessors over d ----
    uint16_t g16(size_t o) const { return (uint16_t)d[o] | (uint16_t)d[o + 1] << 8; }
    uint32_t g32(size_t o) const { return (uint32_t)d[o] | (uint32_t)d[o+1]<<8 | (uint32_t)d[o+2]<<16 | (uint32_t)d[o+3]<<24; }
    uint64_t g64(size_t o) const { return (uint64_t)g32(o) | (uint64_t)g32(o + 4) << 32; }
    void p16(size_t o, uint16_t v) { d[o] = v & 0xFF; d[o+1] = v >> 8; }
    void p32(size_t o, uint32_t v) { d[o]=v&0xFF; d[o+1]=(v>>8)&0xFF; d[o+2]=(v>>16)&0xFF; d[o+3]=(v>>24)&0xFF; }

    // ---- header fields (live reads, like the python properties) ----
    uint32_t size_of_image()   const { return g32(oh + 56); }
    uint32_t size_of_headers() const { return g32(oh + 60); }
    uint32_t checksum()        const { return g32(oh + 64); }
    void set_size_of_image(uint32_t v)   { p32(oh + 56, v); }

    std::pair<uint32_t, uint32_t> dd(int i) const { return { g32(ddoff + 8 * i), g32(ddoff + 8 * i + 4) }; }
    void set_dd(int i, uint32_t rva, uint32_t size) { p32(ddoff + 8 * i, rva); p32(ddoff + 8 * i + 4, size); }

    // ---- address translation ----
    const Sec* sec_of_rva(uint32_t rva) const {
        for (auto& s : secs) if (s.rva <= rva && rva < s.rva + (s.vsize > s.rawsize ? s.vsize : s.rawsize)) return &s;
        return nullptr;
    }
    // file offset for an rva, or -1 when not file-backed.
    long rva2off(uint32_t rva) const {
        const Sec* s = sec_of_rva(rva);
        if (!s) return rva < size_of_headers() ? (long)rva : -1;
        uint32_t o = rva - s->rva;
        return o < s->rawsize ? (long)(s->rawptr + o) : -1;
    }
    long off2rva(uint32_t off) const {
        for (auto& s : secs) if (s.rawptr <= off && off < s.rawptr + s.rawsize) return (long)(s.rva + off - s.rawptr);
        return off < size_of_headers() ? (long)off : -1;
    }

    std::vector<uint8_t> read(uint32_t rva, uint32_t n) const {
        long o = rva2off(rva);
        if (o < 0) throw PeError("rva not file-backed");
        return std::vector<uint8_t>(d.begin() + o, d.begin() + o + n);
    }
    void write(uint32_t rva, const std::vector<uint8_t>& b) {
        long o = rva2off(rva);
        if (o < 0 || (!b.empty() && rva2off(rva + (uint32_t)b.size() - 1) < 0)) throw PeError("rva not file-backed for write");
        std::memcpy(d.data() + o, b.data(), b.size());
    }
    uint32_t u32(uint32_t rva) const { auto b = read(rva, 4); return (uint32_t)b[0] | (uint32_t)b[1]<<8 | (uint32_t)b[2]<<16 | (uint32_t)b[3]<<24; }

    const Sec* sec(const std::string& name) const { for (auto& s : secs) if (s.name == name) return &s; return nullptr; }

private:
    void parse() {
        if (d.size() < 2 || d[0] != 'M' || d[1] != 'Z') throw PeError("not a PE file");
        lf = g32(0x3C);
        if (lf + 4 > d.size() || std::memcmp(&d[lf], "PE\0\0", 4) != 0) throw PeError("no PE signature");
        fh = lf + 4;
        nsec = g16(fh + 2);
        optsz = g16(fh + 16);
        oh = fh + 20;
        if (g16(oh) != 0x20B) throw PeError("only PE32+ (x64) is supported");
        machine = g16(fh);
        entry = g32(oh + 16);
        base = g64(oh + 24);
        salign = g32(oh + 32); falign = g32(oh + 36);
        dllchars = g16(oh + 70);
        ndd = g32(oh + 108);
        ddoff = oh + 112;
        sechdr = oh + optsz;
        for (int i = 0; i < nsec; ++i) {
            size_t o = sechdr + 40 * i;
            Sec s; size_t e = o; while (e < o + 8 && d[e]) ++e;
            s.name.assign((const char*)&d[o], e - o);
            s.vsize = g32(o + 8); s.rva = g32(o + 12); s.rawsize = g32(o + 16); s.rawptr = g32(o + 20);
            s.chars = g32(o + 36); s.hdr = o;
            secs.push_back(std::move(s));
        }
    }
};

}  // namespace hybrid
