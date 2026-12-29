// winapp/AppxInflate.cpp -- RFC 1951 inflate (stored, fixed and dynamic Huffman blocks).
#include "winapp/AppxZip.h"

namespace wa {
namespace {
struct Huff { uint16_t cnt[16] = {}, sym[320] = {}; };
bool Build(Huff& h, const uint8_t* len, int n) {
    memset(h.cnt, 0, sizeof h.cnt); for (int i = 0; i < n; ++i) h.cnt[len[i]]++;
    int left = 1; for (int l = 1; l < 16; ++l) { left = (left << 1) - h.cnt[l]; if (left < 0) return false; }
    uint16_t offs[16]; offs[1] = 0; for (int l = 1; l < 15; ++l) offs[l + 1] = offs[l] + h.cnt[l];
    for (int i = 0; i < n; ++i) if (len[i]) h.sym[offs[len[i]]++] = (uint16_t)i;
    return true;
}
struct Bits {
    const uint8_t* p; size_t n, pos = 0; uint32_t buf = 0; int cnt = 0; bool bad = false;
    int bit() { if (!cnt) { if (pos >= n) { bad = true; return 0; } buf = p[pos++]; cnt = 8; } int b = buf & 1; buf >>= 1; --cnt; return b; }
    uint32_t bits(int k) { uint32_t v = 0; for (int i = 0; i < k; ++i) v |= (uint32_t)bit() << i; return v; }
    int decode(const Huff& h) {
        int code = 0, first = 0, index = 0;
        for (int l = 1; l < 16; ++l) { code |= bit(); int c = h.cnt[l]; if (code - c < first) return h.sym[index + (code - first)]; index += c; first += c; first <<= 1; code <<= 1; if (bad) return -1; }
        return -1;
    }
};
const uint16_t kLB[] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
const uint16_t kLE[] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
const uint16_t kDB[] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
const uint16_t kDE[] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
}

bool Inflate(const uint8_t* in, size_t n, std::vector<uint8_t>& out, size_t maxOut, std::string& err) {
    Bits b{ in, n }; out.clear(); Huff lit, dist;
    for (;;) {
        int last = b.bit(); uint32_t type = b.bits(2);
        if (b.bad) { err = "deflate: truncated"; return false; }
        if (type == 0) {
            b.cnt = 0; if (b.pos + 4 > n) { err = "deflate: truncated stored block"; return false; }
            uint32_t len = in[b.pos] | (in[b.pos + 1] << 8), nl = in[b.pos + 2] | (in[b.pos + 3] << 8); b.pos += 4;
            if ((len ^ 0xFFFF) != nl || b.pos + len > n) { err = "deflate: bad stored block"; return false; }
            if (out.size() + len > maxOut) { err = "deflate: output too large"; return false; }
            out.insert(out.end(), in + b.pos, in + b.pos + len); b.pos += len;
        } else if (type == 1 || type == 2) {
            uint8_t l[320]; int nlen, ndist;
            if (type == 1) { int i = 0; for (; i < 144; ++i) l[i] = 8; for (; i < 256; ++i) l[i] = 9; for (; i < 280; ++i) l[i] = 7; for (; i < 288; ++i) l[i] = 8;
                Build(lit, l, 288); for (i = 0; i < 30; ++i) l[i] = 5; Build(dist, l, 30); }
            else {
                nlen = (int)b.bits(5) + 257; ndist = (int)b.bits(5) + 1; int ncode = (int)b.bits(4) + 4;
                static const uint8_t ord[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
                uint8_t cl[19] = {}; for (int i = 0; i < ncode; ++i) cl[ord[i]] = (uint8_t)b.bits(3);
                Huff ch; if (nlen > 286 || ndist > 30 || !Build(ch, cl, 19)) { err = "deflate: bad dynamic header"; return false; }
                int idx = 0;
                while (idx < nlen + ndist) {
                    int s = b.decode(ch); if (s < 0) { err = "deflate: bad code lengths"; return false; }
                    if (s < 16) l[idx++] = (uint8_t)s;
                    else { int rep, v = 0; if (s == 16) { if (!idx) { err = "deflate: bad repeat"; return false; } v = l[idx - 1]; rep = 3 + (int)b.bits(2); } else if (s == 17) rep = 3 + (int)b.bits(3); else rep = 11 + (int)b.bits(7);
                        if (idx + rep > nlen + ndist) { err = "deflate: repeat overflow"; return false; } while (rep--) l[idx++] = (uint8_t)v; }
                }
                if (!Build(lit, l, nlen) || !Build(dist, l + nlen, ndist)) { err = "deflate: bad tables"; return false; }
            }
            for (;;) {
                int s = b.decode(lit); if (s < 0 || b.bad) { err = "deflate: bad symbol or truncated"; return false; }
                if (s < 256) { if (out.size() >= maxOut) { err = "deflate: output too large"; return false; } out.push_back((uint8_t)s); }
                else if (s == 256) break;
                else {
                    s -= 257; if (s >= 29) { err = "deflate: bad length"; return false; }
                    size_t len = kLB[s] + b.bits(kLE[s]); int d = b.decode(dist); if (d < 0 || d >= 30) { err = "deflate: bad distance"; return false; }
                    size_t dd = kDB[d] + b.bits(kDE[d]); if (dd > out.size()) { err = "deflate: distance too far"; return false; }
                    if (out.size() + len > maxOut) { err = "deflate: output too large"; return false; }
                    for (size_t k = 0; k < len; ++k) out.push_back(out[out.size() - dd]);
                }
            }
        } else { err = "deflate: bad block type"; return false; }
        if (last) return true;
    }
}

} // namespace wa
