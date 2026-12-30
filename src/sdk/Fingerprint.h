#pragma once
// sdk/Fingerprint.h -- seeds that need no string: a library's own DATA and CONSTANTS. Only public, generic algorithm
// constants live here (the JPEG standard's tables and the IDCT/colour fixed-point constants of the IJG reference
// code); nothing is read from any binary. Three kinds of evidence:
//   Seq    an ordered table in initialised data (zigzag order, Annex K quantisation / Huffman tables), 1/2/4-byte cells;
//          the functions that address it (rip-relative) are seeds
//   Imm    several DISTINCT constants of one set as 32-bit immediates inside one function body (IDCT, YCC colour tables)
//   Cell   the same, but as float cells in data that the function loads (float IDCT)
//   Win    a window of 16-bit words in data holding several constants of the set (SIMD constant pools)
#include "Input.h"
#include <set>
#include <unordered_map>

namespace sdk {

struct FpSeq { const char* id; int width; std::vector<int> v; double w; };
struct FpCloud { const char* id; char kind; std::vector<int64_t> v; size_t minHits; double w, wMore; };
struct FpSet { std::vector<FpSeq> seqs; std::vector<FpCloud> clouds; };

inline FpSet JpegFingerprints() {
    FpSet s; std::vector<int> zz = { 0,1,8,16,9,2,3,10,17,24,32,25,18,11,4,5,12,19,26,33,40,48,41,34,27,20,13,6,7,14,21,28 };
    for (int wd : { 4, 1 }) s.seqs.push_back({ "jpeg_natural_order", wd, zz, 0.9 });
    s.seqs.push_back({ "jpeg_zigzag_order", 4, { 0,1,5,6,14,15,27,28,2,4,7,13,16,26,29,42,3,8,12,17,25,30,41,43 }, 0.88 });
    std::vector<int> ql = { 16,11,10,16,24,40,51,61,12,12,14,19,26,58,60,55,14,13,16,24,40,57,69,56 }, qc = { 17,18,24,47,99,99,99,99,18,21,26,66,99,99,99,99,24,26,56,99 };
    for (int wd : { 4, 2, 1 }) { s.seqs.push_back({ "std_luminance_quant_tbl", wd, ql, 0.85 }); s.seqs.push_back({ "std_chrominance_quant_tbl", wd, qc, 0.85 }); }
    s.seqs.push_back({ "bits_ac_luminance", 1, { 0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,0x7d }, 0.85 });
    s.seqs.push_back({ "val_ac_luminance", 1, { 1,2,3,0,4,0x11,5,0x12,0x21,0x31,0x41,6,0x13,0x51,0x61,7,0x22,0x71,0x14,0x32 }, 0.85 });
    s.seqs.push_back({ "bits_ac_chrominance", 1, { 0,2,1,2,4,4,3,4,7,5,4,4,0,1,2,0x77 }, 0.85 });
    s.seqs.push_back({ "val_ac_chrominance", 1, { 0,1,2,3,0x11,4,5,0x21,0x31,6,0x12,0x41,0x51,7,0x61,0x71 }, 0.85 });
    s.seqs.push_back({ "bits_dc_luminance", 1, { 0,0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0,0,1,2,3,4,5,6,7,8,9,10,11 }, 0.8 });   // bits then val_dc: 0..11
    s.seqs.push_back({ "bits_dc_chrominance", 1, { 0,0,3,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0,1,2,3,4,5,6,7,8,9,10,11 }, 0.8 });
    std::vector<int64_t> islow = { 2446,3196,4433,6270,7373,9633,12299,15137,16069,16819,20995,25172 };   // FIX_0_298631336 .. FIX_3_072711026 << 13
    s.clouds.push_back({ "idct_islow_const", 'I', islow, 4, 0.86, 0.92 });
    s.clouds.push_back({ "idct_islow_const_3", 'I', islow, 3, 0.5, 0.5 });
    std::vector<int64_t> ycc = { 91881, 116130, 46802, 22554, -46802, -22554 };                           // FIX(1.402) FIX(1.772) FIX(0.71414) FIX(0.34414) << 16
    s.clouds.push_back({ "ycc_rgb_const", 'I', ycc, 4, 0.9, 0.93 });
    s.clouds.push_back({ "ycc_rgb_const_3", 'I', ycc, 3, 0.6, 0.6 });
    s.clouds.push_back({ "idct_float_const", 'C', { 0x3fb504f3, 0x3fec835e, 0x3f8a8bd4, 0x40273d75, 0x3f3504f3, 0x3ec3ef15, 0x3f0a8bd4, 0x3fa73d75 }, 3, 0.8, 0.9 });
    std::vector<int64_t> w16 = islow; for (int64_t x : islow) w16.push_back(-x); w16.push_back(10703); w16.push_back(-10704); w16.push_back(-10703); w16.push_back(10704);
    s.clouds.push_back({ "idct_simd_pool", 'W', w16, 4, 0.8, 0.88 });
    return s;
}

inline FpSet ZlibFingerprints() {      // inflate's code-length tables (RFC 1951): lengths, extra bits, distances, code-length order, bit masks
    FpSet s; std::vector<int> cplens = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 },
        cplext = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5 },
        cpdist = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 },
        border = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 }, mask = { 0,1,3,7,15,31,63,127,255,511,1023,2047,4095,8191,16383,32767,65535 };
    for (int wd : { 4, 2 }) { s.seqs.push_back({ "inflate_cplens", wd, cplens, 0.88 }); s.seqs.push_back({ "inflate_cpdist", wd, cpdist, 0.88 });
        s.seqs.push_back({ "inflate_mask", wd, mask, 0.6 }); }
    for (int wd : { 4, 2, 1 }) { s.seqs.push_back({ "inflate_cplext", wd, cplext, 0.8 }); s.seqs.push_back({ "inflate_border", wd, border, 0.8 }); }
    return s;
}

} // namespace sdk
