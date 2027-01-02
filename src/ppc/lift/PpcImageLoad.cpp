// dc::Image::loadPpc -- map a PowerPC PE32 (Xbox 360) into the decompiler's flat image model.
#include "dc/Image.h"
#include "ppc/PpcImage.h"
#include <fstream>

namespace dc {

bool Image::loadPpc(const std::string& p, std::string& err) {
    path = p;
    std::ifstream f(p, std::ios::binary);
    if (!f) { err = "cannot open " + p; return false; }
    std::vector<uint8_t> file((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (file.size() < 0x200 || file[0] != 'M' || file[1] != 'Z') { err = "not a PE"; return false; }
    uint32_t e = rd32(file, 0x3C);
    if ((uint64_t)e + 0x108 > file.size() || rd32(file, e) != 0x4550) { err = "bad PE header"; return false; }
    if (!ppc::IsPpcMachine(rd16(file, e + 4))) { err = "not a PowerPC PE"; return false; }
    uint16_t nsec = rd16(file, e + 6), optSz = rd16(file, e + 20);
    uint32_t opt = e + 24;
    if (rd16(file, opt) != 0x10B) { err = "not PE32"; return false; }
    be = true;
    base = rd32(file, opt + 28);
    sizeOfImage = rd32(file, opt + 56);
    uint32_t sizeOfHeaders = rd32(file, opt + 60);
    if (!sizeOfImage || sizeOfImage > 0x80000000u) { err = "SizeOfImage is 0 or above 2 GB (damaged header)"; return false; }
    img.assign(sizeOfImage, 0);
    memcpy(img.data(), file.data(), std::min<size_t>(sizeOfHeaders, std::min<size_t>(file.size(), img.size())));
    uint32_t so = opt + optSz;
    for (int i = 0; i < nsec; ++i) {
        uint32_t o = so + i * 40; Section s;
        if ((uint64_t)o + 40 > file.size()) break;      // a damaged section count
        char nm[9] = {0}; memcpy(nm, &file[o], 8); s.name = nm;
        s.vsize = rd32(file, o + 8); s.va = rd32(file, o + 12); s.rawsize = rd32(file, o + 16);
        s.rawptr = rd32(file, o + 20); s.chars = rd32(file, o + 36);
        uint32_t n = std::min(s.rawsize, s.vsize ? s.vsize : s.rawsize);
        if (s.rawptr < file.size() && s.va < img.size()) {
            n = (uint32_t)std::min<size_t>(n, file.size() - s.rawptr);
            n = (uint32_t)std::min<size_t>(n, img.size() - s.va);
            memcpy(&img[s.va], &file[s.rawptr], n);
        }
        secs.push_back(s);
    }
    uint32_t pva = rd32(file, opt + 96 + 3 * 8), psz = rd32(file, opt + 100 + 3 * 8);
    pdataLo = pva; pdataHi = pva + psz;
    for (uint32_t o = 0; o + 8 <= psz && valid(pva + o, 8); o += 8) {
        uint32_t b = u32(pva + o), w = u32(pva + o + 4);
        if (!b) break;
        RuntimeFn r; r.begin = b >= base ? (uint32_t)(b - base) : b; r.end = r.begin + ((w >> 8) & 0x3FFFFF) * 4; r.unwind = w;
        pdata.push_back(r);
    }
    finishPdata();
    return true;
}

}  // namespace dc
