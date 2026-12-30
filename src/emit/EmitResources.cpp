// EmitResources.cpp — `emit`: reconstruct the resource directory (.rsrc) as a Windows .res file.
//
// The linker does NOT rebuild .rsrc on its own (EmitData.cpp skips the section); the resources
// (VERSION info, the application manifest, icons, …) would otherwise be dropped from the rebuild.
// Here the image's resource directory (data directory [2]) is walked — the standard three-level
// Type / Name / Language tree of IMAGE_RESOURCE_DIRECTORY nodes ending in IMAGE_RESOURCE_DATA_ENTRY
// leaves — and each leaf is written as a RESOURCEHEADER + data record into resources.res. lld-link
// (and link.exe) ingest a .res natively and lay out .rsrc with the right internal RVAs; writeLink
// adds resources.res to link.rsp. The result carries the original's .rsrc and Resource directory.
#include "EmitLayout.h"
#include "dc/Image.h"

namespace emitall {

namespace {
void put16(std::string& b, uint16_t v) { b.push_back((char)(v & 0xFF)); b.push_back((char)(v >> 8)); }
void put32(std::string& b, uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back((char)((v >> (8 * i)) & 0xFF)); }
void align4(std::string& b) { while (b.size() & 3) b.push_back('\0'); }

// A resource id: an ordinal (write 0xFFFF then the WORD) or a name string (write the UTF-16, null-terminated).
struct ResId {
    bool named = false;
    uint16_t ord = 0;
    std::vector<uint16_t> name;   // UTF-16 code units (no terminator)
    void emit(std::string& b) const {
        if (named) { for (uint16_t c : name) put16(b, c); put16(b, 0); }
        else { put16(b, 0xFFFF); put16(b, ord); }
    }
};

ResId readId(const dc::Image& im, uint32_t base, uint32_t raw) {
    ResId id;
    if (raw & 0x80000000u) {   // high bit: offset (from the resource base) to an IMAGE_RESOURCE_DIR_STRING_U
        id.named = true;
        uint32_t so = base + (raw & 0x7FFFFFFFu);
        uint16_t len = im.u16(so);
        for (uint16_t i = 0; i < len; ++i) id.name.push_back(im.u16(so + 2 + (uint32_t)i * 2));
    } else {
        id.ord = (uint16_t)(raw & 0xFFFF);
    }
    return id;
}

struct Leaf { ResId type, name; uint16_t lang = 0; uint32_t dataRva = 0, size = 0; };

// walk one IMAGE_RESOURCE_DIRECTORY node (at base+off); level 0=type, 1=name, 2=language
void walk(const dc::Image& im, uint32_t base, uint32_t off, int level,
          ResId type, ResId name, std::vector<Leaf>& out) {
    uint32_t node = base + off;
    uint16_t nNamed = im.u16(node + 12), nId = im.u16(node + 14);
    uint32_t entries = node + 16;
    for (uint32_t i = 0; i < (uint32_t)nNamed + nId; ++i) {
        uint32_t eo = entries + i * 8;
        uint32_t rawId = im.u32(eo), rawOff = im.u32(eo + 4);
        ResId id = readId(im, base, rawId);
        if (rawOff & 0x80000000u) {   // subdirectory
            if (level == 0) walk(im, base, rawOff & 0x7FFFFFFFu, 1, id, name, out);
            else            walk(im, base, rawOff & 0x7FFFFFFFu, 2, type, id, out);
        } else {                      // IMAGE_RESOURCE_DATA_ENTRY
            uint32_t de = base + rawOff;
            Leaf lf;
            lf.type = (level >= 1) ? type : id;
            lf.name = (level >= 2) ? name : id;
            lf.lang = (uint16_t)(id.ord);   // at level 2 the id is the language
            lf.dataRva = im.u32(de);
            lf.size = im.u32(de + 4);
            out.push_back(lf);
        }
    }
}
} // namespace

// Writes dir/resources.res from the image's resource directory; sets haveResources. No directory -> nothing.
void Model::writeResources(const std::string& dir) {
    haveResources = false;
    if (!im || !pe.dirs[2].rva || !pe.dirs[2].size) return;
    std::vector<Leaf> leaves;
    walk(*im, pe.dirs[2].rva, 0, 0, ResId{}, ResId{}, leaves);
    if (leaves.empty()) return;

    std::string res;
    // first record: a 32-byte null header
    put32(res, 0); put32(res, 32);
    put16(res, 0xFFFF); put16(res, 0);     // type 0
    put16(res, 0xFFFF); put16(res, 0);     // name 0
    put32(res, 0); put16(res, 0); put16(res, 0); put32(res, 0); put32(res, 0);
    for (const Leaf& lf : leaves) {
        std::string hdr;                   // the part after DataSize/HeaderSize: type, name (aligned), then the fixed tail
        lf.type.emit(hdr);
        lf.name.emit(hdr);
        align4(hdr);
        std::string tail;
        put32(tail, 0);                    // DataVersion
        put16(tail, 0x1030);               // MemoryFlags (dropped when .rsrc is built; any sane value)
        put16(tail, lf.lang);              // LanguageId
        put32(tail, 0);                    // Version
        put32(tail, 0);                    // Characteristics
        uint32_t headerSize = 8 + (uint32_t)hdr.size() + (uint32_t)tail.size();
        put32(res, lf.size); put32(res, headerSize);
        res += hdr; res += tail;
        for (uint32_t i = 0; i < lf.size; ++i) res.push_back((char)im->u8(lf.dataRva + i));
        align4(res);
    }
    WriteFile(dir + "/resources.res", res);
    haveResources = true;
    resourceCount = leaves.size();
}

} // namespace emitall
