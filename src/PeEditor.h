#pragma once
//
// PeEditor.h — reconstructed from ReverseMe.pdb (recovery/pdbdump).
//   Layout source : types/PeEditor__Pe.txt          (Pe struct, byte-exact)
//   Signatures     : globals.txt                     (Load/ReadAtRva/Find*/…)
// The definitions live in PeEditor.obj inside ReverseMe_Analysis.lib; here we
// only declare so the mangled names resolve at link time and the struct ABI
// matches what NativeDecompile.obj interoperates with.
//
#include "platform_compat.h"   // Win->Linux shim (fixed-width types) — MUST precede winnt_compat.h
#include "winnt_compat.h"      // _IMAGE_* / RUNTIME_FUNCTION / IMAGE_DIRECTORY_ENTRY_* (replaces <windows.h>)
#include <cstdint>
#include <string>
#include <vector>

namespace PeEditor {

// PeEditor::Pe — exact layout from types/PeEditor__Pe.txt (sizeof driven by
// the std::vector<unsigned char> at +0x00; remaining members are POD).
struct Pe {
    std::vector<unsigned char> bytes;            // +0x00
    bool                       is64;             // +0x18
    uint64_t                   imageBase;        // +0x20
    unsigned int               fileAlignment;    // +0x28
    unsigned int               sectionAlignment; // +0x2C
    unsigned int               headersRawSize;   // +0x30
    _IMAGE_DOS_HEADER*         dos;              // +0x38
    _IMAGE_NT_HEADERS*         nt32;             // +0x40
    _IMAGE_NT_HEADERS64*       nt64;             // +0x48
    _IMAGE_SECTION_HEADER*     sections;         // +0x50
    unsigned short             numSections;      // +0x58

    // Methods defined in the lib (PeEditor.obj) — declared only.
    void                      Rebind();
    _IMAGE_OPTIONAL_HEADER*   opt32() const;
    _IMAGE_OPTIONAL_HEADER64* opt64() const;
    _IMAGE_DATA_DIRECTORY*    dataDirs() const;
    unsigned short            numDataDirs() const;
    unsigned int              sizeOfImage() const;
    void                      setSizeOfImage(unsigned int);
};

// Free functions (globals.txt) — defined in the lib.
bool Load(const std::string& path, Pe& out, std::string& err);
bool ReadAtRva(const Pe& pe, unsigned int rva, void* dst, uint64_t n);
_IMAGE_SECTION_HEADER* FindSectionByName(Pe& pe, const char* name);
bool FindImportIatRva(const Pe& pe, const std::string& api, unsigned int& outRva);
bool RvaToFileOffset(const Pe& pe, unsigned int rva, unsigned int& outOff);
_IMAGE_SECTION_HEADER* SectionContainingRva(Pe& pe, unsigned int rva);

} // namespace PeEditor
