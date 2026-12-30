// XexFile.h -- Xbox 360 XEX2 container reader (header parse, decrypt, decompress -> PE image).
// Structures follow the public free60 / Xenia descriptions of the XEX2 container; this is a
// file-format loader for analysis only. See docs/XEX.md.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace rmxex {

struct OptHeader { uint32_t key = 0, value = 0; size_t off = 0, size = 0; };  // off/size valid for data headers

// addr = image address of the import slot; the word stored there (in the image) carries type (0 variable / 1 function),
// library index and ordinal.
struct ImportRecord { uint32_t addr = 0; uint32_t word = 0; uint8_t type = 0, lib = 0; uint16_t ordinal = 0; bool decoded = false; };
struct ImportLib {
  std::string name; uint32_t id = 0, version = 0, versionMin = 0; uint16_t nameIndex = 0, count = 0;
  std::vector<ImportRecord> records;
};
struct StaticLib { std::string name; uint16_t major = 0, minor = 0, build = 0; uint8_t approval = 0, qfe = 0; };
struct Resource { std::string name; uint32_t addr = 0, size = 0; };
struct PageDesc { uint8_t type = 0; uint32_t pages = 0; };
struct BasicBlock { uint32_t dataSize = 0, zeroSize = 0; };
struct ExportRec { uint32_t ordinal = 0, addr = 0; };
struct ExportInfo { bool present = false; uint32_t base = 0, count = 0, imageBaseHi = 0; std::vector<ExportRec> list; };

struct Xex {
  uint32_t moduleFlags = 0, peOffset = 0, securityOffset = 0;
  std::vector<OptHeader> opts;
  // security info
  uint32_t headerSize = 0, imageSize = 0, imageFlags = 0, loadAddress = 0, importTableCount = 0;
  uint32_t exportTable = 0, region = 0, allowedMedia = 0;
  uint8_t encFileKey[16] = {};  // the container's (wrapped) file key; never printed
  std::vector<PageDesc> pages;
  // optional headers
  uint32_t entry = 0, imageBase = 0, originalBase = 0, defaultStack = 0, systemFlags = 0, checksum = 0, timestamp = 0;
  bool hasEntry = false, hasBase = false, hasExec = false, hasTls = false;
  std::string peName;
  uint32_t mediaId = 0, execVersion = 0, baseVersion = 0, titleId = 0; uint8_t platform = 0, execTable = 0, disc = 0, discCount = 0;
  uint32_t savegameId = 0;
  uint32_t tls[4] = {};  // slot count, raw data addr, data size, raw data size
  std::vector<ImportLib> imports;
  std::vector<StaticLib> statics;
  std::vector<Resource> resources;
  // file format
  uint16_t encType = 0, compType = 0; uint32_t fmtInfoSize = 0;
  std::vector<BasicBlock> basic;
  uint32_t windowSize = 0, firstBlockSize = 0;
  uint32_t fileSize = 0;
  mutable std::string warning;   // set by ExtractImage (e.g. truncated payload)
  uint32_t optFlag(uint32_t key) const;
  const OptHeader* Find(uint32_t key) const;
};

bool ParseXex(const std::vector<uint8_t>& f, Xex& x, std::string& err);

// Decrypt + decompress to the raw PE image. keyUsed gets "retail" / "devkit" / "none".
bool ExtractImage(const std::vector<uint8_t>& f, const Xex& x, std::vector<uint8_t>& pe,
                  std::string& keyUsed, std::string& err);
// Rewrite the section table so PointerToRawData == VirtualAddress ("flat" PE: file offset == RVA, which is
// what the decrypted XEX image really is: a memory image). Needed by tools that map sections by raw offset.
void FlattenPe(std::vector<uint8_t>& pe);
// Decode import ordinals from the image; fills ImportRecord ordinal/word.
void DecodeImportOrdinals(Xex& x, const std::vector<uint8_t>& pe);
// Read the export table (security info export_table address) from the image.
ExportInfo ReadExports(const Xex& x, const std::vector<uint8_t>& pe);
// Basic PE sanity (MZ/PE, machine). Returns "" when OK else the reason.
std::string CheckPe(const std::vector<uint8_t>& pe, uint16_t* machine = nullptr);


inline uint32_t Be32(const uint8_t* p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
inline uint16_t Be16(const uint8_t* p) { return (uint16_t)(p[0] << 8 | p[1]); }

}  // namespace rmxex
