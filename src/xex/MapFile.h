// MapFile.h -- MSVC linker .map reader ("Publics by Value" with Rva+Base and Lib:Object), covering the plain x64
// layout and the Xbox 360 (Xenon) variant. Tolerant of binary junk appended to the file.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace rmmap {

struct MapSection { int index = 0; uint32_t start = 0, length = 0; std::string name, cls; };
struct MapSym {
  int seg = 0; uint32_t off = 0;     // section:offset as printed
  std::string name;                  // as printed (decorated)
  uint64_t va = 0;                   // Rva+Base column
  int64_t rva = -1;                  // va - preferred load address (-1 = below the image base)
  bool isFunc = false, isInline = false, isStatic = false;
  std::string lib, obj;              // Lib:Object split at the first ':' (no ':' -> lib empty)
};
struct MapFile {
  std::string module;
  uint32_t timestamp = 0; uint64_t preferred = 0;
  bool haveEntry = false; int entrySeg = 0; uint32_t entryOff = 0;
  std::vector<MapSection> sections;
  std::vector<MapSym> syms;          // publics then statics, in file order
  size_t publics = 0, statics = 0, badLines = 0, bytesParsed = 0, junkBytes = 0;
  bool xbox360 = false;              // 8-digit Rva+Base column
};

bool ParseMap(const std::string& text, MapFile& m, std::string& err);
bool ReadMapFile(const std::string& path, MapFile& m, std::string& err);

}  // namespace rmmap
