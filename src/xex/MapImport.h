// MapImport.h -- turn a parsed link map into name proposals for one PE (the `names import-map` / `--from map` source).
#pragma once
#include "xex/MapFile.h"
#include <map>
#include <set>

namespace rmmap {

struct PeSec { std::string name; uint32_t va = 0, size = 0; bool code = false; uint32_t vsize = 0; };   // size = max(virtual, raw); vsize = virtual size

struct MapItem {
  uint32_t rva = 0; std::string name;      // decorated name as the linker printed it
  bool func = false, isImport = false;
  std::string lib, obj, flags;             // flags: "f", "i", "fi" or ""
  uint32_t size = 0;                       // from the sorted symbol list (0 = unknown)
  std::string section;                     // PE section the RVA falls in
};

struct MapStats {
  size_t total = 0, usable = 0, funcs = 0, imports = 0, dataSyms = 0;
  size_t skippedEh = 0, skippedLiteral = 0, skippedAbs = 0, outsideImage = 0, duplicateRva = 0;
  size_t pdataTotal = 0, pdataNamed = 0;           // function-table entries / how many of them start at a mapped function
  size_t funcsInCode = 0, funcsOnPdata = 0, funcsNoPdata = 0, sizeFromMap = 0, sizeAgree = 0, sizeDiffer = 0;
  std::map<std::string, size_t> perSection;       // usable symbols per PE section
  std::map<std::string, size_t> perObjLib;        // functions per library (lib part of Lib:Object; "" = loose objects)
};

// pdata: function start RVA -> size (0 when unknown). Pass an empty map when the module has none.
void BuildItems(const MapFile& m, const std::vector<PeSec>& secs, const std::map<uint32_t, uint32_t>& pdata,
                std::vector<MapItem>& out, MapStats& st);

// Sidecar store used by SQL `map_symbols`: TSV, one row per usable symbol.
bool SaveSidecar(const std::string& path, const std::vector<MapItem>& items, std::string& err);
bool LoadSidecar(const std::string& path, std::vector<MapItem>& items);

}  // namespace rmmap
