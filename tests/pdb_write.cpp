// tests/pdb_write.cpp -- a PDB written by src/pdb/PdbWrite for a given program: pdb_write <pe> <out.pdb> <functions> . Every record form is used.
#include "pdb/PdbWrite.h"
#include "pdb/Pdb.h"
#include "SymStore.h"
using namespace rmpdb;
int main(int, char** v) {
    std::ifstream f(v[1], std::ios::binary); std::vector<uint8_t> b((std::istreambuf_iterator<char>(f)), {}); const int n = atoi(v[3]);
    const uint32_t e = rd32(&b[0x3C]); const uint16_t ns = rd16(&b[e + 6]), os = rd16(&b[e + 20]); const auto id = symstore::ParseFile(v[1]);
    Writer w; w.sectionHeaders.assign(&b[e + 24 + os], &b[e + 24 + os] + ns * 40); w.stamp = id.ts; memcpy(w.guid, id.rsds.guid, 16); w.age = id.rsds.age;
    const uint32_t kind = w.enumeration("e_kind", 0x74, { { "k_none", 0 }, { "k_low", -5 }, { "k_big", 70000 }, { "k_short", -300 }, { "k_wide", -5000000000ll } });
    const uint32_t self = w.pointer(w.forward("ns::s_item<int>", false));
    w.define("ns::s_item<int>", false, 0x128, { { "next", self, 0 }, { "kind", kind, 8 }, { "w", 0x40, 12 }, { "grid", w.array(w.array(0x74, 16), 64), 0x10 }, { "u", w.forward("u_bits", true), 0x50 }, { "far", 0x77, 0x120 } });
    w.define("u_bits", true, 8, { { "i", 0x76, 0 }, { "f", 0x41, 0 } });
    std::vector<WMember> many; for (int i = 0; i < 9000; ++i) many.push_back({ "member_number_" + std::to_string(i), 0x75, (uint64_t)i * 4 }); w.define("s_many", false, 36000, many);
    w.alias("item_ptr", self); const uint32_t fn = w.procedure(0x40, { self, 0x74, w.pointer(w.pointer(0x70)) }, false), va = w.procedure(0x03, { self }, true);
    for (int i = 0; i < n; ++i) w.funcs.push_back({ "fn_" + std::to_string(i) + (i % 3 ? "" : "::method with spaces<a,b>"), 0x1000u + i * 16, 9, i % 2 ? fn : i % 4 ? va : 0 });
    w.data.push_back({ "g_item", rd32(&b[e + 24 + os + 40 + 12]) + 8, self }); w.data.push_back({ "g_plain", rd32(&b[e + 24 + os + 40 + 12]) + 32, 0 });
    std::string err; if (!w.Write(v[2], err)) { fprintf(stderr, "%s\n", err.c_str()); return 1; } return 0;
}
