// hermes/HbcOps.cpp -- opcode table storage and helpers.
#include "hermes/HbcOps.h"
#include <cstring>
namespace hbc {

const OpInfo kOps[] = {
#include "hermes/HbcOpsTable.inc"
};
const unsigned kOpCount = sizeof kOps / sizeof kOps[0];

unsigned OperandSize(char t) {
    switch (t) { case 'R': case 'b': case 'a': return 1; case 'h': return 2; case 'r': case 'w': case 'A': case 'i': return 4; case 'd': return 8; }
    return 0;
}
int OpByName(const char* name) { for (unsigned i = 0; i < kOpCount; ++i) if (!strcmp(kOps[i].name, name)) return (int)i; return -1; }

} // namespace hbc

namespace hbc {
bool WritesDst(const OpInfo& o) {
    char t = o.types[0]; if (t != 'R' && t != 'r') return false;
    static const char* const no[] = { "Put", "TryPut", "StoreTo", "StoreNP", "Ret", "Throw", "SwitchImm", "ProfilePoint", "IteratorClose", "DeclareGlobalVar", "ThrowIfHas" };
    for (const char* p : no) { size_t n = strlen(p); if (!strncmp(o.name, p, n) && strcmp(o.name, "ThrowIfEmpty")) return false; }
    return true;
}
int InlineArgs(const OpInfo& o) {
    const char* n = o.name;
    if (!strcmp(n, "Call1")) return 2;
    if (!strcmp(n, "Call2")) return 3;
    if (!strcmp(n, "Call3")) return 4;
    if (!strcmp(n, "Call4")) return 5;
    return -1;
}
} // namespace hbc
