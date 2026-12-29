/* user types for tests/instrument_target/itarget.exe (tests/instrument.sh imports this into a scratch store) */
#include <stdint.h>
#pragma pack(push, 1)
struct it_point {
    int32_t x;
    int32_t y;
    float w;
    char tag[8];
};
#pragma pack(pop)
_Static_assert(sizeof(struct it_point) == 20, "it_point");
