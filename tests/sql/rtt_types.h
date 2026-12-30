/* rtt_types.h -- test header for tests/sql.sh (reach_tag_test.exe): one struct with an
 * anonymous union, imported into a scratch store to check the `types`/`fields` tables. */
#pragma once
#include <stdint.h>
#pragma pack(push, 1)
struct s_sql_probe {
    int32_t id;                          /* +0x00 */
    union { float f; uint32_t u; };      /* +0x04 */
    struct s_sql_probe *next;            /* +0x08 */
    char name[16];                       /* +0x10 */
};
_Static_assert(sizeof(struct s_sql_probe) == 0x20, "s_sql_probe");
#pragma pack(pop)
