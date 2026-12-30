/* haloreach_types.h -- hand-written test header for haloreach.dll
 * (sha256 738dd2d24ea3aea12e1ee9aa4a61094bf116027d42004c35a19e5048608b0894).
 * Layouts from the machine code: data arrays (0x137C4/0x13464/0x136F0/0x1381C),
 * memory regions (0x9F3F8/0x9F4B8), map variant (0x6DD40/0x6DD80/0x6D858),
 * the static TLS block (gs:[0x58][tls_index], index cell 0xC17B18). */
#pragma once
#include <stdint.h>
#include "hr_assert.h"

#define HR_ASSERT_SIZE(T, N) _Static_assert(sizeof(T) == (N), #T)
#define MAXIMUM_VARIANT_OBJECTS 651
#define MAXIMUM_VARIANT_QUOTAS (256)

typedef int32_t datum_index;            /* (salt << 16) | absolute index */

#pragma pack(push, 1)

typedef struct s_real_point3d { float x, y, z; } s_real_point3d;
typedef struct s_real_vector3d { float i, j, k; } s_real_vector3d;
struct s_rectangle2d { int16_t y0; int16_t x0; int16_t y1; int16_t x1; };

/* generic engine data array ('d@t@'): element size is 64-bit, data is untyped */
struct s_data_array {
    char name[32];                       /* +0x00 */
    uint64_t element_size;               /* +0x20 */
    uint8_t _pad_28[0x4];
    int32_t maximum_count;               /* +0x2C */
    uint8_t _pad_30[0x2];
    uint8_t flags;                       /* +0x32 bit 3: debug fill 0xBA */
    uint8_t _pad_33[0xD];
    int32_t first_free_index;            /* +0x40 */
    int32_t high_water_mark;             /* +0x44 */
    int32_t active_count;                /* +0x48 */
    int16_t next_salt;                   /* +0x4C */
    uint8_t _pad_4e[0x2];
    char *data;                          /* +0x50 */
    uint32_t *in_use_bit_vector;         /* +0x58 */
};
HR_ASSERT_SIZE(struct s_data_array, 0x60);

struct s_data_iterator {
    struct s_data_array *array;          /* +0x0 */
    datum_index datum;                   /* +0x8 */
    int32_t absolute_index;              /* +0xC */
};
_Static_assert(sizeof(struct s_data_iterator) == 0x10, "iterator");

/* datum headers: every element starts with its salt */
struct s_object;
struct s_object_header {
    int16_t salt;                        /* +0x0 */
    uint8_t flags;                       /* +0x2 */
    uint8_t _pad_3;
    uint8_t object_type;                 /* +0x4 */
    uint8_t _pad_5[0xB];
    struct s_object *object;             /* +0x10 */
};
HR_ASSERT_SIZE(struct s_object_header, 0x18);

struct s_object {
    uint8_t _pad_0[0x90];
    int16_t definition_index;            /* +0x90 */
    uint8_t _pad_92[0xE0];
    int16_t node_count;                  /* +0x172 */
    int16_t node_flags;                  /* +0x174 */
    int16_t node_offset;                 /* +0x176 */
    uint8_t _pad_178[0x4C];
    uint32_t object_flags;               /* +0x1C4 */
    uint8_t _pad_1c8[0x2];
    int16_t variant_index;               /* +0x1CA */
    datum_index parent_object;           /* +0x1CC */
    float transform[3][4];               /* +0x1D0 */
};
HR_ASSERT_SIZE(struct s_object, 0x200);

struct s_unit {
    struct s_object base;                /* +0x0 derived from s_object */
    datum_index driver;                  /* +0x200 */
    int16_t seat_index;                  /* +0x204 */
    int16_t grenade_counts[2][2];        /* +0x206 */
};
HR_ASSERT_SIZE(struct s_unit, 0x20E);

struct s_player_datum {
    int16_t salt;                        /* +0x0 */
    uint8_t _pad_2[0x2];
    uint32_t flags;                      /* +0x4 bit0 active, bit1 left game */
    uint8_t _pad_8[0x20];
    datum_index unit_handle;             /* +0x28 */
    uint8_t _pad_2c[0x80];
    uint8_t team;                        /* +0xAC */
    int8_t controller_index;             /* +0xAD */
    uint8_t _pad_ae[0x3E2];
};
HR_ASSERT_SIZE(struct s_player_datum, 0x490);

/* typed-array variants: the s_data_array layout with a typed data pointer */
struct s_object_header_array {
    char name[32]; uint64_t element_size; uint8_t _pad_28[0x4]; int32_t maximum_count;
    uint8_t _pad_30[0x10]; int32_t first_free_index; int32_t high_water_mark; int32_t active_count;
    int16_t next_salt; uint8_t _pad_4e[0x2];
    struct s_object_header *data;        /* +0x50 */
    uint32_t *in_use_bit_vector;
};
struct s_player_array {
    char name[32]; uint64_t element_size; uint8_t _pad_28[0x4]; int32_t maximum_count;
    uint8_t _pad_30[0x10]; int32_t first_free_index; int32_t high_water_mark; int32_t active_count;
    int16_t next_salt; uint8_t _pad_4e[0x2];
    struct s_player_datum *data;         /* +0x50 */
    uint32_t *in_use_bit_vector;
};
HR_ASSERT_SIZE(struct s_object_header_array, 0x60);
HR_ASSERT_SIZE(struct s_player_array, 0x60);

struct s_game_globals { uint8_t _pad_0[0x11]; uint8_t game_mode; /* +0x11 */ };

/* the module's static TLS block (__declspec(thread) data) */
struct s_tls {
    uint8_t _pad_0[0x10];
    struct s_object_header_array *object_headers;   /* +0x10 */
    struct s_player_array *players;                 /* +0x18 */
    uint8_t _pad_20[0x8];
    int32_t thread_index;                           /* +0x28 */
    uint8_t _pad_2c[0x1C];
    struct s_game_globals *game_globals;            /* +0x48 */
};
_Static_assert(sizeof(struct s_tls) == 0x50, "tls");

/* memory region lock (0x9F3F8 memory_region_try_lock, 0x9F4B8) */
struct s_memory_region {
    uint8_t flags;                       /* +0x0 bit0 locked */
    uint8_t _pad_1[0x7];
    int32_t lock_type;                   /* +0x8 index into the lock id table */
    int32_t critical_section;            /* +0xC -1 = take lock_type's */
    uint8_t _pad_10[0x4];
    int32_t mutex_count;                 /* +0x14 */
    int32_t lock_id;                     /* +0x18 */
    int32_t mutex_id;                    /* +0x1C */
    void *base_address;                  /* +0x20 */
    uint64_t size;                       /* +0x28 */
    int32_t owner_thread_index;          /* +0x30 */
};
HR_ASSERT_SIZE(struct s_memory_region, 0x34);

/* map variant (forge) */
struct s_variant_multiplayer_properties { uint64_t a; uint64_t b; uint8_t c; uint8_t _pad_11[0xB]; };
struct s_variant_object {
    uint8_t flags;                       /* +0x0 bit0 used */
    uint8_t _pad_1[0x3];
    union {
        datum_index object_datum;        /* +0x4 */
        struct { int16_t object_index; int16_t object_salt; };
    };
    s_real_point3d position;             /* +0x8 */
    s_real_vector3d forward;             /* +0x14 */
    s_real_vector3d up;                  /* +0x20 */
    uint8_t _pad_2c[0x4];
    struct s_variant_multiplayer_properties multiplayer; /* +0x30 */
};
HR_ASSERT_SIZE(struct s_variant_object, 0x4C);
struct s_variant_quota { uint8_t object_type; uint8_t minimum_count; uint8_t maximum_count; };
struct s_map_variant {
    uint8_t _pad_0[0x2B2];
    int16_t quota_count;                 /* +0x2B2 */
    uint8_t _pad_2b4[0x14];
    uint8_t world_bounds[24];            /* +0x2C8 */
    int32_t maximum_budget;              /* +0x2E0 */
    int32_t spent_budget;                /* +0x2E4 */
    uint8_t built_in;                    /* +0x2E8 */
    uint8_t _pad_2e9[0x1213];
    struct s_variant_object objects[MAXIMUM_VARIANT_OBJECTS];  /* +0x14FC */
    struct s_variant_quota quotas[MAXIMUM_VARIANT_QUOTAS];     /* +0xD640 */
    uint8_t object_type_counts[0x7C];    /* +0xD940 */
};
HR_ASSERT_SIZE(struct s_map_variant, 0xD9BC);
_Static_assert(offsetof(struct s_map_variant, objects) == 0x14FC, "objects");

/* FMOD's global block (qword_180B75A60 points at it) */
struct s_fmod_global { uint8_t _pad_0[0x10]; uint8_t debug_flags; uint8_t _pad_11[0x13]; uint32_t memory_type_flags; uint8_t _pad_28[0xB0]; void *memory_pool; };
HR_ASSERT_SIZE(struct s_fmod_global, 0xE0);

/* the render window globals at 0x180C9FAE0 */
struct s_render_window {
    uint8_t _pad_0[0x38];
    struct s_rectangle2d window_bounds;  /* +0x38 */
    struct s_rectangle2d render_bounds;  /* +0x40 */
    uint8_t _pad_48[0x17C];
    int32_t frame_index;                 /* +0x1C4 */
    uint8_t _pad_1c8[0xC];
    int32_t frame_parity;                /* +0x1D4 */
};
HR_ASSERT_SIZE(struct s_render_window, 0x1D8);
#pragma pack(pop)

uint32_t data_array_count(struct s_data_array *array);   /* a prototype: skipped */
