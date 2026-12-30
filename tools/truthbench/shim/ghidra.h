/* truthbench shim for Ghidra output (tools/truthbench/units.py). Ghidra's decompiler prints its p-code
 * operators as pseudo-functions (CONCAT44, SUB84, ZEXT48, SEXT48, CARRY4, SCARRY4, SBORROW4, ...) and
 * its own type names; units.py writes shim/ghidra_ops.h (every size combination, generated, the
 * semantics of Ghidra's p-code: CONCATxy(hi, lo) = hi << 8y | lo; SUBxy(v, k) = the y bytes of v from
 * byte k; ZEXT/SEXT widen; CARRY/SCARRY/SBORROW are the add/sub flags at n bytes). Plus the Windows
 * type names (win_types.h) and the types Ghidra's DataTypeWriter assumes (code, float10, ...).
 * units.py also rewrites two Ghidra notations no compiler reads: `v._N_M_` (M bytes of v at byte N) ->
 * `TBG_PART(v, N, M)`, and `NAN(x)` -> `__builtin_isnan(x)`; and declares the names Ghidra prints for
 * addresses without a symbol (`_DAT_x`, `uRam00..08`, `switchD_..`) at the address their suffix spells,
 * and reads a callee prototype `undefined f()` (return type unknown) as `undefined8 f()`. */
#define __MM_MALLOC_H 1
#include "win_types.h"
#include <immintrin.h>
typedef unsigned char undefined, undefined1, byte, uchar, bool_g;
typedef unsigned short undefined2, ushort, word;
typedef unsigned int undefined4, uint, dword;
typedef unsigned long long undefined8, undefined5, undefined6, undefined7, ulonglong, qword;
typedef long long longlong;
typedef unsigned long ulong;
typedef unsigned char undefined16[16];
typedef unsigned long long code();   /* Ghidra calls through (code *) with any arguments */
typedef long double float10;
typedef unsigned int pointer32, ImageBaseOffset32;
typedef unsigned short wchar16;
typedef unsigned int wchar32;
typedef signed char sbyte;
typedef long long int3, int5, int6, int7;
typedef unsigned long long uint3, uint5, uint6, uint7;
typedef unsigned int undefined3;
typedef unsigned char uint1;
typedef unsigned short uint2;
typedef unsigned int uint4;
typedef unsigned long long uint8_g;
#define POPCOUNT(x) __builtin_popcountll((unsigned long long)(x))
#define LZCOUNT(x) ((x) ? __builtin_clzll((unsigned long long)(x)) - (64 - 8 * (int)sizeof(x)) : 8 * (int)sizeof(x))
#define ABS(x) ((x) < 0 ? -(x) : (x))
#define SQRT(x) __builtin_sqrt(x)
#define ROUND(x) __builtin_round(x)
#define TRUNC(x) __builtin_trunc(x)
#define FLOOR(x) __builtin_floor(x)
#define CEIL(x) __builtin_ceil(x)
#define halt_baddata() tb_halt_baddata()
#define halt_unimplemented() tb_halt_baddata()
void tb_halt_baddata(void);
#define TBG_PART(v, n, m) (*(TBG_T##m *)((unsigned char *)&(v) + (n)))
typedef unsigned char TBG_T1;
typedef unsigned short TBG_T2;
typedef unsigned int TBG_T4;
typedef unsigned long long TBG_T8, TBG_T3, TBG_T5, TBG_T6, TBG_T7;   /* odd sizes: approximate (8 bytes) */
typedef unsigned __int128 TBG_T16, TBG_T9, TBG_T10, TBG_T11, TBG_T12, TBG_T13, TBG_T14, TBG_T15;
#include "ghidra_ops.h"
/* the TLS array pointer (gs:[0x58]), which Ghidra prints as a global */
#define ThreadLocalStoragePointer (*(void *__attribute__((address_space(256))) *)0x58)
