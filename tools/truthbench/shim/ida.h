/* truthbench shim for Hex-Rays output (tools/truthbench/units.py): Hex-Rays' own defs.h from the IDA
 * install, with corrections, plus what IDA's type printer emits that no compiler knows.
 *  - defs.h makes C `bool` an int (4 bytes); IDA's bool is 1 byte: here it is _Bool.
 *  - defs.h's BYTE/WORD/DWORD/LONG/BOOL are skipped (_WINDOWS_): IDA's local types define the
 *    Windows names it uses, with IDA's own widths; shim/ida_post.h adds the rest.
 *  - IDA's type annotations (__hex, __offset(...), __bitmask, ...) are dropped.
 *  - nullptr (Hex-Rays prints it in C too), _OWORD, the SSE types (immintrin.h) and win_types.h.
 *  - in C, defs.h's C++-only helpers (__ROL8__, __CFADD__, qmemcpy, COERCE_*, ...): shim/ida_c.h.
 *  - JUMPOUT(x) (a jump Hex-Rays could not follow) compiles to a call that does not exist. */
#define _WINDOWS_ 1
#include "win_types.h"
#define __MM_MALLOC_H 1   /* immintrin.h without mm_malloc.h (it wants stdlib.h) */
#include <immintrin.h>
#ifndef __cplusplus
#define bool tb_defs_bool_
#endif
#include TB_IDA_INCLUDE
#ifndef __cplusplus
#undef bool
#define bool _Bool
#endif
#include "ida_c.h"
#define __hex
#define __dec
#define __udec
#define __sdec
#define __oct
#define __bin
#define __char
#define __bitmask
#define __cppobj
#define __unaligned
#define __offset(...)
#define __strlit(...)
#define __stroff(...)
#define __custom(...)
#define __tabform(...)
#define __enum(...)
#define __off
#define __shifted(...)
#define __spoils(...)
#define __hidden
#define __return_ptr
#define __struct_ptr
#define __array_ptr
#define __attribute_packed
#define JUMPOUT(x) tb_jumpout((unsigned long long)(x))
void tb_jumpout(unsigned long long);
#ifndef __cplusplus
typedef unsigned short wchar_t;
#define nullptr ((void *)0)
#endif
typedef unsigned __int128 _OWORD;
/* names Hex-Rays prints that defs.h lacks: the dword/qword parts of a 16-byte value, and the TEB */
#define DWORD1(x) DWORDn(x, 1)
#define DWORD2(x) DWORDn(x, 2)
#define DWORD3(x) DWORDn(x, 3)
#define SDWORD1(x) (*((int32 *)&(x) + 1))
#define SDWORD2(x) (*((int32 *)&(x) + 2))
#define SDWORD3(x) (*((int32 *)&(x) + 3))
#define QWORD1(x) (*((uint64 *)&(x) + 1))
#define SQWORD1(x) (*((int64 *)&(x) + 1))
typedef struct tb_TEB { char tb_pad[0x58]; void *ThreadLocalStoragePointer; } tb_TEB;
#define NtCurrentTeb() (*(tb_TEB *__attribute__((address_space(256))) *)0x30)
