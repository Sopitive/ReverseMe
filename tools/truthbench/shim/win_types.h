/* truthbench shim: the Windows / UCRT type names IDA's and Ghidra's prototypes use without defining them
 * (they come from their type libraries), with the SDK's definitions (x64). */
#ifndef TB_WIN_TYPES_H
#define TB_WIN_TYPES_H
#include <stddef.h>
#include <stdarg.h>
#ifndef __cplusplus
#include <stdbool.h>
#endif
typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned long DWORD;
typedef long LONG;
typedef unsigned long ULONG;
typedef int BOOL;
typedef char CHAR;
typedef void *PVOID, *LPVOID, *HANDLE, *HMODULE, *HINSTANCE, *HLOCAL;
typedef const void *LPCVOID;
typedef char *LPSTR;
typedef const char *LPCSTR;
typedef unsigned __int64 ULONG_PTR, SIZE_T, DWORD64;
typedef __int64 LONG_PTR, LONGLONG, (*FARPROC)(void);
typedef long HRESULT;
typedef int errno_t;
typedef long clock_t;
typedef __int64 __time64_t, time_t;
typedef struct _iobuf { void *_Placeholder; } FILE;
typedef struct { unsigned __int64 Part[2]; } SETJMP_FLOAT128;
typedef SETJMP_FLOAT128 jmp_buf[16];
struct lconv {
    char *decimal_point, *thousands_sep, *grouping, *int_curr_symbol, *currency_symbol, *mon_decimal_point,
         *mon_thousands_sep, *mon_grouping, *positive_sign, *negative_sign;
    char int_frac_digits, frac_digits, p_cs_precedes, p_sep_by_space, n_cs_precedes, n_sep_by_space,
         p_sign_posn, n_sign_posn;
    unsigned short *_W_decimal_point, *_W_thousands_sep, *_W_int_curr_symbol, *_W_currency_symbol,
         *_W_mon_decimal_point, *_W_mon_thousands_sep, *_W_positive_sign, *_W_negative_sign;
};
#ifndef __cplusplus
typedef struct lconv lconv;
#endif
#define INFINITY __builtin_inff()
#define NAN __builtin_nanf("")
#endif
