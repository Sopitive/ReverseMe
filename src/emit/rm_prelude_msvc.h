/* prelude.h for MSVC — written by `reverseme emit --target msvc` (src/emit/rm_prelude_msvc.h).
 * Compiles as C++ (cl /TP, any x64 MSVC from 19.16 / VS 2017 15.9 on) or as C11 (cl /TC /std:c11,
 * 19.28+); nothing else is needed: no /Zc:preprocessor, no extra headers or declarations.
 * The clang prelude (rm_prelude.h + rm_prelude_sse.h) leans on clang's vector extensions,
 * unsigned __int128, __builtin_* and lax vector conversions; this one maps the same vocabulary
 * onto MSVC intrinsics. Type dispatch is _Generic in C and overloading in C++. Vector arguments
 * of the Intel intrinsics are coerced through __RMV/__RML/__RMD (rm_prelude_msvc_wrap.h, generated
 * by tools/msvc/gen_wrap.py) because MSVC's __m128/__m128i/__m128d are distinct unions. */
#ifndef RM_PRELUDE_H
#define RM_PRELUDE_H
#define __RM_CAPTURE_HOME(offset) ((char *)_AddressOfReturnAddress() + (offset))
#if !defined(__cplusplus) && !(defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L)
#error "compile the emitted tree as C++ (cl /TP) or as C11 (cl /TC /std:c11)"
#endif
#include <intrin.h>
/* the /Oi intrinsic string functions under their own names (EmitWrite kMsvcIntrinsicCrt): memset / memcpy / memcmp come
 * declared here exactly as <string.h> / <vcruntime_string.h> do (none of them comes with <intrin.h>) */
#ifdef __cplusplus
extern "C" {
#endif
void *__cdecl memset(void *, int, size_t);
void *__cdecl memcpy(void *, const void *, size_t);
int __cdecl memcmp(const void *, const void *, size_t);
size_t __cdecl strlen(const char *);
int __cdecl strcmp(const char *, const char *);
char *__cdecl strcpy(char *, const char *);
char *__cdecl strcat(char *, const char *);
#ifdef __cplusplus
}
#endif
#pragma intrinsic(memset, memcpy)
/* These names are emitted for actual calls. /Oi can otherwise inline the
   comparison or string operation and bypass the original import. */
#pragma function(memcmp, strlen, strcmp, strcpy, strcat)
/* SEH (dc's __try wrap of a __C_specific_handler scope): the real keywords; the filter gets the EXCEPTION_POINTERS
   (_exception_info, the intrinsic behind GetExceptionInformation(), valid only inside an __except expression) */
#ifdef __cplusplus
extern "C" void * __cdecl _exception_info(void);
#else
void * __cdecl _exception_info(void);
#endif
#define __RM_TRY __try
#define __RM_EXCEPT(f) __except (f)
#define __RM_EXC_INFO _exception_info()

/* a __vectorcall homogeneous vector aggregate (XMMATRIX): N rows in consecutive xmm registers, in and out (dc: ParamInfo::hva,
   Summary::retHva). clang and MSVC both pass / return it in xmm0.. under __vectorcall */
typedef struct { __m128 r[2]; } __rm_hva2;
typedef struct { __m128 r[3]; } __rm_hva3;
typedef struct { __m128 r[4]; } __rm_hva4;
/* the default NaN x86 computes for 0/0 (a constant 0.0 / 0.0 is C2124 to MSVC) */
static const unsigned long long __rm_qnan_d = 0xFFF8000000000000ull;
static const unsigned int __rm_qnan_f = 0xFFC00000u;
#define RM_NAN_D (*(const double *)&__rm_qnan_d)
#define RM_NAN_F (*(const float *)&__rm_qnan_f)
/* an HVA result built in place: a C compound literal, a braced functional cast in C++ (C4576 otherwise) */
#ifdef __cplusplus
#define RM_HVA_LIT(T) T
#else
#define RM_HVA_LIT(T) (T)
#endif
#include <stdarg.h>   /* va_list / va_start for variadic functions */
#include <malloc.h>   /* _alloca: dc's run-time sized stack blocks */

typedef unsigned char _BYTE;
typedef unsigned short _WORD;
typedef unsigned int _DWORD;
typedef unsigned long long _QWORD;
typedef char _BOOL1;
typedef short _BOOL2;
typedef int _BOOL4;
typedef long long _BOOL8;
#ifndef __cplusplus
typedef _Bool bool;
#define true 1
#define false 0
#endif
#ifndef NULL
#define NULL 0
#endif
/* 16-byte copies: a plain struct (MSVC copies it with movups, like the stock code); a store of
 * anything else goes through __RM_OW (emit wraps the right-hand side) */
typedef struct _OWORD { unsigned long long lo, hi; } _OWORD;
typedef _OWORD _UOWORD;   /* dc's unaligned 16-byte access (the struct is 8-byte aligned already) */
typedef unsigned char _UNKNOWN;
#define RM_INL static __forceinline

/* A low part written into a value whose upper bytes nothing set (dc: `(undef & ~0xFF) | x`): the source wrote the low
   byte / word of a variable it never initialised -- a small struct or union built in memory, then read whole. MSVC
   keeps that shape (byte store, dword load) only when the C has it too. __rm_m<low bits>_<width>. */
RM_INL unsigned int __rm_m8_32(unsigned char x) { unsigned int v; *(unsigned char *)&v = x; return v; }
RM_INL unsigned int __rm_m16_32(unsigned short x) { unsigned int v; *(unsigned short *)&v = x; return v; }
RM_INL unsigned short __rm_m8_16(unsigned char x) { unsigned short v; *(unsigned char *)&v = x; return v; }
RM_INL unsigned long long __rm_m8_64(unsigned char x) { unsigned long long v; *(unsigned char *)&v = x; return v; }
RM_INL unsigned long long __rm_m16_64(unsigned short x) { unsigned long long v; *(unsigned short *)&v = x; return v; }
RM_INL unsigned long long __rm_m32_64(unsigned int x) { unsigned long long v; *(unsigned int *)&v = x; return v; }
/* a function the original has no stack cookie in, whose C holds a buffer local: under /GS the compiler
 * would add one. Define RM_NOGS empty (cl /DRM_NOGS=) to build without this. */
/* a function the original has a cookie in whose C holds no buffer: strict_gs_check protects any address-taken local.
 * Define RM_GS_STRICT_ON / _OFF empty (cl /DRM_GS_STRICT_ON= /DRM_GS_STRICT_OFF=) to build without it. */
#ifndef RM_GS_STRICT_ON
#define RM_GS_STRICT_ON __pragma(strict_gs_check(push, on))
#define RM_GS_STRICT_OFF __pragma(strict_gs_check(pop))
#endif
#ifndef RM_NOGS
#define RM_NOGS __declspec(safebuffers)
#endif
/* Machine facts the C text cannot say (manifest.jsonl "probe", "eha", "gs"): each function that has one is preceded by a
 * comment line `RM:probe N` / `RM:eha` / `RM:gs <cookie> <check>` and by one of these macro lines. They expand to nothing.
 * A build switches one on by defining it with __pragma, e.g.
 *   cl /D"RM_PROBE(n)=__pragma(check_stack(on))" ...       (a stack probe; /Gs0 in the per-file flags does the same)
 *   cl /D"RM_GS(cookie,check)=__pragma(strict_gs_check(on))" ...
 * RM_EHA and RM_PROBE_FILE-style per-file flags are in the Makefile (FILE_FLAGS). */
#ifndef RM_PROBE
#define RM_PROBE(n)
#endif
#ifndef RM_EHA
#define RM_EHA
#endif
#ifndef RM_GS
#define RM_GS(cookie, check)
#endif
/* dc's over-aligned frame objects (`__attribute__((aligned(16)))` in the clang tree), placed before the declaration */
#define __RM_ALIGN_16 __declspec(align(16))
#define __RM_ALIGN_32 __declspec(align(32))
#define __RM_ALIGN_64 __declspec(align(64))
#define __RM_ALIGN_128 __declspec(align(128))
/* a variable shift count (dc adds the x86 mask C needs, rm_prelude.h): MSVC x64 relies on `shl r, cl` masking it,
 * and an explicit `& 63` would stay an `and` the original never had */
#define __RM_SHC64(n) (n)
#define __RM_SHC32(n) (n)
/* dc prints C++ try blocks; compiled as C (nothing throws there) the body simply runs */
#ifndef __cplusplus
#define try if (1)
#define catch(...) else if (0)
#define __rm_exception() 0
#define __rm_exception_value() 0
#else
#define __rm_exception() ((__int64)&__rm_exc)   /* the object `catch (T &__rm_exc)` caught */
#define __rm_exception_value() ((__int64)__rm_exc)   /* ... `catch (T *__rm_exc)`: a thrown pointer or number */
#endif
/* a frame object the C++ EH tables destroy (dc/EhObjects.cpp): in C++ its type has the destructor, so MSVC regenerates the
 * original's EH state (unwind-help slot, cleanup funclet, frame) -- and the explicit destructor call is left out. The array form
 * keeps 8-byte storage (no /GS buffer), indexes as bytes / elements and decays to any pointer like the array it stands for. */
#ifdef __cplusplus
#define __RM_EH_END(x) ((void)0)
#define __RM_EH_TAG(n) __rm_eh_##n
/* the destructor as a one-argument call: dc may give it more parameters (registers it reads that the EH funclet never sets;
 * sapien.exe sub_1406C38A0 takes 4), which a prototype checks in C++ -- the call through `void (*)(void *)` is the same call */
#define __RM_DTOR_CALL(D, p) ((void (*)(void *))(D))((void *)(p))
#define __RM_EH_DTOR(n, D) ~__rm_eh_##n() { __RM_DTOR_CALL(D, this); }
/* (a local class may not declare member templates: the array behaviour comes from a namespace-scope base, empty, at offset 0) */
template <class T> struct __rm_eh_arr {
    T& operator[](__int64 i) { return ((T*)this)[i]; }
    template <class P> operator P*() { return (P*)this; }
    operator unsigned __int64() { return (unsigned __int64)this; }
};
#define __RM_EH_ARR(T, n, cnt, D) struct __rm_eh_##n : __rm_eh_arr<T> { unsigned __int64 __q[((cnt) * sizeof(T) + 7) / 8]; \
    ~__rm_eh_##n() { __RM_DTOR_CALL(D, this); } } n
/* ... whose destructor the original INLINED (/Ob1): the destructor's own statement over `this`, inlined again */
#define __RM_EH_DTORB(n, body) ~__rm_eh_##n() { body; }
#define __RM_EH_ARRB(T, n, cnt, body) struct __rm_eh_##n : __rm_eh_arr<T> { unsigned __int64 __q[((cnt) * sizeof(T) + 7) / 8]; \
    ~__rm_eh_##n() { body; } } n
#else
#define __RM_EH_DTORB(n, body)
#define __RM_EH_ARRB(T, n, cnt, body) T n[cnt]
#define __RM_EH_END(x) x
#define __RM_EH_TAG(n) __rm_eh_##n
#define __RM_EH_DTOR(n, D)
#define __RM_EH_ARR(T, n, cnt, D) T n[cnt]
#endif
/* an unprototyped external (import, undeclared helper): `T f(__RM_ANY)` is `T f()` in C and
 * `T f(...)` in C++, where `()` would mean "no parameters" */
#ifdef __cplusplus
#define _Static_assert static_assert   /* types.h checks user struct layouts the C11 way */
#define __RM_ANY ...
#define __RM_EXTERN_C extern "C"
#define __RM_BEGIN_C extern "C" {
#define __RM_END_C }
#else
#define __RM_ANY
#define __RM_EXTERN_C
#define __RM_BEGIN_C
#define __RM_END_C
#endif

/* a pointer stored to a field whose type emit cannot see (types.h): C converts it implicitly, C++ through this */
#ifdef __cplusplus
struct __rm_vp { void* p; template <class T> operator T*() const { return (T*)p; } operator unsigned long long() const { return (unsigned long long)p; } };
#define __RM_PTR(x) (__rm_vp{ (void*)(x) })
#else
#define __RM_PTR(x) (x)
#endif

/* ---- anything -> one vector type (the clang prelude's lax conversions) ---------------- */
RM_INL __m128 __rmv_ps(__m128 x) { return x; }
RM_INL __m128 __rmv_pi(__m128i x) { return _mm_castsi128_ps(x); }
RM_INL __m128 __rmv_pd(__m128d x) { return _mm_castpd_ps(x); }
RM_INL __m128 __rmv_f(float x) { return _mm_set_ss(x); }
RM_INL __m128 __rmv_d(double x) { return _mm_castpd_ps(_mm_set_sd(x)); }
RM_INL __m128 __rmv_i(unsigned long long x) { return _mm_castsi128_ps(_mm_cvtsi64_si128((long long)x)); }
RM_INL __m128 __rmv_o(_OWORD x) { return _mm_loadu_ps((const float*)&x); }
RM_INL __m128i __rmi_ps(__m128 x) { return _mm_castps_si128(x); }
RM_INL __m128i __rmi_pi(__m128i x) { return x; }
RM_INL __m128i __rmi_pd(__m128d x) { return _mm_castpd_si128(x); }
RM_INL __m128i __rmi_f(float x) { return _mm_castps_si128(_mm_set_ss(x)); }
RM_INL __m128i __rmi_d(double x) { return _mm_castpd_si128(_mm_set_sd(x)); }
RM_INL __m128i __rmi_i(unsigned long long x) { return _mm_cvtsi64_si128((long long)x); }
RM_INL __m128i __rmi_o(_OWORD x) { return _mm_loadu_si128((const __m128i*)&x); }
RM_INL __m128d __rmd_ps(__m128 x) { return _mm_castps_pd(x); }
RM_INL __m128d __rmd_pi(__m128i x) { return _mm_castsi128_pd(x); }
RM_INL __m128d __rmd_pd(__m128d x) { return x; }
RM_INL __m128d __rmd_f(float x) { return _mm_castps_pd(_mm_set_ss(x)); }
RM_INL __m128d __rmd_d(double x) { return _mm_set_sd(x); }
RM_INL __m128d __rmd_i(unsigned long long x) { return _mm_castsi128_pd(_mm_cvtsi64_si128((long long)x)); }
RM_INL __m128d __rmd_o(_OWORD x) { return _mm_loadu_pd((const double*)&x); }
#ifdef __cplusplus
/* C++: one overload per source type, a template for every integer or pointer type */
RM_INL __m128 __rmv(_OWORD x) { return __rmv_o(x); }
RM_INL __m128 __rmv(__m128 x) { return x; }
RM_INL __m128 __rmv(__m128i x) { return __rmv_pi(x); }
RM_INL __m128 __rmv(__m128d x) { return __rmv_pd(x); }
RM_INL __m128 __rmv(float x) { return __rmv_f(x); }
RM_INL __m128 __rmv(double x) { return __rmv_d(x); }
template <class T> RM_INL __m128 __rmv(T x) { return __rmv_i((unsigned long long)x); }
RM_INL __m128i __rmi(_OWORD x) { return __rmi_o(x); }
RM_INL __m128i __rmi(__m128 x) { return __rmi_ps(x); }
RM_INL __m128i __rmi(__m128i x) { return x; }
RM_INL __m128i __rmi(__m128d x) { return __rmi_pd(x); }
RM_INL __m128i __rmi(float x) { return __rmi_f(x); }
RM_INL __m128i __rmi(double x) { return __rmi_d(x); }
template <class T> RM_INL __m128i __rmi(T x) { return __rmi_i((unsigned long long)x); }
RM_INL __m128d __rmd(_OWORD x) { return __rmd_o(x); }
RM_INL __m128d __rmd(__m128 x) { return __rmd_ps(x); }
RM_INL __m128d __rmd(__m128i x) { return __rmd_pi(x); }
RM_INL __m128d __rmd(__m128d x) { return x; }
RM_INL __m128d __rmd(float x) { return __rmd_f(x); }
RM_INL __m128d __rmd(double x) { return __rmd_d(x); }
template <class T> RM_INL __m128d __rmd(T x) { return __rmd_i((unsigned long long)x); }
#define __RMV(x) __rmv(x)
#define __RML(x) __rmi(x)
#define __RMD(x) __rmd(x)
#else
#define __RMV(x) _Generic((x), _OWORD: __rmv_o, __m128: __rmv_ps, __m128i: __rmv_pi, __m128d: __rmv_pd, float: __rmv_f, double: __rmv_d, default: __rmv_i)(x)
#define __RML(x) _Generic((x), _OWORD: __rmi_o, __m128: __rmi_ps, __m128i: __rmi_pi, __m128d: __rmi_pd, float: __rmi_f, double: __rmi_d, default: __rmi_i)(x)
#define __RMD(x) _Generic((x), _OWORD: __rmd_o, __m128: __rmd_ps, __m128i: __rmd_pi, __m128d: __rmd_pd, float: __rmd_f, double: __rmd_d, default: __rmd_i)(x)
#endif
#define __RMI(x) __RML(x)
#define __RM_PS(x) __RMV(x)
#define __RM_PD(x) __RMD(x)

/* ---- bit reinterpretation (Hex-Rays COERCE_*) ----------------------------------------- */
RM_INL float __rm_cf_i(unsigned int x) { return _mm_cvtss_f32(_mm_castsi128_ps(_mm_cvtsi32_si128((int)x))); }
RM_INL float __rm_cf_f(float x) { return x; }
RM_INL unsigned int __rm_cu_f(float x) { return (unsigned int)_mm_cvtsi128_si32(_mm_castps_si128(_mm_set_ss(x))); }
RM_INL unsigned int __rm_cu_i(unsigned int x) { return x; }
RM_INL double __rm_cd_i(unsigned long long x) { return _mm_cvtsd_f64(_mm_castsi128_pd(_mm_cvtsi64_si128((long long)x))); }
RM_INL double __rm_cd_d(double x) { return x; }
RM_INL unsigned long long __rm_cq_d(double x) { return (unsigned long long)_mm_cvtsi128_si64(_mm_castpd_si128(_mm_set_sd(x))); }
RM_INL unsigned long long __rm_cq_i(unsigned long long x) { return x; }
RM_INL float __rm_cf_v(__m128 x) { return _mm_cvtss_f32(x); }
RM_INL float __rm_cf_vi(__m128i x) { return _mm_cvtss_f32(_mm_castsi128_ps(x)); }
RM_INL float __rm_cf_vd(__m128d x) { return _mm_cvtss_f32(_mm_castpd_ps(x)); }
RM_INL unsigned int __rm_cu_v(__m128 x) { return (unsigned int)_mm_cvtsi128_si32(_mm_castps_si128(x)); }
RM_INL unsigned int __rm_cu_vi(__m128i x) { return (unsigned int)_mm_cvtsi128_si32(x); }
RM_INL unsigned int __rm_cu_vd(__m128d x) { return (unsigned int)_mm_cvtsi128_si32(_mm_castpd_si128(x)); }
RM_INL double __rm_cd_v(__m128 x) { return _mm_cvtsd_f64(_mm_castps_pd(x)); }
RM_INL double __rm_cd_vi(__m128i x) { return _mm_cvtsd_f64(_mm_castsi128_pd(x)); }
RM_INL double __rm_cd_vd(__m128d x) { return _mm_cvtsd_f64(x); }
RM_INL unsigned long long __rm_cq_v(__m128 x) { return (unsigned long long)_mm_cvtsi128_si64(_mm_castps_si128(x)); }
RM_INL unsigned long long __rm_cq_vi(__m128i x) { return (unsigned long long)_mm_cvtsi128_si64(x); }
RM_INL unsigned long long __rm_cq_vd(__m128d x) { return (unsigned long long)_mm_cvtsi128_si64(_mm_castpd_si128(x)); }
RM_INL float __rm_tf_f(double x) { return (float)x; }
RM_INL _OWORD __rm_to_o_v(__m128 x) { _OWORD r; _mm_storeu_ps((float*)&r, x); return r; }
RM_INL _OWORD __rm_to_o_vi(__m128i x) { _OWORD r; _mm_storeu_si128((__m128i*)&r, x); return r; }
RM_INL _OWORD __rm_to_o_vd(__m128d x) { _OWORD r; _mm_storeu_pd((double*)&r, x); return r; }
RM_INL _OWORD __rm_to_o_i(unsigned long long x) { _OWORD r; r.lo = x; r.hi = 0; return r; }
RM_INL _OWORD __rm_to_o_o(_OWORD x) { return x; }
RM_INL _OWORD __rm_ow_f(double x) { return __rm_to_o_i((unsigned long long)x); }
RM_INL __m128 __rm_ss_f(double x) { return _mm_set_ss((float)x); }
/* an _OWORD store of 0, and of any other value: what clang's unsigned __int128 did (numeric
 * conversion, zero-extended); vectors and _OWORDs keep their bits */
RM_INL _OWORD __rm_o0(void) { _OWORD r; r.lo = 0; r.hi = 0; return r; }
#define __RM_O0 __rm_o0()
/* UCOMIS sets PF on unordered operands, including under /fp:fast. */
RM_INL int __rm_unord_f(float a, float b) { return _mm_movemask_ps(_mm_cmpunord_ss(_mm_set_ss(a), _mm_set_ss(b))) & 1; }
RM_INL int __rm_unord_d(double a, double b) { return _mm_movemask_pd(_mm_cmpunord_sd(_mm_set_sd(a), _mm_set_sd(b))) & 1; }
#ifdef __cplusplus
/* C++ overload sets: F(float)/D(double)/V(__m128)/VI(__m128i)/VD(__m128d)/O(_OWORD), T = the rest */
#define __RM_OVL(name, R, F, D, V, VI, VD, T, TC) \
    RM_INL R name(float x) { return F(x); } RM_INL R name(double x) { return D(x); } \
    RM_INL R name(__m128 x) { return V(x); } RM_INL R name(__m128i x) { return VI(x); } \
    RM_INL R name(__m128d x) { return VD(x); } \
    template <class X> RM_INL R name(X x) { return T((TC)(unsigned long long)x); }
__RM_OVL(__rm_cf, float, __rm_cf_f, __rm_cf_f, __rm_cf_v, __rm_cf_vi, __rm_cf_vd, __rm_cf_i, unsigned int)
__RM_OVL(__rm_cu, unsigned int, __rm_cu_f, __rm_cu_f, __rm_cu_v, __rm_cu_vi, __rm_cu_vd, __rm_cu_i, unsigned int)
__RM_OVL(__rm_cd, double, __rm_cd_d, __rm_cd_d, __rm_cd_v, __rm_cd_vi, __rm_cd_vd, __rm_cd_i, unsigned long long)
__RM_OVL(__rm_cq, unsigned long long, __rm_cq_d, __rm_cq_d, __rm_cq_v, __rm_cq_vi, __rm_cq_vd, __rm_cq_i, unsigned long long)
__RM_OVL(__rm_tf, float, __rm_tf_f, __rm_tf_f, __rm_cf_v, __rm_cf_vi, __rm_cf_vd, __rm_tf_f, long long)
__RM_OVL(__rm_td, double, __rm_cd_d, __rm_cd_d, __rm_cd_v, __rm_cd_vi, __rm_cd_vd, __rm_cd_d, long long)
__RM_OVL(__rm_tq, unsigned long long, __rm_cq_i, __rm_cq_i, __rm_cq_v, __rm_cq_vi, __rm_cq_vd, __rm_cq_i, unsigned long long)
__RM_OVL(__rm_too, _OWORD, __rm_to_o_i, __rm_to_o_i, __rm_to_o_v, __rm_to_o_vi, __rm_to_o_vd, __rm_to_o_i, unsigned long long)
__RM_OVL(__rm_ow, _OWORD, __rm_ow_f, __rm_ow_f, __rm_to_o_v, __rm_to_o_vi, __rm_to_o_vd, __rm_to_o_i, unsigned long long)
__RM_OVL(__rm_ss, __m128, __rm_ss_f, __rm_ss_f, __rmv_ps, __rmv_pi, __rmv_pd, __rm_ss_f, long long)
RM_INL _OWORD __rm_too(_OWORD x) { return x; }
RM_INL _OWORD __rm_ow(_OWORD x) { return x; }
RM_INL __m128 __rm_ss(_OWORD x) { return __rmv_o(x); }
#undef __RM_OVL
#define COERCE_FLOAT(x) __rm_cf(x)
#define COERCE_UNSIGNED_INT(x) __rm_cu(x)
#define COERCE_DOUBLE(x) __rm_cd(x)
#define COERCE_UNSIGNED_INT64(x) __rm_cq(x)
#define __RM_TO_F(x) __rm_tf(x)
#define __RM_TO_D(x) __rm_td(x)
#define __RM_TO_Q(x) __rm_tq(x)
#define __RM_TO_O(x) __rm_too(x)
#define __RM_OW(x) __rm_ow(x)
#define __RM_SS(x) __rm_ss(x)
RM_INL int __isunordered(float a, float b) { return __rm_unord_f(a, b); }
template <class A, class B> RM_INL int __isunordered(A a, B b) { return __rm_unord_d((double)a, (double)b); }
#else
#define COERCE_FLOAT(x) _Generic((x), float: __rm_cf_f, double: __rm_cf_f, __m128: __rm_cf_v, __m128i: __rm_cf_vi, __m128d: __rm_cf_vd, default: __rm_cf_i)(x)
#define COERCE_UNSIGNED_INT(x) _Generic((x), float: __rm_cu_f, double: __rm_cu_f, __m128: __rm_cu_v, __m128i: __rm_cu_vi, __m128d: __rm_cu_vd, default: __rm_cu_i)(x)
#define COERCE_DOUBLE(x) _Generic((x), double: __rm_cd_d, float: __rm_cd_d, __m128: __rm_cd_v, __m128i: __rm_cd_vi, __m128d: __rm_cd_vd, default: __rm_cd_i)(x)
#define COERCE_UNSIGNED_INT64(x) _Generic((x), double: __rm_cq_d, float: __rm_cq_d, __m128: __rm_cq_v, __m128i: __rm_cq_vi, __m128d: __rm_cq_vd, default: __rm_cq_i)(x)
#define __RM_TO_F(x) _Generic((x), __m128: __rm_cf_v, __m128i: __rm_cf_vi, __m128d: __rm_cf_vd, default: __rm_tf_f)(x)
#define __RM_TO_D(x) _Generic((x), __m128: __rm_cd_v, __m128i: __rm_cd_vi, __m128d: __rm_cd_vd, default: __rm_cd_d)(x)
#define __RM_TO_Q(x) _Generic((x), __m128: __rm_cq_v, __m128i: __rm_cq_vi, __m128d: __rm_cq_vd, default: __rm_cq_i)(x)
#define __RM_TO_O(x) _Generic((x), _OWORD: __rm_to_o_o, __m128: __rm_to_o_v, __m128i: __rm_to_o_vi, __m128d: __rm_to_o_vd, default: __rm_to_o_i)(x)
#define __RM_OW(x) _Generic((x), _OWORD: __rm_to_o_o, float: __rm_ow_f, double: __rm_ow_f, __m128: __rm_to_o_v, __m128i: __rm_to_o_vi, __m128d: __rm_to_o_vd, default: __rm_to_o_i)(x)
#define __RM_SS(x) _Generic((x), _OWORD: __rmv_o, __m128: __rmv_ps, __m128i: __rmv_pi, __m128d: __rmv_pd, default: __rm_ss_f)(x)
#define __isunordered(a, b) _Generic((a) + (b), float: __rm_unord_f, default: __rm_unord_d)((a), (b))
#endif

/* Scalar equality and ordered inequality must also handle NaNs under /fp:fast. */
RM_INL int __rm_greater_f(float a, float b) { return _mm_movemask_ps(_mm_cmplt_ss(_mm_set_ss(b), _mm_set_ss(a))) & 1; }
RM_INL int __rm_greater_d(double a, double b) { return _mm_movemask_pd(_mm_cmplt_sd(_mm_set_sd(b), _mm_set_sd(a))) & 1; }
RM_INL int __rm_greaterequal_f(float a, float b) { return _mm_movemask_ps(_mm_cmple_ss(_mm_set_ss(b), _mm_set_ss(a))) & 1; }
RM_INL int __rm_greaterequal_d(double a, double b) { return _mm_movemask_pd(_mm_cmple_sd(_mm_set_sd(b), _mm_set_sd(a))) & 1; }
RM_INL int __rm_equal_f(float a, float b) { return _mm_movemask_ps(_mm_cmpeq_ss(_mm_set_ss(a), _mm_set_ss(b))) & 1; }
RM_INL int __rm_equal_d(double a, double b) { return _mm_movemask_pd(_mm_cmpeq_sd(_mm_set_sd(a), _mm_set_sd(b))) & 1; }
RM_INL int __rm_lessgreater_f(float a, float b) {
    __m128 x = _mm_set_ss(a), y = _mm_set_ss(b);
    return _mm_movemask_ps(_mm_and_ps(_mm_cmpord_ss(x, y), _mm_cmpneq_ss(x, y))) & 1;
}
RM_INL int __rm_lessgreater_d(double a, double b) {
    __m128d x = _mm_set_sd(a), y = _mm_set_sd(b);
    return _mm_movemask_pd(_mm_and_pd(_mm_cmpord_sd(x, y), _mm_cmpneq_sd(x, y))) & 1;
}

/* ---- integer helpers ------------------------------------------------------------------ */
#define __ROL1__(x, n) _rotl8((unsigned char)(x), (unsigned char)(n))
#define __ROL2__(x, n) _rotl16((unsigned short)(x), (unsigned char)(n))
#define __ROL4__(x, n) _rotl((unsigned int)(x), (int)(n))
#define __ROL8__(x, n) _rotl64((unsigned long long)(x), (int)(n))
#define __ROR1__(x, n) _rotr8((unsigned char)(x), (unsigned char)(n))
#define __ROR2__(x, n) _rotr16((unsigned short)(x), (unsigned char)(n))
#define __ROR4__(x, n) _rotr((unsigned int)(x), (int)(n))
#define __ROR8__(x, n) _rotr64((unsigned long long)(x), (int)(n))
#define __PAIR64__(hi, lo) (((unsigned long long)(unsigned int)(hi) << 32) | (unsigned int)(lo))
#define __mulh(a, b) (__mulh)((long long)(a), (long long)(b))
#define __umulh(a, b) (__umulh)((unsigned long long)(a), (unsigned long long)(b))
RM_INL int __rm_mul_ovf(unsigned long long a, unsigned long long b) { unsigned long long h; _umul128(a, b, &h); return h != 0; }
#define is_mul_ok(a, b) (!__rm_mul_ovf((unsigned long long)(a), (unsigned long long)(b)))
#define __OFMUL__(a, b) __rm_mul_ovf((unsigned long long)(a), (unsigned long long)(b))
RM_INL unsigned int __rm_bsf(unsigned long long x) { unsigned long i; _BitScanForward64(&i, x); return i; }
RM_INL unsigned int __rm_bsr(unsigned long long x) { unsigned long i; _BitScanReverse64(&i, x); return i; }
#define _tzcnt_u16(x) _tzcnt_u32(0x10000U | (unsigned short)(x))
#define __bsf(x) __rm_bsf((unsigned long long)(x))
#define __bsr(x) __rm_bsr((unsigned long long)(x))
#define _byteswap_ulong(x) (_byteswap_ulong)((unsigned long)(x))
#define _byteswap_uint64(x) (_byteswap_uint64)((unsigned long long)(x))
#define _byteswap_ushort(x) (_byteswap_ushort)((unsigned short)(x))

/* ---- Hex-Rays defs.h byte views and dc-only helpers ----------------------------------- */
#define LOBYTE(x) (*((_BYTE *)&(x)))
#define LOWORD(x) (*((_WORD *)&(x)))
#define LODWORD(x) (*((_DWORD *)&(x)))
#define HIBYTE(x) (*((_BYTE *)&(x) + sizeof(x) - 1))
#define HIWORD(x) (*((_WORD *)&(x) + sizeof(x) / 2 - 1))
#define HIDWORD(x) (*((_DWORD *)&(x) + 1))
#define BYTE1(x) (*((_BYTE *)&(x) + 1))
#define BYTE2(x) (*((_BYTE *)&(x) + 2))
#define BYTE3(x) (*((_BYTE *)&(x) + 3))
#define __shld(a, b, n) __shiftleft128((unsigned long long)(b), (unsigned long long)(a), (unsigned char)(n))
#define __shrd(a, b, n) __shiftright128((unsigned long long)(a), (unsigned long long)(b), (unsigned char)(n))

/* ---- machine intrinsics --------------------------------------------------------------- */
#define __readgsqword(o) (__readgsqword)((unsigned long)(o))
#define __readgsdword(o) (__readgsdword)((unsigned long)(o))
#define __fastfail(c) (__fastfail)((unsigned int)(c))
#define _xgetbv_lo(c) ((unsigned int)_xgetbv((unsigned int)(c)))
#define _xgetbv_hi(c) ((unsigned int)(_xgetbv((unsigned int)(c)) >> 32))
/* safebuffers: the int[4] would get a /GS cookie of its own -- the original inlined cpuid with none, and an /MD image links no
   CRT cookie object for it (prog_1: undefined __security_cookie / __GSHandlerCheck from this helper alone) */
RM_INL __declspec(safebuffers) int __rm_cpuid(int leaf, int sub, int reg) { int r[4]; __cpuidex(r, leaf, sub); return r[reg]; }
#define __cpuid_eax(leaf, sub) ((unsigned int)__rm_cpuid((int)(leaf), (int)(sub), 0))
#define __cpuid_ebx(leaf, sub) ((unsigned int)__rm_cpuid((int)(leaf), (int)(sub), 1))
#define __cpuid_ecx(leaf, sub) ((unsigned int)__rm_cpuid((int)(leaf), (int)(sub), 2))
#define __cpuid_edx(leaf, sub) ((unsigned int)__rm_cpuid((int)(leaf), (int)(sub), 3))
#define __cookie(x) ((unsigned long long)(x))
#define __indirect_jump(t) ((void (*)(void))(unsigned long long)(t))()
/* an xmm register written by an instruction dc prints as __asm (left out under MSVC anyway) */
#define __asm_out_xmm() _mm_setzero_ps()
/* setjmp: MSVC's _setjmp intrinsic passes the establisher frame itself (`mov rdx, rsp` -- the original's exact code);
 * dc's `frame` is the ORIGINAL rsp. link.rsp maps _setjmp onto the __intrinsic_setjmp import. (A constant 0 here never
 * filled the jmp_buf: the matching longjmp jumped through garbage.) */
#define __intrinsic_setjmp(buf, frame) _setjmp((_JBTYPE*)(unsigned __int64)(buf))
#define __flags(a, b) ((unsigned long long)(a) + (unsigned long long)(b) < (unsigned long long)(a))
#define __cc2(f) ((unsigned char)(f))
#define __stosb(d, v, n) (__stosb)((unsigned char*)(unsigned long long)(d), (unsigned char)(v), (size_t)(n))
#define __stosw(d, v, n) (__stosw)((unsigned short*)(unsigned long long)(d), (unsigned short)(v), (size_t)(n))
#define __stosd(d, v, n) (__stosd)((unsigned long*)(unsigned long long)(d), (unsigned long)(v), (size_t)(n))
#define __stosq(d, v, n) (__stosq)((unsigned long long*)(unsigned long long)(d), (unsigned long long)(v), (size_t)(n))
/* AVX loads and stores of the lanes a mask selects, on the 16-byte halves dc splits a ymm register into */
#define __rm_maskload_ps(p, m) _mm_maskload_ps((const float *)(p), __RML(m))
#define __rm_maskload_pd(p, m) _mm_castpd_ps(_mm_maskload_pd((const double *)(p), __RML(m)))
#define __rm_maskload_epi32(p, m) _mm_maskload_ps((const float *)(p), __RML(m))
#define __rm_maskload_epi64(p, m) _mm_castpd_ps(_mm_maskload_pd((const double *)(p), __RML(m)))
#define __rm_maskstore_ps(p, m, v) _mm_maskstore_ps((float *)(p), __RML(m), __RMV(v))
#define __rm_maskstore_pd(p, m, v) _mm_maskstore_pd((double *)(p), __RML(m), __RMD(v))
#define __rm_maskstore_epi32(p, m, v) _mm_maskstore_ps((float *)(p), __RML(m), __RMV(v))
#define __rm_maskstore_epi64(p, m, v) _mm_maskstore_pd((double *)(p), __RML(m), __RMD(v))
#define __movsb(d, s, n) (__movsb)((unsigned char*)(unsigned long long)(d), (const unsigned char*)(unsigned long long)(s), (size_t)(n))
#define __movsw(d, s, n) (__movsw)((unsigned short*)(unsigned long long)(d), (const unsigned short*)(unsigned long long)(s), (size_t)(n))
#define __movsd(d, s, n) (__movsd)((unsigned long*)(unsigned long long)(d), (const unsigned long*)(unsigned long long)(s), (size_t)(n))
#define __movsq(d, s, n) (__movsq)((unsigned long long*)(unsigned long long)(d), (const unsigned long long*)(unsigned long long)(s), (size_t)(n))

/* ---- Interlocked (dc passes addresses as integers) ------------------------------------ */
#define __RMP(T, p) ((T volatile*)(unsigned long long)(p))
#define _InterlockedOr(p, v) (_InterlockedOr)(__RMP(long, p), (long)(v))
#define _InterlockedOr16(p, v) (_InterlockedOr16)(__RMP(short, p), (short)(v))
#define _InterlockedAnd(p, v) (_InterlockedAnd)(__RMP(long, p), (long)(v))
#define _InterlockedAnd16(p, v) (_InterlockedAnd16)(__RMP(short, p), (short)(v))
#define _InterlockedXor(p, v) (_InterlockedXor)(__RMP(long, p), (long)(v))
#define _InterlockedXor16(p, v) (_InterlockedXor16)(__RMP(short, p), (short)(v))
#define _InterlockedXor64(p, v) (_InterlockedXor64)(__RMP(long long, p), (long long)(v))
#define _InterlockedOr64(p, v) (_InterlockedOr64)(__RMP(long long, p), (long long)(v))
#define _InterlockedAnd64(p, v) (_InterlockedAnd64)(__RMP(long long, p), (long long)(v))
#define _InterlockedExchange8(p, v) (_InterlockedExchange8)(__RMP(char, p), (char)(v))
#define _InterlockedExchange16(p, v) (_InterlockedExchange16)(__RMP(short, p), (short)(v))
#define _InterlockedExchange(p, v) (_InterlockedExchange)(__RMP(long, p), (long)(v))
#define _InterlockedExchange64(p, v) (_InterlockedExchange64)(__RMP(long long, p), (long long)(v))
#define _InterlockedExchangeAdd(p, v) (_InterlockedExchangeAdd)(__RMP(long, p), (long)(v))
#define _InterlockedExchangeAdd64(p, v) (_InterlockedExchangeAdd64)(__RMP(long long, p), (long long)(v))
#define _InterlockedIncrement(p) (_InterlockedIncrement)(__RMP(long, p))
#define _InterlockedIncrement16(p) (_InterlockedIncrement16)(__RMP(short, p))
#define _InterlockedIncrement64(p) (_InterlockedIncrement64)(__RMP(long long, p))
#define _InterlockedDecrement(p) (_InterlockedDecrement)(__RMP(long, p))
#define _InterlockedDecrement16(p) (_InterlockedDecrement16)(__RMP(short, p))
#define _InterlockedDecrement64(p) (_InterlockedDecrement64)(__RMP(long long, p))
#define _InterlockedCompareExchange(p, x, c) (_InterlockedCompareExchange)(__RMP(long, p), (long)(x), (long)(c))
#define _InterlockedCompareExchange64(p, x, c) (_InterlockedCompareExchange64)(__RMP(long long, p), (long long)(x), (long long)(c))

/* ---- scalar math from SSE idioms ---- */
RM_INL float __rm_fabsf(float x) { return _mm_cvtss_f32(_mm_and_ps(_mm_set_ss(x), _mm_castsi128_ps(_mm_set1_epi32(0x7FFFFFFF)))); }
RM_INL double __rm_fabs(double x) { return _mm_cvtsd_f64(_mm_and_pd(_mm_set_sd(x), _mm_castsi128_pd(_mm_set1_epi64x(0x7FFFFFFFFFFFFFFFLL)))); }
/* Test the mask made by x86 SHL r16,CL (counts 16..31 shift the one out). */
RM_INL int __rm_test_shl16(unsigned short word, unsigned count) {
    return !(count & 16u) && ((word >> (count & 15u)) & 1u);
}
RM_INL float __rm_sqrtf(float x) { return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(x))); }
RM_INL double __rm_sqrt(double x) { __m128d v = _mm_set_sd(x); return _mm_cvtsd_f64(_mm_sqrt_sd(v, v)); }
#define __RM_ABSF(x) __rm_fabsf(__RM_TO_F(x))
#define __RM_ABSD(x) __rm_fabs(__RM_TO_D(x))
#define __RM_SQRTSS(x) __rm_sqrtf(__RM_TO_F(x))
#define __RM_SQRTSD(x) __rm_sqrt(__RM_TO_D(x))
/* libm imports with their real float/double signatures (K&R declarations would promote floats) */
__RM_BEGIN_C
float sqrtf(float); double sqrt(double);
float fabsf(float); double fabs(double);
float fminf(float, float); float fmaxf(float, float);
double fmin(double, double); double fmax(double, double);
#pragma function(sqrtf, sqrt, fabsf, fabs)
float sinf(float); float cosf(float); float tanf(float); float asinf(float); float acosf(float); float atanf(float);
float atan2f(float, float); float powf(float, float); float logf(float); float log10f(float); float expf(float);
float fmodf(float, float); float floorf(float); float ceilf(float); float roundf(float);
double sin(double); double cos(double); double tan(double); double asin(double); double acos(double); double atan(double);
double atan2(double, double); double pow(double, double); double log(double); double log10(double); double exp(double);
double fmod(double, double); double floor(double); double ceil(double); double ldexp(double, int);
__RM_END_C
#define __undefined 0

/* ---- dc's instruction-named SSE/AVX pseudo-intrinsics (no Intel name) ----------------- *
 * The 4-operand AVX forms are (old_dst, src1, src2, imm); old_dst is ignored. 256-bit ops act
 * on the low 128 bits only (dc models xmm registers, not ymm). emit renames the variadic ones
 * by argument count (`_mm_shufps(a, b, i)` -> `__rm_shufps3(a, b, i)`), so no /Zc:preprocessor. */
#define _mm_broadcastss(a) __rm_bcss(__RMV(a))
RM_INL __m128 __rm_bcss(__m128 a) { return _mm_shuffle_ps(a, a, 0); }
#define _mm_movlps(a) _mm_castsi128_ps(_mm_move_epi64(__RML(a)))
#define _mm_maskmovps(m, p) __RMV(p)
#define _mm_permilps(a, i) __rm_permilps(__RMV(a), i)
#define __rm_permilps(a, i) _mm_shuffle_ps(a, a, i)
#define _mm_movhpd(a, b) _mm_unpacklo_pd(__RMD(a), __RMD(b))
#define __rm_shufps3(a, b, i) _mm_shuffle_ps(__RMV(a), __RMV(b), i)
#define __rm_shufps4(o, a, b, i) _mm_shuffle_ps(__RMV(a), __RMV(b), i)
#define __rm_blendps3(a, b, i) _mm_blend_ps(__RMV(a), __RMV(b), i)
#define __rm_blendps4(o, a, b, i) _mm_blend_ps(__RMV(a), __RMV(b), i)
#define __rm_dpps3(a, b, i) _mm_dp_ps(__RMV(a), __RMV(b), i)
#define __rm_dpps4(o, a, b, i) _mm_dp_ps(__RMV(a), __RMV(b), i)
#define _mm_perm2f128(o, a, b, i) ((((int)(i)) & 0x3) < 2 ? __RMV(a) : __RMV(b))
#define _mm_insertf128(o, a, b, i) ((((int)(i)) & 1) ? __RMV(a) : __RMV(b))
#define _mm_extractf128(a, i) __RMV(a)
#define _mm_cvttss_si32(a) _mm_cvtt_ss2si(__RMV(a))
#define _mm_cvtss_si32(a) _mm_cvt_ss2si(__RMV(a))

/* vfmadd / vfmsub / vfnmadd / vfnmsub (132 213 231; ss sd ps pd) as dc prints them, `_mm_<mnemonic>(dst, src2, src3)`: dst is the
 * first operand of the product form; a scalar form keeps dst's upper lanes */
RM_INL __m128 __rm_fmadd132ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmadd_ss(A, C, B); return _mm_move_ss(A, r); }
#define _mm_fmadd132ss(a, b, c) __rm_fmadd132ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd132sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmadd_sd(A, C, B); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fmadd132sd(a, b, c) __rm_fmadd132sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd132ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmadd_ps(A, C, B); return r; }
#define _mm_fmadd132ps(a, b, c) __rm_fmadd132ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd132pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmadd_pd(A, C, B); return _mm_castpd_ps(r); }
#define _mm_fmadd132pd(a, b, c) __rm_fmadd132pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd213ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmadd_ss(B, A, C); return _mm_move_ss(A, r); }
#define _mm_fmadd213ss(a, b, c) __rm_fmadd213ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd213sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmadd_sd(B, A, C); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fmadd213sd(a, b, c) __rm_fmadd213sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd213ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmadd_ps(B, A, C); return r; }
#define _mm_fmadd213ps(a, b, c) __rm_fmadd213ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd213pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmadd_pd(B, A, C); return _mm_castpd_ps(r); }
#define _mm_fmadd213pd(a, b, c) __rm_fmadd213pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd231ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmadd_ss(B, C, A); return _mm_move_ss(A, r); }
#define _mm_fmadd231ss(a, b, c) __rm_fmadd231ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd231sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmadd_sd(B, C, A); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fmadd231sd(a, b, c) __rm_fmadd231sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd231ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmadd_ps(B, C, A); return r; }
#define _mm_fmadd231ps(a, b, c) __rm_fmadd231ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd231pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmadd_pd(B, C, A); return _mm_castpd_ps(r); }
#define _mm_fmadd231pd(a, b, c) __rm_fmadd231pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub132ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmsub_ss(A, C, B); return _mm_move_ss(A, r); }
#define _mm_fmsub132ss(a, b, c) __rm_fmsub132ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub132sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmsub_sd(A, C, B); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fmsub132sd(a, b, c) __rm_fmsub132sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub132ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmsub_ps(A, C, B); return r; }
#define _mm_fmsub132ps(a, b, c) __rm_fmsub132ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub132pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmsub_pd(A, C, B); return _mm_castpd_ps(r); }
#define _mm_fmsub132pd(a, b, c) __rm_fmsub132pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub213ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmsub_ss(B, A, C); return _mm_move_ss(A, r); }
#define _mm_fmsub213ss(a, b, c) __rm_fmsub213ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub213sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmsub_sd(B, A, C); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fmsub213sd(a, b, c) __rm_fmsub213sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub213ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmsub_ps(B, A, C); return r; }
#define _mm_fmsub213ps(a, b, c) __rm_fmsub213ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub213pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmsub_pd(B, A, C); return _mm_castpd_ps(r); }
#define _mm_fmsub213pd(a, b, c) __rm_fmsub213pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub231ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmsub_ss(B, C, A); return _mm_move_ss(A, r); }
#define _mm_fmsub231ss(a, b, c) __rm_fmsub231ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub231sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmsub_sd(B, C, A); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fmsub231sd(a, b, c) __rm_fmsub231sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub231ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fmsub_ps(B, C, A); return r; }
#define _mm_fmsub231ps(a, b, c) __rm_fmsub231ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub231pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fmsub_pd(B, C, A); return _mm_castpd_ps(r); }
#define _mm_fmsub231pd(a, b, c) __rm_fmsub231pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd132ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmadd_ss(A, C, B); return _mm_move_ss(A, r); }
#define _mm_fnmadd132ss(a, b, c) __rm_fnmadd132ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd132sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmadd_sd(A, C, B); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fnmadd132sd(a, b, c) __rm_fnmadd132sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd132ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmadd_ps(A, C, B); return r; }
#define _mm_fnmadd132ps(a, b, c) __rm_fnmadd132ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd132pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmadd_pd(A, C, B); return _mm_castpd_ps(r); }
#define _mm_fnmadd132pd(a, b, c) __rm_fnmadd132pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd213ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmadd_ss(B, A, C); return _mm_move_ss(A, r); }
#define _mm_fnmadd213ss(a, b, c) __rm_fnmadd213ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd213sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmadd_sd(B, A, C); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fnmadd213sd(a, b, c) __rm_fnmadd213sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd213ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmadd_ps(B, A, C); return r; }
#define _mm_fnmadd213ps(a, b, c) __rm_fnmadd213ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd213pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmadd_pd(B, A, C); return _mm_castpd_ps(r); }
#define _mm_fnmadd213pd(a, b, c) __rm_fnmadd213pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd231ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmadd_ss(B, C, A); return _mm_move_ss(A, r); }
#define _mm_fnmadd231ss(a, b, c) __rm_fnmadd231ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd231sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmadd_sd(B, C, A); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fnmadd231sd(a, b, c) __rm_fnmadd231sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd231ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmadd_ps(B, C, A); return r; }
#define _mm_fnmadd231ps(a, b, c) __rm_fnmadd231ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd231pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmadd_pd(B, C, A); return _mm_castpd_ps(r); }
#define _mm_fnmadd231pd(a, b, c) __rm_fnmadd231pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub132ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmsub_ss(A, C, B); return _mm_move_ss(A, r); }
#define _mm_fnmsub132ss(a, b, c) __rm_fnmsub132ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub132sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmsub_sd(A, C, B); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fnmsub132sd(a, b, c) __rm_fnmsub132sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub132ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmsub_ps(A, C, B); return r; }
#define _mm_fnmsub132ps(a, b, c) __rm_fnmsub132ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub132pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmsub_pd(A, C, B); return _mm_castpd_ps(r); }
#define _mm_fnmsub132pd(a, b, c) __rm_fnmsub132pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub213ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmsub_ss(B, A, C); return _mm_move_ss(A, r); }
#define _mm_fnmsub213ss(a, b, c) __rm_fnmsub213ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub213sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmsub_sd(B, A, C); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fnmsub213sd(a, b, c) __rm_fnmsub213sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub213ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmsub_ps(B, A, C); return r; }
#define _mm_fnmsub213ps(a, b, c) __rm_fnmsub213ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub213pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmsub_pd(B, A, C); return _mm_castpd_ps(r); }
#define _mm_fnmsub213pd(a, b, c) __rm_fnmsub213pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub231ss(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmsub_ss(B, C, A); return _mm_move_ss(A, r); }
#define _mm_fnmsub231ss(a, b, c) __rm_fnmsub231ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub231sd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmsub_sd(B, C, A); return _mm_castpd_ps(_mm_move_sd(A, r)); }
#define _mm_fnmsub231sd(a, b, c) __rm_fnmsub231sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub231ps(__m128 a, __m128 b, __m128 c) { __m128 A = a, B = b, C = c; __m128 r = _mm_fnmsub_ps(B, C, A); return r; }
#define _mm_fnmsub231ps(a, b, c) __rm_fnmsub231ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub231pd(__m128 a, __m128 b, __m128 c) { __m128d A = _mm_castps_pd(a), B = _mm_castps_pd(b), C = _mm_castps_pd(c); __m128d r = _mm_fnmsub_pd(B, C, A); return _mm_castpd_ps(r); }
#define _mm_fnmsub231pd(a, b, c) __rm_fnmsub231pd(__RMV(a), __RMV(b), __RMV(c))
#include "rm_prelude_msvc_wrap.h"
#endif /* RM_PRELUDE_H */
