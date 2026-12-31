/* prelude.h — the vocabulary dc prints (Hex-Rays style), defined for
 *   clang --target=x86_64-pc-windows-msvc -fms-extensions -std=gnu17 -flax-vector-conversions=all
 * Written by `reverseme emit` (src/emit/rm_prelude.h). Hex-Rays defs.h types/helpers,
 * clang's <immintrin.h> for the Intel intrinsics dc prints, and shims for the names dc prints
 * that no header has (`_mm_<mnemonic>` for unmapped instructions, MS intrinsics taking integer
 * addresses, dc-only helpers). Shims accept scalars or any 16-byte vector. */
#ifndef RM_PRELUDE_H
#define RM_PRELUDE_H
#define __RM_CAPTURE_HOME(offset) ((char *)_AddressOfReturnAddress() + (offset))

/* real intrinsics (dc prints Intel names since the dcprint merge); mm_malloc.h would want libc */
#define __MM_MALLOC_H
/* variadic functions: dc prints `va_list v; va_start(v, aN);` for the variadic arguments' area */
typedef __builtin_va_list va_list;
#define _alloca __builtin_alloca   /* dc: `call __chkstk; sub rsp, rax` with a run-time size */
#define _ReturnAddress() __builtin_return_address(0)   /* dc: a read of [rsp] at entry */
#if defined(_WIN32)
void *_AddressOfReturnAddress(void);
#else
#define _AddressOfReturnAddress() ((void *)((char *)__builtin_frame_address(0) + sizeof(void *)))
#endif
#define va_start(ap, last) __builtin_va_start(ap, last)
#include <immintrin.h>

/* a __vectorcall homogeneous vector aggregate (XMMATRIX): N rows in consecutive xmm registers, in and out (dc: ParamInfo::hva,
   Summary::retHva). clang and MSVC both pass / return it in xmm0.. under __vectorcall */
typedef struct { __m128 r[2]; } __rm_hva2;
typedef struct { __m128 r[3]; } __rm_hva3;
typedef struct { __m128 r[4]; } __rm_hva4;
/* an HVA result built in place: a C compound literal, a braced functional cast in C++ (C4576 otherwise) */
#ifdef __cplusplus
#define RM_HVA_LIT(T) T
#else
#define RM_HVA_LIT(T) (T)
#endif

typedef unsigned char _BYTE;
typedef unsigned short _WORD;
typedef unsigned int _DWORD;
typedef unsigned long long _QWORD;
typedef char _BOOL1;
typedef short _BOOL2;
typedef int _BOOL4;
typedef long long _BOOL8;
typedef _Bool bool;
#define true 1
#define false 0
#ifndef NULL
#define NULL ((void *)0)
#endif

typedef unsigned __int128 _OWORD;
/* a variable shift count: x86 uses its low 6 (64-bit operand) or 5 bits; C leaves a larger count undefined */
#define __RM_SHC64(n) ((n) & 63)
#define __RM_SHC32(n) ((n) & 31)
/* a frame object the C++ EH tables destroy (dc/EhObjects.cpp): in C a plain object, and its destructor stays an explicit call */
#define __RM_EH_END(x) x
#define __RM_EH_TAG(n) __rm_eh_##n
#define __RM_EH_DTOR(n, D)
#define __RM_EH_ARR(T, n, cnt, D) T n[cnt]
#define __RM_EH_DTORB(n, body)
#define __RM_EH_ARRB(T, n, cnt, body) T n[cnt]
/* a 16-byte access dc printed from movups/movdqu: no 16-byte alignment assumed (clang would use movaps) */
typedef unsigned __int128 _UOWORD __attribute__((aligned(1)));
typedef unsigned char _UNKNOWN;
typedef int __rm_v4si __attribute__((__vector_size__(16)));
typedef unsigned int __rm_v4su __attribute__((__vector_size__(16)));
typedef short __rm_v8hi __attribute__((__vector_size__(16)));
typedef unsigned short __rm_v8hu __attribute__((__vector_size__(16)));
typedef char __rm_v16qi __attribute__((__vector_size__(16)));
typedef unsigned char __rm_v16qu __attribute__((__vector_size__(16)));
typedef unsigned long long __rm_v2du __attribute__((__vector_size__(16)));

#define RM_INL static __inline __attribute__((__always_inline__, __unused__))

/* A low part written into a value whose upper bytes nothing set (dc: `(undef & ~0xFF) | x`): the source wrote the low
   byte / word of a variable it never initialised -- a small struct or union built in memory, then read whole. MSVC
   keeps that shape (byte store, dword load) only when the C has it too. __rm_m<low bits>_<width>. */
RM_INL unsigned int __rm_m8_32(unsigned char x) { unsigned int v; *(unsigned char *)&v = x; return v; }
RM_INL unsigned int __rm_m16_32(unsigned short x) { unsigned int v; *(unsigned short *)&v = x; return v; }
RM_INL unsigned short __rm_m8_16(unsigned char x) { unsigned short v; *(unsigned char *)&v = x; return v; }
RM_INL unsigned long long __rm_m8_64(unsigned char x) { unsigned long long v; *(unsigned char *)&v = x; return v; }
RM_INL unsigned long long __rm_m16_64(unsigned short x) { unsigned long long v; *(unsigned short *)&v = x; return v; }
RM_INL unsigned long long __rm_m32_64(unsigned int x) { unsigned long long v; *(unsigned int *)&v = x; return v; }

/* ---- scalar <-> vector: any operand dc hands a vector op ------------------------------ */
RM_INL __m128 __rmv_ps(__m128 x) { return x; }
RM_INL __m128 __rmv_pi(__m128i x) { return (__m128)x; }
RM_INL __m128 __rmv_pd(__m128d x) { return (__m128)x; }
RM_INL __m128 __rmv_f(float x) { __m128 r = { x, 0, 0, 0 }; return r; }
RM_INL __m128 __rmv_d(double x) { __m128d r = { x, 0 }; return (__m128)r; }
RM_INL __m128 __rmv_i(unsigned long long x) { __m128i r = { (long long)x, 0 }; return (__m128)r; }
RM_INL __m128 __rmv_o(unsigned __int128 x) { __m128i r = { (long long)x, (long long)(x >> 64) }; return (__m128)r; }
#define __RMV(x) _Generic((x), unsigned __int128: __rmv_o, __int128: __rmv_o, __m128: __rmv_ps, __m128i: __rmv_pi, __m128d: __rmv_pd, float: __rmv_f, double: __rmv_d, default: __rmv_i)(x)
#define __RMI(x) ((__rm_v4si)__RMV(x))
#define __RMD(x) ((__m128d)__RMV(x))
#define __RML(x) ((__m128i)__RMV(x))
/* lane views used by `emit` when it rewrites `x.m128_f32[i]` / `x.m128d_f64[i]` */
#define __RM_PS(x) ((__m128)__RMV(x))
#define __RM_PD(x) ((__m128d)__RMV(x))

/* ---- bit reinterpretation (Hex-Rays COERCE_*) ----------------------------------------- */
RM_INL float __rm_cf_i(unsigned int x) { float f; __builtin_memcpy(&f, &x, 4); return f; }
RM_INL float __rm_cf_f(float x) { return x; }
RM_INL unsigned int __rm_cu_f(float x) { unsigned int u; __builtin_memcpy(&u, &x, 4); return u; }
RM_INL unsigned int __rm_cu_i(unsigned int x) { return x; }
RM_INL double __rm_cd_i(unsigned long long x) { double d; __builtin_memcpy(&d, &x, 8); return d; }
RM_INL double __rm_cd_d(double x) { return x; }
RM_INL unsigned long long __rm_cq_d(double x) { unsigned long long u; __builtin_memcpy(&u, &x, 8); return u; }
RM_INL unsigned long long __rm_cq_i(unsigned long long x) { return x; }
RM_INL float __rm_cf_v(__m128 x) { return x[0]; }
RM_INL unsigned int __rm_cu_v(__m128 x) { return ((__rm_v4su)x)[0]; }
RM_INL double __rm_cd_v(__m128 x) { return ((__m128d)x)[0]; }
RM_INL unsigned long long __rm_cq_v(__m128 x) { return ((__rm_v2du)x)[0]; }
#define COERCE_FLOAT(x) _Generic((x), float: __rm_cf_f, double: __rm_cf_f, __m128: __rm_cf_v, __m128i: __rm_cf_v, __m128d: __rm_cf_v, default: __rm_cf_i)(x)
#define COERCE_UNSIGNED_INT(x) _Generic((x), float: __rm_cu_f, double: __rm_cu_f, __m128: __rm_cu_v, __m128i: __rm_cu_v, __m128d: __rm_cu_v, default: __rm_cu_i)(x)
#define COERCE_DOUBLE(x) _Generic((x), double: __rm_cd_d, float: __rm_cd_d, __m128: __rm_cd_v, __m128i: __rm_cd_v, __m128d: __rm_cd_v, default: __rm_cd_i)(x)
#define COERCE_UNSIGNED_INT64(x) _Generic((x), double: __rm_cq_d, float: __rm_cq_d, __m128: __rm_cq_v, __m128i: __rm_cq_v, __m128d: __rm_cq_v, default: __rm_cq_i)(x)

/* ---- integer helpers ------------------------------------------------------------------ */
#define __ROL1__(x, n) ((unsigned char)(((unsigned char)(x) << ((n) & 7)) | ((unsigned char)(x) >> ((8 - ((n) & 7)) & 7))))
#define __ROL2__(x, n) ((unsigned short)(((unsigned short)(x) << ((n) & 15)) | ((unsigned short)(x) >> ((16 - ((n) & 15)) & 15))))
#define __ROL4__(x, n) ((unsigned int)(((unsigned int)(x) << ((n) & 31)) | ((unsigned int)(x) >> ((32 - ((n) & 31)) & 31))))
#define __ROL8__(x, n) ((unsigned long long)(((unsigned long long)(x) << ((n) & 63)) | ((unsigned long long)(x) >> ((64 - ((n) & 63)) & 63))))
#define __ROR1__(x, n) __ROL1__(x, 8 - ((n) & 7))
#define __ROR2__(x, n) __ROL2__(x, 16 - ((n) & 15))
#define __ROR4__(x, n) __ROL4__(x, 32 - ((n) & 31))
#define __ROR8__(x, n) __ROL8__(x, 64 - ((n) & 63))
#define __PAIR64__(hi, lo) (((unsigned long long)(unsigned int)(hi) << 32) | (unsigned int)(lo))
#define __mulh(a, b) ((long long)(((__int128)(long long)(a) * (__int128)(long long)(b)) >> 64))
#define __umulh(a, b) ((unsigned long long)(((unsigned __int128)(unsigned long long)(a) * (unsigned __int128)(unsigned long long)(b)) >> 64))
#define is_mul_ok(a, b) (!__builtin_mul_overflow_p_rm((unsigned long long)(a), (unsigned long long)(b)))
RM_INL int __builtin_mul_overflow_p_rm(unsigned long long a, unsigned long long b) { unsigned long long r; return __builtin_mul_overflow(a, b, &r); }
#define __bsf(x) ((unsigned int)__builtin_ctzll((unsigned long long)(x)))
#define __bsr(x) ((unsigned int)(63 - __builtin_clzll((unsigned long long)(x))))
#define _byteswap_ulong(x) __builtin_bswap32((unsigned int)(x))
#define _byteswap_uint64(x) __builtin_bswap64((unsigned long long)(x))
#define _byteswap_ushort(x) __builtin_bswap16((unsigned short)(x))
RM_INL int __rm_greater_f(float a, float b) { return _mm_movemask_ps(_mm_cmplt_ss(_mm_set_ss(b), _mm_set_ss(a))) & 1; }
RM_INL int __rm_greater_d(double a, double b) { return _mm_movemask_pd(_mm_cmplt_sd(_mm_set_sd(b), _mm_set_sd(a))) & 1; }
RM_INL int __rm_greaterequal_f(float a, float b) { return _mm_movemask_ps(_mm_cmple_ss(_mm_set_ss(b), _mm_set_ss(a))) & 1; }
RM_INL int __rm_greaterequal_d(double a, double b) { return _mm_movemask_pd(_mm_cmple_sd(_mm_set_sd(b), _mm_set_sd(a))) & 1; }
RM_INL int __rm_equal_f(float a, float b) { return _mm_movemask_ps(_mm_cmpeq_ss(_mm_set_ss(a), _mm_set_ss(b))) & 1; }
RM_INL int __rm_equal_d(double a, double b) { return _mm_movemask_pd(_mm_cmpeq_sd(_mm_set_sd(a), _mm_set_sd(b))) & 1; }
RM_INL int __rm_unord_f(float a, float b) { return _mm_movemask_ps(_mm_cmpunord_ss(_mm_set_ss(a), _mm_set_ss(b))) & 1; }
RM_INL int __rm_unord_d(double a, double b) { return _mm_movemask_pd(_mm_cmpunord_sd(_mm_set_sd(a), _mm_set_sd(b))) & 1; }
#define __isunordered(a, b) (sizeof((a) + (b)) == sizeof(float) ? __rm_unord_f((a), (b)) : __rm_unord_d((a), (b)))
RM_INL int __rm_lessgreater_f(float a, float b) {
    __m128 x = _mm_set_ss(a), y = _mm_set_ss(b);
    return _mm_movemask_ps(_mm_and_ps(_mm_cmpord_ss(x, y), _mm_cmpneq_ss(x, y))) & 1;
}
RM_INL int __rm_lessgreater_d(double a, double b) {
    __m128d x = _mm_set_sd(a), y = _mm_set_sd(b);
    return _mm_movemask_pd(_mm_and_pd(_mm_cmpord_sd(x, y), _mm_cmpneq_sd(x, y))) & 1;
}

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
#define __OFMUL__(a, b) __builtin_mul_overflow_p_rm((unsigned long long)(a), (unsigned long long)(b))
#define __shld(a, b, n) (((unsigned long long)(a) << ((n) & 63)) | ((unsigned long long)(b) >> ((64 - ((n) & 63)) & 63)))
#define __shrd(a, b, n) (((unsigned long long)(a) >> ((n) & 63)) | ((unsigned long long)(b) << ((64 - ((n) & 63)) & 63)))
#define __readeflags() __builtin_ia32_readeflags_u64()

/* ---- machine intrinsics --------------------------------------------------------------- */
RM_INL unsigned long long __rm_readgs8(unsigned long long o) { unsigned long long v; __asm__ volatile("movq %%gs:(%1), %0" : "=r"(v) : "r"(o)); return v; }
RM_INL unsigned int __rm_readgs4(unsigned long long o) { unsigned int v; __asm__ volatile("movl %%gs:(%1), %0" : "=r"(v) : "r"(o)); return v; }
#define __readgsqword(o) __rm_readgs8((unsigned long long)(o))
#define __readgsdword(o) __rm_readgs4((unsigned long long)(o))
#define __debugbreak() __builtin_debugtrap()
#define __fastfail(c) __builtin_trap()
#define __rdtsc() __builtin_readcyclecounter()
RM_INL unsigned int __rm_xgetbv(unsigned int c, int hi) { unsigned int lo_, hi_; __asm__ volatile("xgetbv" : "=a"(lo_), "=d"(hi_) : "c"(c)); return hi ? hi_ : lo_; }
#define _xgetbv_lo(c) __rm_xgetbv((unsigned int)(c), 0)
#define _xgetbv_hi(c) __rm_xgetbv((unsigned int)(c), 1)
RM_INL int __rm_cpuid(int leaf, int sub, int reg) { int a, b, c, d; __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(leaf), "c"(sub)); return reg == 0 ? a : reg == 1 ? b : reg == 2 ? c : d; }
/* dc prints each cpuid output register as a function of (leaf, subleaf) */
#define __cpuid_eax(leaf, sub) ((unsigned int)__rm_cpuid((int)(leaf), (int)(sub), 0))
#define __cpuid_ebx(leaf, sub) ((unsigned int)__rm_cpuid((int)(leaf), (int)(sub), 1))
#define __cpuid_ecx(leaf, sub) ((unsigned int)__rm_cpuid((int)(leaf), (int)(sub), 2))
#define __cpuid_edx(leaf, sub) ((unsigned int)__rm_cpuid((int)(leaf), (int)(sub), 3))
#define __cookie(x) ((unsigned long long)(x))
#define __indirect_jump(t) ((void (*)(void))(unsigned long long)(t))()
/* an xmm/ymm register written by an instruction dc prints as __asm: its (low 128-bit) value is opaque */
#define __asm_out_xmm() _mm_undefined_ps()
/* setjmp: the real vcruntime call. A constant 0 here never filled the jmp_buf, so the matching longjmp jumped through
 * garbage (Reach 0x18038D570 & co.). -fno-builtin turns off clang's own _setjmp lowering, so this is that lowering spelled
 * out: returns_twice (locals live across the call stay in memory) and the frame argument = llvm.frameaddress(0), the
 * establisher frame longjmp unwinds to -- not dc's `frame` (the ORIGINAL rsp, meaningless in the rebuilt frame). */
__attribute__((returns_twice)) int __rm_setjmp(void* buf, void* frame) __asm__("__intrinsic_setjmp");
#define __intrinsic_setjmp(buf, frame) __rm_setjmp((void*)(unsigned long long)(buf), __builtin_frame_address(0))
/* flags pseudo-ops leaked by the printer (printer issue): carry of (a + b) / condition 2 (CF) */
#define __flags(a, b) ((unsigned long long)(a) + (unsigned long long)(b) < (unsigned long long)(a))
#define __cc2(f) ((unsigned char)(f))
RM_INL void __rm_stos1(void* d, unsigned long long v, unsigned long long n) { unsigned char* p = (unsigned char*)d; while (n--) *p++ = (unsigned char)v; }
RM_INL void __rm_stos2(void* d, unsigned long long v, unsigned long long n) { unsigned short* p = (unsigned short*)d; while (n--) *p++ = (unsigned short)v; }
RM_INL void __rm_stos4(void* d, unsigned long long v, unsigned long long n) { unsigned int* p = (unsigned int*)d; while (n--) *p++ = (unsigned int)v; }
RM_INL void __rm_stos8(void* d, unsigned long long v, unsigned long long n) { unsigned long long* p = (unsigned long long*)d; while (n--) *p++ = v; }
#define __stosb(d, v, n) __rm_stos1((void*)(unsigned long long)(d), (unsigned long long)(v), (unsigned long long)(n))
#define __stosw(d, v, n) __rm_stos2((void*)(unsigned long long)(d), (unsigned long long)(v), (unsigned long long)(n))
#define __stosd(d, v, n) __rm_stos4((void*)(unsigned long long)(d), (unsigned long long)(v), (unsigned long long)(n))
#define __stosq(d, v, n) __rm_stos8((void*)(unsigned long long)(d), (unsigned long long)(v), (unsigned long long)(n))
/* rep movs copies FORWARD element by element: an overlapping copy (dst = src + 12) replicates the first record across the
   range -- MSVC's fill idiom. memmove copies as if through a temporary and does not (sub_180259E04's table init). The
   instruction itself, so no optimizer turns it back into memmove. */
#define __RM_MOVS(sfx, d, s, n) do { void* __d = (void*)(unsigned long long)(d); const void* __s = (const void*)(unsigned long long)(s); \
    unsigned long long __n = (unsigned long long)(n); __asm__ volatile("rep movs" sfx : "+D"(__d), "+S"(__s), "+c"(__n) : : "memory"); } while (0)
#define __movsb(d, s, n) __RM_MOVS("b", d, s, n)
#define __movsw(d, s, n) __RM_MOVS("w", d, s, n)
#define __movsd(d, s, n) __RM_MOVS("l", d, s, n)
#define __movsq(d, s, n) __RM_MOVS("q", d, s, n)

/* ---- Interlocked (dc passes addresses as integers) ------------------------------------ */
#define __RMP(T, p) ((T volatile*)(unsigned long long)(p))
#define _InterlockedOr(p, v) __atomic_fetch_or(__RMP(int, p), (int)(v), __ATOMIC_SEQ_CST)
#define _InterlockedOr16(p, v) __atomic_fetch_or(__RMP(short, p), (short)(v), __ATOMIC_SEQ_CST)
/* SEH __try / __except (dc's wrap of a __C_specific_handler scope): no SEH outside MSVC -- the guarded block runs, the
   handler never does (the MSVC prelude has the real keywords) */
#ifndef __RM_TRY
#define __RM_TRY if (1)
#define __RM_EXCEPT(f) else if (0)
#define __RM_EXC_INFO 0
#endif
#ifndef __faststorefence
#define __faststorefence() __atomic_thread_fence(__ATOMIC_SEQ_CST)   /* MSVC: `lock or dword ptr [rsp], 0` */
#endif
#define _InterlockedAnd(p, v) __atomic_fetch_and(__RMP(int, p), (int)(v), __ATOMIC_SEQ_CST)
#define _InterlockedAnd16(p, v) __atomic_fetch_and(__RMP(short, p), (short)(v), __ATOMIC_SEQ_CST)
#define _InterlockedXor(p, v) __atomic_fetch_xor(__RMP(int, p), (int)(v), __ATOMIC_SEQ_CST)
#define _InterlockedXor16(p, v) __atomic_fetch_xor(__RMP(short, p), (short)(v), __ATOMIC_SEQ_CST)
#define _InterlockedXor64(p, v) __atomic_fetch_xor(__RMP(long long, p), (long long)(v), __ATOMIC_SEQ_CST)
#define _InterlockedOr64(p, v) __atomic_fetch_or(__RMP(long long, p), (long long)(v), __ATOMIC_SEQ_CST)
#define _InterlockedAnd64(p, v) __atomic_fetch_and(__RMP(long long, p), (long long)(v), __ATOMIC_SEQ_CST)
#define _InterlockedExchange8(p, v) __atomic_exchange_n(__RMP(char, p), (char)(v), __ATOMIC_SEQ_CST)
#define _InterlockedExchange16(p, v) __atomic_exchange_n(__RMP(short, p), (short)(v), __ATOMIC_SEQ_CST)
#define _InterlockedExchange(p, v) __atomic_exchange_n(__RMP(long, p), (long)(v), __ATOMIC_SEQ_CST)
#define _InterlockedExchange64(p, v) __atomic_exchange_n(__RMP(long long, p), (long long)(v), __ATOMIC_SEQ_CST)
#define _InterlockedExchangeAdd(p, v) __atomic_fetch_add(__RMP(long, p), (long)(v), __ATOMIC_SEQ_CST)
#define _InterlockedExchangeAdd64(p, v) __atomic_fetch_add(__RMP(long long, p), (long long)(v), __ATOMIC_SEQ_CST)
#define _InterlockedIncrement(p) (__atomic_add_fetch(__RMP(long, p), 1L, __ATOMIC_SEQ_CST))
#define _InterlockedIncrement16(p) (__atomic_add_fetch(__RMP(short, p), (short)1, __ATOMIC_SEQ_CST))
#define _InterlockedIncrement64(p) (__atomic_add_fetch(__RMP(long long, p), 1LL, __ATOMIC_SEQ_CST))
#define _InterlockedDecrement(p) (__atomic_sub_fetch(__RMP(long, p), 1L, __ATOMIC_SEQ_CST))
#define _InterlockedDecrement16(p) (__atomic_sub_fetch(__RMP(short, p), (short)1, __ATOMIC_SEQ_CST))
#define _InterlockedDecrement64(p) (__atomic_sub_fetch(__RMP(long long, p), 1LL, __ATOMIC_SEQ_CST))
RM_INL long __rm_cas4(long volatile* p, long x, long c) { __atomic_compare_exchange_n(p, &c, x, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); return c; }
RM_INL long long __rm_cas8(long long volatile* p, long long x, long long c) { __atomic_compare_exchange_n(p, &c, x, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); return c; }
#define _InterlockedCompareExchange(p, x, c) __rm_cas4(__RMP(long, p), (long)(x), (long)(c))
#define _InterlockedCompareExchange64(p, x, c) __rm_cas8(__RMP(long long, p), (long long)(x), (long long)(c))

/* ---- scalar views of anything (dc's folded scalar idioms; fix-pass casts) -------------- */
RM_INL float __rm_tf_v(__m128 x) { return x[0]; }
RM_INL float __rm_tf_f(double x) { return (float)x; }
RM_INL double __rm_td_v(__m128 x) { return ((__m128d)x)[0]; }
RM_INL double __rm_td_f(double x) { return x; }
RM_INL unsigned long long __rm_tq_v(__m128 x) { return ((__rm_v2du)x)[0]; }
RM_INL unsigned long long __rm_tq_i(unsigned long long x) { return x; }
#define __RM_TO_F(x) _Generic((x), __m128: __rm_tf_v, __m128i: __rm_tf_v, __m128d: __rm_tf_v, default: __rm_tf_f)(x)
#define __RM_TO_D(x) _Generic((x), __m128: __rm_td_v, __m128i: __rm_td_v, __m128d: __rm_td_v, default: __rm_td_f)(x)
#define __RM_TO_Q(x) _Generic((x), __m128: __rm_tq_v, __m128i: __rm_tq_v, __m128d: __rm_tq_v, default: __rm_tq_i)(x)
RM_INL unsigned __int128 __rm_to_o_v(__m128 x) { unsigned __int128 r; __builtin_memcpy(&r, &x, 16); return r; }
RM_INL unsigned __int128 __rm_to_o_i(unsigned long long x) { return x; }
#define __RM_TO_O(x) _Generic((x), __m128: __rm_to_o_v, __m128i: __rm_to_o_v, __m128d: __rm_to_o_v, default: __rm_to_o_i)(x)
/* a scalar float stored into an __m128 variable: lane 0 */
RM_INL __m128 __rm_ss_f(double x) { __m128 r = { (float)x, 0, 0, 0 }; return r; }
#define __RM_SS(x) _Generic((x), unsigned __int128: __rmv_o, __int128: __rmv_o, __m128: __rmv_ps, __m128i: __rmv_pi, __m128d: __rmv_pd, default: __rm_ss_f)(x)
/* Scalar math from SSE idioms. SQRTSS and SQRTSD leave errno unchanged. */
#define __RM_ABSF(x) __builtin_fabsf(__RM_TO_F(x))
#define __RM_ABSD(x) __builtin_fabs(__RM_TO_D(x))
/* Test the mask made by x86 SHL r16,CL (counts 16..31 shift the one out). */
RM_INL int __rm_test_shl16(unsigned short word, unsigned count) {
    return !(count & 16u) && ((word >> (count & 15u)) & 1u);
}
RM_INL float __rm_sqrtf(float x) { return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(x))); }
RM_INL double __rm_sqrt(double x) { __m128d v = _mm_set_sd(x); return _mm_cvtsd_f64(_mm_sqrt_sd(v, v)); }
#define __RM_SQRTSS(x) __rm_sqrtf(__RM_TO_F(x))
#define __RM_SQRTSD(x) __rm_sqrt(__RM_TO_D(x))
/* libm imports with their real float/double signatures (K&R declarations would promote floats) */
float sqrtf(float); double sqrt(double);
float fabsf(float); double fabs(double);
float fminf(float, float); float fmaxf(float, float);
double fmin(double, double); double fmax(double, double);
float sinf(float); float cosf(float); float tanf(float); float asinf(float); float acosf(float); float atanf(float);
float atan2f(float, float); float powf(float, float); float logf(float); float log10f(float); float expf(float);
float fmodf(float, float); float floorf(float); float ceilf(float); float roundf(float);
double sin(double); double cos(double); double tan(double); double asin(double); double acos(double); double atan(double);
double atan2(double, double); double pow(double, double); double log(double); double log10(double); double exp(double);
double fmod(double, double); double floor(double); double ceil(double); double ldexp(double, int);
/* dc prints an undefined value (a read of a register nothing wrote) as __undefined (printer issue) */
#define __undefined 0

/* Freestanding mem*: MSVC inlines these (rep movs/stos, SSE) so there is no import, and dc re-expresses
 * the inlined copy as a plain `memcpy(...)`/`memset(...)` call. With -fno-builtin + /NODEFAULTLIB there is
 * no libc to declare or link them, so define them here. -fno-builtin (always in the emit LANG_FLAGS) keeps
 * clang's loop-idiom pass from turning these loops back into a libcall (which would be self-recursive).
 * Each is suppressed when the real symbol is a used import -- emit prepends `#define RM_IMPORT_<name>` to
 * prelude.h in that case, so the __declspec(dllimport) declaration in externs.h wins instead. */
#ifndef RM_IMPORT_memset
RM_INL void *memset(void *d, int c, unsigned long long n) { unsigned char *p = (unsigned char *)d; while (n--) *p++ = (unsigned char)c; return d; }
#endif
#ifndef RM_IMPORT_memcpy
RM_INL void *memcpy(void *d, const void *s, unsigned long long n) { unsigned char *p = (unsigned char *)d; const unsigned char *q = (const unsigned char *)s; while (n--) *p++ = *q++; return d; }
#endif
#ifndef RM_IMPORT_memmove
RM_INL void *memmove(void *d, const void *s, unsigned long long n) { unsigned char *p = (unsigned char *)d; const unsigned char *q = (const unsigned char *)s; if (p < q) { while (n--) *p++ = *q++; } else { p += n; q += n; while (n--) *--p = *--q; } return d; }
#endif
#ifndef RM_IMPORT_memcmp
RM_INL int memcmp(const void *a, const void *b, unsigned long long n) { const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b; while (n--) { if (*x != *y) return (int)*x - (int)*y; ++x; ++y; } return 0; }
#endif
#ifndef RM_IMPORT_memchr
RM_INL void *memchr(const void *s, int c, unsigned long long n) { const unsigned char *p = (const unsigned char *)s; while (n--) { if (*p == (unsigned char)c) return (void *)p; ++p; } return 0; }
#endif

#include "prelude_sse.h"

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

#endif /* RM_PRELUDE_H */
