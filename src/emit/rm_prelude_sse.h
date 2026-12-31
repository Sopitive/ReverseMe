/* ---- dc's instruction-named SSE/AVX pseudo-intrinsics (part of prelude.h) ------------- *
 * Every operand goes through __RMV (scalar -> lane 0, any vector -> bits). The 4-operand
 * AVX forms dc prints as (old_dst, src1, src2, imm); old_dst is ignored. 256-bit ops act
 * on the low 128 bits only (dc models xmm registers, not ymm). */
#define __RM_CAT_(a, b) a##b
#define __RM_CAT(a, b) __RM_CAT_(a, b)
#define __RM_NARG_(a, b, c, d, N, ...) N
#define __RM_NARG(...) __RM_NARG_(__VA_ARGS__, 4, 3, 2, 1, 0)
#define __RM_SHIFTN(n) ((unsigned long long)((__rm_v2du)__RMV(n))[0])

/* float x4 */
#define __RM_PS2(name, expr) RM_INL __m128 __rm_##name(__m128 a, __m128 b) { return (expr); }
__RM_PS2(addps, a + b)
__RM_PS2(subps, a - b)
__RM_PS2(mulps, a * b)
__RM_PS2(divps, a / b)
__RM_PS2(andps, (__m128)((__rm_v4su)a & (__rm_v4su)b))
__RM_PS2(andnps, (__m128)(~(__rm_v4su)a & (__rm_v4su)b))
__RM_PS2(orps, (__m128)((__rm_v4su)a | (__rm_v4su)b))
__RM_PS2(xorps, (__m128)((__rm_v4su)a ^ (__rm_v4su)b))
__RM_PS2(cmpeqps, (__m128)(a == b))
__RM_PS2(cmpltps, (__m128)(a < b))
__RM_PS2(cmpleps, (__m128)(a <= b))
__RM_PS2(cmpneqps, (__m128)(a != b))
__RM_PS2(cmpnltps, (__m128)(~(__rm_v4su)(a < b)))
__RM_PS2(movhlps, __builtin_shufflevector(a, b, 6, 7, 2, 3))
__RM_PS2(movlhps, __builtin_shufflevector(a, b, 0, 1, 4, 5))
__RM_PS2(unpcklps, __builtin_shufflevector(a, b, 0, 4, 1, 5))
__RM_PS2(unpckhps, __builtin_shufflevector(a, b, 2, 6, 3, 7))
__RM_PS2(haddps, ((__m128){ a[0] + a[1], a[2] + a[3], b[0] + b[1], b[2] + b[3] }))
RM_INL __m128 __rm_minps(__m128 a, __m128 b) { __m128 r; for (int i = 0; i < 4; ++i) r[i] = a[i] < b[i] ? a[i] : b[i]; return r; }
RM_INL __m128 __rm_maxps(__m128 a, __m128 b) { __m128 r; for (int i = 0; i < 4; ++i) r[i] = a[i] > b[i] ? a[i] : b[i]; return r; }
RM_INL __m128 __rm_cmpeqss(__m128 a, __m128 b) { __m128 r = a; ((__rm_v4su*)&r)[0][0] = a[0] == b[0] ? 0xFFFFFFFFu : 0; return r; }
RM_INL __m128 __rm_sqrtps(__m128 a) { __m128 r; for (int i = 0; i < 4; ++i) r[i] = __builtin_sqrtf(a[i]); return r; }
RM_INL __m128 __rm_rcpps(__m128 a) { return 1.0f / a; }
RM_INL __m128 __rm_movsldup(__m128 a) { return __builtin_shufflevector(a, a, 0, 0, 2, 2); }
RM_INL __m128 __rm_movshdup(__m128 a) { return __builtin_shufflevector(a, a, 1, 1, 3, 3); }
RM_INL __m128 __rm_broadcastss(__m128 a) { return __builtin_shufflevector(a, a, 0, 0, 0, 0); }
RM_INL __m128 __rm_movlps(__m128 a) { return (__m128)(__m128i){ ((__m128i)a)[0], 0 }; }
RM_INL __m128 __rm_shufps(__m128 a, __m128 b, int i) { __m128 r = { a[i & 3], a[(i >> 2) & 3], b[(i >> 4) & 3], b[(i >> 6) & 3] }; return r; }
RM_INL __m128 __rm_permilps(__m128 a, int i) { return __rm_shufps(a, a, i); }
RM_INL __m128 __rm_blendps(__m128 a, __m128 b, int i) { __m128 r; for (int k = 0; k < 4; ++k) r[k] = (i >> k) & 1 ? b[k] : a[k]; return r; }
RM_INL __m128 __rm_dpps(__m128 a, __m128 b, int i) { float s = 0; for (int k = 0; k < 4; ++k) if ((i >> (4 + k)) & 1) s += a[k] * b[k]; __m128 r; for (int k = 0; k < 4; ++k) r[k] = (i >> k) & 1 ? s : 0; return r; }
RM_INL int __rm_movmskps(__m128 a) { __rm_v4si v = (__rm_v4si)a; return (v[0] < 0) | (v[1] < 0) << 1 | (v[2] < 0) << 2 | (v[3] < 0) << 3; }
RM_INL __m128 __rm_maskmovps(__m128 m, __m128 p) { (void)m; return p; }
#define _mm_addps(a, b) __rm_addps(__RMV(a), __RMV(b))
#define _mm_subps(a, b) __rm_subps(__RMV(a), __RMV(b))
#define _mm_mulps(a, b) __rm_mulps(__RMV(a), __RMV(b))
#define _mm_divps(a, b) __rm_divps(__RMV(a), __RMV(b))
#define _mm_minps(a, b) __rm_minps(__RMV(a), __RMV(b))
#define _mm_maxps(a, b) __rm_maxps(__RMV(a), __RMV(b))
#define _mm_andps(a, b) __rm_andps(__RMV(a), __RMV(b))
#define _mm_andnps(a, b) __rm_andnps(__RMV(a), __RMV(b))
#define _mm_orps(a, b) __rm_orps(__RMV(a), __RMV(b))
#define _mm_xorps(a, b) __rm_xorps(__RMV(a), __RMV(b))
#define _mm_cmpeqps(a, b) __rm_cmpeqps(__RMV(a), __RMV(b))
#define _mm_cmpltps(a, b) __rm_cmpltps(__RMV(a), __RMV(b))
#define _mm_cmpleps(a, b) __rm_cmpleps(__RMV(a), __RMV(b))
#define _mm_cmpneqps(a, b) __rm_cmpneqps(__RMV(a), __RMV(b))
#define _mm_cmpnltps(a, b) __rm_cmpnltps(__RMV(a), __RMV(b))
#define _mm_cmpeqss(a, b) __rm_cmpeqss(__RMV(a), __RMV(b))
#define _mm_movhlps(a, b) __rm_movhlps(__RMV(a), __RMV(b))
#define _mm_movlhps(a, b) __rm_movlhps(__RMV(a), __RMV(b))
#define _mm_unpcklps(a, b) __rm_unpcklps(__RMV(a), __RMV(b))
#define _mm_unpckhps(a, b) __rm_unpckhps(__RMV(a), __RMV(b))
#define _mm_haddps(a, b) __rm_haddps(__RMV(a), __RMV(b))
#define _mm_sqrtps(a) __rm_sqrtps(__RMV(a))
#define _mm_rcpps(a) __rm_rcpps(__RMV(a))
#define _mm_movsldup(a) __rm_movsldup(__RMV(a))
#define _mm_movshdup(a) __rm_movshdup(__RMV(a))
#define _mm_broadcastss(a) __rm_broadcastss(__RMV(a))
#define _mm_movlps(a) __rm_movlps(__RMV(a))
#define _mm_movmskps(a) __rm_movmskps(__RMV(a))
#define _mm_maskmovps(m, p) __rm_maskmovps(__RMV(m), __RMV(p))
#define _mm_permilps(a, i) __rm_permilps(__RMV(a), (int)(i))
#define __rm_shufps3(a, b, i) __rm_shufps(__RMV(a), __RMV(b), (int)(i))
#define __rm_shufps4(o, a, b, i) __rm_shufps(__RMV(a), __RMV(b), (int)(i))
#define _mm_shufps(...) __RM_CAT(__rm_shufps, __RM_NARG(__VA_ARGS__))(__VA_ARGS__)
#define __rm_blendps3(a, b, i) __rm_blendps(__RMV(a), __RMV(b), (int)(i))
#define __rm_blendps4(o, a, b, i) __rm_blendps(__RMV(a), __RMV(b), (int)(i))
#define _mm_blendps(...) __RM_CAT(__rm_blendps, __RM_NARG(__VA_ARGS__))(__VA_ARGS__)
#define __rm_dpps3(a, b, i) __rm_dpps(__RMV(a), __RMV(b), (int)(i))
#define __rm_dpps4(o, a, b, i) __rm_dpps(__RMV(a), __RMV(b), (int)(i))
#define _mm_dpps(...) __RM_CAT(__rm_dpps, __RM_NARG(__VA_ARGS__))(__VA_ARGS__)
/* 256-bit lane ops on the low half */
#define _mm_perm2f128(o, a, b, i) ((((int)(i)) & 0x3) < 2 ? __RMV(a) : __RMV(b))
#define _mm_insertf128(o, a, b, i) ((((int)(i)) & 1) ? __RMV(a) : __RMV(b))
#define _mm_extractf128(a, i) __RMV(a)

/* double x2 */
#define __RM_PD2(name, expr) RM_INL __m128d __rm_##name(__m128d a, __m128d b) { return (expr); }
__RM_PD2(addpd, a + b)
__RM_PD2(subpd, a - b)
__RM_PD2(mulpd, a * b)
__RM_PD2(andpd, (__m128d)((__rm_v2du)a & (__rm_v2du)b))
__RM_PD2(orpd, (__m128d)((__rm_v2du)a | (__rm_v2du)b))
__RM_PD2(xorpd, (__m128d)((__rm_v2du)a ^ (__rm_v2du)b))
__RM_PD2(cmpltpd, (__m128d)(a < b))
__RM_PD2(unpcklpd, __builtin_shufflevector(a, b, 0, 2))
__RM_PD2(unpckhpd, __builtin_shufflevector(a, b, 1, 3))
RM_INL __m128d __rm_shufpd(__m128d a, __m128d b, int i) { __m128d r = { a[i & 1], b[(i >> 1) & 1] }; return r; }
RM_INL __m128d __rm_movhpd(__m128d a, __m128d b) { __m128d r = { a[0], b[0] }; return r; }
RM_INL int __rm_movmskpd(__m128d a) { __m128i v = (__m128i)a; return (v[0] < 0) | (v[1] < 0) << 1; }
#define _mm_addpd(a, b) __rm_addpd(__RMD(a), __RMD(b))
#define _mm_subpd(a, b) __rm_subpd(__RMD(a), __RMD(b))
#define _mm_mulpd(a, b) __rm_mulpd(__RMD(a), __RMD(b))
#define _mm_andpd(a, b) __rm_andpd(__RMD(a), __RMD(b))
#define _mm_orpd(a, b) __rm_orpd(__RMD(a), __RMD(b))
#define _mm_xorpd(a, b) __rm_xorpd(__RMD(a), __RMD(b))
#define _mm_cmpltpd(a, b) __rm_cmpltpd(__RMD(a), __RMD(b))
#define _mm_unpcklpd(a, b) __rm_unpcklpd(__RMD(a), __RMD(b))
#define _mm_unpckhpd(a, b) __rm_unpckhpd(__RMD(a), __RMD(b))
#define _mm_shufpd(a, b, i) __rm_shufpd(__RMD(a), __RMD(b), (int)(i))
#define _mm_movhpd(a, b) __rm_movhpd(__RMD(a), __RMD(b))
#define _mm_movmskpd(a) __rm_movmskpd(__RMD(a))

/* conversions */
RM_INL __m128 __rm_cvtdq2ps(__rm_v4si a) { return __builtin_convertvector(a, __m128); }
RM_INL __m128d __rm_cvtdq2pd(__rm_v4si a) { __m128d r = { (double)a[0], (double)a[1] }; return r; }
RM_INL __m128 __rm_cvtpd2ps(__m128d a) { __m128 r = { (float)a[0], (float)a[1], 0, 0 }; return r; }
RM_INL __m128d __rm_cvtps2pd(__m128 a) { __m128d r = { (double)a[0], (double)a[1] }; return r; }
RM_INL __m128i __rm_cvtps2dq(__m128 a) { __rm_v4si r; for (int i = 0; i < 4; ++i) r[i] = (int)__builtin_rintf(a[i]); return (__m128i)r; }
RM_INL __m128i __rm_cvttps2dq(__m128 a) { return (__m128i)__builtin_convertvector(a, __rm_v4si); }
RM_INL __m128i __rm_cvttpd2dq(__m128d a) { __rm_v4si r = { (int)a[0], (int)a[1], 0, 0 }; return (__m128i)r; }
#define _mm_cvtdq2ps(a) __rm_cvtdq2ps(__RMI(a))
#define _mm_cvtdq2pd(a) __rm_cvtdq2pd(__RMI(a))
#define _mm_cvtpd2ps(a) __rm_cvtpd2ps(__RMD(a))
#define _mm_cvtps2pd(a) __rm_cvtps2pd(__RMV(a))
#define _mm_cvtps2dq(a) __rm_cvtps2dq(__RMV(a))
#define _mm_cvttps2dq(a) __rm_cvttps2dq(__RMV(a))
#define _mm_cvttpd2dq(a) __rm_cvttpd2dq(__RMD(a))
#define _mm_cvtss_si32(a) __builtin_ia32_cvtss2si(__RMV(a))
#define _mm_cvtss_si64(a) __builtin_ia32_cvtss2si64(__RMV(a))
#define _mm_cvtsd_si32(a) __builtin_ia32_cvtsd2si(__RMD(a))
#define _mm_cvtsd_si64(a) __builtin_ia32_cvtsd2si64(__RMD(a))

#define _mm_cvttss_si32(a) __builtin_ia32_cvttss2si(__RMV(a))
#define _mm_cvttss_si64(a) __builtin_ia32_cvttss2si64(__RMV(a))
#define _mm_cvttsd_si32(a) __builtin_ia32_cvttsd2si(__RMD(a))
#define _mm_cvttsd_si64(a) __builtin_ia32_cvttsd2si64(__RMD(a))

/* integer */
#define __RM_PI2(name, T, expr) RM_INL __m128i __rm_##name(__m128i a_, __m128i b_) { T a = (T)a_, b = (T)b_; return (__m128i)(expr); }
__RM_PI2(paddd, __rm_v4si, a + b)
__RM_PI2(paddq, __m128i, a + b)
__RM_PI2(psubd, __rm_v4si, a - b)
__RM_PI2(psubq, __m128i, a - b)
__RM_PI2(psubw, __rm_v8hi, a - b)
__RM_PI2(pand, __m128i, a & b)
__RM_PI2(pandn, __m128i, ~a & b)
__RM_PI2(por, __m128i, a | b)
__RM_PI2(pxor, __m128i, a ^ b)
__RM_PI2(pcmpeqd, __rm_v4si, a == b)
__RM_PI2(pcmpgtd, __rm_v4si, a > b)
__RM_PI2(pmulld, __rm_v4si, a * b)
__RM_PI2(pminsd, __rm_v4si, (a & (a < b)) | (b & ~(a < b)))
__RM_PI2(punpcklbw, __rm_v16qi, __builtin_shufflevector(a, b, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23))
__RM_PI2(punpcklwd, __rm_v8hi, __builtin_shufflevector(a, b, 0, 8, 1, 9, 2, 10, 3, 11))
__RM_PI2(punpckhwd, __rm_v8hi, __builtin_shufflevector(a, b, 4, 12, 5, 13, 6, 14, 7, 15))
__RM_PI2(punpckldq, __rm_v4si, __builtin_shufflevector(a, b, 0, 4, 1, 5))
__RM_PI2(punpckhdq, __rm_v4si, __builtin_shufflevector(a, b, 2, 6, 3, 7))
__RM_PI2(punpcklqdq, __m128i, __builtin_shufflevector(a, b, 0, 2))
RM_INL __m128i __rm_pmuludq(__m128i a, __m128i b) { __rm_v4su x = (__rm_v4su)a, y = (__rm_v4su)b; __rm_v2du r = { (unsigned long long)x[0] * y[0], (unsigned long long)x[2] * y[2] }; return (__m128i)r; }
RM_INL __m128i __rm_pmuldq(__m128i a, __m128i b) { __rm_v4si x = (__rm_v4si)a, y = (__rm_v4si)b; __m128i r = { (long long)x[0] * y[0], (long long)x[2] * y[2] }; return r; }
RM_INL __m128i __rm_packssdw(__m128i a, __m128i b) { __rm_v4si x = (__rm_v4si)a, y = (__rm_v4si)b; __rm_v8hi r; for (int i = 0; i < 4; ++i) { int u = x[i], v = y[i]; r[i] = (short)(u > 32767 ? 32767 : u < -32768 ? -32768 : u); r[i + 4] = (short)(v > 32767 ? 32767 : v < -32768 ? -32768 : v); } return (__m128i)r; }
RM_INL __m128i __rm_packuswb(__m128i a, __m128i b) { __rm_v8hi x = (__rm_v8hi)a, y = (__rm_v8hi)b; __rm_v16qu r; for (int i = 0; i < 8; ++i) { int u = x[i], v = y[i]; r[i] = (unsigned char)(u > 255 ? 255 : u < 0 ? 0 : u); r[i + 8] = (unsigned char)(v > 255 ? 255 : v < 0 ? 0 : v); } return (__m128i)r; }
RM_INL __m128i __rm_pshufd(__m128i a, int i) { __rm_v4si x = (__rm_v4si)a, r = { x[i & 3], x[(i >> 2) & 3], x[(i >> 4) & 3], x[(i >> 6) & 3] }; return (__m128i)r; }
RM_INL __m128i __rm_pshuflw(__m128i a, int i) { __rm_v8hi x = (__rm_v8hi)a, r = x; for (int k = 0; k < 4; ++k) r[k] = x[(i >> (2 * k)) & 3]; return (__m128i)r; }
RM_INL __m128i __rm_pshufhw(__m128i a, int i) { __rm_v8hi x = (__rm_v8hi)a, r = x; for (int k = 0; k < 4; ++k) r[4 + k] = x[4 + ((i >> (2 * k)) & 3)]; return (__m128i)r; }
RM_INL __m128i __rm_pslld(__m128i a, unsigned long long n) { return n > 31 ? (__m128i){ 0, 0 } : (__m128i)((__rm_v4su)a << (unsigned)n); }
RM_INL __m128i __rm_psrld(__m128i a, unsigned long long n) { return n > 31 ? (__m128i){ 0, 0 } : (__m128i)((__rm_v4su)a >> (unsigned)n); }
RM_INL __m128i __rm_psrad(__m128i a, unsigned long long n) { return (__m128i)((__rm_v4si)a >> (int)(n > 31 ? 31 : n)); }
RM_INL __m128i __rm_psraw(__m128i a, unsigned long long n) { return (__m128i)((__rm_v8hi)a >> (short)(n > 15 ? 15 : n)); }
RM_INL __m128i __rm_psllq(__m128i a, unsigned long long n) { return n > 63 ? (__m128i){ 0, 0 } : (__m128i)((__rm_v2du)a << n); }
RM_INL __m128i __rm_psrlq(__m128i a, unsigned long long n) { return n > 63 ? (__m128i){ 0, 0 } : (__m128i)((__rm_v2du)a >> n); }
RM_INL __m128i __rm_pslldq(__m128i a, unsigned long long n) { __rm_v16qu x = (__rm_v16qu)a, r = { 0 }; for (unsigned k = 0; k < 16; ++k) if (k >= n) r[k] = x[k - n]; return (__m128i)r; }
RM_INL __m128i __rm_psrldq(__m128i a, unsigned long long n) { __rm_v16qu x = (__rm_v16qu)a, r = { 0 }; for (unsigned k = 0; k < 16; ++k) if (k + n < 16) r[k] = x[k + n]; return (__m128i)r; }
RM_INL int __rm_pextrw(__m128i a, int i) { return ((__rm_v8hu)a)[i & 7]; }
RM_INL __m128i __rm_pinsrw(__m128i a, unsigned long long x, int i) { __rm_v8hu r = (__rm_v8hu)a; r[i & 7] = (unsigned short)x; return (__m128i)r; }
RM_INL __m128i __rm_pmovsxdq(__m128i a) { __rm_v4si x = (__rm_v4si)a; __m128i r = { x[0], x[1] }; return r; }
RM_INL __m128i __rm_pmovsxwd(__m128i a) { __rm_v8hi x = (__rm_v8hi)a; __rm_v4si r = { x[0], x[1], x[2], x[3] }; return (__m128i)r; }
RM_INL __m128i __rm_pmovzxwd(__m128i a) { __rm_v8hu x = (__rm_v8hu)a; __rm_v4si r = { x[0], x[1], x[2], x[3] }; return (__m128i)r; }
#define _mm_paddd(a, b) __rm_paddd(__RML(a), __RML(b))
#define _mm_paddq(a, b) __rm_paddq(__RML(a), __RML(b))
#define _mm_psubd(a, b) __rm_psubd(__RML(a), __RML(b))
#define _mm_psubq(a, b) __rm_psubq(__RML(a), __RML(b))
#define _mm_psubw(a, b) __rm_psubw(__RML(a), __RML(b))
#define _mm_pand(a, b) __rm_pand(__RML(a), __RML(b))
#define _mm_pandn(a, b) __rm_pandn(__RML(a), __RML(b))
#define _mm_por(a, b) __rm_por(__RML(a), __RML(b))
#define _mm_pxor(a, b) __rm_pxor(__RML(a), __RML(b))
#define _mm_pcmpeqd(a, b) __rm_pcmpeqd(__RML(a), __RML(b))
#define _mm_pcmpgtd(a, b) __rm_pcmpgtd(__RML(a), __RML(b))
#define _mm_pmulld(a, b) __rm_pmulld(__RML(a), __RML(b))
#define _mm_pminsd(a, b) __rm_pminsd(__RML(a), __RML(b))
#define _mm_pmuludq(a, b) __rm_pmuludq(__RML(a), __RML(b))
#define _mm_pmuldq(a, b) __rm_pmuldq(__RML(a), __RML(b))
#define _mm_packssdw(a, b) __rm_packssdw(__RML(a), __RML(b))
#define _mm_packuswb(a, b) __rm_packuswb(__RML(a), __RML(b))
#define _mm_punpcklbw(a, b) __rm_punpcklbw(__RML(a), __RML(b))
#define _mm_punpcklwd(a, b) __rm_punpcklwd(__RML(a), __RML(b))
#define _mm_punpckhwd(a, b) __rm_punpckhwd(__RML(a), __RML(b))
#define _mm_punpckldq(a, b) __rm_punpckldq(__RML(a), __RML(b))
#define _mm_punpckhdq(a, b) __rm_punpckhdq(__RML(a), __RML(b))
#define _mm_punpcklqdq(a, b) __rm_punpcklqdq(__RML(a), __RML(b))
/* AVX loads and stores of the lanes a mask selects, on the 16-byte halves dc splits a ymm register into (written out: the tree is
 * built without -mavx) */
RM_INL __m128 __rm_maskload4(const void *p, __m128i m) { __rm_v4si k = (__rm_v4si)m, r = { 0, 0, 0, 0 }; for (int i = 0; i < 4; ++i) if (k[i] < 0) r[i] = ((const int *)p)[i]; return (__m128)r; }
RM_INL __m128 __rm_maskload8(const void *p, __m128i m) { __rm_v4si k = (__rm_v4si)m, r = { 0, 0, 0, 0 }; for (int i = 0; i < 4; ++i) if (k[i | 1] < 0) r[i] = ((const int *)p)[i]; return (__m128)r; }
RM_INL void __rm_maskstore4(void *p, __m128i m, __m128 v) { __rm_v4si k = (__rm_v4si)m, x = (__rm_v4si)v; for (int i = 0; i < 4; ++i) if (k[i] < 0) ((int *)p)[i] = x[i]; }
RM_INL void __rm_maskstore8(void *p, __m128i m, __m128 v) { __rm_v4si k = (__rm_v4si)m, x = (__rm_v4si)v; for (int i = 0; i < 4; ++i) if (k[i | 1] < 0) ((int *)p)[i] = x[i]; }
#define __rm_maskload_ps(p, m) __rm_maskload4((const void *)(p), __RML(m))
#define __rm_maskload_epi32(p, m) __rm_maskload4((const void *)(p), __RML(m))
#define __rm_maskload_pd(p, m) __rm_maskload8((const void *)(p), __RML(m))
#define __rm_maskload_epi64(p, m) __rm_maskload8((const void *)(p), __RML(m))
#define __rm_maskstore_ps(p, m, v) __rm_maskstore4((void *)(p), __RML(m), __RMV(v))
#define __rm_maskstore_epi32(p, m, v) __rm_maskstore4((void *)(p), __RML(m), __RMV(v))
#define __rm_maskstore_pd(p, m, v) __rm_maskstore8((void *)(p), __RML(m), __RMV(v))
#define __rm_maskstore_epi64(p, m, v) __rm_maskstore8((void *)(p), __RML(m), __RMV(v))
#define _mm_pshufd(a, i) __rm_pshufd(__RML(a), (int)(i))
#define _mm_pshuflw(a, i) __rm_pshuflw(__RML(a), (int)(i))
#define _mm_pshufhw(a, i) __rm_pshufhw(__RML(a), (int)(i))
#define _mm_pslld(a, n) __rm_pslld(__RML(a), __RM_SHIFTN(n))
#define _mm_psrld(a, n) __rm_psrld(__RML(a), __RM_SHIFTN(n))
#define _mm_psrad(a, n) __rm_psrad(__RML(a), __RM_SHIFTN(n))
#define _mm_psraw(a, n) __rm_psraw(__RML(a), __RM_SHIFTN(n))
#define _mm_psllq(a, n) __rm_psllq(__RML(a), __RM_SHIFTN(n))
#define _mm_psrlq(a, n) __rm_psrlq(__RML(a), __RM_SHIFTN(n))
#define _mm_pslldq(a, n) __rm_pslldq(__RML(a), __RM_SHIFTN(n))
#define _mm_psrldq(a, n) __rm_psrldq(__RML(a), __RM_SHIFTN(n))
#define _mm_pextrw(a, i) __rm_pextrw(__RML(a), (int)(i))
#define _mm_pinsrw(a, x, i) __rm_pinsrw(__RML(a), (unsigned long long)(x), (int)(i))
#define _mm_pmovsxdq(a) __rm_pmovsxdq(__RML(a))
#define _mm_pmovsxwd(a) __rm_pmovsxwd(__RML(a))
#define _mm_pmovzxwd(a) __rm_pmovzxwd(__RML(a))

/* vfmadd / vfmsub / vfnmadd / vfnmsub (132 213 231; ss sd ps pd) as dc prints them, `_mm_<mnemonic>(dst, src2, src3)`: dst is the
 * first operand of the product form; a scalar form keeps dst's upper lanes */
RM_INL __m128 __rm_fmadd132ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((a[0]), c[0], b[0]); return r; }
#define _mm_fmadd132ss(a, b, c) __rm_fmadd132ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd132sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((a[0]), c[0], b[0]); return (__m128)r; }
#define _mm_fmadd132sd(a, b, c) __rm_fmadd132sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd132ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((a[0]), c[0], b[0]); r[1] = __builtin_fmaf((a[1]), c[1], b[1]); r[2] = __builtin_fmaf((a[2]), c[2], b[2]); r[3] = __builtin_fmaf((a[3]), c[3], b[3]); return r; }
#define _mm_fmadd132ps(a, b, c) __rm_fmadd132ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd132pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((a[0]), c[0], b[0]); r[1] = __builtin_fma((a[1]), c[1], b[1]); return (__m128)r; }
#define _mm_fmadd132pd(a, b, c) __rm_fmadd132pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd213ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((b[0]), a[0], c[0]); return r; }
#define _mm_fmadd213ss(a, b, c) __rm_fmadd213ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd213sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((b[0]), a[0], c[0]); return (__m128)r; }
#define _mm_fmadd213sd(a, b, c) __rm_fmadd213sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd213ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((b[0]), a[0], c[0]); r[1] = __builtin_fmaf((b[1]), a[1], c[1]); r[2] = __builtin_fmaf((b[2]), a[2], c[2]); r[3] = __builtin_fmaf((b[3]), a[3], c[3]); return r; }
#define _mm_fmadd213ps(a, b, c) __rm_fmadd213ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd213pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((b[0]), a[0], c[0]); r[1] = __builtin_fma((b[1]), a[1], c[1]); return (__m128)r; }
#define _mm_fmadd213pd(a, b, c) __rm_fmadd213pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd231ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((b[0]), c[0], a[0]); return r; }
#define _mm_fmadd231ss(a, b, c) __rm_fmadd231ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd231sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((b[0]), c[0], a[0]); return (__m128)r; }
#define _mm_fmadd231sd(a, b, c) __rm_fmadd231sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd231ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((b[0]), c[0], a[0]); r[1] = __builtin_fmaf((b[1]), c[1], a[1]); r[2] = __builtin_fmaf((b[2]), c[2], a[2]); r[3] = __builtin_fmaf((b[3]), c[3], a[3]); return r; }
#define _mm_fmadd231ps(a, b, c) __rm_fmadd231ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmadd231pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((b[0]), c[0], a[0]); r[1] = __builtin_fma((b[1]), c[1], a[1]); return (__m128)r; }
#define _mm_fmadd231pd(a, b, c) __rm_fmadd231pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub132ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((a[0]), c[0], -b[0]); return r; }
#define _mm_fmsub132ss(a, b, c) __rm_fmsub132ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub132sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((a[0]), c[0], -b[0]); return (__m128)r; }
#define _mm_fmsub132sd(a, b, c) __rm_fmsub132sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub132ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((a[0]), c[0], -b[0]); r[1] = __builtin_fmaf((a[1]), c[1], -b[1]); r[2] = __builtin_fmaf((a[2]), c[2], -b[2]); r[3] = __builtin_fmaf((a[3]), c[3], -b[3]); return r; }
#define _mm_fmsub132ps(a, b, c) __rm_fmsub132ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub132pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((a[0]), c[0], -b[0]); r[1] = __builtin_fma((a[1]), c[1], -b[1]); return (__m128)r; }
#define _mm_fmsub132pd(a, b, c) __rm_fmsub132pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub213ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((b[0]), a[0], -c[0]); return r; }
#define _mm_fmsub213ss(a, b, c) __rm_fmsub213ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub213sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((b[0]), a[0], -c[0]); return (__m128)r; }
#define _mm_fmsub213sd(a, b, c) __rm_fmsub213sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub213ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((b[0]), a[0], -c[0]); r[1] = __builtin_fmaf((b[1]), a[1], -c[1]); r[2] = __builtin_fmaf((b[2]), a[2], -c[2]); r[3] = __builtin_fmaf((b[3]), a[3], -c[3]); return r; }
#define _mm_fmsub213ps(a, b, c) __rm_fmsub213ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub213pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((b[0]), a[0], -c[0]); r[1] = __builtin_fma((b[1]), a[1], -c[1]); return (__m128)r; }
#define _mm_fmsub213pd(a, b, c) __rm_fmsub213pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub231ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((b[0]), c[0], -a[0]); return r; }
#define _mm_fmsub231ss(a, b, c) __rm_fmsub231ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub231sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((b[0]), c[0], -a[0]); return (__m128)r; }
#define _mm_fmsub231sd(a, b, c) __rm_fmsub231sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub231ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf((b[0]), c[0], -a[0]); r[1] = __builtin_fmaf((b[1]), c[1], -a[1]); r[2] = __builtin_fmaf((b[2]), c[2], -a[2]); r[3] = __builtin_fmaf((b[3]), c[3], -a[3]); return r; }
#define _mm_fmsub231ps(a, b, c) __rm_fmsub231ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fmsub231pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma((b[0]), c[0], -a[0]); r[1] = __builtin_fma((b[1]), c[1], -a[1]); return (__m128)r; }
#define _mm_fmsub231pd(a, b, c) __rm_fmsub231pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd132ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(a[0]), c[0], b[0]); return r; }
#define _mm_fnmadd132ss(a, b, c) __rm_fnmadd132ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd132sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(a[0]), c[0], b[0]); return (__m128)r; }
#define _mm_fnmadd132sd(a, b, c) __rm_fnmadd132sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd132ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(a[0]), c[0], b[0]); r[1] = __builtin_fmaf(-(a[1]), c[1], b[1]); r[2] = __builtin_fmaf(-(a[2]), c[2], b[2]); r[3] = __builtin_fmaf(-(a[3]), c[3], b[3]); return r; }
#define _mm_fnmadd132ps(a, b, c) __rm_fnmadd132ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd132pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(a[0]), c[0], b[0]); r[1] = __builtin_fma(-(a[1]), c[1], b[1]); return (__m128)r; }
#define _mm_fnmadd132pd(a, b, c) __rm_fnmadd132pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd213ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(b[0]), a[0], c[0]); return r; }
#define _mm_fnmadd213ss(a, b, c) __rm_fnmadd213ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd213sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(b[0]), a[0], c[0]); return (__m128)r; }
#define _mm_fnmadd213sd(a, b, c) __rm_fnmadd213sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd213ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(b[0]), a[0], c[0]); r[1] = __builtin_fmaf(-(b[1]), a[1], c[1]); r[2] = __builtin_fmaf(-(b[2]), a[2], c[2]); r[3] = __builtin_fmaf(-(b[3]), a[3], c[3]); return r; }
#define _mm_fnmadd213ps(a, b, c) __rm_fnmadd213ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd213pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(b[0]), a[0], c[0]); r[1] = __builtin_fma(-(b[1]), a[1], c[1]); return (__m128)r; }
#define _mm_fnmadd213pd(a, b, c) __rm_fnmadd213pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd231ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(b[0]), c[0], a[0]); return r; }
#define _mm_fnmadd231ss(a, b, c) __rm_fnmadd231ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd231sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(b[0]), c[0], a[0]); return (__m128)r; }
#define _mm_fnmadd231sd(a, b, c) __rm_fnmadd231sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd231ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(b[0]), c[0], a[0]); r[1] = __builtin_fmaf(-(b[1]), c[1], a[1]); r[2] = __builtin_fmaf(-(b[2]), c[2], a[2]); r[3] = __builtin_fmaf(-(b[3]), c[3], a[3]); return r; }
#define _mm_fnmadd231ps(a, b, c) __rm_fnmadd231ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmadd231pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(b[0]), c[0], a[0]); r[1] = __builtin_fma(-(b[1]), c[1], a[1]); return (__m128)r; }
#define _mm_fnmadd231pd(a, b, c) __rm_fnmadd231pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub132ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(a[0]), c[0], -b[0]); return r; }
#define _mm_fnmsub132ss(a, b, c) __rm_fnmsub132ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub132sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(a[0]), c[0], -b[0]); return (__m128)r; }
#define _mm_fnmsub132sd(a, b, c) __rm_fnmsub132sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub132ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(a[0]), c[0], -b[0]); r[1] = __builtin_fmaf(-(a[1]), c[1], -b[1]); r[2] = __builtin_fmaf(-(a[2]), c[2], -b[2]); r[3] = __builtin_fmaf(-(a[3]), c[3], -b[3]); return r; }
#define _mm_fnmsub132ps(a, b, c) __rm_fnmsub132ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub132pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(a[0]), c[0], -b[0]); r[1] = __builtin_fma(-(a[1]), c[1], -b[1]); return (__m128)r; }
#define _mm_fnmsub132pd(a, b, c) __rm_fnmsub132pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub213ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(b[0]), a[0], -c[0]); return r; }
#define _mm_fnmsub213ss(a, b, c) __rm_fnmsub213ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub213sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(b[0]), a[0], -c[0]); return (__m128)r; }
#define _mm_fnmsub213sd(a, b, c) __rm_fnmsub213sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub213ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(b[0]), a[0], -c[0]); r[1] = __builtin_fmaf(-(b[1]), a[1], -c[1]); r[2] = __builtin_fmaf(-(b[2]), a[2], -c[2]); r[3] = __builtin_fmaf(-(b[3]), a[3], -c[3]); return r; }
#define _mm_fnmsub213ps(a, b, c) __rm_fnmsub213ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub213pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(b[0]), a[0], -c[0]); r[1] = __builtin_fma(-(b[1]), a[1], -c[1]); return (__m128)r; }
#define _mm_fnmsub213pd(a, b, c) __rm_fnmsub213pd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub231ss(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(b[0]), c[0], -a[0]); return r; }
#define _mm_fnmsub231ss(a, b, c) __rm_fnmsub231ss(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub231sd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(b[0]), c[0], -a[0]); return (__m128)r; }
#define _mm_fnmsub231sd(a, b, c) __rm_fnmsub231sd(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub231ps(__m128 a, __m128 b, __m128 c) { __m128 r = a; r[0] = __builtin_fmaf(-(b[0]), c[0], -a[0]); r[1] = __builtin_fmaf(-(b[1]), c[1], -a[1]); r[2] = __builtin_fmaf(-(b[2]), c[2], -a[2]); r[3] = __builtin_fmaf(-(b[3]), c[3], -a[3]); return r; }
#define _mm_fnmsub231ps(a, b, c) __rm_fnmsub231ps(__RMV(a), __RMV(b), __RMV(c))
RM_INL __m128 __rm_fnmsub231pd(__m128 a0, __m128 b0, __m128 c0) { __m128d a = (__m128d)a0, b = (__m128d)b0, c = (__m128d)c0; __m128d r = a; r[0] = __builtin_fma(-(b[0]), c[0], -a[0]); r[1] = __builtin_fma(-(b[1]), c[1], -a[1]); return (__m128)r; }
#define _mm_fnmsub231pd(a, b, c) __rm_fnmsub231pd(__RMV(a), __RMV(b), __RMV(c))
