/* truthbench shim, C only: defs.h defines its helpers only for C++ (in C, __CFADD__ & co. expand to
 * `invalid_operation` and __ROL8__, qmemcpy, COERCE_* do not exist). These are defs.h's C++ helpers
 * written in C, with the same semantics (sizes from the operands, as the templates do). */
#ifndef __cplusplus
#undef __ROL__
#undef __ROR__
#undef __CFSHL__
#undef __CFSHR__
#undef __CFADD__
#undef __CFSUB__
#undef __OFADD__
#undef __OFSUB__
#undef __SETP__
#define TB_MASK(n) ((n) >= 8 ? ~0ULL : ((1ULL << (8 * (n))) - 1))
#define TB_SZ(x, y) (sizeof(x) > sizeof(y) ? sizeof(x) : sizeof(y))
static inline unsigned long long tb_rol(unsigned long long v, int c, int n)
{
    unsigned bits = 8 * n;
    v &= TB_MASK(n);
    c = c >= 0 ? c % bits : bits - (-c % bits);
    return c ? ((v << c) | (v >> (bits - c))) & TB_MASK(n) : v;
}
static inline uint8 __ROL1__(uint8 v, int c) { return (uint8)tb_rol(v, c, 1); }
static inline uint16 __ROL2__(uint16 v, int c) { return (uint16)tb_rol(v, c, 2); }
static inline uint32 __ROL4__(uint32 v, int c) { return (uint32)tb_rol(v, c, 4); }
static inline uint64 __ROL8__(uint64 v, int c) { return (uint64)tb_rol(v, c, 8); }
static inline uint8 __ROR1__(uint8 v, int c) { return (uint8)tb_rol(v, -c, 1); }
static inline uint16 __ROR2__(uint16 v, int c) { return (uint16)tb_rol(v, -c, 2); }
static inline uint32 __ROR4__(uint32 v, int c) { return (uint32)tb_rol(v, -c, 4); }
static inline uint64 __ROR8__(uint64 v, int c) { return (uint64)tb_rol(v, -c, 8); }
#define __ROL__(x, y) ((__typeof__(x))tb_rol((unsigned long long)(x), (y), sizeof(x)))
#define __ROR__(x, y) ((__typeof__(x))tb_rol((unsigned long long)(x), -(y), sizeof(x)))
static inline void *qmemcpy(void *dst, const void *src, size_t cnt)
{
    char *o = (char *)dst;
    const char *i = (const char *)src;
    while (cnt > 0) { *o++ = *i++; --cnt; }
    return dst;
}
static inline int tb_sign(unsigned long long v, int n) { return (int)((v >> (8 * n - 1)) & 1); }
static inline int8 tb_cfadd(unsigned long long x, unsigned long long y, int n)
{ return (x & TB_MASK(n)) > ((x + y) & TB_MASK(n)); }
static inline int8 tb_cfsub(unsigned long long x, unsigned long long y, int n)
{ return (x & TB_MASK(n)) < (y & TB_MASK(n)); }
static inline int8 tb_ofadd(unsigned long long x, unsigned long long y, int n)
{ int sx = tb_sign(x, n); return ((1 ^ sx) ^ tb_sign(y, n)) & (sx ^ tb_sign(x + y, n)); }
static inline int8 tb_ofsub(unsigned long long x, unsigned long long y, int n)
{ int sx = tb_sign(x, n); return (sx ^ tb_sign(y, n)) & (sx ^ tb_sign(x - y, n)); }
static inline int8 tb_parity(unsigned long long v) { return !(__builtin_popcountll(v & 0xFF) & 1); }
#define __CFADD__(x, y) tb_cfadd((unsigned long long)(x), (unsigned long long)(y), TB_SZ(x, y))
#define __CFSUB__(x, y) tb_cfsub((unsigned long long)(x), (unsigned long long)(y), TB_SZ(x, y))
#define __OFADD__(x, y) tb_ofadd((unsigned long long)(long long)(x), (unsigned long long)(long long)(y), TB_SZ(x, y))
#define __OFSUB__(x, y) tb_ofsub((unsigned long long)(long long)(x), (unsigned long long)(long long)(y), TB_SZ(x, y))
#define __SETP__(x, y) tb_parity((unsigned long long)(x) - (unsigned long long)(y))
#define __CFSHL__(x, y) ((int8)((((unsigned long long)(x)) >> (8 * sizeof(x) - (y))) & 1))
#define __CFSHR__(x, y) ((int8)((((unsigned long long)(x)) >> ((y) - 1)) & 1))
#define TB_COERCE(T, v) ({ __typeof__(v) tb_v_ = (v); T tb_t_; __builtin_memcpy(&tb_t_, &tb_v_, sizeof(T)); tb_t_; })
#define COERCE_FLOAT(v) TB_COERCE(float, v)
#define COERCE_DOUBLE(v) TB_COERCE(double, v)
#define COERCE_LONG_DOUBLE(v) TB_COERCE(double, v)
#define COERCE_UNSIGNED_INT(v) TB_COERCE(unsigned int, v)
#define COERCE_UNSIGNED_INT64(v) TB_COERCE(uint64, v)
#define __SETS__(x) ((int8)tb_sign((unsigned long long)(x), sizeof(x)))
static inline int tb_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}
#endif
