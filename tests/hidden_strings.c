/* Built by tests/hidden_strings.sh. Names say what must be found: s_ stack, l_ loop, d_ decoder, neg_ nothing at all.
   The encoded data and the texts come from tests/hidden_strings.py (enc.h). */
#include <stddef.h>
#include "enc.h"
#ifdef __clang__
#define API __declspec(dllexport) __declspec(noinline)
#else   /* gcc otherwise clones the decoders for one caller and drops stores the callee never reads */
#define API __declspec(dllexport) __attribute__((noipa))
#endif
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned u32; typedef unsigned long long u64;
int _fltused; volatile u64 g_sink; u32 g_crc[256]; u8 g_out[4096], g_low[256]; char g_ret[128]; volatile int g_flag;
API void use(const void *p) { g_sink += (u64)p; }
API void *memset(void *d, int c, size_t n) { volatile u8 *p = d; while (n--) *p++ = (u8)c; return d; }
API void *memcpy(void *d, const void *s, size_t n) { volatile u8 *p = d; const u8 *q = s; while (n--) *p++ = *q++; return d; }

API void s_bytes(void) { char b[32]; b[0]='b';b[1]='y';b[2]='t';b[3]='e';b[4]='s';b[5]='.';b[6]='e';b[7]='x';b[8]='a';b[9]='m';b[10]='p';b[11]='l';b[12]='e';b[13]='.';b[14]='c';b[15]='o';b[16]='m';b[17]=0; use(b); }
API void s_volatile(void) { volatile char b[32]; b[0]='V';b[1]='o';b[2]='l';b[3]='a';b[4]='t';b[5]='i';b[6]='l';b[7]='e';b[8]=' ';b[9]='p';b[10]='a';b[11]='r';b[12]='t';b[13]='s';b[14]=0; use((void *)b); }
API void s_wide(void) { u16 b[24]; b[0]='W';b[1]='i';b[2]='d';b[3]='e';b[4]=' ';b[5]='s';b[6]='t';b[7]='a';b[8]='c';b[9]='k';b[10]=' ';b[11]='t';b[12]='e';b[13]='x';b[14]='t';b[15]=0; use(b); }
API void s_pieces(void) { union { volatile u64 q[4]; volatile u32 d[8]; } b; b.q[0]=0x6e69575c3a43ull | (u64)'d' << 48 | (u64)'o' << 56; b.d[2]=0x705c7377; b.d[3]=0x65636569; b.d[4]=0x61642e73; b.d[5]=0x74; use((void *)&b); }
API void s_pointer(volatile char *p) { p[0]='b';p[1]='e';p[2]='h';p[3]='i';p[4]='n';p[5]='d';p[6]=' ';p[7]='p';p[8]='o';p[9]='i';p[10]='n';p[11]='t';p[12]='e';p[13]='r';p[14]=0; }

API void l_xor1(void) { char b[64]; int i; for (i = 0; i < sizeof e_xor1; ++i) b[i] = e_xor1[i] ^ 0x5A; use(b); }
API void l_xorn(void) { static const u8 k[5] = { 0x91, 0x22, 0xE7, 0x08, 0x6D }; char b[64]; int i; for (i = 0; i < sizeof e_xorn; ++i) b[i] = e_xorn[i] ^ k[i % 5]; use(b); }
API void l_add(void) { char b[64]; int i; for (i = 0; i < sizeof e_add; ++i) b[i] = e_add[i] + 0x35; use(b); }
API void l_rot(void) { char b[64]; int i; for (i = 0; i < sizeof e_rot; ++i) b[i] = (u8)(e_rot[i] << 3 | e_rot[i] >> 5); use(b); }
API void l_wide(void) { u16 b[64]; int i; for (i = 0; i < sizeof e_wide / 2; ++i) b[i] = e_wide[i] ^ 0x4B1D; use(b); }
API void l_inplace(void) { int i; for (i = 0; i < sizeof e_inplace; ++i) e_inplace[i] ^= (u8)(0x80 + i); use(e_inplace); }
API void l_behind(int a) { char b[64]; int i; if (a != 77 || g_flag != 3) return; for (i = 0; i < sizeof e_behind; ++i) b[i] = e_behind[i] ^ 0xC3; use(b); }

API void d_xor(char *out, const u8 *in, int n, u8 key) { int i; for (i = 0; i < n; ++i) out[i] = in[i] ^ (u8)(key + i); }
API void c_xor1(void) { char b[64]; d_xor(b, e_d1, sizeof e_d1, 0x11); use(b); }
API void c_xor2(void) { char b[64]; d_xor(b, e_d2, sizeof e_d2, 0xA7); use(b); }
API void c_xor3(int x) { char b[64]; if (x > 4) { d_xor(b, e_d3, sizeof e_d3, 0x3C); use(b); } d_xor(b, e_d4, sizeof e_d4, 0xFE); use(b); }
API char *d_index(int id) { const u8 *p = e_table + e_offs[id]; int n = e_offs[id + 1] - e_offs[id], i; for (i = 0; i < n; ++i) g_ret[i] = (char)(p[i] - 0x61 - i); return g_ret; }
API void c_index(void) { use(d_index(0)); use(d_index(1)); use(d_index(2)); }
API void d_wrapper(char *out, const u8 *in, int n) { d_xor(out, in, n, 0x66); g_sink++; }
API void c_wrapper(void) { char b[64]; d_wrapper(b, e_w1, sizeof e_w1); use(b); d_wrapper(b, e_w2, sizeof e_w2); use(b); }
API void d_rc4(u8 *out, const u8 *in, int n, const char *key, int klen) { u8 s[256]; int i, j = 0, k; for (i = 0; i < 256; ++i) s[i] = (u8)i; for (i = 0; i < 256; ++i) { u8 t = s[i]; j = (j + t + (u8)key[i % klen]) & 255; s[i] = s[j]; s[j] = t; }
  for (i = j = k = 0; k < n; ++k) { u8 t; i = (i + 1) & 255; t = s[i]; j = (j + t) & 255; s[i] = s[j]; s[j] = t; out[k] = in[k] ^ s[(u8)(s[i] + t)]; } }
API void c_rc4(void) { u8 b[64]; d_rc4(b, e_r1, sizeof e_r1, "k3y!", 4); use(b); d_rc4(b, e_r2, sizeof e_r2, "other", 5); use(b); }
API void d_wide(u16 *out, const u16 *in, int n, u16 key) { int i; for (i = 0; i < n; ++i) out[i] = in[i] ^ key; }
API void c_wide(void) { u16 b[64]; d_wide(b, e_dw, sizeof e_dw / 2, 0x7777); use(b); }

API void c_table(void) { static const u8 *const t[3] = { e_t1, e_t2, e_t3 }; static const u8 l[3] = { sizeof e_t1, sizeof e_t2, sizeof e_t3 }; char b[64]; int i; for (i = 0; i < 3; ++i) { d_xor(b, t[i], l[i], 0x51); use(b); } }
API void d_pointed(char *out, const u8 *in, int n) { int i; for (i = 0; i < n; ++i) out[i] = (char)~in[i]; }
void (*volatile g_ptr)(char *, const u8 *, int) = d_pointed;
API void c_pointer(void) { char b[64]; g_ptr(b, e_p, sizeof e_p); use(b); }

API void neg_crctable(void) { u32 i, k, c; for (i = 0; i < 256; ++i) { for (c = i, k = 0; k < 8; ++k) c = c & 1 ? 0xEDB88320u ^ c >> 1 : c >> 1; g_crc[i] = c; } }
API u32 neg_crc(const u8 *p, int n) { u32 c = ~0u; while (n--) c = g_crc[(u8)c ^ *p++] ^ c >> 8; return ~c; }
API void neg_crcuse(void) { g_sink += neg_crc(e_noise, sizeof e_noise) + neg_crc(g_out, 64); }
API int neg_unpack(u8 *d, const u8 *s, int n) { const u8 *e = s + n; u8 *o = d; while (s < e) { int t = *s++, l = t & 15; if (t & 16) { u8 *b = d - 1 - *s++; while (l--) *d++ = *b++; } else while (l-- && s < e) *d++ = *s++; } return (int)(d - o); }
API void neg_unpackuse(void) { g_sink += neg_unpack(g_out, e_noise, sizeof e_noise); }
API void neg_copy(void) { char b[64]; memcpy(b, "ordinary text that is copied", 29); use(b); }
API void neg_number(u32 v, char *o) { int i; for (i = 9; i >= 0; --i) { o[i] = (char)('0' + v % 10); v /= 10; } }
API void neg_numberuse(int v) { char b[16]; neg_number(v, b); use(b); }
API void neg_lower(void) { int i; for (i = 0; i < 256; ++i) g_low[i] = (u8)(i >= 'A' && i <= 'Z' ? i + 32 : i); }
API void neg_mix(void) { u8 b[64]; u32 h = 0x811C9DC5; int i; for (i = 0; i < 64; ++i) { h = (h ^ e_noise[i]) * 16777619u; b[i] = (u8)(h ^ h >> 15); } use(b); }
API void neg_wrongkey(void) { char b[64]; int i; for (i = 0; i < sizeof e_xor1; ++i) b[i] = e_xor1[i] ^ 0x17; use(b); }
API void neg_join(char *o, const char *a, const char *b, int up) { while (*a) *o++ = (char)(*a++ ^ (up & 32)); while (*b) *o++ = (char)(*b++ ^ (up & 32)); *o = 0; }
API void neg_joinuse(void) { char b[64]; neg_join(b, "directory name/", "file name.txt", 0); use(b); }
static u8 g_swapped[] = "plain text whose bytes are swapped in pairs";
API void neg_swap(void) { int i; for (i = 0; i + 1 < (int)sizeof g_swapped; i += 2) { u8 t = g_swapped[i] ^ g_swapped[i + 1]; g_swapped[i] ^= t; g_swapped[i + 1] ^= t; } use(g_swapped); }
API void neg_unknown(const u8 *in) { char b[32]; static const u8 k[16] = { 'n','o','t'^1,'a'^2,' ','t'^3,'e','x'^1,'t','h','e'^2,'r','e',0 }; int i; for (i = 0; i < 14; ++i) b[i] = in[i] ^ k[i] ^ (u8)("\0\0\1\2\0\3\0\1\0\0\2\0\0\0"[i]); use(b); }
API void neg_ints(void) { volatile int b[8]; b[0]=0x3F800000; b[1]=0x40490FDB; b[2]=100; b[3]=0x41200000; b[4]=72; b[5]=33; b[6]=0x42C80000; b[7]=65; use((void *)b); }
int __stdcall DllMain(void *a, unsigned b, void *c) { (void)a; (void)b; (void)c; return 1; }
