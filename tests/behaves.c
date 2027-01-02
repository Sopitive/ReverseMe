// tests/behaves.c -- a small program of many different functions, built several ways by tests/behaves.sh. -DEXPORT=... gives each one a name.
#ifdef EXPORT
#define API EXPORT
#else
#define API static
#endif
#define KEEP __attribute__((noinline)) API
typedef unsigned u32; typedef unsigned char u8; typedef unsigned long long u64;
int _fltused;
struct item { struct item *next, *prev; u32 id, flags; u64 weight; char name[24]; float x, y; short kind, rank; };
struct list { struct item *head, *tail; u32 count, limit; u64 total; struct item *last_hit; };
struct buf { u8 *data; u32 len, cap, pos, bits, nbits, error; };
static struct list g_all; static u32 g_serial, g_errors; static u8 g_table[256];
static u32 rol(u32 v, int n) { return v << n | v >> (32 - n); }
static u32 fail(struct buf *b, u32 code) { b->error = code; g_errors += code; return 0; }

KEEP void item_init(struct item *i, u32 id, u32 flags) { i->next = i->prev = 0; i->id = id * 16 + 3; i->flags = flags | 0x80; i->weight = 100; i->kind = 7; i->rank = -1; i->x = 1.5f; i->y = -2.0f; for (int k = 0; k < 24; ++k) i->name[k] = 0; }
KEEP void item_link(struct list *l, struct item *i) { i->prev = l->tail; i->next = 0; if (l->tail) l->tail->next = i; else l->head = i; l->tail = i; l->count++; l->total += i->weight; }
KEEP void item_unlink(struct list *l, struct item *i) { if (i->prev) i->prev->next = i->next; else l->head = i->next; if (i->next) i->next->prev = i->prev; else l->tail = i->prev; l->count--; l->total -= i->weight; i->next = i->prev = 0; }
KEEP struct item *list_find(struct list *l, u32 id) { int n = 0; for (struct item *i = l->head; i && n < 50; i = i->next, ++n) if (i->id == id) { l->last_hit = i; return i; } l->last_hit = 0; return 0; }
KEEP u64 list_weight(struct list *l, u32 mask) { u64 w = 0; int n = 0; for (struct item *i = l->head; i && n < 40; i = i->next, ++n) if (i->flags & mask) w += i->weight * 3 + i->rank; return w; }
KEEP int item_rename(struct item *i, const char *s) { int k = 0; while (k < 23 && s[k]) { i->name[k] = s[k] >= 'a' && s[k] <= 'z' ? s[k] - 32 : s[k]; ++k; } i->name[k] = 0; i->flags |= 4; return k; }
KEEP void item_move(struct item *i, float dx, float dy) { i->x += dx * 2.0f; i->y = i->y * 0.5f + dy; i->flags ^= 0x100; }
KEEP u32 hash_bytes(const u8 *p, u32 n) { u32 h = 2166136261u; n &= 63; for (u32 i = 0; i < n; ++i) h = (h ^ p[i]) * 16777619u; return h; }
KEEP u32 adler(const u8 *p, u32 n) { u32 a = 1, b = 0; n &= 127; while (n--) { a = (a + *p++) % 65521; b = (b + a) % 65521; } return b << 16 | a; }
KEEP u32 mix3(u32 a, u32 b, u32 c) { a -= c; a ^= rol(c, 4); c += b; b -= a; b ^= rol(a, 6); a += c; c -= b; c ^= rol(b, 8); return a ^ b ^ c; }
KEEP void buf_reset(struct buf *b, u8 *mem, u32 cap) { b->data = mem; b->cap = cap; b->len = b->pos = b->bits = b->nbits = b->error = 0; }
KEEP u32 buf_put8(struct buf *b, u32 v) { if (b->len >= b->cap) return fail(b, 11); b->data[b->len++] = (u8)v; return 1; }
KEEP u32 buf_put32(struct buf *b, u32 v) { if (b->len + 4 > b->cap) return fail(b, 12); for (int i = 0; i < 4; ++i) b->data[b->len++] = (u8)(v >> (24 - 8 * i)); return 4; }
KEEP u32 buf_get16(struct buf *b) { if (b->pos + 2 > b->len) return fail(b, 13); u32 v = b->data[b->pos] | b->data[b->pos + 1] << 8; b->pos += 2; return v; }
KEEP u32 buf_get_bits(struct buf *b, u32 n) { n &= 15; while (b->nbits < n) { if (b->pos >= b->len) return fail(b, 14); b->bits |= (u32)b->data[b->pos++] << (b->nbits & 31); b->nbits += 8; } u32 v = b->bits & ((1u << n) - 1); b->bits >>= n; b->nbits -= n; return v; }
KEEP void buf_xor(struct buf *b, u32 key) { u32 n = b->len & 31; for (u32 i = 0; i < n; ++i) { b->data[i] ^= (u8)key; key = key * 5 + 1; } b->pos = key; }
KEEP int parse_int(const char *s, int *out) { int neg = 0, v = 0, k = 0; while (*s == ' ') ++s; if (*s == '-') { neg = 1; ++s; } while (*s >= '0' && *s <= '9' && k < 9) { v = v * 10 + *s++ - '0'; ++k; } *out = neg ? -v : v; return k; }
KEEP int parse_hex(const char *s, u64 *out) { u64 v = 0; int k = 0; for (; k < 16; ++k) { int c = s[k] | 32, d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 87 : -1; if (d < 0) break; v = v << 4 | d; } *out = v; return k; }
KEEP int count_words(const char *s) { int n = 0, in = 0, k = 0; for (; s[k] && k < 200; ++k) { int w = s[k] > ' '; n += w && !in; in = w; } return n * 1000 + k; }
KEEP char *skip_quoted(char *s, char *out) { int k = 0; if (*s != '"') return 0; for (++s; *s && *s != '"' && k < 60; ++s) { if (*s == '\\' && s[1]) ++s; out[k++] = *s; } out[k] = 0; return *s ? s + 1 : 0; }
KEEP void sort5(int *v) { for (int i = 1; i < 5; ++i) { int x = v[i], j = i; while (j && v[j - 1] > x) { v[j] = v[j - 1]; --j; } v[j] = x; } }
KEEP void mat_mul(float *o, const float *a, const float *b) { for (int i = 0; i < 3; ++i) for (int j = 0; j < 3; ++j) o[i * 3 + j] = a[i * 3] * b[j] + a[i * 3 + 1] * b[j + 3] + a[i * 3 + 2] * b[j + 6]; }
KEEP void vec_cross(float *o, const float *a, const float *b) { float x = a[1] * b[2] - a[2] * b[1], y = a[2] * b[0] - a[0] * b[2]; o[2] = a[0] * b[1] - a[1] * b[0]; o[0] = x; o[1] = y; }
KEEP void table_init(u32 seed) { for (int i = 0; i < 256; ++i) { g_table[i] = (u8)(seed >> 3); seed = seed * 69069 + 5; } g_serial = seed; }
KEEP u32 table_lookup(const u8 *p) { return g_table[p[0]] + g_table[p[1]] * 2u + g_serial * 7 + p[3]; }
KEEP void item_register(struct item *i, u32 flags) { item_init(i, ++g_serial, flags); item_link(&g_all, i); }
KEEP int item_retire(struct item *i) { if (!(i->flags & 1)) return -3; item_unlink(&g_all, i); i->flags = 0xDEAD; return (int)g_all.count; }
KEEP u32 pack_item(struct buf *b, struct item *i) { u32 n = buf_put32(b, i->id) + buf_put8(b, i->flags) + buf_put32(b, (u32)i->weight); return n == 9 ? n : 0; }
KEEP int unpack_item(struct buf *b, struct item *i) { i->id = buf_get16(b); i->flags = buf_get_bits(b, 5); i->rank = (short)buf_get16(b); return b->error ? -1 : 0; }
KEEP int compare_items(const struct item *a, const struct item *b) { if (a->kind != b->kind) return a->kind < b->kind ? -1 : 1; if (a->weight != b->weight) return a->weight < b->weight ? -2 : 2; for (int k = 0; k < 24; ++k) if (a->name[k] != b->name[k]) return a->name[k] - b->name[k]; return 0; }
KEEP void clamp_all(int *v, int lo, int hi) { for (int i = 0; i < 8; ++i) { if (v[i] < lo) v[i] = lo; if (v[i] > hi) v[i] = hi; } }
KEEP u64 isqrt(u64 v) { u64 r = 0, bit = 1ull << 40; while (bit > v) bit >>= 2; while (bit) { if (v >= r + bit) { v -= r + bit; r = (r >> 1) + bit; } else r >>= 1; bit >>= 2; } return r; }
KEEP void rle(const u8 *s, u8 *o) { int k = 0, w = 0; while (k < 40) { int n = 1; while (k + n < 40 && s[k + n] == s[k] && n < 9) ++n; o[w++] = (u8)n; o[w++] = s[k]; k += n; } o[w] = 0xFF; }
KEEP void utf8_put(u8 *o, u32 c) { if (c < 0x80) { o[0] = c; o[1] = 0; } else if (c < 0x800) { o[0] = 0xC0 | c >> 6; o[1] = 0x80 | (c & 63); o[2] = 0; } else { o[0] = 0xE0 | (c >> 12 & 15); o[1] = 0x80 | (c >> 6 & 63); o[2] = 0x80 | (c & 63); o[3] = 0; } }
KEEP u32 tiny_zero(void) { return 0; }
KEEP u32 tiny_id(struct item *i) { return i->id; }

void *const keep[] = { item_init, item_link, item_unlink, list_find, list_weight, item_rename, item_move, hash_bytes, adler, mix3, buf_reset, buf_put8, buf_put32, buf_get16, buf_get_bits, buf_xor,
    parse_int, parse_hex, count_words, skip_quoted, sort5, mat_mul, vec_cross, table_init, table_lookup, item_register, item_retire, pack_item, unpack_item, compare_items, clamp_all, isqrt, rle, utf8_put, tiny_zero, tiny_id };
#ifdef _WIN32
int __stdcall DllMain(void *a, unsigned b, void *c) { return keep[(b + 1) & 31] != 0; }
#endif
