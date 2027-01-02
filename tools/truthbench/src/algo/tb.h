/* truthbench hand-written corpus: shared declarations (Apache-2.0, Sopitive / ReverseMe). */
#ifndef TB_H
#define TB_H
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tb_vec3 { float x, y, z; } tb_vec3;
typedef struct tb_mat3 { float m[3][3]; } tb_mat3;

typedef struct tb_packet {
    unsigned version : 3;
    unsigned kind    : 5;
    unsigned urgent  : 1;
    unsigned length  : 12;
    unsigned crc_ok  : 1;
    unsigned spare   : 10;
} tb_packet;

typedef struct tb_node {
    struct tb_node *next;
    struct tb_node *prev;
    int key;
    double weight;
    char name[24];
} tb_node;

typedef struct tb_list { tb_node *head, *tail; size_t count; } tb_list;

typedef int (*tb_cmp_fn)(const void *a, const void *b);
typedef void (*tb_visit_fn)(tb_node *n, void *ctx);

typedef struct tb_hash_entry { const char *key; int value; int used; } tb_hash_entry;
typedef struct tb_hash { tb_hash_entry *slots; size_t cap, len; } tb_hash;

typedef struct tb_stats { double mean, var, min, max; int n; } tb_stats;

enum tb_tok { TK_EOF, TK_NUM, TK_IDENT, TK_PLUS, TK_MINUS, TK_STAR,
              TK_SLASH, TK_LPAREN, TK_RPAREN, TK_COMMA, TK_ERR };

typedef struct tb_lexer {
    const char *src;
    size_t pos;
    enum tb_tok tok;
    double num;
    char ident[32];
} tb_lexer;

/* sort_search.c */
void tb_insertion_sort(int *a, size_t n);
void tb_quick_sort(int *a, int lo, int hi);
void tb_heap_sort(int *a, size_t n);
void tb_merge_sort(int *a, int *tmp, size_t n);
void tb_qsort_generic(void *base, size_t n, size_t sz, tb_cmp_fn cmp);
long tb_binary_search(const int *a, size_t n, int key);
size_t tb_lower_bound(const int *a, size_t n, int key);
int tb_cmp_int(const void *a, const void *b);
int tb_cmp_int_desc(const void *a, const void *b);
int tb_is_sorted(const int *a, size_t n, tb_cmp_fn cmp);
void tb_reverse(int *a, size_t n);
int tb_rotate_left(int *a, size_t n, size_t k);
int tb_kth_smallest(int *a, size_t n, size_t k);
size_t tb_dedupe_sorted(int *a, size_t n);

/* containers.c */
void tb_list_init(tb_list *l);
tb_node *tb_list_push(tb_list *l, int key, double w, const char *name);
int tb_list_remove(tb_list *l, int key);
tb_node *tb_list_find(const tb_list *l, int key);
void tb_list_foreach(tb_list *l, tb_visit_fn fn, void *ctx);
void tb_list_free(tb_list *l);
void tb_list_reverse(tb_list *l);
double tb_list_total_weight(const tb_list *l);
uint32_t tb_hash_str(const char *s);
int tb_hash_init(tb_hash *h, size_t cap);
int tb_hash_put(tb_hash *h, const char *key, int value);
int tb_hash_get(const tb_hash *h, const char *key, int *out);
int tb_hash_del(tb_hash *h, const char *key);
void tb_hash_free(tb_hash *h);
int tb_ring_push(int *buf, int cap, int *head, int *count, int v);
int tb_ring_pop(int *buf, int cap, int *head, int *count, int *out);

/* bits_math.c */
int tb_popcount32(uint32_t v);
int tb_clz64(uint64_t v);
uint32_t tb_reverse_bits(uint32_t v);
uint64_t tb_rotl64(uint64_t v, int s);
uint32_t tb_crc32_update(uint32_t crc, const uint8_t *p, size_t n);
uint32_t tb_fnv1a(const void *data, size_t n);
uint64_t tb_xorshift64(uint64_t *state);
int tb_is_pow2(uint64_t v);
uint32_t tb_next_pow2(uint32_t v);
int64_t tb_gcd(int64_t a, int64_t b);
uint64_t tb_powmod(uint64_t b, uint64_t e, uint64_t m);
int tb_is_prime(uint32_t n);
int tb_sieve(uint8_t *mark, int n);
unsigned tb_packet_encode(const tb_packet *p);
void tb_packet_decode(unsigned w, tb_packet *p);
int tb_packet_valid(const tb_packet *p);
int16_t tb_saturate16(int32_t v);
int tb_sign_extend(uint32_t v, int bits);

/* floats.c */
float tb_vec3_dot(const tb_vec3 *a, const tb_vec3 *b);
void tb_vec3_cross(tb_vec3 *out, const tb_vec3 *a, const tb_vec3 *b);
float tb_vec3_normalize(tb_vec3 *v);
void tb_mat3_mul(tb_mat3 *out, const tb_mat3 *a, const tb_mat3 *b);
void tb_mat3_apply(tb_vec3 *out, const tb_mat3 *m, const tb_vec3 *v);
float tb_mat3_det(const tb_mat3 *m);
double tb_horner(const double *coef, int n, double x);
double tb_newton_sqrt(double x);
double tb_simpson(double (*f)(double), double a, double b, int n);
void tb_stats_compute(tb_stats *s, const double *v, int n);
float tb_lerp(float a, float b, float t);
float tb_clampf(float v, float lo, float hi);
double tb_dist2(double x0, double y0, double x1, double y1);
int tb_float_classify(double d);
float tb_smoothstep(float e0, float e1, float x);
int tb_round_half_even(double d);

/* text_vm.c */
size_t tb_strlen(const char *s);
int tb_strcmp_ci(const char *a, const char *b);
char *tb_strdup_upper(const char *s);
int tb_atoi(const char *s, int *ok);
size_t tb_utf8_encode(uint32_t cp, char *out);
int tb_utf8_decode(const char *s, uint32_t *cp);
size_t tb_split(const char *s, char sep, const char **parts, size_t *lens, size_t max);
int tb_format(char *buf, size_t cap, const char *fmt, ...);
int tb_vformat(char *buf, size_t cap, const char *fmt, va_list ap);
int tb_sum_ints(int count, ...);
double tb_avg_doubles(int count, ...);
void tb_lex_init(tb_lexer *lx, const char *src);
enum tb_tok tb_lex_next(tb_lexer *lx);
double tb_eval_expr(const char *src, int *err);
int tb_vm_run(const uint8_t *code, size_t n, int64_t *stack, int cap);
const char *tb_tok_name(enum tb_tok t);
int tb_classify_char(int c);
int tb_month_days(int month, int year);
const char *tb_weekday_name(int d);
int tb_roman_to_int(const char *s);
size_t tb_int_to_roman(int v, char *out);
void tb_caesar(char *s, int shift);
int tb_levenshtein(const char *a, const char *b);
int tb_match_glob(const char *pat, const char *s);

/* cxx_shapes.cpp: extern "C" entry points */
int tb_cxx_run(int seed);

#ifdef __cplusplus
}
#endif
#endif
