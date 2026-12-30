typedef unsigned int u32;
typedef unsigned char u8;
typedef unsigned long long u64;

extern u32 fx_state[8];
u32 fx_checksum(const u8 *p, u32 n);
u32 fx_hash(const u8 *p, u32 n);
u32 fx_gcd(u32 a, u32 b);

static const char fx_err_a[] = "fx: buffer too small";
static const char fx_err_b[] = "fx: bad magic number 0x5AFE1234";

typedef struct fx_ctx { u32 magic, flags, len, pos; u8 buf[64]; } fx_ctx;

void fx_init(fx_ctx *c) {
    u32 i;
    c->magic = 0x5AFE1234u; c->flags = 0; c->len = 0; c->pos = 0;
    for (i = 0; i < 64; ++i) c->buf[i] = 0;
    for (i = 0; i < 8; ++i) fx_state[i] = i * 0x01010101u;
}

__declspec(noinline) static int fx_room(const fx_ctx *c, u32 n) { return c->len + n <= 64; }

int fx_write(fx_ctx *c, const u8 *p, u32 n) {
    u32 i;
    if (c->magic != 0x5AFE1234u) return -2;
    if (!fx_room(c, n)) return -1;
    for (i = 0; i < n; ++i) c->buf[c->len + i] = p[i];
    c->len += n;
    return (int)n;
}

int fx_read(fx_ctx *c, u8 *p, u32 n) {
    u32 i;
    if (c->magic != 0x5AFE1234u) return -2;
    if (c->pos + n > c->len) n = c->len - c->pos;
    for (i = 0; i < n; ++i) p[i] = c->buf[c->pos + i];
    c->pos += n;
    return (int)n;
}

u32 fx_digest(const fx_ctx *c) { return fx_hash(c->buf, c->len) ^ fx_checksum(c->buf, c->len) ^ fx_gcd(c->len, 48); }

const char *fx_error(int code) { return code == -1 ? fx_err_a : code == -2 ? fx_err_b : "fx: ok"; }

u32 fx_sum_state(void) { u32 s = 0, i; for (i = 0; i < 8; ++i) s += fx_state[i]; return s; }

int fx_selftest(void) {
    fx_ctx c; u8 tmp[8]; u32 i; int r;
    fx_init(&c);
    for (i = 0; i < 8; ++i) tmp[i] = (u8)(i * 7 + 1);
    r = fx_write(&c, tmp, 8);
    if (r != 8) return 1;
    if (fx_digest(&c) == 0) return 2;
    return fx_read(&c, tmp, 4) == 4 ? 0 : 3;
}
