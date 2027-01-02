/* truthbench: bit manipulation and integer math (Apache-2.0, Sopitive / ReverseMe). */
#include <string.h>
#include "tb.h"

int tb_popcount32(uint32_t v)
{
    v = v - ((v >> 1) & 0x55555555u);
    v = (v & 0x33333333u) + ((v >> 2) & 0x33333333u);
    v = (v + (v >> 4)) & 0x0F0F0F0Fu;
    return (int)((v * 0x01010101u) >> 24);
}

int tb_clz64(uint64_t v)
{
    if (v == 0) return 64;
    int n = 0;
    if ((v & 0xFFFFFFFF00000000ull) == 0) { n += 32; v <<= 32; }
    if ((v & 0xFFFF000000000000ull) == 0) { n += 16; v <<= 16; }
    if ((v & 0xFF00000000000000ull) == 0) { n += 8; v <<= 8; }
    if ((v & 0xF000000000000000ull) == 0) { n += 4; v <<= 4; }
    if ((v & 0xC000000000000000ull) == 0) { n += 2; v <<= 2; }
    if ((v & 0x8000000000000000ull) == 0) { n += 1; }
    return n;
}

uint32_t tb_reverse_bits(uint32_t v)
{
    v = ((v >> 1) & 0x55555555u) | ((v & 0x55555555u) << 1);
    v = ((v >> 2) & 0x33333333u) | ((v & 0x33333333u) << 2);
    v = ((v >> 4) & 0x0F0F0F0Fu) | ((v & 0x0F0F0F0Fu) << 4);
    v = ((v >> 8) & 0x00FF00FFu) | ((v & 0x00FF00FFu) << 8);
    return (v >> 16) | (v << 16);
}

uint64_t tb_rotl64(uint64_t v, int s)
{
    s &= 63;
    return s ? (v << s) | (v >> (64 - s)) : v;
}

static uint32_t crc_table[256];
static int crc_ready;

static void crc_init(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        crc_table[i] = c;
    }
    crc_ready = 1;
}

uint32_t tb_crc32_update(uint32_t crc, const uint8_t *p, size_t n)
{
    if (!crc_ready) crc_init();
    crc = ~crc;
    while (n--)
        crc = crc_table[(crc ^ *p++) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

uint32_t tb_fnv1a(const void *data, size_t n)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

uint64_t tb_xorshift64(uint64_t *state)
{
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return *state = x;
}

int tb_is_pow2(uint64_t v)
{
    return v && !(v & (v - 1));
}

uint32_t tb_next_pow2(uint32_t v)
{
    if (v <= 1) return 1;
    v--;
    v |= v >> 1; v |= v >> 2; v |= v >> 4; v |= v >> 8; v |= v >> 16;
    return v + 1;
}

int64_t tb_gcd(int64_t a, int64_t b)
{
    if (a < 0) a = -a;
    if (b < 0) b = -b;
    while (b) {
        int64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

uint64_t tb_powmod(uint64_t b, uint64_t e, uint64_t m)
{
    if (m == 1) return 0;
    uint64_t r = 1;
    b %= m;
    while (e) {
        if (e & 1) r = (uint64_t)(((unsigned long long)r * b) % m);
        b = (uint64_t)(((unsigned long long)b * b) % m);
        e >>= 1;
    }
    return r;
}

int tb_is_prime(uint32_t n)
{
    if (n < 2) return 0;
    if (n % 2 == 0) return n == 2;
    if (n % 3 == 0) return n == 3;
    for (uint32_t i = 5; (uint64_t)i * i <= n; i += 6)
        if (n % i == 0 || n % (i + 2) == 0)
            return 0;
    return 1;
}

int tb_sieve(uint8_t *mark, int n)
{
    int count = 0;
    memset(mark, 1, (size_t)n + 1);
    mark[0] = 0;
    if (n >= 1) mark[1] = 0;
    for (int i = 2; i <= n; i++) {
        if (!mark[i]) continue;
        count++;
        for (long long j = (long long)i * i; j <= n; j += i)
            mark[j] = 0;
    }
    return count;
}

unsigned tb_packet_encode(const tb_packet *p)
{
    return (unsigned)p->version | ((unsigned)p->kind << 3) | ((unsigned)p->urgent << 8) |
           ((unsigned)p->length << 9) | ((unsigned)p->crc_ok << 21);
}

void tb_packet_decode(unsigned w, tb_packet *p)
{
    memset(p, 0, sizeof *p);
    p->version = w & 7;
    p->kind = (w >> 3) & 31;
    p->urgent = (w >> 8) & 1;
    p->length = (w >> 9) & 0xFFF;
    p->crc_ok = (w >> 21) & 1;
}

int tb_packet_valid(const tb_packet *p)
{
    if (p->version == 0 || p->version > 4) return 0;
    switch (p->kind) {
    case 1: case 2: case 3:
        return p->length > 0;
    case 7:
        return p->urgent && p->crc_ok;
    case 12:
    case 13:
        return p->length < 512;
    default:
        return 0;
    }
}

int16_t tb_saturate16(int32_t v)
{
    if (v > 32767) return 32767;
    if (v < -32768) return -32768;
    return (int16_t)v;
}

int tb_sign_extend(uint32_t v, int bits)
{
    uint32_t m = 1u << (bits - 1);
    v &= (bits >= 32) ? 0xFFFFFFFFu : ((1u << bits) - 1);
    return (int)((v ^ m) - m);
}
