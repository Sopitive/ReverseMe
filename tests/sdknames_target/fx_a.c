/* sdknames fixture: a small self-contained "library" (no includes). Compiled twice with different flags by tests/sdknames.sh. */
typedef unsigned int u32;
typedef unsigned char u8;
typedef unsigned long long u64;

static const u32 fx_primes[16] = { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53 };
static const char fx_banner[] = "fixturelib 1.0 (sdknames test)";
u32 fx_state[8];

__declspec(noinline) static u32 fx_rotl(u32 v, int n) { return (v << n) | (v >> (32 - n)); }
u32 fx_rot_public(u32 v) { return fx_rotl(v, 5) ^ fx_rotl(v, 11); }

__declspec(noinline) static u32 fx_mix(u32 a, u32 b, u32 c) {
    a -= b; a -= c; a ^= (c >> 13);
    b -= c; b -= a; b ^= (a << 8);
    c -= a; c -= b; c ^= (b >> 13);
    a -= b; a -= c; a ^= (c >> 12);
    return a ^ b ^ c;
}

u32 fx_checksum(const u8 *p, u32 n) {
    u32 s1 = 1, s2 = 0, i;
    for (i = 0; i < n; ++i) { s1 = (s1 + p[i]) % 65521u; s2 = (s2 + s1) % 65521u; }
    return (s2 << 16) | s1;
}

u32 fx_hash(const u8 *p, u32 n) {
    u32 h = 0x811C9DC5u, i;
    for (i = 0; i < n; ++i) { h ^= p[i]; h *= 16777619u; }
    return fx_mix(h, n, 0x9E3779B9u);
}

u32 fx_is_prime(u32 v) {
    u32 i;
    if (v < 2) return 0;
    for (i = 0; i < 16; ++i) { if (v == fx_primes[i]) return 1; if (v % fx_primes[i] == 0) return 0; }
    for (i = 59; i * i <= v; i += 2) if (v % i == 0) return 0;
    return 1;
}

u32 fx_gcd(u32 a, u32 b) { while (b) { u32 t = a % b; a = b; b = t; } return a; }

u64 fx_powmod(u64 b, u64 e, u64 m) {
    u64 r = 1;
    b %= m;
    while (e) { if (e & 1) r = (r * b) % m; b = (b * b) % m; e >>= 1; }
    return r;
}

void fx_xor_block(u8 *dst, const u8 *a, const u8 *b, u32 n) {
    u32 i;
    for (i = 0; i < n; ++i) dst[i] = (u8)(a[i] ^ b[i]);
}

u32 fx_banner_len(void) { u32 n = 0; while (fx_banner[n]) ++n; return n; }
