// SPDX-License-Identifier: MIT
// Numbers are arrays of 96 words, the lowest first, and are multiplied as Montgomery does it:
// times(x, y) is x * y / R mod N with R = 2^3072. N ends with 64 one bits, so the factor of each
// row is just its lowest word.
//
// Nothing here branches on secret numbers or uses them as an address. What is left: UMULL and UMLAL
// of the Cortex-M3 take 1 or 2 cycles less if an operand is small, so the time of a multiplication
// still tells a little about its numbers. The secret exponent is used for one attempt only.
#include "hk_srp.h"
#include <string.h>
#include "monocypher-ed25519.h"

// WINDOW bits of b are used at a time. TEETH: the exponent of v is cut into 3 parts of SPAN bits,
// which share their squarings; the table for that is made in advance.
enum { N = HK_SRP_WORDS, WINDOW = 3, TEETH = 3, SPAN = 171 };

// The group of RFC 5054, 3072 bits, with the generator 5
static const uint32_t prime[N] = {
    0xffffffff, 0xffffffff, 0xa93ad2ca, 0x4b82d120, 0xe0fd108e, 0x43db5bfc, 0x74e5ab31, 0x08e24fa0,
    0xbad946e2, 0x770988c0, 0x7a615d6c, 0xbbe11757, 0x177b200c, 0x521f2b18, 0x3ec86a64, 0xd8760273,
    0xd98a0864, 0xf12ffa06, 0x1ad2ee6b, 0xcee3d226, 0x4a25619d, 0x1e8c94e0, 0xdb0933d7, 0xabf5ae8c,
    0xa6e1e4c7, 0xb3970f85, 0x5d060c7d, 0x8aea7157, 0x58dbef0a, 0xecfb8504, 0xdf1cba64, 0xa85521ab,
    0x04507a33, 0xad33170d, 0x8aaac42d, 0x15728e5a, 0x98fa0510, 0x15d22618, 0xea956ae5, 0x3995497c,
    0x95581718, 0xde2bcbf6, 0x6f4c52c9, 0xb5c55df0, 0xec07a28f, 0x9b2783a2, 0x180e8603, 0xe39e772c,
    0x2e36ce3b, 0x32905e46, 0xca18217c, 0xf1746c08, 0x4abc9804, 0x670c354e, 0x7096966d, 0x9ed52907,
    0x208552bb, 0x1c62f356, 0xdca3ad96, 0x83655d23, 0xfd24cf5f, 0x69163fa8, 0x1c55d39a, 0x98da4836,
    0xa163bf05, 0xc2007cb8, 0xece45b3d, 0x49286651, 0x7c4b1fe6, 0xae9f2411, 0x5a899fa5, 0xee386bfb,
    0xf406b7ed, 0x0bff5cb6, 0xa637ed6b, 0xf44c42e9, 0x625e7ec6, 0xe485b576, 0x6d51c245, 0x4fe1356d,
    0xf25f1437, 0x302b0a6d, 0xcd3a431b, 0xef9519b3, 0x8e3404dd, 0x514a0879, 0x3b139b22, 0x020bbea6,
    0x8a67cc74, 0x29024e08, 0x80dc1cd1, 0xc4c6628b, 0x2168c234, 0xc90fdaa2, 0xffffffff, 0xffffffff,
};

enum {
    IDLE,
    VERIFIER,
    PUBLIC,
    MAKE_K,
    ADD_K,
    COMB,
    POWER_U,
    ENTER,
    BASE,
    TABLE,
    POWER_B
};  // phase

// ---- Arithmetic ---------------------------------------------------------------------------------

// t[0..n) += a[0..n) * b, returns the carry
#if defined __ARM_ARCH_7M__
static
    __attribute__((noinline)) uint32_t row(uint32_t *t, const uint32_t *a, uint32_t b, uint32_t n) {
    uint32_t c = 0, d, x, y, zero = 0;
#define WORD(c, d)                                                                                 \
    "ldr %[y], [%[t]]\n ldr %[x], [%[a]], #4\n adds " c ", " c ", %[y]\n adc " d                   \
    ", %[z], #0\n umlal " c ", " d ", %[x], %[b]\n str " c ", [%[t]], #4\n"
    for (; n & 3; n--)
        __asm volatile(
            WORD("%[c]", "%[d]") "mov %[c], %[d]\n"
            : [t] "+&r"(t), [a] "+&r"(a), [c] "+&r"(c), [x] "=&r"(x), [y] "=&r"(y), [d] "=&r"(d)
            : [b] "r"(b), [z] "r"(zero)
            : "cc", "memory");
    if (n)
        __asm volatile("1:\n" WORD("%[c]", "%[d]") WORD("%[d]", "%[c]") WORD("%[c]", "%[d]")
                           WORD("%[d]", "%[c]") "subs %[n], %[n], #4\n bne 1b\n"
                       : [t] "+&r"(t), [a] "+&r"(a), [c] "+&r"(c), [n] "+&r"(n), [x] "=&r"(x),
                         [y] "=&r"(y), [d] "=&r"(d)
                       : [b] "r"(b), [z] "r"(zero)
                       : "cc", "memory");
#undef WORD
    return c;
}
#else
static uint32_t row(uint32_t *t, const uint32_t *a, uint32_t b, uint32_t n) {
    uint32_t c = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint64_t v = (uint64_t)a[i] * b + t[i] + c;
        t[i] = v;
        c = v >> 32;
    }
    return c;
}
#endif

// r = x - N if that is not negative or if x has one more bit (top), else r = x
static void subtract_prime(uint32_t *r, const uint32_t *x, uint32_t top) {
    uint32_t borrow = 0;
    for (int i = 0; i < N; i++)
        borrow = ((uint64_t)x[i] - prime[i] - borrow) >> 63;
    uint32_t mask = -(top | (borrow ^ 1));
    borrow = 0;
    for (int i = 0; i < N; i++) {
        uint64_t d = (uint64_t)x[i] - (prime[i] & mask) - borrow;
        r[i] = d;
        borrow = d >> 63;
    }
}

static void reduce(hk_srp_t *s) {  // a = t / R mod N
    uint32_t *t = s->t, top = 0;
    for (int i = 0; i < N; i++) {
        uint64_t v = (uint64_t)t[i + N] + row(t + i, prime, t[i], N) + top;
        t[i + N] = v;
        top = v >> 32;
    }
    subtract_prime(s->a, t + N, top);
}

static void times(hk_srp_t *s, const uint32_t *x) {  // a = a * x / R
    uint32_t *t = s->t;
    memset(t, 0, sizeof s->t);
    for (int i = 0; i < N; i++)
        t[N + i] = row(t + i, s->a, x[i], N);
    reduce(s);
}

static void square(hk_srp_t *s) {  // a = a * a / R
    uint32_t *t = s->t, *a = s->a, bit = 0, c = 0;
    memset(t, 0, sizeof s->t);
    for (int i = 0; i + 1 < N; i++)
        t[N + i] = row(t + 2 * i + 1, a + i + 1, a[i], N - 1 - i);
    for (int i = 0; i < N; i++) {  // twice that, and the squares of the words
        uint64_t q = (uint64_t)a[i] * a[i], v = (uint64_t)(t[2 * i] << 1 | bit) + (uint32_t)q + c;
        bit = t[2 * i] >> 31;
        t[2 * i] = v;
        v = (uint64_t)(t[2 * i + 1] << 1 | bit) + (q >> 32) + (v >> 32);
        bit = t[2 * i + 1] >> 31;
        t[2 * i + 1] = v;
        c = v >> 32;
    }
    reduce(s);
}

static void add(hk_srp_t *s, const uint32_t *x, uint32_t mask) {  // a = a + (x & mask) mod N
    uint32_t c = 0;
    for (int i = 0; i < N; i++) {
        uint64_t v = (uint64_t)s->a[i] + (x[i] & mask) + c;
        s->a[i] = v;
        c = v >> 32;
    }
    subtract_prime(s->a, s->a, c);
}

static void set_one(hk_srp_t *s) {  // a = R mod N = R - N
    for (int i = 0; i < N; i++)
        s->a[i] = ~prime[i];
    s->a[0]++;  // the lowest word of N is not 0, so this has no carry
}

static void leave(hk_srp_t *s) {  // a = a / R
    memset(s->t, 0, sizeof s->t);
    memcpy(s->t, s->a, sizeof s->a);
    reduce(s);
}

// ---- Bytes --------------------------------------------------------------------------------------

static void from_bytes(uint32_t *to, const uint8_t *from, int bytes) {
    for (int i = 0; i < bytes / 4; i++) {
        const uint8_t *p = from + bytes - 4 * i - 4;
        to[i] = (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
    }
}

static void to_bytes(uint8_t to[HK_SRP_BYTES], const uint32_t *from) {
    for (int i = 0; i < HK_SRP_BYTES; i++)
        to[i] = from[N - 1 - i / 4] >> (24 - 8 * (i % 4));
}

static int zeros(const uint8_t b[HK_SRP_BYTES]) {  // at its start
    int n = 0;
    while (n < HK_SRP_BYTES && !b[n])
        n++;
    return n;
}

// Leading zero bytes count in some places and not in others. Apple's HomeKitADK has it like this:
// they count in u = H(A, B) and for A in M2, but not in K = H(S) and for A and B in M1.
static void hash_number(crypto_sha512_ctx *h, const uint32_t *x, bool whole) {
    uint8_t b[HK_SRP_BYTES];
    to_bytes(b, x);
    int skip = whole ? 0 : zeros(b);
    crypto_sha512_update(h, b + skip, HK_SRP_BYTES - skip);
    crypto_wipe(b, sizeof b);
}

// ---- Powers, in slices --------------------------------------------------------------------------

static void start_power(hk_srp_t *s, int phase, int bits) {  // the exponent is set
    s->phase = phase;
    s->at = bits;
    s->started = false;
    set_one(s);
}

static void start_enter(hk_srp_t *s) {  // then a = `other` * R mod N
    set_one(s);
    s->phase = ENTER;
    s->at = 0;
}

static bool enter_step(hk_srp_t *s) {
    if (s->at < 4) {  // 2^96 R
        for (int i = 0; i < N / 4; i++)
            add(s, s->a, ~0u);
    } else if (s->at < 9) {  // 2^(96 * 32) R = R * R
        square(s);
    } else {
        uint32_t *square_of_r = s->table[0];
        memcpy(square_of_r, s->a, sizeof s->a);
        memcpy(s->a, s->other, sizeof s->a);
        times(s, square_of_r);
    }
    return s->at++ == 9;
}

// a = 5^exponent: each step squares, and multiplies with 5 or not
static bool small_power(hk_srp_t *s) {
    s->at--;
    square(s);
    uint32_t bit = s->exponent[s->at / 8] >> (s->at % 8) & 1;
    memcpy(s->t, s->a, sizeof s->a);
    add(s, s->a, ~0u);
    add(s, s->a, ~0u);  // 4 a
    add(s, s->t, ~0u);  // 5 a
    uint32_t keep = bit - 1;
    for (int i = 0; i < N; i++)
        s->a[i] = (s->a[i] & ~keep) | (s->t[i] & keep);
    return !s->at;
}

static void start_table(hk_srp_t *s, int phase) {  // entry 0 is 1, entry 1 is a
    memcpy(s->table[1], s->a, sizeof s->a);
    set_one(s);
    memcpy(s->table[0], s->a, sizeof s->a);
    memcpy(s->a, s->table[1], sizeof s->a);
    s->phase = phase;
    s->at = 0;
}

static bool table_step(hk_srp_t *s) {  // entry k is a^k
    times(s, s->table[1]);
    memcpy(s->table[2 + s->at], s->a, sizeof s->a);
    return ++s->at == HK_SRP_TABLE - 2;
}

// Entry 1 is v, 2 is v^(2^SPAN), 4 is v^(2^(2 SPAN)), the others are products of these
static bool comb_step(hk_srp_t *s) {
    static const uint8_t products[4][3] = {{3, 1, 2}, {5, 1, 4}, {6, 2, 4}, {7, 3, 4}};
    uint32_t squares = (TEETH - 1) * SPAN;
    if (s->at < squares) {
        square(s);
        if (++s->at % SPAN == 0)
            memcpy(s->table[1 << s->at / SPAN], s->a, sizeof s->a);
        return false;
    }
    const uint8_t *p = products[s->at - squares];
    memcpy(s->a, s->table[p[1]], sizeof s->a);
    times(s, s->table[p[2]]);
    memcpy(s->table[p[0]], s->a, sizeof s->a);
    return ++s->at == squares + 4;
}

static uint32_t exponent_bit(const hk_srp_t *s, uint32_t i) {
    return i < 8 * sizeof s->exponent ? s->exponent[i / 8] >> (i % 8) & 1 : 0;
}

// a = v^exponent with the table of comb_step(). The exponent u is public: entry 0 needs no
// multiplication
static bool comb_power_step(hk_srp_t *s) {
    if (!s->started) {
        square(s);
        s->at--;
        s->started = true;
        return false;
    }
    uint32_t digit = 0;
    for (int i = TEETH - 1; i >= 0; i--)
        digit = digit << 1 | exponent_bit(s, s->at + i * SPAN);
    if (digit)
        times(s, s->table[digit]);
    s->started = false;
    return !s->at;
}

// a = table[1]^exponent, WINDOW bits at a time. Every entry of the table is read for each of them
static bool power_step(hk_srp_t *s) {
    bool window = s->at % WINDOW == 0;
    if (window && !s->started) {  // the square of the last step is done
        uint32_t digit = 0, *pick = s->table[0];
        for (int i = WINDOW - 1; i >= 0; i--)
            digit = digit << 1 | exponent_bit(s, s->at + i);
        uint32_t x[N];
        memset(x, 0, sizeof x);
        for (uint32_t k = 0; k < HK_SRP_TABLE; k++, pick += N) {
            uint32_t mask = ((k ^ digit) - 1) >> 31 ? ~0u : 0;
            for (int i = 0; i < N; i++)
                x[i] |= pick[i] & mask;
        }
        times(s, x);
        crypto_wipe(x, sizeof x);
        s->started = true;
        return !s->at;
    }
    s->started = false;
    s->at--;
    square(s);
    return false;
}

// ---- The protocol -------------------------------------------------------------------------------

static void set_exponent(hk_srp_t *s, const uint8_t *from, int bytes, bool big_endian) {
    memset(s->exponent, 0, sizeof s->exponent);
    for (int i = 0; i < bytes; i++)
        s->exponent[i] = from[big_endian ? bytes - 1 - i : i];
}

void hk_srp_again(hk_srp_t *s, const uint8_t secret[32]) {
    memcpy(s->secret, secret, 32);
    set_exponent(s, secret, 32, true);
    start_power(s, PUBLIC, 256);
}

void hk_srp_prepare(hk_srp_t *s, const char *user, const char *code,
                    const uint8_t salt[HK_SRP_SALT], const uint8_t secret[32]) {
    uint8_t x[64];
    crypto_sha512_ctx h;
    crypto_sha512_init(&h);
    crypto_sha512_update(&h, (const uint8_t *)user, strlen(user));
    crypto_sha512_update(&h, (const uint8_t *)":", 1);
    crypto_sha512_update(&h, (const uint8_t *)code, strlen(code));
    crypto_sha512_final(&h, x);
    crypto_sha512_init(&h);
    crypto_sha512_update(&h, salt, HK_SRP_SALT);
    crypto_sha512_update(&h, x, sizeof x);
    crypto_sha512_final(&h, x);
    memcpy(s->salt, salt, HK_SRP_SALT);
    memcpy(s->secret, secret, 32);
    set_exponent(s, x, sizeof x, true);
    crypto_wipe(x, sizeof x);
    start_power(s, VERIFIER, 512);
}

static void make_k(hk_srp_t *s) {  // into table[0]. And public = 5^b
    uint32_t *k = s->table[0];
    uint8_t digest[64];
    crypto_sha512_ctx h;
    crypto_sha512_init(&h);
    hash_number(&h, prime, true);
    memset(k, 0, sizeof s->a);
    k[0] = 5;
    hash_number(&h, k, true);
    crypto_sha512_final(&h, digest);
    from_bytes(k, digest, sizeof digest);
    leave(s);
    memcpy(s->public, s->a, sizeof s->a);
}

static void finish_public(hk_srp_t *s) {  // B = k v + 5^b
    memcpy(s->a, s->table[0], sizeof s->a);
    times(s, s->v);
    add(s, s->public, ~0u);
    memcpy(s->public, s->a, sizeof s->a);
}

bool hk_srp_secret(hk_srp_t *s, const uint8_t other[HK_SRP_BYTES]) {
    uint32_t zero = 0;
    from_bytes(s->other, other, HK_SRP_BYTES);
    subtract_prime(s->a, s->other, 0);  // A mod N, because 2 N has more bits than A
    for (int i = 0; i < N; i++)
        zero |= s->a[i];
    if (s->phase != IDLE || !zero)
        return false;
    uint8_t u[64];
    crypto_sha512_ctx h;
    crypto_sha512_init(&h);
    hash_number(&h, s->other, true);
    hash_number(&h, s->public, true);
    crypto_sha512_final(&h, u);
    set_exponent(s, u, sizeof u, true);
    start_power(s, POWER_U, SPAN);
    return true;
}

static void finish_secret(hk_srp_t *s) {  // K = H(S), S = (A v^u)^b
    crypto_sha512_ctx h;
    leave(s);
    crypto_sha512_init(&h);
    hash_number(&h, s->a, false);
    crypto_sha512_final(&h, s->key);
    crypto_wipe(s->a, sizeof s->a + sizeof s->t + sizeof s->table);
    crypto_wipe(s->secret, sizeof s->secret + sizeof s->exponent);
}

bool hk_srp_step(hk_srp_t *s) {
    switch (s->phase) {
    case VERIFIER:
        if (small_power(s)) {
            memcpy(s->v, s->a, sizeof s->a);
            set_exponent(s, s->secret, 32, true);
            start_power(s, PUBLIC, 256);
        }
        return false;
    case PUBLIC:
        if (small_power(s))
            s->phase = MAKE_K;
        return false;
    case MAKE_K:
        make_k(s);
        s->phase = ADD_K;
        return false;
    case ADD_K:
        finish_public(s);
        memcpy(s->a, s->v, sizeof s->a);
        start_table(s, COMB);
        return false;
    case COMB:
        if (!comb_step(s))
            return false;
        break;
    case POWER_U:
        if (comb_power_step(s)) {
            memcpy(s->table[1], s->a, sizeof s->a);
            start_enter(s);
        }
        return false;
    case ENTER:
        if (enter_step(s))
            s->phase = BASE;
        return false;
    case BASE:  // A v^u
        times(s, s->table[1]);
        start_table(s, TABLE);
        return false;
    case TABLE:
        if (table_step(s)) {
            set_exponent(s, s->secret, 32, true);
            start_power(s, POWER_B, 255);  // the last multiple of WINDOW below its length
        }
        return false;
    case POWER_B:
        if (!power_step(s))
            return false;
        finish_secret(s);
        break;
    }
    s->phase = IDLE;
    return true;
}

int hk_srp_public(const hk_srp_t *s, uint8_t public[HK_SRP_BYTES]) {
    to_bytes(public, s->public);
    int skip = zeros(public);
    memmove(public, public + skip, HK_SRP_BYTES - skip);
    return HK_SRP_BYTES - skip;
}

bool hk_srp_check(hk_srp_t *s, const char *user, const uint8_t proof[HK_SRP_HASH],
                  uint8_t answer[HK_SRP_HASH]) {
    static const uint8_t generator[1] = {5};
    uint8_t want[64], x[64];
    crypto_sha512_ctx h;
    crypto_sha512_init(&h);
    hash_number(&h, prime, true);
    crypto_sha512_final(&h, want);
    crypto_sha512(x, generator, sizeof generator);
    for (int i = 0; i < 64; i++)
        want[i] ^= x[i];
    crypto_sha512(x, (const uint8_t *)user, strlen(user));
    crypto_sha512_init(&h);
    crypto_sha512_update(&h, want, 64);
    crypto_sha512_update(&h, x, 64);
    crypto_sha512_update(&h, s->salt, HK_SRP_SALT);
    hash_number(&h, s->other, false);
    hash_number(&h, s->public, false);
    crypto_sha512_update(&h, s->key, sizeof s->key);
    crypto_sha512_final(&h, want);
    bool good = !crypto_verify64(want, proof);
    if (good) {
        crypto_sha512_init(&h);
        hash_number(&h, s->other, true);
        crypto_sha512_update(&h, proof, HK_SRP_HASH);
        crypto_sha512_update(&h, s->key, sizeof s->key);
        crypto_sha512_final(&h, answer);
    }
    crypto_wipe(want, sizeof want);
    return good;
}
