// SPDX-License-Identifier: MIT
#include "sae_curve.h"
#include <string.h>
#include "../crypto/ecc.h"
#include "../crypto/sha256.h"
#include "kdf.h"
#include "wipe.h"

enum { WORDS = SAE_NUMBER / sizeof(uECC_word_t), ROUNDS = 40 };
typedef uECC_word_t number_t[WORDS];
typedef uECC_word_t point_t[2 * WORDS];  // x and y

// ---- Numbers modulo p ---------------------------------------------------------------------------

static const uECC_word_t *prime(void) {
    return uECC_curve_p(ecc_p256());
}

static void times(number_t to, const number_t a, const number_t b) {
    uECC_vli_modMult_fast(to, a, b, ecc_p256());
}

static void plus(number_t to, const number_t a, const number_t b) {
    uECC_vli_modAdd(to, a, b, prime(), WORDS);
}

static void minus(number_t to, const number_t a, const number_t b) {
    uECC_vli_modSub(to, a, b, prime(), WORDS);
}

static void small(number_t to, uint32_t value) {
    memset(to, 0, sizeof(number_t));
    to[0] = value;
}

static void draw(number_t to) {  // not 0
    uint8_t bytes[SAE_NUMBER];
    do {
        sae_random(bytes, sizeof bytes);
        uECC_vli_bytesToNative(to, bytes, sizeof bytes);
    } while (uECC_vli_isZero(to, WORDS) || uECC_vli_cmp(to, prime(), WORDS) >= 0);
}

// How long an inversion takes depends on the number. So it gets the product with a random one. 1/0 is 0
static void invert(number_t to, const number_t a) {
    number_t r, product;
    draw(r);
    times(product, a, r);
    uECC_vli_modInv(product, product, prime(), WORDS);
    times(to, product, r);
    wipe(r, sizeof r), wipe(product, sizeof product);
}

// All bits set, or none. Without a branch, and the compiler must not see through it
static uECC_word_t mask(bool yes) {
    uECC_word_t m = -(uECC_word_t)yes;
    __asm volatile("" : "+r"(m));
    return m;
}

static bool same(const number_t a, const number_t b) {
    uECC_word_t x = 0;
    for (int i = 0; i < WORDS; i++)
        x |= a[i] ^ b[i];
    return !x;
}

static void choose(number_t to, uECC_word_t first, const number_t a, const number_t b) {
    for (int i = 0; i < WORDS; i++)
        to[i] = (a[i] & first) | (b[i] & ~first);
}

// x^3 - 3x + b
static void curve_of(number_t to, const number_t x) {
    number_t t;
    times(t, x, x);
    small(to, 3);
    minus(t, t, to);
    times(t, t, x);
    plus(to, t, uECC_curve_b(ecc_p256()));
}

// Returns if there is a root. If not, `to` is some other number
static bool root(number_t to, const number_t a) {
    number_t r, square;
    memcpy(r, a, sizeof r);
    uECC_vli_mod_sqrt(r, ecc_p256());
    times(square, r, r);
    bool good = same(square, a);
    memcpy(to, r, sizeof r);
    return good;
}

static void make_odd(number_t y, bool odd) {  // y or -y
    number_t other;
    small(other, 0);
    minus(other, other, y);
    choose(y, mask((y[0] & 1) == odd), y, other);
}

// ---- Points -------------------------------------------------------------------------------------

static void in(point_t to, const uint8_t point[SAE_POINT]) {
    for (int i = 0; i < 2; i++)
        uECC_vli_bytesToNative(to + i * WORDS, point + i * SAE_NUMBER, SAE_NUMBER);
}

static bool out(uint8_t to[SAE_POINT], const point_t point) {
    for (int i = 0; i < 2; i++)
        uECC_vli_nativeToBytes(to + i * SAE_NUMBER, SAE_NUMBER, point + i * WORDS);
    return !uECC_vli_isZero(point, 2 * WORDS);
}

// uECC_point_mult() draws one number before its first pause, so TLS can have another source between two calls
bool sae_multiply(const uint8_t number[SAE_NUMBER], const uint8_t point[SAE_POINT], uint8_t to[SAE_POINT]) {
    number_t n;
    point_t p, result;
    uECC_vli_bytesToNative(n, number, SAE_NUMBER);
    in(p, point);
    uECC_set_rng(sae_random);
    uECC_point_mult(result, p, n, ecc_p256());
    bool good = out(to, result);
    wipe(n, sizeof n), wipe(p, sizeof p), wipe(result, sizeof result);
    return good;
}

bool sae_add(const uint8_t a[SAE_POINT], const uint8_t b[SAE_POINT], uint8_t to[SAE_POINT]) {
    point_t p, q;
    in(p, a), in(q, b);
    uECC_point_add(p, p, q, ecc_p256());
    bool good = out(to, p);
    wipe(p, sizeof p), wipe(q, sizeof q);
    return good;
}

void sae_negative(uint8_t point[SAE_POINT]) {
    point_t p;
    number_t zero;
    in(p, point);
    small(zero, 0);
    minus(p + WORDS, zero, p + WORDS);
    out(point, p);
    wipe(p, sizeof p);
}

bool sae_on_curve(const uint8_t point[SAE_POINT]) {
    point_t p;
    in(p, point);
    return uECC_valid_point(p, ecc_p256());
}

// ---- Numbers modulo the order -------------------------------------------------------------------

bool sae_number_good(const uint8_t number[SAE_NUMBER]) {
    number_t n, one;
    uECC_vli_bytesToNative(n, number, SAE_NUMBER);
    small(one, 1);
    bool good = uECC_vli_cmp(n, one, WORDS) > 0 && uECC_vli_cmp(n, uECC_curve_n(ecc_p256()), WORDS) < 0;
    wipe(n, sizeof n);
    return good;
}

void sae_number_add(const uint8_t a[SAE_NUMBER], const uint8_t b[SAE_NUMBER], uint8_t to[SAE_NUMBER]) {
    number_t x, y;
    uECC_vli_bytesToNative(x, a, SAE_NUMBER);
    uECC_vli_bytesToNative(y, b, SAE_NUMBER);
    uECC_vli_modAdd(x, x, y, uECC_curve_n(ecc_p256()), WORDS);
    uECC_vli_nativeToBytes(to, SAE_NUMBER, x);
    wipe(x, sizeof x), wipe(y, sizeof y);
}

// ---- Hash-to-element (IEEE 802.11, 12.4.4.2.3) --------------------------------------------------

// The simplified SWU of RFC 9380, 6.6.2, with Z = -10. Both candidates are calculated, always
static void map(point_t to, const number_t u) {
    number_t n, t, zu, c, x1, x2, y1, y2;
    times(t, u, u);
    small(n, 10);
    times(t, t, n);
    small(zu, 0);
    minus(zu, zu, t);       // Z u^2
    times(t, zu, zu);
    plus(t, t, zu);
    invert(t, t);           // 1 / (Z^2 u^4 + Z u^2), or 0
    uECC_word_t special = mask(uECC_vli_isZero(t, WORDS));
    small(n, 1);
    plus(t, t, n);
    small(n, 10);
    uECC_vli_modInv(n, n, prime(), WORDS);
    choose(t, special, n, t);
    small(n, 3);
    uECC_vli_modInv(n, n, prime(), WORDS);
    times(c, n, uECC_curve_b(ecc_p256()));  // -b / a, as a is -3
    times(x1, c, t);
    times(x2, zu, x1);
    curve_of(t, x1);
    uECC_word_t first = mask(root(y1, t));
    curve_of(t, x2);
    root(y2, t);
    choose(to, first, x1, x2);
    choose(to + WORDS, first, y1, y2);
    make_odd(to + WORDS, u[0] & 1);
    wipe(x1, sizeof x1), wipe(x2, sizeof x2), wipe(y1, sizeof y1), wipe(y2, sizeof y2), wipe(t, sizeof t);
    wipe(zu, sizeof zu);
}

// HKDF-Expand to 48 bytes, modulo p
static void expand(const uint8_t secret[32], const char *label, number_t to) {
    union {
        uint8_t bytes[2 * SAE_NUMBER];
        uECC_word_t words[2 * WORDS];
    } wide = {{0}}, product;
    uint8_t *first = wide.bytes + 16, last[32];  // 48 of them behind 16 zeros
    sha256_mac_t m;
    sha256_mac_start(&m, secret);
    sha256_mac_add(&m, label, strlen(label));
    sha256_mac_add(&m, "\1", 1);
    sha256_mac_end(&m, first);
    sha256_mac_start(&m, secret);
    sha256_mac_add(&m, first, 32);
    sha256_mac_add(&m, label, strlen(label));
    sha256_mac_add(&m, "\2", 1);
    sha256_mac_end(&m, last);
    memcpy(first + 32, last, 16);
    uECC_vli_bytesToNative(product.words, wide.bytes, sizeof wide);
    uECC_vli_mmod_fast(to, product.words, ecc_p256());
    wipe(&wide, sizeof wide), wipe(&product, sizeof product), wipe(last, sizeof last);
}

void sae_hash(const char *name, const char *password, uint8_t point[SAE_POINT]) {
    uint8_t salt[32] = {0}, secret[32];
    memcpy(salt, name, strnlen(name, sizeof salt));
    sha256_mac_t m;
    sha256_mac_start(&m, salt);
    sha256_mac_add(&m, password, strlen(password));
    sha256_mac_end(&m, secret);
    number_t u;
    point_t p, q;
    expand(secret, "SAE Hash to Element u1 P1", u);
    map(p, u);
    expand(secret, "SAE Hash to Element u2 P2", u);
    map(q, u);
    uECC_point_add(p, p, q, ecc_p256());
    out(point, p);
    wipe(secret, sizeof secret), wipe(u, sizeof u), wipe(p, sizeof p), wipe(q, sizeof q);
}

static void addresses(const uint8_t a[6], const uint8_t b[6], uint8_t to[12]) {  // the larger one first
    bool first = memcmp(a, b, 6) > 0;
    memcpy(to, first ? a : b, 6), memcpy(to + 6, first ? b : a, 6);
}

bool sae_hash_for(const uint8_t point[SAE_POINT], const uint8_t a[6], const uint8_t b[6], uint8_t element[SAE_POINT]) {
    static const uint8_t none[32];
    uint8_t both[12], value[32];
    number_t n, most, one;
    sha256_mac_t m;
    addresses(a, b, both);
    sha256_mac_start(&m, none);
    sha256_mac_add(&m, both, sizeof both);
    sha256_mac_end(&m, value);
    uECC_vli_bytesToNative(n, value, sizeof value);  // public
    small(one, 1);
    uECC_vli_sub(most, uECC_curve_n(ecc_p256()), one, WORDS);
    if (uECC_vli_cmp(n, most, WORDS) >= 0)  // modulo most, which is above 2^255
        uECC_vli_sub(n, n, most, WORDS);
    uECC_vli_add(n, n, one, WORDS);
    uECC_vli_nativeToBytes(value, sizeof value, n);
    return sae_multiply(value, point, element);
}

// ---- Hunting and pecking (12.4.4.2.2) -----------------------------------------------------------

// Takes the first x that is on the curve. Goes on after it with the same work, so that nobody can see when it was found
bool sae_hunt(const char *password, const uint8_t a[6], const uint8_t b[6], uint8_t element[SAE_POINT]) {
    uint8_t key[32] = {0}, seed[32], value[32], order[SAE_NUMBER];
    number_t x, found_x, y, blind;
    point_t p;
    uECC_word_t found = 0, odd = 0;
    addresses(a, b, key);
    uECC_vli_nativeToBytes(order, sizeof order, prime());
    small(found_x, 0);
    for (uint8_t i = 1; i <= ROUNDS; i++) {
        sha256_mac_t m;
        sha256_mac_start(&m, key);
        sha256_mac_add(&m, password, strlen(password));
        sha256_mac_add(&m, &i, 1);
        sha256_mac_end(&m, seed);
        kdf(seed, "SAE Hunting and Pecking", order, sizeof order, value, sizeof value);
        uECC_vli_bytesToNative(x, value, sizeof value);
        number_t less;
        uECC_word_t below = mask(uECC_vli_sub(less, x, prime(), WORDS));
        choose(x, below, x, less);  // not below p: no candidate, but it takes part
        curve_of(y, x);
        draw(blind);  // y^2 times a random square has a root if y^2 has one
        times(blind, blind, blind);
        times(y, y, blind);
        uECC_word_t now = mask(root(y, y)) & below & ~found;
        choose(found_x, now, x, found_x);
        odd |= seed[31] & 1 & now;
        found |= now;
    }
    memcpy(p, found_x, sizeof found_x);
    curve_of(y, found_x);
    root(p + WORDS, y);
    make_odd(p + WORDS, odd);
    out(element, p);
    wipe(seed, sizeof seed), wipe(value, sizeof value), wipe(x, sizeof x), wipe(found_x, sizeof found_x), wipe(y, sizeof y);
    wipe(p, sizeof p);
    return found;  // false once in 2^40 passwords
}
