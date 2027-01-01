// SPDX-License-Identifier: MIT
#include <string.h>
#include "wpa_key.h"

enum { ROUNDS = 4096, KEY_WORDS = 8, HASH_WORDS = 5 };

typedef struct {
    uint32_t h[HASH_WORDS];
} hash_t;

static uint32_t left(uint32_t x, int n) {
    return x << n | x >> (32 - n);
}

// One block of SHA-1 (FIPS 180-4). Overwrites it
static void add_block(hash_t *s, uint32_t w[16]) {
    uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4];
    for (int i = 0; i < 80; i++) {
        if (i >= 16)
            w[i & 15] = left(w[(i + 13) & 15] ^ w[(i + 8) & 15] ^ w[(i + 2) & 15] ^ w[i & 15], 1);
        uint32_t f = i < 20   ? ((b & c) | (~b & d)) + 0x5a827999
                     : i < 40 ? (b ^ c ^ d) + 0x6ed9eba1
                     : i < 60 ? ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdc
                              : (b ^ c ^ d) + 0xca62c1d6;
        uint32_t t = left(a, 5) + f + e + w[i & 15];
        e = d, d = c, c = left(b, 30), b = a, a = t;
    }
    s->h[0] += a, s->h[1] += b, s->h[2] += c, s->h[3] += d, s->h[4] += e;
}

// Bytes to the big-endian words of a block. They and the padding bit must fit in front of the length
static void fill(uint32_t w[16], const void *data, size_t bytes) {
    const uint8_t *p = data;
    memset(w, 0, 64);
    for (size_t i = 0; i < bytes; i++)
        w[i / 4] |= (uint32_t)p[i] << (24 - i % 4 * 8);
}

static hash_t start(const char *password, size_t bytes, uint32_t pad) {
    hash_t s = {{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0}};
    uint32_t w[16];
    fill(w, password, bytes);
    for (int i = 0; i < 16; i++)
        w[i] ^= pad;
    add_block(&s, w);
    return s;
}

// HMAC of one block that is filled up to the length. inner and outer already have the password
static hash_t hmac(const hash_t *inner, const hash_t *outer, uint32_t w[16], size_t bytes) {
    hash_t in = *inner, out = *outer;
    w[bytes / 4] |= 0x80u << (24 - bytes % 4 * 8);
    w[15] = (64 + bytes) * 8;
    add_block(&in, w);
    memset(w, 0, 64);
    memcpy(w, in.h, sizeof in.h);
    w[HASH_WORDS] = 0x80000000;
    w[15] = (64 + sizeof in.h) * 8;
    add_block(&out, w);
    return out;
}

void wpa_key(const char *name, size_t name_bytes, const char *password, size_t password_bytes, char key[64]) {
    hash_t inner = start(password, password_bytes, 0x36363636), outer = start(password, password_bytes, 0x5c5c5c5c);
    uint8_t salt[36] = {0};
    memcpy(salt, name, name_bytes);
    for (int i = 0; i < KEY_WORDS; i += HASH_WORDS) {
        uint32_t w[16];
        salt[name_bytes + 3] = i / HASH_WORDS + 1;
        fill(w, salt, name_bytes + 4);
        hash_t u = hmac(&inner, &outer, w, name_bytes + 4), sum = u;
        for (int round = 1; round < ROUNDS; round++) {
            memset(w, 0, sizeof w);
            memcpy(w, u.h, sizeof u.h);
            u = hmac(&inner, &outer, w, sizeof u.h);
            for (int k = 0; k < HASH_WORDS; k++)
                sum.h[k] ^= u.h[k];
        }
        for (int k = 0; k < HASH_WORDS && i + k < KEY_WORDS; k++)
            for (int digit = 0; digit < 8; digit++)
                key[(i + k) * 8 + digit] = "0123456789abcdef"[sum.h[k] >> (28 - 4 * digit) & 15];
    }
}
