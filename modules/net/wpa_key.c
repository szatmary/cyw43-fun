// SPDX-License-Identifier: MIT
#include "wpa_key.h"
#include <string.h>

enum { ROUNDS = 4096, SLICE = 32, HASH_WORDS = 5, KEY_WORDS = 8, BLOCK = 64 };

static uint32_t left(uint32_t x, int n) {
    return x << n | x >> (32 - n);
}

#define TIMES_20(F, K)                                    \
    for (const uint32_t *end = p + 20; p < end;) {        \
        uint32_t t = left(a, 5) + (F) + e + (K) + *p++;   \
        e = d, d = c, c = left(b, 30), b = a, a = t;      \
    }

// One block of SHA-1 (FIPS 180-4). Takes 3300 cycles and 340 bytes. Unrolled by five it would be 2400 and 700. The one
// in the ROM takes 5700
static void add_block(sha1_t *s, const uint32_t block[16]) {
    uint32_t w[80], a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4];
    const uint32_t *p = w;
    memcpy(w, block, BLOCK);
    for (uint32_t *q = w + 16; q < w + 80; q++)
        *q = left(q[-3] ^ q[-8] ^ q[-14] ^ q[-16], 1);
    TIMES_20(d ^ (b & (c ^ d)), 0x5a827999)
    TIMES_20(b ^ c ^ d, 0x6ed9eba1)
    TIMES_20((b & c) + (d & (b ^ c)), 0x8f1bbcdc)
    TIMES_20(b ^ c ^ d, 0xca62c1d6)
    s->h[0] += a, s->h[1] += b, s->h[2] += c, s->h[3] += d, s->h[4] += e;
}

// Bytes to the big-endian words of a block
static void fill(uint32_t w[16], const uint8_t *data, uint32_t bytes) {
    memset(w, 0, BLOCK);
    for (uint32_t i = 0; i < bytes; i++)
        w[i / 4] |= (uint32_t)data[i] << (24 - i % 4 * 8);
}

// The end of a message that has one block before this one, and `bytes` in it
static void finish(uint32_t w[16], uint32_t bytes) {
    w[bytes / 4] |= 0x80u << (24 - bytes % 4 * 8);
    w[15] = (BLOCK + bytes) * 8;
}

static void start(wpa_key_t *k, sha1_t *s, const uint8_t *password, uint32_t bytes, uint32_t pad) {
    *s = (sha1_t){{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0}};
    fill(k->block, password, bytes);
    for (int i = 0; i < 16; i++)
        k->block[i] ^= pad;
    add_block(s, k->block);
}

// Of k->block, and puts the result there for the next one. Its end stays
static void hash(wpa_key_t *k, const sha1_t *from) {
    k->last = *from;
    add_block(&k->last, k->block);
    for (int i = 0; i < HASH_WORDS; i++)
        k->block[i] = k->last.h[i];
}

void wpa_key_start(wpa_key_t *k, const uint8_t *name, uint32_t name_bytes, const uint8_t *password, uint32_t bytes) {
    memset(k, 0, sizeof *k);
    memcpy(k->name, name, name_bytes);
    k->name_bytes = name_bytes;
    start(k, &k->inner, password, bytes, 0x36363636);
    start(k, &k->outer, password, bytes, 0x5c5c5c5c);
}

bool wpa_key_step(wpa_key_t *k) {
    for (int i = 0; i < SLICE; i++) {
        if (!k->round) {
            k->name[k->name_bytes + 3] = k->part + 1;
            fill(k->block, k->name, k->name_bytes + 4);
            finish(k->block, k->name_bytes + 4);
        }
        hash(k, &k->inner);
        if (!k->round) {  // all others are one hash long
            memset(k->block + HASH_WORDS, 0, BLOCK - sizeof k->last);
            finish(k->block, sizeof k->last);
        }
        hash(k, &k->outer);
        for (int n = 0; n < HASH_WORDS; n++)
            k->key[k->part * HASH_WORDS + n] ^= k->last.h[n];
        k->round = (k->round + 1) % ROUNDS;
        if (!k->round && ++k->part * HASH_WORDS >= KEY_WORDS)
            return true;
    }
    return false;
}
