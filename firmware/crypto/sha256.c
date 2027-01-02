// SPDX-License-Identifier: MIT
#include "sha256.h"
#include <string.h>
#include "monocypher.h"

enum { BLOCK = 64 };

void sha256_start(sha256_t *s) {
    static const uint32_t start[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(s->state, start, sizeof start);
    s->bytes = 0;
}

void sha256_add(sha256_t *s, const void *data, uint32_t bytes) {
    const uint8_t *from = data;
    while (bytes) {
        uint32_t at = s->bytes % BLOCK, n = bytes < BLOCK - at ? bytes : BLOCK - at;
        memcpy((uint8_t *)s->block + at, from, n);
        s->bytes += n;
        from += n;
        bytes -= n;
        if (at + n == BLOCK)
            sha256_blocks(s->state, s->block, 1);
    }
}

void sha256_end(sha256_t *s, uint8_t hash[32]) {
    static const uint8_t fill[BLOCK] = {0x80};
    uint32_t bits[2] = {__builtin_bswap32(s->bytes >> 29), __builtin_bswap32(s->bytes << 3)};
    sha256_add(s, fill, BLOCK - (s->bytes + sizeof bits) % BLOCK);
    sha256_add(s, bits, sizeof bits);
    for (int i = 0; i < 8; i++)
        s->state[i] = __builtin_bswap32(s->state[i]);
    memcpy(hash, s->state, sizeof s->state);
    crypto_wipe(s, sizeof *s);
}

static void add_pad(sha256_t *s, const uint8_t key[32], uint8_t with) {
    uint8_t pad[BLOCK];
    memset(pad, with, sizeof pad);
    for (int i = 0; i < 32; i++)
        pad[i] ^= key[i];
    sha256_start(s);
    sha256_add(s, pad, sizeof pad);
    crypto_wipe(pad, sizeof pad);
}

void sha256_mac_start(sha256_mac_t *m, const uint8_t key[32]) {
    memcpy(m->key, key, sizeof m->key);
    add_pad(&m->inner, key, 0x36);
}

void sha256_mac_add(sha256_mac_t *m, const void *data, uint32_t bytes) {
    sha256_add(&m->inner, data, bytes);
}

void sha256_mac_end(sha256_mac_t *m, uint8_t mac[32]) {
    uint8_t hash[32];
    sha256_end(&m->inner, hash);
    add_pad(&m->inner, m->key, 0x5c);
    sha256_add(&m->inner, hash, sizeof hash);
    sha256_end(&m->inner, mac);
    crypto_wipe(m, sizeof *m);
}

void sha256_hkdf(const uint8_t salt[32], const void *input, uint32_t bytes, uint8_t (*const to[])[32], int count) {
    sha256_mac_t m;
    uint8_t secret[32], last[32];
    sha256_mac_start(&m, salt);
    sha256_mac_add(&m, input, bytes);
    sha256_mac_end(&m, secret);
    for (uint8_t i = 1; i <= count; i++) {
        sha256_mac_start(&m, secret);
        if (i > 1)
            sha256_mac_add(&m, last, sizeof last);
        sha256_mac_add(&m, &i, 1);
        sha256_mac_end(&m, last);
        memcpy(*to[i - 1], last, sizeof last);
    }
    crypto_wipe(secret, sizeof secret);
    crypto_wipe(last, sizeof last);
}
