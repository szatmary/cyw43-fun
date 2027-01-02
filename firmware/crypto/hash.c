// SPDX-License-Identifier: MIT
#include "hash.h"
#include <string.h>
#include "monocypher.h"

void hash_start(hash_work_t *h, hash_t kind) {
    static const uint64_t start384[8] = {0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
                                         0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4};
    h->kind = kind;
    if (kind == HASH_SHA256)
        return sha256_start(&h->small);
    crypto_sha512_init(&h->big);
    if (kind == HASH_SHA384)
        memcpy(h->big.hash, start384, sizeof start384);
}

void hash_add(hash_work_t *h, const void *data, uint32_t bytes) {
    if (h->kind == HASH_SHA256)
        sha256_add(&h->small, data, bytes);
    else
        crypto_sha512_update(&h->big, data, bytes);
}

void hash_end(hash_work_t *h, uint8_t *hash) {
    if (h->kind == HASH_SHA256)
        sha256_end(&h->small, hash);
    else {
        uint8_t all[64];
        crypto_sha512_final(&h->big, all);
        memcpy(hash, all, h->kind);
    }
    crypto_wipe(h, sizeof *h);
}

void hash_so_far(const hash_work_t *h, uint8_t *hash) {
    hash_work_t copy = *h;
    hash_end(&copy, hash);
}

void hash_of(hash_t kind, const void *data, uint32_t bytes, uint8_t *hash) {
    hash_work_t h;
    hash_start(&h, kind);
    hash_add(&h, data, bytes);
    hash_end(&h, hash);
}

static uint32_t block_bytes(hash_t kind) {
    return kind == HASH_SHA256 ? 64 : 128;
}

static void add_pad(hash_mac_t *m, hash_t kind, uint8_t with) {
    uint8_t pad[HASH_BLOCK_MOST];
    for (uint32_t i = 0; i < block_bytes(kind); i++)
        pad[i] = m->key[i] ^ with;
    hash_start(&m->inner, kind);
    hash_add(&m->inner, pad, block_bytes(kind));
    crypto_wipe(pad, sizeof pad);
}

void hash_mac_start(hash_mac_t *m, hash_t kind, const void *key, uint32_t key_bytes) {
    memset(m->key, 0, sizeof m->key);
    if (key_bytes > block_bytes(kind))
        hash_of(kind, key, key_bytes, m->key);
    else
        memcpy(m->key, key, key_bytes);
    add_pad(m, kind, 0x36);
}

void hash_mac_add(hash_mac_t *m, const void *data, uint32_t bytes) {
    hash_add(&m->inner, data, bytes);
}

void hash_mac_end(hash_mac_t *m, uint8_t *mac) {
    uint8_t hash[HASH_MOST];
    hash_t kind = m->inner.kind;
    hash_end(&m->inner, hash);
    add_pad(m, kind, 0x5c);
    hash_add(&m->inner, hash, kind);
    hash_end(&m->inner, mac);
    crypto_wipe(m, sizeof *m);
    crypto_wipe(hash, sizeof hash);
}

void hash_mac(hash_t kind, const void *key, uint32_t key_bytes, const void *data, uint32_t bytes, uint8_t *mac) {
    hash_mac_t m;
    hash_mac_start(&m, kind, key, key_bytes);
    hash_mac_add(&m, data, bytes);
    hash_mac_end(&m, mac);
}
