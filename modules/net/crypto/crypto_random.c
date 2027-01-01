// SPDX-License-Identifier: MIT
#include "crypto_random.h"
#include <string.h>
#include "monocypher-ed25519.h"

void crypto_random_add(crypto_random_t *r, const void *secret, uint32_t bytes) {
    uint8_t digest[64];
    crypto_sha512_ctx h;
    crypto_sha512_init(&h);
    crypto_sha512_update(&h, r->key, sizeof r->key);
    crypto_sha512_update(&h, secret, bytes);
    crypto_sha512_final(&h, digest);
    memcpy(r->key, digest, sizeof r->key);
    crypto_wipe(digest, sizeof digest);
}

void crypto_random(crypto_random_t *r, void *to, uint32_t bytes) {
    static const uint8_t nonce[8] = {0};
    uint8_t key[32];
    memcpy(key, r->key, sizeof key);
    crypto_chacha20_djb(r->key, NULL, sizeof r->key, key, nonce, 0);
    crypto_chacha20_djb(to, NULL, bytes, key, nonce, 1);
    crypto_wipe(key, sizeof key);
}
