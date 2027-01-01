// SPDX-License-Identifier: MIT
#include "hk_keys.h"
#include <string.h>
#include "monocypher-ed25519.h"

void hk_derive(uint8_t key[32], const uint8_t *secret, uint32_t bytes, const void *salt,
               uint32_t salt_bytes, const char *info) {
    crypto_sha512_hkdf(key, 32, secret, bytes, salt, salt_bytes, (const uint8_t *)info,
                       strlen(info));
}

void hk_aead_named(crypto_aead_ctx *c, const uint8_t key[32], const char *name) {
    uint8_t nonce[12] = {0};
    memcpy(nonce + 4, name, 8);
    crypto_aead_init_ietf(c, key, nonce);
}

void hk_aead_counted(crypto_aead_ctx *c, const uint8_t key[32], uint64_t count) {
    uint8_t nonce[12] = {0};
    for (int i = 0; i < 8; i++)
        nonce[4 + i] = count >> 8 * i;
    crypto_aead_init_ietf(c, key, nonce);
}
