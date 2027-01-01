// SPDX-License-Identifier: MIT
#include "esphome_noise.h"
#include <string.h>
#include "monocypher.h"
#include "sha256.h"

static void aead_start(crypto_aead_ctx *c, const uint8_t key[32], uint64_t count) {
    uint8_t nonce[12] = {0};
    for (int i = 0; i < 8; i++)
        nonce[4 + i] = count >> (8 * i);
    crypto_aead_init_ietf(c, key, nonce);
}

static void mix_hash(noise_handshake_t *h, const void *data, uint32_t bytes) {
    sha256_t s;
    sha256_start(&s);
    sha256_add(&s, h->hash, sizeof h->hash);
    sha256_add(&s, data, bytes);
    sha256_end(&s, h->hash);
}

static void mix_key(noise_handshake_t *h, const uint8_t input[32]) {
    sha256_hkdf(h->chain, input, 32, (uint8_t(*const[])[32]){&h->chain, &h->key}, 2);
}

bool noise_start(noise_handshake_t *h, const uint8_t psk[32], const uint8_t message[NOISE_MESSAGE]) {
    static const char name[] = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
    static const uint8_t prologue[14] = "NoiseAPIInit\0";  // and the length of the client's hello, which is 0
    sha256_t s;
    uint8_t more[32], none[1];
    sha256_start(&s);
    sha256_add(&s, name, sizeof name - 1);
    sha256_end(&s, h->hash);
    memcpy(h->chain, h->hash, sizeof h->chain);
    mix_hash(h, prologue, sizeof prologue);
    sha256_hkdf(h->chain, psk, 32, (uint8_t(*const[])[32]){&h->chain, &more, &h->key}, 3);
    mix_hash(h, more, sizeof more);
    crypto_wipe(more, sizeof more);

    memcpy(h->theirs, message, sizeof h->theirs);
    mix_hash(h, h->theirs, sizeof h->theirs);
    mix_key(h, h->theirs);
    crypto_aead_ctx c;
    const uint8_t *mac = message + sizeof h->theirs;
    aead_start(&c, h->key, 0);
    bool good = !crypto_aead_read(&c, none, mac, h->hash, sizeof h->hash, NULL, 0);
    crypto_wipe(&c, sizeof c);
    mix_hash(h, mac, NOISE_MAC);
    return good;
}

bool noise_finish(noise_handshake_t *h, const uint8_t secret[32], const uint8_t public[32],
                  uint8_t message[NOISE_MESSAGE], noise_way_t *receive, noise_way_t *send) {
    static const uint8_t zero[32];
    uint8_t shared[32], *mac = message + 32;
    memcpy(message, public, 32);
    mix_hash(h, public, 32);
    mix_key(h, public);
    crypto_x25519(shared, secret, h->theirs);
    bool good = crypto_verify32(shared, zero);  // some keys give 0 with every secret
    mix_key(h, shared);
    crypto_wipe(shared, sizeof shared);
    crypto_aead_ctx c;
    aead_start(&c, h->key, 0);
    crypto_aead_write(&c, mac, mac, h->hash, sizeof h->hash, NULL, 0);
    crypto_wipe(&c, sizeof c);
    sha256_hkdf(h->chain, NULL, 0, (uint8_t(*const[])[32]){&receive->key, &send->key}, 2);
    receive->count = send->count = 0;
    crypto_wipe(h, sizeof *h);
    return good;
}

void noise_seal(noise_way_t *w, uint8_t *data, uint32_t bytes) {
    crypto_aead_ctx c;
    aead_start(&c, w->key, w->count++);
    crypto_aead_write(&c, data, data + bytes, NULL, 0, data, bytes);
    crypto_wipe(&c, sizeof c);
}

bool noise_unseal(noise_way_t *w, uint8_t *data, uint32_t bytes) {
    crypto_aead_ctx c;
    aead_start(&c, w->key, w->count++);
    bool good = !crypto_aead_read(&c, data, data + bytes, NULL, 0, data, bytes);
    crypto_wipe(&c, sizeof c);
    return good;
}
