// SPDX-License-Identifier: MIT
// Encryption of the native API: Noise_NNpsk0_25519_ChaChaPoly_SHA256 (noiseprotocol.org), the side that is called.
// Cut in two, because the exchange of keys in noise_finish() takes the chip 36 ms.
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { NOISE_MAC = 16, NOISE_MESSAGE = 32 + NOISE_MAC };  // both handshake messages have this size

typedef struct {
    uint8_t key[32];
    uint64_t count;
} noise_way_t;

typedef struct {
    uint8_t hash[32], chain[32], key[32];
    uint8_t theirs[32];  // public key of this connection
} noise_handshake_t;

// The first message of the client. False = it has another key. Quick, so that wrong keys cost no time
bool noise_start(noise_handshake_t *h, const uint8_t psk[32], const uint8_t message[NOISE_MESSAGE]);

// Writes our message and gives the keys for both directions; the handshake is wiped. secret and public: a pair
// of X25519 for this connection only. False = the key of the client is not allowed
bool noise_finish(noise_handshake_t *h, const uint8_t secret[32], const uint8_t public[32],
                  uint8_t message[NOISE_MESSAGE], noise_way_t *receive, noise_way_t *send);

void noise_seal(noise_way_t *w, uint8_t *data, uint32_t bytes);    // in place, NOISE_MAC bytes come after it
bool noise_unseal(noise_way_t *w, uint8_t *data, uint32_t bytes);  // bytes without the MAC. False = not genuine
