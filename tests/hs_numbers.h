// SPDX-License-Identifier: MIT
// Random numbers for hs_native.c and hs_fuzz.c: the same for the same seed, so that a handshake can be repeated
#pragma once
#include "monocypher.h"

static uint8_t seed[32];
static uint64_t drawn;

static int numbers(uint8_t *to, unsigned n) {
    static const uint8_t nonce[8];
    crypto_chacha20_djb(to, NULL, n, seed, nonce, drawn);
    drawn += n / 64 + 1;
    return 1;
}
