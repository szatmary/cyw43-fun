// SPDX-License-Identifier: MIT
#include "cyw_random.h"
#include "../../firmware/crypto/monocypher.h"
#include "oscillator.h"

enum { RAW_BITS = 1536 };  // far more than needed, because they depend on each other

static bool balanced(const uint32_t *bits) {
    uint32_t ones = 0;
    for (uint32_t i = 0; i < RAW_BITS / 32; i++)
        ones += __builtin_popcount(bits[i]);
    return ones > RAW_BITS / 4 && ones < RAW_BITS / 4 * 3;
}

bool cyw_random(uint8_t to[CYW_RANDOM_BYTES]) {
    uint32_t bits[RAW_BITS / 32];
    bool good = oscillator(bits, RAW_BITS) && balanced(bits);
    if (good)
        crypto_blake2b(to, CYW_RANDOM_BYTES, (const uint8_t *)bits, sizeof bits);
    else
        crypto_wipe(to, CYW_RANDOM_BYTES);
    crypto_wipe(bits, sizeof bits);
    return good;
}
