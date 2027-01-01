// SPDX-License-Identifier: MIT
#include "curve.h"
#include "uECC.h"

static curve_random_t chance;

void curve_random(curve_random_t random) {
    chance = random;
    uECC_set_rng(random);
}

uint32_t curve_public_bytes(uint16_t group) {
    return group == X25519 ? 32 : 65;
}

bool curve_pair(uint16_t group, uint8_t secret[32], uint8_t public[PUBLIC_MAX]) {
    if (group == P256) {
        public[0] = 4;  // not compressed
        return uECC_make_key(public + 1, secret, uECC_secp256r1());
    }
    if (!chance(secret, 32))
        return false;
    uECC_x25519_public_key(secret, public);
    return true;
}

bool curve_shared(uint16_t group, const uint8_t secret[32], const uint8_t *public, uint32_t bytes, uint8_t shared[32]) {
    if (bytes != curve_public_bytes(group))
        return false;
    if (group == P256)
        return public[0] == 4 && uECC_shared_secret(public + 1, secret, shared, uECC_secp256r1());
    return uECC_x25519_shared_secret(public, secret, shared);
}
