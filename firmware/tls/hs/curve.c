// SPDX-License-Identifier: MIT
#include "curve.h"
#include <string.h>
#include "monocypher.h"
#include "../../base/side.h"
#include "../../crypto/crypto_slices.h"
#include "../../crypto/ecc.h"

static curve_random_t chance;

void curve_random(curve_random_t random) {
    chance = random;
    uECC_set_rng(random);
}

bool curve_x25519(const uint8_t secret[32], const uint8_t point[32], uint8_t to[32]) {
    crypto_slices_t s;
    uint8_t any = 0;
    crypto_slices_x25519(&s, secret, point);
    for (bool done = false; !done; side_pause())  // also after the last, which has taken 5 ms
        done = crypto_slices_step(&s);
    memcpy(to, s.result, 32);
    crypto_wipe(&s, sizeof s);
    for (int i = 0; i < 32; i++)
        any |= to[i];
    return any;
}

uint32_t curve_public_bytes(uint16_t group) {
    return group == X25519 ? 32 : 65;
}

bool curve_pair(uint16_t group, uint8_t secret[32], uint8_t public[PUBLIC_MAX]) {
    if (group == P256) {
        public[0] = 4;  // not compressed
        return uECC_make_key(public + 1, secret, ecc_p256());
    }
    if (!chance(secret, 32))
        return false;
    static const uint8_t base[32] = {9};
    return curve_x25519(secret, base, public);
}

bool curve_shared(uint16_t group, const uint8_t secret[32], const uint8_t *public, uint32_t bytes, uint8_t shared[32]) {
    if (bytes != curve_public_bytes(group))
        return false;
    if (group == P256)
        return public[0] == 4 && uECC_shared_secret(public + 1, secret, shared, ecc_p256());
    return curve_x25519(secret, public, shared);
}
