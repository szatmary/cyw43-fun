// SPDX-License-Identifier: MIT
// Chip program: runs the test vectors and measures the cryptography of HomeKit next to the Wi-Fi
// firmware.
#include "cyw_chip.h"
#include "hk_srp.h"
#include "monocypher-ed25519.h"
#include "speed.h"
#include "vectors.h"

CYW_SHARED(uint32_t, longest);  // slice of SRP, in cycles
CYW_SHARED(uint32_t, slices);
static hk_srp_t srp;
static uint8_t block[1024], secret[64], public[32], signature[64], other[HK_SRP_BYTES] = {1};

CYW_CALL(int, vector, uint32_t i) {  // 1 = good, 0 = wrong, -1 = there is none
    if (!vector_name(i))
        return -1;
    bool good = vector_good(i);
    printf("%s %s\n", good ? "ok  " : "FAIL", vector_name(i));
    return good;
}

static void run(void) {
    longest = slices = 0;
    for (bool over = false; !over; slices++) {
        uint32_t start = cyw_cycles();
        over = hk_srp_step(&srp);
        uint32_t t = cyw_cycles() - start;
        longest = t > longest ? t : longest;
    }
}

CYW_CALL(uint32_t, speed, uint32_t what) {  // us; 0 = a wrong result
    static const uint8_t start[32] = {7};
    crypto_aead_ctx aead;
    uint8_t seed[32] = {9};
    bool good = true;
    uint32_t t = cyw_time_us();
    switch (what) {
    case SPEED_X25519:
        crypto_x25519_public_key_small(public, start);
        break;
    case SPEED_KEY_PAIR:
        crypto_ed25519_key_pair(secret, public, seed);
        break;
    case SPEED_SIGN:
        crypto_ed25519_sign(signature, secret, block, 100);
        break;
    case SPEED_CHECK:
        good = !crypto_ed25519_check(signature, public, block, 100);
        break;
    case SPEED_SHA512:
        crypto_sha512(signature, block, sizeof block);
        break;
    case SPEED_AEAD:
        crypto_aead_init_ietf(&aead, start, start);
        crypto_aead_write(&aead, block, signature, start, 2, block, sizeof block);
        break;
    case SPEED_HKDF:
        crypto_sha512_hkdf(public, 32, start, 32, start, 20, start, 20);
        break;
    case SPEED_SRP_PREPARE:
        hk_srp_prepare(&srp, "Pair-Setup", "123-45-678", start, start);
        run();
        break;
    case SPEED_SRP_AGAIN:
        hk_srp_again(&srp, start);
        run();
        break;
    case SPEED_SRP_SECRET:
        good = hk_srp_secret(&srp, other);
        run();
        break;
    case SPEED_SRP_CHECK:
        hk_srp_check(&srp, "Pair-Setup", signature, signature);
        break;
    }
    t = cyw_time_us() - t;
    return good ? t : 0;
}

CYW_CALL(uint32_t, stack_left) {
    return cyw_stack_left();
}
