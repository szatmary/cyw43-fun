// SPDX-License-Identifier: MIT
// micro-ecc with a P-256 and a P-384 that call tls_pause() after each multiplication. On the chip a signature takes long enough
// to hold up everything else. X25519 has no place for a pause.
#define uECC_P256_MONTGOMERY 0  // with it P-256 is a quarter faster, but multiplies without mmod_fast
#include "uECC.c"
#include "ecc.h"
#include "tls_client.h"

static void reduce_p256(uECC_word_t *result, uECC_word_t *product) {
    vli_mmod_fast_secp256r1(result, product);
    tls_pause();
}

static void reduce_p384(uECC_word_t *result, uECC_word_t *product) {
    vli_mmod_fast_secp384r1(result, product);
    tls_pause();
}

uECC_Curve ecc_p256(void) {
    static struct uECC_Curve_t curve;
    curve = *uECC_secp256r1();
    curve.mmod_fast = reduce_p256;
    return &curve;
}

uECC_Curve ecc_p384(void) {
    static struct uECC_Curve_t curve;
    curve = *uECC_secp384r1();
    curve.mmod_fast = reduce_p384;
    return &curve;
}
