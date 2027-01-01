// SPDX-License-Identifier: MIT
// micro-ecc with a P-384 that calls tls_pause() in between. On the chip a signature with it takes long enough to hold
// up everything else; P-256 and X25519 do not.
#include "uECC.c"
#include "ecc.h"
#include "tls_client.h"

static void reduce(uECC_word_t *result, uECC_word_t *product) {  // after every multiplication
    vli_mmod_fast_secp384r1(result, product);
    tls_pause();
}

uECC_Curve ecc_p384(void) {
    static struct uECC_Curve_t curve;
    curve = *uECC_secp384r1();
    curve.mmod_fast = reduce;
    return &curve;
}
