// SPDX-License-Identifier: MIT
#include "ec.h"
#include <string.h>
#include "../base/side.h"
#include "../crypto/ecc.h"
#include "hs/curve.h"

static uECC_Curve ec_curve(int curve) {
    return curve == BR_EC_secp256r1   ? ecc_p256()
           : curve == BR_EC_secp384r1 ? ecc_p384()
                                      : NULL;
}

static void
ec_swap(uint8_t *to,
        const uint8_t *x) {  // BearSSL has the secret number of X25519 the other way round
    for (int i = 0; i < 32; i++)
        to[i] = x[31 - i];
}

// Only X of the result is filled in, that is all the key exchange reads
static uint32_t ec_mul(unsigned char *G, size_t gl, const unsigned char *x, size_t xl, int curve) {
    uECC_Curve c = ec_curve(curve);
    uint8_t s[48], k[32];
    uint32_t ok = 0;
    side_pause();
    if (c) {
        if (xl == (size_t)uECC_curve_private_key_size(c) && gl == 1 + 2 * xl && G[0] == 4 &&
            uECC_shared_secret(G + 1, x, s, c)) {
            memcpy(G + 1, s, xl);
            memset(G + 1 + xl, 0, xl);
            ok = 1;
        }
    } else if (curve == BR_EC_curve25519 && xl == 32 && gl == 32) {
        ec_swap(k, x);
        ok = curve_x25519(k, G, s);
        memcpy(G, s, 32);
        memset(k, 0, 32);
    }
    memset(s, 0, sizeof s);
    __asm volatile("" : : "r"(s), "r"(k) : "memory");  // keeps the clearing
    return ok;
}

static size_t ec_mulgen(unsigned char *R, const unsigned char *x, size_t xl, int curve) {
    uECC_Curve c = ec_curve(curve);
    side_pause();
    if (c) {
        R[0] = 4;
        return xl == (size_t)uECC_curve_private_key_size(c) && uECC_compute_public_key(x, R + 1, c)
                   ? 1 + 2 * xl
                   : 0;
    }
    if (curve != BR_EC_curve25519 || xl != 32)
        return 0;
    uint8_t k[32];
    ec_swap(k, x);
    curve_x25519(k, (const uint8_t[32]){9}, R);
    memset(k, 0, 32);
    __asm volatile("" : : "r"(k) : "memory");
    return 32;
}

// Of these three BearSSL reads the lengths and the first byte of the order
static const unsigned char *ec_order(int curve, size_t *len) {
    static const unsigned char top[] = {0xff}, top25519[] = {0x7f};
    *len = curve == BR_EC_secp384r1 ? 48 : 32;
    return curve == BR_EC_curve25519 ? top25519 : top;
}

static const unsigned char *ec_generator(int curve, size_t *len) {
    *len = curve == BR_EC_curve25519 ? 32 : curve == BR_EC_secp384r1 ? 97 : 65;
    return NULL;
}

static size_t ec_xoff(int curve, size_t *len) {
    *len = curve == BR_EC_secp384r1 ? 48 : 32;
    return curve != BR_EC_curve25519;
}

const br_ec_impl ec_impl = {1u << BR_EC_secp256r1 | 1u << BR_EC_secp384r1 | 1u << BR_EC_curve25519,
                            ec_generator,
                            ec_order,
                            ec_xoff,
                            ec_mul,
                            ec_mulgen,
                            NULL};
