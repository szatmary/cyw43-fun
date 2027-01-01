// SPDX-License-Identifier: MIT
// X25519 and Ed25519 in slices of at most a few ms, for programs that must do something else in
// between. The results are those of crypto_x25519(), crypto_ed25519_sign() and
// crypto_ed25519_check().
//
//   crypto_slices_x25519(&s, secret, public);
//   while (!crypto_slices_step(&s))
//       ...
//   s.result has the 32 bytes
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct crypto_slices crypto_slices_t;
struct crypto_slices {
    bool (*step)(crypto_slices_t *s);  // so the linker drops the kinds that a program does not use
    bool good;           // checking: the signature is right
    int16_t at;          // steps that are left
    uint8_t result[64];  // X25519: 32 bytes. Signing: the signature
    uint8_t scalar[32];

    union {
        struct {
            int32_t x1[10], x2[10], z2[10], x3[10], z3[10];
            int32_t swap;
        } ladder;

        struct {
            int32_t sum[4][10];
            uint8_t a[32], r[32];
            const uint8_t *public, *message;
            size_t bytes;
        } sign;

        struct {
            int32_t sum[4][10], minus_r[4][10], table[2][4][10];
            int32_t slides[2];
            uint8_t signature[64], hash[32], public[32];
        } check;
    };
};

void crypto_slices_x25519(crypto_slices_t *s, const uint8_t secret[32], const uint8_t public[32]);
// The key and the message have to stay until the end
void crypto_slices_sign(crypto_slices_t *s, const uint8_t key[64], const uint8_t *message,
                        size_t bytes);
// Nothing has to stay. For public data only: the time depends on it
void crypto_slices_check(crypto_slices_t *s, const uint8_t signature[64], const uint8_t public[32],
                         const uint8_t *message, size_t bytes);
bool crypto_slices_step(crypto_slices_t *s);  // true = finished
