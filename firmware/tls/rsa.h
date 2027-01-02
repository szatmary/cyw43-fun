// SPDX-License-Identifier: MIT
// Checks RSA signatures up to 4096 bits, faster than BearSSL. Only public numbers here, so the time
// may depend on them.
#pragma once
#include <stddef.h>
#include <stdint.h>

#define RSA_WORDS 128

typedef struct {
    uint32_t n, inv, m[RSA_WORDS], a[RSA_WORDS], t[2 * RSA_WORDS];
} rsa_t;

// x^e mod m to out, as long as m without its leading zeros. 0 if the key or x make no sense. out may be s->t
size_t rsa_public(rsa_t *s, uint8_t *out, const uint8_t *x, size_t xl, const uint8_t *m, size_t ml, const uint8_t *eb, size_t el);
