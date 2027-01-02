// SPDX-License-Identifier: MIT
// Checks RSA signatures up to 4096 bits, faster than BearSSL. Only public numbers here, so the time
// may depend on them.
#pragma once
#include "bearssl.h"

#define RSA_WORDS 128

typedef struct {
    uint32_t n, inv, m[RSA_WORDS], a[RSA_WORDS], t[2 * RSA_WORDS];
} rsa_t;

// x^e mod n to out, as long as n without its leading zeros. 0 if the key or x make no sense. out may be s->t
size_t rsa_public(rsa_t *s, uint8_t *out, const uint8_t *x, size_t xl, const br_rsa_public_key *k);

// PKCS#1 v1.5, a br_rsa_pkcs1_vrfy
uint32_t rsa_verify(const unsigned char *x, size_t xl, const unsigned char *oid, size_t hash_len,
                    const br_rsa_public_key *k, unsigned char *hash);
