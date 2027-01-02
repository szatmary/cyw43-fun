// SPDX-License-Identifier: MIT
// A public key of a certificate, and the signatures that it can check: ECDSA with P-256 and P-384 (micro-ecc), RSA with
// PKCS #1 v1.5 and PSS (RFC 8017, on rsa.h). Only public numbers here, so the time may depend on them.
#pragma once
#include <stdbool.h>
#include "hash.h"

typedef enum { KEY_NONE, KEY_RSA, KEY_P256, KEY_P384 } key_kind_t;

typedef struct {
    uint8_t kind;
    bool signs;            // its certificate allows signatures
    const uint8_t *n, *e;  // RSA: modulus and exponent, the highest byte first. Curves: n is the point, 4 and X and Y
    uint32_t n_bytes, e_bytes;
} tls_key_t;

// hash: of the message, made with `kind`. A signature of ECDSA is in DER, and only what is DER to the letter is taken;
// PSS has a salt as long as the hash, and the same hash in its mask, as TLS wants it
bool key_signed_ecdsa(const tls_key_t *k, const uint8_t *hash, uint32_t hash_bytes, const uint8_t *signature, uint32_t n);
bool key_signed_pkcs1(const tls_key_t *k, hash_t kind, const uint8_t *hash, const uint8_t *signature, uint32_t n);
bool key_signed_pss(const tls_key_t *k, hash_t kind, const uint8_t *hash, const uint8_t *signature, uint32_t n);
