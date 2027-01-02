// SPDX-License-Identifier: MIT
// A public key as certificates and our table of roots have it: SubjectPublicKeyInfo in DER (RFC 5280, 4.1.2.7)
#pragma once
#include "key.h"

// The key in it, which points into der. False = it is malformed, or of a kind that we cannot use: only RSA, P-256 and P-384
bool spki_key(const uint8_t *der, uint32_t bytes, tls_key_t *k);

// Whether this key has signed `hash`, as certificates are signed: RSA with PKCS #1 v1.5, or ECDSA. The key must be of that kind
bool spki_signed(const uint8_t *der, uint32_t bytes, bool rsa, hash_t kind, const uint8_t *hash, const uint8_t *signature, uint32_t n);
