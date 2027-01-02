// SPDX-License-Identifier: MIT
// Reads the certificates and the key that a program gives to cyw_tls_identity(), in PEM or DER, into the form that the
// chip wants. No sockets and no SDK here, so that a PC can test it: tests/identity_native.py
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { IDENTITY_PART = 240 };  // the most that put() gets at once

// The next bytes for the chip. False = it cannot take them
typedef bool (*identity_put_t)(void *to, const uint8_t *data, uint32_t n);

// Certificates, ours first: PEM (each between its BEGIN and END lines, other text is skipped) or DER, one after the other.
// Gives each one to put() in DER, after its length in 2 bytes. Returns the number of certificates, 0 = this is none,
// -1 = put() has refused
int identity_chain(const uint8_t *from, uint32_t n, identity_put_t put, void *to);

// The key of the first certificate: PEM or DER, as "EC PRIVATE KEY" (RFC 5915) or "PRIVATE KEY" (PKCS #8, RFC 5958).
// Returns 0 and the secret number of P-256, or EINVAL = this is no key, ENOTSUP = a key of another kind (RSA, another curve)
int identity_key(const uint8_t *from, uint32_t n, uint8_t secret[32]);
