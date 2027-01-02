// SPDX-License-Identifier: MIT
// The elliptic curves for BearSSL, all from micro-ecc: P-256, P-384 and X25519
#pragma once
#include "bearssl.h"

extern const br_ec_impl ec_impl;

// ECDSA with a signature in DER, a br_ecdsa_vrfy. im is not used
uint32_t ec_verify(const br_ec_impl *im, const void *h, size_t hl, const br_ec_public_key *pk, const void *sig, size_t sl);
