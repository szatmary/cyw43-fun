// SPDX-License-Identifier: MIT
// The elliptic curves of micro-ecc, for TLS and for WPA3. Long calculations call side_pause().
#pragma once
#define uECC_OPTIMIZATION_LEVEL 2
#define uECC_VERIFY_METHOD 0
#define uECC_X25519_COMB 0
#define uECC_ENABLE_VLI_API 1    // its arithmetic, for the password of WPA3
#define uECC_P256_MONTGOMERY 0  // with it P-256 is a quarter faster, but multiplies without mmod_fast, see ecc.c
#define uECC_SUPPORTS_secp384r1 1
#define uECC_SUPPORTS_x25519 0
#define uECC_SUPPORTS_secp160r1 0
#define uECC_SUPPORTS_secp192r1 0
#define uECC_SUPPORTS_secp224r1 0
#define uECC_SUPPORTS_secp256k1 0
#include "uECC.h"
#include "uECC_vli.h"

// Use these in place of uECC_secp256r1() and uECC_secp384r1()
uECC_Curve ecc_p256(void);
uECC_Curve ecc_p384(void);
