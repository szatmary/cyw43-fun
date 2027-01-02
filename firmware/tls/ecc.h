// SPDX-License-Identifier: MIT
#pragma once
#include "uECC.h"

// Use these in place of uECC_secp256r1() and uECC_secp384r1()
uECC_Curve ecc_p256(void);
uECC_Curve ecc_p384(void);
