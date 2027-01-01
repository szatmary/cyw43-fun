// SPDX-License-Identifier: MIT
#pragma once

enum {  // what to measure
    SPEED_X25519,
    SPEED_KEY_PAIR,
    SPEED_SIGN,
    SPEED_CHECK,
    SPEED_SHA512,  // 1024 bytes
    SPEED_AEAD,    // 1024 bytes
    SPEED_HKDF,
    SPEED_SRP_PREPARE,
    SPEED_SRP_AGAIN,
    SPEED_SRP_SECRET,
    SPEED_SRP_CHECK,
    SPEED_COUNT,
};
