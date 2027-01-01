// SPDX-License-Identifier: MIT
// A root certificate that is trusted. Only its name and its key matter
#pragma once
#include <stdint.h>

typedef struct {
    uint8_t name[32];  // SHA-256 of the DER name
    uint16_t bytes;
    const uint8_t *key;  // SubjectPublicKeyInfo in DER
} tls_root_t;
