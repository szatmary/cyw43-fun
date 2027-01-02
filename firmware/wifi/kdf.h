// SPDX-License-Identifier: MIT
// KDF-Hash-Length of IEEE 802.11 (12.7.1.6.2) with SHA-256: makes keys of a key, for WPA3
#pragma once
#include <stdint.h>

void kdf(const uint8_t key[32], const char *label, const void *context, uint32_t context_bytes, uint8_t *to, uint32_t bytes);
