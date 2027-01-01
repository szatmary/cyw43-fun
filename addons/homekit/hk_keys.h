// SPDX-License-Identifier: MIT
// How HomeKit makes keys, and the nonces it encrypts with.
#pragma once
#include <stdint.h>
#include "monocypher.h"

// HKDF-SHA-512. info is a text
void hk_derive(uint8_t key[32], const uint8_t *secret, uint32_t bytes, const void *salt,
               uint32_t salt_bytes, const char *info);
void hk_aead_named(crypto_aead_ctx *c, const uint8_t key[32], const char *name);  // 8 letters
void hk_aead_counted(crypto_aead_ctx *c, const uint8_t key[32], uint64_t count);
