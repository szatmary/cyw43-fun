// SPDX-License-Identifier: MIT
// SHA-256 with HMAC and HKDF (RFC 2104, 5869), for short inputs. The chip has the inner function in its ROM,
// see sha256_rom.c.
#pragma once
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint32_t block[16];
    uint32_t bytes;
} sha256_t;

void sha256_start(sha256_t *s);
void sha256_add(sha256_t *s, const void *data, uint32_t bytes);
void sha256_end(sha256_t *s, uint8_t hash[32]);

typedef struct {
    sha256_t inner;
    uint8_t key[32];
} sha256_mac_t;  // HMAC

void sha256_mac_start(sha256_mac_t *m, const uint8_t key[32]);  // a shorter key has zeros behind it
void sha256_mac_add(sha256_mac_t *m, const void *data, uint32_t bytes);
void sha256_mac_end(sha256_mac_t *m, uint8_t mac[32]);

// HKDF as the Noise protocol uses it: salt and input give `count` keys of 32 bytes. salt is overwritten last, so
// to[0] may be the same memory
void sha256_hkdf(const uint8_t salt[32], const void *input, uint32_t bytes, uint8_t (*const to[])[32], int count);

// Adds blocks of 64 bytes, aligned to 4, to the state
void sha256_blocks(uint32_t state[8], const uint32_t *data, uint32_t blocks);
