// SPDX-License-Identifier: MIT
// Random numbers for keys: ChaCha20, whose key is replaced with its own output after each use, so
// nobody can find earlier numbers from the memory of the chip.
#pragma once
#include <stdint.h>

typedef struct {
    uint8_t key[32];
} crypto_random_t;

// Adds a secret to the state. All numbers are only as good as what comes in here: it needs 256 bits
// that nobody can guess. It may be called again with more
void crypto_random_add(crypto_random_t *r, const void *secret, uint32_t bytes);
void crypto_random(crypto_random_t *r, void *to, uint32_t bytes);
