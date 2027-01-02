// SPDX-License-Identifier: MIT
// The key exchange with X25519, by ../../crypto/crypto_slices.h, and P-256, by micro-ecc. Both call side_pause() every few ms
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { X25519 = 0x1d, P256 = 0x17 };  // groups of TLS
enum { PUBLIC_MAX = 65 };

typedef int (*curve_random_t)(uint8_t *to, unsigned n);  // returns 1
void curve_random(curve_random_t random);                // before the others: the calculations need it too

uint32_t curve_public_bytes(uint16_t group);
// Makes a pair of keys. False = no random numbers
bool curve_pair(uint16_t group, uint8_t secret[32], uint8_t public[PUBLIC_MAX]);
// X25519 itself. False = the result is zero, as for a point that is none (RFC 7748, 6.1)
bool curve_x25519(const uint8_t secret[32], const uint8_t point[32], uint8_t to[32]);
// False = the key of the other side is none
bool curve_shared(uint16_t group, const uint8_t secret[32], const uint8_t *public, uint32_t bytes, uint8_t shared[32]);
