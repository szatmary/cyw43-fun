// SPDX-License-Identifier: MIT
// The key exchange with X25519 and P-256, all of it by micro-ecc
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
// False = the key of the other side is none
bool curve_shared(uint16_t group, const uint8_t secret[32], const uint8_t *public, uint32_t bytes, uint8_t shared[32]);
