// SPDX-License-Identifier: MIT
// What SAE calculates on the curve P-256 (group 19), with micro-ecc. Numbers and points are bytes as on the air: the highest
// first, a point is x and y. Everything that takes long calls side_pause().
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { SAE_NUMBER = 32, SAE_POINT = 64 };

// The password as a point, the "password element" (PWE). There are two ways, and the access point decides:
// - hash-to-element. sae_hash() once for a network and its password, sae_hash_for() for each pair of addresses
// - hunting-and-pecking, the older one: sae_hunt() for each pair of addresses
// The number of calculations does not depend on the password.
void sae_hash(const char *name, const char *password, uint8_t point[SAE_POINT]);
bool sae_hash_for(const uint8_t point[SAE_POINT], const uint8_t a[6], const uint8_t b[6], uint8_t element[SAE_POINT]);
bool sae_hunt(const char *password, const uint8_t a[6], const uint8_t b[6], uint8_t element[SAE_POINT]);

// false = the result is no point
bool sae_multiply(const uint8_t number[SAE_NUMBER], const uint8_t point[SAE_POINT], uint8_t to[SAE_POINT]);
bool sae_add(const uint8_t a[SAE_POINT], const uint8_t b[SAE_POINT], uint8_t to[SAE_POINT]);
void sae_negative(uint8_t point[SAE_POINT]);
bool sae_on_curve(const uint8_t point[SAE_POINT]);

// Numbers modulo the order of the curve. Good ones are larger than 1 and below the order
bool sae_number_good(const uint8_t number[SAE_NUMBER]);
void sae_number_add(const uint8_t a[SAE_NUMBER], const uint8_t b[SAE_NUMBER], uint8_t to[SAE_NUMBER]);

// The user of it has this one: random bytes. Returns 1
int sae_random(uint8_t *to, unsigned bytes);
