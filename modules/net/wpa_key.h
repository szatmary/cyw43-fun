// SPDX-License-Identifier: MIT
// The key that WPA2 makes of a network's name and password (IEEE 802.11, PBKDF2 with HMAC-SHA-1), in slices, so that
// the rest of the chip program goes on. The firmware can do that too, but then the chip stands still for 2.2 s, with
// its TCP/IP and its access point.
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint32_t h[5];
} sha1_t;

typedef struct {
    sha1_t inner, outer;  // HMAC after the password
    sha1_t last;
    uint32_t block[16];
    uint32_t key[10];     // big-endian words; the key is the first 8
    uint32_t part, round;
    uint8_t name[36];     // and the number of the part
    uint32_t name_bytes;
} wpa_key_t;  // secret, wipe it in the end

// At most 32 bytes of name and 63 of password
void wpa_key_start(wpa_key_t *k, const uint8_t *name, uint32_t name_bytes, const uint8_t *password, uint32_t bytes);
bool wpa_key_step(wpa_key_t *k);  // one slice, about 3 ms. True = the key is there
