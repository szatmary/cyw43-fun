// SPDX-License-Identifier: MIT
// The accessory's side of SRP-6a with the 3072-bit group of RFC 5054 and SHA-512, as HomeKit uses
// it. The long work is cut into slices: after hk_srp_prepare() and hk_srp_secret() call
// hk_srp_step() until it returns true. A slice is one multiplication of 3072-bit numbers.
//
// hk_srp_prepare() needs nothing from the other side, so it can be finished long before a phone
// asks.
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum {
    HK_SRP_BYTES = 384,  // public keys
    HK_SRP_SALT = 16,
    HK_SRP_HASH = 64,
    HK_SRP_WORDS = HK_SRP_BYTES / 4,
    HK_SRP_TABLE = 8,
};

typedef struct {
    uint8_t phase;
    bool started;  // the other half of this bit or digit is done
    uint16_t at;   // bits of the exponent that are left, or the place in the table
    uint8_t salt[HK_SRP_SALT];
    uint8_t secret[32];             // b
    uint8_t exponent[64];           // of the current power
    uint8_t key[HK_SRP_HASH];       // K
    uint32_t v[HK_SRP_WORDS];       // verifier * R
    uint32_t public[HK_SRP_WORDS];  // B, the lowest word first
    uint32_t other[HK_SRP_WORDS];   // A, the same
    uint32_t a[HK_SRP_WORDS], t[2 * HK_SRP_WORDS];
    uint32_t table[HK_SRP_TABLE][HK_SRP_WORDS];
} hk_srp_t;

// code: the password, "123-45-678". secret: 32 random bytes for one attempt only
void hk_srp_prepare(hk_srp_t *s, const char *user, const char *code,
                    const uint8_t salt[HK_SRP_SALT], const uint8_t secret[32]);
// The same user, code and salt again with a new secret: half of the work
void hk_srp_again(hk_srp_t *s, const uint8_t secret[32]);
bool hk_srp_step(hk_srp_t *s);  // true = finished
// B without zeros at its start, as HomeKit sends it. Returns its bytes
int hk_srp_public(const hk_srp_t *s, uint8_t public[HK_SRP_BYTES]);

// Starts on the shared secret, from the public key of the other side. False = this key is not
// allowed
bool hk_srp_secret(hk_srp_t *s, const uint8_t other[HK_SRP_BYTES]);
// Checks the proof M1 of the other side and makes ours, M2. Then s->key is the key of the session
bool hk_srp_check(hk_srp_t *s, const char *user, const uint8_t proof[HK_SRP_HASH],
                  uint8_t answer[HK_SRP_HASH]);
