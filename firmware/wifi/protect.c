// SPDX-License-Identifier: MIT
#include "protect.h"
#include <string.h>
#include "ccmp.h"
#include "cmac.h"
#include "wipe.h"

enum { HEAD = 24, FIRST = 4, KEYS = 2 };
enum { PROOF = 76, PROOF_BYTES = 18 };  // the last part of a frame: type, length, number of the key (2), of the frame (6), proof (8)
enum { MAY_CHANGE = 0x38 };             // in the second byte of a frame: sent again, sleeps, more to come

static struct key {
    uint8_t key[16];
    uint64_t last;
    bool on;
} sets[CCMP_SETS][KEYS], *keys = sets[0];

void protect_select(uint32_t set) {
    keys = sets[set];
}

void protect_forget(void) {
    wipe(keys, sizeof sets[0]);
}

bool protect_key(uint32_t number, const uint8_t key[16], uint64_t last) {
    uint32_t i = number - FIRST;
    if (i >= KEYS)
        return false;
    if (keys[i].on && !memcmp(keys[i].key, key, 16))  // the same once more must not start the numbers again
        return true;
    memcpy(keys[i].key, key, 16);
    keys[i].last = last, keys[i].on = true;
    return true;
}

bool protect_proved(uint8_t *f, uint32_t bytes) {
    if (bytes < HEAD + PROOF_BYTES)
        return false;
    uint8_t *p = f + bytes - PROOF_BYTES, head[20], proof[8], mac[16], other = 0;
    uint32_t i = (p[2] | p[3] << 8) - FIRST;
    if (p[0] != PROOF || p[1] != PROOF_BYTES - 2 || i >= KEYS || !keys[i].on)
        return false;
    uint64_t number = 0;
    for (int k = 5; k >= 0; k--)
        number = number << 8 | p[4 + k];
    if (number <= keys[i].last)
        return false;
    head[0] = f[0], head[1] = f[1] & ~MAY_CHANGE;
    memcpy(head + 2, f + 4, 18);
    memcpy(proof, p + 10, sizeof proof), memset(p + 10, 0, sizeof proof);
    cmac(keys[i].key, head, sizeof head, f + HEAD, bytes - HEAD, mac);
    for (int k = 0; k < 8; k++)
        other |= mac[k] ^ proof[k];
    if (other)
        return false;
    keys[i].last = number;
    return true;
}
