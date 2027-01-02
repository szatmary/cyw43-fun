// SPDX-License-Identifier: MIT
#include "protect.h"
#include <string.h>
#include "ccmp.h"
#include "cmac.h"
#include "wipe.h"

enum { HEAD = 24, FIRST = 4, KEYS = 2 };
enum { PROOF = 76 };  // the last part of a frame, PROTECT_BYTES long: type, length, number of the key (2), of the frame (6), proof (8)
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

// Of a whole frame that has zeros where its proof goes
static void prove(const uint8_t key[16], const uint8_t *f, uint32_t bytes, uint8_t mac[16]) {
    uint8_t head[20] = {f[0], f[1] & ~MAY_CHANGE};
    memcpy(head + 2, f + 4, 18);
    cmac(key, head, sizeof head, f + HEAD, bytes - HEAD, mac);
}

uint32_t protect_prove(uint8_t *f, uint32_t bytes, const uint8_t key[16], uint64_t number) {
    uint8_t *p = f + bytes, mac[16];
    memset(p, 0, PROTECT_BYTES);
    p[0] = PROOF, p[1] = PROTECT_BYTES - 2, p[2] = FIRST;
    for (int k = 0; k < 6; k++)
        p[4 + k] = number >> 8 * k;
    prove(key, f, bytes + PROTECT_BYTES, mac);
    memcpy(p + 10, mac, 8);
    return bytes + PROTECT_BYTES;
}

bool protect_proved(uint8_t *f, uint32_t bytes) {
    if (bytes < HEAD + PROTECT_BYTES)
        return false;
    uint8_t *p = f + bytes - PROTECT_BYTES, proof[8], mac[16], other = 0;
    uint32_t i = (p[2] | p[3] << 8) - FIRST;
    if (p[0] != PROOF || p[1] != PROTECT_BYTES - 2 || i >= KEYS || !keys[i].on)
        return false;
    uint64_t number = 0;
    for (int k = 5; k >= 0; k--)
        number = number << 8 | p[4 + k];
    if (number <= keys[i].last)
        return false;
    memcpy(proof, p + 10, sizeof proof), memset(p + 10, 0, sizeof proof);
    prove(keys[i].key, f, bytes, mac);
    for (int k = 0; k < 8; k++)
        other |= mac[k] ^ proof[k];
    if (other)
        return false;
    keys[i].last = number;
    return true;
}
