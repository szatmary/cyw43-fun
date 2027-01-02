// SPDX-License-Identifier: MIT
#include "kept.h"
#include <string.h>
#include "wipe.h"

static kept_t keys[KEPT_KEYS];  // the newest first. An address of zeros: none

static uint32_t place(const uint8_t address[6]) {
    uint32_t i = 0;
    while (i < KEPT_KEYS && memcmp(keys[i].address, address, 6))
        i++;
    return i;
}

const kept_t *kept_find(const uint8_t address[6]) {
    uint32_t i = place(address);
    return i < KEPT_KEYS ? &keys[i] : NULL;
}

void kept_forget(const uint8_t address[6]) {
    uint32_t i = place(address);
    if (i == KEPT_KEYS)
        return;
    memmove(&keys[i], &keys[i + 1], (KEPT_KEYS - 1 - i) * sizeof keys[0]);
    wipe(&keys[KEPT_KEYS - 1], sizeof keys[0]);
}

void kept_add(const uint8_t address[6], const uint8_t pmk[32], const uint8_t id[16]) {
    kept_forget(address);
    memmove(&keys[1], &keys[0], (KEPT_KEYS - 1) * sizeof keys[0]);
    memcpy(keys[0].address, address, 6), memcpy(keys[0].pmk, pmk, 32), memcpy(keys[0].id, id, 16);
}

void kept_forget_all(void) {
    wipe(keys, sizeof keys);
}
