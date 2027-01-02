// SPDX-License-Identifier: MIT
// What SAE gave with the last access points of our network (the PMK), so that the next join with one of them needs no new SAE
#pragma once
#include <stddef.h>
#include <stdint.h>

enum { KEPT_KEYS = 4 };
typedef struct {
    uint8_t address[6], id[16];  // id: by this name (PMKID) the access point finds its own copy
    uint8_t pmk[32];
} kept_t;

const kept_t *kept_find(const uint8_t address[6]);  // NULL = there is none
// In place of the one before with this access point, else of the oldest
void kept_add(const uint8_t address[6], const uint8_t pmk[32], const uint8_t id[16]);
void kept_forget(const uint8_t address[6]);
void kept_forget_all(void);
