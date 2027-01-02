// SPDX-License-Identifier: MIT
// At which rate a frame is sent: the one that needs the least time on air for the next hop, with the tries that get lost. Each
// receiver has a memory of its own, as an access point one for each station. No registers in here. docs/own-firmware.md has the why.
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint8_t code;   // in the PLCP header
    uint8_t mbit;   // per s
    uint16_t ofdm;  // MAC_TX_OFDM, 0 = 1 Mb/s
} rate_t;
enum { MB_1, MB_6, MB_12, MB_18, MB_24, MB_36, MB_48, MB_54, RATE_COUNT };
extern const rate_t rate_table[RATE_COUNT];

typedef struct {  // a bit for each of them
    uint8_t must;   // everybody in the network has to know them
    uint8_t known;  // by the receiver
} rates_t;

enum { RATE_TRIES = 8 };  // after so many a frame is given up

uint32_t rate_air_us(uint32_t bytes, const rate_t *r);  // of a frame, without its checksum
void rate_begin(uint32_t who, uint32_t known, int dbm);  // another receiver, and how strong we hear it
uint32_t rate_pick(uint32_t who, uint32_t bytes, uint32_t tries);  // tries: 1 = the first one
void rate_learn(uint32_t who, uint32_t bytes, uint32_t rate, bool good);  // one try, and if it was acknowledged
