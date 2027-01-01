// SPDX-License-Identifier: MIT
// What the Pico and the chip tell each other: homekit.c and ../chip/homekit.c, or with Bluetooth the
// homekit.c and chip/homekit.c of ../../bluetooth.
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum {  // net_status_t.head of HomeKit's socket: what waits for the Pico
    HOMEKIT_HAS_STORE = 1,  // the pairings have changed and need to be saved
    HOMEKIT_HAS_NEWS = 2,   // for homekit_next()
};

enum { HOMEKIT_RANDOM = 544 };  // bytes that the chip gets at the start

typedef struct {  // with Bluetooth: of the table, of the pairings, or the random numbers
    uint8_t data[HOMEKIT_RANDOM];
} homekit_part_t;

enum {  // homekit_news_t.kind
    HOMEKIT_NO_NEWS,
    HOMEKIT_NEWS_WRITTEN,
    HOMEKIT_NEWS_IDENTIFY,
    HOMEKIT_NEWS_PAIRED,
    HOMEKIT_NEWS_STORE,  // only with Bluetooth: the pairings need to be saved
};

typedef struct {
    uint16_t id;
    uint8_t kind;
    bool is_float;  // value has its bits
    int32_t value;  // PAIRED: 1 = paired, 0 = not any more
} homekit_news_t;
