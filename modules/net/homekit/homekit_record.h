// SPDX-License-Identifier: MIT
// What homekit.c on the Pico and ../chip/homekit.c tell each other.
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum {  // net_status_t.head of HomeKit's socket: what waits for the Pico
    HOMEKIT_HAS_STORE = 1,  // the pairings have changed and need to be saved
    HOMEKIT_HAS_NEWS = 2,   // for homekit_next()
};

enum { HOMEKIT_RANDOM = 544 };  // bytes that homekit_begin() gets

enum { HOMEKIT_NO_NEWS, HOMEKIT_NEWS_WRITTEN, HOMEKIT_NEWS_IDENTIFY, HOMEKIT_NEWS_PAIRED };

typedef struct {
    uint16_t id;
    bool is_float;  // value has its bits
    int32_t value;  // PAIRED: 1 = paired, 0 = not any more
} homekit_news_t;
