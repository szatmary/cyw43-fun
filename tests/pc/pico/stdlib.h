// SPDX-License-Identifier: MIT
// What http.c, mqtt.c and others.c use of the Pico SDK.
#pragma once
#include <stdint.h>
#include "../pc.h"
#include "../os.h"
#undef MIN
#undef MAX
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))

typedef uint32_t absolute_time_t;

static inline absolute_time_t get_absolute_time(void) {
    return os_ms();
}
static inline uint32_t to_ms_since_boot(absolute_time_t ms) {
    return ms;
}
static inline uint32_t time_us_32(void) {
    return os_ms() * 1000;
}
