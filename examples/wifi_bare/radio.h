// What join.c needs of the radio. Here these are calls of the chip, in modules/net/bare it is in the chip itself
#pragma once
#include <stdbool.h>
#include "frame.h"
#ifdef CYW_NET_BARE
#include "cyw_chip.h"

void radio_tune(uint32_t channel);
void radio_slot(bool is_short);
void radio_join(const uint8_t address[6]);  // takes the frames of this access point. Zeros = beacons of all
bool radio_send(uint8_t *f, uint32_t bytes, bool fast);  // numbers it, see mac_send()
static inline uint32_t radio_us(void) {
    return cyw_time_us();
}
#else
#include <stdio.h>
#include <string.h>
#include "pico/stdlib.h"
#include "wmac.h"  // made from wmac.c

static inline void radio_tune(uint32_t channel) {
    int e;
    cyw_check(wmac_tune(channel, &e)), cyw_check(e);
}
static inline void radio_slot(bool is_short) {
    cyw_check(wmac_slot(is_short));
}
static inline void radio_join(const uint8_t address[6]) {
    cyw_check(wmac_join(address));
}
static inline bool radio_send(uint8_t *f, uint32_t bytes, bool fast) {  // false = nobody acknowledged it
    static uint16_t number;
    int times;
    number += 16, memcpy(f + 22, &number, 2);
    cyw_check(wmac_send(f, bytes, fast, &times));
    return times;
}
static inline uint32_t radio_us(void) {
    return time_us_32();
}
#endif
