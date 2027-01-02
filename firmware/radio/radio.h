// What join.c needs of the radio, in link.c of ../wifi
#pragma once
#include <stdbool.h>
#include "frame.h"
#include "cyw_chip.h"

void radio_tune(uint32_t channel);
void radio_slot(bool is_short);
// Takes the frames of this access point. Zeros = beacons of all. rates: bits for 6, 12, 24 Mb/s, those that everybody must know
void radio_join(const uint8_t address[6], uint32_t rates);
bool radio_send(uint8_t *f, uint32_t bytes, bool fast);  // numbers it, see mac_send()
void radio_doze(uint32_t number, uint32_t interval);  // these as in mac.h
void radio_doze_group(bool more);
doze_wish_t radio_doze_wish(void);
bool radio_asleep(void);  // the access point knows that we sleep between its beacons
static inline uint32_t radio_us(void) {
    return cyw_time_us();
}
