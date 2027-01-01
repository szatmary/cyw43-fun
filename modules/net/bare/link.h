// What the chip and the Pico tell each other about the radio, with CYW_NET_BARE
#pragma once
#include "../../../examples/wifi_bare/frame.h"

typedef struct {
    uint32_t which;  // CCMP_PAIR ...
    uint8_t key[16];
    uint64_t last;  // number of the last frame that used it
} link_key_t;

typedef struct {        // for measurements. The Pico may set all of it to 0
    uint32_t cycles;    // the interrupt took so many, of 96 in a us
    uint32_t deaf;      // longest time between two looks at the radio, cycles, without those while a frame was sent
    uint32_t full;      // frames that were not acknowledged because there was no room for them
    uint32_t tries, lost;  // to send a frame; and frames that nobody acknowledged
    uint32_t send_us;   // the longest time a frame needed until it was acknowledged
} link_count_t;
