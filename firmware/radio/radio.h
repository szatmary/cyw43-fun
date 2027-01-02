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
void radio_free(wmac_frame_t *m);  // one that join_frame() has kept, when it is not needed any more
// Block Ack, see ../wifi/block.h: a new agreement for a traffic class, from the frame with this number on, and the number
// before which the access point sends nothing any more
void radio_block(uint32_t class, uint32_t number);
uint32_t radio_block_from(uint32_t class);
static inline uint32_t radio_us(void) {
    return cyw_time_us();
}
