// SPDX-License-Identifier: MIT
// In place of firmware/radio/cyw_radio.c: the air has only channels
#include "cyw_radio.h"

static int power;

int cyw_radio_start(void) {
    return CYW_OK;
}

int cyw_radio_tune(uint32_t mhz) {
    vb_mac_tune((mhz - 2407) / 5, power);
    return CYW_OK;
}

void cyw_radio_receive(bool on) {
    vb_mac_receive(on);
}

void cyw_radio_power(int dbm) {
    power = dbm;
}
