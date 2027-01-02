// SPDX-License-Identifier: MIT
// In place of firmware/radio/cyw_radio.c and cyw_power.c: the air has only channels
#include "cyw_power.h"

enum { POWER = 16 };  // dBm

int cyw_radio_start(void) {
    return CYW_OK;
}

int cyw_radio_tune(uint32_t mhz) {
    vb_mac_tune((mhz - 2407) / 5, POWER);
    return CYW_OK;
}

void cyw_radio_receive(bool on) {
    vb_mac_receive(on);
}

void cyw_power_start(int quarter_dbm) {}

bool cyw_power_keep(void) {
    return false;
}
