// SPDX-License-Identifier: MIT
// Transmit power that the chip measures and holds itself, as with the vendor firmware: a target in dBm, a detector at the
// antenna and a table of 128 steps. cyw_radio_power() sets a step by hand instead, and nobody measures it.
#pragma once
#include "cyw_radio.h"

enum { CYW_POWER_MOST = 255 };  // as cyw_tx_most says for each rate

// After cyw_radio_start(), cyw_radio_tune() and mac_setup(), with nothing on its way. Takes some ms and sends a test tone
void cyw_power_start(int quarter_dbm);
// Measures all of it again, and the zero of the receiver, if the chip is 20 degrees warmer or colder than the last time, as the
// vendor firmware does. true = it did, and what the receiver has is from the test tone
bool cyw_power_keep(void);
// The most that any rate gets, in quarters of a dBm. Each rate also stays below its own limit in cyw_tx_most
void cyw_power_most(int quarter_dbm);
int cyw_power_read(void);  // what the detector measured in the last frame, in eighths of a dBm; about 58 = 7 dBm or less
