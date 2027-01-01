// SPDX-License-Identifier: MIT
// Bluetooth in a WIFI chip program. The program calls bt_loop() in cyw_loop() and, with interrupts
// off, bt_idle() before it sleeps. Nothing wakes the CPU for a Bluetooth packet, so cyw_timer() has
// to, every BT_POLL_US. The rest are calls of the Pico, see ../bt.c.
#pragma once
#include <stdbool.h>
enum { BT_POLL_US = 2000 };
void bt_loop(void);
bool bt_idle(void);
