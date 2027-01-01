// SPDX-License-Identifier: MIT
// Inside of the chip program, with lwIP (../lwip/net.c) and without (tight.c).
#pragma once
#include "cyw_chip.h"
#include "../../pico/sockets/cyw_net_types.h"

// What was written before must be there before what is written next: the Pico reads at any time
static inline void publish(void) {
    __sync_synchronize();  // dmb
}

extern net_health_t health;
uint32_t cyw_stack_left(void);  // in start.c, or in bare/link.c

int net_link(bool up);  // in net.c or tight.c: the network is there, or lost. Only from the main loop
bool key_round(void);  // key.c. True = has more to do: no sleep now
