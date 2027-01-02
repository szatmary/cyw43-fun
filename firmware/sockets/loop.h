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

void net_serve(uint32_t ip, uint32_t mask);  // tight.c with CYW_NET_AP: we are the access point and have this address, 0 = not any more
int net_link(bool up);  // in net.c or tight.c: the network is there, or lost. Only from the main loop
void net_moved(void);   // we reach it through another access point now. Our address stays if the router is still there
bool key_round(void);  // key.c. True = has more to do: no sleep now
uint32_t key_made(void);  // key.c. How many keys it has made
