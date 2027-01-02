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

// While nothing happens the main loop makes a round this often, for its time limits and for Bluetooth, which has no interrupt
#if CYW_NET_BLUETOOTH
#include "../../addons/bluetooth/chip/bt.h"
enum { ROUND_US = BT_POLL_US };
#else
enum { ROUND_US = 10000 };
#endif
// From an interrupt: the main loop has to make a round before it sleeps again. In tight.c or net.c
void loop_wake(void);

// cyw_sleep(), and how long it took for health.asleep
static inline void loop_sleep(void) {
    static uint32_t rest;
    uint32_t t = cyw_cycles();
    cyw_sleep();
    rest += cyw_cycles() - t;
    health.asleep += rest >> 6, rest &= 63;
}

void net_serve(uint32_t ip, uint32_t mask);  // tight.c with CYW_NET_AP: we are the access point and have this address, 0 = not any more
int net_link(bool up);  // in net.c or tight.c: the network is there, or lost. Only from the main loop
bool key_round(void);  // key.c. True = has more to do: no sleep now
uint32_t key_made(void);  // key.c. How many keys it has made
