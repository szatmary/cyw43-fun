// SPDX-License-Identifier: MIT
// The time of day, from a server on the network (SNTP) or from the Pico. Certificates need it.
#include "clock.h"
#include "cyw_chip.h"
#include "lwip/apps/sntp.h"

enum { MADE = 1767225600 };  // 1 January 2026: no clock that is right shows less

static uint32_t unix_time, at_ms;  // it was unix_time at at_ms. 0 = not known

bool clock_set(uint32_t now) {
    if (now < MADE)
        return false;
    unix_time = now;
    at_ms = cyw_time_ms();
    return true;
}

uint32_t clock_now(void) {
    if (!unix_time)
        return 0;
    uint32_t s = (cyw_time_ms() - at_ms) / 1000;
    unix_time += s;  // the count of ms starts again after 49 days
    at_ms += s * 1000;
    return unix_time;
}

void clock_ask(void) {
    sntp_stop();
    sntp_setservername(0, CYW_NET_TIME_SERVER);
    sntp_init();
}
