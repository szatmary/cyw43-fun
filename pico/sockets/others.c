// SPDX-License-Identifier: MIT
// Protocols on the Pico have something to do on their connections while the application waits for another one, or has closed
// them. So every call that looks at sockets, see net_look_at() in socket.c, also runs these.
#include "pico/stdlib.h"
#include "socket.h"

enum {
    OTHERS_US = 1000,    // a call that waits for one socket looks at the others this often
    PAUSE_MS = 1000,     // longer ones between two looks do not count
    LIMITS_US = 100000,  // how exact their time limits are while a call sleeps
};
static uint32_t watched;

static bool any_protocol(void) {
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (net_fds[i].open && (net_fds[i].http || net_is_mqtt(i)))
            return true;
    return false;
}

// The time limits of the protocols go by this: milliseconds in which somebody looked at the sockets. In the rest the other
// side cannot be blamed, its bytes may wait here
uint32_t net_watched_ms(void) {
    return watched;
}

int net_round(int first, int count, const net_status_t *s) {
    static uint32_t last;
    uint32_t now = to_ms_since_boot(get_absolute_time());
    watched += MIN(now - last, PAUSE_MS);
    last = now;
    return net_http_round(first, count, s) || net_mqtt_round(first, count, s) ? -1 : 0;
}

// Their limits end by themselves, without a change in the chip that it would signal
uint64_t net_protocols_due(uint64_t now_us) {
    return any_protocol() ? now_us + LIMITS_US : UINT64_MAX;
}

int net_others(void) {
    static uint32_t last;
    uint32_t now = time_us_32();
    if (now - last < OTHERS_US || !any_protocol())
        return 0;
    last = now;
    net_status_t all[CYW_NET_SOCKETS];
    return net_look_at(0, CYW_NET_SOCKETS, all);
}
