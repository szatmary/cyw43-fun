// SPDX-License-Identifier: MIT
// Protocols on the Pico have something to do on their connections while the application waits for another one, or has closed
// them. So every call that looks at sockets, see net_look_at() in socket.c, also runs these.
#include "pico/stdlib.h"
#include "socket.h"

enum { OTHERS_US = 1000 };  // a call that waits for one socket looks at the others this often

int net_round(int first, int count, const net_status_t *s) {
    return net_http_round(first, count, s) || net_mqtt_round(first, count, s) ? -1 : 0;
}

int net_others(void) {
    static uint32_t last;
    uint32_t now = time_us_32();
    bool any = false;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        any |= net_fds[i].open && (net_fds[i].http || net_is_mqtt(i));
    if (!any || now - last < OTHERS_US)
        return 0;
    last = now;
    net_status_t all[CYW_NET_SOCKETS];
    return net_look_at(0, CYW_NET_SOCKETS, all);
}
