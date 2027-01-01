// SPDX-License-Identifier: MIT
// The network for socket.c without vendor firmware (CYW_NET_BARE), an EXPERIMENT: joining and keys are those of
// examples/wifi_bare. They only go on inside of the calls of cyw_net.h: a program that calls none of them for some
// seconds can miss a new key, and then the access point ends the connection.
#include <string.h>
#include "pico/stdlib.h"
#include "ccmp.h"
#include "join.h"
#include "wpa.h"
#include "../socket.h"

bool net_joined(void) {
    return join_up();
}

void net_wifi_poll(void) {
    join_poll();
}

int net_wifi_start(uint8_t mac[6]) {
    int e = cyw_run(&cyw_net_chip);
    if (!e)
        join_begin(mac);
    return e;
}

int net_wifi_leave(void) {
    join_leave();
    return net_follow_link();
}

int net_wifi_join(const char *ssid, const char *password, absolute_time_t end) {
    uint8_t pmk[32];
    char key[65];
    if (net_key(ssid, password, key))
        return -1;
    if (!*key)
        return net_fail(EOPNOTSUPP);  // open networks
    for (int i = 0; i < 64; i++)
        pmk[i / 2] = pmk[i / 2] << 4 | (key[i] & 15) + (key[i] > '9' ? 9 : 0);
    if (net_wifi_leave())
        return -1;
    wpa_pmk(pmk);
    join_network(ssid);
    for (cyw_net_info_t info;;) {
        if (cyw_net_info(&info))
            return -1;
        if (info.up)
            return 0;
        if (time_reached(end))
            return net_fail(!join_channel ? (join_unfit ? EOPNOTSUPP : ENOENT) : net_joined() ? ETIMEDOUT : EACCES);
        sleep_us(500);
    }
}

// ---- For join.c and wpa.c -----------------------------------------------------------------------

void join_link(bool up) {
    net_link_changes++;
}

void join_packet(const uint8_t *frame, const uint8_t *content, uint32_t bytes) {}  // they stay in the chip

void ccmp_forget(void) {
    cyw_check(cyw_net_chip_radio_forget());
}

void ccmp_key(uint32_t which, const uint8_t key[16], uint64_t last) {
    link_key_t k = {.which = which, .last = last};
    memcpy(k.key, key, 16);
    cyw_check(cyw_net_chip_radio_key(&k));
}

uint32_t ccmp_seal(uint8_t *f, uint32_t n) {
    f[1] |= 0x40;  // the chip does it then
    return 24 + CCMP_HEAD + n + CCMP_PROOF;
}

int ccmp_open(uint8_t *f, uint32_t bytes, uint32_t opened) {
    return opened ? (int)(bytes - 24 - CCMP_HEAD - CCMP_PROOF) : -1;
}
