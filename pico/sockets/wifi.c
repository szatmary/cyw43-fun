// SPDX-License-Identifier: MIT
// The network for socket.c without vendor firmware (CYW_NET_BARE), an EXPERIMENT. link.c joins in the chip, and comes back
// into the network by itself. Here is only the name, the key, and what became of it.
#include <string.h>
#include "pico/rand.h"
#include "pico/stdlib.h"
#include "pico/unique_id.h"
#include "socket.h"

bool net_joined(void) {
    link_joined_t j;
    return !cyw_net_chip_read_joined(&j) && j.up;
}

int net_wifi_start(uint8_t mac[6]) {
    link_start_t s;
    pico_unique_board_id_t u;
    pico_get_unique_board_id(&u);
    memcpy(mac, u.id + 2, 6), mac[0] = (mac[0] & 0xfc) | 2;  // an address nobody else has
    memcpy(s.address, mac, 6);
    for (int i = 0; i < 4; i++)
        ((uint64_t *)s.seed)[i] = get_rand_64();
    int e = cyw_run(&cyw_net_chip), result = 0;
    if (!e)
        e = cyw_net_chip_radio_start(&s, &result);
    return e ? e : result;
}

int net_wifi_leave(void) {
    return cyw_net_chip_radio_leave() ? net_fail(EIO) : 0;
}

int net_wifi_join(const char *ssid, const char *password, absolute_time_t end) {
    link_network_t n = {0};
    char key[65];
    if (net_key(ssid, password, key))
        return -1;
    if (!*key)
        return net_fail(EOPNOTSUPP);  // open networks
    strncpy(n.name, ssid, sizeof n.name - 1);
    for (int i = 0; i < 64; i++)
        n.key[i / 2] = n.key[i / 2] << 4 | (key[i] & 15) + (key[i] > '9' ? 9 : 0);
    int e = cyw_net_chip_radio_enter(&n);
    memset(&n, 0, sizeof n);
    if (e)
        return net_fail(EIO);
    for (;;) {
        cyw_net_info_t info;
        link_joined_t j;
        if (cyw_net_info(&info))
            return -1;
        if (info.up)
            return 0;
        if (cyw_net_chip_read_joined(&j) || j.error)
            return net_fail(EIO);
        if (time_reached(end))
            return net_fail(!j.channel ? ENOENT : j.channel < 0 ? EOPNOTSUPP : j.up ? ETIMEDOUT : EACCES);
        sleep_us(500);
    }
}
