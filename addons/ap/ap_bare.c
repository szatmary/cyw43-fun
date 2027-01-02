// SPDX-License-Identifier: MIT
// The access point of our own firmware, firmware/wifi/ap.c.
#include <string.h>
#include "pico/stdlib.h"
#include "../../firmware/crypto/monocypher.h"
#include "ap.h"

static bool open;

static void to_bytes(const char *key, uint8_t bytes[32]) {  // from 64 digits
    for (int i = 0; i < 64; i++)
        bytes[i / 2] = bytes[i / 2] << 4 | ((key[i] & 15) + (key[i] > '9' ? 9 : 0));
}

int ap_start(const char *ssid, const char *password, const char *key, int security, int channel, const ap_net_t *net, const uint8_t mac[6]) {
    static const ap_security_t ways[] = {[CYW_AP_WPA2] = AP_WPA2, [CYW_AP_WPA2_WPA3] = AP_WPA2_WPA3, [CYW_AP_WPA3] = AP_WPA3};
    link_open_t n = {0};
    int r = 0;
    strncpy(n.name, ssid, sizeof n.name - 1);
    if (*key) {
        to_bytes(key, n.key);
        n.security = ways[security];
    }
    if (security != CYW_AP_WPA2)
        strncpy(n.password, password, sizeof n.password - 1);
    int e = cyw_net_chip_radio_open(&n, channel ? channel : AP_CHANNEL, &r);
    crypto_wipe(&n, sizeof n);
    if (!e && r == NET_E_STATE)
        return net_fail(EBUSY);
    if (net_outcome(e, r) < 0)
        return -1;
    open = true;
    e = cyw_net_chip_ap_up(net->ip, net->mask, net->portal, &r);
    if (!e && !r)
        return 0;
    cyw_net_ap_stop();
    return net_outcome(e, r);
}

int cyw_net_ap_stop(void) {
    bool is_open = open;
    if (!open)
        return 0;
    if (cyw_net_chip_ap_down() || cyw_net_chip_radio_close())
        return net_fail(EIO);
    while (is_open) {  // it says goodbye, for a quarter of a second
        sleep_ms(10);
        if (cyw_net_chip_radio_is_open(&is_open))
            return net_fail(EIO);
    }
    open = false;
    return 0;
}

int ap_devices(uint8_t macs[CYW_NET_AP_LEASES][6]) {
    link_stations_t s;
    uint32_t n = 0;
    if (!open)
        return 0;
    if (cyw_net_chip_radio_stations(&s, &n))
        return net_fail(EIO);
    n = MIN(n, CYW_NET_AP_LEASES);
    memcpy(macs, s.address, 6 * n);
    return n;
}
