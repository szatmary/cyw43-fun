// SPDX-License-Identifier: MIT
// The access point on the Pico: what is the same with the vendor firmware (ap_vendor.c) and our own (ap_bare.c).
#include <string.h>
#include "../../firmware/crypto/monocypher.h"
#include "ap.h"

enum { LAST_CHANNEL = 11 };

static uint32_t ip, mask;
static bool portal;
static int security;

void cyw_net_ap_address(uint32_t new_ip, uint32_t new_mask) {
    ip = new_ip;
    mask = new_mask;
}

void cyw_net_ap_portal(bool on) {
    portal = on;
}

void cyw_net_ap_security(int new_security) {
    security = new_security;
}

int cyw_net_ap(const char *ssid, const char *password, int channel) {
    char key[65];  // with the password the firmware would make the key again for everybody who joins, see wpa_key.h
    cyw_net_info_t info;
    ap_net_t net = {ip ? ip : htonl(0xc0a80401), ip ? mask : htonl(0xffffff00), portal};
    if (channel < 0 || channel > LAST_CHANNEL || security < CYW_AP_WPA2 || security > CYW_AP_WPA3)
        return net_fail(EINVAL);
    if (security != CYW_AP_WPA2 && (!password || strlen(password) < 8 || strlen(password) > 63))  // SAE needs the password itself
        return net_fail(EINVAL);
    int r = cyw_net_info(&info) || net_key(ssid, password, key) || cyw_net_ap_stop() ? -1 : ap_start(ssid, password, key, security, channel, &net, info.mac);
    crypto_wipe(key, sizeof key);
    return r;
}

int cyw_net_ap_stations(cyw_net_station_t *list, int most) {
    uint8_t macs[CYW_NET_AP_LEASES][6];
    cyw_net_info_t info;
    if (most < 0)
        return net_fail(EINVAL);
    if (cyw_net_info(&info))
        return -1;  // there is no chip
    int n = ap_devices(macs);
    n = MIN(n, most);
    for (int i = 0; i < n; i++) {
        uint8_t mac[8] = {0};
        memcpy(mac, macs[i], 6);
        memcpy(list[i].mac, macs[i], 6);
        if (cyw_net_chip_ap_find(mac, &list[i].ip))
            return net_fail(EIO);
    }
    return n;
}
