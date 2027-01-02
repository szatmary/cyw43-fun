// SPDX-License-Identifier: MIT
// The access point of the vendor firmware: switches the radio with the driver of pico-sdk; the rest is in chip/ap.c.
#include <string.h>
#include "pico/cyw43_arch.h"
#include "ap.h"

enum { IOCTL_GET_ASSOCLIST = 159 << 1 };  // a command of the firmware, as in cyw43_ll.h

static bool open, secret;  // secret = it has a password

static int station_channel(uint32_t *channel) {
    uint32_t info[3];  // channel in use, wanted, of a scan
    if (cyw43_ioctl(&cyw43_state, CYW43_IOCTL_GET_CHANNEL, sizeof info, (uint8_t *)info, CYW43_ITF_STA))
        return net_fail(EIO);
    *channel = info[0];
    return 0;
}

static bool is_open(void) {
    uint8_t question[8] = {'b', 's', 's', 0, CYW43_ITF_AP};
    uint32_t on;
    int e = cyw43_ioctl(&cyw43_state, CYW43_IOCTL_GET_VAR, sizeof question, question, CYW43_ITF_STA);
    memcpy(&on, question, sizeof on);
    return !e && on == 1;
}

// The devices of the access point, -1 = no answer from the chip. cyw43_wifi_ap_get_stas() does not tell of that
static int devices(uint32_t command, uint8_t *data, uint32_t bytes, uint8_t macs[CYW_NET_AP_LEASES][6]) {
    uint32_t n;
    if (cyw43_ioctl(&cyw43_state, command, bytes, data, CYW43_ITF_AP))
        return net_fail(EIO);
    memcpy(&n, data, sizeof n);
    if (n > CYW_NET_AP_LEASES)
        return net_fail(EIO);
    memcpy(macs, data + sizeof n, 6 * n);
    return n;
}

// All, also those that still try with a wrong password
static int associated(uint8_t macs[CYW_NET_AP_LEASES][6]) {
    uint8_t data[4 + 6 * CYW_NET_AP_LEASES] = {CYW_NET_AP_LEASES};  // room for so many, then their number
    return devices(IOCTL_GET_ASSOCLIST, data, sizeof data, macs);
}

// Only who has the right password. In an open network this list is empty
static int authorized(uint8_t macs[CYW_NET_AP_LEASES][6]) {
    static const char name[] = "autho_sta_list";
    uint8_t data[sizeof name + 4 + 6 * CYW_NET_AP_LEASES] = {0};
    memcpy(data, name, sizeof name);
    data[sizeof name] = CYW_NET_AP_LEASES;
    return devices(CYW43_IOCTL_GET_VAR, data, sizeof data, macs);
}

// The access point gets a MAC of its own. The driver leaves it that of the station, and then the chip no longer notices
// when a device falls asleep or wakes up once the board has joined a network, see docs/protocols.md
static int set_mac(const uint8_t station[6], uint8_t mac[6]) {
    static const char name[] = "bsscfg:cur_etheraddr";
    uint8_t data[sizeof name + 4 + 6] = {0};
    memcpy(mac, station, 6);
    mac[0] = (mac[0] | 2) ^ 4;  // 2 = not assigned by a manufacturer. 4, because the station's can be such a one too
    memcpy(data, name, sizeof name);
    data[sizeof name] = CYW43_ITF_AP;
    memcpy(data + sizeof name + 4, mac, 6);
    return cyw43_ioctl(&cyw43_state, CYW43_IOCTL_SET_VAR, sizeof data, data, CYW43_ITF_STA) ? net_fail(EIO) : 0;
}

int cyw_net_ap_stop(void) {
    if (!open)
        return 0;
    open = false;
    int e = cyw_net_chip_ap_down();
    cyw43_wifi_set_up(&cyw43_state, CYW43_ITF_AP, false, cyw43_arch_get_country_code());
    return e || is_open() ? net_fail(EIO) : 0;
}

int ap_start(const char *ssid, const char *password, const char *key, int security, int channel, const ap_net_t *net, const uint8_t station[6]) {
    (void)password;
    if (security != CYW_AP_WPA2)
        return net_fail(EOPNOTSUPP);
    uint8_t mac[8] = {0};
    uint32_t on = channel ? channel : AP_CHANNEL;
    if (net_joined() && station_channel(&on))
        return -1;
    if (set_mac(station, mac))
        return -1;
    int r = 0, e = cyw_net_chip_ap_up(net->ip, net->mask, net->portal, mac, &r);
    if (net_outcome(e, r) < 0)
        return -1;
    open = true;
    secret = *key;
    cyw43_wifi_ap_set_ssid(&cyw43_state, strlen(ssid), (const uint8_t *)ssid);
    cyw43_wifi_ap_set_password(&cyw43_state, strlen(key), (const uint8_t *)key);
    cyw43_wifi_ap_set_auth(&cyw43_state, secret ? CYW43_AUTH_WPA2_AES_PSK : CYW43_AUTH_OPEN);
    cyw43_wifi_ap_set_channel(&cyw43_state, on);
    cyw43_wifi_set_up(&cyw43_state, CYW43_ITF_AP, true, cyw43_arch_get_country_code());
    if (is_open())
        return 0;
    cyw_net_ap_stop();
    return net_fail(EIO);
}

int ap_devices(uint8_t macs[CYW_NET_AP_LEASES][6]) {
    return !open ? 0 : secret ? authorized(macs) : associated(macs);
}
