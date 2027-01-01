// SPDX-License-Identifier: MIT
// The access point on the Pico: switches the radio with the driver of pico-sdk; the rest is in ../chip/ap.c.
#include <string.h>
#include "pico/cyw43_arch.h"
#include "../socket.h"
#include "cyw_ap.h"
#include "net_ap.h"
#include "../wpa_key.h"

enum { DEFAULT_CHANNEL = 6, LAST_CHANNEL = 11 };
enum { SIGN_OFF_MS = 1000 };           // after joining. The devices may have to follow to another channel before
enum { REASON_LEAVING = 3 };           // IEEE 802.11: the sender leaves, or has left
enum { IOCTL_DEAUTH = 201 << 1 | 1, IOCTL_GET_ASSOCLIST = 159 << 1 };  // commands of the firmware, as in cyw43_ll.h

static uint32_t ip, mask;
static bool portal, open, secret;  // secret = it has a password

void cyw_net_ap_address(uint32_t new_ip, uint32_t new_mask) {
    ip = new_ip;
    mask = new_mask;
}

void cyw_net_ap_portal(bool on) {
    portal = on;
}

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

// When the board joins another network, the firmware goes on hearing the devices of the access point, but mostly what
// it sends them does not arrive any more until they join again. So this signs them off. They hear of it at the latest
// when they send something
static void sign_off(async_context_t *context, async_at_time_worker_t *worker) {
    uint8_t macs[CYW_NET_AP_LEASES][6];
    int n = associated(macs), e = n < 0;
    for (int i = 0; i < n && !e; i++) {
        uint8_t who[12] = {REASON_LEAVING};
        memcpy(who + 4, macs[i], 6);
        e = cyw43_ioctl(&cyw43_state, IOCTL_DEAUTH, sizeof who, who, CYW43_ITF_AP);
    }
    if (e)  // no answer from the chip: once more
        async_context_add_at_time_worker_in_ms(context, worker, SIGN_OFF_MS);
}
static async_at_time_worker_t signing_off = {.do_work = sign_off};

void net_ap_on_link(void) {
    async_context_t *context = cyw43_arch_async_context();
    async_context_remove_at_time_worker(context, &signing_off);
    if (open)
        async_context_add_at_time_worker_in_ms(context, &signing_off, SIGN_OFF_MS);
}

int cyw_net_ap_stop(void) {
    if (!open)
        return 0;
    open = false;
    async_context_remove_at_time_worker(cyw43_arch_async_context(), &signing_off);  // not the devices of the next one
    int e = cyw_net_chip_ap_down();
    cyw43_wifi_set_up(&cyw43_state, CYW43_ITF_AP, false, cyw43_arch_get_country_code());
    return e || is_open() ? net_fail(EIO) : 0;
}

int cyw_net_ap(const char *ssid, const char *password, int channel) {
    size_t name_bytes = strlen(ssid), key_bytes = password ? strlen(password) : 0;
    cyw_net_info_t info;
    if (!name_bytes || name_bytes > 32 || (key_bytes && (key_bytes < 8 || key_bytes > 63)) || channel < 0 ||
        channel > LAST_CHANNEL)
        return net_fail(EINVAL);
    if (cyw_net_info(&info) || cyw_net_ap_stop())
        return -1;
    uint32_t on = channel ? channel : DEFAULT_CHANNEL;
    if (net_joined() && station_channel(&on))
        return -1;
    int r = 0, e = cyw_net_chip_ap_up(ip ? ip : htonl(0xc0a80401), ip ? mask : htonl(0xffffff00), portal, &r);
    if (net_outcome(e, r) < 0)
        return -1;
    open = true;
    secret = key_bytes;
    cyw43_wifi_ap_set_ssid(&cyw43_state, name_bytes, (const uint8_t *)ssid);
    if (key_bytes) {
        // With the password the firmware would make the key again for everybody who joins, see wpa_key.h
        char key[64];
        wpa_key(ssid, name_bytes, password, key_bytes, key);
        cyw43_wifi_ap_set_password(&cyw43_state, sizeof key, (const uint8_t *)key);
    }
    cyw43_wifi_ap_set_auth(&cyw43_state, key_bytes ? CYW43_AUTH_WPA2_AES_PSK : CYW43_AUTH_OPEN);
    cyw43_wifi_ap_set_channel(&cyw43_state, on);
    cyw43_wifi_set_up(&cyw43_state, CYW43_ITF_AP, true, cyw43_arch_get_country_code());
    if (is_open())
        return 0;
    cyw_net_ap_stop();
    return net_fail(EIO);
}

int cyw_net_ap_stations(cyw_net_station_t *list, int most) {
    uint8_t macs[CYW_NET_AP_LEASES][6];
    cyw_net_info_t info;
    if (most < 0)
        return net_fail(EINVAL);
    if (!open)
        return cyw_net_info(&info);  // 0, or the error that there is no chip
    int n = secret ? authorized(macs) : associated(macs);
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
