// SPDX-License-Identifier: MIT
// The access point on the Pico: switches the radio with the driver of pico-sdk; the rest is in chip/ap.c.
#include <string.h>
#include "pico/cyw43_arch.h"
#include "../../firmware/crypto/monocypher.h"
#include "../../pico/sockets/socket.h"
#include "cyw_ap.h"

enum { DEFAULT_CHANNEL = 6, LAST_CHANNEL = 11 };
enum { IOCTL_GET_ASSOCLIST = 159 << 1 };  // a command of the firmware, as in cyw43_ll.h

static uint32_t ip, mask;
static bool portal, open, secret;  // secret = it has a password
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

// The firmware closes without a word. A device with WPA2 that only waits for data would not notice when we open again soon.
// What goes to everybody waits for the next beacon after which all devices listen (DTIM), as some sleep until then
static int say_goodbye(void) {
    enum { GET_BEACON_INTERVAL = 75 << 1, GET_DTIM_INTERVAL = 77 << 1 };  // in units of 1024 us, and in beacons
    static const uint8_t everybody[6] = {255, 255, 255, 255, 255, 255};
    cyw_net_station_t one;
    uint32_t beacon, dtim;
    int devices = cyw_net_ap_stations(&one, 1);
    if (devices <= 0)
        return devices;
    if (cyw43_ioctl(&cyw43_state, GET_BEACON_INTERVAL, sizeof beacon, (uint8_t *)&beacon, CYW43_ITF_AP) ||
        cyw43_ioctl(&cyw43_state, GET_DTIM_INTERVAL, sizeof dtim, (uint8_t *)&dtim, CYW43_ITF_AP) ||
        net_wifi_deauthenticate(CYW43_ITF_AP, everybody))
        return -1;
    sleep_us(beacon * dtim * 1024);
    return 0;
}

int cyw_net_ap_stop(void) {
    if (!open)
        return 0;
    int e = say_goodbye();
    open = false;
    e |= cyw_net_chip_ap_down();
    cyw43_wifi_set_up(&cyw43_state, CYW43_ITF_AP, false, cyw43_arch_get_country_code());
    return e || is_open() ? net_fail(EIO) : 0;
}

// The firmware keeps the first password for WPA3 and refuses another one as long as its radio is on, and the driver does not
// tell. So the radio goes off for a moment, which would also end a connection of the board to a network
static char wpa3_password[64];  // that the firmware has

static bool needs_radio_off(const char *password) {
    return *wpa3_password && strcmp(wpa3_password, password);
}

static int set_wpa3_password(const char *password) {
    enum { RADIO_ON = 2 << 1 | 1, RADIO_OFF = 3 << 1 | 1, SETTLE_MS = 50 };  // WLC_UP and WLC_DOWN, which the driver does not name
    static const char name[] = "sae_password";
    uint8_t none[4] = {0}, data[sizeof name + 2 + 128] = {0};
    bool off = needs_radio_off(password);
    memcpy(data, name, sizeof name);
    data[sizeof name] = strlen(password);
    memcpy(data + sizeof name + 2, password, strlen(password));
    int e = off ? cyw43_ioctl(&cyw43_state, RADIO_OFF, sizeof none, none, CYW43_ITF_STA) : 0;
    if (off)
        sleep_ms(SETTLE_MS);
    e |= cyw43_ioctl(&cyw43_state, CYW43_IOCTL_SET_VAR, sizeof data, data, CYW43_ITF_AP);
    crypto_wipe(data, sizeof data);
    if (off) {
        e |= cyw43_ioctl(&cyw43_state, RADIO_ON, sizeof none, none, CYW43_ITF_STA);
        sleep_ms(SETTLE_MS);
    }
    strcpy(wpa3_password, password);
    return e ? net_fail(EIO) : 0;
}

static const uint32_t auth[] = {CYW43_AUTH_WPA2_AES_PSK, CYW43_AUTH_WPA3_WPA2_AES_PSK, CYW43_AUTH_WPA3_SAE_AES_PSK};

static int start_ap(const char *ssid, const char *key, int channel) {
    cyw_net_info_t info;
    uint8_t mac[8] = {0};
    if (cyw_net_info(&info) || cyw_net_ap_stop() || (security != CYW_AP_WPA2 && set_wpa3_password(key)))
        return -1;
    uint32_t on = channel ? channel : DEFAULT_CHANNEL;
    if (net_joined() && station_channel(&on))
        return -1;
    if (set_mac(info.mac, mac))
        return -1;
    int r = 0, e = cyw_net_chip_ap_up(ip ? ip : htonl(0xc0a80401), ip ? mask : htonl(0xffffff00), portal, mac, &r);
    if (net_outcome(e, r) < 0)
        return -1;
    open = true;
    secret = *key;
    cyw43_wifi_ap_set_ssid(&cyw43_state, strlen(ssid), (const uint8_t *)ssid);
    cyw43_wifi_ap_set_password(&cyw43_state, strlen(key), (const uint8_t *)key);
    cyw43_wifi_ap_set_auth(&cyw43_state, secret ? auth[security] : CYW43_AUTH_OPEN);
    cyw43_wifi_ap_set_channel(&cyw43_state, on);
    cyw43_wifi_set_up(&cyw43_state, CYW43_ITF_AP, true, cyw43_arch_get_country_code());
    if (is_open())
        return 0;
    cyw_net_ap_stop();
    return net_fail(EIO);
}

int cyw_net_ap(const char *ssid, const char *password, int channel) {
    char key[65];  // with the password the firmware would make the key again for everybody who joins, see wpa_key.h
    cyw_net_info_t info;
    int kind = net_secret(ssid, password);
    if (kind < 0)
        return -1;
    if (channel < 0 || channel > LAST_CHANNEL || security < CYW_AP_WPA2 || security > CYW_AP_WPA3 ||
        (security != CYW_AP_WPA2 && kind != SECRET_PASSWORD))
        return net_fail(EINVAL);
    if (cyw_net_info(&info))
        return -1;
    if (security != CYW_AP_WPA2 && needs_radio_off(password) &&
        cyw43_wifi_link_status(&cyw43_state, CYW43_ITF_STA) > CYW43_LINK_DOWN)
        return net_fail(EBUSY);
    int r = 0;
    if (security != CYW_AP_WPA2)
        strcpy(key, password);  // WPA3 needs it
    else
        r = net_key(ssid, password, key);
    if (!r)
        r = start_ap(ssid, key, channel);
    crypto_wipe(key, sizeof key);
    return r;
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
