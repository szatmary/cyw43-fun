// SPDX-License-Identifier: MIT
// The network for socket.c with the vendor firmware: starts it, joins, and follows the link. The driver of pico-sdk
// tells about the link in its interrupt.
#include <string.h>
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"
#include "cyw/program.h"
#include "../../firmware/crypto/monocypher.h"
#include "offer.h"
#include "socket.h"

enum { LEAVE_MS = 1000, SEARCH_MS = 10000, PROVEN = 4 };
enum { WPA3_REFUSED = 15, WPA3_SILENT = 16 };  // reasons of CYW43_EV_AUTH: status codes of IEEE 802.11, 9.4.1.9
enum { EVENT_ADDRESS = 8 };  // in the part of the event that the driver does not name: after auth_type and datalen
enum { NO_KEYS_STATUS = 4, NO_KEYS_REASON = 15 };  // of CYW43_EV_PSK_SUP: the access point sent no keys in time

// CYW43_LINK_JOIN of the driver also means that it still tries, and it does not tell when it is back in an open network
static volatile bool associated, keyed;
static bool open_network;
static bool wpa3;  // the firmware is asked to join with it, and with nothing else
static volatile bool renews;  // the link ends and begins anew, see on_link_event()
static volatile bool thrown_out;  // by the access point. The firmware asks to be taken back, and only then ends the link
static uint8_t bssid[6];  // of the access point

bool net_joined(void) {
    return associated && !thrown_out && (keyed || open_network);
}

static void unlinked(void) {
    associated = keyed = renews = thrown_out = false;
    net_link_changes++;
}

// on_link_event() knows better
void cyw43_cb_tcpip_set_link_up(cyw43_t *self, int itf) {}
void cyw43_cb_tcpip_set_link_down(cyw43_t *self, int itf) {}

// The clock in the beacons of the access point went back: it has begun anew and does not know us any more. With WPA2 we
// would hear that only when we send something
static bool has_begun_anew(const cyw43_async_event_t *event) {
    enum { CLOCK_WENT_BACK = 22 };
    return event->event_type == CLOCK_WENT_BACK && !memcmp(event->_1 + EVENT_ADDRESS, bssid, sizeof bssid);
}

static void on_link_event(const cyw43_async_event_t *event) {
    bool was = net_joined();
    if (event->event_type == CYW43_EV_DEAUTH_IND || event->event_type == CYW43_EV_DISASSOC_IND) {
        thrown_out = true;
        keyed = false;
    }
    // 6 = done. Other events can come when the access point renews its keys; if that fails, it ends the link
    if (event->event_type == CYW43_EV_PSK_SUP && event->status == 6)
        keyed = true;
    if (event->event_type == CYW43_EV_LINK && event->interface == CYW43_ITF_STA && !event->status) {
        associated = event->flags & 1;
        keyed &= associated;
        thrown_out = false;
        memcpy(bssid, event->_1 + EVENT_ADDRESS, sizeof bssid);
    }
    if (net_joined() != was)
        net_link_changes++;
    if (has_begun_anew(event))
        net_link_doubt = true;
    // After a loss the firmware asks the access point to take it back. Some do and then send no keys, like that of a
    // Pico W, and the driver would ask the same again for ever. Leaving first makes it a new connection. The firmware
    // only takes the request after the end of the old one
    if (event->event_type == CYW43_EV_PSK_SUP && event->status == NO_KEYS_STATUS && event->reason == NO_KEYS_REASON) {
        cyw43_state.pend_rejoin = false;
        cyw43_state.pend_disassoc = true;  // the driver has just asked for its poll function, which does this
        renews = true;
    } else if (renews && !associated) {
        renews = false;
        cyw43_state.pend_rejoin = true;
        cyw43_schedule_internal_poll_dispatch(cyw43_poll);
    }
}

// Frames that are no IP. The firmware and the driver handle what matters of them
void cyw43_cb_process_ethernet(void *self, int itf, size_t bytes, const uint8_t *frame) {}

int cyw43_tcpip_link_status(cyw43_t *self, int itf) {
    return cyw43_wifi_link_status(self, itf);
}

// The driver calls both a wrong password: a key exchange that failed, and an access point that did not
// answer. The second is common after a reset of the board, when the access point still has the old
// session, and goes away with another try. net.cmake puts this function before the driver's.
static volatile bool key_failed, key_refused;
void __real_cyw43_cb_process_async_event(void *self, const cyw43_async_event_t *event);
void espnow_on_event(const cyw43_async_event_t *event);

void (*net_wifi_watch)(const cyw43_async_event_t *event);

static volatile bool search_cut;

// The firmware ends a search early when it joins by itself at that moment. The driver would wait for ever
static void on_search_event(const cyw43_async_event_t *event) {
    enum { SEARCHES = 1, SEARCH_ENDED = 2, DONE = 0, FOUND_ONE = 8 };  // wifi_scan_state of the driver, status of the event
    if (event->event_type != CYW43_EV_ESCAN_RESULT || event->status == DONE || event->status == FOUND_ONE ||
        cyw43_state.wifi_scan_state != SEARCHES)
        return;
    search_cut = true;
    cyw43_state.wifi_scan_state = SEARCH_ENDED;
}

void __wrap_cyw43_cb_process_async_event(void *self, const cyw43_async_event_t *event) {
    if (net_wifi_watch)
        net_wifi_watch(event);
#ifdef CYW_NET_ESPNOW
    espnow_on_event(event);  // in ../espnow/espnow.c
#endif
    if (event->interface == CYW43_ITF_AP)
        return;  // the driver would take a device that leaves our access point for the end of our own connection
    on_search_event(event);
    __real_cyw43_cb_process_async_event(self, event);
    if (wpa3)  // the driver goes down to the first WPA when an access point with this name does not have WPA3
        cyw43_state.pend_rejoin_wpa = false;
    on_link_event(event);
    // WPA3 checks the password before there is a link. Not every access point says that it is wrong, some just stop
    // answering, and so does one that has no time. So only the first is sure at once
    if (wpa3 && event->event_type == CYW43_EV_AUTH && event->status != CYW43_STATUS_UNSOLICITED) {
        bool failed = event->status == CYW43_STATUS_FAIL;
        key_refused = failed && event->reason == WPA3_REFUSED;
        key_failed = key_refused || (failed && event->reason == WPA3_SILENT);
    }
    if (wpa3 || event->event_type != CYW43_EV_PSK_SUP)
        return;  // WPA3 has proven the password before these keys, so their end says nothing about it
    key_failed = event->status != 6;  // 6 = done. Some access points say nothing to a wrong password
    if (cyw43_wifi_link_status(&cyw43_state, CYW43_ITF_STA) == CYW43_LINK_BADAUTH)
        key_refused = true;
}

int net_wifi_start(uint8_t mac[6]) {
    if (cyw43_arch_init())
        return CYW_E_NO_CHIP;
    cyw43_arch_enable_sta_mode();
    cyw43_wifi_pm(&cyw43_state, CYW43_PERFORMANCE_PM);
    int e = cyw_run(&cyw_net_chip);
    if (e)
        return e;
#if CYW_NET_MDNS
    static uint8_t groups[2][6] = {{1, 0, 0x5e, 0, 0, 1}, {1, 0, 0x5e, 0, 0, 251}};  // the firmware drops others
    for (int i = 0; i < 2; i++)
        if (cyw43_wifi_update_multicast_filter(&cyw43_state, groups[i], true))
            return CYW_E_NO_CHIP;
#endif
    cyw43_wifi_get_mac(&cyw43_state, CYW43_ITF_STA, mac);
    return CYW_OK;
}

void cyw_net_led(bool on) {
    cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, on);
}

int net_wifi_deauthenticate(int interface, const uint8_t to[6]) {
    enum { DEAUTHENTICATE = 201 << 1 | 1, LEAVING = 3, SEND_MS = 20 };  // the driver does not name the command
    struct { uint32_t reason; uint8_t to[6], unused[2]; } request = {LEAVING};
    memcpy(request.to, to, sizeof request.to);
    if (cyw43_ioctl(&cyw43_state, DEAUTHENTICATE, sizeof request, (uint8_t *)&request, interface))
        return net_fail(EIO);
    sleep_ms(SEND_MS);
    return 0;
}

// An access point does not hear that the firmware leaves when the connection has protected management frames, as with WPA3. It
// then still takes the board for connected and holds up its next join for 7 s. It hears this, which has to come first
static int say_goodbye(void) {
    return net_wifi_deauthenticate(CYW43_ITF_STA, bssid);
}

int net_wifi_leave(void) {
    bool there = associated;
#if CYW_NET_MDNS
    for (int i = 0; there && i < 2; i++) {  // multicast frames are not acknowledged, one can get lost
        cyw_net_chip_mdns_goodbye();
        sleep_ms(50);
    }
#endif
    renews = cyw43_state.pend_rejoin = false;
    if ((there && say_goodbye()) || cyw43_wifi_leave(&cyw43_state, CYW43_ITF_STA))
        return net_fail(EIO);
    for (absolute_time_t late = make_timeout_time_ms(LEAVE_MS); there && associated;) {
        if (time_reached(late))
            return net_fail(EIO);
        sleep_ms(1);
    }
    unlinked();
    return net_follow_link();
}

// ---- Joining ------------------------------------------------------------------------------------

typedef struct {
    bool there;
    uint8_t bssid[6];
    uint8_t channel;
    int16_t rssi;
} found_t;
static struct {
    const char *name;
    found_t wpa3, other;  // the strongest access point that offers it, see offer.h
} search;

static void found(found_t *best, const cyw43_ev_scan_result_t *r) {
    if (best->there && best->rssi >= r->rssi)
        return;
    *best = (found_t){.there = true, .channel = r->channel, .rssi = r->rssi};
    memcpy(best->bssid, r->bssid, sizeof best->bssid);
}

// In the interrupt of the driver, which has checked the lengths
static int on_network(void *unused, const cyw43_ev_scan_result_t *r) {
    enum { HEAD = 12, ELEMENTS_AT = 116, ELEMENTS_BYTES = 120 };  // the driver does not name these parts
    const uint8_t *network = (const uint8_t *)r + HEAD;
    uint16_t at;
    uint32_t bytes;
    if (r->ssid_len != strlen(search.name) || memcmp(r->ssid, search.name, r->ssid_len))
        return 0;
    memcpy(&at, network + ELEMENTS_AT, sizeof at);
    memcpy(&bytes, network + ELEMENTS_BYTES, sizeof bytes);
    uint32_t offer = offer_of(network + at, bytes);
    if (offer & OFFERS_WPA3)
        found(&search.wpa3, r);
    if (offer & OFFERS_OTHER)
        found(&search.other, r);
    return 0;
}

static int search_for(const char *name) {
    cyw43_wifi_scan_options_t o = {.ssid_len = strlen(name)};
    memcpy(o.ssid, name, o.ssid_len);
    memset(&search, 0, sizeof search);
    search.name = name;
    search_cut = false;
    if (cyw43_wifi_scan(&cyw43_state, &o, NULL, on_network))
        return net_fail(EIO);
    for (absolute_time_t late = make_timeout_time_ms(SEARCH_MS); cyw43_wifi_scan_active(&cyw43_state);) {
        if (time_reached(late))
            return net_fail(EIO);
        sleep_ms(1);
    }
    return 0;
}

// Networks that have proven with WPA3 that they know the password. From then on nothing less is taken from this name
static char proven[PROVEN][33];

static bool has_proven(const char *name) {
    for (int i = 0; i < PROVEN; i++)
        if (!strcmp(proven[i], name))
            return true;
    return false;
}

static void remember(const char *name) {
    static int next;
    if (has_proven(name))
        return;
    strcpy(proven[next], name);
    next = (next + 1) % PROVEN;
}

static int set_variable(const char *name, const void *value, size_t bytes) {
    uint8_t data[32] = {0};
    size_t head = strlen(name) + 1;
    memcpy(data, name, head);
    memcpy(data + head, value, bytes);
    return cyw43_ioctl(&cyw43_state, CYW43_IOCTL_SET_VAR, head + bytes, data, CYW43_ITF_STA);
}

static int request(const char *ssid, const char *secret, bool with_wpa3, const found_t *to) {
    uint32_t auth = with_wpa3 ? CYW43_AUTH_WPA3_SAE_AES_PSK : open_network ? CYW43_AUTH_OPEN : CYW43_AUTH_WPA2_MIXED_PSK;
    // Without the first the firmware itself goes down to WPA2 where an access point has no WPA3. The second is no password,
    // the driver sets that. A change of it makes the firmware forget its sessions: with one that the access point no longer
    // knows, it asks again without proving the password, and gets no keys. See docs/protocols.md
    static const uint32_t off = 0;
    static const struct { uint16_t bytes; char text[2]; } other = {1, "-"};
    if (set_variable("sae_transition_mode", &off, sizeof off) ||
        (with_wpa3 && set_variable("sae_password", &other, sizeof other)))
        return -1;
    wpa3 = with_wpa3;
    return cyw43_wifi_join(&cyw43_state, strlen(ssid), (const uint8_t *)ssid, strlen(secret), (const uint8_t *)secret,
                           auth, to->bssid, to->channel);
}

static int join(const char *ssid, const char *password, char key[65], absolute_time_t end) {
    int secret = net_secret(ssid, password);
    if (secret < 0 || net_wifi_leave())  // otherwise an old address looks like a success, and a wrong password stays in use
        return -1;
    bool only_wpa3 = secret == SECRET_PASSWORD && has_proven(ssid);
    bool unseen = false;  // the last search found no such network, and there was no link since
    if (secret == SECRET_KEY)
        strcpy(key, password);
    bool makes_key = secret == SECRET_PASSWORD && !only_wpa3;  // while the firmware searches
    if (makes_key && net_key_begin(ssid, password))
        return -1;
    key_failed = false;
    open_network = secret == SECRET_NONE;
    for (bool ask = true;;) {
        if (ask) {
            int e = search_for(ssid);
            if (makes_key && net_key_end(key))
                return -1;
            makes_key = false;
            if (e)
                return -1;
        }
        if (ask && !(search_cut && cyw43_wifi_link_status(&cyw43_state, CYW43_ITF_STA) == CYW43_LINK_JOIN)) {
            // otherwise the firmware has ended the search to join by itself, and another request would only disturb that
            only_wpa3 |= secret == SECRET_PASSWORD && search.wpa3.there;
            if (secret == SECRET_KEY && search.wpa3.there && !search.other.there)
                return net_fail(EOPNOTSUPP);
            const found_t *to = only_wpa3 || !search.other.there ? &search.wpa3 : &search.other;
            key_refused = false;
            unlinked();
            unseen = !to->there;
            if (to->there && request(ssid, only_wpa3 ? password : key, only_wpa3, to))
                return net_fail(EIO);
        }
        int s = cyw43_wifi_link_status(&cyw43_state, CYW43_ITF_STA);
        if (key_refused && (wpa3 || s == CYW43_LINK_BADAUTH))  // with WPA3 the driver has LINK_FAIL right after it
            return net_fail(EACCES);
        cyw_net_info_t info;
        if (cyw_net_info(&info))
            return -1;
        if (wpa3 && net_joined())
            remember(ssid);
        if (info.up)
            return 0;
        if (associated || s == CYW43_LINK_BADAUTH || s == CYW43_LINK_FAIL)
            unseen = false;
        if (time_reached(end))
            return net_fail(key_failed ? EACCES : unseen && search.other.there ? EOPNOTSUPP : unseen ? ENOENT : ETIMEDOUT);
        ask = unseen || s == CYW43_LINK_BADAUTH || s == CYW43_LINK_FAIL || s == CYW43_LINK_NONET;
        sleep_ms(10);
    }
}

int net_wifi_join(const char *ssid, const char *password, absolute_time_t end) {
    char key[65] = "";
    int r = join(ssid, password, key, end);
    crypto_wipe(key, sizeof key);
    return r;
}
