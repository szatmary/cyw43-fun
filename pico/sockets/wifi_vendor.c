// SPDX-License-Identifier: MIT
// The network for socket.c with the vendor firmware: starts it, joins, and follows the link. The driver of pico-sdk
// tells about the link in its interrupt.
#include <string.h>
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"
#include "cyw/program.h"
#include "../../firmware/crypto/monocypher.h"
#include "socket.h"

enum { LEAVE_MS = 1000 };
enum { NO_KEYS_STATUS = 4, NO_KEYS_REASON = 15 };  // of CYW43_EV_PSK_SUP: the access point sent no keys in time

// CYW43_LINK_JOIN of the driver also means that it still tries, and it does not tell when it is back in an open network
static volatile bool associated, keyed;
static bool open_network;
static volatile bool renews;  // the link ends and begins anew, see on_link_event()

bool net_joined(void) {
    return associated && (keyed || open_network);
}

static void unlinked(void) {
    associated = keyed = renews = false;
    net_link_changes++;
}

// on_link_event() knows better
void cyw43_cb_tcpip_set_link_up(cyw43_t *self, int itf) {}
void cyw43_cb_tcpip_set_link_down(cyw43_t *self, int itf) {}

static void on_link_event(const cyw43_async_event_t *event) {
    bool was = net_joined();
    // 6 = done. Other events can come when the access point renews its keys; if that fails, it ends the link
    if (event->event_type == CYW43_EV_PSK_SUP && event->status == 6)
        keyed = true;
    if (event->event_type == CYW43_EV_LINK && event->interface == CYW43_ITF_STA && !event->status) {
        associated = event->flags & 1;
        keyed &= associated;
    }
    if (net_joined() != was)
        net_link_changes++;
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

void __wrap_cyw43_cb_process_async_event(void *self, const cyw43_async_event_t *event) {
    if (net_wifi_watch)
        net_wifi_watch(event);
#ifdef CYW_NET_ESPNOW
    espnow_on_event(event);  // in ../espnow/espnow.c
#endif
    if (event->interface == CYW43_ITF_AP)
        return;  // the driver would take a device that leaves our access point for the end of our own connection
    __real_cyw43_cb_process_async_event(self, event);
    on_link_event(event);
    if (event->event_type != CYW43_EV_PSK_SUP)
        return;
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

// The firmware is not done at once, up to 36 ms were seen. Until then it drops a request to join, without any event
int net_wifi_leave(void) {
    bool there = associated;
#if CYW_NET_MDNS
    for (int i = 0; there && i < 2; i++) {  // multicast frames are not acknowledged, one can get lost
        cyw_net_chip_mdns_goodbye();
        sleep_ms(50);
    }
#endif
    renews = cyw43_state.pend_rejoin = false;
    if (cyw43_wifi_leave(&cyw43_state, CYW43_ITF_STA))
        return net_fail(EIO);
    for (absolute_time_t late = make_timeout_time_ms(LEAVE_MS); there && associated;) {
        if (time_reached(late))
            return net_fail(EIO);
        sleep_ms(1);
    }
    unlinked();
    return net_follow_link();
}

static int join(const char *ssid, const char *key, absolute_time_t end) {
    if (net_wifi_leave())  // otherwise an old address looks like a success, and a wrong password stays in use
        return -1;
    key_failed = false;
    open_network = !*key;
    bool unseen = false;  // the last search found no such network, and there was no link since
    for (bool ask = true;;) {
        if (ask) {
            key_refused = false;
            unlinked();
            if (cyw43_arch_wifi_connect_async(ssid, open_network ? NULL : key,
                                              open_network ? CYW43_AUTH_OPEN : CYW43_AUTH_WPA2_MIXED_PSK))
                return net_fail(EIO);
        }
        int s = cyw43_wifi_link_status(&cyw43_state, CYW43_ITF_STA);
        if (s == CYW43_LINK_BADAUTH && key_refused)
            return net_fail(EACCES);
        ask = s == CYW43_LINK_BADAUTH || s == CYW43_LINK_FAIL;
        if (s == CYW43_LINK_NONET)
            unseen = true;
        else if (ask || associated)
            unseen = false;
        cyw_net_info_t info;
        if (cyw_net_info(&info))
            return -1;
        if (info.up)
            return 0;
        if (time_reached(end))
            return net_fail(key_failed ? EACCES : unseen ? ENOENT : ETIMEDOUT);
        ask |= s == CYW43_LINK_NONET;  // one scan can miss it
        sleep_ms(10);
    }
}

int net_wifi_join(const char *ssid, const char *password, absolute_time_t end) {
    char key[65];  // the vendor firmware would stand still while it makes it, see wpa_key.h
    int r = net_key(ssid, password, key) ? -1 : join(ssid, key, end);
    crypto_wipe(key, sizeof key);
    return r;
}
