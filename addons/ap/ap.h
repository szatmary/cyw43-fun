// SPDX-License-Identifier: MIT
// Between ap.c and the firmware: ap_vendor.c or ap_bare.c
#pragma once
#include "../../pico/sockets/socket.h"
#include "cyw_ap.h"

enum { AP_CHANNEL = 6 };  // if the program does not care

typedef struct {
    uint32_t ip, mask;  // in network byte order
    bool portal;
} ap_net_t;

// key: from net_key(). security: of cyw_net_ap_security(), and with WPA3 password is one, not a finished key. channel 0 = any. mac: of the board. It is stopped before. -1 = see errno
int ap_start(const char *ssid, const char *password, const char *key, int security, int channel, const ap_net_t *net, const uint8_t mac[6]);
int ap_devices(uint8_t macs[CYW_NET_AP_LEASES][6]);  // who is there. Returns their number, 0 if there is no access point
