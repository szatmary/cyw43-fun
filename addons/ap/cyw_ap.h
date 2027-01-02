// SPDX-License-Identifier: MIT
// Access point: the board opens a Wi-Fi network of its own, and a DHCP server in the Wi-Fi chip gives an address to
// everybody who joins. Sockets and HTTP work there as in any network. CMake option CYW_NET_AP.
//
//   cyw_net_start();
//   cyw_net_ap("My lamp", "secret password", 0);   // http://192.168.4.1/
//
// cyw_net_join() works at the same time. The radio has only one channel, so the access point moves to the channel of
// the joined network, and its devices follow. Packets are not forwarded between the two networks. What is sent to
// 255.255.255.255 goes to the joined one. Names of mdns/cyw_mdns.h are only known there.
//
// The access point has a MAC of its own, that of cyw_net_info() with another first byte.
//
// With our own firmware (CYW_NET_BARE and CYW_NET_TIGHT) up to 4 devices can join, the board is an access point or in
// a network, not both at a time, and it has only one MAC.
//
// Functions return -1 and set errno on failure.
#pragma once
#include "ap_config.h"
#include "cyw_net.h"
#ifdef __cplusplus
extern "C" {
#endif

// Opens the network, with WPA2 if cyw_net_ap_security() says nothing else. Calling it again starts it anew, with other settings.
//   ssid      1 to 32 bytes
//   password  8 to 63 characters, or 64 hexadecimal digits, which are the finished WPA2 key. NULL or
//             "" = open network, everybody can join and listen
//   channel   1 to 11, 0 = the board chooses. While joined to a network, it is always that network's channel
// EINVAL = a wrong argument or address. EADDRINUSE = a UDP socket has port 67, or 53 with the portal. EIO = the chip
// has not started it. EBUSY, with our own firmware = the board is in a network or searches one: cyw_net_leave() first
int cyw_net_ap(const char *ssid, const char *password, int channel);
int cyw_net_ap_stop(void);  // also ends the connections with its devices

// These count from the next cyw_net_ap() on.
// Address of the board, in network byte order; without this call 192.168.4.1, 255.255.255.0. The devices get the
// first CYW_NET_AP_LEASES other addresses of the network. Use another one if the board also joins a network with the
// same addresses, otherwise it does not reach that network's devices
void cyw_net_ap_address(uint32_t ip, uint32_t mask);
// For a login page ("captive portal"): the board is also gateway and DNS server of its devices and answers
// every name with its own address. Together with a web server on port 80 that redirects unknown pages this is what
// phones look for when they open a login page on their own. Off at first: then devices learn that there is no way to
// the internet here
void cyw_net_ap_portal(bool on);
// How devices prove the password. The two with WPA3 need the password itself: EINVAL without one or with a finished key, and our own firmware:
// EOPNOTSUPP with the vendor's. CYW_AP_WPA2_WPA3: devices that know WPA3 use it, all others WPA2
enum { CYW_AP_WPA2, CYW_AP_WPA2_WPA3, CYW_AP_WPA3 };
void cyw_net_ap_security(int security);  // without this call CYW_AP_WPA2

typedef struct {
    uint8_t mac[6];
    uint32_t ip;  // in network byte order, 0 = has not asked for one
} cyw_net_station_t;
// Who is there now, with the right password. Fills at most `most` entries, no more than CYW_NET_AP_LEASES, and returns
// their number
int cyw_net_ap_stations(cyw_net_station_t *list, int most);

#ifdef __cplusplus
}
#endif
