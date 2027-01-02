// SPDX-License-Identifier: MIT
// Multicast DNS in the chip (RFC 6762, 6763): makes the device known as name.local, and its services.
// For the protocols in the chip. cyw_mdns.h is the same for the Pico.
//
//   net_mdns_host("lamp");                 // the last name counts
//   mdns_service_t s = {"Lamp", "_hap._tcp", 5001};
//   mdns_txt_put(&s.txt, "sf=1");
//   int slot = net_mdns_add(&s);           // copies it
//   net_mdns_txt(slot, &txt);              // when the TXT record changes: tells the network
//
// This may come before there is a network. All functions run in the main loop.
//
// It knows nothing of the TCP/IP around it: that gives it the time, the address and the packets, and sends for it. With lwIP
// that is chip/mdns_lwip.c, with our own TCP/IP chip/mdns_tight.c.
//
// The responder of lwIP does the same, but needs 20 KB in the chip and has no goodbye. What this one leaves out:
// IPv6, and packets with more than one service.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "mdns_types.h"

enum { MDNS_E_MEMORY = -1, MDNS_E_FULL = -2, MDNS_E_ARGUMENT = -3, MDNS_E_NO_HOST = -4 };
enum { MDNS_PORT = 5353, MDNS_HOP_LIMIT = 255 };

// From the TCP/IP. Addresses are as they are in a packet
void net_mdns_address(uint32_t ip, uint32_t mask);  // whenever it may have changed; ip 0 = no network
void net_mdns_in(uint32_t from, uint32_t port, const uint8_t *data, uint32_t bytes);  // a datagram for port 5353
void net_mdns_round(uint32_t ms);                   // in every round of the main loop, with the time

// What the TCP/IP has for it: sends a datagram from port 5353 with MDNS_HOP_LIMIT; and a random number
void mdns_send(const uint8_t *data, uint32_t bytes, uint32_t to, uint32_t port);
uint32_t net_random(void);

// Returns 0 or an error. If the network has the name already, the host becomes name-2, name-3 ...
int net_mdns_host(const char *name);
const char *net_mdns_name(void);  // the one in use, without ".local". "" = no host yet
bool net_mdns_ready(void);        // there is a network, and nobody else in it has the names

// Returns a slot or an error. If the network has the name already, the service becomes "name (2)" ...
int net_mdns_add(const mdns_service_t *service);
int net_mdns_txt(int slot, const mdns_txt_t *txt);
void net_mdns_remove(int slot);  // with a goodbye

// Before the device leaves the network: the others forget it at once, and not after 75 minutes. It comes back
// by itself with the next address
void net_mdns_goodbye(void);
