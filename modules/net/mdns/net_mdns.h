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
// The responder of lwIP does the same, but needs 20 KB in the chip and has no goodbye. What this one leaves out:
// IPv6, and packets with more than one service.
#pragma once
#include "mdns_types.h"
#include "lwip/netif.h"

enum { MDNS_E_MEMORY = -1, MDNS_E_FULL = -2, MDNS_E_ARGUMENT = -3, MDNS_E_NO_HOST = -4 };

void net_mdns_begin(struct netif *netif);  // after netif_add()
void net_mdns_address(uint32_t ip);        // whenever it may have changed; 0 = no network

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
