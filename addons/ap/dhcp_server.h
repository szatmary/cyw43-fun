// SPDX-License-Identifier: MIT
// DHCP server (RFC 2131) without sockets and clock. It is the only one in its network, as the access point is
// the only way in, so it refuses what it does not know instead of staying silent. Addresses are in host byte order.
//
// A new address is offered only after nobody has answered a question (ARP) for it. Leases are known by the MAC, and
// a device gets its old address again as long as nobody else needed it. They are only in the RAM.
//
// Not supported: relays, options in the fields of names (option 52), client identifiers (option 61).
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "ap_config.h"

enum {
    DHCP_SERVER_PORT = 67,
    DHCP_CLIENT_PORT = 68,
    DHCP_PROBE_MS = 300,     // for the answer to ARP
    DHCP_OFFER_MS = 30000,   // as long the client may take to accept
    DHCP_TAKEN_MS = 60000,   // no offer of an address that somebody uses without asking
    DHCP_REPLY_BYTES = 300,  // the smallest that old clients accept
};

typedef enum {
    LEASE_FREE,
    LEASE_PROBED,   // ARP asks for it, then comes the offer
    LEASE_OFFERED,
    LEASE_BOUND,
    LEASE_OLD,      // over, but its device gets it again
    LEASE_TAKEN,    // somebody else uses it
} lease_state_t;

typedef struct {
    uint8_t mac[6];
    uint8_t state;
    bool broadcast;       // what the client wants for the offer
    uint32_t xid;
    uint32_t since, ms;   // the state ends after ms. LEASE_FREE and LEASE_OLD have no end
} lease_t;

typedef struct {
    uint32_t ip, mask;
    bool gateway;  // gives ip also as gateway and DNS server
    lease_t lease[CYW_NET_AP_LEASES];
} dhcp_server_t;

typedef struct {
    uint32_t ip;      // where to, ~0 = broadcast
    uint8_t mac[6];   // the client may not have its address yet, so ARP does not find it
    uint8_t data[DHCP_REPLY_BYTES];
} dhcp_reply_t;

// false = no network with enough addresses
bool dhcp_server_start(dhcp_server_t *s, uint32_t ip, uint32_t mask, bool gateway);
// A packet that came to port 67 from this MAC. true = send the reply
bool dhcp_server_input(dhcp_server_t *s, uint32_t now, const uint8_t from[6], const uint8_t *data, uint32_t bytes,
                       dhcp_reply_t *reply);
// Call it often. true = send the reply and call it again
bool dhcp_server_round(dhcp_server_t *s, uint32_t now, dhcp_reply_t *reply);
// Address of a device, 0 = has none
uint32_t dhcp_server_find(const dhcp_server_t *s, const uint8_t mac[6]);

// From the owner of the server:
void dhcp_server_probe(uint32_t ip);                         // asks with ARP who has this address
bool dhcp_server_taken(uint32_t ip, const uint8_t mac[6]);   // somebody else than mac has answered
