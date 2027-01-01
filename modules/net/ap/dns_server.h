// SPDX-License-Identifier: MIT
// DNS server that knows only one answer: every name has the address of the board. Devices that look for a login page
// find it this way.
#pragma once
#include <stdint.h>

enum {
    DNS_SERVER_PORT = 53,
    DNS_TTL_S = 10,  // short, or devices keep the wrong address in the next network
    DNS_REPLY_MAX = 12 + 255 + 4 + 16,
};

// Returns the bytes of the reply, 0 = none. ip: host byte order. Only questions for IPv4 addresses get one, the others
// hear that the name has no such entry
uint32_t dns_server_answer(const uint8_t *question, uint32_t bytes, uint32_t ip, uint8_t reply[DNS_REPLY_MAX]);
