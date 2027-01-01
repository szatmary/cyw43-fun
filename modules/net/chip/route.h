// SPDX-License-Identifier: MIT
// Included by lwIP: which network a packet goes to when there are two, see ap.c.
#pragma once
#include "lwip/netif.h"
struct netif *net_route(const ip4_addr_t *from, const ip4_addr_t *to);
