// SPDX-License-Identifier: MIT
#pragma once
#include "lwip/netif.h"

void mdns_lwip_begin(struct netif *netif);  // after netif_add()
