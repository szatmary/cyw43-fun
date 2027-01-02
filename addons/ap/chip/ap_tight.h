// SPDX-License-Identifier: MIT
// The DHCP and DNS servers of the access point on our own TCP/IP, for firmware/sockets/tight.c
#pragma once
#include "../../../firmware/ip/tcpip.h"

bool ap_net_in(const tip_ends_t *e, const tip_in_t *in);  // as tip_datagram()
void ap_net_round(void);
