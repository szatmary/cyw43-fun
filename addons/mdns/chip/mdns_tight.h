// SPDX-License-Identifier: MIT
#pragma once
#include "../../../firmware/ip/tcpip.h"

bool mdns_group(const uint8_t *frame);  // the frame is for the group of multicast DNS, 224.0.0.251
bool mdns_net_in(const tip_ends_t *e, const tip_in_t *in);  // a datagram. True = it was for multicast DNS
