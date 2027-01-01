// SPDX-License-Identifier: MIT
// What socket.c tells the access point, see ap.c.
#pragma once

void net_ap_on_link(void);  // the board has found the network that it joins. In the interrupt of the driver
