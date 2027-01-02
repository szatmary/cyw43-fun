// SPDX-License-Identifier: MIT
// Sizes of the access point. Define them for the whole project to change them.
#pragma once

#ifndef CYW_NET_AP_LEASES
#define CYW_NET_AP_LEASES 16  // addresses that the DHCP server has, each needs 24 bytes in the chip
#endif
#ifndef CYW_NET_AP_LEASE_S
#define CYW_NET_AP_LEASE_S 600  // for so many seconds an address is given, at least 10. Devices renew it after half of it
#endif
