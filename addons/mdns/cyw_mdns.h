// SPDX-License-Identifier: MIT
// Makes the device known in the local network: as name.local, and its services, so that other programs find them
// without an address (multicast DNS and DNS-SD, also called Bonjour or zeroconf). Needs the CMake option
// CYW_NET_MDNS. The chip answers by itself.
//
//   mdns_host("lamp");                                                   // lamp.local
//   mdns_add("Lamp in the hall", "_http._tcp", 80, "path=/", NULL);
//
// Call it after cyw_net_start(), also before there is a network. The chip first asks whether somebody has the
// names already and then takes lamp-2 and "Lamp in the hall (2)". cyw_net_leave() tells the others that the
// device is gone.
//
// Only in the joined network, not in that of an access point (../ap/cyw_ap.h): that is not tested.
// Other devices: cyw_resolve("printer.local", &ip), which works without this option.
//
// Functions return -1 and set errno on failure: EINVAL = a name or type that is not allowed.
#pragma once
#include "cyw_net.h"
#include "mdns_types.h"
#ifdef __cplusplus
extern "C" {
#endif

int mdns_host(const char *name);  // at most MDNS_NAME_MAX bytes, without dots. Call it again for another name
// The name in use, without .local. EAGAIN = not known yet: no network, or the chip still asks for it
int mdns_host_name(char name[MDNS_NAME_MAX + 1]);

// Returns a number for the calls below. The type ends with _tcp or _udp. After the port (not uint16_t: the last
// argument before "..." may not be a type that C widens) come texts "key=value", together
// at most MDNS_TXT_MAX bytes with one more for each, and NULL at the end.
// EMSGSIZE = the texts are too long, ENFILE = there are CYW_NET_MDNS_SERVICES already
int mdns_add(const char *name, const char *type, unsigned port, ...) __attribute__((sentinel));
int mdns_change(int service, ...) __attribute__((sentinel));  // new texts in place of all old ones, and NULL
int mdns_remove(int service);

#ifdef __cplusplus
}
#endif
