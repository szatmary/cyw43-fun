// SPDX-License-Identifier: MIT
// Multicast DNS for the Pico: the calls of ../mdns/cyw_mdns.h.
#include <string.h>
#include "../../../firmware/sockets/loop.h"
#include "../net_mdns.h"

static int result_of(int e) {
    switch (e) {
    case MDNS_E_MEMORY: return NET_E_MEMORY;
    case MDNS_E_FULL: return NET_E_SOCKETS;
    case MDNS_E_ARGUMENT: return NET_E_ARGUMENT;
    case MDNS_E_NO_HOST: return NET_E_STATE;
    default: return e;
    }
}

CYW_CALL(int, mdns_host, const char name[MDNS_NAME_MAX + 1]) {
    return result_of(net_mdns_host(name));
}

CYW_CALL(int, mdns_add, const mdns_service_t *service) {
    return result_of(net_mdns_add(service));
}

CYW_CALL(int, mdns_txt, int slot, const mdns_txt_t *txt) {
    return result_of(net_mdns_txt(slot, txt));
}

CYW_CALL(void, mdns_remove, int slot) {
    net_mdns_remove(slot);
}

CYW_CALL(void, mdns_goodbye) {
    net_mdns_goodbye();
}

// "" while the names are still checked
CYW_CALL(void, mdns_name, char name[MDNS_NAME_MAX + 1]) {
    memset(name, 0, MDNS_NAME_MAX + 1);
    if (net_mdns_ready())
        strcpy(name, net_mdns_name());
}
