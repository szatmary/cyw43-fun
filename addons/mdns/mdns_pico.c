// SPDX-License-Identifier: MIT
// The calls of cyw_mdns.h on the Pico. The responder is in the chip, see mdns.c.
#include <stdarg.h>
#include "../../pico/sockets/socket.h"
#include "cyw_mdns.h"

static bool copy(char *to, const char *from, size_t size) {
    size_t n = strlen(from);
    if (n >= size)
        return false;
    memcpy(to, from, n + 1);
    return true;
}

static bool texts(mdns_txt_t *txt, va_list list) {
    for (const char *item; (item = va_arg(list, const char *));)
        if (!mdns_txt_put(txt, item))
            return false;
    return true;
}

int mdns_host(const char *name) {
    char padded[MDNS_NAME_MAX + 1] = {0};
    if (!copy(padded, name, sizeof padded))
        return net_fail(EINVAL);
    int r = 0, e = cyw_net_chip_mdns_host(padded, &r);
    return net_outcome(e, r);
}

int mdns_host_name(char name[MDNS_NAME_MAX + 1]) {
    if (cyw_net_chip_mdns_name(name))
        return net_fail(EIO);
    return *name ? 0 : net_fail(EAGAIN);
}

int mdns_add(const char *name, const char *type, unsigned port, ...) {
    mdns_service_t s = {.port = port};
    if (port > 65535 || !copy(s.name, name, sizeof s.name) || !copy(s.type, type, sizeof s.type))
        return net_fail(EINVAL);
    va_list list;
    va_start(list, port);
    bool fits = texts(&s.txt, list);
    va_end(list);
    if (!fits)
        return net_fail(EMSGSIZE);
    int r = 0, e = cyw_net_chip_mdns_add(&s, &r);
    return net_outcome(e, r);
}

int mdns_change(int service, ...) {
    mdns_txt_t txt = {0};
    va_list list;
    va_start(list, service);
    bool fits = texts(&txt, list);
    va_end(list);
    if (!fits)
        return net_fail(EMSGSIZE);
    int r = 0, e = cyw_net_chip_mdns_txt(service, &txt, &r);
    return net_outcome(e, r);
}

int mdns_remove(int service) {
    return cyw_net_chip_mdns_remove(service) ? net_fail(EIO) : 0;
}

void net_mdns_leaving(void) {
    for (int i = 0; net_joined() && i < 2; i++) {  // multicast frames are not acknowledged, one can get lost
        cyw_net_chip_mdns_goodbye();
        sleep_ms(50);
    }
}
