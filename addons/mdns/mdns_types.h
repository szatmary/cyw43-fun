// SPDX-License-Identifier: MIT
// A service as DNS-SD announces it. Shared by the Pico and the chip.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#ifndef CYW_NET_MDNS_SERVICES
#define CYW_NET_MDNS_SERVICES 3  // at a time. Each needs 0.5 KB in the chip
#endif
enum {
    MDNS_NAME_MAX = 63,  // bytes of a name, UTF-8
    MDNS_TYPE_MAX = 23,
    MDNS_TXT_MAX = 255,  // of all texts "key=value", each with a length byte
};

typedef struct {
    uint16_t bytes;
    uint8_t data[MDNS_TXT_MAX];  // as in the record: a length byte before each item
} mdns_txt_t;

typedef struct {
    char name[MDNS_NAME_MAX + 1];  // what people see
    char type[MDNS_TYPE_MAX + 1];  // "_http._tcp"
    uint16_t port;
    mdns_txt_t txt;
} mdns_service_t;

// Adds one "key=value". False = no room
static inline bool mdns_txt_put(mdns_txt_t *txt, const char *item) {
    size_t n = strlen(item);
    if (txt->bytes + 1 + n > MDNS_TXT_MAX)
        return false;
    txt->data[txt->bytes] = n;
    memcpy(txt->data + txt->bytes + 1, item, n);
    txt->bytes += 1 + n;
    return true;
}
