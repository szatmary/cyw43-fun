// SPDX-License-Identifier: MIT
#include "http_unpack.h"
#include <errno.h>
#include <stddef.h>
#include "../inflate/inflate.h"
#include "cyw_http.h"

static struct {
    uint8_t *window;
    uint32_t size;
    uint8_t owner;     // socket + 1, 0 = none
    bool active;       // its body is unpacked
    bool fed;          // some of it has come
    bool ended;
    uint32_t waiting;  // bytes at the end of the window that the application has not read
    inflate_t z;
} u;

int http_unpack_window(void *memory, size_t bytes) {
    if (u.owner || !memory != !bytes) {
        errno = u.owner ? EBUSY : EINVAL;
        return -1;
    }
    u.window = memory;
    u.size = bytes < INFLATE_WINDOW_MAX ? bytes : INFLATE_WINDOW_MAX;
    return 0;
}

bool http_unpack_free(void) {
    return u.window && !u.owner;
}

void http_unpack_claim(int fd) {
    u.owner = fd + 1;
    u.active = false;
}

void http_unpack_release(int fd) {
    if (u.owner == fd + 1)
        u.owner = 0;
}

bool http_unpack_begin(int fd, const http_in_t *in) {
    if (u.owner != fd + 1 || in->coding == HTTP_CODING_NONE)
        return true;
    if (in->coding == HTTP_CODING_OTHER)
        return false;
    inflate_start(&u.z, in->coding == HTTP_CODING_GZIP ? INFLATE_GZIP : INFLATE_ZLIB, u.window, u.size);
    u.active = true;
    u.fed = u.ended = false;
    u.waiting = 0;
    return true;
}

bool http_unpacks(int fd) {
    return u.owner == fd + 1 && u.active;
}

int http_unpack(const char *in, uint32_t *in_bytes, void *to, uint32_t room, bool peek) {
    if (u.waiting) {
        *in_bytes = 0;
    } else {
        if (u.ended && *in_bytes)
            return -EPROTO;
        uint32_t wrote = room;
        int e = inflate_run(&u.z, (const uint8_t *)in, in_bytes, &wrote);
        if (e < 0 && !wrote)  // what came out before it is given first
            return e == INFLATE_E_WINDOW ? -EMSGSIZE : -EPROTO;
        u.fed |= *in_bytes > 0;
        u.ended = e == INFLATE_END;
        u.waiting = wrote;
    }
    uint32_t n = room < u.waiting ? room : u.waiting;
    inflate_last(&u.z, u.waiting, to, n);
    u.waiting -= peek ? 0 : n;
    return n;
}

bool http_unpack_complete(void) {
    return u.ended || !u.fed;
}
