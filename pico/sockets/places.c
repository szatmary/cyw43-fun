// SPDX-License-Identifier: MIT
// Moves data between the Pico and the chip without rings: the chip lists where received data is, and where there is room
// for data to send. See net_places_t.
#include <string.h>
#include "pico/stdlib.h"
#include "cyw/program.h"
#include "socket.h"

enum { RX, TX };

static uint32_t *place_of(net_fd_t *f, int way, uint32_t number) {
    return way == RX ? &f->places.rx[number % NET_RX_PLACES] : &f->places.tx[number % NET_TX_PLACES];
}

void net_places_begin(int fd) {
    net_fd_t *f = &net_fds[fd];
    for (int way = RX; way <= TX; way++) {
        uint32_t count = way == RX ? f->rx_out : f->tx_in;
        f->lists[way].first = 0;
        f->lists[way].start = f->lists[way].known = f->lists[way].listed = count;
    }
    f->tx_wanted = f->tx_in;
}

// So that `places` is right up to this count
static void fetch(int fd, int way, uint32_t count) {
    net_fd_t *f = &net_fds[fd];
    if ((int32_t)(count - f->lists[way].known) <= 0)
        return;
    uint32_t from = cyw_net_chip_places + fd * sizeof(net_places_t);
    if (way == RX)
        cyw_read(from + offsetof(net_places_t, rx), f->places.rx, sizeof f->places.rx);
    else
        cyw_read(from + offsetof(net_places_t, tx), f->places.tx, sizeof f->places.tx);
    f->lists[way].known = f->lists[way].listed;
}

void net_places_used(int fd) {
    net_fd_t *f = &net_fds[fd];
    for (int way = RX; way <= TX; way++) {
        uint32_t count = way == RX ? f->rx_out : f->tx_in, bytes;
        fetch(fd, way, count);  // the tag of a TLS record can be in a place into which we have written nothing
        // The chip may use a place again as soon as it knows `count`
        while (count != f->lists[way].start &&
               count - f->lists[way].start >= (bytes = net_place_bytes(*place_of(f, way, f->lists[way].first)))) {
            f->lists[way].start += bytes;
            f->lists[way].first++;
        }
    }
}

void net_seen(int first, int count, const net_status_t *s) {
    for (int i = 0; i < count; i++) {
        net_fds[first + i].lists[RX].listed = s[i].rx_in;
        net_fds[first + i].lists[TX].listed = s[i].tx_out;
#ifdef CYW_NET_TLS
        net_fds[first + i].head = NET_TLS_HEAD(s[i].head_bytes);
        net_fds[first + i].tail = NET_TLS_TAIL(s[i].head_bytes);
#endif
    }
}

static void move(int fd, int way, uint32_t count, void *data, uint32_t n) {
    net_fd_t *f = &net_fds[fd];
    uint32_t at = count - f->lists[way].start;
    fetch(fd, way, count + n);
    for (uint32_t i = 0; n && i < NET_TX_PLACES; i++) {  // it ends before, if the bus works
        uint32_t place = *place_of(f, way, f->lists[way].first + i), bytes = net_place_bytes(place);
        if (at >= bytes) {
            at -= bytes;
            continue;
        }
        uint32_t part = MIN(n, bytes - at);
        if (way == RX)
            cyw_read(net_place_address(place) + at, data, part);
        else
            cyw_write(net_place_address(place) + at, data, part);
        data = (uint8_t *)data + part;
        n -= part;
        at = 0;
    }
}

void net_ring_read(int fd, uint32_t count, void *to, uint32_t n) {
    move(fd, RX, count, to, n);
}

void net_ring_write(int fd, uint32_t count, const void *from, uint32_t n) {
    move(fd, TX, count, (void *)from, n);
}

uint32_t net_room(int fd, const net_status_t *s) {
    uint32_t bytes = s->tx_out - net_fds[fd].tx_in;
#ifdef CYW_NET_TLS
    if (net_fds[fd].head)
        return net_tls_room(fd, bytes);
#endif
    return bytes;
}

bool net_want(int fd, uint32_t bytes) {
#ifdef CYW_NET_TLS
    if (net_fds[fd].head)
        bytes = net_tls_size(fd, bytes);
#endif
    uint32_t to = net_fds[fd].tx_in + bytes, was = net_fds[fd].tx_wanted;
    net_fds[fd].tx_wanted = to;
    return to != was;
}
