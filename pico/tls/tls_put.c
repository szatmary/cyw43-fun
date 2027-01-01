// SPDX-License-Identifier: MIT
// CYW_NET_TIGHT: the Pico writes its text for TLS as records, which the chip seals in their place. NET_TLS_AROUND in
// ../cyw_net_types.h tells how they look.
#include "pico/stdlib.h"
#include "../sockets/socket.h"

static uint32_t text_most(const net_fd_t *f) {
    return NET_TLS_RECORD - f->head - NET_TLS_TAG;
}

void net_tls_put(int fd, const void *data, uint32_t n) {
    net_fd_t *f = &net_fds[fd];
    for (uint32_t k; n; n -= k) {
        k = MIN(n, text_most(f) - f->record);
        net_ring_write(fd, f->tx_in + f->head + f->record, data, k);
        data = (const uint8_t *)data + k;
        f->record += k;
        if (f->record == text_most(f))
            net_tls_end(fd);
    }
}

void net_tls_end(int fd) {
    net_fd_t *f = &net_fds[fd];
    const uint8_t text[NET_TLS_LENGTH] = {f->record >> 8, f->record};
    net_ring_write(fd, f->tx_in + f->head - NET_TLS_LENGTH, text, sizeof text);
    f->tx_in += f->head + f->record + NET_TLS_TAG;
    f->record = 0;
}

uint32_t net_tls_room(int fd, uint32_t bytes) {
    const net_fd_t *f = &net_fds[fd];
    uint32_t around = f->head + NET_TLS_TAG, last = bytes % NET_TLS_RECORD;
    uint32_t text = bytes / NET_TLS_RECORD * text_most(f) + (last > around ? last - around : 0);
    return text - f->record;
}

uint32_t net_tls_size(int fd, uint32_t text) {
    const net_fd_t *f = &net_fds[fd];
    text += f->record;
    return text + (text + text_most(f) - 1) / text_most(f) * (f->head + NET_TLS_TAG);
}
