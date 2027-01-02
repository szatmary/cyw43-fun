// SPDX-License-Identifier: MIT
// ESP-NOW on the Pico with our own firmware: chip/espnow.c has the frames, here are the calls of espnow.h
#include <string.h>
#include "pico/rand.h"
#include "pico/stdlib.h"
#include "../../pico/sockets/socket.h"
#include "espnow.h"

enum { ASK_US = 200, END_MS = 1000 };  // between two questions how it went, and the chip gives a frame up after half a second

const uint8_t espnow_all[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
volatile uint32_t espnow_lost;

uint32_t espnow_start(uint32_t channel) {
    uint32_t now = 0;
    return cyw_net_chip_now_start(channel, &now) ? 0 : now;
}

int espnow_send(const uint8_t to[6], const void *data, uint32_t bytes) {
    espnow_out_t m = {.bytes = bytes};
    uint64_t random = get_rand_64();
    bool taken = false;
    if (bytes > ESPNOW_MOST)
        return ESPNOW_BAD;
    memcpy(m.to, to, 6), memcpy(m.random, &random, 4), memcpy(m.data, data, bytes);
    if (cyw_net_chip_now_send(&m, &taken) || !taken)
        return ESPNOW_BAD;
    for (absolute_time_t end = make_timeout_time_ms(END_MS); !time_reached(end); sleep_us(ASK_US)) {
        int sent = ESPNOW_ON_ITS_WAY;
        if (cyw_net_chip_now_sent(&sent))
            return ESPNOW_BAD;
        if (sent != ESPNOW_ON_ITS_WAY)
            return sent == ESPNOW_ARRIVED ? ESPNOW_OK : ESPNOW_NO_ACK;
    }
    return ESPNOW_TIMEOUT;
}

bool espnow_receive(espnow_t *m) {
    bool any = false;
    uint32_t lost;
    if (!cyw_net_chip_now_next(m, &any) && !any && !cyw_net_chip_read_now_lost(&lost))
        espnow_lost = lost;
    return any;
}
