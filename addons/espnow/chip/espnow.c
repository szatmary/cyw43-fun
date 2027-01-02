// SPDX-License-Identifier: MIT
// ESP-NOW in the chip with our own firmware: the frames, and the messages that wait for the Pico. See ../espnow.h
#include <string.h>
#include "cyw_chip.h"
#include "espnow_link.h"
#include "../espnow_types.h"
#include "../../../firmware/wifi/parts.h"

// A message is an action frame: 127, the maker, 4 random bytes, and a part with its number, its length, the maker again, a type
// and the version. Then the data
enum { ABOUT = 15, WAITING = 8, SENDERS = 4, AGAIN = 8 };
static const uint8_t maker[3] = {0x18, 0xfe, 0x34};

CYW_SHARED(uint32_t, now_lost);  // messages that came while WAITING others were there
static espnow_t waiting[WAITING];
static uint32_t in, out;

// A sender repeats a frame when our acknowledgement got lost
static bool is_repeated(const uint8_t *f) {
    static uint8_t last[SENDERS][8];  // address and number of the frame
    static uint32_t next;
    uint8_t now[8];
    memcpy(now, f + 10, 6), memcpy(now + 6, f + 22, 2);
    for (uint32_t i = 0; i < SENDERS; i++)
        if (!memcmp(last[i], now, 6)) {
            bool same = f[1] & AGAIN && !memcmp(last[i], now, 8);
            memcpy(last[i], now, 8);
            return same;
        }
    memcpy(last[next++ % SENDERS], now, 8);
    return false;
}

bool espnow_frame(const wmac_frame_t *m) {
    const uint8_t *f = m->data, *p = f + HEAD;
    if (f[0] != ACTION || f[1] & HIDDEN || m->bytes < HEAD + ABOUT)
        return false;
    uint32_t n = p[9] - 5u;
    if (p[0] != 127 || memcmp(p + 1, maker, 3) || p[8] != 221 || memcmp(p + 10, maker, 3) || p[13] != 4 || p[9] < 5 ||
        n > m->bytes - HEAD - ABOUT)
        return false;
    if (is_repeated(f))
        return true;
    if (in - out == WAITING) {
        now_lost++;
        return true;
    }
    espnow_t *to = &waiting[in++ % WAITING];
    *to = (espnow_t){.dbm = m->dbm, .bytes = n};
    memcpy(to->from, f + 10, 6);
    memcpy(to->data, p + ABOUT, n);
    return true;
}

// channel: see link_direct(), 0 = as before, and the lowest one at first. Returns where the radio is now, 0 = this channel is
// not allowed, or the board searches its network
CYW_CALL(uint32_t, now_start, uint32_t channel) {
    return link_direct(channel) ? link_channel() : 0;
}

CYW_CALL(bool, now_next, espnow_t *m) {  // false = none has come
    bool any = in != out;
    *m = any ? waiting[out++ % WAITING] : (espnow_t){0};
    return any;
}

CYW_CALL(bool, now_send, const espnow_out_t *m) {  // false = not now. Then now_sent() tells the rest
    static const uint8_t everybody[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    static uint8_t f[HEAD + ABOUT + ESPNOW_MOST];
    uint8_t *p = f + HEAD;
    if (m->bytes > ESPNOW_MOST)
        return false;
    memset(f, 0, HEAD);
    f[0] = ACTION;
    memcpy(f + 4, m->to, 6), memcpy(f + 16, everybody, 6);
    p[0] = 127, p[8] = 221, p[9] = 5 + m->bytes, p[13] = 4, p[14] = 1;
    memcpy(p + 1, maker, 3), memcpy(p + 4, m->random, 4), memcpy(p + 10, maker, 3);
    memcpy(p + ABOUT, m->data, m->bytes);
    return link_direct_send(f, HEAD + ABOUT + m->bytes);
}

CYW_CALL(int, now_sent) {  // espnow_sent_t
    link_sent_t s = link_direct_sent();
    return s == LINK_ON_ITS_WAY ? ESPNOW_ON_ITS_WAY : s == LINK_ARRIVED ? ESPNOW_ARRIVED : ESPNOW_NOBODY;
}
