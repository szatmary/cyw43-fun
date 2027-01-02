// SPDX-License-Identifier: MIT
// What a packet from the air may say before the link layer believes it, and which channel a connection uses next.
#include "ll.h"

static uint32_t get16(const uint8_t *p) {
    return p[0] | p[1] << 8;
}

bool pdu_timing_ok(const ll_timing_t *t) {
    // the time limit is longer than two events that the peripheral may skip to
    return t->interval >= 6 && t->interval <= 3200 && t->latency <= 499 && t->timeout >= 10 && t->timeout <= 3200 &&
           t->timeout * 8u > (1u + t->latency) * t->interval * 2;
}

bool pdu_map_ok(const uint8_t map[5]) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < 37; i++)
        n += map[i / 8] >> i % 8 & 1;
    return n >= 2 && !(map[4] & 0xe0);
}

bool pdu_connect(const uint8_t d[22], pdu_connect_t *c) {
    c->access = get16(d) | get16(d + 2) << 16;
    c->crc = get16(d + 4) | d[6] << 16;
    c->window = d[7];
    c->offset = get16(d + 8);
    c->timing = (ll_timing_t){get16(d + 10), get16(d + 12), get16(d + 14)};
    memcpy(c->map, d + 16, 5);
    c->hop = d[21] & 31;
    c->accuracy = d[21] >> 5;
    uint32_t most = c->timing.interval - 1 < 8 ? c->timing.interval - 1 : 8;  // 10 ms
    return pdu_timing_ok(&c->timing) && pdu_map_ok(c->map) && c->window >= 1 && c->window <= most &&
           c->offset <= c->timing.interval && c->hop >= 5 && c->hop <= 16;
}

bool pdu_access_ok(uint32_t a) {
    uint32_t advertising = 0x8e89bed6, differ = a ^ advertising, changes = a ^ a >> 1, n = 0, run = 1, top = 0;
    if (!differ || !(differ & (differ - 1)) || a == (a & 0xff) * 0x01010101u)
        return false;
    for (uint32_t i = 0; i < 31; i++) {
        bool change = changes >> i & 1;
        n += change;
        top += change && i >= 26;
        run = change ? 1 : run + 1;
        if (run > 6)
            return false;
    }
    return n <= 24 && top >= 2;
}

bool pdu_control_ok(const uint8_t *d, uint32_t bytes) {
    static const uint8_t after[] = {11, 7, 1, 22, 12, 0, 0, 1, 8, 8, 0, 0, 5, 1, 8, 23, 23, 2, 0, 0, 8, 8, 2, 2, 4, 2};
    return bytes && d[0] < sizeof after && bytes == 1u + after[d[0]];
}

void pdu_channels(pdu_channels_t *c, const uint8_t map[5]) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < 37; i++)
        if (map[i / 8] >> i % 8 & 1)
            c->used[n++] = i;
    memcpy(c->map, map, 5);
    c->count = n;
}

static uint32_t turned(uint32_t v) {  // the bits of each of the two bytes in the other order
    v = (v & 0xf0f0) >> 4 | (v & 0x0f0f) << 4;
    v = (v & 0xcccc) >> 2 | (v & 0x3333) << 2;
    return (v & 0xaaaa) >> 1 | (v & 0x5555) << 1;
}

uint32_t pdu_channel(pdu_channels_t *c, uint16_t event) {
    uint32_t unmapped, index;
    if (c->second) {
        uint32_t v = event ^ c->id;
        for (uint32_t i = 0; i < 3; i++)
            v = (17 * turned(v) + c->id) & 0xffff;
        v ^= c->id;
        unmapped = v % 37;
        index = c->count * v >> 16;
    } else {
        unmapped = c->unmapped = (c->unmapped + c->hop) % 37;
        index = unmapped % c->count;
    }
    return c->map[unmapped / 8] >> unmapped % 8 & 1 ? unmapped : c->used[index];
}
