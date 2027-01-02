// SPDX-License-Identifier: MIT
#include "rate.h"
#include "mac.h"

const rate_t rate_table[RATE_COUNT] = {{10, 1, 0},         {0xb, 6, 2},       {0xa, 12, 0x802}, {0xe, 18, 0xa02},
                                       {0x9, 24, 0x1002}, {0xd, 36, 0x1202}, {0x8, 48, 0x1902}, {0xc, 54, 0x1a02}};
// A receiver that we hear weaker than this gets a slower one at first
static const int8_t needs[RATE_COUNT] = {-128, -128, -86, -84, -81, -77, -73, -71};  // dBm

// Short and long frames count apart: of the long ones more get lost, and for the short ones the rate matters less
enum { SHORT, LONG, SIZES, LONGER_THAN = 512, SHORT_BYTES = 100, LONG_BYTES = 1500 };
enum { BETWEEN_US = 150 };  // on average between two tries, with the acknowledgement
enum { ALL = 4096, HOPED = 3200, SLOW = 32 };  // SLOW: so many tries change the memory. With 8 it took collisions for a bad rate
enum { LOOK_UP = 32, LOOK_UP_MOST = 256 };  // so many frames until the next faster rate is tried, longer if that fails

typedef struct {
    uint16_t luck[RATE_COUNT];  // of ALL tries so many were acknowledged, the last ones count most
    uint8_t best;
    uint16_t frames, pause;    // since the last look at the next faster one, and until the next
} memory_t;
static struct {
    memory_t size[SIZES];
    uint8_t known;
} peers[RECEIVERS];
static uint16_t cost_us[SIZES][RATE_COUNT];  // of one try

uint32_t rate_air_us(uint32_t bytes, const rate_t *r) {
    bytes += 4;
    return r->ofdm ? 20 + (16 + 8 * bytes + 6 + 4 * r->mbit - 1) / (4 * r->mbit) * 4 : 192 + 8 * bytes;
}

static uint32_t below(uint32_t known, uint32_t rate) {  // the next slower one
    while (rate && !(known >> --rate & 1)) {
    }
    return rate;
}

static uint32_t above(uint32_t known, uint32_t rate) {  // RATE_COUNT = none
    while (++rate < RATE_COUNT && !(known >> rate & 1)) {
    }
    return rate;
}

static uint32_t best(uint32_t known, uint32_t size, const memory_t *m) {
    uint32_t found = MB_1, least = ~0u;
    for (uint32_t i = 0; i < RATE_COUNT; i++) {
        uint32_t cost = cost_us[size][i] * ALL / (m->luck[i] + 1);
        if (known >> i & 1 && cost <= least)
            found = i, least = cost;
    }
    return found;
}

void rate_begin(uint32_t who, uint32_t known, int dbm) {
    peers[who].known = known | 1 << MB_1;
    for (uint32_t size = 0; size < SIZES; size++) {
        memory_t *m = &peers[who].size[size];
        *m = (memory_t){.pause = LOOK_UP};
        for (uint32_t i = 0; i < RATE_COUNT; i++) {
            cost_us[size][i] = rate_air_us(size == LONG ? LONG_BYTES : SHORT_BYTES, &rate_table[i]) + BETWEEN_US;
            m->luck[i] = dbm >= needs[i] ? HOPED : 0;
        }
        m->best = best(peers[who].known, size, m);
    }
}

uint32_t rate_pick(uint32_t who, uint32_t bytes, uint32_t tries) {
    uint32_t known = peers[who].known;
    memory_t *m = &peers[who].size[bytes > LONGER_THAN];
    if (tries == RATE_TRIES)
        return MB_1;
    if (tries > 5)
        return m->best > MB_6 && known >> MB_6 & 1 ? MB_6 : MB_1;
    if (tries > 3)
        return below(known, m->best);
    if (tries == 1 && ++m->frames >= m->pause) {
        uint32_t next = above(known, m->best);
        m->frames = 0;
        if (next < RATE_COUNT)
            return next;
    }
    return m->best;
}

void rate_learn(uint32_t who, uint32_t bytes, uint32_t rate, bool good) {
    uint32_t size = bytes > LONGER_THAN;
    memory_t *m = &peers[who].size[size];
    m->luck[rate] += ((good ? ALL : 0) - (int)m->luck[rate]) / SLOW;
    if (rate > m->best)
        m->pause = good ? LOOK_UP : m->pause < LOOK_UP_MOST ? 2 * m->pause : LOOK_UP_MOST;
    m->best = best(peers[who].known, size, m);
}
