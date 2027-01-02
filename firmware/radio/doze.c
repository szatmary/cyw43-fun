// SPDX-License-Identifier: MIT
#include "doze.h"
#include <string.h>

enum { HEAD = 24, INTERVAL = HEAD + 8, PARTS = HEAD + 12, TIM = 5 };
// EARLY: before the time at which beacons usually come. They may be late if the channel is full
enum { EARLY = 500, LATE = 20000, DRIFT = 20, MISSES = 3 };

static struct {
    bool on, asleep, called;
    uint32_t number;
    uint32_t period;   // of the beacons
    bool heard;        // one of them, so the next line is known
    uint32_t due;      // when the next one usually comes
    uint32_t misses;   // one after the other
    bool group;        // broadcasts follow. On a full channel the first one came up to 53 ms after the beacon
} doze;

void doze_end(void) {
    memset(&doze, 0, sizeof doze);
}

void doze_begin(uint32_t number, uint32_t interval) {
    doze_end();
    doze.number = number, doze.period = interval * 1024, doze.on = interval >= 50 && interval <= 1000;
}

// The list of those for whom something waits. everybody: broadcasts come right after this beacon
static bool waits(const uint8_t *p, const uint8_t *end, uint32_t number, bool *everybody) {
    for (; end - p >= 2 && end - p >= 2 + p[1]; p += 2 + p[1])
        if (p[0] == TIM && p[1] >= 4) {  // count, period, from where on, bits
            uint32_t from = (p[4] & 0xfe) * 8, at = number - from;
            *everybody = !p[2] && p[4] & 1;
            return number >= from && at / 8 < p[1] - 3u && p[5 + at / 8] >> at % 8 & 1;
        }
    return false;
}

void doze_beacon(const uint8_t *f, uint32_t bytes, uint32_t began) {
    if (!doze.on || bytes < PARTS)
        return;
    uint32_t period = doze.period;
    if (period != (f[INTERVAL] | f[INTERVAL + 1] << 8) * 1024u)
        return;
    if (!doze.heard) {
        doze.heard = true, doze.due = began + period;
    } else {
        // Most come at the same time of each interval, some later as the channel was full. So an earlier one counts at once,
        // and a late one only as much as two clocks can differ
        int32_t late = (int32_t)(began - doze.due) % (int32_t)period;
        if (late > (int32_t)period / 2)
            late -= period;
        else if (late < -(int32_t)period / 2)
            late += period;
        doze.due = began - late + (late < DRIFT ? late : DRIFT) + period;
    }
    doze.misses = 0;
    bool everybody = false;
    doze.called = doze.asleep && (waits(f + PARTS, f + bytes, doze.number, &everybody) || doze.called);
    doze.group = everybody;
}

void doze_group(bool more) {
    doze.group &= more;
}

void doze_acknowledged(bool sleeps) {
    doze.asleep = sleeps && doze.on, doze.called = false;
}

bool doze_asleep(void) {
    return doze.asleep;
}

bool doze_called(void) {
    return doze.called || (doze.asleep && doze.misses >= MISSES);
}

bool doze_listens(uint32_t now) {
    if (!doze.asleep)
        return true;
    while ((int32_t)(now - doze.due) > LATE && doze.misses < MISSES)
        doze.due += doze.period, doze.misses++;
    return doze.group || doze_called() || (int32_t)(now - doze.due) > -EARLY;
}

bool doze_can(void) {
    return doze.heard && doze.misses < MISSES && !doze.asleep;
}
