// SPDX-License-Identifier: MIT
#include "doze.h"
#include <string.h>

enum { HEAD = 24, INTERVAL = HEAD + 8, PARTS = HEAD + 12, TIM = 5 };
// We listen from EARLY before the time at which beacons usually come, and until LATE after it if the channel is full. If one comes more than
// SOON before it, we listen on
enum { EARLY = 500, SOON = 200, LATE = 20000, MISSES = 3, SEEN = 16 };
enum { SAME = 500, ENOUGH = 3 };  // so many beacons at another time, at most SAME from the earliest of them, are the access point
enum { CHECK_US = 30000000 };     // after so long we are awake for one interval: what we missed comes then

static struct {
    bool on, asleep, called;
    uint32_t number;
    uint32_t period;   // of the beacons
    bool heard;        // one of them, so the next line is known
    uint32_t due;      // when the next one usually comes
    uint32_t misses;   // one after the other
    int32_t least;     // how late the least late one of the last ones was
    uint32_t seen;     // so many since `due` was last corrected
    uint32_t other;    // the earliest at another time
    uint32_t others;   // so many at that time, and none at the usual one
    uint32_t told;     // when the access point last heard from us if we sleep
    bool group;        // broadcasts follow. On a full channel the first one came up to 53 ms after the beacon
} doze;

void doze_end(void) {
    memset(&doze, 0, sizeof doze);
}

void doze_begin(uint32_t number, uint32_t interval) {
    doze_end();
    doze.number = number, doze.period = interval * 1024, doze.on = interval >= 50 && interval <= 1000;
}

// From b to a, without whole intervals
static int32_t apart(uint32_t a, uint32_t b) {
    int32_t period = doze.period, us = (int32_t)(a - b) % period;
    return us > period / 2 ? us - period : us < -period / 2 ? us + period : us;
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
    if (!doze.heard)
        doze.heard = true, doze.due = began, doze.least = LATE;
    int32_t late = apart(began, doze.due);
    if (late < -SOON || late > LATE) {  // somebody else may have sent it. But so many at the same time, and none at the usual, are the access point
        int32_t from_other = apart(began, doze.other);
        bool same = doze.others && from_other >= -SAME && from_other <= SAME;
        doze.others = same ? doze.others + 1 : 1;
        if (!same || from_other < 0)
            doze.other = began;
        if (doze.others == ENOUGH) {
            doze.due = doze.other, late = apart(began, doze.due);
            doze.least = LATE, doze.seen = 0;
        }
    }
    if (late >= -SOON && late <= LATE) {
        // None comes before its time, and many come later, as the channel was full. So an earlier one counts at once, and of the
        // later ones only the least late of SEEN: that is what the clocks differ by, or the access point has moved a little
        uint32_t usual = began - late;
        doze.least = late < doze.least ? late : doze.least;
        if (late < 0 || ++doze.seen == SEEN)
            usual += doze.least, doze.least = LATE, doze.seen = 0;
        doze.due = usual + period;
        doze.misses = doze.others = 0, doze.group = false;
    }
    bool everybody = false;
    doze.called = doze.asleep && (waits(f + PARTS, f + bytes, doze.number, &everybody) || doze.called);
    doze.group |= everybody;
}

void doze_group(bool more) {
    doze.group &= more;
}

void doze_acknowledged(bool sleeps, uint32_t now) {
    doze.asleep = sleeps && doze.on, doze.called = false, doze.told = now;
}

bool doze_asleep(void) {
    return doze.asleep;
}

bool doze_called(uint32_t now) {
    return doze.asleep && (doze.called || doze.misses >= MISSES || now - doze.told > CHECK_US);
}

bool doze_listens(uint32_t now) {
    if (!doze.asleep)
        return true;
    while ((int32_t)(now - doze.due) > LATE && doze.misses < MISSES)
        doze.due += doze.period, doze.misses++;
    return doze.group || doze_called(now) || (int32_t)(now - doze.due) > -EARLY;
}

uint32_t doze_off(uint32_t now) {
    int32_t beacon = doze.due - EARLY - now, check = doze.told + CHECK_US - now, us = beacon < check ? beacon : check;
    return us > 0 ? us : 0;
}

bool doze_can(uint32_t now) {
    return doze.heard && doze.misses < MISSES && !doze.asleep && now - doze.told >= doze.period;
}
