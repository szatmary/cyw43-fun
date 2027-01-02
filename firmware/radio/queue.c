// SPDX-License-Identifier: MIT
#include "queue.h"
#include <string.h>

waiting_t queue[PLACES];
static uint32_t orders;       // the newest one
static volatile uint32_t in, out;
static volatile bool nothing;  // may go now, as the last look has shown. queue_next() runs at each look at the radio

uint32_t queue_count(void) {
    return in - out;
}

#if CYW_NET_AP
static bool asleep[RECEIVERS], asked[RECEIVERS];
static uint32_t told, released;  // the newest order in the last beacon, and in the last one that is on air

static bool sleeps(uint32_t who) {  // everybody sleeps if one does
    for (uint32_t i = 0; who == EVERYBODY && i < STATIONS; i++)
        if (asleep[i])
            return true;
    return asleep[who];
}

bool queue_may(const waiting_t *w) {
    return !sleeps(w->who) || (w->who == EVERYBODY ? (int32_t)(w->order - released) <= 0 : asked[w->who]);
}

static uint32_t waiting(uint32_t who) {  // EVERYBODY: theirs. RECEIVERS: of all stations that sleep, NOBODY: of all others
    uint32_t n = 0;
    for (waiting_t *w = queue; w < queue + PLACES; w++)
        if (w->waits)
            n += who == RECEIVERS ? w->who < STATIONS && asleep[w->who] : who == NOBODY ? !sleeps(w->who) : w->who == who;
    return n;
}

static bool enough(uint32_t who) {
    return sleeps(who) && (waiting(who) >= KEPT_EACH || (who != EVERYBODY && waiting(RECEIVERS) >= KEPT_MOST));
}

bool queue_full(void) {
    return waiting(NOBODY) >= AWAKE_MOST || queue_count() == PLACES;
}

bool queue_more(const waiting_t *w) {
    if (!sleeps(w->who))
        return false;
    for (const waiting_t *k = queue; k < queue + PLACES; k++)
        if (k != w && k->waits && k->who == w->who && (w->who != EVERYBODY || queue_may(k)))
            return true;
    return false;
}

void queue_forget(uint32_t who, const waiting_t *but) {
    for (waiting_t *w = queue; w < queue + PLACES; w++)
        if (w != but && w->waits && w->who == who)
            queue_done(w);
    asleep[who] = asked[who] = nothing = false;
}

void queue_sleeps(uint32_t who, bool s) {
    if (asleep[who] != s)
        asked[who] = nothing = false;
    asleep[who] = s;
}

void queue_asks(uint32_t who) {
    asked[who] = true, nothing = false;
}

uint32_t queue_beacon(void) {
    uint32_t bits = 0;
    for (const waiting_t *w = queue; w < queue + PLACES; w++)
        if (w->waits && sleeps(w->who))
            bits |= 1 << w->who;
    told = orders;
    return bits;
}

void queue_beacon_sent(void) {
    released = told, nothing = false;
}
#else
bool queue_may(const waiting_t *w) {
    return true;
}

static bool enough(uint32_t who) {
    return false;
}

bool queue_full(void) {
    return queue_count() == PLACES;
}

bool queue_more(const waiting_t *w) {
    return false;
}
#endif

waiting_t *queue_new(uint32_t who) {
    for (waiting_t *w = queue; !enough(who) && w < queue + PLACES; w++)
        if (!w->waits) {
            *w = (waiting_t){.who = who};
            return w;
        }
    return NULL;
}

static void settled(void) {  // everything before this is written before what follows
    __asm volatile("" ::: "memory");
}

void queue_add(waiting_t *w) {
    w->order = ++orders;
    settled();
    in++;
    w->waits = true;
    nothing = false;
}

waiting_t *queue_next(void) {
    waiting_t *best = NULL;
    if (nothing || in == out)
        return NULL;
    for (waiting_t *w = queue; w < queue + PLACES; w++)
        if (w->waits && (!best || (int32_t)(w->order - best->order) < 0) && queue_may(w))
            best = w;
    nothing = !best;
    return best;
}

void queue_done(waiting_t *w) {
#if CYW_NET_AP
    asked[w->who] = false;
#endif
    memset(w->key, 0, sizeof w->key);
    settled();
    out++;
    w->waits = false;
}

void queue_clear(void) {
    memset(queue, 0, sizeof queue);
    in = out = 0;
    nothing = false;
#if CYW_NET_AP
    memset(asleep, 0, sizeof asleep), memset(asked, 0, sizeof asked);
#endif
}
