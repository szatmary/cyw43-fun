// SPDX-License-Identifier: MIT
// The time of day, from a server on the network (SNTP) or from the Pico. Between two answers the chip counts on with its own
// clock, which also runs while the radio sleeps.
#include "clock.h"
#include "cyw_chip.h"

enum {
    MADE = 1767225600,  // 1 January 2026: no clock that is right shows less
    // What programs are told: the time is wrong by less than this, as long as a server answers
    GOOD_MS = CYW_NET_TIME_GOOD_MS,
    DRIFT_PPM = 40,     // the most that the clock of the chip goes wrong, see "The time of day" in docs/own-firmware.md
    SOONEST_MS = 64000, // a server is not asked more often, also when its answers take too long for GOOD_MS
    UNSURE_MS = 1000,   // of a time that came in whole seconds
};

static struct {
    uint32_t seconds;   // it was that at at_ms. 0 = not known
    uint32_t at_ms;
    uint32_t wrong_ms;  // at most, when it was set
    uint32_t age_s;     // since then
    uint32_t answers;   // of servers
} clock;

static uint32_t move_on(void) {  // gives the ms of the second
    uint32_t ms = cyw_time_ms() - clock.at_ms, s = ms / 1000;
    clock.seconds += s;  // the count of ms starts again after 49 days
    clock.at_ms += s * 1000;
    clock.age_s += s;
    return ms - s * 1000;
}

static bool set(uint32_t seconds, uint32_t ms, uint32_t wrong_ms) {
    if (seconds < MADE)
        return false;
    clock = (typeof(clock)){seconds, cyw_time_ms() - ms, wrong_ms, 0, clock.answers};
    return true;
}

uint32_t clock_set_exact(uint32_t seconds, uint32_t ms, uint32_t wrong_ms) {
    clock.answers += set(seconds, ms, wrong_ms);
    uint32_t spare = wrong_ms < GOOD_MS ? GOOD_MS - wrong_ms : 0, wait = spare * (1000000 / DRIFT_PPM);
    return wait > SOONEST_MS ? wait : SOONEST_MS;
}

bool clock_set(uint32_t now) {
    return set(now, 0, UNSURE_MS);
}

uint32_t clock_now(void) {
    if (clock.seconds)
        move_on();
    return clock.seconds;
}

bool clock_read(net_clock_t *c) {
    uint32_t ms = clock.seconds ? move_on() : 0;
    *c = (net_clock_t){clock.seconds, ms * 1000000, clock.wrong_ms + 1 + clock.age_s * DRIFT_PPM / 1000, clock.answers};
    return clock.seconds;
}
