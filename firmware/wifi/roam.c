// SPDX-License-Identifier: MIT
#include "roam.h"
#include <string.h>

enum { CHANNELS = 13, ALL = (1 << (CHANNELS + 1)) - 2, POINTS = 8, SIGNALS = 8 };
enum {
    // Our access point counts as weak below this. We send with 10 dBm and an access point with about 20, so it hears us some 10 dB
    // weaker than we hear it: at -68 here our frames arrive there with about -78, near the limit for 24 Mb/s
    LOW = -68,
    MARGIN = 8,           // dB that another one must be stronger. One beacon of it is compared with the best of ours
    BANNED = 100,         // dB that a refused one counts less, while we are not joined and may have no other
    SILENT_US = 1000000,  // without a beacon for so long: ten in a row are not lost by chance
    LOSSES = 2,           // so many frames given up, each after 8 times on air, within LOSS_US
    LOSS_US = 10000000,
    PAUSE_US = 5000000,   // between two searches, and twice as long after each one, up to PAUSE_MOST_US
    PAUSE_MOST_US = 320000000,
    CALM_US = 60000000,   // a good link for so long, and the pause is short again
    STAY_US = 30000000,   // after a move, unless the new one is silent
    BAN_US = 60000000,    // a refused one is not tried again for so long, twice as long each time, up to 16 times
    BAN_STEPS = 4,
};

// The clock of the chip starts again after 71 minutes, so a time is kept only while it runs, and all are looked at often
typedef struct {
    bool on;
    uint32_t since, us;
} timer_t;

static void start(timer_t *t, uint32_t now, uint32_t us) {
    *t = (timer_t){true, now, us};
}

static bool runs(timer_t *t, uint32_t now) {
    if (t->on && now - t->since >= t->us)
        t->on = false;
    return t->on;
}

typedef struct {
    uint8_t address[6], channel, refused;  // 0 = no such place
    uint32_t heard;                        // the number of its last beacon, for who is forgotten first
    timer_t ban;
} point_t;

static struct {
    point_t points[POINTS];  // those of our name that were ever heard
    uint32_t beacons;        // of them
    bool joined;
    uint8_t home[6];
    int8_t signals[SIGNALS];  // the last beacons of home
    uint32_t heard;           // so many since we joined
    timer_t beacon;           // one has come lately
    timer_t losses;           // and so many frames got lost in that time
    uint32_t lost;
    timer_t pause, calm, stay;
    uint32_t pause_us;
    bool searching;
    bool lossy;       // why: frames got lost. Else it was weak or silent
    bool gone;        // in this search home did not acknowledge that we sleep
    bool wide;        // this search, or the next one, takes all channels, not only those where others were heard
    uint32_t todo;    // bits: the channels that are left
    uint32_t looked;  // and those that are done
    struct {
        bool found;
        int dbm;
    } best;
} r;

void roam_forget(void) {
    memset(&r, 0, sizeof r);
}

void roam_search(void) {
    r.joined = r.searching = r.best.found = false;
}

static point_t *point(const uint8_t address[6]) {
    point_t *oldest = r.points;
    for (point_t *p = r.points; p < r.points + POINTS; p++) {
        if (p->channel && !memcmp(p->address, address, 6))
            return p;
        if (!p->channel || (oldest->channel && p->heard < oldest->heard))
            oldest = p;
    }
    *oldest = (point_t){0};
    memcpy(oldest->address, address, 6);
    return oldest;
}

static bool is_home(const uint8_t address[6]) {
    return r.joined && !memcmp(address, r.home, 6);
}

bool roam_heard(const uint8_t address[6], uint32_t channel, int dbm, uint32_t now) {
    point_t *p = point(address);
    p->channel = channel, p->heard = ++r.beacons;
    if (is_home(address))
        return false;
    if (runs(&p->ban, now)) {
        if (r.joined)
            return false;
        dbm -= BANNED;
    }
    if (r.best.found && dbm <= r.best.dbm)
        return false;
    r.best.found = true, r.best.dbm = dbm;
    return true;
}

bool roam_found(void) {
    return r.best.found;
}

void roam_joined(const uint8_t address[6], uint32_t now) {
    point_t *p = point(address);
    p->refused = 0, p->ban.on = false;
    if (r.joined && !is_home(address))  // a move
        start(&r.stay, now, STAY_US);
    memcpy(r.home, address, 6);
    r.joined = true, r.searching = false, r.heard = 0, r.losses.on = false;
    if (!r.pause_us)
        r.pause_us = PAUSE_US;
    start(&r.beacon, now, SILENT_US);
}

void roam_refused(const uint8_t address[6], uint32_t now) {
    point_t *p = point(address);
    start(&p->ban, now, BAN_US << (p->refused < BAN_STEPS ? p->refused : BAN_STEPS));
    p->refused += p->refused < BAN_STEPS;
}

void roam_beacon(int dbm, uint32_t now) {
    r.signals[r.heard++ % SIGNALS] = dbm;
    start(&r.beacon, now, SILENT_US);
}

void roam_lost(uint32_t frames, uint32_t now) {
    if (!frames)
        return;
    if (!runs(&r.losses, now)) {
        start(&r.losses, now, LOSS_US);
        r.lost = 0;
    }
    r.lost += frames;
}

void roam_silent(uint32_t now) {
    (void)now;
    r.gone = true;
}

// The strongest of the last beacons. Anybody can send a beacon in the name of our access point: so he can make it look
// stronger than it is, which the lost frames find out, but never weaker
static int signal(void) {
    int best = -128;
    for (uint32_t i = 0; i < SIGNALS; i++)
        best = r.signals[i] > best ? r.signals[i] : best;
    return best;
}

static uint32_t others(void) {  // bits: the channels where they were heard
    uint32_t channels = 0;
    for (point_t *p = r.points; p < r.points + POINTS; p++)
        if (p->channel && !is_home(p->address))
            channels |= 1u << p->channel;
    return channels;
}

bool roam_searches(void) {
    return r.searching;
}

roam_wish_t roam_wish(uint32_t now, uint32_t *channel) {
    if (!r.joined)
        return ROAM_STAY;
    for (point_t *p = r.points; p < r.points + POINTS; p++)
        runs(&p->ban, now);
    bool silent = !runs(&r.beacon, now), lossy = runs(&r.losses, now) && r.lost >= LOSSES;
    bool weak = r.heard >= SIGNALS && signal() < LOW;
    bool paused = runs(&r.pause, now), stays = runs(&r.stay, now);
    if (silent || lossy || weak)
        start(&r.calm, now, CALM_US);
    else if (!runs(&r.calm, now))
        r.pause_us = PAUSE_US, r.pause.on = r.wide = false;
    if (!r.searching) {
        // A silent one: there is nothing to lose, and it ends by itself when join.c gives up
        if (!(silent || lossy || weak) || ((paused || stays) && !silent))
            return ROAM_STAY;
        r.todo = r.wide ? ALL : others();
        if (!r.todo)
            r.todo = ALL, r.wide = true;
        r.searching = true, r.lossy = lossy, r.gone = r.best.found = false;
        r.looked = 0;
    }
    if (!r.todo && !r.best.found && !r.wide && (r.gone || silent))  // there is nothing to go back to: the rest at once
        r.todo = ALL & ~r.looked, r.wide = true;
    if (r.todo) {
        *channel = __builtin_ctz(r.todo);
        r.todo &= r.todo - 1;
        r.looked |= 1u << *channel;
        return ROAM_LISTEN;
    }
    r.searching = false;
    start(&r.pause, now, r.pause_us);
    r.pause_us = r.pause_us < PAUSE_MOST_US / 2 ? 2 * r.pause_us : PAUSE_MOST_US;
    // Without a sign of life everything is better. If frames got lost, the other one has to be as strong, else clearly stronger
    int needs = r.gone || silent ? -128 : signal() + (r.lossy ? 0 : MARGIN);
    if (r.best.found && r.best.dbm >= needs) {
        r.wide = false;
        return ROAM_MOVE;
    }
    r.wide = !r.wide;
    return ROAM_STAY;
}
