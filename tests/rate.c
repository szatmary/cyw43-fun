// The choice of the rate for sending, firmware/radio/rate.c, with an air of its own. See rate_native.py
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include "mac.h"

enum { ALL_RATES = (1 << RATE_COUNT) - 1, FRAMES = 20000, WARM = 200, BETWEEN = 150, WHO = 0 };
static uint32_t random_now = 1;

static double chance(void) {
    random_now = random_now * 1103515245 + 12345;
    return (random_now >> 8 & 0xffff) / 65536.0;
}

// How many of 100 long frames get through at each rate, if nobody else sends
typedef struct {
    const char *name;
    int dbm;
    uint8_t good[RATE_COUNT];
} link_t;
static const link_t links[] = {
    {"near", -45, {99, 99, 99, 99, 99, 98, 92, 82}},
    {"54 is bad", -55, {99, 99, 99, 99, 98, 95, 70, 20}},
    {"room", -68, {99, 99, 99, 98, 96, 85, 45, 15}},
    {"far", -78, {99, 99, 97, 90, 75, 30, 2, 0}},
    {"edge", -86, {98, 92, 70, 40, 15, 0, 0, 0}},
    {"almost gone", -91, {90, 45, 10, 2, 0, 0, 0, 0}},
    {"deaf at first sight", -50, {99, 97, 90, 60, 20, 0, 0, 0}},  // we hear it well, it does not hear us
};

static double lost_to_others;  // so many of all tries, at each rate

static bool arrives(const link_t *l, uint32_t rate, uint32_t bytes) {
    double good = l->good[rate] / 100.0;
    if (bytes < 512)
        good = pow(good, bytes / 1500.0 + 0.15);  // fewer bits that could be wrong, but the same preamble
    return chance() < good * (1 - lost_to_others);
}

static uint32_t as_before(uint32_t tries) {  // the fixed rates
    return tries > 6 ? MB_1 : tries > 4 ? MB_6 : MB_24;
}

// Time for a frame on average, us
static double run(const link_t *l, uint32_t bytes, int fixed, uint32_t frames, uint32_t *given_up) {
    double us = 0;
    for (uint32_t n = 0; n < frames; n++)
        for (uint32_t t = 1;; t++) {
            uint32_t r = fixed == RATE_COUNT ? as_before(t) : fixed >= 0 ? (uint32_t)fixed : rate_pick(WHO, bytes, t);
            bool good = arrives(l, r, bytes);
            us += rate_air_us(bytes, &rate_table[r]) + BETWEEN;
            if (fixed < 0)
                rate_learn(WHO, bytes, r, good);
            if (good)
                break;
            if (t == RATE_TRIES) {
                ++*given_up;
                break;
            }
        }
    return us / frames;
}

static double best_fixed(const link_t *l, uint32_t bytes) {
    double least = 1e9;
    uint32_t none;
    for (int r = 0; r < RATE_COUNT; r++) {
        uint32_t gone = 0;
        double us = run(l, bytes, r, 4000, &gone);
        if (gone < 40 && us < least)
            least = us;
    }
    return least < 1e9 ? least : run(l, bytes, MB_1, 4000, &none);
}

int main(void) {
    bool good = true;
    for (int others = 0; others <= 30; others += 15)
        for (uint32_t bytes = 90; bytes <= 1500; bytes += 1410)
            for (uint32_t i = 0; i < sizeof links / sizeof *links; i++) {
                const link_t *l = &links[i];
                uint32_t gone = 0, gone_before = 0;
                lost_to_others = others / 100.0;
                rate_begin(WHO, ALL_RATES, l->dbm);
                run(l, bytes, -1, WARM, &gone), gone = 0;
                double ours = run(l, bytes, -1, FRAMES, &gone), before = run(l, bytes, RATE_COUNT, FRAMES, &gone_before), best = best_fixed(l, bytes);
                bool ok = (ours <= 1.2 * best || ours <= 0.7 * before) && ours <= 1.05 * before && gone <= gone_before + FRAMES / 200;
                good &= ok;
                printf("%s %-20s %2d %% lost to others, %4lu bytes: %5.0f us a frame, best rate alone %5.0f, 24 Mb/s first %5.0f, given up %lu and %lu\n",
                       ok ? "ok  " : "FAIL", l->name, others, (unsigned long)bytes, ours, best, before, (unsigned long)gone, (unsigned long)gone_before);
            }
    // It was near and is at the edge now
    uint32_t gone = 0;
    lost_to_others = 0.15;
    rate_begin(WHO, ALL_RATES, links[0].dbm);
    run(&links[0], 1500, -1, 2000, &gone);
    double first = run(&links[4], 1500, -1, 100, &gone), later = run(&links[4], 1500, -1, FRAMES, &gone);
    bool quick = first < 2 * later;
    printf("%s from near to the edge: %.0f us for each of the first 100 frames, %.0f later\n", quick ? "ok  " : "FAIL", first, later);
    return !good || !quick;
}
