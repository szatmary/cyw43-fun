// pico/random with oscillators that work and that do not
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cyw_random.h"
#include "hardware/structs/rosc.h"

#define MUST(x) ((x) ? (void)0 : (printf("FAIL line %d: %s\n", __LINE__, #x), exit(1)))

static enum { GOOD, WEAK, ZEROS, ONES, STOPS, MOSTLY_ONES } kind;
static uint32_t bits;

rosc_t *next_bit(void) {
    static rosc_t r;
    bits++;
    uint32_t x = arc4random_uniform(100);
    r.randombit = kind == GOOD ? x & 1 : kind == WEAK ? x < 65 : kind == ZEROS ? 0 : kind == ONES ? 1
                : kind == STOPS ? bits < 1400 && x & 1 : x < 90;
    return &r;
}

int main(void) {
    static const uint8_t zeros[CYW_RANDOM_BYTES];
    uint8_t last[CYW_RANDOM_BYTES] = {0}, now[CYW_RANDOM_BYTES];
    for (kind = GOOD; kind <= MOSTLY_ONES; kind++)
        for (int i = 0; i < 1000; i++) {
            memset(now, 77, sizeof now);
            bits = 0;
            bool good = cyw_random(now);
            MUST(good == (kind <= WEAK));
            MUST(good ? bits == 1536 && memcmp(now, last, sizeof now) : !memcmp(now, zeros, sizeof now));
            memcpy(last, now, sizeof now);
        }
}
