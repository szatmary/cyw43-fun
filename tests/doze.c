// The sleep between beacons, firmware/radio/doze.c, with an access point of its own. See doze_native.py
#include <stdio.h>
#include <stdlib.h>
#include "../firmware/radio/doze.h"

enum { INTERVAL = 102400, STEP = 10, NUMBER = 21 };
#define MUST(x) ((x) ? (void)0 : (printf("line %d: " #x "\n", __LINE__), exit(1)))

// A beacon with a list of those for whom something waits, in memory of just its size
static void beacon(uint32_t at, uint32_t cut, uint32_t count, uint32_t from, uint8_t bits) {
    const uint8_t list[] = {0, 1, 'x', 5, 4, count, 2, from, bits};
    uint32_t bytes = 36 + sizeof list - cut;
    uint8_t *f = calloc(1, bytes);
    f[0] = 0x80;
    if (bytes > 33)
        f[32] = INTERVAL / 1024;
    for (uint32_t i = 36; i < bytes; i++)
        f[i] = list[i - 36];
    doze_beacon(f, bytes, at);
    free(f);
}

static void fall_asleep(uint32_t at) {
    doze_begin(NUMBER, INTERVAL / 1024);
    MUST(!doze_can(at));
    for (int i = -5; i < 0; i++)
        beacon(at + i * INTERVAL, 0, 1, 0, 0);
    MUST(doze_can(at + INTERVAL) && doze_listens(at));
    doze_acknowledged(true, at - INTERVAL);
    MUST(doze_asleep() && !doze_can(at + INTERVAL) && !doze_listens(at - 50000));
}

// None is early. Of 20 beacons `late` come up to 1 ms late and one up to 15 ms, as on a full channel. The clock of the access point goes `drift` us
// wrong each time
static void hears_all(uint32_t start, int drift, int late) {
    uint32_t heard = 0, on = 0, looks = 0;
    enum { BEACONS = 2000 };
    fall_asleep(start);
    for (int i = 0; i < BEACONS; i++) {
        uint32_t at = start + i * (INTERVAL + drift) + (rand() % 20 ? rand() % 20 < late ? rand() % 1000 : rand() % 20 : 1000 + rand() % 14000);
        bool got = false;
        doze_acknowledged(true, at - 50000);  // told again
        for (uint32_t t = at - 50000; t != at + 50000; t += STEP) {
            bool listens = doze_listens(t);
            looks++, on += listens;
            if (t == at && listens)
                beacon(t, 0, 1, 0, 0), got = true;
        }
        heard += got;
    }
    printf("drift %d us, %d of 20 late: %u of %u beacons, the receiver is on for %.1f %%\n", drift, late, heard, BEACONS, 100. * on / looks);
    MUST(heard == BEACONS && on < looks / 50);
}

static void what_waits(void) {
    const uint32_t at = 1000000, later = at + 30000;
    for (uint32_t cut = 0; cut <= 9; cut++) {  // also without an end of the list
        fall_asleep(at);
        beacon(at, cut, 1, 0, 1 << NUMBER % 8);
        MUST(!doze_called(later));  // for 5, not for us
        beacon(at, cut, 1, NUMBER / 16 * 2, 1 << NUMBER % 8);
        MUST(doze_called(later) == !cut && doze_listens(later) == !cut);
    }
    doze_acknowledged(true, later);  // told again that we sleep
    MUST(!doze_called(later) && !doze_listens(later));
    doze_acknowledged(false, later);
    MUST(doze_listens(later) && !doze_asleep());
}

static void broadcasts(void) {
    const uint32_t at = 1000000;
    fall_asleep(at);
    beacon(at, 0, 1, 1, 0);  // not after this beacon
    MUST(!doze_listens(at + 1000));
    beacon(at, 0, 0, 1, 0);
    MUST(!doze_called(at + 60000) && doze_listens(at + 60000));  // on a full channel they come late
    doze_group(true);
    MUST(doze_listens(at + 70000));
    doze_group(false);
    MUST(!doze_listens(at + 70010));
    beacon(at, 0, 0, 1, 0);
    MUST(doze_listens(at + INTERVAL - 1000));  // the last one was not heard
    beacon(at + INTERVAL, 0, 1, 0, 0);
    MUST(!doze_listens(at + INTERVAL + 1000));
}

static void lost(void) {
    const uint32_t at = 1000000;
    fall_asleep(at);
    MUST(!doze_listens(at + 50000));
    MUST(!doze_called(at + 50000));
    MUST(doze_listens(at + 3 * INTERVAL) && doze_listens(at + 3 * INTERVAL + 50000));  // no beacon any more: listens until one comes
    MUST(doze_called(at + 3 * INTERVAL + 50000));  // nobody says what waits
    doze_acknowledged(false, at + 3 * INTERVAL);
    MUST(!doze_called(at + 4 * INTERVAL) && !doze_can(at + 4 * INTERVAL));
    beacon(at + 4 * INTERVAL, 0, 1, 0, 0);
    MUST(doze_can(at + 4 * INTERVAL));
    doze_acknowledged(true, at + 4 * INTERVAL);
    MUST(!doze_listens(at + 4 * INTERVAL + 50000) && doze_listens(at + 5 * INTERVAL));
    beacon(at + 5 * INTERVAL, 0, 0, 1, 0);  // broadcasts, but neither they nor a beacon come
    for (int i = 6; i < 9; i++)
        MUST(doze_listens(at + i * INTERVAL) && !doze_called(at + i * INTERVAL));
    MUST(doze_listens(at + 9 * INTERVAL) && doze_called(at + 9 * INTERVAL));
    doze_end();
    MUST(doze_listens(at + 50000) && !doze_asleep() && !doze_can(at + 50000));
}

// An access point whose beacons come `moved` us later after the first, and somebody else who sends one `early` us before each of the
// first `times`, in which nothing waits. As join.c we sleep after 100 ms. -> of 400 beacons, those that we heard
typedef struct { int32_t moved; uint32_t early, times, units; } world_t;
static uint32_t lives(const char *what, world_t w, double most_on) {
    enum { START = 1000000, BEACONS = 400 };
    uint32_t heard = 0, on = 0, looks = 0, told = START, awake = 0;
    uint8_t f[36] = {0x80};
    f[32] = w.units, f[33] = w.units >> 8;
    fall_asleep(START);
    beacon(START, 0, 1, 0, 0);
    uint32_t until = START;  // so long the receiver stays off, as doze_off() said at the last look
    bool was_off = false;
    for (uint32_t t = START + STEP; t != START + BEACONS * INTERVAL + INTERVAL / 2; t += STEP) {
        bool listens = doze_listens(t);
        looks++, on += listens;
        if (!listens)
            until = t + doze_off(t);
        else if (was_off)
            MUST(t - until <= STEP);  // who looks again only then is neither late nor early
        was_off = !listens;
        uint32_t since = t - START - w.moved, next = since + w.early;
        if (listens && w.early && !(next % INTERVAL) && next / INTERVAL - 1 < w.times)
            doze_beacon(f, sizeof f, t);
        if (!(since % INTERVAL) && since / INTERVAL - 1 < BEACONS && doze_listens(t))
            beacon(t, 0, 1, 0, 0), heard++;
        if (doze_called(t))
            doze_acknowledged(false, t), told = t, awake++;
        else if (doze_can(t) && t - told > 100000)
            doze_acknowledged(true, t), told = t;
    }
    printf("%s: %u of %u heard, %u times awake, the receiver is on for %.1f %%\n", what, heard, BEACONS, awake, 100. * on / looks);
    MUST(100. * on / looks < most_on);
    return heard;
}

// Anybody can send a beacon with the address of the access point, and it may begin to send at another time
static void others(void) {
    enum { UNITS = INTERVAL / 1024 };
    MUST(lives("nothing special", (world_t){0}, 2) >= 399);
    MUST(lives("one forged, 0.4 ms early", (world_t){0, 400, 1, UNITS}, 2) >= 399);
    MUST(lives("one forged, 40 ms early", (world_t){0, 40000, 1, UNITS}, 2) >= 399);
    MUST(lives("one forged that says 67 s", (world_t){0, 400, 1, 65535}, 2) >= 399);
    MUST(lives("each time one 0.4 ms early", (world_t){0, 400, 9999, UNITS}, 3) >= 399);
    MUST(lives("each time one 5 ms early", (world_t){0, 5000, 9999, UNITS}, 2) >= 399);
    MUST(lives("moved by 40 ms", (world_t){40000, 0, 0, 0}, 4) >= 390);
    MUST(lives("moved by -40 ms", (world_t){-40000, 0, 0, 0}, 4) >= 390);
    MUST(lives("moved by 10 ms", (world_t){10000, 0, 0, 0}, 3) >= 390);
    // So near that it is taken for the real one: then we hear only what comes when we are awake, and we are at least each 30 s
    MUST(lives("each time one 0.1 ms early", (world_t){0, 100, 9999, UNITS}, 3) >= 1);
}

static void now_and_then(void) {
    const uint32_t at = 0xfff00000;
    fall_asleep(at);
    for (int i = 1; i < 290; i++)
        beacon(at + i * INTERVAL, 0, 1, 0, 0);
    MUST(!doze_called(at + 29000000) && doze_called(at + 30100000));
    doze_acknowledged(false, at + 30100000);
    beacon(at + 294 * INTERVAL, 0, 1, 0, 0);
    MUST(!doze_can(at + 30200000) && doze_can(at + 30100000 + INTERVAL));  // one whole interval
}

int main(void) {
    hears_all(12345, 0, 8);
    hears_all(0xfff00000, 4, 8);  // over the end of the clock
    hears_all(12345, -4, 8);
    hears_all(12345, 0, 16);
    what_waits();
    broadcasts();
    lost();
    others();
    now_and_then();
    for (int cut = 9; cut <= 45; cut++) {  // shorter than a beacon can be
        doze_begin(NUMBER, INTERVAL / 1024);
        beacon(5, cut, 0, 1, 255);
        MUST(doze_can(INTERVAL) == (cut <= 9));
    }
    puts("ok");
}
