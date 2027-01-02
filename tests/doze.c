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
    MUST(!doze_can());
    for (int i = -5; i < 0; i++)
        beacon(at + i * INTERVAL, 0, 1, 0, 0);
    MUST(doze_can() && doze_listens(at));
    doze_acknowledged(true);
    MUST(doze_asleep() && !doze_can() && !doze_listens(at - 50000));
}

// Most beacons are on time, one of 20 comes up to 15 ms late. The clock of the access point goes `drift` us wrong each time
static void hears_all(uint32_t start, int drift) {
    uint32_t heard = 0, on = 0, looks = 0;
    enum { BEACONS = 2000 };
    fall_asleep(start);
    for (int i = 0; i < BEACONS; i++) {
        uint32_t at = start + i * (INTERVAL + drift) + (rand() % 20 ? rand() % 200 : 1000 + rand() % 14000);
        bool got = false;
        for (uint32_t t = at - 50000; t != at + 50000; t += STEP) {
            bool listens = doze_listens(t);
            looks++, on += listens;
            if (t == at && listens)
                beacon(t, 0, 1, 0, 0), got = true;
        }
        heard += got;
    }
    printf("drift %d us: %u of %u beacons, the receiver is on for %.1f %%\n", drift, heard, BEACONS, 100. * on / looks);
    MUST(heard == BEACONS && on < looks / 50);
}

static void what_waits(void) {
    const uint32_t at = 1000000, later = at + 30000;
    for (uint32_t cut = 0; cut <= 9; cut++) {  // also without an end of the list
        fall_asleep(at);
        beacon(at, cut, 1, 0, 1 << NUMBER % 8);
        MUST(!doze_called());  // for 5, not for us
        beacon(at, cut, 1, NUMBER / 16 * 2, 1 << NUMBER % 8);
        MUST(doze_called() == !cut && doze_listens(later) == !cut);
    }
    doze_acknowledged(true);  // told again that we sleep
    MUST(!doze_called() && !doze_listens(later));
    doze_acknowledged(false);
    MUST(doze_listens(later) && !doze_asleep());
}

static void broadcasts(void) {
    const uint32_t at = 1000000;
    fall_asleep(at);
    beacon(at, 0, 1, 1, 0);  // not after this beacon
    MUST(!doze_listens(at + 1000));
    beacon(at, 0, 0, 1, 0);
    MUST(!doze_called() && doze_listens(at + 60000));  // on a full channel they come late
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
    MUST(!doze_called());
    MUST(doze_listens(at + 3 * INTERVAL) && doze_listens(at + 3 * INTERVAL + 50000));  // no beacon any more: listens until one comes
    MUST(doze_called());  // nobody says what waits
    doze_acknowledged(false);
    MUST(!doze_called() && !doze_can());
    beacon(at + 4 * INTERVAL, 0, 1, 0, 0);
    MUST(doze_can());
    doze_acknowledged(true);
    MUST(!doze_listens(at + 4 * INTERVAL + 50000) && doze_listens(at + 5 * INTERVAL));
    beacon(at + 5 * INTERVAL, 0, 0, 1, 0);  // broadcasts, but neither they nor a beacon come
    for (int i = 6; i < 9; i++)
        MUST(doze_listens(at + i * INTERVAL) && !doze_called());
    MUST(doze_listens(at + 9 * INTERVAL) && doze_called());
    doze_end();
    MUST(doze_listens(at + 50000) && !doze_asleep() && !doze_can());
}

// Anybody can send a beacon with the address of the access point. After one of them we must still hear the real ones: of the next
// 50 at least half, also if the forged one comes while we sleep
static void forged(bool asleep, int32_t at, uint32_t units) {
    const uint32_t start = 1000000;
    uint32_t heard = 0, quiet = start;
    fall_asleep(start);
    if (!asleep)
        doze_acknowledged(false);
    beacon(start, 0, 1, 0, 0);
    uint8_t f[36] = {0x80};
    f[32] = units, f[33] = units >> 8;
    for (uint32_t t = start + STEP; t != start + 51 * INTERVAL; t += STEP) {
        if (t == start + INTERVAL + at && doze_listens(t))
            doze_beacon(f, sizeof f, t);
        if ((t - start) % INTERVAL == 0 && doze_listens(t))
            beacon(t, 0, 1, 0, 0), heard++;
        if (doze_called())
            doze_acknowledged(false), quiet = t;
        else if (doze_can() && t - quiet > 100000 && t > start + INTERVAL + at)
            doze_acknowledged(true);
    }
    printf("a forged beacon %d us from the real one, interval %u: %u of 50 heard\n", at, units, heard);
    MUST(heard >= 25);
}

int main(void) {
    hears_all(12345, 0);
    hears_all(0xfff00000, 4);  // over the end of the clock
    hears_all(12345, -4);
    what_waits();
    broadcasts();
    lost();
    forged(true, -400, INTERVAL / 1024);
    forged(false, -40000, INTERVAL / 1024);
    forged(true, -400, 65535);
    for (int cut = 9; cut <= 45; cut++) {  // shorter than a beacon can be
        doze_begin(NUMBER, INTERVAL / 1024);
        beacon(5, cut, 0, 1, 255);
        MUST(doze_can() == (cut <= 9));
    }
    puts("ok");
}
