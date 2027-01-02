// When to look for another access point, firmware/wifi/roam.c, with a world of its own. See roam_native.py
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../firmware/wifi/roam.h"

#define MUST(x) ((x) ? (void)0 : (printf("line %d: " #x "\n", __LINE__), exit(1)))
enum { STEP = 10000, INTERVAL = 102400, S = 1000000 };

typedef struct {
    uint8_t address[6];
    uint32_t channel;
    int dbm;         // -128 = it is not there
    int forged;      // somebody sends beacons in its name that are so strong, between its own. 0 = nobody
    bool refuses;    // it does not prove the password
    bool deaf;       // it does not hear us: our frames get lost
} point_t;

static point_t points[3] = {{.address = {2, 0, 0, 0, 0, 1}, .channel = 1, .dbm = -128},
                            {.address = {2, 0, 0, 0, 0, 2}, .channel = 6, .dbm = -128},
                            {.address = {2, 0, 0, 0, 0, 3}, .channel = 11, .dbm = -128}};
static point_t *home;
static uint32_t now, since_beacon, since_frame;
static uint32_t looks, searches, moves, refusals, last_search, shortest_pause;  // looks: at a channel

static void hear(uint32_t channel) {
    for (point_t *p = points; p < points + 3; p++)
        if (p->channel == channel && p->dbm > -128)
            roam_heard(p->address, channel, p->dbm, now);
}

static void join(point_t *p) {
    home = p;
    roam_joined(p->address, now);
}

static void first_join(void) {
    roam_forget();
    roam_search();
    for (uint32_t channel = 1; channel <= 13; channel++)
        hear(channel);
    MUST(roam_found());
}

// What join.c does, with a frame of ours every 100 ms
static void live(uint32_t seconds) {
    for (uint32_t end = now + seconds * S; now != end; now += STEP) {
        uint32_t channel;
        if ((since_beacon += STEP) >= INTERVAL) {
            since_beacon = 0;
            if (home->dbm > -128)
                roam_beacon(home->dbm, now);
            if (home->forged)
                roam_beacon(home->forged, now);
        }
        if ((since_frame += STEP) >= 100000) {
            since_frame = 0;
            roam_lost(home->deaf || home->dbm == -128, now);
        }
        bool began = !roam_searches();
        roam_wish_t wish = roam_wish(now, &channel);
        if (wish == ROAM_STAY)
            continue;
        if (began) {
            uint32_t pause = now - last_search;
            shortest_pause = searches && pause < shortest_pause ? pause : shortest_pause;
            searches++, last_search = now;
        }
        if (wish == ROAM_LISTEN) {
            MUST(channel >= 1 && channel <= 13);
            if (home->deaf || home->dbm == -128)
                roam_silent(now);
            looks++;
            hear(channel);
            continue;
        }
        point_t *best = NULL;  // as join.c remembers it
        for (point_t *p = points; p < points + 3; p++)
            if (p != home && p->dbm > -128 && (!best || p->dbm > best->dbm))
                best = p;
        MUST(best);
        if (best->refuses)
            refusals++, roam_refused(best->address, now);
        else
            moves++, join(best);
    }
}

static void world(int a, int b, int c, uint32_t start) {
    now = start;
    points[0].dbm = a, points[1].dbm = b, points[2].dbm = c;
    for (point_t *p = points; p < points + 3; p++)
        p->forged = 0, p->refuses = p->deaf = false;
    first_join();
    join(&points[0]);
    looks = searches = moves = refusals = 0, shortest_pause = ~0u;
}

static void say(const char *what) {
    printf("%s: %u searches with %u looks at a channel, %u moves, %u refused\n", what, searches, looks, moves, refusals);
}

int main(void) {
    // A good link is never searched, also while the clock starts again, which it does after 71 minutes
    world(-50, -40, -128, 0xf0000000);
    live(3 * 3600);
    say("three hours next to a good access point, and a better one");
    MUST(!searches && home == &points[0]);

    // A weak one: the channel where another one was heard is looked at first, and that is enough
    world(-75, -60, -128, 5);
    live(5);
    say("a weak one and a strong one");
    MUST(home == &points[1] && searches == 1 && looks == 1 && moves == 1);

    // Nothing better: the searches get rare, and take turns between the channels of those known and all channels
    world(-75, -73, -128, 77);
    live(3600);
    say("an hour between two weak ones");
    MUST(home == &points[0] && !moves && searches >= 8 && searches <= 20 && looks <= 7 * 20 && shortest_pause >= 5 * S);
    uint32_t before = searches;
    live(600);
    MUST(searches - before <= 2);

    // It gets strong again, and later weak again: the pause is short again
    points[0].dbm = -50;
    live(120);
    before = searches;
    MUST(before);
    points[0].dbm = -75;
    live(4);
    MUST(searches == before + 1);

    // Nobody can make a good access point look weak with beacons in its name
    world(-45, -40, -128, 1);
    home->forged = -90;
    live(600);
    say("forged weak beacons");
    MUST(!searches);

    // But he can make a weak one look strong. Then the frames that get lost tell the truth, and one that is as strong is enough
    world(-80, -128, -80, 1);
    home->forged = -40, home->deaf = true;
    live(3);
    say("forged strong beacons, and our frames get lost");
    MUST(home == &points[2] && moves == 1);

    // One that is gone: all channels at once if the known ones have nothing, and no pause
    world(-50, -128, -128, 9);
    live(100);
    MUST(!searches);
    home->dbm = -128, points[2].dbm = -80;
    live(2);
    say("the access point is gone, another one is on a channel where none was");
    MUST(home == &points[2] && searches == 1 && looks <= 13 && moves == 1);

    // One that does not prove the password is left alone for a time that doubles
    world(-75, -40, -128, 3);
    points[1].refuses = true;
    live(50);
    MUST(refusals == 1 && home == &points[0]);
    live(3600);
    say("an hour next to a weak one and a strong one of somebody else");
    MUST(refusals >= 4 && refusals <= 7 && !moves);

    // No way there and back: after a move we stay for a while, whatever the old one looks like
    world(-75, -60, -128, 3);
    live(5);
    MUST(home == &points[1] && moves == 1);
    points[0].dbm = -40, points[1].dbm = -75;
    live(25);
    MUST(home == &points[1] && moves == 1);
    live(60);
    say("the old one is the better one right after a move");
    MUST(home == &points[0] && moves == 2);

    // Two that are equal, and both weak, and their strength goes up and down by 6 dB
    world(-72, -72, -128, 3);
    for (int i = 0; i < 600; i++) {
        points[0].dbm = -72 + rand() % 7 - 3, points[1].dbm = -72 + rand() % 7 - 3;
        live(1);
    }
    say("ten minutes between two equal ones");
    MUST(!moves);

    // Not joined: the strongest, but one that has refused us only if there is no other
    world(-60, -50, -70, 3);
    roam_refused(points[1].address, now);
    roam_search();
    MUST(roam_heard(points[2].address, 11, -70, now));
    MUST(!roam_heard(points[1].address, 6, -50, now) && roam_heard(points[0].address, 1, -60, now) && roam_found());
    roam_search();
    MUST(!roam_found() && roam_heard(points[1].address, 6, -50, now) && roam_found());
    printf("all good\n");
}
