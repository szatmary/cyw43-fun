// Which frame is next, firmware/radio/queue.c as an access point has it. See queue_native.py
#include <stdio.h>
#include <stdlib.h>
#include "queue.h"

#define MUST(x) ((x) ? (void)0 : (printf("line %d: " #x "\n", __LINE__), exit(1)))
enum { ONE, TWO, THREE };

static waiting_t *add(uint32_t who) {
    waiting_t *w = queue_new(who);
    if (w)
        queue_add(w);
    return w;
}

static void sent(const waiting_t *w) {  // it is the next one
    waiting_t *next = queue_next();
    MUST(next == w);
    if (next)
        queue_done(next);
}

static void order(void) {
    waiting_t *a = add(ONE), *b = add(TWO), *c = add(ONE), *d = add(EVERYBODY);
    sent(a), sent(b), sent(c), sent(d), sent(NULL);
    for (int i = 0; i < AWAKE_MOST; i++)
        MUST(!queue_full() && add(NOBODY));
    MUST(queue_full() && queue_count() == AWAKE_MOST);
    queue_clear();
    MUST(!queue_full() && !queue_count() && !queue_next());
}

static void asleep(void) {
    waiting_t *a = add(ONE), *b = add(TWO), *c = add(ONE);
    queue_sleeps(ONE, true);
    MUST(queue_beacon() == 1 << ONE);
    sent(b), sent(NULL);
    queue_asks(ONE);
    MUST(queue_more(a) && queue_more(c));
    sent(a), sent(NULL);  // one for each question
    queue_asks(ONE);
    MUST(!queue_more(c));
    sent(c), sent(NULL);
    queue_asks(ONE);      // before there is one
    c = add(ONE);
    sent(c);
    a = add(ONE), c = add(ONE);
    sent(NULL);
    queue_sleeps(ONE, false);
    sent(a), sent(c);
    queue_clear();
}

static void limits(void) {
    queue_sleeps(ONE, true), queue_sleeps(TWO, true), queue_sleeps(THREE, true);
    for (int i = 0; i < KEPT_EACH; i++)
        MUST(add(ONE) && add(TWO) && add(EVERYBODY));
    MUST(!add(ONE) && !add(TWO) && !add(THREE) && !add(EVERYBODY));
    MUST(!queue_full());  // who sleeps takes nothing from the others
    for (int i = 0; i < AWAKE_MOST; i++)
        MUST(add(NOBODY));
    MUST(queue_full() && !add(NOBODY));
    queue_forget(ONE, NULL);
    MUST(queue_count() == PLACES - KEPT_EACH && add(THREE));
    queue_clear();
    for (int i = 0; i < AWAKE_MOST; i++)
        MUST(add(ONE));
    queue_sleeps(ONE, true);  // more than it may have, and they stay
    MUST(!queue_full() && !add(ONE) && queue_count() == AWAKE_MOST);
    queue_clear();
}

static void everybody(void) {
    queue_sleeps(ONE, true);
    waiting_t *a = add(EVERYBODY), *b = add(EVERYBODY), *c = add(TWO);
    sent(c), sent(NULL);
    MUST(queue_beacon() == 1 << EVERYBODY);
    c = add(EVERYBODY);  // the beacon does not say so, and it waits for the next one
    sent(NULL);
    queue_beacon_sent();
    MUST(queue_more(a) && queue_more(b));
    sent(a);
    MUST(!queue_more(b));
    sent(b), sent(NULL);
    queue_sleeps(ONE, false);
    sent(c);
    queue_sleeps(ONE, true);
    c = add(EVERYBODY);
    queue_forget(ONE, NULL);  // the only one that slept
    sent(c);
    queue_clear();
}

static void on_its_way(void) {
    waiting_t *a = add(ONE), *b = add(ONE), *next = queue_next();
    queue_forget(ONE, next);
    MUST(next == a && a->waits && !b->waits && queue_count() == 1);
    queue_done(a);
    MUST(!queue_count());
}

int main(void) {
    order(), asleep(), limits(), everybody(), on_its_way();
    printf("ok\n");
}
