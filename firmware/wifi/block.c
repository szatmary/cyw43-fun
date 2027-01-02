#include "block.h"
#include <string.h>
#include "../radio/radio.h"

enum { CLASSES = 8, NUMBERS = 4096, AHEAD = NUMBERS / 2 };  // a number is ahead of another if it is less than AHEAD after it
enum { ASK = 0, ANSWER = 1, END = 2 };  // actions
enum { IMMEDIATE = 2 };  // in the parameters: the answer follows each aggregate, and not when it is asked for
enum { DECLINED = 37, INVALID = 38 };

static struct {
    bool on;         // there is an agreement
    uint16_t next;   // number of the frame that is given on next
    uint8_t count;   // of those that wait
    uint32_t since;  // us, the first of them came
    wmac_frame_t *waits[BLOCK_WINDOW];  // by their number modulo BLOCK_WINDOW
} lines[CLASSES];
static uint32_t waiting;  // in all lines

static void give(wmac_frame_t *m) {
    if (!block_give(m))
        block_free(m);
}

// Up to `number`, with or without the ones that are missing, and then those that follow without a gap
static void go_on(uint32_t class, uint32_t number, bool deliver) {
    typeof(*lines) *l = &lines[class];
    for (; l->count; l->next = (l->next + 1) % NUMBERS) {
        wmac_frame_t **m = &l->waits[l->next % BLOCK_WINDOW];
        if (l->next == number) {
            if (!*m)
                break;
            number = (number + 1) % NUMBERS;
        } else if (!*m)
            continue;
        l->count--, waiting--;
        deliver ? give(*m) : block_free(*m);
        *m = NULL;
    }
    if (!l->count)
        l->next = number;
    l->since = radio_us();
}

static uint32_t first_waiting(uint32_t class) {
    uint32_t n = lines[class].next;
    while (!lines[class].waits[n % BLOCK_WINDOW])
        n = (n + 1) % NUMBERS;
    return n;
}

static void end(uint32_t class, bool deliver) {
    if (lines[class].count)
        go_on(class, (lines[class].next + BLOCK_WINDOW) % NUMBERS, deliver);
    lines[class].on = false;
}

void block_forget(void) {
    for (uint32_t i = 0; i < CLASSES; i++)
        end(i, false);
}

uint32_t block_action(const uint8_t *p, uint32_t bytes, uint8_t *answer) {
    if (bytes < 4 || p[0] != BLOCK_CATEGORY)
        return 0;
    if (p[1] == END) {  // bit 11: by the one who sends the data
        uint32_t about = p[2] | p[3] << 8;
        if (about & 0x800 && about >> 12 < CLASSES)
            end(about >> 12, true);
        return 0;
    }
    if (p[1] != ASK || bytes < 9)
        return 0;
    uint32_t parameters = p[3] | p[4] << 8, class = parameters >> 2 & 15, most = parameters >> 6, status = 0;
    if (class >= CLASSES)
        status = INVALID;
    else if (!(parameters & IMMEDIATE))
        status = DECLINED;
    else {
        end(class, true);
        lines[class].on = true, lines[class].next = (p[7] | p[8] << 8) >> 4;
        radio_block(class, lines[class].next);
    }
    most = most && most < BLOCK_WINDOW ? most : BLOCK_WINDOW;
    parameters = IMMEDIATE | class << 2 | most << 6;  // bit 0 clear: no frames with several packets inside of aggregates
    memcpy(answer, (uint8_t[BLOCK_ANSWER]){BLOCK_CATEGORY, ANSWER, p[2], status, 0, parameters, parameters >> 8, p[5], p[6]}, BLOCK_ANSWER);
    return BLOCK_ANSWER;
}

bool block_frame(wmac_frame_t *m, uint32_t class, uint32_t number) {
    typeof(*lines) *l = &lines[class];
    if (!l->on)  // one by one, and the MAC has left out those that came twice
        return block_give(m);
    uint32_t ahead = (number - l->next) % NUMBERS;
    if (ahead >= AHEAD)  // it was given on, or given up
        return false;
    if (ahead >= BLOCK_WINDOW)  // the access point has given up what is so far behind
        go_on(class, (number + 1 - BLOCK_WINDOW) % NUMBERS, true);
    if (number == l->next) {
        bool kept = block_give(m);
        l->next = (l->next + 1) % NUMBERS;
        if (l->count)
            go_on(class, l->next, true);
        return kept;
    }
    wmac_frame_t **place = &l->waits[number % BLOCK_WINDOW];
    if (*place)
        return false;
    if (waiting == BLOCK_WINDOW) {  // then some are of other classes. Make room in the one of them that has waited longest
        uint32_t old = CLASSES;
        for (uint32_t i = 0; i < CLASSES; i++)
            if (i != class && lines[i].count && (old == CLASSES || radio_us() - lines[i].since > radio_us() - lines[old].since))
                old = i;
        go_on(old, first_waiting(old), true);
    }
    if (!l->count)
        l->since = radio_us();
    *place = m;
    l->count++, waiting++;
    return true;
}

void block_step(void) {
    for (uint32_t i = 0; i < CLASSES; i++) {
        typeof(*lines) *l = &lines[i];
        if (!l->on)
            continue;
        // The access point has said that it sends nothing before this number any more
        uint32_t from = radio_block_from(i), ahead = (from - l->next) % NUMBERS;
        if (ahead && ahead < AHEAD)
            go_on(i, from, true);
        if (l->count && radio_us() - l->since > BLOCK_WAIT_US)
            go_on(i, first_waiting(i), true);
    }
}
