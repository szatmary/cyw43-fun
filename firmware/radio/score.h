// Which frames of a traffic class came, for the Block Ack that answers an aggregate (IEEE 802.11 10.24.7.3): 64 numbers, and
// the window moves with the highest one that came. The MAC of the chip does not keep this record, wmac.c does.
#pragma once
#include <stdint.h>
#include <string.h>

enum { SCORE_NUMBERS = 4096, SCORE_BITS = 64 };
enum { SCORE_ASK = 0x84, SCORE_ANSWER = 0x94 };  // first byte of a Block Ack request and of a Block Ack
enum { SCORE_ASK_BYTES = 20, SCORE_ANSWER_BYTES = 28 };  // without the checksum

typedef struct {
    uint16_t start;  // number of the frame of bit 0
    uint16_t from;   // nothing before this number is sent any more, as the access point said with a Block Ack request
    uint64_t came;
} score_t;

static inline void score_begin(score_t *s, uint32_t number) {
    *s = (score_t){.start = number, .from = number};
}

static inline void score_move(score_t *s, uint32_t by) {
    s->came = by < SCORE_BITS ? s->came >> by : 0;
    s->start = (s->start + by) % SCORE_NUMBERS;
}

static inline void score_add(score_t *s, uint32_t number) {  // a frame came
    uint32_t ahead = (number - s->start) % SCORE_NUMBERS;
    if (ahead >= SCORE_NUMBERS / 2)  // before the window
        return;
    if (ahead >= SCORE_BITS)
        score_move(s, ahead - (SCORE_BITS - 1)), ahead = SCORE_BITS - 1;
    s->came |= 1ull << ahead;
}

static inline void score_from(score_t *s, uint32_t number) {  // a Block Ack request
    uint32_t ahead = (number - s->start) % SCORE_NUMBERS;
    if (ahead && ahead < SCORE_NUMBERS / 2)
        score_move(s, ahead);
    if ((number - s->from) % SCORE_NUMBERS < SCORE_NUMBERS / 2)
        s->from = number;
}

// The Block Ack from the frame control on: 64 bits (bit 2 of the third field) for this class
static inline void score_answer(const score_t *s, uint32_t class, const uint8_t to[6], const uint8_t from[6], uint8_t f[SCORE_ANSWER_BYTES]) {
    memset(f, 0, 4);
    f[0] = SCORE_ANSWER;
    memcpy(f + 4, to, 6), memcpy(f + 10, from, 6);
    f[16] = 5, f[17] = class << 4;
    f[18] = s->start << 4, f[19] = s->start >> 4;
    memcpy(f + 20, &s->came, 8);
}
