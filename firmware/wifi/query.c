// SPDX-License-Identifier: MIT
#include "query.h"
#include <string.h>
#include "../radio/radio.h"
#include "wpa_parts.h"

enum { SA_QUERY = 8, QUESTION = 0, ANSWER = 1 };
enum { AGAIN_US = 200000, GIVE_UP_US = 1000000 };  // as in the standard

void query_begin(query_t *q) {
    if (q->runs)
        return;
    uint8_t dice[32];
    wpa_random(dice);
    memcpy(q->number, dice, sizeof q->number);
    q->runs = true, q->tries = 0, q->since = radio_us();
}

query_step_t query_step(query_t *q, uint8_t question[QUERY_BYTES]) {
    uint32_t us = radio_us() - q->since;
    if (!q->runs || us < q->tries * AGAIN_US)
        return QUERY_NOTHING;
    if (us >= GIVE_UP_US) {
        q->runs = false;
        return QUERY_SILENT;
    }
    q->tries++;
    memcpy(question, (uint8_t[]){SA_QUERY, QUESTION, q->number[0], q->number[1]}, QUERY_BYTES);
    return QUERY_ASK;
}

bool query_frame(query_t *q, const uint8_t *in, uint32_t bytes, uint8_t answer[QUERY_BYTES]) {
    if (bytes < QUERY_BYTES || in[0] != SA_QUERY)
        return false;
    if (in[1] == ANSWER && !memcmp(in + 2, q->number, sizeof q->number))
        q->runs = false;
    memcpy(answer, (uint8_t[]){SA_QUERY, ANSWER, in[2], in[3]}, QUERY_BYTES);
    return in[1] == QUESTION;
}
