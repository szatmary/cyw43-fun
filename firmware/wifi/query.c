// SPDX-License-Identifier: MIT
#include "query.h"
#include <string.h>
#include "../radio/radio.h"
#include "wpa_parts.h"

enum { SA_QUERY = 8, QUESTION = 0, ANSWER = 1 };
enum { AGAIN_US = 200000, GIVE_UP_US = 1000000 };  // as in the standard

static bool runs;
static uint32_t since, asked;
static uint8_t number[2];

void query_forget(void) {
    runs = false;
}

static void ask(void) {
    asked = radio_us();
    query_send((uint8_t[4]){SA_QUERY, QUESTION, number[0], number[1]});
}

void query_begin(void) {
    if (runs)
        return;
    uint8_t dice[32];
    wpa_random(dice);
    memcpy(number, dice, sizeof number);
    runs = true, since = radio_us();
    ask();
}

bool query_step(void) {
    if (!runs)
        return true;
    if (radio_us() - since > GIVE_UP_US) {
        runs = false;
        return false;
    }
    if (radio_us() - asked > AGAIN_US)
        ask();
    return true;
}

bool query_frame(const uint8_t *in, uint32_t bytes, uint8_t to[4]) {
    if (bytes < 4 || in[0] != SA_QUERY)
        return false;
    if (in[1] == ANSWER && !memcmp(in + 2, number, sizeof number))
        runs = false;
    memcpy(to, (uint8_t[4]){SA_QUERY, ANSWER, in[2], in[3]}, 4);
    return in[1] == QUESTION;
}
