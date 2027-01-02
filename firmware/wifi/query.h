// SPDX-License-Identifier: MIT
// SA Query, for protected management frames: what came without protection may be forged, or the other side has really lost our keys.
// So we ask it, encrypted, and only without an answer it is true. One for each that we have keys with
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { QUERY_BYTES = 4 };  // of a question and of an answer
typedef struct {
    bool runs;
    uint8_t tries, number[2];
    uint32_t since;  // us
} query_t;  // zeros: nothing is asked

typedef enum { QUERY_NOTHING, QUERY_ASK, QUERY_SILENT } query_step_t;  // to do: nothing, to send `question` encrypted, there was no answer

void query_begin(query_t *q);  // nothing, if one runs
query_step_t query_step(query_t *q, uint8_t question[QUERY_BYTES]);  // all the time
// An action frame that was encrypted right, without its header. Returns whether `answer` is to be sent
bool query_frame(query_t *q, const uint8_t *in, uint32_t bytes, uint8_t answer[QUERY_BYTES]);
