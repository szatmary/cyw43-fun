// Block Ack (IEEE 802.11 10.24): the access point asks if it may send several frames in one go, an aggregate. We agree, and the
// MAC answers each aggregate with the list of its frames that came, see ../radio/score.h. What was missing comes again later,
// behind frames with higher numbers. Here those wait until the ones before them are there, but not for long, so that who gets
// them sees them in the order of their numbers, as ccmp.h needs it.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "../radio/frame.h"

// So many frames the access point may be ahead of the first one that is missing. Each that waits holds a block of the pool, and
// of all traffic classes together not more than this wait
enum { BLOCK_WINDOW = 8 };
enum { BLOCK_WAIT_US = 100000 };  // for a missing frame, then those behind it go on without it

void block_forget(void);  // all agreements, and the frames that wait
// An action frame of the category Block Ack from the access point. p: from the category on. Returns the bytes of the answer
// that is to be sent back, from its category on, or 0. answer: BLOCK_ANSWER bytes
enum { BLOCK_CATEGORY = 3, BLOCK_ANSWER = 9 };
uint32_t block_action(const uint8_t *p, uint32_t bytes, uint8_t *answer);
// A data frame with a traffic class, and its number. Gives it on now or later. False = not kept
bool block_frame(wmac_frame_t *m, uint32_t class, uint32_t number);
void block_step(void);  // call it all the time

// The user of it has these
bool block_give(wmac_frame_t *m);  // the next frame in order. True = it keeps m
void block_free(wmac_frame_t *m);  // m is not needed any more
