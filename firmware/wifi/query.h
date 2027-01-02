// SPDX-License-Identifier: MIT
// SA Query, for protected management frames: a goodbye without protection may be forged, or the access point has really lost our keys.
// So we ask it, encrypted, and only without an answer it is true
#pragma once
#include <stdbool.h>
#include <stdint.h>

void query_forget(void);
void query_begin(void);    // nothing, if one runs
bool query_step(void);     // all the time. false = there was no answer
// An action frame that was encrypted right, without its header. to: the answer to it, 4 bytes. Returns whether there is one
bool query_frame(const uint8_t *in, uint32_t bytes, uint8_t to[4]);

// The user of it has this one: sends an action frame to the access point, encrypted
bool query_send(const uint8_t content[4]);
