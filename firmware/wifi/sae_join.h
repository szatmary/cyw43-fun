// SPDX-License-Identifier: MIT
// The first half of joining a WPA3 network: the authentication frames of SAE. join.c uses it in place of the open authentication, and
// has the key of this join afterwards. One at a time
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef enum { SAE_JOIN_ON, SAE_JOIN_DONE, SAE_JOIN_FAILED } sae_join_t;

// password: 8 to 63 characters. by_hash: the access point knows hash-to-element. moves: our old access point waits, so one that does not answer
// the first message soon is given up. Another network: sae_work_forget() first
void sae_join_begin(const char *name, const char *password, bool by_hash, bool moves, const uint8_t ours[6], const uint8_t theirs[6]);
void sae_join_frame(const uint8_t *in, uint32_t bytes);  // an authentication frame of the access point, without its header
sae_join_t sae_join_step(void);  // all the time. DONE: sae.pmk is the key, until sae_work_end()
bool sae_join_busy(void);        // it calculates

// The user of it has this one. content: behind the header of an authentication frame. false = no place, it is asked again
bool sae_join_send(const uint8_t *content, uint32_t bytes);
