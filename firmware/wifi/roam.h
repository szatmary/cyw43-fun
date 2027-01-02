// SPDX-License-Identifier: MIT
// Which access point of our network to join, and when to look for a better one while joined. Only the decisions: join.c
// listens, sends and moves. All times are in us, and strengths in dBm.
//
// While joined a search begins only when the link is weak: our access point is heard faintly, frames of ours get lost, or
// its beacons stay away. A good link is never searched, so it costs nothing then.
#pragma once
#include <stdbool.h>
#include <stdint.h>

void roam_forget(void);  // nothing is known: another network, or the first search
void roam_search(void);  // a search of all channels begins, while not joined

// A beacon of an access point with our name that we could join, in a search. True = it is the best one of this search so far
bool roam_heard(const uint8_t address[6], uint32_t channel, int dbm, uint32_t now);
bool roam_found(void);   // at the end of a search while not joined: join the best one

void roam_joined(const uint8_t address[6], uint32_t now);   // we have its keys: joined first, moved, or back at the old one
void roam_refused(const uint8_t address[6], uint32_t now);  // it did not answer, or did not prove that it has the password

// While joined
void roam_beacon(int dbm, uint32_t now);         // of our access point
void roam_lost(uint32_t frames, uint32_t now);   // so many of ours that nobody acknowledged, since the last call
void roam_silent(uint32_t now);                  // it did not even acknowledge that we sleep: there is nothing to lose by leaving
typedef enum { ROAM_STAY, ROAM_LISTEN, ROAM_MOVE } roam_wish_t;
// What to do now. ROAM_LISTEN: look at *channel, with roam_heard() for what is there, and ask again.
// ROAM_MOVE: to the best one of the search
roam_wish_t roam_wish(uint32_t now, uint32_t *channel);
bool roam_searches(void);  // between the first ROAM_LISTEN of a search and its end
