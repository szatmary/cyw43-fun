// SPDX-License-Identifier: MIT
// Which of the frames that wait is sent next. As an access point that is not always the oldest: a station that sleeps gets its
// frames when it asks for one or wakes up, and as long as one of them sleeps, the frames to everybody go out right after a beacon.
// The frames are in the sample memory of the radio, so those that are kept take no room from anybody else. No registers in here.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "mac.h"

enum { AWAKE_MOST = 8 };  // so many for those that are awake, and as a station for all
#if CYW_NET_AP
enum { KEPT_EACH = 4, KEPT_MOST = 8 };  // for one that sleeps, and for all that do. For everybody KEPT_EACH too, not in KEPT_MOST
enum { PLACES = AWAKE_MOST + KEPT_MOST + KEPT_EACH };
#else
enum { PLACES = AWAKE_MOST };
#endif

typedef struct {
    uint32_t start[3];  // the PLCP header, the frame control and the duration, which change from try to try
    uint16_t key[8];
    uint16_t bytes;     // of the frame, without its checksum
    bool hidden, fast;
    uint8_t who;
    uint8_t tries;      // 0 = not begun
    uint32_t began;     // the work on it, us
    uint32_t order;
    volatile bool waits;
} waiting_t;
extern waiting_t queue[PLACES];

waiting_t *queue_new(uint32_t who);    // to fill. NULL = no place, or enough for one that sleeps
void queue_add(waiting_t *w);          // it is filled
waiting_t *queue_next(void);           // NULL = there is none that may go now
bool queue_may(const waiting_t *w);    // is the receiver of it awake?
bool queue_more(const waiting_t *w);   // after it comes another one for the same sleeper
void queue_done(waiting_t *w);         // sent or given up
bool queue_full(void);                 // no place for one that is awake
uint32_t queue_count(void);            // with those that are kept
void queue_clear(void);                // all, and everybody is awake

// All of these for an access point
void queue_forget(uint32_t who, const waiting_t *but);  // it is gone, or another one. but: on its way, it stays
void queue_sleeps(uint32_t who, bool sleeps);
void queue_asks(uint32_t who);         // for one frame, asleep
uint32_t queue_beacon(void);  // a bit for each station that has to fetch something, from bit 0 on, and that of EVERYBODY. What this beacon says counts
void queue_beacon_sent(void);          // now the frames to everybody go out that were there then
