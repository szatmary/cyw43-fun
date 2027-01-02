// SPDX-License-Identifier: MIT
// When the receiver has to be on while the access point knows that we sleep: for each beacon, for the broadcasts after it, and
// when the beacon says that something waits for us. Only the decisions, wmac.c does the work. All times are in us
#pragma once
#include <stdbool.h>
#include <stdint.h>

// number: ours at the access point, it gave it when we joined. interval: of its beacons, as they said then, in 1024 us. Beacons that
// say something else are not believed, as anybody can send them. With less than 50 or more than 1000 we never sleep
void doze_begin(uint32_t number, uint32_t interval);
void doze_end(void);               // awake, and it stays so

// At the end of each good beacon of our access point. f: from the frame control on. began: its first bit after the preamble was
// on air. Asleep or not: the times are learned while awake
void doze_beacon(const uint8_t *f, uint32_t bytes, uint32_t began);
void doze_group(bool more);           // a frame to everybody, if its proof is good, and if it says that more follow. If the last
                                      // one is missed, the receiver stays on until the next beacon
void doze_acknowledged(bool sleeps, uint32_t now);  // the access point has a frame of ours that says so
bool doze_asleep(void);
bool doze_listens(uint32_t now);  // must the receiver be on? Always if not asleep
uint32_t doze_off(uint32_t now);  // after doze_listens() said no: for so long it will, unless a frame is sent or doze_end() comes
bool doze_can(uint32_t now);     // awake for at least one interval, and the time of the beacons is known
// Tell the access point that we are awake: something waits for us, or no beacon says if so, or it is long ago that we were
bool doze_called(uint32_t now);
