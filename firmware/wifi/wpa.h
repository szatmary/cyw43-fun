// WPA2 and WPA3 with a password, the side of the client: the four messages that make the keys, and a new key for
// the frames to everybody from time to time. The keys go to ccmp.h
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "wpa_parts.h"

enum { WPA_OURS = 25 };
void wpa_pmk(const uint8_t key[32]);     // of the network, made by wpa_key.c, or with WPA3 of this join, by sae.c. For the set in use
// Before every try to join. ours: what we ask for, the parts RSN and maybe RSNX as they are in the request to join. offer and offer_more: these
// parts of its beacons, the second has 0 bytes of content if there is none. Message 3 has to repeat them: a beacon can be forged, this message not.
// protects: management frames are protected, so message 3 must have a key for those to everybody
typedef struct {
    wpa_way_t way;
    bool protects;
    uint8_t ap[6], me[6];
    uint8_t ours[WPA_OURS], ours_bytes;
    uint8_t offer[2 + 255], offer_more[2 + 16];
} wpa_join_t;
void wpa_begin(const wpa_join_t *j);
bool wpa_ready(void);  // the keys are there

// A message about keys, from the version on. hidden: it came encrypted, and the answer has to go the same way. Puts the answer into out (room for 256 bytes) and
// returns its length, 0 = none. new_keys: call wpa_install() after the answer is sent
int wpa_message(const uint8_t *in, uint32_t bytes, bool hidden, uint8_t *out, bool *new_keys);
void wpa_install(void);
void wpa_forget(void);  // the key of the network and those of the frames, of this set
// All of the above is about one access point, and there are two sets of it (CCMP_SETS). Selects the one in use, also in ccmp.h
void wpa_select(uint32_t set);
