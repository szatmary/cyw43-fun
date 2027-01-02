// SPDX-License-Identifier: MIT
// WPA2 with a password, the side of the access point: it asks, a station answers, and then both have the keys. wpa.h is the other side
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "parts.h"

typedef struct {  // for each station. Secret, wipe it in the end
    enum { KEYS_ASKED, KEYS_SENT, KEYS_THERE } state;  // message 1 waits for its answer, or message 3
    uint8_t nonce[32];   // ours
    uint8_t keys[60];    // WPA_KEYS
    uint8_t rsn[2 + 46], rsn_bytes;  // as the station has asked to join: its message 2 has to repeat it
    uint32_t counter;    // of our last message
} wpa_station_t;

void wpa_ap_begin(const uint8_t address[6], const uint8_t key[32]);  // ours, and the key of the network. Makes one for everybody too
void wpa_ap_end(void);
const uint8_t *wpa_ap_group_key(void);  // 16 bytes
// rsn: with its first two bytes. False = it is too long
bool wpa_ap_station(wpa_station_t *s, const uint8_t *rsn);
// The message that `state` waits for an answer to, from the version on, once more or the first time. out: room for 256 bytes.
// last: the number of the last frame to everybody. Returns its length
uint32_t wpa_ap_ask(wpa_station_t *s, uint8_t *out, uint64_t last);
// An answer of the station. True = it is the right one, and `state` is the next
bool wpa_ap_answer(wpa_station_t *s, const uint8_t address[6], const uint8_t *in, uint32_t bytes);
