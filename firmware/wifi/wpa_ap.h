// SPDX-License-Identifier: MIT
// WPA2 and WPA3 with a password, the side of the access point: it asks, a station answers, and then both have the keys. wpa.h is the other side
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "link.h"
#include "parts.h"
#include "wpa_parts.h"


typedef struct {  // for each station. Secret, wipe it in the end
    enum { KEYS_ASKED, KEYS_SENT, KEYS_THERE } state;  // message 1 waits for its answer, or message 3
    uint8_t nonce[32];   // ours
    uint8_t keys[60];    // WPA_KEYS
    uint8_t rsn[2 + 46], rsnx[2 + 16];  // as the station has asked to join: its message 2 has to repeat them. The second may be empty
    wpa_way_t way;
    bool protects;       // management frames
    uint8_t pmk[32], id[16];  // with WPA3: what SAE gave, and its name
    uint32_t counter;    // of our last message
} wpa_station_t;

// address: ours. key: of the network, for WPA2. Makes the keys for everybody, too
void wpa_ap_begin(const uint8_t address[6], ap_security_t security, const uint8_t key[32]);
void wpa_ap_end(void);
const uint8_t *wpa_ap_group_key(void);    // 16 bytes
const uint8_t *wpa_ap_protect_key(void);  // 16 bytes, for management frames to everybody, see protect.h
extern uint64_t wpa_ap_protected;         // the number of the last such frame
enum { WPA_AP_PARTS = 35 };               // at most
uint32_t wpa_ap_parts(uint8_t *to);       // what the beacon says about it: the parts RSN and RSNX. Returns their bytes
// What a station asks for, by its parts in the request to join, with their first two bytes, NULL = it has none. 0 = it may come in, as far as it
// is about this, else the status for the answer. address: its own. With WPA3 it needs a key in kept.h
uint32_t wpa_ap_station(wpa_station_t *s, const uint8_t address[6], const uint8_t *rsn, const uint8_t *rsnx);
// The message that `state` waits for an answer to, from the version on, once more or the first time. out: room for 256 bytes.
// last: the number of the last frame to everybody. Returns its length
uint32_t wpa_ap_ask(wpa_station_t *s, uint8_t *out, uint64_t last);
// An answer of the station. True = it is the right one, and `state` is the next
bool wpa_ap_answer(wpa_station_t *s, const uint8_t address[6], const uint8_t *in, uint32_t bytes);
