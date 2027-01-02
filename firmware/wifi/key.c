// SPDX-License-Identifier: MIT
// Makes the key of a network for the Pico, which gives it to the firmware. Nothing secret stays here afterwards.
#include "../sockets/loop.h"
#include "wipe.h"
#include "wpa_key.h"

CYW_SHARED(net_key_t, wpa);
static wpa_key_t work;
static bool runs;
static uint32_t made;

CYW_CALL(void, key_make) {  // of what is in wpa
    runs = wpa.name_bytes <= sizeof wpa.name && wpa.text_bytes < sizeof wpa.text;
    if (runs)
        wpa_key_start(&work, wpa.name, wpa.name_bytes, wpa.text, wpa.text_bytes);
    wipe(&wpa, sizeof wpa);
}

CYW_CALL(void, key_wipe) {
    wipe(&wpa, sizeof wpa);
}

bool key_round(void) {
    if (!runs)
        return false;
    runs = !wpa_key_step(&work);
    if (runs)
        return true;
    for (uint32_t i = 0; i < sizeof wpa.text; i++)
        wpa.text[i] = "0123456789abcdef"[work.key[i / 8] >> (28 - i % 8 * 4) & 15];
    wipe(&work, sizeof work);
    publish();
    wpa.text_bytes = sizeof wpa.text;
    made++;
    return false;
}

uint32_t key_made(void) {
    return made;
}
