// SPDX-License-Identifier: MIT
// Makes the key of a network for the Pico, which gives it to the firmware. Nothing secret stays here afterwards.
#include <string.h>
#include "../sockets/loop.h"
#include "wpa_key.h"

CYW_SHARED(net_key_t, wpa);
static wpa_key_t work;
static bool runs;

static void wipe(void *p, uint32_t bytes) {
    memset(p, 0, bytes);
    __asm volatile("" ::: "memory");
}

CYW_CALL(void, key_make) {  // of what is in wpa
    wpa_key_start(&work, wpa.name, wpa.name_bytes, wpa.text, wpa.text_bytes);
    wipe(&wpa, sizeof wpa);
    runs = true;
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
    return false;
}
