// For tests/rates.py: a receiver with firmware/radio/wmac.c, which looks at the radio as often as firmware/wifi does
#include <string.h>
#include "cyw_chip.h"
#include "mac.h"

enum { LOOK_US = 10, HEAD = 24, NUMBER = 8, PROOF = 8 };

CYW_SHARED(uint8_t, content[1500]);
CYW_SHARED(uint32_t, content_bytes);
// Frames that wmac.c has given: as they are or opened, those of them with the content that was sent, and still encrypted
// ones of the right length. The last are for firmware/wifi/ccmp.c, which looks at their proof
CYW_SHARED(uint32_t, taken[3]);
static wmac_frame_t place;

wmac_frame_t *mac_place(void) {
    return &place;
}

void mac_take(wmac_frame_t *m) {
    const uint8_t *f = m->data;
    if ((f[0] & 0x0c) != 8)
        return;
    if (f[1] & 0x40 && !m->opened) {
        taken[2] += m->bytes == HEAD + NUMBER + content_bytes + PROOF;
        return;
    }
    taken[0]++;
    taken[1] += !memcmp(f + HEAD + (m->opened ? NUMBER : 0), content, content_bytes);
}

void mac_done(void) {}

void mac_next(uint32_t us) {}  // the receiver is never off here

CYW_CALL(void, begin) {
    cyw_timer(LOOK_US, mac_poll);
}

void cyw_loop(void) {}
