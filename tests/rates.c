// For tests/rates.py and tests/aggregates.py: a receiver with firmware/radio/wmac.c, which looks at the radio as often as firmware/wifi does
#include <string.h>
#include "cyw_chip.h"
#include "mac.h"

enum { LOOK_US = 10, NUMBER = 8, PROOF = 8 };

CYW_SHARED(uint8_t, content[1500]);
CYW_SHARED(uint32_t, content_bytes);
// Frames that wmac.c has given: as they are or opened, those of them with the content that was sent, and still encrypted
// ones of the right length. The last are for firmware/wifi/ccmp.c, which looks at their proof
CYW_SHARED(uint32_t, taken[3]);
// Those with a traffic class, for tests/aggregates.py: the number of the frame, 0x1000 = its content is what that test sends, each
// byte one more than the one before, from the first byte after the header on, 0x2000 = opened, then the class << 16 and the
// bytes of the content << 20
CYW_QUEUE(uint32_t, classed, 128);
enum { PLACES = 10 };  // one, and one for each frame of an aggregate
static wmac_frame_t places[PLACES], *unused[PLACES];
static uint32_t unused_count;

wmac_frame_t *mac_place(void) {
    return unused_count ? unused[--unused_count] : NULL;
}

void mac_unused(wmac_frame_t *m) {
    unused[unused_count++] = m;
}

void mac_take(wmac_frame_t *m) {
    const uint8_t *f = wmac_frame(m);
    uint32_t head = wmac_head(f);
    mac_unused(m);
    if ((f[0] & 0x0c) != 8)
        return;
    if (wmac_is_qos(f)) {
        uint32_t number = (f[22] | f[23] << 8) >> 4, bytes = m->bytes - head - (f[1] & 0x40 ? NUMBER + PROOF : 0), right = 0x1000;
        for (uint32_t i = 0; i < bytes; i++)
            if (f[head + (f[1] & 0x40 ? NUMBER : 0) + i] != (uint8_t)(f[head] + i))
                right = 0;
        uint32_t v = number | right | (m->opened ? 0x2000 : 0) | (f[24] & 15) << 16 | bytes << 20;
        cyw_push(classed, &v);
        return;
    }
    if (f[1] & 0x40 && !m->opened) {
        taken[2] += m->bytes == head + NUMBER + content_bytes + PROOF;
        return;
    }
    taken[0]++;
    taken[1] += !memcmp(f + head + (m->opened ? NUMBER : 0), content, content_bytes);
}

CYW_CALL(void, block, uint32_t class, uint32_t number) {
    uint32_t was = cyw_lock();
    mac_block(class, number);
    cyw_unlock(was);
}

CYW_CALL(void, begin) {
    for (uint32_t i = 0; i < PLACES; i++)
        mac_unused(&places[i]);
    cyw_timer(LOOK_US, mac_poll);
}

void cyw_loop(void) {}
