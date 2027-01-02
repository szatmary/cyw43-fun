// SPDX-License-Identifier: MIT
#include <string.h>
#include "offer.h"

enum { RSN = 48 };                                 // the element for WPA2 and WPA3 (IEEE 802.11, 9.4.2.24)
static const uint8_t sae[4] = {0, 0x0f, 0xac, 8};  // WPA3 with a password

static uint32_t offer_of_rsn(const uint8_t *p, uint32_t n) {
    uint32_t at = 6, count = 0, offer = 0;  // after the version and the cipher for all
    for (int list = 0; list < 2; list++) {  // the ciphers for one device, then the ways to prove the password
        at += 4 * count;
        if (at + 2 > n)
            return OFFERS_OTHER;
        count = p[at] | p[at + 1] << 8;
        at += 2;
        if (count > (n - at) / 4)
            return OFFERS_OTHER;
    }
    for (; count; count--, at += 4)
        offer |= memcmp(p + at, sae, 4) ? OFFERS_OTHER : OFFERS_WPA3;
    return offer ? offer : OFFERS_OTHER;
}

uint32_t offer_of(const uint8_t *elements, uint32_t bytes) {
    for (uint32_t at = 0; at + 2 <= bytes && elements[at + 1] <= bytes - at - 2; at += 2 + elements[at + 1])
        if (elements[at] == RSN)
            return offer_of_rsn(elements + at + 2, elements[at + 1]);
    return OFFERS_OTHER;
}
