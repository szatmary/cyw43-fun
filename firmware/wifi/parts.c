// SPDX-License-Identifier: MIT
#include "parts.h"
#include <string.h>

const uint8_t snap[SNAP] = {0xaa, 0xaa, 3};
const uint8_t our_rates[RATES_BYTES] = {RATES,      8, 0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36,  // 1, 2, 5.5, 11, 6, 9, 12, 18
                                        MORE_RATES, 1, 48};                                     // 24 Mb/s
const uint8_t our_rsn[RSN_BYTES] = {RSN, 20, 1, 0, 0, 0x0f, 0xac, AES, 1, 0, 0, 0x0f, 0xac, AES, 1, 0, 0, 0x0f, 0xac, 2};
static const uint8_t aes[4] = {0, 0x0f, 0xac, AES}, psk[4] = {0, 0x0f, 0xac, 2};

bool rsn_fits(const uint8_t *p, uint32_t n) {
    if (n < 8 || memcmp(p + 2, aes, 3) || (p[5] != AES && p[5] != TKIP))
        return false;
    uint32_t at = 6;
    for (int k = 0; k < 2; k++) {
        if (at + 2 > n)
            return false;
        uint32_t count = p[at] | p[at + 1] << 8;
        bool ok = false;
        at += 2;
        if (count > 8 || at + 4 * count > n)
            return false;
        for (; count; count--, at += 4)
            ok |= !memcmp(p + at, k ? psk : aes, 4);
        if (!ok)
            return false;
    }
    return at + 2 > n || !(p[at] & 0x40);
}
