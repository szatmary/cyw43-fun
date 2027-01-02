// SPDX-License-Identifier: MIT
#include "parts.h"
#include <string.h>

const uint8_t snap[SNAP] = {0xaa, 0xaa, 3};
const uint8_t our_rates[RATES_BYTES] = {RATES,      8, 0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36,  // 1, 2, 5.5, 11, 6, 9, 12, 18
                                        MORE_RATES, 1, 48};                                     // 24 Mb/s
const uint8_t our_rsn[RSN_BYTES] = {RSN, 20, 1, 0, 0, 0x0f, 0xac, AES, 1, 0, 0, 0x0f, 0xac, AES, 1, 0, 0, 0x0f, 0xac, 2};
static const uint8_t suite[3] = {0, 0x0f, 0xac};

// A list of ciphers or of ways to join: bits for the numbers in it that are ours
static uint32_t list(const uint8_t **p, const uint8_t *end) {
    uint32_t count = end - *p < 2 ? 0 : (*p)[0] | (*p)[1] << 8, bits = 0;
    if (!count || count > 8 || end - *p < 2 + 4 * (int)count)
        return 0;
    *p += 2;
    for (; count; count--, *p += 4)
        if (!memcmp(*p, suite, 3) && (*p)[3] < 32)
            bits |= 1u << (*p)[3];
    return bits;
}

bool rsn_names_other(const uint8_t *p, uint32_t n, const uint8_t id[16]) {
    const uint8_t *end = p + n;
    p += 6;
    if (n < 8 || !list(&p, end) || !list(&p, end) || end - p < 4)
        return false;
    uint32_t names = p[2] | p[3] << 8;
    p += 4;
    for (uint32_t i = 0; i < names && end - p >= 16; i++, p += 16)
        if (!memcmp(p, id, 16))
            return false;
    return names;
}

const uint8_t *find_part(const uint8_t *p, const uint8_t *end, uint8_t number) {
    for (; p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1])
        if (p[0] == number)
            return p;
    return NULL;
}

uint32_t rsn_offers(const uint8_t *p, uint32_t n) {
    enum { PASSWORD = 2, SAE = 8, PROVED_BY_CMAC = 6 };
    const uint8_t *end = p + n;
    if (n < 8 || memcmp(p + 2, suite, 3) || (p[5] != AES && p[5] != TKIP))
        return 0;
    p += 6;
    if (!(list(&p, end) & 1 << AES))
        return 0;
    uint32_t ways = list(&p, end), protect = end - p < 2 ? 0 : p[0];
    if (protect & RSN_CAN_PROTECT && end - p >= 4) {  // then maybe keys it knows, and the cipher for that
        p += 4 + 16 * (p[2] | p[3] << 8);
        if (end - p >= 4 && (memcmp(p, suite, 3) || p[3] != PROVED_BY_CMAC))
            protect &= ~RSN_CAN_PROTECT;
    }
    if (protect & RSN_MUST_PROTECT && !(protect & RSN_CAN_PROTECT))
        return 0;
    return (ways & 1 << PASSWORD && !(protect & RSN_MUST_PROTECT) ? OFFERS_WPA2 : 0) | (ways & 1 << SAE ? OFFERS_WPA3 : 0) |
           (protect & RSN_CAN_PROTECT ? OFFERS_PROTECTION : 0);
}
