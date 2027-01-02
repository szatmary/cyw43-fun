// SPDX-License-Identifier: MIT
#include "wpa_parts.h"
#include <string.h>
#include "cmac.h"
#include "kdf.h"
#include "wipe.h"
#include "wpa_crypto.h"

static uint8_t seed[32];

void wpa_seed(const uint8_t s[32]) {
    memcpy(seed, s, 32);
}

void wpa_random(uint8_t to[32]) {
    static uint32_t count;
    uint8_t out[20];
    for (uint32_t i = 0; i < 32; i += 16) {
        count++;
        hmac(seed, 32, (const uint8_t *)&count, sizeof count, out);
        memcpy(to + i, out, 16);
    }
    wipe(out, sizeof out);
}

void wpa_pair_keys(wpa_way_t way, const uint8_t pmk[32], const uint8_t ap[6], const uint8_t station[6],
                   const uint8_t ap_nonce[32], const uint8_t station_nonce[32], uint8_t keys[WPA_KEYS]) {
    static const char name[] = "Pairwise key expansion";
    uint8_t b[sizeof name + 76 + 1], *p = b + sizeof name, out[20];
    memcpy(b, name, sizeof name);  // with the zero at its end
    bool less = memcmp(ap, station, 6) < 0;
    memcpy(p, less ? ap : station, 6), memcpy(p + 6, less ? station : ap, 6);
    less = memcmp(ap_nonce, station_nonce, 32) < 0;
    memcpy(p + 12, less ? ap_nonce : station_nonce, 32), memcpy(p + 44, less ? station_nonce : ap_nonce, 32);
    if (way == WPA3) {
        kdf(pmk, name, p, 76, keys, 48);
        return;
    }
    for (int i = 0; i < 3; i++) {
        p[76] = i;
        hmac(pmk, 32, b, sizeof b, out);
        memcpy(keys + 20 * i, out, 20);
    }
    wipe(out, sizeof out);
}

bool wpa_same(const uint8_t *a, const uint8_t *b, uint32_t n) {
    uint8_t x = 0;
    while (n--)
        x |= *a++ ^ *b++;
    return !x;
}

void wpa_sign(wpa_way_t way, const uint8_t key[16], uint8_t *m, uint32_t bytes) {
    uint8_t proof[20];
    if (way == WPA3)
        cmac(key, NULL, 0, m, bytes, proof);
    else
        hmac(key, 16, m, bytes, proof);
    memcpy(m + PROOF_AT, proof, 16);
}

bool wpa_proved(wpa_way_t way, const uint8_t key[16], const uint8_t *m, uint32_t bytes) {
    static uint8_t copy[WPA_MESSAGE];
    memcpy(copy, m, bytes), memset(copy + PROOF_AT, 0, 16);
    wpa_sign(way, key, copy, bytes);
    return wpa_same(copy + PROOF_AT, m + PROOF_AT, 16);
}
