// SPDX-License-Identifier: MIT
#include "wpa_ap.h"
#include <string.h>
#include "ccmp.h"
#include "mac_ccm.h"
#include "wipe.h"
#include "wpa_parts.h"

enum { OWN = 0xdd };  // the part with the key for everybody inside of message 3, and what fills it up
static uint8_t me[6], pmk[32], group[32];

void wpa_ap_begin(const uint8_t address[6], const uint8_t key[32]) {
    memcpy(me, address, 6), memcpy(pmk, key, 32);
    wpa_random(group);
}

void wpa_ap_end(void) {
    wipe(pmk, sizeof pmk), wipe(group, sizeof group);
}

const uint8_t *wpa_ap_group_key(void) {
    return group;
}

bool wpa_ap_station(wpa_station_t *s, const uint8_t *rsn) {
    if (2u + rsn[1] > sizeof s->rsn)
        return false;
    uint32_t counter = s->counter;  // never the same for one key
    wipe(s, sizeof *s);
    s->counter = counter;
    memcpy(s->rsn, rsn, s->rsn_bytes = 2 + rsn[1]);
    wpa_random(s->nonce);
    return true;
}

// The key wrap of AES, RFC 3394. n bytes of p, a multiple of 8, become n + 8
static uint32_t wrap(const uint8_t key[16], uint8_t *p, uint32_t n) {
    uint8_t block[16] __attribute__((aligned(4)));
    mac_aes_t k;
    mac_aes_key(&k, key);
    memset(block, 0xa6, 8);
    memmove(p + 8, p, n);
    for (uint32_t step = 1; step <= 6 * n / 8; step++) {
        uint8_t *part = p + 8 + (step - 1) % (n / 8) * 8;
        memcpy(block + 8, part, 8);
        mac_aes(&k, block);
        block[7] ^= step;  // at most 186
        memcpy(part, block + 8, 8);
    }
    memcpy(p, block, 8);
    wipe(&k, sizeof k);
    return n + 8;
}

static uint32_t secret_part(const wpa_station_t *s, uint8_t *p) {  // what our beacon has, and the key for everybody
    static const uint8_t before[8] = {OWN, 6 + 16, 0, 0x0f, 0xac, 1, CCMP_GROUP_PLACE, 0};
    uint32_t n = 0;
    memcpy(p, our_rsn, n = RSN_BYTES);
    memcpy(p + n, before, sizeof before), n += sizeof before;
    memcpy(p + n, group, 16), n += 16;
    if (n % 8)
        p[n++] = OWN;
    while (n % 8)
        p[n++] = 0;
    return wrap(s->keys + 16, p, n);
}

uint32_t wpa_ap_ask(wpa_station_t *s, uint8_t *out, uint64_t last) {
    uint32_t more = 0, info = PAIR | ACK | 2;
    memset(out, 0, KEY_DATA);
    memcpy(out + NONCE, s->nonce, 32);
    if (s->state == KEYS_SENT) {
        info |= INSTALL | MIC | SECURE | ENCRYPTED;
        for (int i = 0; i < 6; i++)
            out[NUMBER + i] = last >> 8 * i;
        more = secret_part(s, out + KEY_DATA);
    }
    s->counter++;
    for (int i = 0; i < 4; i++)
        out[COUNTER + 4 + i] = s->counter >> (24 - 8 * i);
    out[0] = 2, out[1] = 3, out[3] = KEY_DATA - 4 + more;
    out[4] = 2, out[INFO] = info >> 8, out[INFO + 1] = info, out[INFO + 3] = 16;  // the last: bytes of the key for the frames
    out[LENGTH + 1] = more;
    if (info & MIC)
        wpa_sign(WPA2, s->keys, out, KEY_DATA + more);
    return KEY_DATA + more;
}

bool wpa_ap_answer(wpa_station_t *s, const uint8_t address[6], const uint8_t *in, uint32_t bytes) {
    if (bytes < KEY_DATA || in[1] != 3 || in[4] != 2)
        return false;
    uint32_t info = in[INFO] << 8 | in[INFO + 1], n = in[LENGTH] << 8 | in[LENGTH + 1], all = 4 + (in[2] << 8 | in[3]);
    uint32_t counter = in[COUNTER + 4] << 24 | in[COUNTER + 5] << 16 | in[COUNTER + 6] << 8 | in[COUNTER + 7];
    if (KEY_DATA + n > all || all > bytes || all > WPA_MESSAGE)
        return false;
    if ((info & (7 | PAIR | ACK | MIC)) != (2 | PAIR | MIC) || !counter || counter > s->counter)
        return false;
    if (s->state != KEYS_THERE && !(info & SECURE)) {  // 2 of 4. It may make another number for the same question asked again
        uint8_t keys[WPA_KEYS];
        wpa_pair_keys(WPA2, pmk, me, address, s->nonce, in + NONCE, keys);
        bool good = (s->state == KEYS_ASKED || memcmp(keys, s->keys, sizeof keys)) && wpa_proved(WPA2, keys, in, all) && n == s->rsn_bytes && !memcmp(in + KEY_DATA, s->rsn, n);
        if (good)
            memcpy(s->keys, keys, sizeof keys), s->state = KEYS_SENT;
        wipe(keys, sizeof keys);
        return good;
    }
    if (s->state != KEYS_SENT || !(info & SECURE) || !wpa_proved(WPA2, s->keys, in, all))  // 4 of 4
        return false;
    s->state = KEYS_THERE;
    return true;
}
