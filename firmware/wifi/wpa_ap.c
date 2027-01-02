// SPDX-License-Identifier: MIT
#include "wpa_ap.h"
#include <string.h>
#include "ccmp.h"
#include "kept.h"
#include "mac_ccm.h"
#include "wipe.h"

enum { OWN = 0xdd };  // the part with the key for everybody inside of message 3, and what fills it up
enum { PROTECT_KEY = 4 };  // its number
enum { NOT_THIS_RSN = 40, NOT_THIS_WAY = 43, MUST_PROTECT = 31, KEY_NOT_KNOWN = 53 };
static uint8_t me[6], pmk[32], group[32];  // group: the key for data to everybody, then the one for management frames
static ap_security_t security;
uint64_t wpa_ap_protected;

#define SUITE(n) 0, 0x0f, 0xac, n
static const uint8_t both[] = {RSN, 30, 1, 0, SUITE(AES), 1, 0, SUITE(AES), 2, 0, SUITE(2), SUITE(8), RSN_CAN_PROTECT, 0, 0, 0, SUITE(6),
                               RSNX, 1, RSNX_BY_HASH};
static const uint8_t only_wpa3[] = {RSN, 26, 1, 0, SUITE(AES), 1, 0, SUITE(AES), 1, 0, SUITE(8), RSN_CAN_PROTECT | RSN_MUST_PROTECT, 0, 0, 0, SUITE(6),
                                    RSNX, 1, RSNX_BY_HASH};
_Static_assert(sizeof both == WPA_AP_PARTS, "the longest");

uint32_t wpa_ap_parts(uint8_t *to) {
    uint32_t n = security == AP_WPA2 ? RSN_BYTES : security == AP_WPA3 ? sizeof only_wpa3 : sizeof both;
    memcpy(to, security == AP_WPA2 ? our_rsn : security == AP_WPA3 ? only_wpa3 : both, n);
    return n;
}

void wpa_ap_begin(const uint8_t address[6], ap_security_t s, const uint8_t key[32]) {
    memcpy(me, address, 6), memcpy(pmk, key, 32);
    wpa_random(group);
    security = s, wpa_ap_protected = 0;
}

void wpa_ap_end(void) {
    wipe(pmk, sizeof pmk), wipe(group, sizeof group);
}

const uint8_t *wpa_ap_protect_key(void) {
    return group + 16;
}

const uint8_t *wpa_ap_group_key(void) {
    return group;
}

uint32_t wpa_ap_station(wpa_station_t *s, const uint8_t address[6], const uint8_t *rsn, const uint8_t *rsnx) {
    if (!rsn || 2u + rsn[1] > sizeof s->rsn || (rsnx && 2u + rsnx[1] > sizeof s->rsnx) || rsn[1] < 6 || rsn[2 + 5] != AES)
        return NOT_THIS_RSN;
    uint32_t offers = rsn_offers(rsn + 2, rsn[1]);
    bool wpa3 = offers & OFFERS_WPA3 && security != AP_WPA2, protects = offers & OFFERS_PROTECTION && security != AP_WPA2;
    const kept_t *known = kept_find(address);
    if (!wpa3 && (!(offers & OFFERS_WPA2) || security == AP_WPA3))
        return NOT_THIS_WAY;
    if (wpa3 && !protects)
        return MUST_PROTECT;
    if (wpa3 && (!known || rsn_names_other(rsn + 2, rsn[1], known->id)))
        return KEY_NOT_KNOWN;
    uint32_t counter = s->counter;  // never the same for one key
    wipe(s, sizeof *s);
    s->counter = counter;
    s->way = wpa3 ? WPA3 : WPA2, s->protects = protects;
    memcpy(s->pmk, wpa3 ? known->pmk : pmk, sizeof s->pmk);
    if (wpa3)
        memcpy(s->id, known->id, sizeof s->id);
    memcpy(s->rsn, rsn, 2 + rsn[1]);
    if (rsnx)
        memcpy(s->rsnx, rsnx, 2 + rsnx[1]);
    wpa_random(s->nonce);
    return 0;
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

static uint32_t secret_part(const wpa_station_t *s, uint8_t *p) {  // what our beacon has, and the keys for everybody
    static const uint8_t before[8] = {OWN, 6 + 16, 0, 0x0f, 0xac, 1, CCMP_GROUP_PLACE, 0};
    static const uint8_t before_protect[8] = {OWN, 4 + 2 + 6 + 16, 0, 0x0f, 0xac, 9, PROTECT_KEY, 0};
    uint32_t n = wpa_ap_parts(p);
    memcpy(p + n, before, sizeof before), n += sizeof before;
    memcpy(p + n, group, 16), n += 16;
    if (s->protects) {
        memcpy(p + n, before_protect, sizeof before_protect), n += sizeof before_protect;
        for (int i = 0; i < 6; i++)
            p[n++] = wpa_ap_protected >> 8 * i;
        memcpy(p + n, wpa_ap_protect_key(), 16), n += 16;
    }
    if (n % 8)
        p[n++] = OWN;
    while (n % 8)
        p[n++] = 0;
    return wrap(s->keys + 16, p, n);
}

uint32_t wpa_ap_ask(wpa_station_t *s, uint8_t *out, uint64_t last) {
    uint32_t more = 0, info = PAIR | ACK | KEY_VERSION(s->way);
    memset(out, 0, KEY_DATA);
    memcpy(out + NONCE, s->nonce, 32);
    if (s->state == KEYS_SENT) {
        info |= INSTALL | MIC | SECURE | ENCRYPTED;
        for (int i = 0; i < 6; i++)
            out[NUMBER + i] = last >> 8 * i;
        more = secret_part(s, out + KEY_DATA);
    } else if (s->way == WPA3) {  // the name of the key that we mean
        static const uint8_t before[6] = {OWN, 4 + 16, 0, 0x0f, 0xac, 4};
        memcpy(out + KEY_DATA, before, sizeof before), memcpy(out + KEY_DATA + sizeof before, s->id, sizeof s->id);
        more = sizeof before + sizeof s->id;
    }
    s->counter++;
    for (int i = 0; i < 4; i++)
        out[COUNTER + 4 + i] = s->counter >> (24 - 8 * i);
    out[0] = 2, out[1] = 3, out[3] = KEY_DATA - 4 + more;
    out[4] = 2, out[INFO] = info >> 8, out[INFO + 1] = info, out[INFO + 3] = 16;  // the last: bytes of the key for the frames
    out[LENGTH + 1] = more;
    if (info & MIC)
        wpa_sign(s->way, s->keys, out, KEY_DATA + more);
    return KEY_DATA + more;
}

static bool repeats(const uint8_t *data, const uint8_t *end, const uint8_t *asked) {  // the same part as in the request, or there is none in both
    const uint8_t *p = find_part(data, end, asked[1] ? asked[0] : RSNX);
    return asked[1] ? p && p[1] == asked[1] && !memcmp(p, asked, 2 + asked[1]) : !p;
}

bool wpa_ap_answer(wpa_station_t *s, const uint8_t address[6], const uint8_t *in, uint32_t bytes) {
    if (bytes < KEY_DATA || in[1] != 3 || in[4] != 2)
        return false;
    uint32_t info = in[INFO] << 8 | in[INFO + 1], n = in[LENGTH] << 8 | in[LENGTH + 1], all = 4 + (in[2] << 8 | in[3]);
    uint32_t counter = in[COUNTER + 4] << 24 | in[COUNTER + 5] << 16 | in[COUNTER + 6] << 8 | in[COUNTER + 7];
    if (KEY_DATA + n > all || all > bytes || all > WPA_MESSAGE)
        return false;
    if ((info & (KEY_VERSIONS | PAIR | ACK | MIC)) != (KEY_VERSION(s->way) | PAIR | MIC) || !counter || counter > s->counter)
        return false;
    if (s->state != KEYS_THERE && !(info & SECURE)) {  // 2 of 4. It may make another number for the same question asked again
        uint8_t keys[WPA_KEYS];
        wpa_pair_keys(s->way, s->pmk, me, address, s->nonce, in + NONCE, keys);
        bool good = (s->state == KEYS_ASKED || memcmp(keys, s->keys, sizeof keys)) && wpa_proved(s->way, keys, in, all) &&
                    repeats(in + KEY_DATA, in + KEY_DATA + n, s->rsn) && repeats(in + KEY_DATA, in + KEY_DATA + n, s->rsnx);
        if (good)
            memcpy(s->keys, keys, sizeof keys), s->state = KEYS_SENT;
        wipe(keys, sizeof keys);
        return good;
    }
    if (s->state != KEYS_SENT || !(info & SECURE) || !wpa_proved(s->way, s->keys, in, all))  // 4 of 4
        return false;
    s->state = KEYS_THERE;
    return true;
}
