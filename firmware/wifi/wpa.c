#include "wpa.h"
#include <string.h>
#include "ccmp.h"
#include "parts.h"
#include "protect.h"
#include "tkip.h"
#include "wipe.h"
#include "wpa_crypto.h"

// What we have with one access point. There are two sets, as in ccmp.h
static struct {
    wpa_join_t join;
    uint8_t pmk[32], ptk[WPA_KEYS], wanted[16], mine[32], theirs[32], counter[8];
    bool counted, made;  // made: ptk is from message 1 of this try, not old and not zeros
    bool ready;
} sets[CCMP_SETS], *set = sets;

void wpa_select(uint32_t which) {
    set = &sets[which];
    ccmp_select(which);
    protect_select(which);
}

void wpa_pmk(const uint8_t key[32]) {
    memcpy(set->pmk, key, 32);
}

bool wpa_ready(void) {
    return set->ready;
}

void wpa_forget(void) {
    wipe(set, sizeof *set);
    ccmp_forget();
    protect_forget();
}

void wpa_begin(const wpa_join_t *j) {
    set->join = *j;
    set->ready = set->counted = set->made = false;
    memset(set->ptk, 0, sizeof set->ptk);
    ccmp_forget();
    protect_forget();
    wpa_random(set->mine);  // the same until the keys are there: message 1 may come twice
}

// nonce: the random number of the access point
static void make_keys(const uint8_t nonce[32], uint8_t keys[WPA_KEYS]) {
    wpa_pair_keys(set->join.way, set->pmk, set->join.ap, set->join.me, nonce, set->mine, keys);
}

// Anybody can send a message 1, and then ptk is from his number. So message 3 says itself whose number it is about, and its proof
// shows whether that is true. Only then ptk changes
static bool proved(const uint8_t *in, uint32_t bytes, bool third) {
    uint8_t keys[sizeof set->ptk];
    if (third && memcmp(in + NONCE, set->theirs, 32))
        make_keys(in + NONCE, keys);
    else
        memcpy(keys, set->ptk, sizeof keys);
    bool good = wpa_proved(set->join.way, keys, in, bytes);
    if (good) {
        memcpy(set->ptk, keys, sizeof set->ptk);
        if (third)
            memcpy(set->theirs, in + NONCE, 32);
    }
    wipe(keys, sizeof keys);
    return good;
}

// The key wrap of AES (RFC 3394) with the second part of ptk, backwards. Gives n - 8 bytes, or false if somebody changed it
static bool unwrap(const uint8_t *in, uint32_t n, uint8_t *out) {
    static const uint8_t right[8] = {0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6};
    uint8_t block[16] __attribute__((aligned(4)));
    uint32_t parts = n / 8 - 1;
    back_t b;
    back_begin(&b, set->ptk + 16);
    memcpy(block, in, 8), memcpy(out, in + 8, n - 8);
    for (uint32_t step = 6 * parts; step; step--) {
        uint8_t *part = out + (step - 1) % parts * 8;
        block[7] ^= step;  // at most 186
        memcpy(block + 8, part, 8);
        back(&b, block);
        memcpy(part, block + 8, 8);
    }
    wipe(&b, sizeof b);
    return wpa_same(block, right, 8);
}

static uint64_t number_of(const uint8_t n[6]) {
    uint64_t last = 0;
    for (int k = 5; k >= 0; k--)
        last = last << 8 | n[k];
    return last;
}

// The same part as in the beacons, with its two bytes before it
static bool repeats(const uint8_t *part, const uint8_t *offer) {
    return part ? part[1] == offer[1] && !memcmp(part, offer, 2 + offer[1]) : !offer[1];
}

// d: the encrypted part of the message `in`, opened. first: it is the one that also has to repeat the offer
static bool take_group_keys(const uint8_t *in, const uint8_t *d, uint32_t bytes, bool first) {
    enum { KEY = 1, KEY_TO_PROTECT = 9, OWN = 0xdd };  // the last: the type of parts that have a type of their own inside
    static const uint8_t suite[3] = {0, 0x0f, 0xac};
    const wpa_join_t *j = &set->join;
    uint32_t key_bytes = j->offer[GROUP_CIPHER] == TKIP ? TKIP_KEY : 16;
    const uint8_t *key = NULL, *protects = NULL, *rsn = NULL, *more = NULL;
    for (uint32_t i = 0; i + 2 <= bytes && i + 2 + d[i + 1] <= bytes && d[i + 1]; i += 2 + d[i + 1])
        if (d[i] == RSN && !rsn)
            rsn = d + i;
        else if (d[i] == RSNX)
            more = d + i;
        else if (d[i] == OWN && d[i + 1] == 6 + key_bytes && !memcmp(d + i + 2, suite, 3) && d[i + 5] == KEY)
            key = d + i + 6;
        else if (d[i] == OWN && d[i + 1] == 12 + 16 && !memcmp(d + i + 2, suite, 3) && d[i + 5] == KEY_TO_PROTECT)
            protects = d + i + 6;
    if (!key || (first && (!repeats(rsn, j->offer) || (j->way == WPA3 && !repeats(more, j->offer_more)) || (j->protects && !protects))))
        return false;
    if (j->protects && protects && !protect_key(protects[0] | protects[1] << 8, protects + 8, number_of(protects + 2)))
        return false;
    ccmp_key(CCMP_GROUP + (key[0] & 3), key + 2, key_bytes, number_of(in + NUMBER));
    return true;
}

static bool group_key(const uint8_t *in, uint32_t n, bool first) {
    uint8_t d[256];
    if (n > sizeof d || n < 24 || n % 8)
        return false;
    bool good = unwrap(in + KEY_DATA, n, d) && take_group_keys(in, d, n - 8, first);
    wipe(d, sizeof d);
    return good;
}

// Message 3 once more, and without encryption: the access point did not get our answer, so it has no keys. After the first
// frame with the new key it has them
static bool answer_lost(uint32_t info) {
    const uint32_t third = MIC | PAIR | INSTALL;
    return (info & third) == third && !ccmp_heard() && wpa_same(set->wanted, set->ptk + 32, sizeof set->wanted);
}

// The access point of the vendor firmware says VERSION_CMAC when it has a new key for everybody, and the standard 0. Both mean the same
static bool version_fits(uint32_t info) {
    uint32_t version = info & KEY_VERSIONS;
    return version == KEY_VERSION(set->join.way) || (set->join.way == WPA3 && !(info & PAIR) && version == VERSION_CMAC);
}

int wpa_message(const uint8_t *in, uint32_t bytes, bool hidden, uint8_t *out, bool *new_keys) {
    *new_keys = false;
    if (bytes < KEY_DATA || in[1] != 3 || in[4] != 2)
        return 0;
    uint32_t info = in[INFO] << 8 | in[INFO + 1], n = in[LENGTH] << 8 | in[LENGTH + 1], all = 4 + (in[2] << 8 | in[3]);
    if (!version_fits(info) || !(info & ACK) || KEY_DATA + n > all || all > bytes || all > WPA_MESSAGE)
        return 0;
    if (set->ready && !hidden && !answer_lost(info))
        return 0;
    if (set->counted && memcmp(in + COUNTER, set->counter, 8) <= 0)  // an old one
        return 0;
    if (info & MIC) {
        if (!set->made || !proved(in, all, info & PAIR))  // without `made` anybody could prove that he has the password
            return 0;
        memcpy(set->counter, in + COUNTER, 8), set->counted = true;
    }
    uint32_t answer, more = 0;
    if (info & PAIR && !(info & MIC)) {  // 1 of 4
        memcpy(set->theirs, in + NONCE, 32);
        make_keys(set->theirs, set->ptk);
        set->made = true;
        answer = MIC | PAIR, more = set->join.ours_bytes;
    } else if (info & PAIR && info & INSTALL && info & ENCRYPTED) {  // 3 of 4
        if (!group_key(in, n, true))
            return 0;
        memcpy(set->wanted, set->ptk + 32, 16);
        answer = MIC | SECURE | PAIR, *new_keys = true;
    } else if (!(info & PAIR) && info & MIC && info & ENCRYPTED) {  // a new key for the frames to everybody
        if (!group_key(in, n, false))
            return 0;
        answer = MIC | SECURE;
    } else
        return 0;
    answer |= info & KEY_VERSIONS;
    memset(out, 0, KEY_DATA);
    out[0] = 1, out[1] = 3, out[3] = KEY_DATA - 4 + more;
    out[4] = 2, out[INFO] = answer >> 8, out[INFO + 1] = answer;
    memcpy(out + COUNTER, in + COUNTER, 8);
    if (more) {
        memcpy(out + NONCE, set->mine, 32), memcpy(out + KEY_DATA, set->join.ours, more);
        out[LENGTH + 1] = more;
    }
    wpa_sign(set->join.way, set->ptk, out, KEY_DATA + more);
    return KEY_DATA + more;
}

void wpa_install(void) {
    ccmp_key(CCMP_PAIR, set->wanted, sizeof set->wanted, 0);
    set->ready = true;
    wpa_random(set->mine);
}
