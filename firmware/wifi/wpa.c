#include "wpa.h"
#include <string.h>
#include "ccmp.h"
#include "parts.h"
#include "tkip.h"
#include "wipe.h"
#include "wpa_crypto.h"
#include "wpa_parts.h"

// What we have with one access point. There are two sets, as in ccmp.h
static struct {
    uint8_t pmk[32], ptk[WPA_KEYS], wanted[16], ap[6], me[6], rsn[22], offer[2 + 255], mine[32], theirs[32], counter[8];
    bool counted, made;  // made: ptk is from message 1 of this try, not old and not zeros
    bool ready;
} sets[CCMP_SETS], *set = sets;

void wpa_select(uint32_t which) {
    set = &sets[which];
    ccmp_select(which);
}

void wpa_pmk(const uint8_t key[32]) {
    memcpy(set->pmk, key, 32);
}

void wpa_same_network(void) {
    memcpy(set->pmk, sets[set == sets].pmk, sizeof set->pmk);
}

bool wpa_ready(void) {
    return set->ready;
}

void wpa_forget(void) {
    wipe(set, sizeof *set);
    ccmp_forget();
}

void wpa_begin(const uint8_t a[6], const uint8_t m[6], const uint8_t r[22], const uint8_t *o) {
    memcpy(set->ap, a, 6), memcpy(set->me, m, 6), memcpy(set->rsn, r, sizeof set->rsn), memcpy(set->offer, o, 2 + o[1]);
    set->ready = set->counted = set->made = false;
    memset(set->ptk, 0, sizeof set->ptk);
    ccmp_forget();
    wpa_random(set->mine);  // the same until the keys are there: message 1 may come twice
}

// nonce: the random number of the access point
static void make_keys(const uint8_t nonce[32], uint8_t keys[WPA_KEYS]) {
    wpa_pair_keys(set->pmk, set->ap, set->me, nonce, set->mine, keys);
}

// Anybody can send a message 1, and then ptk is from his number. So message 3 says itself whose number it is about, and its proof
// shows whether that is true. Only then ptk changes
static bool proved(const uint8_t *in, uint32_t bytes, bool third) {
    uint8_t keys[sizeof set->ptk];
    if (third && memcmp(in + NONCE, set->theirs, 32))
        make_keys(in + NONCE, keys);
    else
        memcpy(keys, set->ptk, sizeof keys);
    bool good = wpa_proved(keys, in, bytes);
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

// d: the encrypted part of the message `in`, opened. first: it is the one that also has to repeat the offer
static bool take_group_key(const uint8_t *in, const uint8_t *d, uint32_t bytes, bool first) {
    static const uint8_t type[4] = {0, 0x0f, 0xac, 1};
    uint32_t key_bytes = set->rsn[GROUP_CIPHER] == TKIP ? TKIP_KEY : 16;
    const uint8_t *key = NULL;
    bool repeated = !first;
    for (uint32_t i = 0; i + 2 <= bytes && i + 2 + d[i + 1] <= bytes && d[i + 1]; i += 2 + d[i + 1])
        if (d[i] == set->offer[0])
            repeated |= d[i + 1] == set->offer[1] && !memcmp(d + i, set->offer, 2 + set->offer[1]);
        else if (d[i] == 0xdd && d[i + 1] == 6 + key_bytes && !memcmp(d + i + 2, type, 4))
            key = d + i + 6;
    if (!key || !repeated)
        return false;
    uint64_t last = 0;
    for (int k = 5; k >= 0; k--)
        last = last << 8 | in[NUMBER + k];
    ccmp_key(CCMP_GROUP + (key[0] & 3), key + 2, key_bytes, last);
    return true;
}

static bool group_key(const uint8_t *in, uint32_t n, bool first) {
    uint8_t d[256];
    if (n > sizeof d || n < 24 || n % 8)
        return false;
    bool good = unwrap(in + KEY_DATA, n, d) && take_group_key(in, d, n - 8, first);
    wipe(d, sizeof d);
    return good;
}

// Message 3 once more, and without encryption: the access point did not get our answer, so it has no keys. After the first
// frame with the new key it has them
static bool answer_lost(uint32_t info) {
    const uint32_t third = MIC | PAIR | INSTALL;
    return (info & third) == third && !ccmp_heard() && wpa_same(set->wanted, set->ptk + 32, sizeof set->wanted);
}

int wpa_message(const uint8_t *in, uint32_t bytes, bool hidden, uint8_t *out, bool *new_keys) {
    *new_keys = false;
    if (bytes < KEY_DATA || in[1] != 3 || in[4] != 2)
        return 0;
    uint32_t info = in[INFO] << 8 | in[INFO + 1], n = in[LENGTH] << 8 | in[LENGTH + 1], all = 4 + (in[2] << 8 | in[3]);
    if ((info & 7) != 2 || !(info & ACK) || KEY_DATA + n > all || all > bytes || all > WPA_MESSAGE)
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
        answer = MIC | PAIR | 2, more = sizeof set->rsn;
    } else if (info & PAIR && info & INSTALL && info & ENCRYPTED) {  // 3 of 4
        if (!group_key(in, n, true))
            return 0;
        memcpy(set->wanted, set->ptk + 32, 16);
        answer = MIC | SECURE | PAIR | 2, *new_keys = true;
    } else if (!(info & PAIR) && info & MIC && info & ENCRYPTED) {  // a new key for the frames to everybody
        if (!group_key(in, n, false))
            return 0;
        answer = MIC | SECURE | 2;
    } else
        return 0;
    memset(out, 0, KEY_DATA);
    out[0] = 1, out[1] = 3, out[3] = KEY_DATA - 4 + more;
    out[4] = 2, out[INFO] = answer >> 8, out[INFO + 1] = answer;
    memcpy(out + COUNTER, in + COUNTER, 8);
    if (more) {
        memcpy(out + NONCE, set->mine, 32), memcpy(out + KEY_DATA, set->rsn, more);
        out[LENGTH + 1] = more;
    }
    wpa_sign(set->ptk, out, KEY_DATA + more);
    return KEY_DATA + more;
}

void wpa_install(void) {
    ccmp_key(CCMP_PAIR, set->wanted, sizeof set->wanted, 0);
    set->ready = true;
    wpa_random(set->mine);
}
