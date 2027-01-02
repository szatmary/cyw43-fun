#include "wpa.h"
#include <string.h>
#include "ccmp.h"
#include "tkip.h"
#include "wipe.h"
#include "wpa_crypto.h"

enum { GROUP_CIPHER = 7, TKIP = 2 };  // where rsn has the cipher of the frames to everybody
enum { ACK = 0x80, MIC = 0x100, SECURE = 0x200, ENCRYPTED = 0x1000, PAIR = 8, INSTALL = 0x40 };
enum { INFO = 5, COUNTER = 9, NONCE = 17, PROOF_AT = 81, LENGTH = 97, DATA = 99 };  // in a message about keys

static uint8_t seed[32], pmk[32], ptk[60], wanted[16], ap[6], me[6], rsn[22], offer[2 + 255], mine[32], theirs[32],
    counter[8];
static bool counted, made;  // made: ptk is from message 1 of this try, not old and not zeros
bool wpa_ready;

static bool same(const uint8_t *a, const uint8_t *b, uint32_t n) {
    uint8_t x = 0;
    while (n--)
        x |= *a++ ^ *b++;
    return !x;
}


void wpa_pmk(const uint8_t key[32]) {
    memcpy(pmk, key, 32);
}

void wpa_forget(void) {
    wipe(pmk, sizeof pmk), wipe(ptk, sizeof ptk), wipe(wanted, sizeof wanted);
    wpa_ready = made = false;
    ccmp_forget();
}

void wpa_seed(const uint8_t s[32]) {
    memcpy(seed, s, 32);
}

static void draw(void) {  // our random number, the same until the keys are there: message 1 may come twice
    static uint32_t count;
    uint8_t out[20];
    for (uint32_t i = 0; i < 32; i += 16) {
        count++;
        hmac(seed, 32, (const uint8_t *)&count, sizeof count, out);
        memcpy(mine + i, out, 16);
    }
}

void wpa_begin(const uint8_t a[6], const uint8_t m[6], const uint8_t r[22], const uint8_t *o) {
    memcpy(ap, a, 6), memcpy(me, m, 6), memcpy(rsn, r, sizeof rsn), memcpy(offer, o, 2 + o[1]);
    wpa_ready = counted = made = false;
    memset(ptk, 0, sizeof ptk);
    ccmp_forget();
    draw();
}

// KCK, KEK and the key for the frames, 16 bytes each. nonce: the random number of the access point
static void make_keys(const uint8_t nonce[32], uint8_t keys[60]) {
    static const char name[] = "Pairwise key expansion";
    uint8_t b[sizeof name + 76 + 1], *p = b + sizeof name, out[20];
    memcpy(b, name, sizeof name);  // with the zero at its end
    bool less = memcmp(ap, me, 6) < 0;
    memcpy(p, less ? ap : me, 6), memcpy(p + 6, less ? me : ap, 6);
    less = memcmp(nonce, mine, 32) < 0;
    memcpy(p + 12, less ? nonce : mine, 32), memcpy(p + 44, less ? mine : nonce, 32);
    for (int i = 0; i < 3; i++) {
        p[76] = i;
        hmac(pmk, 32, b, sizeof b, out);
        memcpy(keys + 20 * i, out, 20);
    }
}

// Anybody can send a message 1, and then ptk is from his number. So message 3 says itself whose number it is about, and its proof
// shows whether that is true. Only then ptk changes
static bool proved(const uint8_t *in, uint32_t bytes, bool third) {
    static uint8_t copy[512];
    uint8_t keys[sizeof ptk], proof[20];
    if (third && memcmp(in + NONCE, theirs, 32))
        make_keys(in + NONCE, keys);
    else
        memcpy(keys, ptk, sizeof keys);
    memcpy(copy, in, bytes), memset(copy + PROOF_AT, 0, 16);
    hmac(keys, 16, copy, bytes, proof);
    bool good = same(proof, in + PROOF_AT, 16);
    if (good) {
        memcpy(ptk, keys, sizeof ptk);
        if (third)
            memcpy(theirs, in + NONCE, 32);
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
    back_begin(&b, ptk + 16);
    memcpy(block, in, 8), memcpy(out, in + 8, n - 8);
    for (uint32_t step = 6 * parts; step; step--) {
        uint8_t *part = out + (step - 1) % parts * 8;
        block[7] ^= step;  // at most 186
        memcpy(block + 8, part, 8);
        back(&b, block);
        memcpy(part, block + 8, 8);
    }
    wipe(&b, sizeof b);
    return same(block, right, 8);
}

// d: the encrypted part of the message `in`, opened. first: it is the one that also has to repeat the offer
static bool take_group_key(const uint8_t *in, const uint8_t *d, uint32_t bytes, bool first) {
    static const uint8_t type[4] = {0, 0x0f, 0xac, 1};
    uint32_t key_bytes = rsn[GROUP_CIPHER] == TKIP ? TKIP_KEY : 16;
    const uint8_t *key = NULL;
    bool repeated = !first;
    for (uint32_t i = 0; i + 2 <= bytes && i + 2 + d[i + 1] <= bytes && d[i + 1]; i += 2 + d[i + 1])
        if (d[i] == offer[0])
            repeated |= d[i + 1] == offer[1] && !memcmp(d + i, offer, 2 + offer[1]);
        else if (d[i] == 0xdd && d[i + 1] == 6 + key_bytes && !memcmp(d + i + 2, type, 4))
            key = d + i + 6;
    if (!key || !repeated)
        return false;
    uint64_t last = 0;
    for (int k = 5; k >= 0; k--)
        last = last << 8 | in[65 + k];
    ccmp_key(CCMP_GROUP + (key[0] & 3), key + 2, key_bytes, last);
    return true;
}

static bool group_key(const uint8_t *in, uint32_t n, bool first) {
    uint8_t d[256];
    if (n > sizeof d || n < 24 || n % 8)
        return false;
    bool good = unwrap(in + DATA, n, d) && take_group_key(in, d, n - 8, first);
    wipe(d, sizeof d);
    return good;
}

// Message 3 once more, and without encryption: the access point did not get our answer, so it has no keys. After the first
// frame with the new key it has them
static bool answer_lost(uint32_t info) {
    const uint32_t third = MIC | PAIR | INSTALL;
    return (info & third) == third && !ccmp_heard() && same(wanted, ptk + 32, sizeof wanted);
}

int wpa_message(const uint8_t *in, uint32_t bytes, bool hidden, uint8_t *out, bool *new_keys) {
    *new_keys = false;
    if (bytes < DATA || in[1] != 3 || in[4] != 2)
        return 0;
    uint32_t info = in[INFO] << 8 | in[INFO + 1], n = in[LENGTH] << 8 | in[LENGTH + 1], all = 4 + (in[2] << 8 | in[3]);
    if ((info & 7) != 2 || !(info & ACK) || DATA + n > all || all > bytes || all > 512)
        return 0;
    if (wpa_ready && !hidden && !answer_lost(info))
        return 0;
    if (counted && memcmp(in + COUNTER, counter, 8) <= 0)  // an old one
        return 0;
    if (info & MIC) {
        if (!made || !proved(in, all, info & PAIR))  // without `made` anybody could prove that he has the password
            return 0;
        memcpy(counter, in + COUNTER, 8), counted = true;
    }
    uint32_t answer, more = 0;
    if (info & PAIR && !(info & MIC)) {  // 1 of 4
        memcpy(theirs, in + NONCE, 32);
        make_keys(theirs, ptk);
        made = true;
        answer = MIC | PAIR | 2, more = sizeof rsn;
    } else if (info & PAIR && info & INSTALL && info & ENCRYPTED) {  // 3 of 4
        if (!group_key(in, n, true))
            return 0;
        memcpy(wanted, ptk + 32, 16);
        answer = MIC | SECURE | PAIR | 2, *new_keys = true;
    } else if (!(info & PAIR) && info & MIC && info & ENCRYPTED) {  // a new key for the frames to everybody
        if (!group_key(in, n, false))
            return 0;
        answer = MIC | SECURE | 2;
    } else
        return 0;
    memset(out, 0, DATA);
    out[0] = 1, out[1] = 3, out[3] = DATA - 4 + more;
    out[4] = 2, out[INFO] = answer >> 8, out[INFO + 1] = answer;
    memcpy(out + COUNTER, in + COUNTER, 8);
    if (more) {
        memcpy(out + NONCE, mine, 32), memcpy(out + DATA, rsn, more);
        out[LENGTH + 1] = more;
    }
    uint8_t proof[20];
    hmac(ptk, 16, out, DATA + more, proof);
    memcpy(out + PROOF_AT, proof, 16);
    return DATA + more;
}

void wpa_install(void) {
    ccmp_key(CCMP_PAIR, wanted, sizeof wanted, 0);
    wpa_ready = true;
    draw();
}
