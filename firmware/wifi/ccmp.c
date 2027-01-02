#include "ccmp.h"
#include <stdbool.h>
#include <string.h>
#include "tkip.h"
#include "wipe.h"

enum { HEAD = 24 };    // of a frame without a traffic class, see wmac_head()
enum { FORGERIES = 2 };  // with TKIP, then its key is not used any more

#include "mac_ccm.h"
#include "../radio/mac.h"
typedef mac_aes_t cipher_t;

static void prepare(cipher_t *c, const uint8_t k[16]) {
    mac_aes_key(c, k);
}

static bool open(cipher_t *c, uint8_t *f, uint32_t n) {  // with a wrong proof the frame is as before, for another key
    uint8_t proof[CCMP_PROOF], *at = f + wmac_head(f) + CCMP_HEAD + n;
    memcpy(proof, at, sizeof proof);
    if (mac_ccm(c, f, n, false))
        return true;
    mac_ccm(c, f, n, true);
    memcpy(at, proof, sizeof proof);
    return false;
}

enum { BEFORE = CCMP_KEYS, PLACES };  // the key of CCMP_PAIR before this one, while the access point may still use it
// The sender counts all its frames with one number, but it may send those of one traffic class before those of another that it
// numbered earlier. So the numbers only rise within a class (IEEE 802.11 12.5.3.4.4). The last one is for frames without a class
enum { CLASSES = 8, NO_CLASS = CLASSES, ORDERS };

typedef struct {
    uint64_t last;        // number of the last frame
    uint64_t first, end;  // see fresh()
} order_t;

// The keys of one access point. There are two sets, so that those of the old one stay as they are while we try another one
static struct {
    struct {
        cipher_t cipher;
        uint8_t key[TKIP_KEY], bytes;
        uint8_t forged;  // frames with TKIP that somebody has changed
        order_t came[ORDERS];
        uint64_t last_managed;  // number of the last management frame: they may overtake data
        uint64_t sent;          // number of our last frame
        uint8_t number;         // of this key in the MAC
        bool on;
    } keys[PLACES];
    uint32_t used, seals;  // CCMP_PAIR or BEFORE: was tried last for a frame for us, and ccmp_seal() takes it
} sets[CCMP_SETS], *set = sets;
static uint8_t number;  // the last one, of both sets: a frame that the MAC opened for one must not pass for the other
uint32_t ccmp_wrong, ccmp_old, ccmp_new;

static void tell_mac(uint32_t i) {
    key(i == BEFORE ? KEY_BEFORE : KEY, set->keys[i].key, set->keys[i].number);
}

static void forget_before(void) {
    wipe(&set->keys[BEFORE], sizeof set->keys[BEFORE]);
    set->used = CCMP_PAIR;
    tell_mac(BEFORE);
}

void ccmp_forget(void) {
    wipe(set->keys, sizeof set->keys);
    tell_mac(CCMP_PAIR);
    forget_before();
}

void ccmp_select(uint32_t which) {
    set = &sets[which];
    tell_mac(CCMP_PAIR), tell_mac(BEFORE);
    key_to_send(set->seals == BEFORE ? KEY_BEFORE : KEY);
}

static bool is_key(uint32_t i, const uint8_t *k, uint32_t bytes) {
    return set->keys[i].on && set->keys[i].bytes == bytes && !memcmp(set->keys[i].key, k, bytes);
}

void ccmp_key(uint32_t i, const uint8_t *k, uint32_t bytes, uint64_t last) {
    if (bytes != 16 && (bytes != TKIP_KEY || i == CCMP_PAIR))
        return;
    if (is_key(i, k, bytes) || (i == CCMP_PAIR && is_key(BEFORE, k, bytes)))  // the same once more must not start the numbers again
        return;
    ccmp_new++;
    if (i == CCMP_PAIR && set->keys[i].on && !set->keys[BEFORE].on) {  // else the access point has not used the last one yet
        set->keys[BEFORE] = set->keys[i];
        set->used = BEFORE;
        tell_mac(BEFORE);
    }
    if (bytes == 16)
        prepare(&set->keys[i].cipher, k);
    memcpy(set->keys[i].key, k, bytes);
    set->keys[i].bytes = bytes, set->keys[i].forged = 0, set->keys[i].sent = 0, set->keys[i].on = true;
    set->keys[i].last_managed = 0;
    for (int k = 0; k < ORDERS; k++)
        set->keys[i].came[k] = (order_t){.last = last};
    if (i == CCMP_PAIR) {
        set->keys[i].number = number = number % 255 + 1;
        tell_mac(i);
    }
}

static uint64_t newest(uint32_t i) {  // number of the last frame of any class
    uint64_t n = 0;
    for (int k = 0; k < ORDERS; k++)
        n = set->keys[i].came[k].last > n ? set->keys[i].came[k].last : n;
    return n;
}

bool ccmp_heard(void) {
    return newest(CCMP_PAIR) || set->keys[BEFORE].on;
}

bool ccmp_before(void) {
    return set->used == BEFORE;
}

bool ccmp_answer(bool before) {
    if (before && !set->keys[BEFORE].on)
        return false;
    set->seals = before ? BEFORE : CCMP_PAIR;
    key_to_send(before ? KEY_BEFORE : KEY);
    return true;
}

static bool managed(const uint8_t *f) {
    return !(f[0] & 0x0c);
}

static uint32_t seal(uint32_t i, uint32_t place, uint8_t *f, uint32_t n) {
    uint8_t *h = f + HEAD;
    uint64_t sent = ++set->keys[i].sent;
    f[1] |= 0x40;
    h[0] = sent, h[1] = sent >> 8, h[2] = 0, h[3] = 0x20 | place << 6;
    for (int k = 0; k < 4; k++)
        h[4 + k] = sent >> (16 + 8 * k);
    memset(h + CCMP_HEAD + n, 0, CCMP_PROOF);
    if (managed(f))
        mac_ccm(&set->keys[i].cipher, f, n, true);
    return HEAD + CCMP_HEAD + n + CCMP_PROOF;
}

uint32_t ccmp_seal(uint8_t *f, uint32_t n) {
    return seal(set->seals, 0, f, n);
}

// Each number only once, and no way back, with one exception: an access point that changes its key while it sends may use the new
// one for some frames with the count of the key before, and start at 1 only then. The vendor firmware does so. Those numbers, `first`
// to `end`, are over then, and the ones below `first` have not been there with this key. RESTART: who holds back frames of the new key
// can make it look the same, and then bring them behind so many others at most
enum { RESTART = 16 };  // so many frames with the old count, and the first one after them has no higher number
static bool fresh(const order_t *o, uint64_t number) {
    if (number <= o->last)
        return !o->end && number < o->first && number <= RESTART && o->last - o->first < RESTART;
    return number < o->first || number > o->end;
}

static void has_come(uint32_t i, order_t *o, uint64_t number) {
    uint64_t before = set->keys[BEFORE].came[o - set->keys[i].came].last;
    if (i == CCMP_PAIR && !o->last && set->keys[BEFORE].on && number > before)
        o->first = before + 1;
    if (number < o->last)
        o->end = o->last;
    o->last = number;
}

// Of a frame, or -1: one of those that nobody uses (8 to 15), or a header that we do not take
static int class_of(const uint8_t *f) {
    if (!wmac_is_qos(f))
        return NO_CLASS;
    return f[1] & 0x80 || f[HEAD] & 8 ? -1 : f[HEAD] & 7;  // the first: 4 more bytes of header (HT control)
}

static int open_with(uint32_t i, uint8_t *f, uint32_t bytes, bool opened) {
    uint32_t head = wmac_head(f);
    uint8_t *h = f + head;
    bool tkip = set->keys[i].bytes == TKIP_KEY;
    int n = bytes - head - CCMP_HEAD - (tkip ? TKIP_PROOF : CCMP_PROOF), class = class_of(f);
    uint64_t number = (tkip ? h[2] | h[0] << 8 : h[0] | h[1] << 8) | (uint64_t)(h[4] | h[5] << 8 | h[6] << 16 | (uint32_t)h[7] << 24) << 16;
    if (!set->keys[i].on || n < 0 || class < 0 || (tkip && class != NO_CLASS))  // tkip.c knows no traffic classes
        return -1;
    order_t *o = &set->keys[i].came[class];
    if (!tkip && (h[2] || h[3] & 0x1f))  // always 0, and the proof does not cover them
        return -1;
    if (managed(f) ? tkip || number <= set->keys[i].last_managed : !fresh(o, number)) {
        ccmp_old++;
        return -1;
    }
    if (tkip) {
        tkip_t t = tkip_open(set->keys[i].key, f, n);
        // Nobody can make such a frame by chance, so somebody tries to find the key for it
        if (t == TKIP_FORGED && ++set->keys[i].forged == FORGERIES)
            set->keys[i].on = false;
        opened = t == TKIP_OK;
    }
    if (!opened && (tkip || !open(&set->keys[i].cipher, f, n))) {
        ccmp_wrong++;
        return -1;
    }
    if (managed(f))
        set->keys[i].last_managed = number;
    else
        has_come(i, o, number);
    return n;
}

static int open_ours(uint8_t *f, uint32_t bytes, uint32_t opened) {
    bool both = !opened && set->keys[BEFORE].on;  // the MAC has not opened it, so it is acknowledged already and will not come again
    uint32_t wrong = ccmp_wrong;
    set->used = opened && opened == set->keys[BEFORE].number ? BEFORE : CCMP_PAIR;
    if (f[wmac_head(f) + 3] >> 6)  // the key has no other place
        return -1;
    if (opened && opened != set->keys[set->used].number)  // it waited while the key was changed
        return -1;
    int n = open_with(set->used, f, bytes, opened);
    if (n < 0 && both) {
        set->used = BEFORE, ccmp_wrong = wrong;
        n = open_with(set->used, f, bytes, false);
    }
    if (n >= 0 && set->used == CCMP_PAIR && set->keys[BEFORE].on)
        forget_before();
    return n;
}

int ccmp_open(uint8_t *f, uint32_t bytes, uint32_t opened) {
    const uint8_t *h = f + wmac_head(f);
    if (bytes < wmac_head(f) + CCMP_HEAD || !(h[3] & 0x20))
        return -1;
    return f[4] & 1 ? open_with(CCMP_GROUP + (h[3] >> 6), f, bytes, opened) : open_ours(f, bytes, opened);
}

#if CYW_NET_AP
_Static_assert((int)RECEIVERS <= (int)PLACES, "a place for each of them");

void ccmp_station_key(uint32_t who, const uint8_t k[16]) {
    wipe(&set->keys[who], sizeof set->keys[who]);
    prepare(&set->keys[who].cipher, k);
    memcpy(set->keys[who].key, k, 16);
    set->keys[who].bytes = 16, set->keys[who].on = true;
    set->keys[who].number = number = number % 255 + 1;
    key(who, k, number);
}

uint32_t ccmp_seal_for(uint32_t who, uint8_t *f, uint32_t n) {
    return seal(who, who == EVERYBODY ? CCMP_GROUP_PLACE : 0, f, n);
}

int ccmp_open_from(uint32_t who, uint8_t *f, uint32_t bytes, uint32_t opened) {
    const uint8_t *h = f + HEAD;
    if (bytes < HEAD + CCMP_HEAD || !(h[3] & 0x20) || h[3] >> 6 || (opened && opened != set->keys[who].number))
        return -1;
    return open_with(who, f, bytes, opened);
}

uint64_t ccmp_sent(uint32_t who) {
    return set->keys[who].sent;
}
#endif
