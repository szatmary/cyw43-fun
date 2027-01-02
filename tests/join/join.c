// Joining a network, firmware/wifi/join.c with its keys and its encryption, against an access point made by hand and against
// random frames. AES and HMAC are simple ones that anybody could break: here it counts what is checked, and when. Each
// frame has memory of just its size, so the sanitizer sees what reads behind it.
#include <stdlib.h>
#include <string.h>
#include "block.h"
#include "ccmp.h"
#include "join.h"
#include "mac.h"
#include "mac_ccm.h"
#include "radio.h"
#include "wpa.h"
#include "wpa_crypto.h"
#include "cmac.h"
#include "kdf.h"
#include "sae_work.h"
#include "../../firmware/base/side.h"
#include <setjmp.h>
#include "wpa_parts.h"

#define MUST(x) ((x) ? (void)0 : (printf("FAIL line %d: %s\n", __LINE__, #x), exit(1)))

enum { HEAD = 24, KEYS = 99, MESSAGE = 32 };  // the last: where a message about keys begins in a frame without encryption
static const uint8_t me[6] = {2, 0, 0, 0, 0, 1}, ap[6] = {2, 0, 0, 0, 0, 2}, all[6] = {255, 255, 255, 255, 255, 255};
static const uint8_t rsn[22] = {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2};
static const uint8_t llc[8] = {0xaa, 0xaa, 3, 0, 0, 0, 8, 0}, llc_keys[8] = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e};

static const uint8_t rsn_3[22] = {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0}, rsnx[3] = {0xf4, 1, 0x20};
static bool wpa3;  // the network has it, in random_frames()
#define KEY_6 "0600000000000000000000000000000000000000000000000000000000000000"
#define KEY_5 "0500000000000000000000000000000000000000000000000000000000000000"

uint32_t now_us = 1;
static uint8_t sent[WMAC_MOST], ptk[60], counter[8];
static uint32_t sent_bytes, sent_with, packets, links, random_state = 1;
static uint8_t mac_keys[MAC_KEYS][16];
static uint32_t mac_numbers[MAC_KEYS], seals;  // seals: with which of them our frames go out
static uint8_t frame_key[16];  // of the access point, for the frames to us
static uint32_t protected_number;  // of management frames to everybody
static uint64_t number, group_number;  // of the last frame that the access point has encrypted for us, and for everybody
static uint64_t old_number;            // the same with the key before, and
static uint32_t late;                  // for so many more frames it goes on with that, see fresh() in ccmp.c
static bool goes_back;                 // the last frame had such a number, which is higher than those of the next
static uint32_t last_id[2];   // of the packets of the living access point, for us and for everybody
static uint32_t held;         // frames that join_frame() has kept
static uint32_t block_class, block_start, block_from[8];  // what the MAC was told of Block Ack, and what it tells
static uint8_t order[64];     // first bytes of the content of the last packets, see in_order()
static uint32_t order_count;

static uint32_t dice(uint32_t n) {
    random_state ^= random_state << 13;
    random_state ^= random_state >> 17;
    random_state ^= random_state << 5;
    return random_state % n;
}

// ---- What join.c, wpa.c and ccmp.c need ------------------------------------------------------------

void mac_aes_key(mac_aes_t *k, const uint8_t key[16]) {
    memcpy(k->schedule, key, 16);
}

void mac_aes(const mac_aes_t *k, uint8_t *block) {
    for (uint32_t i = 0; i < 32; i++)
        block[i & 15] = (block[i & 15] ^ ((const uint8_t *)k->schedule)[i & 15]) * 5 + block[(i + 15) & 15] + i;
}

void hmac(const uint8_t *key, uint32_t n, const uint8_t *p, uint32_t bytes, uint8_t out[20]) {
    uint32_t x = 2166136261u;
    for (uint32_t i = 0; i < n + bytes + 20; i++) {
        x = (x ^ (i < n ? key[i] : i < n + bytes ? p[i - n] : 0)) * 16777619u;
        if (i >= n + bytes)
            out[i - n - bytes] = x >> 24;
    }
}

void back_begin(back_t *b, const uint8_t key[16]) {
    memcpy(b->key, key, 16);
}

void back(back_t *b, uint8_t block[16]) {  // the same forwards
    for (uint32_t i = 0; i < 16; i++)
        block[i] ^= b->key[i];
}

void key(uint32_t which, const uint8_t k[16], uint32_t n) {
    memcpy(mac_keys[which], k, 16), mac_numbers[which] = n;
}

void key_to_send(uint32_t which) {
    seals = which;
}

void radio_tune(uint32_t channel) {
    MUST(channel >= 1 && channel <= 13);
}

void radio_slot(bool is_short) {
    (void)is_short;
}

void radio_join(const uint8_t address[6], uint32_t rates) {
    (void)address, (void)rates;
}

// ---- SAE without a curve: every point is good. A calculation jumps back at its end

static void (*calculation)(void);
static jmp_buf back_to_main;

void side_begin(side_work_t *s, uint32_t *memory, uint32_t bytes, void (*work)(void)) {
    (void)s, (void)memory, (void)bytes;
    calculation = work;
}

void side_go(side_work_t *s) {
    (void)s;
    if (!setjmp(back_to_main))
        calculation();
}

void side_wait(void) {
    longjmp(back_to_main, 1);
}

void side_end(side_work_t *s) {
    (void)s;
}

void sae_hash(const char *n, const char *password, uint8_t point[SAE_POINT]) {
    memset(point, strlen(n) + strlen(password), SAE_POINT);
}

bool sae_hash_for(const uint8_t point[SAE_POINT], const uint8_t a[6], const uint8_t b[6], uint8_t element[SAE_POINT]) {
    memcpy(element, point, SAE_POINT);
    element[0] ^= a[5] ^ b[5];
    return true;
}

bool sae_hunt(const char *password, const uint8_t a[6], const uint8_t b[6], uint8_t element[SAE_POINT]) {
    memset(element, strlen(password) + a[5] + b[5], SAE_POINT);
    return true;
}

bool sae_multiply(const uint8_t number[SAE_NUMBER], const uint8_t point[SAE_POINT], uint8_t to[SAE_POINT]) {
    for (int i = 0; i < SAE_POINT; i++)
        to[i] = point[i] ^ number[i % SAE_NUMBER];
    return true;
}

bool sae_add(const uint8_t a[SAE_POINT], const uint8_t b[SAE_POINT], uint8_t to[SAE_POINT]) {
    for (int i = 0; i < SAE_POINT; i++)
        to[i] = a[i] + b[i];
    return true;
}

void sae_negative(uint8_t point[SAE_POINT]) {
    point[SAE_POINT - 1] ^= 1;
}

bool sae_on_curve(const uint8_t point[SAE_POINT]) {
    return point[0] != 255;
}

bool sae_number_good(const uint8_t number[SAE_NUMBER]) {
    return number[0] != 255;
}

void sae_number_add(const uint8_t a[SAE_NUMBER], const uint8_t b[SAE_NUMBER], uint8_t to[SAE_NUMBER]) {
    for (int i = 0; i < SAE_NUMBER; i++)
        to[i] = a[i] + b[i];
}

// KRACK: whatever happens, no number is used twice with the same key, and none without a key
static void check_number(const uint8_t *f) {
    static struct {
        uint8_t key[16];
        uint64_t last;
    } used[64];
    static uint32_t count;
    const uint8_t *h = f + HEAD;
    uint64_t n = h[0] | h[1] << 8 | (uint64_t)(h[4] | h[5] << 8 | h[6] << 16 | (uint32_t)h[7] << 24) << 16;
    uint32_t i = 0;
    while (i < 64 && memcmp(used[i].key, mac_keys[seals], 16))
        i++;
    if (i == 64) {
        i = count++ % 64;
        memcpy(used[i].key, mac_keys[seals], 16), used[i].last = 0;
    }
    MUST(mac_numbers[seals] && n > used[i].last);
    used[i].last = n;
}

void radio_doze(uint32_t number, uint32_t interval) {
    (void)number, (void)interval;
}

void radio_doze_group(bool more) {
    (void)more;
}

doze_wish_t radio_doze_wish(void) {
    return DOZE_NOTHING;
}

void radio_free(wmac_frame_t *m) {
    MUST(held--);
    free(m);
}

void radio_block(uint32_t class, uint32_t from) {
    block_class = class, block_start = block_from[class] = from;
}

uint32_t radio_block_from(uint32_t class) {
    return block_from[class];
}

static void fly(const uint8_t *f, uint32_t bytes);

static bool full;  // the queue of the radio

bool radio_send(uint8_t *f, uint32_t bytes, bool fast) {
    (void)fast;
    if (full)
        return false;
    MUST(bytes >= HEAD && bytes <= sizeof sent);
    memcpy(sent, f, sent_bytes = bytes), sent_with = seals;
    if (f[1] & 0x40)
        check_number(f);
    fly(f, bytes);
    return true;
}

void join_link(bool up) {
    links += up;
}

bool join_packet(wmac_frame_t *m, uint8_t *content, uint32_t bytes) {
    uint8_t *f = wmac_frame(m);
    MUST(content == f + wmac_head(f) + CCMP_HEAD && content + bytes + CCMP_PROOF <= f + m->bytes);
    packets++;
    order[order_count++ % sizeof order] = content[8];
    if (last_id[0]) {
        uint32_t id, *last = &last_id[f[4] & 1];
        memcpy(&id, content + 8, 4);
        MUST(id > *last);  // each packet only once
        *last = id;
    }
    return false;
}

// ---- The access point -----------------------------------------------------------------------------

// The MAC opens longer frames for us. One that does not open is not acknowledged, and comes again: then the MAC tries the key
// from before, if there is one. Here that is one step
static uint32_t mac_from = 68;  // bytes, shorter ones ccmp.c opens
static bool mac_opens(wmac_frame_t *m) {
    uint8_t *f = m->data;
    if (!(f[1] & 0x40) || memcmp(f + 4, me, 6) || !mac_numbers[KEY] || m->bytes < mac_from)
        return true;
    for (int i = KEY; i < MAC_KEYS; i++) {
        mac_aes_t k;
        uint8_t copy[WMAC_MOST];
        memcpy(copy, f, m->bytes);
        mac_aes_key(&k, mac_keys[i]);
        if (mac_numbers[i] && mac_ccm(&k, f, m->bytes - wmac_head(f) - CCMP_HEAD - CCMP_PROOF, false)) {
            m->opened = mac_numbers[i];
            return true;
        }
        memcpy(f, copy, m->bytes);
    }
    return false;
}

static void give(const uint8_t *f, uint32_t bytes) {
    wmac_frame_t *m = malloc(offsetof(wmac_frame_t, data) + bytes);
    m->bytes = bytes, m->dbm = -50, m->opened = 0, m->from = 0;
    memcpy(m->data, f, bytes);
    if (mac_opens(m) && join_frame(m))
        held++;
    else
        free(m);
}

static void head(uint8_t *f, uint8_t type, const uint8_t to[6]) {
    memset(f, 0, HEAD);
    f[0] = type, f[1] = (type & 0x7f) == 8 ? 2 : 0;
    memcpy(f + 4, to, 6), memcpy(f + 10, ap, 6), memcpy(f + 16, ap, 6);
}

static bool ap_ht;  // the access point has 802.11n and traffic classes

static uint32_t make_beacon(uint8_t *f, uint32_t clock) {
    head(f, 0x80, all);
    memset(f + HEAD, 0, 12);
    memcpy(f + HEAD, &clock, 4);
    memcpy(f + HEAD + 12, "\0\3net\3\1\6", 8);
    if (wpa3) {
        memcpy(f + HEAD + 20, rsn_3, 22), memcpy(f + HEAD + 42, rsnx, 3);
        return HEAD + 45;
    }
    memcpy(f + HEAD + 20, rsn, 22);
    if (!ap_ht)
        return HEAD + 42;
    memset(f + HEAD + 42, 0, 28 + 26);
    memcpy(f + HEAD + 42, "\x2d\x1a", 2);
    memcpy(f + HEAD + 70, "\xdd\x18\0\x50\xf2\2\1\1", 8);
    return HEAD + 96;
}

// A frame with content, encrypted with frame_key, or the one of message_3() if it is for everybody
static uint32_t make_data(uint8_t *f, const uint8_t *kind, const void *data, uint32_t bytes) {
    mac_aes_t k;
    uint32_t head = wmac_head(f);
    uint8_t *h = f + head, group[16];
    memset(group, 9, 16);
    bool goes_on = late && !(f[4] & 1);
    late -= goes_on, goes_back = goes_on;
    uint64_t n = f[4] & 1 ? ++group_number : goes_on ? ++old_number : ++number;
    memcpy(h, (uint8_t[8]){n, n >> 8, 0, f[4] & 1 ? 0x60 : 0x20, n >> 16, n >> 24}, 8);
    f[1] |= 0x40;
    memcpy(h + 8, kind, 8), memcpy(h + 16, data, bytes);
    mac_aes_key(&k, f[4] & 1 ? group : frame_key);
    mac_ccm(&k, f, 8 + bytes, true);
    return head + 8 + 8 + bytes + 8;
}

static void wrap(uint8_t *p, uint32_t n) {  // n bytes at p + 8
    memset(p, 0xa6, 8);
    for (uint32_t step = 1; step <= 6 * (n / 8); step++) {
        uint8_t *part = p + 8 + (step - 1) % (n / 8) * 8;
        for (uint32_t i = 0; i < 8; i++)
            p[i] ^= ptk[16 + i], part[i] ^= ptk[24 + i];
        p[7] ^= step;
    }
}

static uint32_t make_message(uint8_t *m, uint32_t info, const uint8_t *data, uint32_t n) {
    uint32_t wrapped = n ? n + 8 : 0;
    memset(m, 0, KEYS);
    memcpy(m, (uint8_t[7]){2, 3, (95 + wrapped) >> 8, 95 + wrapped, 2, info >> 8, info | (wpa3 ? 0 : 2)}, 7);
    for (int i = 7; i >= 0 && !++counter[i]; i--)
        ;
    memcpy(m + 9, counter, 8);
    memset(m + 17, 77, 32);  // its random number
    memcpy(m + 65, &group_number, 6);
    m[97] = wrapped >> 8, m[98] = wrapped;
    if (n) {
        memcpy(m + KEYS + 8, data, n);
        wrap(m + KEYS, n);
    }
    if (info & MIC) {
        uint8_t proof[20];
        if (wpa3)
            cmac(ptk, NULL, 0, m, KEYS + wrapped, proof);
        else
            hmac(ptk, 16, m, KEYS + wrapped, proof);
        memcpy(m + 81, proof, 16);
    }
    return KEYS + wrapped;
}

static uint8_t pmk_3[32];  // of the last SAE

static void derive(const uint8_t *theirs) {  // as make_keys() in wpa.c
    uint8_t b[100] = "Pairwise key expansion", pmk[32] = {5}, mine[32];
    memset(mine, 77, 32);
    bool less = memcmp(mine, theirs, 32) < 0;
    memcpy(b + 23, me, 6), memcpy(b + 29, ap, 6);
    memcpy(b + 35, less ? mine : theirs, 32), memcpy(b + 67, less ? theirs : mine, 32);
    if (wpa3) {
        kdf(pmk_3, "Pairwise key expansion", b + 23, 76, ptk, 48);
        return;
    }
    for (int i = 0; i < 3; i++) {
        b[99] = i;
        hmac(pmk, 32, b, 100, ptk + 20 * i);
    }
}

static uint32_t message_3(uint8_t *m) {
    uint8_t d[96] = {0};
    if (wpa3) {
        memcpy(d, rsn_3, 22), memcpy(d + 22, rsnx, 3);
        memcpy(d + 25, "\xdd\x16\0\x0f\xac\1\1\0", 8), memset(d + 33, 9, 16);
        memcpy(d + 49, "\xdd\x1c\0\x0f\xac\x09\4\0\0\0\0\0\0\0", 14), memset(d + 63, 8, 16);
        d[79] = 0xdd;
        return make_message(m, ACK | MIC | SECURE | ENCRYPTED | PAIR | INSTALL, d, 88);
    }
    memcpy(d, rsn, 22);
    memcpy(d + 22, "\xdd\x16\0\x0f\xac\1\1\0", 8);
    memset(d + 30, 9, 16);
    d[46] = 0xdd;
    return make_message(m, ACK | MIC | SECURE | ENCRYPTED | PAIR | INSTALL, d, 48);
}

static void give_plain(const uint8_t *message, uint32_t n) {
    uint8_t f[WMAC_MOST];
    head(f, 8, me);
    memcpy(f + HEAD, llc_keys, 8), memcpy(f + MESSAGE, message, n);
    give(f, MESSAGE + n);
}

enum { SEARCH, AUTH, ASKED, KEYS_1, KEYS_3, UP };

static void meet(void) {  // the access point of SAE
    uint8_t f[HEAD + 6 + SAE_COMMIT] = {0}, *p = f + HEAD;
    MUST(sent[HEAD] == 3 && sent[HEAD + 2] == 1 && sent[HEAD + 4] == SAE_BY_HASH);
    head(f, 0xb0, me);
    p[0] = 3, p[2] = 1, p[4] = SAE_BY_HASH, p[6] = SAE_GROUP;
    memset(p + 8, 7, SAE_COMMIT - 2);
    give(f, sizeof f);
    join_step();
    MUST(sent[HEAD + 2] == 2);
    sae_t other = sae;
    memcpy(other.mine, sae.theirs, sizeof other.mine), memcpy(other.theirs, sae.mine, sizeof other.mine);
    memcpy(pmk_3, sae.pmk, 32);
    p[2] = 2, p[4] = 0;
    sae_confirm(&other, p + 6);
    give(f, HEAD + 6 + SAE_CONFIRM);
    join_step();
}

static void climb(int state) {  // from SEARCH
    uint8_t f[WMAC_MOST];
    do {
        give(f, make_beacon(f, 1000));
        now_us += 150001;
        sent_bytes = 0;
        join_step();
    } while (!sent_bytes);
    MUST(sent[0] == 0xb0 && join_channel == 6);
    if (state == AUTH)
        return;
    if (wpa3)
        meet();
    else {
        head(f, 0xb0, me);
        memcpy(f + HEAD, "\0\0\2\0\0\0", 6);
        give(f, HEAD + 6);
    }
    MUST(sent[0] == 0);
    if (state == ASKED)
        return;
    f[0] = 0x10;
    memset(f + HEAD, 0, 6);
    give(f, HEAD + 6);
    if (state == KEYS_1)
        return;
    give_plain(f, make_message(f, ACK | PAIR, NULL, 0));
    MUST(sent[0] == 8 && sent[MESSAGE + 6] == (PAIR | (wpa3 ? 0 : 2)));
    derive(sent + MESSAGE + 17);
    memcpy(frame_key, ptk + 32, 16), number = 0;
    if (state == KEYS_3)
        return;
    give_plain(f, message_3(f));
    MUST(join_up());
}

static void go_to(int state) {  // from the beginning
    join_leave();
    join_network("net", wpa3 ? "a password" : KEY_5);
    if (state != SEARCH)
        climb(state);
}

// ---- The tests ------------------------------------------------------------------------------------

static bool taken(const uint8_t *f, uint32_t bytes) {
    uint32_t before = packets;
    give(f, bytes);
    return packets != before;
}

static void keys_end(void) {
    static const uint8_t none[16];
    uint8_t out[256], m[512];
    bool new_keys;
    go_to(UP);
    MUST(mac_numbers[KEY] && !memcmp(mac_keys[KEY], ptk + 32, 16));
    now_us += 5000001;
    join_step();
    MUST(!join_up());
    climb(UP);  // it comes back by itself
    join_leave();
    MUST(!mac_numbers[KEY] && !memcmp(mac_keys[KEY], none, 16));
    join_network("net", KEY_6);
    climb(KEYS_3);
    MUST(!wpa_message(m, message_3(m), false, out, &new_keys));  // with another key of the network
}

static void only_encrypted(void) {
    uint8_t f[WMAC_MOST], old[WMAC_MOST], m[512];
    uint32_t n;
    go_to(UP);
    head(f, 8, me);
    n = make_data(f, llc, "hello", 5);
    memcpy(old, f, n);
    MUST(taken(f, n));
    MUST(!taken(old, n));  // a second time
    head(f, 8, me);
    memcpy(f + HEAD, llc, 8);
    MUST(!taken(f, HEAD + 40));  // without encryption
    for (int i = 0; i < 4; i++) {
        head(f, 8, me);
        if (i == 0)
            f[1] |= 4;     // the first piece of a frame
        else if (i == 1)
            f[22] = 1;     // the second
        else if (i == 2)
            f[1] = 1;      // as if from a client
        n = make_data(f, llc, "hello", 5);
        MUST(taken(f, n) == (i == 3));
    }
    sent_bytes = 0;  // messages about keys without encryption, when there are keys
    give_plain(m, make_message(m, ACK | PAIR, NULL, 0));
    give_plain(m, message_3(m));
    MUST(!sent_bytes && join_up());
    head(f, 8, all);  // or from somebody else in the network, who has the key for everybody
    give(f, make_data(f, llc_keys, m, message_3(m)));
    MUST(!sent_bytes);
    head(f, 8, all);
    MUST(taken(f, make_data(f, llc, "hello", 5)));
}

static void same_key_again(void) {  // KRACK: message 3 comes again, and no number may start again
    uint8_t f[WMAC_MOST], old[WMAC_MOST], m[512];
    go_to(UP);
    head(f, 8, me);
    uint32_t n = make_data(f, llc, "hello", 5);
    memcpy(old, f, n);
    MUST(taken(f, n));
    for (int i = 0; i < 3; i++)
        join_send(ap, llc, 8);
    MUST(sent[HEAD] == 3);
    head(f, 8, me);
    uint32_t bytes = message_3(m);
    give(f, make_data(f, llc_keys, m, bytes));
    MUST(sent[HEAD] == 4 && sent_bytes == HEAD + 8 + 8 + KEYS + 8);  // message 4, encrypted
    join_send(ap, llc, 8);
    MUST(sent[HEAD] == 5 && !taken(old, n));
    sent_bytes = 0;
    head(f, 8, me);
    give(f, make_data(f, llc_keys, m, bytes));  // the same counter
    MUST(!sent_bytes);
}

static void answer_lost(void) {  // the access point did not get message 4: it has no keys, and message 3 comes again without encryption
    uint8_t f[WMAC_MOST], m[512];
    go_to(UP);
    join_send(ap, llc, 8);
    uint32_t joined = links, had = mac_numbers[KEY];
    sent_bytes = 0;
    give_plain(m, make_message(m, ACK | PAIR, NULL, 0));  // anybody can send this one
    uint32_t bytes = message_3(m);
    m[81] ^= 1;  // a wrong proof
    give_plain(m, bytes);
    MUST(!sent_bytes);
    give_plain(m, message_3(m));
    MUST(sent_bytes == MESSAGE + KEYS && !(sent[1] & 0x40) && sent[MESSAGE + 6] == (PAIR | 2));
    sent_bytes = 0;
    give_plain(m, KEYS + 56);  // the same counter
    MUST(!sent_bytes && links == joined && mac_numbers[KEY] == had);
    join_send(ap, llc, 8);
    MUST(sent[HEAD] == 2);  // KRACK: no number starts again
    head(f, 8, me);
    MUST(taken(f, make_data(f, llc, "hello", 5)));
    sent_bytes = 0;
    give_plain(m, message_3(m));  // now it has the keys
    MUST(!sent_bytes && join_up());
}

static void forged_message_1(void) {  // anybody can send one while we wait for message 3, with any counter, and a message 3 without a right proof
    uint8_t m[512];
    for (int kind = 0; kind < 3; kind++) {
        go_to(KEYS_3);
        uint32_t n = make_message(m, ACK | PAIR, NULL, 0);
        memset(m + 9, 255, 8), memset(m + 17, 33, 32);
        give_plain(m, n);
        if (kind) {
            n = message_3(m);
            memset(m + 17, kind == 1 ? 33 : 34, 32);  // the number of his message 1, or one more
            give_plain(m, n);
            MUST(!join_up());
        }
        give_plain(m, message_3(m));
        MUST(join_up() && !memcmp(mac_keys[KEY], ptk + 32, 16));
        give_plain(m, message_3(m));  // the access point did not get our answer
        MUST(sent_bytes == MESSAGE + KEYS && !memcmp(sent + MESSAGE + 9, counter, 8));
    }
}

static void new_keys_answer_lost(void) {  // the access point still has the old keys, and repeats message 3 with them
    uint8_t f[WMAC_MOST], m[512], old[16];
    go_to(UP);
    for (int i = 0; i < 3; i++)
        join_send(ap, llc, 8);
    head(f, 8, me);
    uint32_t n = make_message(m, ACK | PAIR, NULL, 0);
    give(f, make_data(f, llc_keys, m, n));
    derive(sent + HEAD + 16 + 17);
    uint32_t had = mac_numbers[KEY], joined = links;
    for (int i = 0; i < 3; i++) {
        n = message_3(m);  // proved with the new ones, and encrypted with the old one
        head(f, 8, me);
        sent_bytes = 0;
        give(f, make_data(f, llc_keys, m, n));
        MUST(sent_bytes == HEAD + 8 + 8 + KEYS + 8 && sent[HEAD] == 5 + i && sent_with == (i ? KEY_BEFORE : KEY));
        MUST(mac_numbers[KEY] == had % 255 + 1 && !memcmp(mac_keys[KEY], ptk + 32, 16));
        join_send(ap, llc, 8);
        MUST(sent[HEAD] == 1 + i && sent_with == KEY);  // KRACK: no number starts again
    }
    uint64_t before = number;
    memcpy(old, frame_key, 16), memcpy(frame_key, ptk + 32, 16), number = 0;
    head(f, 8, me);
    MUST(taken(f, make_data(f, llc, "hello", 5)));
    memcpy(frame_key, old, 16), number = before;
    head(f, 8, me);
    MUST(!taken(f, make_data(f, llc, "hello", 5)));  // the old one is over
    MUST(join_up() && links == joined);
}

static void renew(void) {  // the first three messages for new keys. Afterwards our answer is in the queue, or waits for it
    uint8_t f[WMAC_MOST], m[512];
    uint32_t n = make_message(m, ACK | PAIR, NULL, 0);
    head(f, 8, me);
    give(f, make_data(f, llc_keys, m, n));
    derive(sent + HEAD + 16 + 17);
}

static void give_message_3(void) {
    uint8_t f[WMAC_MOST], m[512];
    uint32_t n = message_3(m);
    head(f, 8, me);
    give(f, make_data(f, llc_keys, m, n));
}

static bool data_comes(void) {
    uint8_t f[WMAC_MOST];
    head(f, 8, me);
    return taken(f, make_data(f, llc, "hello", 5));
}

static void queue_full(void) {  // when message 3 comes: the answer goes first as soon as there is a place, and no new key before it
    for (int again = 0; again < 2; again++) {  // again: the access point repeats it meanwhile
        go_to(UP);
        join_send(ap, llc, 8);
        renew();
        uint32_t had = mac_numbers[KEY];
        full = true, sent_bytes = 0;
        for (int i = 0; i <= again; i++)
            give_message_3();
        join_step();
        MUST(mac_numbers[KEY] == had && !join_send(ap, llc, 8) && data_comes());
        full = false;
        MUST(!join_send(ap, llc, 8));
        join_step();
        MUST(sent_bytes == HEAD + 8 + 8 + KEYS + 8 && sent_with == KEY && !memcmp(sent + HEAD + 16 + 9, counter, 8));
        MUST(mac_numbers[KEY] == had % 255 + 1 && join_send(ap, llc, 8) && sent[HEAD] == 1);
        sent_bytes = 0;
        join_step();
        MUST(!sent_bytes);
    }
    go_to(KEYS_3);  // the first keys
    full = true;
    uint8_t m[512];
    give_plain(m, message_3(m));
    MUST(!join_up() && !mac_numbers[KEY]);
    full = false;
    join_step();
    MUST(join_up() && mac_numbers[KEY]);
}

static void key_of_the_question(void) {  // has to be the one of an answer that waits, whatever comes meanwhile
    for (int kind = 0; kind < 3; kind++) {
        uint8_t f[WMAC_MOST];
        go_to(UP);
        renew();
        give_message_3();
        full = true;
        give_message_3();  // with the old key again: our answer got lost
        sent_bytes = 0;
        if (kind == 1) {  // a stranger's, with another number for the key
            head(f, 8, me);
            uint32_t n = make_data(f, llc, "hello", 5);
            f[HEAD + 3] = 0x60;
            MUST(!taken(f, n));
        } else if (kind == 2) {  // the access point did get it, and uses the new key
            memcpy(frame_key, ptk + 32, 16), number = 0;
            MUST(data_comes());
        }
        full = false;
        join_step();
        MUST(kind == 2 ? !sent_bytes : sent_bytes == HEAD + 8 + 8 + KEYS + 8 && sent_with == KEY_BEFORE);
        MUST(join_send(ap, llc, 8) && sent_with == KEY && data_comes());
    }
}

static void numbers_go_on(void) {  // the access point uses the new key with the count of the old one at first, and then starts at 1
    for (int late = 0; late < 3; late++) {
        uint8_t first[WMAC_MOST], second[WMAC_MOST];
        go_to(UP);
        for (int i = 0; i < 20; i++)
            MUST(data_comes());
        renew();
        give_message_3();
        memcpy(frame_key, ptk + 32, 16);
        uint64_t from = number + 1;
        for (int i = 0; i < late; i++)
            MUST(data_comes());
        number = 0;
        head(first, 8, me);
        uint32_t n = make_data(first, llc, "hello", 5);
        MUST(taken(first, n) && !taken(first, n));
        while (number < from + 40) {
            uint64_t next = number + 1;
            MUST(data_comes() == (next < from || next >= from + late));  // those have been there
        }
        number = 1;
        head(second, 8, me);
        MUST(!taken(second, make_data(second, llc, "hello", 5)) && !taken(first, n));  // it starts only once
    }
    go_to(UP);  // and only after a change of the key
    number = 20;
    MUST(data_comes());
    number = 0;
    MUST(!data_comes());
}

// What an attacker can do with frames of the new key who holds them back, mixes and repeats them. The access point counts from 1, as it
// should. Each frame may count once at most, and none may come after more than OVERTAKES others that were sent later
static void held_back(void) {
    enum { OLD = 60, NEW = 200, OVERTAKES = 16 };
    static uint8_t f[NEW + 1][WMAC_MOST];
    uint32_t bytes = 0, most = 0;
    for (int round = 0; round < 300; round++) {
        uint8_t times[NEW + 1] = {0};
        go_to(UP);
        for (int i = 0; i < OLD; i++)
            MUST(data_comes());
        renew();
        give_message_3();
        memcpy(frame_key, ptk + 32, 16), number = 0;
        for (int i = 1; i <= NEW; i++) {
            head(f[i], 8, me);
            bytes = make_data(f[i], llc, "hello", 5);
        }
        uint32_t at = 1 + dice(2 * OLD), until = dice(150);  // what is before it is held back, and so long
        for (int k = 0; k < 400; k++) {
            uint32_t i = k < until || dice(3) ? at : 1 + dice(dice(2) ? 5 : NEW);
            at += i == at && at < NEW;
            uint8_t copy[WMAC_MOST];
            memcpy(copy, f[i], bytes);
            if (!taken(copy, bytes))
                continue;
            MUST(!times[i]++);
            uint32_t later = 0;
            for (int n = i + 1; n <= NEW; n++)
                later += times[n];
            most = later > most ? later : most;
        }
    }
    printf("a frame that was held back came after %u later ones\n", most);
    MUST(most <= OVERTAKES);
}

static void keys_differ(void) {  // after a change that went wrong: that shows, as frames come that do not fit, and we join again
    for (int kind = 0; kind < 3; kind++) {
        go_to(UP);
        renew();
        give_message_3();  // the access point goes on with the old keys if kind is 1
        if (!kind)
            memcpy(frame_key, ptk + 32, 16), number = 0;
        else if (kind == 2)
            memset(frame_key, 3, 16);
        for (int i = 0; i < 8; i++) {
            uint8_t f[WMAC_MOST];
            now_us += 1000000;
            data_comes();
            give(f, make_beacon(f, 2000 + i));
            join_step();
            MUST(join_up() == (!kind || i < 6));
        }
    }
    go_to(UP);  // one frame that came twice, and then silence for long, is nothing
    uint8_t f[WMAC_MOST];
    for (int i = 0; i < 4; i++) {
        head(f, 8, me);
        uint32_t n = make_data(f, llc, "hello", 5);
        MUST(taken(f, n) && !taken(f, n));
        now_us += 6000000;
    }
    MUST(join_up());
}

static void new_start(void) {  // of the access point, seen from its clock: also if the last beacon was the one of the search
    uint8_t f[WMAC_MOST];
    for (int heard = 0; heard < 2; heard++) {
        go_to(UP);
        if (heard)
            give(f, make_beacon(f, 1001));
        MUST(join_up());
        give(f, make_beacon(f, 999));
        MUST(!join_up());
        climb(UP);
    }
}

static void silence(void) {  // beacons or good packets show that the access point is there, and nothing else
    uint8_t f[WMAC_MOST];
    for (int kind = 0; kind < 5; kind++) {
        go_to(UP);
        for (int i = 0; i < 3; i++) {
            now_us += 3000000;
            head(f, 8, kind == 2 ? all : me);
            uint32_t n = make_data(f, llc, "hello", 5);
            f[n - 1] ^= kind == 3;  // a wrong proof
            f[1] &= kind == 4 ? ~0x40 : ~0;  // without encryption
            if (!kind)
                n = make_beacon(f, 2000 + i);
            give(f, n);
            join_step();
            MUST(join_up() || (kind > 2 && i));
        }
        MUST(join_up() == (kind < 3));
    }
}

static void out_of_order(void) {
    uint8_t m[512];
    for (int state = SEARCH; state <= KEYS_1; state++) {  // without the message 1 of this try
        go_to(state);
        uint32_t before = links;
        sent_bytes = 0;
        give_plain(m, message_3(m));
        memset(ptk, 0, sizeof ptk);  // what wpa.c has before message 1
        give_plain(m, message_3(m));
        MUST(!sent_bytes && links == before && !join_up());
    }
}

static void short_frames(void) {  // the radio gives all from 24 bytes on
    static const uint8_t types[] = {0x80, 0xb0, 0x10, 0xa0, 0xc0, 8};
    uint8_t f[WMAC_MOST];
    for (int state = SEARCH; state <= UP; state++)
        for (uint32_t t = 0; t < sizeof types; t++)
            for (uint32_t n = HEAD; n < HEAD + 60; n++) {
                go_to(state);
                make_beacon(f, 2000);
                head(f, types[t], me);
                give(f, n);
            }
}

// SAE and protected management frames, good ones with something wrong
static uint32_t random_managed(uint8_t *f) {
    static const uint8_t types[] = {0xb0, 0xb0, 0xa0, 0xc0, 0xd0, 0xd0};
    uint8_t *p = f + HEAD;
    head(f, types[dice(sizeof types)], dice(4) ? me : all);
    if (f[0] == 0xb0) {
        memcpy(p, (uint8_t[8]){3, 0, 1 + dice(2), 0, dice(3) ? SAE_BY_HASH : SAE_WANTS_TOKEN, 0, SAE_GROUP, 0}, 8);
        if (dice(2))
            p[8] = 255, p[9] = 1 + dice(40), p[10] = 93;
        return HEAD + 6 + dice(200);
    }
    if (dice(2))
        p[0] = 8, p[1] = dice(2);
    if (!dice(3))
        return HEAD + dice(60);
    if (f[4] & 1) {
        uint32_t n = dice(30);
        uint8_t h[20], out[16], k[16];
        memset(k, 8, 16), protected_number++;
        memcpy(p + n, (uint8_t[18]){76, 16, 4, 0, protected_number, protected_number >> 8}, 18);
        memcpy(h, f, 2), memcpy(h + 2, f + 4, 18);
        cmac(k, h, 20, p, n + 18, out);
        memcpy(p + n + 10, out, 8);
        return HEAD + n + 18;
    }
    mac_aes_t k;
    uint32_t n = dice(20);
    memmove(p + 8, p, 2), number++;
    memcpy(p, (uint8_t[8]){number, number >> 8, 0, 0x20, number >> 16, number >> 24}, 8);
    f[1] |= 0x40;
    mac_aes_key(&k, frame_key);
    mac_ccm(&k, f, n, true);
    return HEAD + 8 + n + 8;
}

static void random_frames(uint32_t rounds) {
    static const uint8_t types[] = {0x80, 0x80, 0xb0, 0x10, 0xa0, 0xc0, 8, 8, 8, 8, 8, 8, 8, 8, 0x88, 0x48};
    uint8_t f[WMAC_MOST], m[512];
    uint32_t in_all = packets;
    for (uint32_t i = 0; i < rounds; i++) {
        if (!dice(30))
            go_to(dice(UP + 1));
        uint32_t n, kind = dice(wpa3 ? 9 : 6);
        uint8_t type = types[dice(sizeof types)];
        for (n = 0; n < sizeof f; n++)
            f[n] = dice(4) ? dice(256) : 0;
        if (kind == 0)
            n = make_beacon(f, 2000 + i);
        else if (kind == 1) {
            head(f, type, me);
            n = HEAD + dice(100);
        } else if (kind == 2) {
            head(f, 8, me);
            n = make_data(f, dice(2) ? llc : llc_keys, f + 500, dice(200));
        } else if (kind > 5)
            n = random_managed(f);
        else {  // about keys, with a right proof and random keys inside
            uint8_t d[256];
            uint32_t bytes = dice(4) ? 8 * (2 + dice(30)) : 0;
            static const uint32_t infos[] = {ACK | PAIR, ACK | MIC | SECURE | ENCRYPTED | PAIR | INSTALL, ACK | MIC | SECURE | ENCRYPTED};
            for (uint32_t k = 0; k < bytes; k++)
                d[k] = dice(3) ? dice(256) : dice(30);
            if (bytes >= 64 && dice(2))
                memcpy(d, rsn, 22), memcpy(d + 22, "\xdd\x16\0\x0f\xac\1\1\0", 8);
            n = make_message(m, infos[dice(3)], d, bytes);
            head(f, 8, me);
            if (dice(2))
                n = make_data(f, llc_keys, m, n);
            else
                memcpy(f + HEAD, llc_keys, 8), memcpy(f + MESSAGE, m, n), n += MESSAGE;
        }
        for (uint32_t k = dice(3) ? 0 : dice(5); k; k--)
            f[dice(n)] = dice(256);
        if (!dice(5))
            n = HEAD + dice(n - HEAD + 1);
        give(f, n);
        now_us += dice(20000);
        join_step();
    }
    MUST(packets > in_all);
}

// ---- Traffic classes and Block Ack ----------------------------------------------------------------

static const uint8_t *element(const uint8_t *f, uint32_t bytes, uint32_t from, uint8_t kind) {
    for (const uint8_t *p = f + from; p + 2 <= f + bytes && p + 2 + p[1] <= f + bytes; p += 2 + p[1])
        if (p[0] == kind)
            return p;
    return NULL;
}

static void asks_for_ht(void) {  // only if it is wanted and the access point has it, and then with traffic classes
    for (int kind = 0; kind < 4; kind++) {
        ap_ht = kind & 1;
        join_ht(kind & 2);
        go_to(ASKED);
        const uint8_t *ht = element(sent, sent_bytes, HEAD + 4, 45), *wmm = element(sent, sent_bytes, HEAD + 4, 221);
        MUST(!ht == (kind != 3) && !wmm == (kind != 3));
        if (ht)  // 20 MHz, one antenna: MCS 0 to 7 and no others
            MUST(ht[1] == 26 && !(ht[2] & 2) && ht[5] == 0xff && !ht[6] && !ht[7] && wmm[1] == 7 && !memcmp(wmm + 2, "\0\x50\xf2\2\0\1", 6));
    }
    ap_ht = false;
    join_ht(false);
}

// With a traffic class and its number there. The numbers of the encryption rise in the order of these calls, as those of an
// access point do that gives each frame its numbers once
static uint32_t make_classed(uint8_t *f, uint32_t class, uint32_t number_there, uint8_t what) {
    head(f, 0x88, me);
    memcpy(f + 22, (uint8_t[4]){number_there << 4, number_there >> 4, class}, 4);
    return make_data(f, llc, &what, 1);
}

static void came(const char *what) {  // these packets, since the last call
    MUST(order_count == strlen(what) && !memcmp(order, what, order_count));
    order_count = 0;
}

static void classes(void) {
    uint8_t f[4][WMAC_MOST];
    uint32_t n[4];
    go_to(UP);
    order_count = 0;
    for (int i = 0; i < 4; i++)  // the numbers rise within a class, not from one to another
        n[i] = make_classed(f[i], i & 1, 50 + i, 'a' + i);
    head(f[3], 8, me);
    n[3] = make_data(f[3], llc, "d", 1);  // without a class: as one more of them
    for (int i = 3; i >= 0; i--) {
        uint8_t copy[WMAC_MOST];
        memcpy(copy, f[i], n[i]);
        MUST(taken(copy, n[i]) == (i != 0) && !taken(f[i], n[i]));  // 0 has the class of 2, which was there
    }
    came("dcb");
    for (int i = 0; i < 3; i++) {  // not taken: classes that nobody uses, several packets in one frame, a longer header
        uint32_t bytes = make_classed(f[0], i == 0 ? 8 : i == 1 ? 0x80 : 0, 60, 'x');
        f[0][1] |= i == 2 ? 0x80 : 0;
        MUST(!taken(f[0], bytes));
    }
    MUST(!held);
}

static uint32_t ask_block(uint32_t class, uint32_t from, uint32_t most, bool immediate) {  // returns the status of the answer
    uint8_t f[HEAD + 9];
    uint32_t parameters = (immediate ? 2 : 0) | class << 2 | most << 6;
    head(f, 0xd0, me);
    memcpy(f + HEAD, (uint8_t[9]){3, 0, 7, parameters, parameters >> 8, 5, 6, from << 4, from >> 4}, 9);
    sent_bytes = 0;
    give(f, sizeof f);
    MUST(sent_bytes == HEAD + 9 && sent[0] == 0xd0 && !memcmp(sent + 4, ap, 6) && !memcmp(sent + HEAD, "\3\1\7", 3));
    MUST(sent[HEAD + 7] == 5 && sent[HEAD + 8] == 6);
    return sent[HEAD + 3] | sent[HEAD + 4] << 8;
}

static uint8_t stock[64][WMAC_MOST];  // frames of an aggregate: number FIRST + i, content 'a' + i
static uint32_t stock_bytes;
enum { FIRST = 4090 };  // so the numbers start again at 0 on the way

static void fill_stock(uint32_t class) {
    for (uint32_t i = 0; i < 64; i++)
        stock_bytes = make_classed(stock[i], class, (FIRST + i) % 4096, 'a' + i);
}

static bool comes(uint32_t i) {
    uint8_t copy[WMAC_MOST];
    uint32_t before = packets + held;
    memcpy(copy, stock[i], stock_bytes);
    give(copy, stock_bytes);
    return packets + held != before;
}

static void in_order(void) {
    go_to(UP);
    order_count = 0;
    MUST(ask_block(9, FIRST, 64, true) == 38 && ask_block(3, FIRST, 64, false) == 37);
    MUST(!ask_block(3, FIRST, 64, true) && block_class == 3 && block_start == FIRST);
    MUST((sent[HEAD + 5] | sent[HEAD + 6] << 8) == (2 | 3 << 2 | BLOCK_WINDOW << 6));  // not more than we can keep, and no frames with several packets
    MUST(!ask_block(3, FIRST, 4, true) && (sent[HEAD + 5] | sent[HEAD + 6] << 8) == (2 | 3 << 2 | 4 << 6));
    fill_stock(3);
    MUST(comes(0) && comes(2) && comes(3) && !comes(2));
    came("a");
    MUST(comes(1) && !comes(1) && !comes(0) && !held);
    came("bcd");
    // 4 and 5 are missing, and the access point gives them up: what comes is too far ahead of them
    MUST(comes(6) && comes(7) && comes(8) && held == 3 && comes(4 + BLOCK_WINDOW + 1) && held == 1);
    came("ghi");
    MUST(!comes(5) && comes(10) && comes(9));
    came("jk");
    now_us += BLOCK_WAIT_US - 1000;
    join_step();
    MUST(held == 1);
    now_us += 2000;  // 11 and 12 do not come, and nothing else: it waits only so long
    join_step();
    came("n");
    MUST(!held && !comes(12) && comes(16) && comes(15) && comes(18) && held == 3);
    block_from[3] = (FIRST + 16) % 4096;  // the access point says that nothing before 16 comes any more
    join_step();
    came("pq");
    MUST(held == 1 && !comes(14));
    uint8_t f[HEAD + 4];
    head(f, 0xd0, me);
    memcpy(f + HEAD, "\3\2\0\x38", 4);  // the agreement ends, from the side that sends
    give(f, sizeof f);
    came("s");
    MUST(!held && comes(20) && !comes(19));  // one by one now, and the numbers of the encryption still have to rise
    came("u");
    MUST(!ask_block(3, (FIRST + 30) % 4096, 64, true) && comes(31) && comes(32) && held == 2);
    go_to(UP);  // what waits is freed when the network is left, and the agreement is over
    MUST(!held);
    fill_stock(3);
    MUST(comes(1) && !held);
    came("b");
}

// An access point that sends up to `window` frames ahead of the first one that we have not got, some of them in each
// aggregate, and sends again what got lost. If it gives one up, it says so. Each packet has to come once, in the order of
// the numbers, and not later than BLOCK_WAIT_US after a later one was there
static void aggregates(uint32_t rounds) {
    for (uint32_t r = 0; r < rounds; r++) {
        enum { FRAMES = 64, TRIES = 5 };
        uint32_t window = 1 + dice(2 * BLOCK_WINDOW), class = dice(8), loss = dice(3) ? dice(60) : 0, first = 0, before = packets;
        uint8_t tries[FRAMES] = {0};
        bool got[FRAMES] = {0}, gives_up = dice(2), given_up = false;
        go_to(UP);
        MUST(!ask_block(class, FIRST, window, true));
        window = window < BLOCK_WINDOW ? window : BLOCK_WINDOW;
        for (uint32_t i = 0; i < FRAMES; i++) {
            uint32_t id = 2 + i;
            head(stock[i], 0x88, me);
            memcpy(stock[i] + 22, (uint8_t[4]){(FIRST + i) << 4, (FIRST + i) >> 4, class}, 4);
            stock_bytes = make_data(stock[i], llc, &id, 4);
        }
        last_id[0] = 0;
        while (first < FRAMES) {
            for (uint32_t i = first; i < first + window && i < FRAMES; i++) {
                if (got[i] || dice(4) == 0)
                    continue;
                tries[i]++;
                if (dice(100) >= loss) {
                    last_id[0] = last_id[0] ? last_id[0] : 1;  // from now on join_packet() looks at the order
                    MUST(comes(i) && held < BLOCK_WINDOW);
                    got[i] = true;
                }
            }
            while (first < FRAMES && (got[first] || (gives_up && tries[first] >= TRIES))) {
                given_up |= !got[first];
                first++;
            }
            block_from[class] = (FIRST + first) % 4096;  // the Block Ack request after what was given up
            now_us += dice(3000);
            join_step();
        }
        now_us += BLOCK_WAIT_US + 1;
        join_step();
        MUST(!held && (given_up || packets - before == FRAMES));
        last_id[0] = 0;
    }
}

// ---- An access point that remembers, and frames that get lost -------------------------------------
// The other tests show what must not be accepted. Here both sides have to find back to each other: the access point repeats
// its messages about keys, throws out who does not answer, starts again, gives new keys and stops its beacons.

enum { MESSAGE_1, ANSWER_2, MESSAGE_3, ANSWER_4, OTHERS, KINDS };
enum { TRIES = 4, STEP_US = 10000 };
static struct {
    bool on, known, joined, up;   // known: authenticated. up: it has the keys
    bool beacons, quiet;          // quiet: the station only listens
    bool falls;                   // starts again as soon as it has given keys, and has no beacon between
    int waits;                    // for answer 2 or 4, 0 = for none
    uint32_t tries, asked_at, started_at, thrown, got;
    uint64_t heard;               // number of the last frame from us
    uint32_t lose[KINDS], loss;   // the next ones of a kind, and percent of all
    uint32_t doubled, old;        // percent: frames that come twice, and old ones once more
    uint32_t late, full;          // percent: new keys that begin with the numbers of the old one, and looks at a full queue
} point;
static struct {
    uint8_t f[WMAC_MOST], key[16];
    uint32_t bytes;
} air[32];
static uint32_t air_in, air_out;

static void fly(const uint8_t *f, uint32_t bytes) {
    if (!point.on)
        return;
    MUST(air_in - air_out < 32);
    memcpy(air[air_in % 32].f, f, bytes), memcpy(air[air_in % 32].key, mac_keys[seals], 16);
    air[air_in++ % 32].bytes = bytes;
}

static bool lost(int kind) {
    if (point.lose[kind]) {
        point.lose[kind]--;
        return true;
    }
    return dice(100) < point.loss;
}

static void throw(const uint8_t *f, uint32_t bytes, int kind) {  // to the station
    static uint8_t past[16][WMAC_MOST];
    static uint32_t past_bytes[16], count;
    if (!lost(kind))
        for (int n = dice(100) < point.doubled ? 2 : 1; n; n--)
            give(f, bytes);
    if (f[0] == 8 && !goes_back) {  // one that was lost and comes later, with such a number, nobody can tell from a new one
        memcpy(past[count % 16], f, bytes);
        past_bytes[count++ % 16] = bytes;
    }
    uint32_t i = dice(16);
    if (dice(100) < point.old && past_bytes[i])
        give(past[i], past_bytes[i]);
}

static void forget(void) {
    point.known = point.joined = point.up = false, point.waits = 0;
}

static void start_again(void) {
    forget();
    point.started_at = now_us, point.beacons = true, point.falls = false;
}

static void throw_out(void) {
    uint8_t f[HEAD + 2];
    head(f, 0xc0, me);
    f[HEAD] = 2, f[HEAD + 1] = 0;
    point.thrown++;
    forget();
    if (point.quiet)  // who never sends cannot be told again
        give(f, sizeof f);
    else
        throw(f, sizeof f, OTHERS);
}

static void ask(void) {
    uint8_t m[512], f[WMAC_MOST];
    int kind = point.waits == 2 ? MESSAGE_1 : MESSAGE_3;
    uint32_t n = point.waits == 2 ? make_message(m, ACK | PAIR, NULL, 0) : message_3(m);
    point.asked_at = now_us, point.tries++;
    head(f, 8, me);
    if (point.up)
        n = make_data(f, llc_keys, m, n);
    else
        memcpy(f + HEAD, llc_keys, 8), memcpy(f + MESSAGE, m, n), n += MESSAGE;
    throw(f, n, kind);
}

static void wait_for(int answer) {
    point.waits = answer, point.tries = 0;
    ask();
}

static void hear_keys(uint8_t *m) {
    uint8_t proof[16], right[20];
    if (point.waits != (m[5] & 2 ? 4 : 2) || lost(point.waits == 2 ? ANSWER_2 : ANSWER_4))
        return;
    if (point.waits == 2)
        derive(m + 17);
    memcpy(proof, m + 81, 16), memset(m + 81, 0, 16);
    hmac(ptk, 16, m, KEYS + m[98], right);
    MUST(!memcmp(proof, right, 16));
    if (point.waits == 2) {
        wait_for(4);
        return;
    }
    late = point.up && dice(100) < point.late ? 1 + dice(3) : 0, old_number = number;
    memcpy(frame_key, ptk + 32, 16);
    point.up = true, point.waits = 0, point.heard = number = 0;
    if (point.falls)
        start_again();
}

static void hear(uint8_t *f, const uint8_t *k) {
    bool hidden = f[1] & 0x40;
    uint8_t *p = f + HEAD + (hidden ? 8 : 0), answer[HEAD + 6];
    memset(answer, 0, sizeof answer);
    if (f[0] == 0xc0 || f[0] == 0xa0) {
        forget();
    } else if (f[0] == 0xb0) {
        forget();
        point.known = true, point.beacons &= !point.falls;
        head(answer, 0xb0, me);
        answer[HEAD + 2] = 2;
        throw(answer, sizeof answer, OTHERS);
    } else if (!point.known || (f[0] == 8 && !point.joined)) {
        throw_out();
    } else if (f[0] == 0) {
        point.joined = true;
        head(answer, 0x10, me);
        throw(answer, sizeof answer, OTHERS);
        wait_for(2);
    } else if (hidden) {
        uint64_t n = p[-8] | p[-7] << 8 | (uint64_t)(p[-4] | p[-3] << 8 | p[-2] << 16) << 16;
        if (!point.up || memcmp(k, frame_key, 16) || n <= point.heard)
            return;
        point.heard = n;
        if (!memcmp(p, llc_keys, 8))
            hear_keys(p + 8);
        else
            point.got++;
    } else
        hear_keys(p + 8);
}

static void live(uint32_t ms) {
    uint8_t f[WMAC_MOST];
    for (uint32_t end = now_us + ms * 1000; (int32_t)(now_us - end) < 0;) {
        now_us += STEP_US;
        full = dice(100) < point.full;
        uint32_t round = now_us / STEP_US;
        if (point.beacons && round % 10 == 0)
            throw(f, make_beacon(f, now_us - point.started_at), OTHERS);
        if (point.up && round % 5 == 0) {
            static uint32_t id = 1;
            uint8_t data[20] = {0};
            id++;
            memcpy(data, &id, 4);
            head(f, 8, round % 10 ? me : all);
            throw(f, make_data(f, llc, data, sizeof data), OTHERS);
        }
        if (!point.quiet && round % 5 == 2)
            join_send(ap, llc, 8);
        if (point.waits && now_us - point.asked_at > (point.tries == 1 ? 100000 : 1000000)) {
            if (point.tries == TRIES)
                throw_out();
            else
                ask();
        }
        join_step();
        while (air_out != air_in) {
            uint32_t i = air_out++ % 32;
            bool keys = !memcmp(air[i].f + HEAD + (air[i].f[1] & 0x40 ? 8 : 0), llc_keys, 8);
            if (keys || !lost(OTHERS))  // hear_keys() loses those
                hear(air[i].f, air[i].key);
        }
    }
}

static void begin(void) {
    late = 0, full = false;
    join_leave();
    air_in = air_out = 0;
    memset(&point, 0, sizeof point);
    point.on = point.beacons = true;
    point.started_at = now_us - 1000000000;
    last_id[0] = last_id[1] = 1;
    join_network("net", KEY_5);
}

static void must_work(void) {  // the trouble is over: soon all goes through again, and it stays so
    memset(point.lose, 0, sizeof point.lose);
    point.loss = point.full = 0;
    live(12000);
    uint32_t in = packets, out = point.got, joined = links, thrown = point.thrown;
    live(7000);
    // of 140. An access point that started its count once more uses up to 3 numbers again, and those frames do not count
    MUST(join_up() && point.up && packets - in >= 135 && (point.quiet || point.got - out >= 138));
    MUST(links == joined && point.thrown == thrown);
}

static void one_lost(void) {  // each message about keys, up to three times in a row: that alone must not end a connection
    for (int again = 0; again < 2; again++)
        for (int kind = MESSAGE_1; kind <= ANSWER_4; kind++)
            for (uint32_t n = 1; n < TRIES; n++) {
                begin();
                if (again) {
                    live(6000);
                    MUST(point.up);
                }
                point.lose[kind] = n;
                if (again)
                    wait_for(2);
                uint32_t joined = links;
                live(10000);
                MUST(!point.thrown && links == joined + !again);
                must_work();
            }
}

static void troubles(uint32_t rounds) {
    enum { RESTART, NEW_KEYS, THROWN_OUT, NO_BEACONS, FALLS, GONE, NOTHING, EVENTS };
    begin();
    for (uint32_t i = 0; i < rounds; i++) {
        uint32_t event = dice(EVENTS);
        point.quiet = dice(2);
        point.loss = dice(3) ? dice(50) : 0, point.doubled = dice(30), point.old = dice(30), point.late = 50, point.full = dice(2) ? dice(80) : 0;
        live(dice(3000));
        bool up = point.up && join_up();
        uint32_t joined = links;
        if (event == RESTART)
            start_again();
        else if (event == NEW_KEYS && point.up && !point.waits)
            wait_for(2);
        else if (event == THROWN_OUT)
            throw_out();
        else if (event == NO_BEACONS) {  // but packets
            point.beacons = false, point.loss = point.full = 0;
            live(12000);
            MUST(!up || (join_up() && links == joined));
        } else if (event == FALLS) {
            point.falls = true, point.loss = point.full = 0;
            throw_out();
            live(12000);
            MUST(!point.falls);
        } else if (event == GONE) {  // and back, with its clock going on, but it does not know us
            forget();
            point.on = point.beacons = false, point.quiet = true;  // who is joining right now gets no answer either
            live(8000);
            MUST(!join_up());
            point.on = true;
        }
        point.beacons = true;
        live(dice(3000));
        must_work();
    }
    point.on = false, last_id[0] = 0;
}

int main(int n, char **a) {
    uint8_t seed[32] = {1};
    random_state = n > 2 ? atoi(a[2]) : 1;
    join_begin(me);
    wpa_seed(seed);
    keys_end();
    only_encrypted();
    same_key_again();
    answer_lost();
    forged_message_1();
    queue_full();
    key_of_the_question();
    numbers_go_on();
    held_back();
    keys_differ();
    new_start();
    silence();
    out_of_order();
    asks_for_ht();
    classes();
    in_order();
    aggregates(n > 1 ? atoi(a[1]) / 100 : 1000);
    short_frames();
    random_frames(n > 1 ? atoi(a[1]) : 100000);
    wpa3 = true;
    go_to(UP);
    random_frames(n > 1 ? atoi(a[1]) : 100000);
    short_frames();
    join_leave();
    wpa3 = false;
    for (int i = 0; i < 2; i++, mac_from = 512) {
        new_keys_answer_lost();
        one_lost();
        troubles(n > 1 ? atoi(a[1]) / 1000 : 100);
    }
}
