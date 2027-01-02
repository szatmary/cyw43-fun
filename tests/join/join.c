// Joining a network, firmware/wifi/join.c with its keys and its encryption, against an access point made by hand and against
// random frames. AES and HMAC are simple ones that anybody could break: here it counts what is checked, and when. Each
// frame has memory of just its size, so the sanitizer sees what reads behind it.
#include <stdlib.h>
#include <string.h>
#include "ccmp.h"
#include "join.h"
#include "mac_ccm.h"
#include "radio.h"
#include "wpa.h"
#include "wpa_crypto.h"

#define MUST(x) ((x) ? (void)0 : (printf("FAIL line %d: %s\n", __LINE__, #x), exit(1)))

enum { HEAD = 24, KEYS = 99, MESSAGE = 32 };  // the last: where a message about keys begins in a frame without encryption
enum { ACK = 0x80, MIC = 0x100, SECURE = 0x200, ENCRYPTED = 0x1000, PAIR = 8, INSTALL = 0x40 };
static const uint8_t me[6] = {2, 0, 0, 0, 0, 1}, ap[6] = {2, 0, 0, 0, 0, 2}, all[6] = {255, 255, 255, 255, 255, 255};
static const uint8_t rsn[22] = {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2};
static const uint8_t llc[8] = {0xaa, 0xaa, 3, 0, 0, 0, 8, 0}, llc_keys[8] = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e};

uint32_t now_us = 1;
static uint8_t sent[WMAC_MOST], ptk[60], counter[8];
static uint32_t sent_bytes, packets, links, random_state = 1;
static uint8_t mac_key[16];
static uint32_t mac_number;
static uint64_t number;     // of the last frame that the access point has encrypted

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

void key(const uint8_t k[16], uint32_t n) {
    memcpy(mac_key, k, 16), mac_number = n;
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

bool radio_send(uint8_t *f, uint32_t bytes, bool fast) {
    (void)fast;
    MUST(bytes >= HEAD && bytes <= sizeof sent);
    memcpy(sent, f, sent_bytes = bytes);
    return true;
}

void join_link(bool up) {
    links += up;
}

bool join_packet(wmac_frame_t *m, uint8_t *content, uint32_t bytes) {
    MUST(content == m->data + HEAD + CCMP_HEAD && content + bytes + CCMP_PROOF <= m->data + m->bytes);
    packets++;
    return false;
}

// ---- The access point -----------------------------------------------------------------------------

static void give(const uint8_t *f, uint32_t bytes) {
    wmac_frame_t *m = malloc(offsetof(wmac_frame_t, data) + bytes);
    m->bytes = bytes, m->dbm = -50, m->opened = 0;
    memcpy(m->data, f, bytes);
    join_frame(m);
    free(m);
}

static void head(uint8_t *f, uint8_t type, const uint8_t to[6]) {
    memset(f, 0, HEAD);
    f[0] = type, f[1] = type == 8 ? 2 : 0;
    memcpy(f + 4, to, 6), memcpy(f + 10, ap, 6), memcpy(f + 16, ap, 6);
}

static uint32_t make_beacon(uint8_t *f, uint32_t clock) {
    head(f, 0x80, all);
    memset(f + HEAD, 0, 12);
    memcpy(f + HEAD, &clock, 4);
    memcpy(f + HEAD + 12, "\0\3net\3\1\6", 8);
    memcpy(f + HEAD + 20, rsn, 22);
    return HEAD + 42;
}

// A frame with content, encrypted with the key of the last handshake, or the one of message_3() if it is for everybody
static uint32_t make_data(uint8_t *f, const uint8_t *kind, const void *data, uint32_t bytes) {
    mac_aes_t k;
    uint8_t *h = f + HEAD, group[16];
    memset(group, 9, 16);
    number++;
    memcpy(h, (uint8_t[8]){number, number >> 8, 0, f[4] & 1 ? 0x60 : 0x20, number >> 16, number >> 24}, 8);
    f[1] |= 0x40;
    memcpy(h + 8, kind, 8), memcpy(h + 16, data, bytes);
    mac_aes_key(&k, f[4] & 1 ? group : ptk + 32);
    mac_ccm(&k, f, 8 + bytes, true);
    return HEAD + 8 + 8 + bytes + 8;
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
    memcpy(m, (uint8_t[7]){2, 3, (95 + wrapped) >> 8, 95 + wrapped, 2, info >> 8, info | 2}, 7);
    for (int i = 7; i >= 0 && !++counter[i]; i--)
        ;
    memcpy(m + 9, counter, 8);
    memset(m + 17, 77, 32);  // its random number
    m[97] = wrapped >> 8, m[98] = wrapped;
    if (n) {
        memcpy(m + KEYS + 8, data, n);
        wrap(m + KEYS, n);
    }
    if (info & MIC) {
        uint8_t proof[20];
        hmac(ptk, 16, m, KEYS + wrapped, proof);
        memcpy(m + 81, proof, 16);
    }
    return KEYS + wrapped;
}

static void derive(const uint8_t *theirs) {  // as make_keys() in wpa.c
    uint8_t b[100] = "Pairwise key expansion", pmk[32] = {5}, mine[32];
    memset(mine, 77, 32);
    bool less = memcmp(mine, theirs, 32) < 0;
    memcpy(b + 23, me, 6), memcpy(b + 29, ap, 6);
    memcpy(b + 35, less ? mine : theirs, 32), memcpy(b + 67, less ? theirs : mine, 32);
    for (int i = 0; i < 3; i++) {
        b[99] = i;
        hmac(pmk, 32, b, 100, ptk + 20 * i);
    }
}

static uint32_t message_3(uint8_t *m) {
    uint8_t d[48] = {0};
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
    head(f, 0xb0, me);
    memcpy(f + HEAD, "\0\0\2\0\0\0", 6);
    give(f, HEAD + 6);
    MUST(sent[0] == 0);
    if (state == ASKED)
        return;
    f[0] = 0x10;
    memset(f + HEAD, 0, 6);
    give(f, HEAD + 6);
    if (state == KEYS_1)
        return;
    give_plain(f, make_message(f, ACK | PAIR, NULL, 0));
    MUST(sent[0] == 8 && sent[MESSAGE + 6] == (PAIR | 2));
    derive(sent + MESSAGE + 17);
    number = 0;
    if (state == KEYS_3)
        return;
    give_plain(f, message_3(f));
    MUST(join_up());
}

static void go_to(int state) {  // from the beginning
    uint8_t pmk[32] = {5};
    join_leave();
    wpa_pmk(pmk);
    join_network("net");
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
    MUST(mac_number && !memcmp(mac_key, ptk + 32, 16));
    now_us += 5000001;
    join_step();
    MUST(!join_up());
    climb(UP);  // it comes back by itself
    join_leave();
    MUST(!mac_number && !memcmp(mac_key, none, 16));
    join_network("net");
    climb(KEYS_3);
    MUST(!wpa_message(m, message_3(m), false, out, &new_keys));  // without the key of the network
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
    for (int i = 0; i < 5; i++) {
        head(f, 8, me);
        if (i == 0)
            f[1] |= 4;     // the first piece of a frame
        else if (i == 1)
            f[22] = 1;     // the second
        else if (i == 2)
            f[0] = 0x88;   // with QoS, where several packets in one begin
        else if (i == 3)
            f[1] = 1;      // as if from a client
        n = make_data(f, llc, "hello", 5);
        MUST(taken(f, n) == (i == 4));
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
    uint32_t joined = links, had = mac_number;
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
    MUST(!sent_bytes && links == joined && mac_number == had);
    join_send(ap, llc, 8);
    MUST(sent[HEAD] == 2);  // KRACK: no number starts again
    head(f, 8, me);
    MUST(taken(f, make_data(f, llc, "hello", 5)));
    sent_bytes = 0;
    give_plain(m, message_3(m));  // now it has the keys
    MUST(!sent_bytes && join_up());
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

static void random_frames(uint32_t rounds) {
    static const uint8_t types[] = {0x80, 0x80, 0xb0, 0x10, 0xa0, 0xc0, 8, 8, 8, 8, 8, 8, 8, 8, 0x88, 0x48};
    uint8_t f[WMAC_MOST], m[512];
    uint32_t in_all = packets;
    for (uint32_t i = 0; i < rounds; i++) {
        if (!dice(30))
            go_to(dice(UP + 1));
        uint32_t n, kind = dice(6);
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
        } else {  // about keys, with a right proof and random keys inside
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

int main(int n, char **a) {
    uint8_t seed[32] = {1};
    random_state = n > 2 ? atoi(a[2]) : 1;
    join_begin(me);
    wpa_seed(seed);
    keys_end();
    only_encrypted();
    same_key_again();
    answer_lost();
    new_start();
    silence();
    out_of_order();
    short_frames();
    random_frames(n > 1 ? atoi(a[1]) : 100000);
}
