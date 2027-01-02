#include "join.h"
#include <string.h>
#include "block.h"
#include "ccmp.h"
#include "parts.h"
#include "protect.h"
#include "query.h"
#include "../radio/radio.h"
#include "sae_join.h"
#include "sae_work.h"
#include "wipe.h"
#include "wpa.h"
#include "wpa_key.h"

enum { CHANNELS = 13 };
enum { HT = 45, VENDOR = 221 };  // parts of a beacon, with those of parts.h
enum { LONGER = 0x80 };  // in the second byte of a frame: 4 more bytes of header (HT control)
enum { PACKED = 0x80 };  // in the byte with the traffic class: several packets in one frame (A-MSDU)
static const uint8_t none[6];
// 802.11n, as far as the chip does it by itself: 20 MHz, one antenna, MCS 0 to 7, the short guard interval. Aggregates of up to
// 8191 bytes, and 16 us from the start of one frame in them to the next: so long ../radio/wmac.c needs for the shortest ones.
// Only together with traffic classes (WMM), which the second part asks for
static const uint8_t ht_ask[] = {HT, 26, 0x2c, 0, 0x1c, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                 VENDOR, 7, 0, 0x50, 0xf2, 2, 0, 1, 0};
static const uint8_t wmm[] = {0, 0x50, 0xf2, 2};
static bool ht_wanted = WMAC_HT;

typedef struct {  // an access point, as its beacon tells
    uint8_t address[6];
    int channel, dbm;
    uint32_t basic;     // the rates that everybody must know, for radio_join()
    uint32_t interval;  // of its beacons, in 1024 us
    uint64_t clock;
    uint8_t offer[2 + 255];  // its part RSN
    uint8_t offer_more[2 + 16];  // and RSNX, 0 bytes of content if it has none
    wpa_way_t way;  // the better one of those that it offers
    bool ht;        // it has 802.11n and traffic classes
} point_t;
static point_t home, found;  // ours, and the best one of the search

int join_channel, join_dbm;
uint32_t join_times;
static enum { OFF, SEARCH, MAKE_KEY, WAIT_SAE, WAIT_AUTH, WAIT_JOIN, WAIT_KEYS, UP } state;
static uint32_t since, last_beacon, last_packet;  // us. The packet was from the access point, with a good proof
enum { GONE_US = 5000000 };          // without one of them for so long
static bool misfit;                  // the last frame for us did not open, or only with the key before the newest
static uint32_t misfit_since;        // us
static char name[33];
static char password[65];   // for WPA3 and until `key` is made. It stays here as long as we are in the network, for the next join
static uint8_t key[32];     // of a WPA2 network, made of name and password
static bool key_made;
static bool finished;       // the user gave the key of WPA2 and not the password, so it can not be WPA3
static wpa_key_t work;
static char strong[33];     // a network that we have joined with WPA3: never again with WPA2, until the board starts again
static uint32_t come_back;  // the access point wants the request to join once more after so long, us. 0 = no
static uint8_t me[6];
bool join_unfit;
static uint32_t looked;         // when the last channel was set, us
enum { QUIET_US = 100000 };     // without a packet for so long, then we sleep between the beacons
static uint32_t traffic;        // the last packet to or from us, or when we told that we sleep or are awake, us
static bool awake;              // join_awake(): somebody waits for an answer that must not wait for a beacon
static uint32_t number;         // ours at the access point

static struct {  // to a message about keys. It waits until the queue has a place for it
    uint8_t content[SNAP + 2 + 256];
    uint32_t bytes;  // 0 = there is none
    bool hidden, new_keys;
    bool before;     // the question came with the key before the newest, and so does the answer
} answer = {.content = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e}};

static void go(int s) {
    state = s, since = radio_us();
    misfit = false;
}

// ---- sending -----------------------------------------------------------------------------------

static uint8_t buffer[WMAC_MOST];

static void head(uint8_t *f, uint8_t type, const uint8_t to[6]) {
    memset(f, 0, HEAD);
    f[0] = type, f[1] = type == DATA ? TO_NET : 0;
    memcpy(f + 4, home.address, 6), memcpy(f + 10, me, 6), memcpy(f + 16, to, 6);
}

static uint8_t *frame(uint8_t type) {  // to the access point
    head(buffer, type, home.address);
    return buffer;
}

void join_head(uint8_t *f, const uint8_t to[6]) {
    traffic = radio_us();
    head(f, DATA, to);
}

// A management frame to the access point, encrypted, which it needs to believe it
static bool send_managed(uint8_t type, const uint8_t *content, uint32_t n) {
    uint8_t *f = frame(type);
    memcpy(f + HEAD + CCMP_HEAD, content, n);
    traffic = radio_us();
    return radio_send(f, ccmp_seal(f, n), false);
}

bool query_send(const uint8_t content[4]) {
    return send_managed(ACTION, content, 4);
}

static bool send_data(const uint8_t to[6], const uint8_t *content, uint32_t n, bool encrypt,
                      bool fast) {
    uint8_t *f = buffer;
    join_head(f, to);
    memcpy(f + HEAD + (encrypt ? CCMP_HEAD : 0), content, n);
    return radio_send(f, encrypt ? ccmp_seal(f, n) : HEAD + n, fast);
}

// ---- joining -----------------------------------------------------------------------------------

static void say_goodbye(void) {
    static const uint8_t reason[2] = {8};
    if (state == UP && home.way == WPA3)
        send_managed(BYE, reason, 2);
    else {
        uint8_t *f = frame(BYE);
        memcpy(f + HEAD, reason, 2);
        radio_send(f, HEAD + 2, false);
    }
    looked = radio_us();  // it goes out before the radio changes the channel
}

static void search(void) {
    if (state == UP)
        join_link(false);
    home = found = (point_t){.dbm = -128};
    radio_join(none, 0);
    join_channel = 0, join_dbm = -128, join_unfit = false;
    answer.bytes = 0, come_back = 0;
    query_forget();
    sae_work_end();
    block_forget();
    go(SEARCH);
}

static bool by_hash(void) {  // hash-to-element, if the access point knows it
    return home.offer_more[1] && home.offer_more[2] & RSNX_BY_HASH;
}

// What we want: our_rsn, and with WPA3 what differs there. The frames to everybody have what the access point uses, AES or TKIP
static uint32_t our_parts(uint8_t p[WPA_OURS]) {
    enum { WAY = 19, ABILITIES = 20, SAE = 8 };  // the first two: where they are in our_rsn
    memcpy(p, our_rsn, RSN_BYTES);
    p[GROUP_CIPHER] = home.offer[GROUP_CIPHER];
    if (home.way != WPA3)
        return RSN_BYTES;
    p[WAY] = SAE, p[ABILITIES] = RSN_MUST_PROTECT | RSN_CAN_PROTECT;  // the vendor firmware refuses us without the first
    if (!by_hash())
        return RSN_BYTES;
    memcpy(p + RSN_BYTES, (uint8_t[3]){RSNX, 1, RSNX_BY_HASH}, 3);
    return RSN_BYTES + 3;
}

static void ask_to_join(void) {
    uint8_t *f = frame(ASK), *p = f + HEAD;
    *p++ = 0x11, *p++ = 4;  // encrypted, short slots
    *p++ = 10, *p++ = 0;
    *p++ = NAME, *p++ = strlen(name);
    memcpy(p, name, strlen(name)), p += strlen(name);
    memcpy(p, our_rates, sizeof our_rates), p += sizeof our_rates;
    wpa_join_t j = {.way = home.way, .protects = home.way == WPA3};
    memcpy(j.ap, home.address, 6), memcpy(j.me, me, 6);
    memcpy(j.offer, home.offer, sizeof j.offer), memcpy(j.offer_more, home.offer_more, sizeof j.offer_more);
    j.ours_bytes = our_parts(j.ours);
    memcpy(p, j.ours, j.ours_bytes), p += j.ours_bytes;
    if (ht_wanted && home.ht)
        memcpy(p, ht_ask, sizeof ht_ask), p += sizeof ht_ask;
    wpa_begin(&j);
    come_back = 0;
    go(WAIT_JOIN);
    radio_send(f, p - f, false);
}

static void authenticate(void) {  // WPA2: it says nothing, the keys come later
    wpa_pmk(key);
    uint8_t *f = frame(AUTH);
    memset(f + HEAD, 0, 6), f[HEAD + 2] = 1;  // open, first message
    go(WAIT_AUTH);
    radio_send(f, HEAD + 6, false);
}

bool sae_join_send(const uint8_t *content, uint32_t bytes) {
    uint8_t *f = frame(AUTH);
    memcpy(f + HEAD, content, bytes);
    return radio_send(f, HEAD + bytes, false);
}

// The way to an access point begins here, the first time and each later one, and goes on with ask_to_join() when it has answered
static void approach(const point_t *p) {
    home = *p;
    join_channel = home.channel, join_dbm = home.dbm;
    radio_tune(home.channel);
    radio_join(home.address, home.basic);
    if (home.way == WPA3) {
        go(WAIT_SAE);
        sae_join_begin(name, password, by_hash(), me, home.address);
    } else if (key_made)
        authenticate();
    else {
        go(MAKE_KEY);
        wpa_key_start(&work, (const uint8_t *)name, strlen(name), (const uint8_t *)password, strlen(password));
    }
}

static void make_key(void) {
    if (!wpa_key_step(&work))
        return;
    for (int i = 0; i < 32; i++)
        key[i] = work.key[i / 4] >> (24 - i % 4 * 8);
    wipe(&work, sizeof work);
    key_made = true;
    authenticate();
}

// The new key comes after it in the queue: until then the access point has only the one before
static void send_answer(void) {
    if (!answer.bytes)
        return;
    if (!ccmp_answer(answer.before)) {  // the access point has the newest key, so it needs no answer any more
        answer.bytes = 0;
        return;
    }
    bool sent = send_data(home.address, answer.content, answer.bytes, answer.hidden, false);  // as it asked: without encryption it may have no keys yet
    ccmp_answer(false);
    if (!sent)
        return;
    answer.bytes = 0;
    if (!answer.new_keys)
        return;
    wpa_install();
    if (state == WAIT_KEYS) {
        go(UP);
        last_packet = traffic = radio_us();
        join_times++;
        if (home.way == WPA3)
            memcpy(strong, name, sizeof strong);
        radio_doze(number, home.interval);
        printf("joined with %s on channel %d, %d dBm\n", home.way == WPA3 ? "WPA3" : "WPA2", join_channel, join_dbm);
        join_link(true);
    }
}

static void about_keys(const uint8_t *in, uint32_t bytes, bool hidden) {
    bool new_keys;
    int n = wpa_message(in, bytes, hidden, answer.content + SNAP + 2, &new_keys);
    if (!n)
        return;
    answer.bytes = SNAP + 2 + n, answer.hidden = hidden, answer.new_keys = new_keys;
    answer.before = hidden && ccmp_before();
    misfit = false;  // it is at work on the keys
    send_answer();
}

// The ways of an access point that we take. WPA3 is there only with protected management frames and AES for everything
static bool way_to(const uint8_t *security, wpa_way_t *way) {
    uint32_t offers = security ? rsn_offers(security + 2, security[1]) : 0;
    bool sae_fits = offers & OFFERS_WPA3 && offers & OFFERS_PROTECTION && security[GROUP_CIPHER] == AES;
    *way = sae_fits && !finished ? WPA3 : WPA2;
    return *way == WPA3 || (offers & OFFERS_WPA2 && (finished || strcmp(name, strong)));
}

// With WPA3 before any with WPA2, which could be forged to get at the password. Then the stronger signal
static bool better(const point_t *p) {
    return !found.channel || (p->way == found.way ? p->dbm > found.dbm : p->way == WPA3);
}

// The access point seems not to know us any more. With WPA3 that is only true if it does not answer encrypted either: everybody can
// send a beacon, or frames that do not open
static void lost(const char *why) {
    printf("%s\n", why);
    if (home.way == WPA3)
        query_begin();
    else
        search();
}

static void beacon(wmac_frame_t *m) {
    const uint8_t *f = wmac_frame(m), *p = f + HEAD + 12, *end = f + m->bytes, *security = NULL, *more = NULL;
    bool ours = false, has_ht = false, has_wmm = false;
    int channel = 0;
    uint32_t rates = 0;
    uint64_t clock;
    if (p > end)
        return;
    memcpy(&clock, f + HEAD, 8);
    if (state != SEARCH && memcmp(f + 10, home.address, 6))  // still from the search
        return;
    bool now = f[HEAD + 11] & 4, anew = state == UP && clock < home.clock;
    last_beacon = radio_us();
    if (state != SEARCH)
        home.clock = clock;
    static int short_slots = -1;
    if (state != SEARCH && now != short_slots) {
        short_slots = now;
        radio_slot(now);
    }
    if (anew)
        lost("the access point has started again");
    if (state != SEARCH)
        return;
    for (; p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1])
        if (p[0] == NAME)
            ours = p[1] == strlen(name) && !memcmp(p + 2, name, p[1]);
        else if (p[0] == CHANNEL && p[1] == 1)
            channel = p[2];
        else if (p[0] == RATES || p[0] == MORE_RATES)
            for (int i = 2; i < 2 + p[1]; i++)  // in 500 kb/s, the highest bit: everybody must know it
                rates |= p[i] == (0x80 | 12) ? 1 : p[i] == (0x80 | 24) ? 2 : p[i] == (0x80 | 48) ? 4 : 0;
        else if (p[0] == RSN)
            security = p;
        else if (p[0] == HT)
            has_ht = true;
        else if (p[0] == VENDOR && p[1] >= sizeof wmm && !memcmp(p + 2, wmm, sizeof wmm))
            has_wmm = true;
        else if (p[0] == RSNX && p[1] <= sizeof found.offer_more - 2)
            more = p;
    if (!ours || channel < 1 || channel > CHANNELS)
        return;
    point_t one = {.channel = channel, .dbm = m->dbm, .basic = rates, .clock = clock,
                     .interval = f[HEAD + 8] | f[HEAD + 9] << 8, .ht = has_ht && has_wmm};
    if (!way_to(security, &one.way)) {
        if (!join_unfit)
            printf("the network is there, but not in a way that we take\n");
        join_unfit = true;
    } else if (better(&one)) {
        found = one;
        memcpy(found.address, f + 10, 6), memcpy(found.offer, security, 2 + security[1]);
        if (more)
            memcpy(found.offer_more, more, 2 + more[1]);
        join_channel = channel, join_dbm = m->dbm;
    }
}

void join_awake(bool on) {
    awake = on;
}

// The access point keeps what comes for us while we sleep, and its beacons say so. Each other frame of ours tells it that we are awake
static void doze(void) {
    doze_wish_t wish = radio_doze_wish();
    if (wish == DOZE_NOTHING || (wish == DOZE_SLEEP && (awake || radio_us() - traffic < QUIET_US)))
        return;
    uint8_t *f = frame(EMPTY);
    f[1] = TO_NET | (wish == DOZE_SLEEP ? SLEEPS : 0);
    radio_send(f, HEAD, true);
    traffic = radio_us();
}

void join_step(void) {
    static int channel;
    uint32_t us = radio_us() - since;
    send_answer();
    block_step();
    if (state == SEARCH && radio_us() - looked > 150000) {
        looked = radio_us();
        bool all = channel == CHANNELS;
        channel = all ? 1 : channel + 1;
        if (all && found.channel)
            approach(&found);
        else
            radio_tune(channel);
    } else if (state == MAKE_KEY) {
        make_key();
    } else if (state == WAIT_SAE) {
        sae_join_t s = sae_join_step();
        if (s == SAE_JOIN_FAILED) {
            say_goodbye();  // the vendor firmware answers the next commit only after that
            search();
        }
        if (s != SAE_JOIN_DONE)
            return;
        wpa_pmk(sae.pmk);
        sae_work_end();
        ask_to_join();
    } else if (state == WAIT_JOIN && come_back) {
        if (us > come_back)
            ask_to_join();
    } else if ((state == WAIT_AUTH || state == WAIT_JOIN) && us > 500000) {
        printf("no answer\n");
        search();
    } else if (state == WAIT_KEYS && us > 3000000) {
        printf("no keys, is the password right?\n");
        search();
    } else if (state == UP && radio_us() - last_beacon > GONE_US && radio_us() - last_packet > GONE_US) {
        printf("the network is gone: last beacon %u ms ago, last packet %u ms ago\n", (unsigned)(radio_us() - last_beacon) / 1000,
               (unsigned)(radio_us() - last_packet) / 1000);
        search();
    } else if (state == UP && !query_step()) {
        printf("the access point has lost our keys\n");
        search();
    } else if (state == UP)
        doze();
}

// ---- receiving ---------------------------------------------------------------------------------

// A change of the keys can go wrong so that the two sides have different ones, and the beacons do not show it. Then frames still
// come, but none that fits
static void look_at_keys(bool fits_now) {
    if (fits_now)
        misfit = false;
    else if (!misfit)
        misfit = true, misfit_since = radio_us();
    else if (radio_us() - misfit_since > GONE_US) {
        misfit = false;
        lost("the keys do not fit any more");
    }
}

// A data frame, and within a traffic class in the order of their numbers
bool block_give(wmac_frame_t *m) {
    uint8_t *f = wmac_frame(m), *p = f + wmac_head(f);
    bool hidden = f[1] & HIDDEN, to_all = f[4] & 1;
    int n = m->bytes - wmac_head(f);
    if (hidden)
        n = ccmp_open(f, m->bytes, m->opened), p += CCMP_HEAD;
    if (hidden && n >= 0) {  // only now it is known who sent it
        last_packet = radio_us();
        if (to_all)
            radio_doze_group(f[1] & FOLLOWS);
        else
            traffic = last_packet;
    }
    bool content = n >= SNAP + 2 && !memcmp(p, snap, SNAP);
    if (content && p[6] == 0x88 && p[7] == 0x8e) {
        if (!to_all)
            about_keys(p + SNAP + 2, n - SNAP - 2, hidden);
        return false;
    }
    if (hidden && !to_all)
        look_at_keys(n >= 0 && !ccmp_before());
    if (!content)
        return false;
    return state == UP && hidden && join_packet(m, p, n);
}

void block_free(wmac_frame_t *m) {
    radio_free(m);
}

static bool got_data(wmac_frame_t *m) {
    const uint8_t *f = wmac_frame(m);
    if ((f[1] & 3) != FROM_NET || f[1] & MORE || f[22] & 15 || m->bytes < wmac_head(f))  // pieces of a frame are not put together
        return false;
    if (!(f[0] & WMAC_QOS) || f[4] & 1)
        return block_give(m);
    // Not taken: 4 more bytes of header (HT control), classes that nobody uses, and several packets in one frame. No key
    // protects that bit, and who sets it in a frame of somebody else makes us believe in packets of his choice (CVE-2020-24588)
    if (f[1] & LONGER || f[HEAD] & 8)
        return false;
    if (f[HEAD] & PACKED) {
        static bool said;
        if (!said)
            printf("the access point sends several packets in one frame, which are not taken\n");
        said = true;
        return false;
    }
    return block_frame(m, f[HEAD] & 7, (f[22] | f[23] << 8) >> 4);
}

// An action frame about aggregates. The answer is protected where management frames are
static void about_blocks(const uint8_t *p, uint32_t n) {
    uint8_t reply[BLOCK_ANSWER];
    uint32_t bytes = block_action(p, n, reply);
    if (!bytes)
        return;
    if (home.way == WPA3)
        send_managed(ACTION, reply, bytes);
    else {
        uint8_t *f = frame(ACTION);
        memcpy(f + HEAD, reply, bytes);
        radio_send(f, HEAD + bytes, true);
    }
}

static void thrown_out(const uint8_t *reason) {
    printf("thrown out, reason %d\n", reason[0] | reason[1] << 8);
    search();
}

// With protection, once the keys are there. Without it anybody can send the same, and then we ask the access point
static void got_managed(wmac_frame_t *m) {
    uint8_t *f = wmac_frame(m), *p = f + HEAD, reply[4];
    bool bye = f[0] == OUT || f[0] == BYE;
    if (f[4] & 1) {
        if (protect_proved(f, m->bytes) && bye)  // others count, too: then none before them is good any more
            thrown_out(p);
        return;
    }
    if (!(f[1] & HIDDEN)) {
        if (bye)
            query_begin();
        return;
    }
    int n = ccmp_open(f, m->bytes, 0);
    p += CCMP_HEAD;
    if (n < 0)
        return;
    last_packet = radio_us();
    if (bye && n >= 2)
        thrown_out(p);
    else if (f[0] == ACTION && query_frame(p, n, reply))
        query_send(reply);
    else if (f[0] == ACTION)
        about_blocks(p, n);
}

// The answer to our request to join. An access point that protects management frames believes that we are still there when we have
// lost our keys. It asks us first, and tells how long that takes
static void asked(const uint8_t *p, const uint8_t *end) {
    enum { COME_BACK = 30, TIME = 3, MOST = 5000 };  // status, kind of time, and the longest one, in 1024 us
    uint32_t status = p[2] | p[3] << 8;
    if (!status) {
        number = (p[4] | p[5] << 8) & 0x3fff;
        go(WAIT_KEYS);
        return;
    }
    printf("refused, status %u\n", (unsigned)status);
    for (p += 6; status == COME_BACK && p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1])
        if (p[0] == WAIT && p[1] == 5 && p[2] == TIME) {
            uint32_t t = p[3] | p[4] << 8 | p[5] << 16 | (uint32_t)p[6] << 24;
            come_back = (t < MOST ? t + 1 : MOST) * 1024;
        }
}

bool join_frame(wmac_frame_t *m) {
    const uint8_t *f = wmac_frame(m), *p = f + HEAD;
    if (state == OFF)
        return false;
    if (f[0] == BEACON)
        beacon(m);
    else if (f[0] == AUTH && state == WAIT_AUTH && m->bytes >= HEAD + 6) {
        if (p[2] == 2 && !p[4] && !p[5])
            ask_to_join();
    } else if (f[0] == AUTH && state == WAIT_SAE)
        sae_join_frame(p, m->bytes - HEAD);
    else if (f[0] == ASKED && state == WAIT_JOIN && m->bytes >= HEAD + 6)
        asked(p, f + m->bytes);
    else if (state == UP && home.way == WPA3 && (f[0] == OUT || f[0] == BYE || f[0] == ACTION))
        got_managed(m);
    else if ((f[0] == OUT || f[0] == BYE) && state > MAKE_KEY && m->bytes >= HEAD + 2)
        thrown_out(p);
    else if (f[0] == ACTION && state == UP && !(f[1] & HIDDEN) && m->bytes >= HEAD)
        about_blocks(p, m->bytes - HEAD);
    else if ((f[0] & 0x4f) == DATA && state >= WAIT_KEYS)
        return got_data(m);
    return false;
}

// ---- for the user --------------------------------------------------------------------------------

void join_begin(const uint8_t address[6]) {
    memcpy(me, address, 6);
}

void join_ht(bool on) {
    ht_wanted = on;
}

bool join_ready(void) {
    return state == UP && !answer.bytes;
}

bool join_send(const uint8_t to[6], const uint8_t *content, uint32_t n) {
    return join_ready() && send_data(to, content, n, true, true);
}

void join_leave(void) {
    if (state > MAKE_KEY)
        say_goodbye();
    search();
    wpa_forget();
    sae_work_forget();
    wipe(password, sizeof password), wipe(key, sizeof key), wipe(&work, sizeof work);
    key_made = finished = false;
    go(OFF);
}

void join_network(const char *n, const char *secret) {
    strncpy(name, n, sizeof name - 1);
    strncpy(password, secret, sizeof password - 1);
    finished = key_made = strlen(password) == 64;
    for (int i = 0; finished && i < 64; i++)
        key[i / 2] = key[i / 2] << 4 | ((password[i] & 15) + (password[i] > '9' ? 9 : 0));
    go(SEARCH);
}

bool join_busy(void) {
    return state == MAKE_KEY || (state == WAIT_SAE && sae_join_busy());
}

bool join_wanted(void) {
    return state != OFF;
}

bool join_up(void) {
    return state == UP;
}
