#include "join.h"
#include <string.h>
#include "ccmp.h"
#include "../radio/radio.h"
#include "wpa.h"

enum { HEAD = 24, SNAP = 6, CHANNELS = 13 };
enum { BEACON = 0x80, AUTH = 0xb0, ASK = 0x00, ASKED = 0x10, BYE = 0xa0, OUT = 0xc0, DATA = 0x08, EMPTY = 0x48 };
enum { TO_NET = 1, FROM_NET = 2, MORE = 4, FOLLOWS = 0x20, HIDDEN = 0x40 };  // in the second byte of a frame
enum { NAME = 0, RATES = 1, CHANNEL = 3, RSN = 48, MORE_RATES = 50 };  // parts of a beacon

static const uint8_t none[6], snap[SNAP] = {0xaa, 0xaa, 3};
static const uint8_t aes[4] = {0, 0x0f, 0xac, 4}, psk[4] = {0, 0x0f, 0xac, 2};
// What we want: WPA2, AES, a password. The frames to everybody have what the access point uses, AES or TKIP
enum { AES = 4, TKIP = 2, GROUP_CIPHER = 7 };
static uint8_t rsn[22] = {RSN, 20, 1, 0, 0, 0x0f, 0xac, AES, 1, 0, 0,
                          0x0f, 0xac, AES, 1, 0, 0, 0x0f, 0xac, 2};
static uint8_t offer[2 + 255];  // the same of the access point
static uint32_t basic;          // and the rates that everybody must know, for radio_join()

int join_channel, join_dbm;
uint32_t join_times;
static enum { OFF, SEARCH, WAIT_AUTH, WAIT_JOIN, WAIT_KEYS, UP } state;
static uint32_t since, last_beacon, last_packet;  // us. The packet was from the access point, with a good proof
enum { GONE_US = 5000000 };          // without one of them for so long
static bool misfit;                  // the last frame for us did not open, or only with the key before the newest
static uint32_t misfit_since;        // us
static uint64_t last_clock;          // of the access point, in its beacons
static char name[33];
static uint8_t me[6], home[6];  // home: the address of the access point
static bool told;               // that the network is there, but not for us
static uint32_t looked;         // when the last channel was set, us
enum { QUIET_US = 100000 };     // without a packet for so long, then we sleep between the beacons
static uint32_t traffic;        // the last packet to or from us, or when we told that we sleep or are awake, us
static uint32_t number;         // ours at the access point
static uint32_t interval;       // of its beacons, in 1024 us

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
    memcpy(f + 4, home, 6), memcpy(f + 10, me, 6), memcpy(f + 16, to, 6);
}

static uint8_t *frame(uint8_t type) {  // to the access point
    head(buffer, type, home);
    return buffer;
}

void join_head(uint8_t *f, const uint8_t to[6]) {
    traffic = radio_us();
    head(f, DATA, to);
}

static bool send_data(const uint8_t to[6], const uint8_t *content, uint32_t n, bool encrypt,
                      bool fast) {
    uint8_t *f = buffer;
    join_head(f, to);
    memcpy(f + HEAD + (encrypt ? CCMP_HEAD : 0), content, n);
    return radio_send(f, encrypt ? ccmp_seal(f, n) : HEAD + n, fast);
}

// ---- joining -----------------------------------------------------------------------------------

static void search(void) {
    if (state == UP)
        join_link(false);
    memset(home, 0, 6);
    radio_join(none, 0);
    join_channel = 0, join_dbm = -128, told = false;
    answer.bytes = 0;
    go(SEARCH);
}

static void ask_to_join(void) {
    uint8_t *f = frame(ASK), *p = f + HEAD;
    static const uint8_t rates[] = {1,  8,  0x82, 0x84, 0x8b, 0x96, 12,  // 1, 2, 5.5, 11, 6
                                    18, 24, 36,   50,   1,    48};       // 9, 12, 18, 24 Mb/s
    *p++ = 0x11, *p++ = 4;  // encrypted, short slots
    *p++ = 10, *p++ = 0;
    *p++ = NAME, *p++ = strlen(name);
    memcpy(p, name, strlen(name)), p += strlen(name);
    memcpy(p, rates, sizeof rates), p += sizeof rates;
    rsn[GROUP_CIPHER] = offer[GROUP_CIPHER];
    memcpy(p, rsn, sizeof rsn), p += sizeof rsn;
    wpa_begin(home, me, rsn, offer);
    go(WAIT_JOIN);
    radio_send(f, p - f, false);
}

// The new key comes after it in the queue: until then the access point has only the one before
static void send_answer(void) {
    if (!answer.bytes)
        return;
    if (!ccmp_answer(answer.before)) {  // the access point has the newest key, so it needs no answer any more
        answer.bytes = 0;
        return;
    }
    bool sent = send_data(home, answer.content, answer.bytes, answer.hidden, false);  // as it asked: without encryption it may have no keys yet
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
        radio_doze(number, interval);
        printf("joined on channel %d, %d dBm\n", join_channel, join_dbm);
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

// Does the network take what we want? It may offer more, and it must not insist on protected management frames
static bool fits(const uint8_t *p, uint32_t n) {
    if (n < 8 || memcmp(p + 2, aes, 3) || (p[5] != AES && p[5] != TKIP))
        return false;
    uint32_t at = 6;
    for (int k = 0; k < 2; k++) {
        if (at + 2 > n)
            return false;
        uint32_t count = p[at] | p[at + 1] << 8;
        bool ok = false;
        at += 2;
        if (count > 8 || at + 4 * count > n)
            return false;
        for (; count; count--, at += 4)
            ok |= !memcmp(p + at, k ? psk : aes, 4);
        if (!ok)
            return false;
    }
    return at + 2 > n || !(p[at] & 0x40);
}

static void beacon(const wmac_frame_t *m) {
    const uint8_t *p = m->data + HEAD + 12, *end = m->data + m->bytes, *security = NULL;
    bool ours = false;
    int channel = 0;
    uint32_t rates = 0;
    uint64_t clock;
    if (p > end)
        return;
    memcpy(&clock, m->data + HEAD, 8);
    if (state != SEARCH && memcmp(m->data + 10, home, 6))  // still from the search
        return;
    bool now = m->data[HEAD + 11] & 4, anew = state == UP && clock < last_clock;
    last_beacon = radio_us();
    if (state != SEARCH)
        last_clock = clock;
    static int short_slots = -1;
    if (state != SEARCH && now != short_slots) {
        short_slots = now;
        radio_slot(now);
    }
    if (anew) {  // it does not know us any more
        printf("the access point has started again\n");
        search();
    }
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
    if (!ours || channel < 1 || channel > CHANNELS)
        return;
    if (!security || !fits(security + 2, security[1])) {
        if (!told)
            printf("the network is there, but not with a password, WPA2 and AES\n");
        told = true;
    } else if (m->dbm > join_dbm) {
        join_dbm = m->dbm, join_channel = channel, basic = rates, last_clock = clock;
        interval = m->data[HEAD + 8] | m->data[HEAD + 9] << 8;
        memcpy(home, m->data + 10, 6), memcpy(offer, security, 2 + security[1]);
    }
}

// The access point keeps what comes for us while we sleep, and its beacons say so. Each other frame of ours tells it that we are awake
static void doze(void) {
    doze_wish_t wish = radio_doze_wish();
    if (wish == DOZE_NOTHING || (wish == DOZE_SLEEP && radio_us() - traffic < QUIET_US))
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
    if (state == SEARCH && radio_us() - looked > 150000) {
        looked = radio_us();
        bool all = channel == CHANNELS;
        channel = all ? 1 : channel + 1;
        if (all && join_channel) {
            radio_tune(join_channel);
            radio_join(home, basic);
            uint8_t *f = frame(AUTH);
            memset(f + HEAD, 0, 6), f[HEAD + 2] = 1;  // open, first message
            go(WAIT_AUTH);
            radio_send(f, HEAD + 6, false);
        } else
            radio_tune(channel);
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
        printf("the keys do not fit any more\n");
        search();
    }
}

static bool got_data(wmac_frame_t *m) {
    uint8_t *f = m->data, *p = f + HEAD;
    bool hidden = f[1] & HIDDEN, to_all = f[4] & 1;
    int n = m->bytes - HEAD;
    if ((f[1] & 3) != FROM_NET || f[1] & MORE || f[22] & 15)  // pieces of a frame are not put together
        return false;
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

bool join_frame(wmac_frame_t *m) {
    const uint8_t *f = m->data, *p = f + HEAD;
    if (state == OFF)
        return false;
    if (f[0] == BEACON)
        beacon(m);
    else if (f[0] == AUTH && state == WAIT_AUTH && m->bytes >= HEAD + 6) {
        if (p[2] == 2 && !p[4] && !p[5])
            ask_to_join();
    } else if (f[0] == ASKED && state == WAIT_JOIN && m->bytes >= HEAD + 6) {
        if (!p[2] && !p[3])
            number = (p[4] | p[5] << 8) & 0x3fff, go(WAIT_KEYS);
        else
            printf("refused, status %d\n", p[2] | p[3] << 8);
    } else if ((f[0] == OUT || f[0] == BYE) && state > SEARCH && m->bytes >= HEAD + 2) {
        printf("thrown out, reason %d\n", p[0] | p[1] << 8);
        search();
    } else if ((f[0] & 0xcf) == DATA && state >= WAIT_KEYS)
        return got_data(m);
    return false;
}

// ---- for the user --------------------------------------------------------------------------------

void join_begin(const uint8_t address[6]) {
    memcpy(me, address, 6);
}

bool join_ready(void) {
    return state == UP && !answer.bytes;
}

bool join_send(const uint8_t to[6], const uint8_t *content, uint32_t n) {
    return join_ready() && send_data(to, content, n, true, true);
}

void join_leave(void) {
    if (state > SEARCH) {
        uint8_t *f = frame(BYE);
        f[HEAD] = 8, f[HEAD + 1] = 0;
        radio_send(f, HEAD + 2, false);
        looked = radio_us();  // it goes out before the radio changes the channel
    }
    search();
    wpa_forget();
    go(OFF);
}

void join_network(const char *n) {
    strncpy(name, n, sizeof name - 1);
    go(SEARCH);
}

bool join_up(void) {
    return state == UP;
}
