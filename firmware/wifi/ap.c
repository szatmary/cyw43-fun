// SPDX-License-Identifier: MIT
#include "ap.h"
#include <string.h>
#include "ccmp.h"
#include "parts.h"
#include "wipe.h"
#include "wpa_ap.h"
#include "../radio/mac.h"
#include "../radio/radio.h"
#include "../radio/vendor_tables.h"

enum { FOUND = 0x50, ASK_AGAIN = 0x20, ASKED_AGAIN = 0x30 };  // more types: who asked for networks gets this; a station comes back
enum { WAITING = 5, ERP = 42 };                               // more parts: which stations have to fetch something; for 802.11g
enum { FULL = 17, NOT_THIS_WAY = 13, NOT_THIS_NAME = 1, NOT_THIS_RSN = 40 };  // why a station is not let in
enum { WE_LEAVE = 3, SILENT = 4, NOT_IN = 7, NO_KEYS = 15 };                  // why we send it away
enum { KEYS_US = 1000000, KEYS_TRIES = 4 };      // for an answer about keys
enum { SILENT_US = 60000000, PATIENCE_US = 10000000 };  // then it is asked if it is there, and how long it has to answer
enum { CLOSE_US = 250000 };                      // for the goodbye: with stations that sleep it waits for a beacon

static enum { OFF, OPENED, CLOSING } state;
static uint32_t since;  // CLOSING, us
static uint8_t me[6], channel;
static const uint8_t everybody[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, nobody[6];
static char name[33];
static bool secret;  // with a password
static struct {
    uint8_t address[6];
    enum { GONE, ASKS, IN } state;  // ASKS: the keys are not there yet
    uint8_t tries;   // ASKS: of the message that waits for an answer. IN: it was asked if it is there
    uint32_t next;   // ASKS: when that is sent again, us
    wpa_station_t wpa;
} stations[STATIONS];

static uint8_t buffer[AP_BEFORE + 2 + 256] __attribute__((aligned(4)));  // for frames of our own

static uint32_t find(const uint8_t address[6]) {  // STATIONS = is not there
    uint32_t i = 0;
    while (i < STATIONS && (stations[i].state == GONE || memcmp(stations[i].address, address, 6)))
        i++;
    return i;
}

// ---- sending -----------------------------------------------------------------------------------

static void head(uint8_t *f, uint8_t type, const uint8_t to[6], const uint8_t from[6]) {
    memset(f, 0, HEAD);
    f[0] = type, f[1] = (type & 0x0c) == DATA ? FROM_NET : 0;
    memcpy(f + 4, to, 6), memcpy(f + 10, me, 6), memcpy(f + 16, from, 6);
}

static uint8_t *frame(uint8_t type, const uint8_t to[6]) {
    head(buffer, type, to, me);
    return buffer;
}

static uint8_t *two(uint8_t *p, uint32_t v) {
    *p++ = v, *p++ = v >> 8;
    return p;
}

static bool send_data(const uint8_t to[6], const uint8_t from[6], uint8_t *content, uint32_t n, uint32_t who, bool hidden) {
    uint8_t a[6], b[6], *f = content - SNAP - HEAD - (hidden ? CCMP_HEAD : 0);
    memcpy(a, to, 6), memcpy(b, from, 6);  // they may be where the header goes
    head(f, DATA, a, b);
    memcpy(content - SNAP, snap, SNAP);
    return radio_send(f, hidden ? ccmp_seal_for(who, f, SNAP + n) : HEAD + SNAP + n, hidden || !secret);
}

bool ap_send(const uint8_t to[6], const uint8_t from[6], uint8_t *content, uint32_t n) {
    uint8_t there[STATIONS][6];
    bool all = to[0] & 1;
    uint32_t who = all ? EVERYBODY : find(to);
    if (state != OPENED || (!all && (who == STATIONS || stations[who].state != IN)))
        return false;
    if (all && !ap_stations(there))
        return true;  // nobody is there
    return send_data(to, from, content, n, who, secret);
}

static void send_away(const uint8_t to[6], uint32_t reason) {
    uint8_t *f = frame(OUT, to);
    radio_send(f, two(f + HEAD, reason) - f, false);
}

static void forget(uint32_t i) {
    wipe(&stations[i], sizeof stations[i]);
    mac_station(i, nobody, 0, 0);
}

static void throw_out(uint32_t i, uint32_t reason) {
    uint8_t address[6];
    memcpy(address, stations[i].address, 6);
    forget(i);  // first, or the frame would wait until it is awake, and go with it
    send_away(address, reason);
}

// ---- the beacon --------------------------------------------------------------------------------

// What a beacon says, and the answer to who asks for networks. Returns its end, and where the two bytes about waiting frames are
static uint8_t *about_us(uint8_t *p, uint8_t **waiting) {
    uint32_t n = strlen(name);
    uint64_t t = mac_clock();
    memcpy(p, &t, 8);
    p = two(p + 8, 100);                         // 102.4 ms, as in wmac.c
    p = two(p, 0x401 | (secret ? 0x10 : 0));     // an access point with short slots, and with a password
    *p++ = NAME, *p++ = n, memcpy(p, name, n), p += n;
    memcpy(p, our_rates, RATES_FIRST), p += RATES_FIRST;
    *p++ = CHANNEL, *p++ = 1, *p++ = channel;
    if (waiting) {
        *p++ = WAITING, *p++ = 4, *p++ = 0, *p++ = 1;  // the frames to everybody come after each beacon
        *waiting = p;
        p = two(p, 0);
    }
    *p++ = ERP, *p++ = 1, *p++ = 0;
    memcpy(p, our_rates + RATES_FIRST, RATES_BYTES - RATES_FIRST), p += RATES_BYTES - RATES_FIRST;
    if (secret)
        memcpy(p, our_rsn, RSN_BYTES), p += RSN_BYTES;
    return p;
}

// ---- who comes in ------------------------------------------------------------------------------

static const uint8_t *part(const uint8_t *p, const uint8_t *end, uint8_t number) {  // NULL = it is not there
    for (; p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1])
        if (p[0] == number)
            return p;
    return NULL;
}

static bool is_name(const uint8_t *p) {
    return p && p[1] == strlen(name) && !memcmp(p + 2, name, p[1]);
}

static void searches(const wmac_frame_t *m) {
    const uint8_t *p = part(m->data + HEAD, m->data + m->bytes, NAME);
    if (!p || (p[1] && !is_name(p)))
        return;
    uint8_t *f = frame(FOUND, m->data + 10);
    radio_send(f, about_us(f + HEAD, NULL) - f, false);
}

static void logs_in(const wmac_frame_t *m) {  // everybody may, the password comes later
    const uint8_t *p = m->data + HEAD;
    if (m->bytes < HEAD + 6 || p[2] != 1 || p[3])
        return;
    bool open = !p[0] && !p[1];
    uint8_t *f = frame(AUTH, m->data + 10), *to = two(f + HEAD, p[0] | p[1] << 8);
    radio_send(f, two(two(to, 2), open ? 0 : NOT_THIS_WAY) - f, false);
}

static void ask_for_keys(uint32_t i) {
    uint8_t *content = buffer + AP_BEFORE;
    content[0] = 0x88, content[1] = 0x8e;
    uint32_t n = 2 + wpa_ap_ask(&stations[i].wpa, content + 2, ccmp_sent(EVERYBODY));
    if (!send_data(stations[i].address, me, content, n, i, false))
        return;  // next time
    stations[i].tries++;
    stations[i].next = radio_us() + KEYS_US;
}

static uint32_t let_in(const uint8_t address[6], const uint8_t *p, const uint8_t *end, int dbm, uint32_t *at) {  // 0 = yes
    const uint8_t *rsn = part(p, end, RSN), *slow = part(p, end, RATES), *fast = part(p, end, MORE_RATES);
    rates_t rates = {0};
    uint32_t i = find(address);
    if (!is_name(part(p, end, NAME)))
        return NOT_THIS_NAME;
    if (secret && (!rsn || rsn[1] < 6 || rsn[2 + 5] != AES || !(rsn_offers(rsn + 2, rsn[1]) & OFFERS_WPA2)))
        return NOT_THIS_RSN;
    for (uint32_t k = 0; i == STATIONS && k < STATIONS; k++)
        if (stations[k].state == GONE)
            i = k;
    if (i == STATIONS)
        return FULL;
    if (secret && !wpa_ap_station(&stations[i].wpa, rsn))
        return NOT_THIS_RSN;
    if (slow)
        add_rates(&rates, slow);
    if (fast)
        add_rates(&rates, fast);
    memcpy(stations[i].address, address, 6);
    stations[i].state = secret ? ASKS : IN;
    stations[i].tries = 0, stations[i].next = radio_us();
    mac_station(i, address, rates.known, dbm);
    *at = i;
    return 0;
}

static void asks_to_join(const wmac_frame_t *m) {
    const uint8_t *from = m->data + 10, *p = m->data + HEAD + 4, *end = m->data + m->bytes;
    bool again = m->data[0] == ASK_AGAIN;
    uint32_t i = 0, why = let_in(from, p + (again ? 6 : 0), end, m->dbm, &i);
    uint8_t *f = frame(again ? ASKED_AGAIN : ASKED, from), *to = two(f + HEAD, 0x401 | (secret ? 0x10 : 0));
    to = two(two(to, why), why ? 0 : 0xc000 | (i + 1));
    memcpy(to, our_rates, RATES_BYTES);
    radio_send(f, to + RATES_BYTES - f, false);
}

static void about_keys(uint32_t i, const uint8_t *p, uint32_t n) {
    if (!wpa_ap_answer(&stations[i].wpa, stations[i].address, p, n))
        return;
    if (stations[i].wpa.state == KEYS_THERE) {
        ccmp_station_key(i, stations[i].wpa.keys + 32);
        stations[i].state = IN, stations[i].tries = 0;
    } else {
        stations[i].tries = 0, stations[i].next = radio_us();
    }
}

// ---- receiving ---------------------------------------------------------------------------------

static bool got_data(wmac_frame_t *m) {
    static uint32_t told;
    uint8_t *f = m->data, *p = f + HEAD, to[6], from[6];
    uint32_t i = find(f + 10);
    bool hidden = f[1] & HIDDEN;
    int n = m->bytes - HEAD;
    if ((f[1] & 3) != TO_NET || f[1] & MORE || f[22] & 15)  // pieces of a frame are not put together
        return false;
    if (i == STATIONS) {  // it takes us for another one, or for the one before our last start
        if (radio_us() - told > 1000000) {
            told = radio_us();
            send_away(f + 10, NOT_IN);
        }
        return false;
    }
    if (hidden)
        n = ccmp_open_from(i, f, m->bytes, m->opened), p += CCMP_HEAD;
    if (n < SNAP + 2 || memcmp(p, snap, SNAP))
        return false;
    p += SNAP, n -= SNAP;
    if (p[0] == 0x88 && p[1] == 0x8e) {
        if (stations[i].state == ASKS)
            about_keys(i, p + 2, n - 2);
        return false;
    }
    if (stations[i].state != IN || hidden != secret)
        return false;
    memcpy(to, f + 16, 6), memcpy(from, f + 10, 6);
    if (memcmp(to, me, 6))  // for another station, or for all
        ap_send(to, from, p, n);
    return (to[0] & 1 || !memcmp(to, me, 6)) && ap_packet(m, to, from, p, n);
}

bool ap_frame(wmac_frame_t *m) {
    const uint8_t *f = m->data;
    uint32_t i = find(f + 10);
    if (state != OPENED)
        return false;
    if (f[0] == SEARCHES)
        searches(m);
    else if (f[0] == AUTH)
        logs_in(m);
    else if (f[0] == ASK || f[0] == ASK_AGAIN)
        asks_to_join(m);
    else if ((f[0] == BYE || f[0] == OUT) && i < STATIONS)
        forget(i);
    else if ((f[0] & 0xcf) == DATA)
        return got_data(m);
    return false;
}

// ---- for the user --------------------------------------------------------------------------------

static void step(uint32_t i) {
    uint32_t seen = mac_seen(i), t = radio_us(), silent = t - seen;  // in this order: the interrupt may see it in between
    if (stations[i].state == ASKS && (int32_t)(t - stations[i].next) >= 0) {
        if (stations[i].tries == KEYS_TRIES)
            throw_out(i, NO_KEYS);
        else
            ask_for_keys(i);
    } else if (stations[i].state == IN && silent > SILENT_US) {
        if (silent > SILENT_US + PATIENCE_US)
            throw_out(i, SILENT);
        else if (!stations[i].tries)  // its acknowledgement is enough
            stations[i].tries = radio_send(frame(EMPTY, stations[i].address), HEAD, false);
    } else if (stations[i].state == IN)
        stations[i].tries = 0;
}

void ap_step(void) {
    for (uint32_t i = 0; state == OPENED && i < STATIONS; i++)
        step(i);
    if (state == CLOSING && radio_us() - since > CLOSE_US) {
        mac_serve(NULL, 0, 0);
        mac_rest(true);
        ccmp_forget();
        state = OFF;
    }
}

bool ap_open(const uint8_t address[6], const char *n, const uint8_t *key, uint32_t on) {
    uint8_t *f, *waiting;
    if (state != OFF || on < 1 || on > CYW_CHANNEL_LAST || !*n || strlen(n) >= sizeof name)
        return false;
    strcpy(name, n);
    memcpy(me, address, 6);
    channel = on, secret = key;
    memset(stations, 0, sizeof stations);
    radio_tune(channel);
    radio_slot(true);
    mac_rest(false);
    f = frame(BEACON, everybody);
    uint32_t bytes = about_us(f + HEAD, &waiting) - f;
    mac_serve(f, bytes, waiting - f);
    ccmp_forget();
    if (secret) {
        wpa_ap_begin(me, key);
        ccmp_station_key(EVERYBODY, wpa_ap_group_key());
    }
    state = OPENED;
    return true;
}

void ap_close(void) {
    if (state != OPENED)
        return;
    for (int i = 0; i < 2; i++)  // nobody acknowledges it
        send_away(everybody, WE_LEAVE);
    wipe(stations, sizeof stations);
    wpa_ap_end();
    since = radio_us();
    state = CLOSING;
}

bool ap_on(void) {
    return state != OFF;
}

uint32_t ap_stations(uint8_t (*list)[6]) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < STATIONS; i++)
        if (stations[i].state == IN)
            memcpy(list[n++], stations[i].address, 6);
    return n;
}
