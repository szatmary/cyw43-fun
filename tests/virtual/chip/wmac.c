// SPDX-License-Identifier: MIT
// The radio of a virtual board, in place of firmware/radio/wmac.c and what is below it: frames go over the socket of
// ../air.h. It decides the same things: who gets an acknowledgement, which frames the MAC opens with its key and which the CPU,
// how often a frame is repeated.
#include "cyw_chip.h"
#include "mac.h"
#include "mac_ccm.h"

enum {
    AROUND = 12,     // what wmac.c counts with a frame: 8 bytes before it, 4 of checksum
    ROOM = 512,      // up to here frames come without the DMA
    OPEN_FROM = 80,  // the MAC opens frames for us from here on
    PROOF = 8,
    HIDDEN = 0x40,   // in the second byte of a frame: it is encrypted
    AGAIN = 8,       // there, too: not the first try
    PLACES = 8,
    TRIES = 8,
    LIFE_US = 500000,
};

wmac_count_t count;
static uint8_t me[6], home[6], channel;
static int8_t power;
static mac_aes_t aes_key;
static uint8_t key_number;
static bool runs;
static wmac_frame_t *next;

static struct {
    air_t message;
    mac_aes_t key;
    bool hidden, fast;
} waiting[PLACES];
static volatile uint32_t waiting_in, waiting_out;
static uint32_t tries, began, number;
static uint32_t sent, takes;  // us: the last one went out then, and is that long on air, with its answer
static bool on_air;  // the first of them, and its answer is missing

static bool same(const uint8_t *a, const uint8_t *b) {
    return !memcmp(a, b, 6);
}

static bool searching(void) {
    static const uint8_t none[6];
    return same(home, none);
}

static bool have_place(void) {
    return next || (next = mac_place());
}

// ---- Receiving -----------------------------------------------------------------------------------

// A frame in `next`, as give() in wmac.c
static void give(const uint8_t *f, bool ours) {
    if (next->bytes < 24 || (f[0] & 0x0c) == 4 || (f[0] & 0x4c) == 0x48)
        return;
    if (searching() ? f[0] != 0x80 : !same(f + 10, home) || same(f + 16, me))
        return;
    if (ours) {
        static uint8_t last[2];
        count.ours_at = cyw_time_us();
        if (f[1] & AGAIN && !memcmp(f + 22, last, 2)) {
            count.again++;
            return;
        }
        memcpy(last, f + 22, 2);
    }
    if (f[0] == 0x80 && !searching())
        count.beacon_at = cyw_time_us();
    mac_take(next);
    next = NULL;
}

// True = it is good, and the sender gets an acknowledgement if it is for us
static bool take(const air_t *m, bool ours) {
    const uint8_t *f = m->data;
    if (!have_place() || m->bytes < 10)
        return false;
    uint32_t bytes = m->bytes + AROUND;
    bool opens = ours && key_number && f[1] & HIDDEN && bytes >= OPEN_FROM && same(f + 10, home);
    if (bytes > ROOM && !opens && (ours || !(searching() || same(f + 10, home)))) {
        count.bad++;
        return false;
    }
    memcpy(next->data, f, m->bytes);
    next->bytes = m->bytes, next->dbm = m->dbm, next->opened = opens ? key_number : 0;
    if (opens && !mac_ccm(&aes_key, next->data, m->bytes - MAC_HEAD - MAC_NUMBER - PROOF, false)) {
        count.bad++;
        return false;
    }
    count.good++;
    return true;
}

static void hear(const air_t *m) {
    bool ours = same(m->data + 4, me);
    if (!ours && !(m->data[4] & 1))
        return;
    bool good = m->channel == channel && take(m, ours);
    if (ours) {
        count.acknowledged += good;
        vb_air_put(&(air_t){.kind = AIR_ANSWER, .channel = channel, .dbm = power, .number = m->number, .acknowledged = good});
    }
    if (good)
        give(next->data, ours);
}

// ---- Sending -------------------------------------------------------------------------------------

uint32_t mac_waiting(void) {
    return waiting_in - waiting_out;
}

bool mac_full(void) {
    return mac_waiting() == PLACES;
}

bool mac_send(const uint8_t *f, uint32_t bytes, bool fast) {
    if (mac_full() || bytes > WMAC_MOST || bytes < 10)
        return false;
    uint32_t i = waiting_in % PLACES;
    air_t *m = &waiting[i].message;
    *m = (air_t){.kind = AIR_FRAME, .bytes = bytes};
    memcpy(m->data, f, bytes);
    waiting[i].hidden = f[1] & HIDDEN, waiting[i].fast = fast;
    waiting[i].key = aes_key;
    __sync_synchronize();
    waiting_in++;
    return true;
}

static void over(bool good) {
    count.lost += !good;
    memset(&waiting[waiting_out % PLACES].key, 0, sizeof waiting->key);
    on_air = false;
    tries = 0;
    waiting_out++;
}

static void answered(bool good) {
    on_air = false;
    if (good)
        over(true);
    else if (tries == TRIES)
        over(false);
}

static bool channel_busy(void) {
    return cyw_time_us() - sent < takes;
}

static bool no_key(const mac_aes_t *k) {  // wiped, see wpa_forget()
    return !(k->schedule[0] | k->schedule[1] | k->schedule[2] | k->schedule[3]);
}

static void transmit(void) {
    uint32_t i = waiting_out % PLACES;
    air_t *m = &waiting[i].message;
    if (!tries) {
        began = cyw_time_us();
        if (waiting[i].hidden && no_key(&waiting[i].key))
            vb_fail("a frame goes out that is encrypted with zeros");
        if (waiting[i].hidden)
            mac_ccm(&waiting[i].key, m->data, m->bytes - MAC_HEAD - MAC_NUMBER - PROOF, true);
    } else if (cyw_time_us() - began > LIFE_US) {
        over(false);
        return;
    }
    if (++tries > 1)
        m->data[1] |= AGAIN;
    m->mbit = !waiting[i].fast || tries > 6 ? 1 : tries > 4 ? 6 : 24;
    m->channel = channel, m->dbm = power, m->number = ++number;
    memcpy(m->address, me, 6);
    count.sent++;
    on_air = true;
    sent = cyw_time_us(), takes = 100 + 8 * m->bytes / m->mbit;
    bool there = vb_air_put(m);
    if (m->data[4] & 1)
        over(true);
    else if (!there)
        answered(false);
}

void mac_poll(void) {
    static air_t m;
    if (!runs)
        return;
    if (vb_air_get(&m)) {
        if (m.kind == AIR_FRAME)
            hear(&m);
        else if (m.kind == AIR_ANSWER && on_air && m.number == number)
            answered(m.acknowledged);
    } else if (!on_air && waiting_in != waiting_out && !channel_busy())
        transmit();
}

// ---- For link.c ----------------------------------------------------------------------------------

int tune(uint32_t to) {
    air_t m = {.kind = AIR_TUNE, .channel = to, .dbm = power};
    memcpy(m.address, me, 6);
    waiting_out = waiting_in, on_air = false, tries = 0;
    memset(waiting, 0, sizeof waiting);
    channel = to;
    vb_air_put(&m);
    return CYW_OK;
}

int start(const uint8_t address[6], int dbm) {
    memcpy(me, address, 6);
    power = dbm;
    runs = true;
    return tune(1);
}

void slot(bool is_short) {}

void join(const uint8_t address[6], uint32_t rates) {
    memcpy(home, address, 6);
    key_number = 0;
}

void key(const uint8_t k[16], uint32_t n) {
    uint32_t was = cyw_lock();
    mac_aes_key(&aes_key, k);
    key_number = n;
    cyw_unlock(was);
}
