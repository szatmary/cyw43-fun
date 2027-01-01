// For tests/ht.py: 802.11n (HT) frames without firmware and without microcode, see docs/80211n.md. One board sends what
// the PC has made, PLCP header and all; another one tells what its PHY and MAC make of it. Answers nobody
#include <string.h>
#include "cyw_rx.h"
#include "ht_frames.h"
#include "wifi_mac.h"

enum { BUFFER = 0x100, ROOM = 512, HEAD = 8 };
enum { SIGNAL = MAC_RX_STATUS_SIGNAL_M, HEADER = MAC_RX_STATUS_HEADER_M };
enum { ELSEWHERE = 16384 };  // in the sample memory

CYW_QUEUE(heard_t, heard, 128);
CYW_SHARED(uint32_t, frame[MOST / 4]);      // to send, from its PLCP header on
CYW_SHARED(uint32_t, aired[5]);             // times on air, cycles on air: shortest, longest; words written meanwhile, wrong ones
CYW_SHARED(uint32_t, kinds[16]);           // frames of everybody by RX_KIND: all, good
CYW_SHARED(part_t, parts[PARTS]);           // of the last aggregate of `watch` bytes
CYW_SHARED(uint32_t, steps[3 * STEPS]);     // the same: cycles, RX_STATUS and RX_BYTES, RX_KIND and RX_PART
CYW_SHARED(uint32_t, step_count);
CYW_SHARED(uint32_t, part_count);
CYW_SHARED(uint32_t, watch);
CYW_SHARED(uint32_t, all);                  // 1 = PLCP header and state of every frame, without its contents
CYW_SHARED(network_t, network);             // our access point, ht.py writes it at run time
static uint32_t tuned, allowed;             // channels; allowed: named by a beacon of `network`, 0 = none yet
static uint32_t room[(CYW_RX_FRAME + MOST) / 4] __attribute__((aligned(16)));
static uint32_t crcs[256];
static bool listens;

static uint32_t crc(const uint8_t *p, uint32_t bytes) {
    uint32_t c = ~0u;
    while (bytes--)
        c = c >> 8 ^ crcs[(c ^ *p++) & 255];
    return c;
}

static void from_shared(uint32_t *to, uint32_t bytes) {
    for (uint32_t i = 0; i < (bytes + 3) / 4; i++) {
        REG32(MAC_MEM_ADDR) = 0x10000 | (BUFFER / 2 + i);
        to[i] = REG32(MAC_MEM_DATA);
    }
}

static uint32_t length(const uint8_t *p, uint32_t kind) {  // with the checksum
    if (kind == 2)
        return p[1] | p[2] << 8;
    if (kind == 1)
        return (p[0] | p[1] << 8 | p[2] << 16) >> 5 & 0xfff;
    return (p[2] | p[3] << 8) * p[0] / 80 - (p[0] == 110 && p[1] & 0x80);
}

static void store(void) {
    REG16(MAC_RX_TO) = BUFFER;
    REG16(MAC_RX_MOST) = ROOM;
    REG16(MAC_RX_QUEUE) = 0x40;
}

static uint32_t note(bool on) {  // one line of `steps` if something changed; returns the status
    uint32_t s = REG16(MAC_RX_STATUS), a = s << 16 | REG16(MAC_RX_BYTES), b = (uint32_t)REG16(MAC_RX_KIND) << 16 | REG16(MAC_RX_PART);
    uint32_t *p = steps + 3 * step_count;
    if (on && step_count < STEPS && (!step_count || p[-2] != a || p[-1] != b))
        p[0] = cyw_cycles(), p[1] = a, p[2] = b, step_count++;
    return s;
}

// The parts of an aggregate, each up to ROOM bytes
static void in_parts(bool on, uint32_t t) {
    if (on)
        step_count = part_count = 0;
    for (uint32_t n = 0; cyw_time_us() - t < 6000; n++) {
        uint32_t s, l;
        do
            s = note(on);
        while (REG16(MAC_RX_PART) & 0x8000 && s & SIGNAL && cyw_time_us() - t < 6000);
        if (!(s & SIGNAL))
            break;
        l = REG16(MAC_RX_PART) & 0xfff;
        REG16(MAC_RX_EXPECT) = l;
        do
            s = note(on);
        while (REG16(MAC_RX_BYTES) < l && !(s & 0xc000) && s & SIGNAL && cyw_time_us() - t < 6000);
        note(on);
        if (on && n < PARTS) {
            part_t *p = &parts[n];
            p->length = l, p->bytes = REG16(MAC_RX_BYTES), p->status = s, p->kind = REG16(MAC_RX_KIND);
            from_shared((uint32_t *)p->raw, sizeof p->raw);
            part_count = n + 1;
        }
        mac_drop();
        REG16(MAC_RX_QUEUE) = 0x40;
    }
    REG16(MAC_RX_EXPECT) = 0;
}

// Our access point says with a beacon which channel it is on
static void learn(const uint8_t *f, uint32_t bytes) {
    const uint8_t *e = f + 36, *end = f + bytes - 4;
    bool name = false;
    if (f[0] != 0x80 || memcmp(f + 16, network.id, 6) || !network.name_bytes)
        return;
    for (; e + 2 <= end && e + 2 + e[1] <= end; e += 2 + e[1]) {
        if (e[0] == 0)
            name = e[1] == network.name_bytes && !memcmp(e + 2, network.name, e[1]);
        if (e[0] == 3 && e[1] == 1 && name)
            allowed = e[2] >= 1 && e[2] <= 11 ? e[2] : 0;
    }
}

// The only place that starts the transmitter, and only on the channel of our access point
static bool go(uint32_t control) {
    if (!allowed || tuned != allowed) {
        REG16(MAC_TX_MOVE) = 0;
        return false;
    }
    REG16(MAC_TX_CONTROL) = control;
    return true;
}

static void hear(void) {
    static uint32_t w[ROOM / 4];
    heard_t h;
    uint32_t t = cyw_time_us(), s;
    while (((s = REG16(MAC_RX_STATUS)) & (SIGNAL | HEADER)) == SIGNAL) {
    }
    if (!(s & SIGNAL))
        return;
    store();
    while (REG16(MAC_RX_BYTES) < 8 && REG16(MAC_RX_STATUS) & SIGNAL) {
    }
    from_shared(w, 8);
    h.us = t, h.kind = REG16(MAC_RX_KIND), h.part = REG16(MAC_RX_PART);
    memcpy(h.plcp, (uint8_t *)w + 2, 6);
    uint32_t kind = h.kind >> 10 & 7, bytes = length(h.plcp, kind), got;
    if (kind == 2 && h.plcp[3] & 8) {
        in_parts(!watch || watch == bytes, t);
        kinds[2 * kind]++;
        mac_drop();
        return;
    }
    bool dma = HEAD + bytes > ROOM && bytes <= MOST;
    while (dma && REG16(MAC_RX_BYTES) < 48 && REG16(MAC_RX_STATUS) & SIGNAL) {
    }
    if (dma)
        cyw_rx_go_on();
    while (REG16(MAC_RX_STATUS) & SIGNAL && cyw_time_us() - t < 25000) {
    }
    h.status = REG16(MAC_RX_STATUS), h.bytes = REG16(MAC_RX_BYTES);
    h.dbm = REG16(MAC_RX_RSSI);
    const uint8_t *f = (const uint8_t *)w + HEAD;
    h.good = false;
    if (dma) {
        cyw_rx_end();
        for (got = cyw_time_us(); !cyw_rx_there() && cyw_time_us() - got < 80;) {
        }
        if (cyw_time_us() - got < 80)
            f = (const uint8_t *)room + CYW_RX_FRAME;
        else
            cyw_rx_start(room, sizeof room);
    } else if (HEAD + bytes <= ROOM)
        from_shared(w, HEAD + bytes);
    if (bytes >= 14 && bytes <= MOST)
        h.good = crc(f, bytes) == 0xdebb20e3;
    mac_drop();
    memcpy(h.head, f, sizeof h.head);
    if (h.good)
        learn(f, bytes);
    kinds[2 * kind]++;
    kinds[2 * kind + 1] += h.good;
    // Of others only beacons, to find our access point
    bool ours = h.good && (f[0] == 0x80 || (f[10] == 2 && f[11] == 'H'));
    if (!ours)
        memset(h.head, 0, sizeof h.head);
    if (ours || all)
        cyw_push(heard, &h);
}

static int to(uint32_t channel) {
    tuned = allowed = 0;
    int e = cyw_radio_tune(2407 + 5 * channel);
    mac_drop();
    if (e < 0)
        return e;
    tuned = channel;
    return CYW_OK;
}

CYW_CALL(int, start, uint32_t channel, int dbm) {
    int e = cyw_radio_start();
    if (e)
        return e;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t v = i;
        for (int k = 0; k < 8; k++)
            v = v >> 1 ^ (v & 1 ? 0xedb88320u : 0);
        crcs[i] = v;
    }
    cyw_rx_start(room, sizeof room);
    mac_setup();
    mac_timing();
    cyw_radio_power(dbm > 10 ? 10 : dbm);
    e = to(channel);
    listens = e >= 0;
    return e;
}

CYW_CALL(void, power, int dbm) {
    cyw_radio_power(dbm > 10 ? 10 : dbm);
}

CYW_CALL(int, tune, uint32_t channel) {
    return to(channel);
}

static void watch_air(void) {  // lines of `steps`: cycles, TX_STATUS and TX_MOVE, TX_PARTS and TX_BYTES
    step_count = 0;
    for (uint32_t t = cyw_time_us(), s; cyw_time_us() - t < 3000;) {
        s = REG16(MAC_TX_STATUS);
        uint32_t a = s << 16 | REG16(MAC_TX_MOVE), b = (uint32_t)REG16(MAC_TX_PARTS) << 16 | REG16(MAC_TX_BYTES);
        uint32_t *p = steps + 3 * step_count;
        if (step_count < STEPS && (!step_count || p[-2] != a || p[-1] != b))
            p[0] = cyw_cycles(), p[1] = a, p[2] = b, step_count++;
        if (!(s & MAC_TX_STATUS_ON_AIR_M))
            break;
    }
}

// `frame`, count times, each when the channel is free. Returns how often, -1 = not allowed on this channel
CYW_CALL(int, send, const send_t *s) {
    aired[0] = aired[2] = aired[3] = aired[4] = 0, aired[1] = ~0u;
    REG16(MAC_TX_REPLACE_LOW) = s->word && s->word < 16 ? 1 << s->word : 0;
    if (s->word)
        REG16(MAC_TX_WORD_BITS + 2 * s->word) = 0xffff;
    REG16(MAC_TX_REPLACE_HIGH) = s->word >= 16 ? 1 << (s->word - 16) : 0;
    mac_put(0, frame, 6 + s->bytes);
    for (uint32_t n = 0; n < s->count; n++) {
        uint32_t t = cyw_time_us();
        mac_backoff(1);
        do {
            do
                if (REG16(MAC_RX_STATUS) & SIGNAL)
                    hear();
            while (REG16(MAC_BACKOFF) && cyw_time_us() - t < 50000);
            mac_ready(0, 6 + s->bytes, true, s->ofdm);
            REG16(MAC_TX_RATE) = s->rate;
            REG16(MAC_TX_LSIG) = s->lsig;
            if (s->word)
                REG16(MAC_TX_WORD + 2 * s->word) = 0x1111;
            if (s->late_us)
                REG16(MAC_TX_MOVE) = 0;
            if (!go(s->control))
                return -1;
            uint32_t a = cyw_time_us(), c;
            if (s->late_us) {
                cyw_wait_us(s->late_us);
                REG16(MAC_TX_MOVE) = 0x826;
            }
            while (!(REG16(MAC_TX_STATUS) & MAC_TX_STATUS_ON_AIR_M) && cyw_time_us() - a < 20) {
            }
            if (!(REG16(MAC_TX_STATUS) & MAC_TX_STATUS_ON_AIR_M)) {
                REG16(MAC_TX_CONTROL) = 0;
                continue;
            }
            c = cyw_cycles();
            if (s->trace && !n)
                watch_air();
            uint32_t k = 0;
            for (; s->busy && k < 1000 && REG16(MAC_TX_STATUS) & MAC_TX_STATUS_ON_AIR_M; k++) {
                REG32(MAC_SAMPLE_ADDR) = ELSEWHERE + 4 * k;
                REG32(MAC_SAMPLE_DATA) = n * 0x10001 ^ k * 0x9e3779b9;
            }
            aired[3] += k;
            while (REG16(MAC_TX_STATUS) & MAC_TX_STATUS_ON_AIR_M && cyw_time_us() - a < 20000) {
            }
            c = cyw_cycles() - c;
            while (k--) {
                REG32(MAC_SAMPLE_ADDR) = ELSEWHERE + 4 * k;
                aired[4] += REG32(MAC_SAMPLE_DATA) != (n * 0x10001 ^ k * 0x9e3779b9);
            }
            aired[0]++;
            aired[1] = c < aired[1] ? c : aired[1], aired[2] = c > aired[2] ? c : aired[2];
            break;
        } while (cyw_time_us() - t < 50000);
        cyw_wait_us(s->gap_us);
    }
    REG16(MAC_TX_LSIG) = 0;
    REG16(MAC_TX_REPLACE_LOW) = REG16(MAC_TX_REPLACE_HIGH) = 0;
    return aired[0];
}

static void part(const send_parts_t *s, uint32_t i) {  // the MAC puts the delimiter before it and the checksum behind it
    REG16(MAC_TX_MOVE) = 0;
    REG16(MAC_TX_PARTS) = (i ? 3 : 0x802) | (i + 1 < s->parts ? 8 : 0);
    REG16(MAC_TX_PART_LENGTH) = (s->bytes[i] - 6 + 4) << 4;
    REG16(MAC_TX_FROM) = s->at[i] / 4;
    REG16(MAC_TX_BYTES) = s->bytes[i];
    REG16(MAC_TX_MOVE) = 0x826;
}

// An aggregate that the MAC puts together from frames in the sample memory
CYW_CALL(int, send_parts, const send_parts_t *s) {
    aired[0] = aired[2] = 0, aired[1] = ~0u;
    for (uint32_t i = 0; i < s->parts; i++)
        mac_put(s->at[i], frame + s->at[i] / 4, s->bytes[i]);
    for (uint32_t n = 0; n < s->count; n++) {
        uint32_t t = cyw_time_us(), a, lock;
        mac_backoff(1);
        do {
            if (REG16(MAC_RX_STATUS) & SIGNAL)
                hear();
        } while (REG16(MAC_BACKOFF) && cyw_time_us() - t < 50000);
        lock = cyw_lock();
        REG16(MAC_TX_CONTROL) = 0;
        REG16(MAC_TX_RATE) = s->rate;
        REG16(MAC_TX_OFDM) = s->ofdm;
        REG16(MAC_TX_LSIG) = s->lsig;
        part(s, 0);
        if (!go(MAC_TX_CONTROL_START_M | MAC_TX_CONTROL_LISTEN_M | MAC_TX_CONTROL_CHECKSUM_M)) {
            cyw_unlock(lock);
            return -1;
        }
        for (a = cyw_time_us(); !(REG16(MAC_TX_STATUS) & MAC_TX_STATUS_ON_AIR_M) && cyw_time_us() - a < 20;) {
        }
        if (REG16(MAC_TX_STATUS) & MAC_TX_STATUS_ON_AIR_M) {
            uint32_t c = cyw_cycles();
            for (uint32_t i = 1; i < s->parts; i++) {
                while (cyw_cycles() - c < 96u * s->after_us[i]) {
                }
                part(s, i);
            }
            if (!n)
                watch_air();
            while (REG16(MAC_TX_STATUS) & MAC_TX_STATUS_ON_AIR_M && cyw_time_us() - a < 6000) {
            }
            c = cyw_cycles() - c;
            aired[0]++;
            aired[1] = c < aired[1] ? c : aired[1], aired[2] = c > aired[2] ? c : aired[2];
        } else
            REG16(MAC_TX_CONTROL) = 0;
        cyw_unlock(lock);
        REG16(MAC_TX_PARTS) = 0;
        cyw_wait_us(3000);
    }
    REG16(MAC_TX_LSIG) = 0;
    return aired[0];
}

void cyw_loop(void) {
    for (int i = 0; listens && i < 200; i++)
        if (REG16(MAC_RX_STATUS) & SIGNAL)
            hear();
}
