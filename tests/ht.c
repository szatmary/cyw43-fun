// For tests/ht.py: 802.11n (HT) frames without firmware and without microcode, see docs/80211n.md. One board sends what
// the PC has made, PLCP header and all; another one tells what its PHY and MAC make of it. Answers nobody
#include <string.h>
#include "cyw_rx.h"
#include "ht_frames.h"
#include "cyw_power.h"
#include "wifi_mac.h"

enum { BUFFER = 0x100, ROOM = 512, HEAD = 8, PLCP = 6 };
enum { SEQUENCE = PLCP + 22 };  // number of a data frame to send
enum { SIGNAL = MAC_RX_STATUS_SIGNAL_M, HEADER = MAC_RX_STATUS_HEADER_M };
enum { ANSWER_AT = 16384, ANSWER = 34, CHANGES = 20 };  // Block Ack in the sample memory; bytes; of them known only at the end

CYW_QUEUE(heard_t, heard, 128);
CYW_SHARED(uint32_t, frame[MOST / 4]);      // to send, from its PLCP header on
CYW_SHARED(uint32_t, aired[3]);             // times on air, cycles on air: shortest, longest
CYW_SHARED(uint32_t, gaps[3]);              // the same for the pause until the answer begins
CYW_SHARED(uint32_t, answers[3]);           // given; cycles from the end of a frame until it is handed over: shortest, longest
CYW_SHARED(uint32_t, kinds[16]);           // frames of everybody by RX_KIND: all, good
CYW_SHARED(part_t, parts[PARTS]);           // of the last aggregate of `watch` bytes
CYW_SHARED(uint32_t, steps[3 * STEPS]);     // the same: cycles, RX_STATUS and RX_BYTES, RX_KIND and RX_PART
CYW_SHARED(uint32_t, step_count);
CYW_SHARED(uint32_t, part_count);
CYW_SHARED(uint32_t, watch);
CYW_SHARED(uint32_t, undivided);            // an aggregate of so many bytes goes to `frame` as it is
CYW_SHARED(uint32_t, all);                  // 1 = PLCP header and state of every frame, without its contents
CYW_SHARED(network_t, network);             // our access point, ht.py writes it at run time
static uint32_t answer_frame[(ANSWER + 3) / 4], answer_late;
static bool answering;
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

enum { GO_ON = 0x20c0 };  // MAC_RX_QUEUE: store what follows after RX_EXPECT was reached and changed

static void store(uint32_t expect) {
    REG16(MAC_RX_TO) = BUFFER;
    REG16(MAC_RX_MOST) = ROOM;
    REG16(MAC_RX_EXPECT) = expect;
    REG16(MAC_RX_QUEUE) = 0x40;
}

static uint32_t note(bool on) {  // one line of `steps` if something changed; returns the status
    uint32_t s = REG16(MAC_RX_STATUS), a = s << 16 | REG16(MAC_RX_BYTES), b = (uint32_t)REG16(MAC_RX_KIND) << 16 | REG16(MAC_RX_PART);
    uint32_t *p = steps + 3 * step_count;
    if (on && step_count < STEPS && (!step_count || p[-2] != a || p[-1] != b))
        p[0] = cyw_cycles(), p[1] = a, p[2] = b, step_count++;
    return s;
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

static void least_most(uint32_t *x, uint32_t v) {  // count, shortest, longest
    x[1] = !x[0] || v < x[1] ? v : x[1], x[2] = !x[0] || v > x[2] ? v : x[2], x[0]++;
}

static bool for_us(const uint8_t *f) {  // and from the other board
    const uint8_t *a = (const uint8_t *)answer_frame + PLCP;
    return !memcmp(f + 4, a + 10, 6) && !memcmp(f + 10, a + 4, 6);
}

// A Block Ack, 24 Mb/s, right after a frame that ended at `end`
static void answer(uint32_t end) {
    if (!answering)
        return;
    while (cyw_cycles() - end < 96 * answer_late) {
    }
    mac_put(ANSWER_AT + CHANGES, answer_frame + CHANGES / 4, ANSWER - CHANGES);  // the bitmap
    mac_ready(ANSWER_AT, ANSWER, true, 0x1002);
    if (go(MAC_TX_CONTROL_START_M | MAC_TX_CONTROL_CHECKSUM_M))
        least_most(answers, cyw_cycles() - end);
    uint32_t t = cyw_time_us();
    if (mac_begins(40))
        while (mac_sends() && cyw_time_us() - t < 100) {
        }
}

CYW_CALL(void, answer_with, const uint8_t f[36], uint32_t late_us) {  // late_us: additional, 1000 = no answers
    memcpy(answer_frame, f, sizeof answer_frame);
    mac_put(ANSWER_AT, answer_frame, ANSWER);
    answer_late = late_us;
    answering = late_us < 1000;
    answers[0] = 0;
}

// The parts of an aggregate, each up to ROOM bytes
static void in_parts(bool on, uint32_t t) {
    static uint32_t w[PARTS][ROOM / 4];
    uint32_t n = 0, s, l, end;
    if (on)
        step_count = 0;
    for (;;) {
        do
            s = note(on);
        while ((REG16(MAC_RX_BYTES) < PLCP || REG16(MAC_RX_PART) & MAC_RX_PART_WAIT_M) && s & SIGNAL && cyw_time_us() - t < 6000);
        end = cyw_cycles();
        if (!(s & SIGNAL))
            break;
        l = REG16(MAC_RX_PART) & MAC_RX_PART_LENGTH_M;
        REG16(MAC_RX_EXPECT) = l;
        REG16(MAC_RX_QUEUE) = GO_ON;
        do
            s = note(on);
        while (REG16(MAC_RX_BYTES) < PLCP + l && s & SIGNAL && cyw_time_us() - t < 6000);
        end = cyw_cycles();
        if (on && n < PARTS)
            parts[n].length = l, parts[n].bytes = REG16(MAC_RX_BYTES), parts[n].status = s;
        if (!(s & SIGNAL)) {
            n++;
            break;
        }
        if (n < PARTS)
            from_shared(w[n], HEAD + l < ROOM ? HEAD + l : ROOM);
        n++;
        mac_drop();
        REG16(MAC_RX_EXPECT) = PLCP;
        REG16(MAC_RX_QUEUE) = 0x40;  // not MAC_RX_TO, the next part is on its way
    }
    REG16(MAC_RX_EXPECT) = 0;
    if (!on)
        return;
    if (n && n <= PARTS)
        from_shared(w[n - 1], HEAD + 16);
    if (n && n <= PARTS && for_us((uint8_t *)w[n - 1] + HEAD))
        answer(end);
    if (n && n <= PARTS)
        from_shared(w[n - 1], ROOM);
    for (uint32_t i = 0; i < n && i < PARTS; i++) {
        memcpy(parts[i].raw, w[i], sizeof parts[i].raw);
        parts[i].good = parts[i].length <= ROOM - HEAD && crc((uint8_t *)w[i] + HEAD, parts[i].length) == 0xdebb20e3;
    }
    part_count = n;
}

static void hear(void) {
    static uint32_t w[ROOM / 4];
    heard_t h;
    uint32_t t = cyw_time_us(), s;
    while (((s = REG16(MAC_RX_STATUS)) & (SIGNAL | HEADER)) == SIGNAL) {
    }
    if (!(s & SIGNAL)) {
        kinds[14]++;  // no PLCP header came
        return;
    }
    // An HT frame stops after the PLCP header. If it is an aggregate, the MAC then looks for its parts
    bool ht = (REG16(MAC_RX_KIND) >> 10 & 7) == 2;
    store(ht ? PLCP : 0);
    while (REG16(MAC_RX_BYTES) < PLCP && REG16(MAC_RX_STATUS) & SIGNAL) {
    }
    from_shared(w, HEAD);
    h.us = t, h.kind = REG16(MAC_RX_KIND), h.part = REG16(MAC_RX_PART);
    memcpy(h.plcp, (uint8_t *)w + 2, 6);
    uint32_t kind = h.kind >> 10 & 7, bytes = length(h.plcp, kind), got;
    if (kind == 2 && h.plcp[3] & 8) {
        if (undivided == bytes) {  // as it is on air, with the delimiters
            REG16(MAC_RX_EXPECT) = 0;
            REG16(MAC_RX_QUEUE) = GO_ON;
            while (REG16(MAC_RX_STATUS) & SIGNAL) {
            }
            from_shared(frame, ROOM);
            mac_drop();
            return;
        }
        in_parts(!watch || watch == bytes, t);
        kinds[2 * kind]++;
        mac_drop();
        return;
    }
    if (ht) {
        REG16(MAC_RX_EXPECT) = 0;  // all of it
        REG16(MAC_RX_QUEUE) = GO_ON;
    }
    bool dma = HEAD + bytes > ROOM && bytes <= MOST;
    while (dma && REG16(MAC_RX_BYTES) < 48 && REG16(MAC_RX_STATUS) & SIGNAL) {
    }
    if (dma)
        cyw_rx_go_on(room, sizeof room);
    while (REG16(MAC_RX_STATUS) & SIGNAL && cyw_time_us() - t < 25000) {
    }
    got = cyw_cycles();
    h.status = REG16(MAC_RX_STATUS), h.bytes = REG16(MAC_RX_BYTES);
    if (answering && !dma && kind) {  // to frames for the address in the answer, as its sender
        from_shared(w, HEAD + 16);
        if (h.bytes == PLCP + bytes && for_us((uint8_t *)w + HEAD))
            answer(got);
    }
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
            cyw_rx_start();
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
    cyw_rx_start();
    mac_setup();
    mac_timing();
    REG16(MAC_DELIMITER) = 0x4e01;  // for aggregates, in both directions
    REG16(MAC_DELIMITER_MORE) = 0x15b;
    e = to(channel);
    listens = e >= 0;
    if (listens)
        cyw_power_start(4 * dbm), mac_drop();
    return e;
}

CYW_CALL(void, power, int dbm) {
    cyw_power_most(4 * dbm);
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

static void wait_answer(void) {  // a frame of ours has just ended
    uint32_t c = cyw_cycles();
    while (!(REG16(MAC_RX_STATUS) & SIGNAL) && cyw_cycles() - c < 96 * 60) {
    }
    if (REG16(MAC_RX_STATUS) & SIGNAL) {
        least_most(gaps, cyw_cycles() - c);
        hear();
    }
}

// `frame`, count times, each when the channel is free. Returns how often, -1 = not allowed on this channel
CYW_CALL(int, send, const send_t *s) {
    aired[0] = gaps[0] = 0;
    mac_put(0, frame, 6 + s->bytes);
    for (uint32_t n = 0; n < s->count; n++) {
        uint32_t t = cyw_time_us();
        if (s->bytes >= 24 && s->control & MAC_TX_CONTROL_CHECKSUM_M) {  // a number of its own, or the receiver could count the same one twice
            frame[SEQUENCE / 4] = (frame[SEQUENCE / 4] & 0xffff000f) | (n & 0xfff) << 4;
            mac_put(SEQUENCE, &frame[SEQUENCE / 4], 4);
        }
        mac_backoff(1);
        do {
            do
                if (REG16(MAC_RX_STATUS) & SIGNAL)
                    hear();
            while (REG16(MAC_BACKOFF) && cyw_time_us() - t < 50000);
            mac_ready(0, 6 + s->bytes, true, s->ofdm);
            REG16(MAC_TX_RATE) = s->rate;
            REG16(MAC_TX_LSIG) = s->lsig;
            REG16(MAC_TX_LSIG_RATE) = 0xb;
            if (!go(s->control))
                return -1;
            uint32_t a = cyw_time_us(), c;
            while (!(REG16(MAC_TX_STATUS) & MAC_TX_STATUS_ON_AIR_M) && cyw_time_us() - a < 20) {
            }
            if (!(REG16(MAC_TX_STATUS) & MAC_TX_STATUS_ON_AIR_M)) {
                REG16(MAC_TX_CONTROL) = 0;
                continue;
            }
            c = cyw_cycles();
            while (REG16(MAC_TX_STATUS) & MAC_TX_STATUS_ON_AIR_M && cyw_time_us() - a < 20000) {
            }
            c = cyw_cycles() - c;
            least_most(aired, c);
            if (s->answered)
                wait_answer();
            break;
        } while (cyw_time_us() - t < 50000);
        cyw_wait_us(s->gap_us);
    }
    REG16(MAC_TX_LSIG) = 0;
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
    aired[0] = gaps[0] = 0;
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
        REG16(MAC_TX_LSIG_RATE) = 0xb;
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
            least_most(aired, c);
            wait_answer();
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
