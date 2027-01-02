// Wi-Fi frames for a client of a WPA2 network, or for the access point of one, without the firmware of the chip and without
// microcode. Encrypted frames for us come through the DMA (cyw_rx.h), the MAC decrypts them and encrypts what
// is sent (cyw_ccmp.h), and it sends at 24 Mb/s. Joining and the keys are in ../wifi.
#include <string.h>
#include "cyw_ccmp.h"
#include "cyw_power.h"
#include "doze.h"
#include "frame.h"
#include "queue.h"
#include "score.h"
#include "wifi_mac.h"

enum {
    BUFFER = 0x100,  // in the shared memory, in 16-bit words
    ROOM = 512,      // bytes there, the MAC puts no more. The rest of a long frame needs the DMA
    WHOLE = ROOM - 4,  // measured: of a frame that ends within the last word the MAC does not write that word. It is never there
    ASK = 6,         // words, then it is known who gets it
    HEAD = 8,        // 2 bytes nobody needs and the PLCP header
    PLCP = 6,        // bytes of that header
    ACK_AT = 0,      // in the sample memory, in bytes
    QUEUE_AT = 64,   // there, too: the frames that wait to be sent
    PLACE = 1600,    // bytes for each of them
    BEACON_AT = QUEUE_AT + PLACES * PLACE,  // and the beacon of our access point, up to the end at 32768
    ACK_BYTES = 10,
    PROOF = 8,       // bytes at the end of an encrypted frame
    HIDDEN = 0x40,   // in the second byte of a frame: it is encrypted
    IS_DATA = 0x08,  // in the first. The MAC does not encrypt or open others, as their nonce is another one
    AGAIN = 8,       // there, too: not the first try
    RTS = 0xb4, RTS_BYTES = 20,  // with the checksum
    POLL = 0xa4,     // a station that sleeps asks for a frame, as long as an RTS
    CLASSES = 8,     // traffic classes of frames with WMAC_QOS that we take
    PARTS = 8,       // frames of one aggregate (A-MPDU) that we take, as many as ../wifi/block.h lets the access point be ahead
    ANSWER = MAC_TX_CONTROL_START_M | MAC_TX_CONTROL_CHECKSUM_M,
    SIGNAL = MAC_RX_STATUS_SIGNAL_M,
    HEADER = MAC_RX_STATUS_HEADER_M,
};

#include "mac.h"
CYW_SHARED(wmac_count_t, count);
static uint8_t me[6], home[6];  // home: the access point, zeros = searching, beacons of everybody
#if CYW_NET_AP
static bool serves;  // we are the access point, and home is our own address
static struct {
    uint8_t address[6];  // zeros = nobody
    uint32_t seen;       // the last good frame, or answer, us
} stations[STATIONS];
#else
enum { serves = false };
#endif
static struct {
    uint16_t key[8];
    uint8_t number;  // 0 = no key
} keys[RECEIVERS];  // as the access point one for each station, for EVERYBODY, and none for NOBODY. Else KEY and KEY_BEFORE
static uint8_t opens, seals;  // with which of them, not as the access point
static bool runs;
static bool rests;  // nobody wants a network now
static bool off;    // the receiver is, and Bluetooth has the antenna
static wmac_frame_t *next;  // for the next frame, NULL = there was no room
static score_t score[CLASSES];  // which frames came, for the Block Ack
_Static_assert(offsetof(wmac_frame_t, data) == CYW_RX_FRAME, "where the DMA puts a frame");

static bool have_place(void) {
    return next || (next = mac_place());
}

static void unused(wmac_frame_t *m) {  // a room that got no frame
    if (next)
        mac_unused(m);
    else
        next = m;
}

// ---- checksum ----------------------------------------------------------------------------------

enum { GOOD = 0xdebb20e3 };    // what is left when the checksum is included and right
static uint32_t crcs[4][256];  // four, for a whole word at once

static void crc_begin(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t v = i;
        for (int k = 0; k < 8; k++)
            v = v >> 1 ^ (v & 1 ? 0xedb88320u : 0);
        crcs[0][i] = v;
    }
    for (uint32_t k = 1; k < 4; k++)
        for (uint32_t i = 0; i < 256; i++)
            crcs[k][i] = crcs[k - 1][i] >> 8 ^ crcs[0][crcs[k - 1][i] & 255];
}

static uint32_t crc(uint32_t c, const uint32_t *w, uint32_t bytes) {
    for (; bytes >= 4; bytes -= 4) {
        c ^= *w++;
        c = crcs[3][c & 255] ^ crcs[2][c >> 8 & 255] ^ crcs[1][c >> 16 & 255] ^ crcs[0][c >> 24];
    }
    for (const uint8_t *p = (const uint8_t *)w; bytes; bytes--)
        c = c >> 8 ^ crcs[0][(c ^ *p++) & 255];
    return c;
}

// ---- transmitter -------------------------------------------------------------------------------

typedef struct {
    uint8_t code;   // in the PLCP header
    uint8_t mbit;   // per s
    uint16_t ofdm;  // MAC_TX_OFDM, 0 = 1 Mb/s
} rate_t;
static const rate_t rate_24 = {0x9, 24, 0x1002}, rate_12 = {0xa, 12, 0x802}, rate_6 = {0xb, 6, 2}, rate_1 = {10, 1, 0};

// The 6 bytes that come before the `bytes` of a frame on air
static void plcp(uint8_t *p, uint32_t bytes, rate_t r) {
    if (r.ofdm) {
        uint32_t v = r.code | (bytes + 4) << 5;
        v |= (__builtin_popcount(v) & 1) << 17;
        memcpy(p, &v, 4), p[4] = p[5] = 0;
    } else {
        uint32_t us = 8 * (bytes + 4);
        p[0] = r.code, p[1] = 4, p[2] = us, p[3] = us >> 8, p[4] = p[5] = 0;
    }
}

static uint32_t air_us(uint32_t bytes, rate_t r) {  // without the checksum, as above
    bytes += 4;
    return r.ofdm ? 20 + (16 + 8 * bytes + 6 + 4 * r.mbit - 1) / (4 * r.mbit) * 4 : 192 + 8 * bytes;
}

// The rate at which a frame of `mbit` is answered: the fastest one that all in the network must know and that is not above it
static uint32_t basic;  // bits: 6, 12, 24 Mb/s. 0 = the access point asks for none of them, then each of them is right
static rate_t answer_rate(bool ofdm, uint32_t mbit) {
    uint32_t known = basic ? basic : 7;
    return !ofdm ? rate_1 : mbit >= 24 && known & 4 ? rate_24 : mbit >= 12 && known & 2 ? rate_12 : rate_6;
}

// How a frame is on air, as MAC_RX_KIND and cyw_ccmp.h say it. HT: 802.11n, and its PLCP header is the HT-SIG then
enum { DSSS = CYW_CCMP_DSSS, OFDM = CYW_CCMP_OFDM, HT = CYW_CCMP_HT };

// In the order of wmac_count_t
static uint32_t rate_number(const uint8_t *p, uint32_t kind) {  // p: the PLCP header
    return kind == HT ? 12 + (p[0] & 7) : kind == OFDM ? p[0] & 7 : p[0] == 10 ? 8 : p[0] == 20 ? 9 : p[0] == 55 ? 10 : 11;
}

// For how long a frame keeps the channel for its answer, with the pause. After OFDM it is 6 us longer
static uint32_t answer_us(rate_t r) {
    return (r.ofdm ? 16 : 10) + air_us(ACK_BYTES, r);
}

// ---- receiver ----------------------------------------------------------------------------------

static uint32_t length(const uint8_t *p, uint32_t kind) {  // of the frame with its checksum, from the PLCP header
    if (kind == HT)
        return p[1] | p[2] << 8;
    if (kind == OFDM)
        return (p[0] | p[1] << 8 | p[2] << 16) >> 5 & 0xfff;
    return (p[2] | p[3] << 8) * p[0] / 80 - (p[0] == 110 && p[1] & 0x80);
}

static uint32_t bits_per_10us(const uint8_t *p, uint32_t kind) {  // of the frame, from the PLCP header
    static const uint8_t mbit[8] = {48, 24, 12, 6, 54, 36, 18, 9};
    static const uint16_t mcs[8] = {65, 130, 195, 260, 390, 520, 585, 650};
    if (kind == HT)
        return p[3] & 0x80 ? mcs[p[0] & 7] * 10 / 9 : mcs[p[0] & 7];  // with the short guard interval
    return kind == OFDM ? 10 * mbit[p[0] & 7] : p[0] ? p[0] : 1;
}

static bool same(const uint8_t *a, const uint8_t *b) {
    return !memcmp(a, b, 6);
}

static bool searching(void) {
    static const uint8_t none[6];
    return same(home, none);
}

static uint32_t station_of(const uint8_t *address) {  // NOBODY = not one of ours
#if CYW_NET_AP
    for (uint32_t i = 0; i < STATIONS; i++)
        if (same(stations[i].address, address))
            return i;
#endif
    return NOBODY;
}

static bool is_known(const uint8_t *address) {
    return serves ? station_of(address) < STATIONS : same(address, home);
}

// Of the good frames. ours: for us alone, as all are that a station sends to an access point, but for the question which networks there are
static bool wanted(const uint8_t *f, bool ours) {
    return searching() ? f[0] == BEACON : serves ? ours || f[0] == SEARCHES : same(f + 10, home) && (ours || f[4] & 1);
}

// Its checksum is known 12 to 14 us after its end, too late for the CTS: then the access point often asks again. So it is answered
// before, and what can be seen until then must be right: its length, who asks, and that it asks for not more time than the longest
// frame needs that we take, at 1 Mb/s. The CTS tells that time to everybody around. bytes: with HEAD
static bool is_sound_rts(const uint8_t *f, uint32_t bytes) {
    enum { PAUSE = 10 };
    return f[0] == RTS && bytes == HEAD + RTS_BYTES && is_known(f + 10)
        && (f[2] | f[3] << 8) <= 2 * answer_us(rate_1) + PAUSE + air_us(WMAC_MOST, rate_1);
}

// The same for the question of a station that sleeps
static bool is_sound_poll(const uint8_t *f, uint32_t bytes) {
    return serves && f[0] == POLL && bytes == HEAD + RTS_BYTES && is_known(f + 10);
}

// The access point asks which frames of a traffic class came (Block Ack request). Its last 4 bytes, with the class and a number, come
// too late to look at them before the answer has to be ready
static bool is_sound_ask(const uint8_t *f, uint32_t bytes) {
    return !serves && f[0] == SCORE_ASK && bytes == HEAD + SCORE_ASK_BYTES + 4 && same(f + 10, home);
}

// For us. Of the control frames only these: an access point that loses frames asks with RTS if it may send
static bool wants_answer(const uint8_t *f, uint32_t bytes) {
    return same(f + 4, me) && ((f[0] & 0x0c) != 4 || is_sound_rts(f, bytes) || is_sound_poll(f, bytes) || is_sound_ask(f, bytes));
}

// The rate of the answer to a frame. in: from the 2 bytes before its PLCP header on
static rate_t answer_to(const uint8_t *in, uint32_t kind) {
    return answer_rate(kind != DSSS, bits_per_10us(in + 2, kind) / 10);
}

static void load_answer(const uint8_t *in, uint32_t kind) {
    static uint32_t w[4];
    const uint8_t *f = in + HEAD;
    uint8_t *p = (uint8_t *)w;
    rate_t r = answer_to(in, kind);
    memset(w, 0, sizeof w);
    plcp(p, ACK_BYTES, r);
    p[6] = 0xd4;
    if (f[0] == RTS) {
        p[6] = 0xc4;  // CTS, with the time that is left for the others to be quiet
        uint32_t asked = f[2] | f[3] << 8, used = answer_us(r);
        asked = asked > used ? asked - used : 0;
        p[8] = asked, p[9] = asked >> 8;
    }
    memcpy(p + 10, f + 10, 6);  // to the sender
    mac_put(ACK_AT, w, 6 + ACK_BYTES);
    mac_ready(ACK_AT, 6 + ACK_BYTES, r.ofdm, r.ofdm);
}

// The Block Ack of a traffic class instead: the list of its frames that came. What is in the list is known late, 2 us after the
// end of an aggregate and 10 us after the end of a request, whose last bytes come so late. So all before the list is loaded ahead,
// with from = 0, and then only the rest, with from = SCORE_LIST and ready = true
enum { SCORE_LIST = 20 };  // in the sample memory: from here on it depends on the class and its frames
static void load_score(const score_t *s, uint32_t class, rate_t r, uint32_t from, bool ready) {
    static uint32_t w[(PLCP + SCORE_ANSWER_BYTES + 3) / 4];
    uint8_t *p = (uint8_t *)w;
    plcp(p, SCORE_ANSWER_BYTES, r);
    score_answer(s, class, home, me, p + PLCP);
    mac_put(ACK_AT + from, w + from / 4, PLCP + SCORE_ANSWER_BYTES - from);
    if (ready)
        mac_ready(ACK_AT, PLCP + SCORE_ANSWER_BYTES, r.ofdm, r.ofdm);
}

// A good frame for us with a traffic class came. n: its number, and behind it its class
static void keep_score(const uint8_t *n) {
    if ((n[2] & 15) < CLASSES)
        score_add(&score[n[2] & 15], (n[0] | n[1] << 8) >> 4);
}

// The frame that comes in
static struct {
    enum { QUIET, SKIPPED, COMES } is;
    bool timed, asked, ours;
    bool missed;        // its end, and with it the time for an answer
    bool told;          // the transmitter, without waiting for the checksum
    uint8_t kind;       // DSSS, OFDM or HT
    uint8_t from;       // where it will begin in wmac_frame_t.data
    uint8_t who;        // sent it: one of our stations, or NOBODY
    uint8_t opened;     // the number of the key, 0 = not by the MAC
    int way;
    uint32_t bytes;     // of all of it, from its PLCP header
    uint32_t since;     // us
    uint32_t due;       // us, its head is there, later: its end
    uint32_t words, c;  // read, and their checksum
} in;

// What to do with a frame. Encrypted ones for us are opened by the MAC and come by the DMA, so it is known at their end if they
// are good, in time for the answer. Of the others the CPU reads and checks up to WHOLE word by word, and longer ones for everybody
// come by the DMA and are checked later
// The frames of an aggregate (A-MPDU), IN_PARTS, all go the way of OPEN one after the other, see hear_parts()
enum { READ, OPEN, CHECK, IN_PARTS };
enum { OPEN_FROM = 80 };  // bytes, no packet of IP or ARP is shorter. The MAC has to be told at byte 54
static int way_of(const uint8_t *b, uint32_t bytes, bool ours, uint32_t with) {  // with: this key
    const uint8_t *f = b + HEAD;
    if (bytes > HEAD + WMAC_MOST + 4 - in.from || !wanted(f, ours))
        return READ;
    if (ours)
        return keys[with].number && f[0] & IS_DATA && f[1] & HIDDEN && bytes >= OPEN_FROM ? OPEN : READ;
    return bytes > WHOLE && f[4] & 1 && have_place() ? CHECK : READ;
}

enum { NOTHING, HEARD, ACK, PART };  // PART: the rest of it is still on air

#if CYW_NET_AP
// What a good frame of a station says besides its content
static void look_at_station(const uint8_t *f, uint32_t who) {
    if (who == NOBODY)
        return;
    stations[who].seen = cyw_time_us();
    if (f[0] == POLL)
        queue_asks(who);
    else if ((f[0] & 0x0c) != 4)
        queue_sleeps(who, f[1] & SLEEPS);
}
#endif

// Does the program get this good frame? Also what it says besides its content. from: as in.from
static bool wants(const uint8_t *f, uint32_t bytes, bool ours, uint32_t from, uint32_t began) {
#if CYW_NET_AP
    if (serves && ours)
        look_at_station(f, in.who);
#endif
    if (bytes < 24 || bytes > WMAC_MOST - from || (f[0] & 0x0c) == 4 || (f[0] & 0x4c) == 0x48)
        return false;  // the last: data without content
    if (!wanted(f, ours) || (!serves && same(f + 16, me)))
        return false;  // the last: our own, to everybody
    if (ours) {
        static uint8_t numbers[RECEIVERS][16 + 1][2];  // each traffic class counts for itself, and the frames without one
        uint8_t *last = numbers[in.who][wmac_is_qos(f) ? f[24] & 15 : 16];
        count.ours_at = cyw_time_us();
        if (f[1] & AGAIN && !memcmp(f + 22, last, 2)) {  // our answer got lost
            count.again++;
            return false;
        }
        memcpy(last, f + 22, 2);
    }
    if (f[0] == BEACON && !searching()) {
        count.beacon_at = cyw_time_us();
        count.beacons++;
        doze_beacon(f, bytes, began);
    }
    return true;
}

static void take(wmac_frame_t *m, uint32_t bytes, uint32_t from, uint8_t opened, int8_t dbm) {
    m->bytes = bytes, m->dbm = dbm, m->opened = opened, m->from = from;
    mac_take(m);
}

// What the DMA brought, and what is good, begins as the frame in the shared memory. Bytes 20 to 31 have the number of the frame and of the packet.
// It is still there after mac_drop(), until hear() lets the next one in (measured)
static bool is_it(const uint8_t *f) {
    REG32(MAC_MEM_ADDR) = 0x02010000 | (BUFFER / 2 + (HEAD + 20) / 4);
    for (int i = 0; i < 3; i++) {
        uint32_t w = REG32(MAC_MEM_DATA);
        if (memcmp(f + 20 + 4 * i, &w, 4))
            return false;
    }
    return true;
}

static bool foreign(const uint8_t *f, bool ours) {  // nobody here wants it
    if ((f[0] & 0x0c) == 4)
        return !same(f + 4, me);
    return !wanted(f, ours);
}

// Between two looks the CPU does something else, and it stays with the frame that comes in only for the last STAY us
// before something has to be done: an answer must begin 10 us after the end
enum { STAY = 20, LONGEST_US = 25000, MHZ = 96 };
// So many bytes MAC_RX_BYTES is behind. Measured with OFDM: up to 27 at 6 to 24 Mb/s. With 6 of them the end was expected 28 us
// too late at 6 Mb/s, so no look was there for it, and nearly no frame was answered
enum { LAG = 6, LAG_OFDM = 24 };
enum { HEADER_US = 250 };  // it is there at most 192 us after the beginning on air, at 1 Mb/s
enum { REST_US = 20 };  // after the signal the last bytes still come, with OFDM for about 10 us

static void due_after(const uint8_t *b, uint32_t bytes) {  // that many, with the 2 before the PLCP header
    int32_t left = bytes - 2 - (in.kind == DSSS ? LAG : LAG_OFDM) - REG16(MAC_RX_BYTES);
    left = left > 0 ? left * 80 / bits_per_10us(b + 2, in.kind) : 0;
    in.due = cyw_time_us() + (left < LONGEST_US ? left : LONGEST_US);
}

static bool too_early(void) {
    return (int32_t)(in.due - cyw_time_us()) > STAY;
}

// ---- an aggregate (A-MPDU) ---------------------------------------------------------------------

// Several frames in one, each with a delimiter before it that says its length. All measured, docs/80211n.md: the MAC stops before
// each part, shows that length in MAC_RX_PART, and takes the part when it is told that length. Each comes into the shared memory
// as a frame of its own, with a copy of the PLCP header before it, and goes through AES and the DMA as one. Until the last one
// has ended there are 2 us between two parts, so the DMA gets a room for each before the one before is there, and nothing waits
// for it. The answer to all of them is one Block Ack, which lists what came of the traffic class, score.h
enum { LET_IN = 0x20c0, LET_NEXT = 0x30c0 };  // MAC_RX_QUEUE: take what follows, the first part and each other one
enum { QOS_FROM = 2, QOS_HEAD = 26 };  // all of them have a traffic class
static struct {
    wmac_frame_t *room[PARTS];
    uint16_t bytes[PARTS];   // with the checksum
    uint8_t head[PARTS][8];  // bytes 20 to 27: the numbers of the frame and of the packet, and between them the class
    bool good[PARTS];
    uint8_t count;           // that the DMA brings
    uint8_t place;           // of the first one there
    uint8_t class;           // of the last good one
    bool on_air;             // one more is let in, and has not ended
    bool full;               // no more are let in
    bool any;                // of them was good
    bool answered;
    uint32_t quiet;          // cycles, when the signal was seen to be gone, 0 = not yet
} parts;

static void part_head(uint32_t from, uint32_t *w, uint32_t words) {  // from the shared memory
    REG32(MAC_MEM_ADDR) = 0x02010000 | (BUFFER / 2 + from);
    for (uint32_t i = 0; i < words; i++)
        w[i] = REG32(MAC_MEM_DATA);
}

// Its delimiter is there. False = it is not taken, and it has not begun
static bool part_begins(const uint8_t *b, uint32_t bytes) {
    uint32_t n = parts.count, let = REG16(MAC_RX_QUEUE) & 0x3f;
    cyw_ccmp_frame_t c = {HT, QOS_HEAD, bytes};
    if (n == PARTS || HEAD + bytes < OPEN_FROM || bytes > WMAC_MOST - QOS_FROM + 4 || !have_place())
        return false;
    void *room = (uint8_t *)next + QOS_FROM;
    if (n) {  // AES and the DMA must know of it before
        cyw_ccmp_part(c, parts.place + n, room, sizeof *next - QOS_FROM);
        REG16(MAC_RX_EXPECT) = bytes;
        REG16(MAC_RX_QUEUE) = let | LET_NEXT;
        cyw_rx_pass(true);
    } else {  // as a frame of its own: they are told when it is known to be for us
        enum { WORDS = (HEAD + QOS_HEAD + 3) / 4 };
        uint32_t w[WORDS], t = cyw_time_us();
        const uint8_t *f = (const uint8_t *)w + HEAD;
        REG16(MAC_RX_EXPECT) = bytes;
        REG16(MAC_RX_QUEUE) = let | LET_IN;
        while (REG16(MAC_RX_BYTES) + 2 < 4 * WORDS + 3)
            if (!(REG16(MAC_RX_STATUS) & SIGNAL) || cyw_time_us() - t >= 500)
                return false;
        part_head(0, w, WORDS);
        if (serves || !same(f + 4, me) || !same(f + 10, home) || !wmac_is_qos(f) || !(f[1] & HIDDEN) || !keys[opens].number)
            return false;
        parts.place = cyw_rx_place();
        if (!cyw_ccmp_go_on(keys[opens].key, c, room, sizeof *next - QOS_FROM))
            return false;
    }
    if (!n)
        load_score(&score[0], 0, answer_to(b, HT), 0, false);
    parts.room[n] = next, parts.bytes[n] = bytes, parts.on_air = true;
    next = NULL;
    due_after(b, HEAD + bytes);
    return true;
}

static void parts_answer(const uint8_t *b) {
    if (parts.answered || !parts.any)
        return;
    load_score(&score[parts.class], parts.class, answer_to(b, HT), SCORE_LIST, true);
    cyw_ccmp_answer(ANSWER);
    parts.answered = true;
}

static void part_ends(const uint8_t *b) {  // all of it has come
    uint32_t n = parts.count, w[2];
    uint8_t *h = parts.head[n];
    part_head((HEAD + 20) / 4, w, 2);
    memcpy(h, w, 8);
    parts.good[n] = cyw_ccmp_good((cyw_ccmp_frame_t){HT, QOS_HEAD, parts.bytes[n]});
    if (parts.good[n]) {
        keep_score(h + 2);
        parts.any = true, parts.class = h[4] & 15;
    }
    // The answer has to begin before the DMA does, which needs too long to have the answer wait for it. So if no part follows at once,
    // the DMA waits until the signal is gone: it can stay for some us after the last byte, longer at the slow rates
    for (uint32_t c = cyw_cycles(); REG16(MAC_RX_PART) & MAC_RX_PART_WAIT_M && cyw_cycles() - c < LONGEST_US * MHZ;)
        if (!(REG16(MAC_RX_STATUS) & SIGNAL)) {
            parts.quiet = cyw_cycles() | 1;
            parts_answer(b);
            break;
        }
    cyw_rx_end(true);
    parts.count = n + 1, parts.on_air = false;
}

static int hear_parts(const uint8_t *b) {
    for (uint32_t began = cyw_cycles();;) {
        uint32_t s = REG16(MAC_RX_STATUS), n = parts.count;
        bool long_ago = cyw_cycles() - began > LONGEST_US * MHZ;
        if (!(s & SIGNAL) && !parts.quiet) {
            parts.quiet = cyw_cycles() | 1;
            if (!parts.on_air)
                parts_answer(b);
        }
        bool gone = parts.quiet && cyw_cycles() - parts.quiet > REST_US * MHZ;
        if (parts.on_air) {
            if (s & SIGNAL && too_early())
                return PART;
            if (REG16(MAC_RX_BYTES) >= PLCP + parts.bytes[n])
                part_ends(b);
            else if (gone || long_ago) {  // it broke off. The DMA has its room, and the next frame will come there
                unused(parts.room[n]);
                break;
            }
        } else if (s & MAC_RX_STATUS_LAST_M || gone || long_ago)
            break;
        else if (!(REG16(MAC_RX_PART) & MAC_RX_PART_WAIT_M) && !parts.full && !part_begins(b, REG16(MAC_RX_PART) & MAC_RX_PART_LENGTH_M)) {
            if (!n) {  // not for us, or nothing that we take
                in.is = SKIPPED;
                return HEARD;
            }
            parts.full = true;
        }
    }
    // The answer goes out while the DMA brings the last ones
    uint32_t n = parts.count, t = cyw_time_us();
    int8_t dbm = REG16(MAC_RX_RSSI);
    while (n && cyw_rx_came(parts.place) < n && cyw_time_us() - t < 60 * PARTS) {
    }
    bool there = !n || cyw_rx_came(parts.place) == n, some = false;
    cyw_ccmp_stop();
    mac_drop();
    while (mac_sends() && cyw_time_us() - t < 1000) {
    }
    in.is = QUIET;
    if (!there) {
        cyw_rx_start();
        count.missing++;
    }
    count.aggregates += parts.answered;
    for (uint32_t i = 0; i < n; i++) {
        wmac_frame_t *m = parts.room[i];
        const uint8_t *f = m->data + QOS_FROM;
        uint32_t bytes = parts.bytes[i] - 4;
        bool good = there && parts.good[i];
        count.rates[rate_number(b + 2, HT)]++;
        if (good && memcmp(f + 20, parts.head[i], 8))
            count.strange++, good = false;
        else
            count.good += good, count.bad += !good;
        some |= good;
        if (good && wants(f, bytes, true, QOS_FROM, in.since))
            take(m, bytes, QOS_FROM, keys[opens].number, dbm), count.parts++;
        else
            unused(m);
    }
    if (n && !some && keys[KEY_BEFORE].number)  // they come again, as they were not acknowledged
        opens ^= KEY ^ KEY_BEFORE;
    return HEARD;
}

// ---- one frame ---------------------------------------------------------------------------------

// An HT frame stops after its PLCP header, which says if it is an aggregate. False = it broke off
static bool ht_begins(uint32_t *w) {
    while (REG16(MAC_RX_BYTES) < PLCP)
        if (!(REG16(MAC_RX_STATUS) & SIGNAL) || cyw_time_us() - in.since >= HEADER_US)
            return false;
    part_head(0, w, HEAD / 4);
    in.words = HEAD / 4;
    if (((const uint8_t *)w)[2 + 3] & 8) {
        in.way = IN_PARTS, in.who = NOBODY;
        parts = (typeof(parts)){0};
    } else {
        REG16(MAC_RX_EXPECT) = 0;  // all of it
        REG16(MAC_RX_QUEUE) = LET_IN;
    }
    return true;
}

static int hear(void) {  // one look
    static bool asked;  // and no data since then
    static uint32_t w[ROOM / 4 + 1];
    static struct {  // a Block Ack request that was answered before its checksum was there, and what it says
        score_t score;
        uint8_t class;
    } ask;
    const uint8_t *b = (const uint8_t *)w, *f = b + HEAD;
    uint32_t s = REG16(MAC_RX_STATUS), bytes;
    bool good, there = true, answers = false;
    if (in.is == SKIPPED) {
        if (s & SIGNAL && cyw_time_us() - in.since < LONGEST_US)
            return NOTHING;
        in.is = QUIET;
        mac_drop();
        return HEARD;
    }
    if (in.is == QUIET) {
        if (!(s & SIGNAL))
            return NOTHING;
        in = (typeof(in)){.since = cyw_time_us(), .way = READ, .c = ~0u};
        while ((s & (SIGNAL | HEADER)) == SIGNAL && cyw_time_us() - in.since < HEADER_US)
            s = REG16(MAC_RX_STATUS);
        if (!(s & SIGNAL))
            return HEARD;
        if (!(s & HEADER)) {
            in.is = SKIPPED;
            count.broken++;
            return HEARD;
        }
        in.kind = (REG16(MAC_RX_KIND) & MAC_RX_KIND_KIND_M) >> MAC_RX_KIND_KIND_S == HT ? HT : DSSS;  // or OFDM, its PLCP header shows it
        REG16(MAC_RX_TO) = BUFFER;
        REG16(MAC_RX_MOST) = ROOM;
        REG16(MAC_RX_EXPECT) = in.kind == HT ? PLCP : 0;
        REG16(MAC_RX_QUEUE) = 0x40;
        in.is = COMES;
        if (in.kind == HT && !ht_begins(w)) {
            in.is = SKIPPED;
            count.broken++;
            return HEARD;
        }
    } else if (!(s & SIGNAL))
        in.ours = false, in.missed = true;
    if (in.way == IN_PARTS)
        return hear_parts(b);
    REG32(MAC_MEM_ADDR) = 0x02010000 | (BUFFER / 2 + in.words);  // goes on by itself with every word that is read
    // From its end on 7 us are left for the answer, so nothing slow may be in here, as cyw_time_us()
    uint32_t words = in.words, c = in.c, from = cyw_cycles(), gone = 0;
    for (bool stays = false;;) {
        bool more = REG16(MAC_RX_STATUS) & SIGNAL && cyw_cycles() - from < LONGEST_US * MHZ;
        if (!more && !gone)
            gone = cyw_cycles() | 1;
        if (in.way == READ) {
            bytes = REG16(MAC_RX_BYTES) + 2;
            bool all = gone && ((in.timed && bytes >= in.bytes) || cyw_cycles() - gone > REST_US * MHZ);
            if (all && (bytes < HEAD + 14 || bytes > ROOM)) {
                in.is = QUIET;
                mac_drop();
                count.bad++;
                return HEARD;
            }
            // The last bytes are on their way. One is enough for the first words, and with more the addresses of an RTS came too late
            uint32_t late = in.asked ? 3 : 1, end = all ? (bytes + 3) / 4 : bytes > 6 ? (bytes - late) / 4 : 0;
            end = end > ROOM / 4 ? ROOM / 4 : end;
            if (!in.asked && end > ASK)
                end = ASK;
            if (words >= end && all && in.asked) {
                count.broken += words > end;  // and its checksum is wrong
                break;
            }
            for (; words < end; words++) {
                uint32_t k = bytes - 4 * words;
                w[words] = REG32(MAC_MEM_DATA);
                if (words >= HEAD / 4)
                    c = crc(c, w + words, k < 4 ? k : 4);
            }
        } else if (!more)
            break;
        if (words >= HEAD / 4 && !in.timed) {
            in.timed = true;
            if (in.kind != HT)
                in.kind = mac_is_ofdm(b + 2) ? OFDM : DSSS;
            in.bytes = HEAD + length(b + 2, in.kind);
            due_after(b, 4 * ASK + 3);
        }
        if (words == ASK && !in.asked) {
            in.asked = true, stays = false;
            in.who = station_of(f + 10);
            in.ours = !in.missed && wants_answer(f, in.bytes) && have_place();  // without room it must not be acknowledged, then it comes again
            if (more && foreign(f, in.ours)) {
                in.is = SKIPPED;
                return HEARD;
            }
            if (in.ours && f[0] == SCORE_ASK)
                load_score(&score[0], 0, answer_to(b, in.kind), 0, false);
            else if (in.ours)
                load_answer(b, in.kind);
            if (in.ours && (f[0] & 0x0c) == 4 && f[0] != SCORE_ASK) {  // now, and the MAC begins at the right time by itself
                REG16(MAC_TX_CONTROL) = ANSWER;
                in.told = true;
            }
            due_after(b, in.bytes);
            uint32_t with = serves ? in.who : opens;
            in.from = wmac_is_qos(f) ? QOS_FROM : 0;
            in.way = way_of(b, in.bytes, in.ours, with);
            if (in.ours && (f[0] & 0x0c) == 8)
                count.rates[rate_number(b + 2, in.kind)]++, asked = false;
            void *room = (uint8_t *)next + in.from;
            if (in.way == OPEN) {
                in.opened = keys[with].number;
                if (!cyw_ccmp_go_on(keys[with].key, (cyw_ccmp_frame_t){in.kind, wmac_head(f), in.bytes - HEAD}, room, sizeof *next - in.from))
                    in.way = READ, in.opened = 0;  // its checksum shows that it is damaged
            } else if (in.way == CHECK)
                cyw_rx_go_on(room, sizeof *next - in.from, in.kind == HT);
        }
        if (in.ours && f[0] == SCORE_ASK && !in.told && words >= (HEAD + SCORE_ASK_BYTES) / 4) {
            ask.class = f[17] >> 4;
            if ((f[16] & 6) != 4 || ask.class >= CLASSES)  // only the short list of one class
                in.ours = false;
            else {
                ask.score = score[ask.class];
                score_from(&ask.score, (f[18] | f[19] << 8) >> 4);
                load_score(&ask.score, ask.class, answer_to(b, in.kind), SCORE_LIST, true);
                REG16(MAC_TX_CONTROL) = ANSWER;
                in.told = true;
            }
        }
        if (more && in.timed && !stays) {
            if (too_early()) {
                in.words = words, in.c = c;
                return PART;
            }
            stays = true;
        }
    }
    in.is = QUIET;
    if (in.way == READ) {
        good = c == GOOD;
        if (good && in.ours && !in.told)
            REG16(MAC_TX_CONTROL) = ANSWER;
        if ((good && in.ours) || in.told)
            answers = mac_begins(100);
    } else {
        // If it is good but does not come, it was answered all the same. TCP asks for it again
        if (in.way == OPEN)
            good = cyw_ccmp_end((cyw_ccmp_frame_t){in.kind, wmac_head(f), in.bytes - HEAD}, in.ours ? ANSWER : 0);
        else
            cyw_rx_end(in.kind == HT), good = true;
        answers = mac_sends();  // now, as it can be over before the frame is there
        for (uint32_t t = cyw_time_us(); !(there = cyw_rx_there()) && cyw_time_us() - t < 60;) {
        }
        if (in.way == OPEN)
            cyw_ccmp_stop();
        f = next->data + in.from, bytes = in.bytes;
    }
    int8_t dbm = REG16(MAC_RX_RSSI);
    mac_drop();
    for (uint32_t t = cyw_time_us(); mac_sends() && cyw_time_us() - t < 1000;) {
    }
    if (!there) {
        cyw_rx_start();
        count.missing++;
        return HEARD;
    }
    if (in.way == CHECK)
        good = crc(~0u, (const uint32_t *)f, bytes - HEAD) == GOOD;
    if (good && in.way != READ && !is_it(f)) {
        count.strange++;
        return HEARD;
    }
    if (!good) {
        count.rts_bad += in.told;
        if (in.way == OPEN && !serves && keys[KEY_BEFORE].number)  // it comes again, as it was not acknowledged
            opens ^= KEY ^ KEY_BEFORE;
        count.bad++;
        return HEARD;
    }
    count.good++;
    count.acknowledged += answers;
    if (in.ours && f[0] == RTS)
        count.rts++, count.cts += answers, count.rts_again += asked, asked = true;
    if (f[0] == 0xd4)
        return same(f + 4, me) ? ACK : HEARD;
    if (in.ours && f[0] == SCORE_ASK && in.told)
        score[ask.class] = ask.score;
    if (in.ours && wmac_is_qos(f) && !serves)
        keep_score(f + 22);
    bytes -= HEAD + 4;
    if (!wants(f, bytes, in.ours, in.from, in.since))
        return HEARD;
    if (in.way == READ) {
        if (!have_place())
            return HEARD;
        memcpy(next->data + in.from, f, bytes);
    }
    take(next, bytes, in.from, in.opened, dbm);
    next = NULL;
    return HEARD;
}

// ---- sending -----------------------------------------------------------------------------------

// Frames wait in the sample memory, and turn() sends one after the other, queue.h says which. It can run in an interrupt
static enum { NEXT, CHANNEL, ON_AIR, ANSWER_COMES } step;  // what `sends` waits for
static waiting_t *sends;  // not with NEXT
static uint32_t ends;            // when it is over on air, us. The MAC says so up to 12 us too early
static bool quick;               // its answer comes with OFDM
// Measured: such an answer shows in MAC_RX_STATUS 41.6 us after the end, and at 24 Mb/s only for 7.5 us, less than from one
// look to the next. So the last look before it waits. At 6 Mb/s it comes after 45.8 us and stays for 20
enum { ANSWER_SHOWS = 42, BETWEEN_LOOKS = 12, PATIENCE = 50, PATIENCE_1 = 250 };  // us, the last two: until there is none

enum { TRIES = 8, LIFE_US = 500000 };  // after so many, or so long without a free channel, a frame is given up
enum { TRIES_NOBODY = 3 };  // who asks which networks there are is often on another channel already

static uint32_t place(const waiting_t *w) {
    return QUEUE_AT + (w - queue) * PLACE;
}

// The beacon goes out before everything else, 9.8 times in a second. What is in it changes only by the time and by who has to fetch something
#if CYW_NET_AP
enum { BEACON_US = 102400, TIME_AT = 24, BEACON_MOST = 300, ON_AIR_BEFORE = 192 + 8 * TIME_AT };
_Static_assert(BEACON_AT + 8 + BEACON_MOST <= 32768, "the sample memory");
static struct {
    waiting_t w;  // not in the queue
    uint32_t frame[(8 + BEACON_MOST) / 4];  // as in the sample memory: the PLCP header before it
    uint32_t tim;     // where the bits for the stations are
    uint32_t due;     // us
    uint64_t clock;   // of the network, at `due`
} beacon;

static void beacon_look(void) {
    uint8_t *f = (uint8_t *)beacon.frame + 6;
    static uint16_t number;
    uint32_t t = cyw_time_us();
    if (!serves || (int32_t)(t - beacon.due) < 0)
        return;
    while ((int32_t)(t - beacon.due) >= BEACON_US)
        beacon.due += BEACON_US, beacon.clock += BEACON_US;
    uint32_t bits = queue_beacon();
    f[beacon.tim] = bits >> EVERYBODY & 1;
    f[beacon.tim + 1] = (bits & ((1 << STATIONS) - 1)) << 1;  // the first station has the number 1
    number += 16;
    memcpy(f + 22, &number, 2);
    mac_put(BEACON_AT, beacon.frame, 6 + beacon.w.bytes);
    beacon.w.tries = 0, beacon.w.began = beacon.due, beacon.w.waits = true;
    beacon.due += BEACON_US, beacon.clock += BEACON_US;
    if (step == CHANNEL)
        step = NEXT;  // the other one goes on after it
}

uint64_t mac_clock(void) {
    uint32_t was = cyw_lock();
    uint64_t t = beacon.clock + (int32_t)(cyw_time_us() - beacon.due);
    cyw_unlock(was);
    return t;
}

static void beacon_time(void) {  // when its first bit is on air
    uint64_t t = mac_clock() + ON_AIR_BEFORE;
    enum { FIRST = (6 + TIME_AT) / 4 };
    memcpy((uint8_t *)beacon.frame + 6 + TIME_AT, &t, 8);
    mac_put(BEACON_AT + 4 * FIRST, beacon.frame + FIRST, 12);
}

static void beacon_begins(void) {  // on air
    uint32_t late = cyw_time_us() - beacon.w.began;
    count.served++, count.late_us += late;
    if (late > count.latest_us)
        count.latest_us = late;
}
#endif

static waiting_t *next_one(void) {
#if CYW_NET_AP
    if (beacon.w.waits)
        return &beacon.w;
#endif
    return queue_next();
}

bool mac_full(void) {
    return queue_full();
}

uint32_t mac_waiting(void) {
    return queue_count();
}

// f: from the frame control on, without the checksum. If it is data and says that it is encrypted, the MAC does that with the key
// of now, and the last 8 bytes are only their place. fast: begins with 24 Mb/s, else 1. False = no place
bool mac_send(const uint8_t *f, uint32_t bytes, bool fast) {
    uint32_t who = f[4] & 1 ? EVERYBODY : station_of(f + 4);
    waiting_t *w = bytes > WMAC_MOST || bytes < ACK_BYTES ? NULL : queue_new(who);
    if (!w)
        return false;
    w->bytes = bytes, w->hidden = f[0] & IS_DATA && f[1] & HIDDEN, w->fast = fast;
    memcpy(w->key, keys[serves ? who : seals].key, sizeof w->key);
    memcpy((uint8_t *)w->start + 6, f, 6);
    for (uint32_t at = 2; at < bytes; at += 4) {  // the interrupt writes there too, but only between two words
        uint32_t v = 0;
        memcpy(&v, f + at, bytes - at < 4 ? bytes - at : 4);
        uint32_t was = cyw_lock();
        mac_put(place(w) + 6 + at, &v, 4);
        cyw_unlock(was);
    }
    queue_add(w);
    return true;
}

static void over(bool sent) {
    const uint8_t *p = (const uint8_t *)sends->start;
    step = NEXT;
    mac_backoff(1);
#if CYW_NET_AP
    if (sends == &beacon.w) {
        beacon.w.waits = false;
        queue_beacon_sent();
        return;
    }
    if (sent && sends->who < STATIONS)
        stations[sends->who].seen = cyw_time_us();
#endif
    count.lost += !sent;
    doze_acknowledged(sent && p[7] & SLEEPS, cyw_time_us());
    queue_done(sends);
}

static void once_more(void) {
    if (++sends->tries > (serves && sends->who == NOBODY ? TRIES_NOBODY : TRIES)) {
        over(false);
        return;
    }
    mac_backoff(sends->tries);
    step = CHANNEL;
    if (!queue_may(sends))  // it sleeps since then, so the frame is kept
        sends->tries = 0, step = NEXT;
}

static void go(waiting_t *w) {
    uint32_t at, us = 0;
    uint8_t *p = (uint8_t *)w->start;
    rate_t r = !w->fast || w->tries > 6 ? rate_1 : w->tries > 4 ? rate_6 : rate_24;
#if CYW_NET_AP
    if (w == &beacon.w)
        at = BEACON_AT, beacon_time();
    else
#endif
        at = place(w);
    plcp(p, w->bytes, r);
    if (w->tries > 1)
        p[7] |= AGAIN;
    p[7] = (p[7] & ~FOLLOWS) | (at != BEACON_AT && queue_more(w) ? FOLLOWS : 0);
    if (w->who != EVERYBODY)
        us = answer_us(answer_rate(r.ofdm, r.mbit));
    p[8] = us, p[9] = us >> 8;
    mac_put(at, w->start, sizeof w->start);
    if (w->hidden)
        cyw_ccmp_send(w->key, r.ofdm);
    mac_ready(at, 6 + w->bytes - (w->hidden ? PROOF : 0), r.ofdm, r.ofdm);
    REG16(MAC_TX_CONTROL) = ANSWER | MAC_TX_CONTROL_LISTEN_M;
    if (mac_begins(20)) {
        count.sent++;
        ends = cyw_time_us() + air_us(w->bytes, r);
        quick = r.ofdm;
        step = ON_AIR;
#if CYW_NET_AP
        if (w == &beacon.w)
            beacon_begins();
#endif
        return;
    }
    if (w->hidden)
        cyw_ccmp_stop();
    mac_backoff(w->tries);  // somebody else was faster, this was no try
}

// Switches the receiver, and the antenna with it: while we do not listen, Bluetooth has it. False = it is off, as we sleep
// or rest and there is nothing to send
static bool listens(void) {
    static uint32_t since;
    if (!off && !rests && !doze_asleep())
        return true;
    uint32_t now = cyw_time_us();
    bool sends = queue_count();
    bool on = sends || step != NEXT || in.is != QUIET || (!rests && doze_listens(now));
    if (off)
        count.off_us += now - since;
    since = now;
    if (on != off || (!on && REG16(MAC_RX_STATUS) & SIGNAL))  // as it was, or a frame is on air
        return !off;
    cyw_radio_receive(on);
    cyw_radio_antenna(on);
    off = !on;
    if (sends)
        mac_backoff(1);  // somebody may be sending, which is heard only from now on
    return on;
}

// One look at the radio, and the next step of the frame that is sent
static void turn(void) {
    if (!listens())
        return;
    if (step == ON_AIR) {
        uint32_t t = cyw_time_us();
        if (mac_sends() && (int32_t)(ends - t) > 15)
            return;
        // Now its end must not be missed: 10 us later the acknowledgement begins, and it does not come through cyw_ccmp.h
        while (mac_sends() && cyw_time_us() - t < 15000) {
        }
        if (sends->hidden)
            cyw_ccmp_stop();
        if (sends->who == EVERYBODY)
            over(true);
        else
            step = ANSWER_COMES;
        return;
    }
    if (step == ANSWER_COMES && quick)
        for (int32_t t; (t = cyw_time_us() - ends) > ANSWER_SHOWS - BETWEEN_LOOKS && t < ANSWER_SHOWS + 2;)
            if (REG16(MAC_RX_STATUS) & SIGNAL)
                break;
    int what = hear();
    if (what == PART)
        return;
    if (step == ANSWER_COMES) {
        if (what == ACK)
            over(true);
        else if ((int32_t)(cyw_time_us() - ends) > (quick ? PATIENCE : PATIENCE_1))
            once_more();
        return;
    }
    if (what != NOTHING && !REG16(MAC_BACKOFF))
        mac_backoff(1);  // the answer to that frame may follow
#if CYW_NET_AP
    beacon_look();
#endif
    if (step == NEXT) {
        if (!(sends = next_one()))
            return;
        if (!sends->tries)
            sends->tries = 1, sends->began = cyw_time_us();
        step = CHANNEL;
    }
    if (cyw_time_us() - sends->began > LIFE_US)
        over(false);
    else if (what == NOTHING && !REG16(MAC_BACKOFF) && !(REG16(MAC_RX_STATUS) & SIGNAL))
        go(sends);
}

// ---- for the Pico ------------------------------------------------------------------------------

CYW_CALL(int, tune, uint32_t channel) {  // 1 to 13
    queue_clear(), step = NEXT;  // they were for the other channel
    doze_end();
    cyw_ccmp_stop();
    int e = cyw_radio_tune(2407 + 5 * channel);
    mac_drop();
    if (in.is == COMES && in.way != READ)
        cyw_rx_start();  // without its end
    in.is = QUIET;
    return e < 0 ? e : CYW_OK;
}

CYW_CALL(int, start, const uint8_t address[6]) {
    int e = cyw_radio_start();
    if (e)
        return e;
    memcpy(me, address, 6);
    crc_begin();
    cyw_rx_start();
    mac_setup();
    mac_timing();
    e = tune(1);
    runs = !e;
    if (runs)
        cyw_power_start(CYW_POWER_MOST), mac_drop();
    return e;
}

bool mac_calibrate(void) {
    if (!runs || off || step != NEXT || in.is != QUIET || REG16(MAC_RX_STATUS) & SIGNAL)
        return false;
    if (cyw_power_keep())
        mac_drop();
    return true;
}

CYW_CALL(void, slot, bool is_short) {  // as the access point says: 9 or 20 us
    REG16(MAC_SLOT) = 510 + (is_short ? 9 : 20);
    REG16(MAC_EIFS) = (is_short ? 20 : 42) * 8;  // 28 or 50 us between frames
}

// From now on only this access point; zeros: all. rates: those that it wants everybody to know, see `basic`
CYW_CALL(void, join, const uint8_t address[6], uint32_t rates) {
    memcpy(home, address, 6);
    basic = rates;
    keys[KEY].number = keys[KEY_BEFORE].number = 0;
    opens = seals = KEY;
    doze_end();
}

CYW_CALL(void, key, uint32_t which, const uint8_t k[16], uint32_t number) {
    uint32_t was = cyw_lock();
    memcpy(keys[which].key, k, 16);
    keys[which].number = number;
    opens = KEY;
    cyw_unlock(was);
}

void key_to_send(uint32_t which) {
    seals = which;
}

void mac_rest(bool on) {
    rests = on;
}

void mac_doze(uint32_t number, uint32_t interval) {
    uint32_t was = cyw_lock();
    doze_begin(number, interval);
    cyw_unlock(was);
}

void mac_doze_group(bool more) {
    uint32_t was = cyw_lock();
    doze_group(more);
    cyw_unlock(was);
}

void mac_block(uint32_t class, uint32_t number) {
    score_begin(&score[class], number);
}

uint32_t mac_block_from(uint32_t class) {
    return score[class].from;
}

doze_wish_t mac_doze_wish(void) {
    if (queue_count())
        return DOZE_NOTHING;
    uint32_t now = cyw_time_us();
    return doze_called(now) ? DOZE_AWAKE : doze_can(now) ? DOZE_SLEEP : DOZE_NOTHING;
}

#if CYW_NET_AP
void mac_serve(const uint8_t *f, uint32_t bytes, uint32_t tim) {
    static const uint8_t nobody[6];
    uint32_t was = cyw_lock();
    join(bytes ? me : nobody, 0);
    queue_clear(), step = NEXT;
    memset(stations, 0, sizeof stations), memset(keys, 0, sizeof keys);
    serves = bytes;
    memset(&beacon, 0, sizeof beacon);
    if (bytes) {
        plcp((uint8_t *)beacon.frame, bytes, rate_1);
        memcpy((uint8_t *)beacon.frame + 6, f, bytes);
        memcpy(beacon.w.start, beacon.frame, sizeof beacon.w.start);
        beacon.w.bytes = bytes, beacon.w.who = EVERYBODY;
        beacon.tim = tim, beacon.due = cyw_time_us();
    }
    cyw_unlock(was);
}

void mac_station(uint32_t who, const uint8_t address[6]) {
    uint32_t was = cyw_lock();
    queue_forget(who, step == NEXT ? NULL : sends);
    keys[who].number = 0;
    memcpy(stations[who].address, address, 6);
    stations[who].seen = cyw_time_us();
    cyw_unlock(was);
}

uint32_t mac_seen(uint32_t who) {
    return stations[who].seen;
}
#endif

void mac_poll(void) {
    if (runs)
        turn();
}
