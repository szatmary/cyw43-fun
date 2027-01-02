// SPDX-License-Identifier: MIT
// The link layer: when to send and listen, on which channel, what a connection says to keep itself going, and its
// encryption. The hardware does the 150 us between a packet and its answer, the CRC and the repetitions (radio.h).
//
// A packet for the air passes three places: `staged` (ready, encrypted), the slot of the hardware that is not on its turn,
// and that slot on its turn until the other side has it. During an event only the slots are filled and what was heard is
// stored; it is looked at after the event, so that nothing is late for the hardware.
#include "ll.h"
#include "radio.h"

enum {
    UNIT = 1250,
    ADVERTISING_ACCESS = 0x8e89bed6,
    ADVERTISING_CRC = 0x555555,
    MARGIN = 50,         // a packet may start this much later than it is due
    PREPARE = 400,       // before an event that we lead: tuning and the slots
    SPARE = 6000,        // free time that an advertisement or a piece of scanning needs before an event
    SLICE = 20000,       // of scanning, then the host has its turn
    ANSWER_US = 40000000,  // a procedure without an answer for so long ends the connection
    HEARD = 4,           // packets of one event that wait to be looked at
    CONTROLS = 6,        // control packets that wait
    CONTROL_MOST = 24,
    SEEN = 8,            // advertisers that scanning remembers
};
enum { CONTINUED = 1, FIRST = 2, CONTROL = 3, MORE = 0x10 };  // in the first byte of a packet of a connection
enum { CHOICE_2 = 0x20, SENDER_RANDOM = 0x40, RECEIVER_RANDOM = 0x80 };  // in the first byte of an advertising packet
enum {
    UPDATE_IND, CHANNEL_MAP_IND, TERMINATE_IND, ENC_REQ, ENC_RSP, START_ENC_REQ, START_ENC_RSP, UNKNOWN_RSP, FEATURE_REQ,
    FEATURE_RSP, PAUSE_ENC_REQ, PAUSE_ENC_RSP, VERSION_IND, REJECT_IND, PERIPHERAL_FEATURE_REQ, PARAM_REQ, PARAM_RSP,
    REJECT_EXT_IND, PING_REQ, PING_RSP, LENGTH_REQ, LENGTH_RSP,
};
// Encryption: off, on, and the steps between. ASKED: the central waits for ENC_RSP; KEYS: the central waits for
// START_ENC_REQ, the peripheral for the key of its host; STARTING: for START_ENC_RSP; PAUSING: for PAUSE_ENC_RSP;
// PAUSED: the peripheral waits for ENC_REQ
enum { ENC_OFF, ENC_ON, ENC_ASKED, ENC_KEYS, ENC_STARTING, ENC_PAUSING, ENC_PAUSED };
enum { WANT_ENCRYPT = 1, WANT_FEATURES = 2, WANT_VERSION = 4, WANT_LENGTH = 8, WANT_UPDATE = 16, WANT_MAP = 32, WANT_PING = 64 };
enum { NOTHING, PIECE, CONTROL_PACKET };

typedef struct {
    uint8_t what, piece, op;  // piece: bytes of the host's packet; op: kind of the control packet
    bool more;
} load_t;

ll_config_t ll;

static struct {
    bool on, central, established, ending;
    ll_link_t is;
    uint32_t access, crc, ppm;
    uint32_t next, window;   // when the next event starts, and how much later its first packet may still come
    uint32_t anchor, last;   // start of the last event that we know exactly; the last good packet
    uint16_t event, skipped;
    uint32_t missed, ending_since;
    uint8_t end;             // why it ends, 0 = it goes on
    int8_t dbm;
    pdu_channels_t channels;
    bool new_timing, new_map, updated;
    uint16_t timing_at, map_at;
    pdu_connect_t timing;
    uint8_t map_next[5];
    // out
    struct {
        uint8_t bytes, data[CONTROL_MOST];
    } control[CONTROLS];
    uint32_t control_in, control_out;
    struct {
        bool first;
        uint8_t bytes, sent;
        uint8_t data[LL_HOST_MOST];
    } packets[LL_PACKETS];
    uint32_t packet_in, packet_out, packet_staged, taken, done;  // taken: bytes of the packet at packet_staged that left it
    load_t staged, loaded[2];
    uint8_t staged_header, staged_bytes, staged_data[RADIO_MOST];
    uint8_t slot;  // the one on its turn
    // in
    radio_heard_t heard[HEARD];
    uint32_t heard_in, heard_out;
    uint8_t last_number;
    // encryption
    uint8_t enc;
    bool again, paused, send_enc, hear_enc, pinged;
    ccm_t ccm;
    uint8_t long_term[16], diversifier[16], iv[8], name[10];  // name: the two numbers by which the host finds the key
    uint32_t enc_since, proven;  // proven: the last packet with a good check
    // procedures of our own
    uint8_t want, busy, busy_op;
    uint32_t busy_since;
    bool version_sent, version_known;
    uint8_t peer_features[8], peer_version;
    uint16_t peer_company, peer_sub, length_want;
    ll_timing_t update;
    uint8_t map_want[5];
} link;

static struct {
    uint32_t advertise_at, scan_from;
    uint8_t scan_channel;
    bool listening;
    struct {
        ll_address_t who;
        uint8_t kind;
    } seen[SEEN];
    uint32_t seen_count;
} air;

// ---- Small things -----------------------------------------------------------------------------------------------

static bool reached(uint32_t time) {
    return (int32_t)(radio_now() - time) >= 0;
}

static uint32_t since(uint32_t time) {  // 0 for a time that is still to come
    int32_t us = radio_now() - time;
    return us > 0 ? us : 0;
}

static uint32_t get16(const uint8_t *p) {
    return p[0] | p[1] << 8;
}

static void put16(uint8_t *p, uint32_t v) {
    p[0] = v, p[1] = v >> 8;
}

static void randoms(uint8_t *to, uint32_t bytes) {
    for (uint32_t i = 0; i < bytes; i++)
        to[i] = radio_random() >> 8 * (i % 4);  // a new number for every 4th byte would do; this is short
}

static void quiet(void) {  // before anything else uses the radio
    if (air.listening)
        radio_stop();
    air.listening = false;
}

static bool same(const ll_address_t *a, const uint8_t address[6], bool random) {
    return a->random == random && !memcmp(a->address, address, 6);
}

static bool listed(const uint8_t address[6], bool random) {
    for (uint32_t i = 0; i < ll.white_count; i++)
        if (same(&ll.white[i], address, random))
            return true;
    return false;
}

static const uint8_t *own(bool random) {
    return random ? ll.random : ll.address;
}

static void fail(uint8_t reason) {
    if (!link.end)
        link.end = reason;
}

// ---- A connection: what goes out ----------------------------------------------------------------------------------

static bool of_encryption(uint8_t op) {  // these, and the end, go on while encryption starts or pauses
    return op == TERMINATE_IND || (op >= ENC_REQ && op <= START_ENC_RSP) || op == PAUSE_ENC_REQ || op == PAUSE_ENC_RSP ||
           op == REJECT_IND || op == REJECT_EXT_IND;
}

static void say(uint8_t op, const uint8_t *data, uint32_t bytes) {
    if (link.control_in - link.control_out == CONTROLS) {
        fail(LL_NO_MEMORY);  // the other side asks faster than an event can answer
        return;
    }
    typeof(link.control[0]) *c = &link.control[link.control_in++ % CONTROLS];
    c->bytes = 1 + bytes;
    c->data[0] = op;
    memcpy(c->data + 1, data, bytes);
}

static void say_unknown(uint8_t op) {
    say(UNKNOWN_RSP, &op, 1);
}

static bool control_waits(bool held) {  // held: encryption is on its way, so only its own packets go
    for (uint32_t i = link.control_out; i != link.control_in; i++) {
        typeof(link.control[0]) *c = &link.control[i % CONTROLS];
        if (c->bytes && (!held || of_encryption(c->data[0])))
            return true;
    }
    return false;
}

// Makes the next packet ready: control before data, and no data while encryption changes or the connection ends
static void stage(void) {
    bool held = link.enc > ENC_ON;
    if (link.staged.what || link.end)
        return;
    while (link.control_out != link.control_in && !link.control[link.control_out % CONTROLS].bytes)
        link.control_out++;  // taken before
    for (uint32_t i = link.control_out; i != link.control_in && !link.staged.what; i++) {
        typeof(link.control[0]) *c = &link.control[i % CONTROLS];
        if (!c->bytes || (held && !of_encryption(c->data[0])))
            continue;
        link.staged = (load_t){CONTROL_PACKET, 0, c->data[0], false};
        link.staged_header = CONTROL;
        link.staged_bytes = c->bytes;
        memcpy(link.staged_data, c->data, c->bytes);
        c->bytes = 0;
    }
    bool data = !held && !link.ending && link.packet_staged != link.packet_in;
    if (!link.staged.what) {
        if (!data)
            return;
        typeof(link.packets[0]) *p = &link.packets[link.packet_staged % LL_PACKETS];
        uint32_t n = p->bytes - link.taken < link.is.send_most ? p->bytes - link.taken : link.is.send_most;
        link.staged = (load_t){PIECE, n, 0, false};
        link.staged_header = p->first && !link.taken ? FIRST : CONTINUED;
        link.staged_bytes = n;
        memcpy(link.staged_data, p->data + link.taken, n);
        link.taken += n;
        if (link.taken == p->bytes)
            link.packet_staged++, link.taken = 0;
        data = link.packet_staged != link.packet_in;
    }
    link.staged.more = data || control_waits(held);
    if (link.staged.more)
        link.staged_header |= MORE;
    if (link.send_enc && link.staged_bytes) {
        if (!ccm_seal(&link.ccm, link.staged_header, link.staged_data, link.staged_bytes))
            fail(LL_UNSPECIFIED);
        link.staged_bytes += CCM_CHECK;
    }
}

static void load(void) {  // the slot that is not on its turn takes what is ready
    uint32_t slot = !link.slot;
    if (link.loaded[slot].what || !link.staged.what)
        return;
    radio_slot(slot, link.staged_header | slot << 3 | link.staged_bytes << 8, link.staged_data);
    link.loaded[slot] = link.staged;
    link.staged.what = NOTHING;
}

static void acknowledged(void) {  // the other side has the packet of the slot on its turn; now the other slot goes
    load_t *l = &link.loaded[link.slot];
    if (l->what == PIECE) {
        typeof(link.packets[0]) *p = &link.packets[link.packet_out % LL_PACKETS];
        p->sent += l->piece;
        if (p->sent == p->bytes)
            link.packet_out++, link.done++;
    }
    if (l->what == CONTROL_PACKET && l->op == TERMINATE_IND)
        fail(LL_WE_ENDED);
    *l = (load_t){0};
    radio_slot(link.slot, CONTINUED | link.slot << 3, NULL);  // before the hardware can send the old one again
    link.slot ^= 1;
    load();
}

// ---- A connection: its events -------------------------------------------------------------------------------------

static void apply(void) {  // changes that the central has announced for the event that comes now
    if (link.new_map && link.event == link.map_at) {
        link.new_map = false;
        pdu_channels(&link.channels, link.map_next);
    }
    if (link.new_timing && link.event == link.timing_at) {
        link.new_timing = false;
        link.next += link.timing.offset * UNIT;
        if (!link.central)
            link.window = link.timing.window * UNIT;
        link.is.timing = link.timing.timing;
        link.updated = true;
    }
}

static void advance(void) {
    link.event++;
    link.next += link.is.timing.interval * UNIT;
    apply();
}

static uint32_t widening(void) {  // how wrong the time of the next event may be, by the clocks of both sides
    uint32_t us = 16 + (link.next - link.anchor) / 1000 * link.ppm / 1000 + 1, most = link.is.timing.interval * UNIT / 2 - RADIO_IFS;
    return us < most ? us : most;
}

static uint32_t event_start(void) {
    return link.central ? link.next - PREPARE : link.next - widening() - RADIO_LEAD;
}

static void event(void) {
    uint32_t until, first = 0, limit = link.next + link.is.timing.interval * UNIT - RADIO_LEAD - SPARE;
    bool any = false;
    quiet();
    load();
    radio_tune(pdu_channel(&link.channels, link.event), link.access, link.crc);
    if (link.central) {
        radio_wait(link.next);
        radio_send(true);
        until = radio_sent(link.next + radio_air_us(RADIO_MOST) + MARGIN) ? radio_now() + RADIO_IFS + MARGIN : link.next;
    } else {
        radio_listen(true);
        until = link.next + link.window + widening() + MARGIN;
    }
    while (link.heard_in - link.heard_out < HEARD) {
        radio_heard_t *h = &link.heard[link.heard_in % HEARD];
        if (!radio_hear(until, h))
            break;
        bool mine = link.loaded[link.slot].more;  // of the packet that we led with
        if (!any)
            first = h->start;
        any = true;
        link.dbm = h->dbm;
        if ((h->header >> 2 & 1) != link.slot)
            acknowledged();
        if (!link.central)
            mine = link.loaded[link.slot].more;  // of the answer that the hardware sends now
        uint8_t number = h->header >> 3 & 1;
        if (number != link.last_number) {  // else a repetition
            link.last_number = number;
            if (h->bytes)
                link.heard_in++;
        }
        bool more = (h->header & MORE || mine) && (int32_t)(limit - radio_now()) > 0;
        if (link.central && !more)
            break;  // radio_stop() comes before the hardware answers
        if (!radio_sent(h->start + radio_air_us(h->bytes) + RADIO_IFS + radio_air_us(RADIO_MOST) + MARGIN) || !more)
            break;
        until = radio_now() + RADIO_IFS + MARGIN;
    }
    radio_stop();
    if (any) {
        link.last = first;
        link.established = true;
        link.missed = 0;
        if (!link.central)
            link.next = first, link.window = 0;
        link.anchor = link.next;
    } else
        link.missed++;
    advance();
}

// ---- A connection: its procedures -----------------------------------------------------------------------------------

static void finish(uint8_t status) {  // the procedure of our own that was on its way
    uint8_t what = link.busy;
    link.busy = 0;
    if (what == WANT_FEATURES)
        up_features(status, link.peer_features);
    if (what == WANT_VERSION)
        up_version(status, link.peer_version, link.peer_company, link.peer_sub);
}

static void start_procedure(uint8_t what, uint8_t op, const uint8_t *data, uint32_t bytes) {
    link.busy = what, link.busy_op = op, link.busy_since = radio_now();
    say(op, data, bytes);
}

static void say_version(void) {
    uint8_t d[5] = {LL_VERSION, LL_COMPANY & 0xff, LL_COMPANY >> 8, 1, 0};
    link.version_sent = true;
    say(VERSION_IND, d, sizeof d);
}

static void length_fields(uint8_t d[8]) {  // what we can hear and want to send, in bytes and in us
    put16(d, LL_DATA_MOST), put16(d + 2, radio_air_us(LL_DATA_MOST + CCM_CHECK));
    put16(d + 4, link.length_want), put16(d + 6, radio_air_us(link.length_want + CCM_CHECK));
}

static bool lengths(const uint8_t d[8]) {  // of the other side; false: not in the range of the standard
    uint32_t hear = get16(d), hear_us = get16(d + 2), send = get16(d + 4), send_us = get16(d + 6);
    if (hear < 27 || hear > 251 || send < 27 || send > 251 || hear_us < 328 || hear_us > 17040 || send_us < 328 || send_us > 17040)
        return false;
    uint32_t by_time = hear_us / 8 - 10 - CCM_CHECK, ours = link.length_want, theirs = send < LL_DATA_MOST ? send : LL_DATA_MOST;
    ours = ours < hear ? ours : hear;
    ours = ours < by_time ? ours : by_time;
    if (ours != link.is.send_most || theirs != link.is.hear_most) {
        link.is.send_most = ours, link.is.hear_most = theirs;
        up_lengths();
    }
    return true;
}

static void ask_encryption(void) {  // the central names the key and gives its halves of the two random numbers
    uint8_t d[22];
    randoms(link.diversifier, 8);
    randoms(link.iv, 4);
    memcpy(d, link.name, 10);
    memcpy(d + 10, link.diversifier, 8);
    memcpy(d + 18, link.iv, 4);
    say(ENC_REQ, d, sizeof d);
    link.enc = ENC_ASKED;
}

static void encryption_set(bool send, bool hear) {
    if (link.staged.what)
        fail(LL_UNSPECIFIED);  // it was made ready with the other setting
    link.send_enc = send, link.hear_enc = hear;
}

static void encryption_done(uint8_t status) {
    link.enc = status ? ENC_OFF : ENC_ON;
    if (link.busy == WANT_ENCRYPT)
        link.busy = 0;
    if (status && link.paused)
        fail(status);  // it was encrypted before and would go on in the open
    up_encrypted(status, link.again);
    link.paused = link.pinged = false;
    link.proven = radio_now();
}

static void begin(void) {  // the next procedure of our own
    uint8_t d[CONTROL_MOST], what = link.want & -link.want;
    link.want &= ~what;
    switch (what) {
    case WANT_ENCRYPT:
        link.busy = WANT_ENCRYPT, link.busy_since = link.enc_since = radio_now();
        link.again = link.enc == ENC_ON;
        if (link.again) {
            say(PAUSE_ENC_REQ, NULL, 0);
            link.enc = ENC_PAUSING;
        } else
            ask_encryption();
        break;
    case WANT_FEATURES:
        start_procedure(what, link.central ? FEATURE_REQ : PERIPHERAL_FEATURE_REQ, ll.features, 8);
        break;
    case WANT_VERSION:
        link.busy = what, link.busy_op = VERSION_IND, link.busy_since = radio_now();
        if (link.version_known)
            finish(LL_OK);
        else if (!link.version_sent)
            say_version();
        break;
    case WANT_LENGTH:
        length_fields(d);
        start_procedure(what, LENGTH_REQ, d, 8);
        break;
    case WANT_UPDATE:  // only the central; it takes effect some events from now, when the peripheral has it for sure
        link.timing = (pdu_connect_t){.window = 1, .offset = 0, .timing = link.update};
        link.timing_at = link.event + link.is.timing.latency + 6;
        link.new_timing = true;
        d[0] = 1, put16(d + 1, 0), put16(d + 3, link.update.interval), put16(d + 5, link.update.latency);
        put16(d + 7, link.update.timeout), put16(d + 9, link.timing_at);
        say(UPDATE_IND, d, 11);
        break;
    case WANT_MAP:
        memcpy(link.map_next, link.map_want, 5);
        link.map_at = link.event + link.is.timing.latency + 6;
        link.new_map = true;
        memcpy(d, link.map_want, 5), put16(d + 5, link.map_at);
        say(CHANNEL_MAP_IND, d, 7);
        break;
    case WANT_PING:
        start_procedure(what, PING_REQ, NULL, 0);
        break;
    }
}

// Which control packet may come now. While encryption starts or pauses, only its next step may, and a wrong one ends the
// connection: nothing is believed between the keys
static bool expected(uint8_t op) {
    bool c = link.central, step = op >= ENC_REQ && op <= START_ENC_RSP, pause = op == PAUSE_ENC_REQ || op == PAUSE_ENC_RSP;
    bool finishing = c && (link.enc == ENC_PAUSING || (link.enc == ENC_ASKED && !link.paused));  // the peripheral may
    if (op == TERMINATE_IND)
        return true;
    if (!step && !pause)
        return link.enc <= ENC_ON || finishing || (c && link.enc == ENC_KEYS && (op == REJECT_IND || op == REJECT_EXT_IND));
    switch (link.enc) {
    case ENC_OFF:
    case ENC_PAUSED:
        return !c && op == ENC_REQ;
    case ENC_ON:
        return !c && op == PAUSE_ENC_REQ;
    case ENC_ASKED:
        return op == ENC_RSP;
    case ENC_KEYS:
        return c && op == START_ENC_REQ;
    case ENC_STARTING:
        return op == START_ENC_RSP;
    default:
        return op == PAUSE_ENC_RSP;
    }
}

static bool instant_ok(uint16_t at) {  // not more than half of all numbers ahead, else it has passed
    if ((uint16_t)(at - link.event) < 32767)
        return true;
    fail(LL_INSTANT_PASSED);
    return false;
}

static void control(const uint8_t *d, uint32_t bytes) {
    uint8_t op = d[0], a[CONTROL_MOST] = {0};
    if (!expected(bytes ? op : 0xff)) {
        fail(LL_MIC_FAILURE);
        return;
    }
    if (!pdu_control_ok(d, bytes)) {
        say_unknown(op);
        return;
    }
    switch (op) {
    case UPDATE_IND: {
        pdu_connect_t t = {.window = d[1], .offset = get16(d + 2), .timing = {get16(d + 4), get16(d + 6), get16(d + 8)}};
        uint32_t most = t.timing.interval - 1 < 8 ? t.timing.interval - 1 : 8;
        if (link.central)
            break;
        if (!pdu_timing_ok(&t.timing) || t.window < 1 || t.window > most || t.offset > t.timing.interval)
            fail(LL_BAD_PARAMETERS);
        else if (instant_ok(get16(d + 10))) {
            link.timing = t, link.timing_at = get16(d + 10), link.new_timing = true;
            apply();
        }
        return;
    }
    case CHANNEL_MAP_IND:
        if (link.central)
            break;
        if (!pdu_map_ok(d + 1))
            fail(LL_BAD_PARAMETERS);
        else if (instant_ok(get16(d + 6))) {
            memcpy(link.map_next, d + 1, 5);
            link.map_at = get16(d + 6), link.new_map = true;
            apply();
        }
        return;
    case TERMINATE_IND:
        fail(d[1] ? d[1] : LL_PEER_ENDED);
        return;
    case ENC_REQ:  // the key's name, and the central's halves of the two random numbers
        memcpy(link.name, d + 1, 10);
        memcpy(link.diversifier, d + 11, 8);
        memcpy(link.iv, d + 19, 4);
        randoms(link.diversifier + 8, 8);
        randoms(link.iv + 4, 4);
        memcpy(a, link.diversifier + 8, 8);
        memcpy(a + 8, link.iv + 4, 4);
        say(ENC_RSP, a, 12);
        link.again = link.enc == ENC_PAUSED;
        link.enc = ENC_KEYS, link.enc_since = radio_now();
        up_key_wanted(link.name, get16(link.name + 8));
        return;
    case ENC_RSP:
        memcpy(link.diversifier + 8, d + 1, 8);
        memcpy(link.iv + 4, d + 9, 4);
        ccm_key(&link.ccm, true, link.long_term, link.diversifier, link.iv);
        link.enc = ENC_KEYS;
        return;
    case START_ENC_REQ:
        encryption_set(true, true);
        say(START_ENC_RSP, NULL, 0);
        link.enc = ENC_STARTING;
        return;
    case START_ENC_RSP:
        if (!link.central) {
            encryption_set(true, true);
            say(START_ENC_RSP, NULL, 0);
        }
        encryption_done(LL_OK);
        return;
    case PAUSE_ENC_REQ:  // our answer still goes out encrypted, what comes then does not
        say(PAUSE_ENC_RSP, NULL, 0);
        link.hear_enc = false;
        link.enc = ENC_PAUSING, link.enc_since = radio_now();
        link.paused = true;
        return;
    case PAUSE_ENC_RSP:
        encryption_set(false, false);
        if (link.central) {
            link.paused = true;
            say(PAUSE_ENC_RSP, NULL, 0);
            ask_encryption();
        } else
            link.enc = ENC_PAUSED;
        return;
    case UNKNOWN_RSP:
        if (link.busy && d[1] == link.busy_op)
            finish(LL_UNSUPPORTED_BY_PEER);
        return;
    case FEATURE_REQ:
    case PERIPHERAL_FEATURE_REQ:
        if (link.central != (op == PERIPHERAL_FEATURE_REQ))
            break;
        memcpy(link.peer_features, d + 1, 8);
        say(FEATURE_RSP, ll.features, 8);
        return;
    case FEATURE_RSP:
        memcpy(link.peer_features, d + 1, 8);
        if (link.busy == WANT_FEATURES)
            finish(LL_OK);
        return;
    case VERSION_IND:
        link.peer_version = d[1], link.peer_company = get16(d + 2), link.peer_sub = get16(d + 4);
        link.version_known = true;
        if (!link.version_sent)
            say_version();
        if (link.busy == WANT_VERSION)
            finish(LL_OK);
        return;
    case REJECT_IND:
    case REJECT_EXT_IND: {
        uint8_t why = op == REJECT_IND ? d[1] : d[2];
        if (link.central && link.enc == ENC_KEYS)
            encryption_done(why ? why : LL_UNSPECIFIED);
        else if (link.busy && (op == REJECT_IND || d[1] == link.busy_op))
            finish(why);
        return;
    }
    case PING_REQ:
        say(PING_RSP, NULL, 0);
        return;
    case PING_RSP:
        if (link.busy == WANT_PING)
            finish(LL_OK);
        return;
    case LENGTH_REQ:
        if (lengths(d + 1)) {
            length_fields(a);
            say(LENGTH_RSP, a, 8);
        } else {
            a[0] = LENGTH_REQ, a[1] = LL_BAD_PARAMETERS;
            say(REJECT_EXT_IND, a, 2);
        }
        return;
    case LENGTH_RSP:
        if (link.busy == WANT_LENGTH)
            finish(lengths(d + 1) ? LL_OK : LL_BAD_PARAMETERS);
        return;
    }
    say_unknown(op);  // a kind that we do not have, or one that only the other role may send
}

// Looks at what the events have stored, as far as the host has room for it
static void digest(void) {
    while (link.heard_out != link.heard_in && !link.end) {
        radio_heard_t *h = &link.heard[link.heard_out % HEARD];
        uint32_t kind = h->header & 3, bytes = h->bytes;
        if (kind != CONTROL && !up_room())
            return;
        if (link.hear_enc) {
            if (!ccm_open(&link.ccm, h->header, h->data, bytes)) {
                fail(LL_MIC_FAILURE);
                return;
            }
            bytes -= CCM_CHECK;
            link.proven = radio_now();
            link.pinged = false;
        }
        if (kind == CONTROL)
            control(h->data, bytes);
        else if (link.enc > ENC_ON && !(link.central && (link.enc == ENC_PAUSING || (link.enc == ENC_ASKED && !link.paused))))
            fail(LL_MIC_FAILURE);  // data between the keys
        else if (kind)
            up_data(kind == FIRST, h->data, bytes);
        link.heard_out++;
    }
}

static void connection(void) {
    digest();
    for (; link.done; link.done--)
        up_sent();
    if (link.updated) {
        link.updated = false;
        up_updated(LL_OK);
    }
    if (link.want && !link.busy && link.enc <= ENC_ON && !link.ending && !link.end)
        begin();
    if ((link.busy && since(link.busy_since) > ANSWER_US) || (link.enc > ENC_ON && since(link.enc_since) > ANSWER_US))
        fail(LL_NO_ANSWER);
    if (link.enc == ENC_ON) {  // a packet with a good check must come now and then, so we ask for one in time
        uint32_t most = ll.quiet_10ms * 10000u, silent = since(link.proven);
        if (silent > most) {
            link.proven = radio_now();
            up_quiet();
        } else if (silent > most / 2 && !link.pinged) {
            link.pinged = true;
            link.want |= WANT_PING;
        }
    }
    if (link.established ? since(link.last) > link.is.timing.timeout * 10000u : link.missed >= 6)
        fail(link.established ? LL_TIMEOUT : LL_NOT_ESTABLISHED);
    if (link.ending && since(link.ending_since) > link.is.timing.timeout * 10000u)
        fail(LL_WE_ENDED);
    if (link.end) {
        link.on = false;
        up_ended(link.end);
        return;
    }
    stage();
    if (!reached(event_start()))
        return;
    bool idle = !link.loaded[0].what && !link.loaded[1].what && !link.staged.what && link.heard_in == link.heard_out &&
                !link.want && !link.busy && link.enc <= ENC_ON && !link.new_timing && !link.new_map && !link.ending;
    if (!link.central && link.established && idle && link.skipped < link.is.timing.latency) {
        link.skipped++;  // the peripheral may sleep through events when it has nothing to say
        pdu_channel(&link.channels, link.event);
        advance();
    } else {
        link.skipped = 0;
        event();
    }
}

// end: when the request to connect ended; from there the central counts
static void connect(bool central, const pdu_connect_t *c, const uint8_t peer[6], bool peer_random, bool second, uint32_t end) {
    static const uint16_t accuracy[] = {500, 250, 150, 100, 75, 50, 30, 20};
    memset(&link, 0, sizeof link);
    link.on = true, link.central = central;
    link.is = (ll_link_t){central, second, {{0}, peer_random}, c->timing, c->accuracy, LL_DATA_FIRST, LL_DATA_FIRST};
    memcpy(link.is.peer.address, peer, 6);
    link.access = c->access, link.crc = c->crc;
    link.ppm = accuracy[c->accuracy] + LL_OWN_PPM;
    link.next = end + UNIT + c->offset * UNIT;
    link.window = central ? 0 : c->window * UNIT;
    link.anchor = link.last = end;
    link.channels.second = second;
    link.channels.hop = c->hop;
    link.channels.id = c->access >> 16 ^ (c->access & 0xffff);
    pdu_channels(&link.channels, c->map);
    link.last_number = 1;  // the first packet has the number 0
    link.length_want = ll.send_most;
    link.dbm = 127;
    radio_fresh();
    for (uint32_t slot = 0; slot < 2; slot++)
        radio_slot(slot, CONTINUED | slot << 3, NULL);
    ll.adv.on = ll.start.on = false;
    up_connected();
    if (link.length_want > LL_DATA_FIRST)
        link.want |= WANT_LENGTH;
}

// ---- Advertising ------------------------------------------------------------------------------------------------

static bool for_us(const uint8_t address[6], bool random) {  // is it the address that we advertise with
    return random == ll.adv.own_random && !memcmp(address, own(random), 6);
}

// One advertisement on each channel, each with a short wait for a scanner or for a central
static void advertise(void) {
    uint8_t d[37], kind = ll.adv.kind, header = kind | (ll.adv.own_random ? SENDER_RANDOM : 0), bytes = 6 + ll.adv.bytes;
    bool connectable = kind == LL_ADV_IND || kind == LL_ADV_DIRECT_IND, scannable = kind == LL_ADV_IND || kind == LL_ADV_SCAN_IND;
    radio_heard_t h = {.header = 0};
    pdu_connect_t c;
    memcpy(d, own(ll.adv.own_random), 6);
    memcpy(d + 6, ll.adv.data, ll.adv.bytes);
    if (kind == LL_ADV_DIRECT_IND) {
        memcpy(d + 6, ll.adv.target.address, 6);
        bytes = 12;
        header |= ll.adv.target.random ? RECEIVER_RANDOM : 0;
    }
    if (connectable)
        header |= CHOICE_2;
    quiet();
    for (uint32_t channel = 37; channel < 40 && ll.adv.on; channel++) {
        if (!(ll.adv.channels >> (channel - 37) & 1))
            continue;
        radio_tune(channel, ADVERTISING_ACCESS, ADVERTISING_CRC);
        radio_slot(0, header | bytes << 8, d);
        radio_send(scannable);
        bool heard = radio_sent(radio_now() + 2 * radio_air_us(bytes)) && (connectable || scannable) &&
                     radio_hear(radio_now() + RADIO_IFS + MARGIN, &h);
        uint8_t from_random = h.header >> 6 & 1, to_random = h.header >> 7 & 1;
        if (heard && (h.header & 15) == LL_SCAN_REQ && h.bytes == 12 && scannable && for_us(h.data + 6, to_random) &&
            (!(ll.adv.filter & 1) || listed(h.data, from_random))) {
            uint8_t answer[37];
            memcpy(answer, d, 6);
            memcpy(answer + 6, ll.adv.answer, ll.adv.answer_bytes);
            radio_slot(0, LL_SCAN_RSP | (header & SENDER_RANDOM) | (6 + ll.adv.answer_bytes) << 8, answer);
            radio_sent(h.start + radio_air_us(12) + RADIO_IFS + 2 * radio_air_us(37));
        }
        radio_stop();
        if (heard && (h.header & 15) == LL_CONNECT_IND && h.bytes == 34 && connectable && !link.on && for_us(h.data + 6, to_random) &&
            (kind == LL_ADV_DIRECT_IND ? same(&ll.adv.target, h.data, from_random) : !(ll.adv.filter & 2) || listed(h.data, from_random)) &&
            pdu_connect(h.data + 12, &c))
            connect(false, &c, h.data, from_random, h.header & CHOICE_2, h.start + radio_air_us(34));
    }
}

// ---- Scanning and starting a connection ---------------------------------------------------------------------------

static bool fresh(const uint8_t address[6], bool random, uint8_t kind) {  // not reported before
    for (uint32_t i = 0; i < SEEN && i < air.seen_count; i++)
        if (air.seen[i].kind == kind && same(&air.seen[i].who, address, random))
            return false;
    typeof(air.seen[0]) *s = &air.seen[air.seen_count++ % SEEN];
    memcpy(s->who.address, address, 6);
    s->who.random = random, s->kind = kind;
    return true;
}

static void request(const uint8_t peer[6], pdu_connect_t *c, uint8_t d[34]) {
    memcpy(d, own(ll.start.own_random), 6);
    memcpy(d + 6, peer, 6);
    do
        c->access = radio_random();
    while (!pdu_access_ok(c->access));
    c->crc = radio_random() & 0xffffff;
    c->window = 1, c->offset = 1;
    c->timing = ll.start.timing;
    memcpy(c->map, ll.map, 5);
    c->hop = 5 + radio_random() % 12;
    c->accuracy = 5;  // 31 to 50 ppm, LL_OWN_PPM
    memcpy(d + 12, &c->access, 4);
    d[16] = c->crc, d[17] = c->crc >> 8, d[18] = c->crc >> 16;
    d[19] = c->window, put16(d + 20, c->offset);
    put16(d + 22, c->timing.interval), put16(d + 24, c->timing.latency), put16(d + 26, c->timing.timeout);
    memcpy(d + 28, c->map, 5);
    d[33] = c->hop | c->accuracy << 5;
}

// Listens on one advertising channel until `until`. Reports what the host scans for, and answers the advertiser that
// the host wants a connection with
static void scan(uint32_t until) {
    bool starting = ll.start.on && !link.on;
    radio_heard_t h;
    uint32_t now = radio_now(), period = ll.scan.on ? ll.scan.interval_us : SLICE, window = ll.scan.on ? ll.scan.window_us : SLICE;
    if (now - air.scan_from >= period) {
        air.scan_from = now;
        air.scan_channel = air.scan_channel == 39 ? 37 : air.scan_channel + 1;
        quiet();
    }
    if (!starting && now - air.scan_from >= window) {  // the pause of scanning
        quiet();
        return;
    }
    if ((int32_t)(until - (air.scan_from + period)) > 0)
        until = air.scan_from + period;
    if (!starting && (int32_t)(until - (air.scan_from + window)) > 0)
        until = air.scan_from + window;
    if (!air.listening) {
        radio_tune(air.scan_channel, ADVERTISING_ACCESS, ADVERTISING_CRC);
        radio_listen(starting);
        air.listening = true;
    }
    while (radio_hear(until, &h)) {
        uint8_t kind = h.header & 15, random = h.header >> 6 & 1, d[34];
        bool advertisement = kind != LL_SCAN_REQ && kind != LL_CONNECT_IND && kind <= LL_ADV_SCAN_IND && h.bytes >= 6 && h.bytes <= 37;
        bool directed = kind == LL_ADV_DIRECT_IND;
        pdu_connect_t c;
        if (advertisement && directed && h.bytes != 12)
            advertisement = false;
        if (starting && advertisement && (kind == LL_ADV_IND || directed) &&
            (!directed || (!memcmp(h.data + 6, own(ll.start.own_random), 6) && (h.header >> 7 & 1) == ll.start.own_random)) &&
            (ll.start.listed ? listed(h.data, random) : same(&ll.start.peer, h.data, random))) {
            request(h.data, &c, d);
            radio_slot(0, LL_CONNECT_IND | CHOICE_2 | (ll.start.own_random ? SENDER_RANDOM : 0) | (random ? RECEIVER_RANDOM : 0) | 34 << 8, d);
            uint32_t end = h.start + radio_air_us(h.bytes) + RADIO_IFS + radio_air_us(34);
            bool sent = radio_sent(end + MARGIN);
            radio_stop();
            air.listening = false;
            if (sent) {
                connect(true, &c, h.data, random, h.header & CHOICE_2, end);
                return;
            }
        } else if (starting) {  // nobody to answer: the receiver starts again before the hardware does
            radio_stop();
            radio_listen(true);
        }
        if (ll.scan.on && advertisement && (!directed || !memcmp(h.data + 6, own(ll.scan.own_random), 6)) &&
            (!ll.scan.listed || listed(h.data, random)) && (!ll.scan.once || fresh(h.data, random, kind))) {
            ll_address_t from = {{0}, random};
            memcpy(from.address, h.data, 6);
            up_heard(kind, &from, h.data + 6, directed ? 0 : h.bytes - 6, h.dbm);
        }
    }
}

// ---- For the host -------------------------------------------------------------------------------------------------

void ll_reset(void) {
    radio_stop();
    memset(&link, 0, sizeof link);
    memset(&air, 0, sizeof air);
    air.scan_channel = 37;
    uint8_t address[6];
    memcpy(address, ll.address, 6);
    memset(&ll, 0, sizeof ll);
    memcpy(ll.address, address, 6);
    // encryption, answers with the rejected kind, features asked by the peripheral, ping, longer packets; the second
    // way to choose channels
    ll.features[0] = 1 << 0 | 1 << 2 | 1 << 3 | 1 << 4 | 1 << 5;
    ll.features[1] = 1 << 6;
    memset(ll.map, 0xff, 4);
    ll.map[4] = 0x1f;
    ll.send_most = LL_DATA_FIRST;
    ll.quiet_10ms = 3000;
    ll.adv.channels = 7;
    ll.adv.interval_us = 1280000;
    ll.scan.interval_us = ll.scan.window_us = 10000;
}

static int32_t spare(void) {  // time until the connection needs the radio
    return link.on ? (int32_t)(event_start() - radio_now()) : INT32_MAX;
}

void ll_step(void) {
    if (link.on)
        connection();
    if (!ll.adv.on)
        air.advertise_at = radio_now();  // so that the first one goes out when the host switches it on
    if (ll.adv.on && reached(air.advertise_at) && spare() > (int32_t)SPARE) {
        air.advertise_at = radio_now() + ll.adv.interval_us + radio_random() % 10000;  // so that two do not stay in step
        advertise();
    }
    if ((ll.scan.on || (ll.start.on && !link.on)) && spare() > (int32_t)SPARE) {
        uint32_t until = radio_now() + (spare() - SPARE < SLICE ? spare() - SPARE : SLICE);
        if (ll.adv.on && (int32_t)(until - air.advertise_at) > 0)
            until = air.advertise_at;
        scan(until);
    } else
        quiet();
}

uint32_t ll_next(void) {
    uint32_t now = radio_now(), next = now + 1000000;
    if (ll.scan.on || (ll.start.on && !link.on))
        return now;
    bool waits = link.heard_in != link.heard_out && ((link.heard[link.heard_out % HEARD].header & 3) == CONTROL || up_room());
    if (link.on && (waits || link.end || link.done || link.updated))
        return now;
    if (link.on && (int32_t)(event_start() - next) < 0)
        next = event_start();
    if (ll.adv.on && (int32_t)(air.advertise_at - next) < 0)
        next = air.advertise_at;
    return next;
}

bool ll_connected(void) {
    return link.on;
}

const ll_link_t *ll_link(void) {
    return &link.is;
}

int8_t ll_dbm(void) {
    return link.dbm;
}

uint8_t ll_start(void) {
    if (link.on)
        return LL_EXISTS;  // one connection, see docs/own-firmware.md
    ll.start.on = true;
    return LL_OK;
}

uint8_t ll_start_cancel(void) {
    if (!ll.start.on)
        return LL_NOT_ALLOWED;
    ll.start.on = false;
    return LL_OK;
}

uint8_t ll_end(uint8_t reason) {
    if (!link.on || link.ending)
        return link.on ? LL_NOT_ALLOWED : LL_NO_CONNECTION;
    link.ending = true, link.ending_since = radio_now();
    say(TERMINATE_IND, &reason, 1);
    return LL_OK;
}

bool ll_send(bool first, const uint8_t *data, uint32_t bytes) {
    if (!link.on || link.packet_in - link.packet_out == LL_PACKETS || bytes > LL_HOST_MOST)
        return false;
    typeof(link.packets[0]) *p = &link.packets[link.packet_in % LL_PACKETS];
    p->first = first, p->bytes = bytes, p->sent = 0;
    memcpy(p->data, data, bytes);
    link.packet_in++;
    return true;
}

static uint8_t want(uint8_t what) {
    if (!link.on)
        return LL_NO_CONNECTION;
    if ((link.want | link.busy) & what)
        return LL_BUSY;
    link.want |= what;
    return LL_OK;
}

uint8_t ll_update(const ll_timing_t *t) {
    if (link.on && !link.central)
        return LL_UNSUPPORTED_BY_PEER;  // a peripheral asks through its host, see docs/own-firmware.md
    if (!pdu_timing_ok(t))
        return LL_BAD_VALUE;
    if (link.new_timing)
        return LL_BUSY;
    link.update = *t;
    return want(WANT_UPDATE);
}

uint8_t ll_channels(const uint8_t map[5]) {
    if (!pdu_map_ok(map))
        return LL_BAD_VALUE;
    memcpy(ll.map, map, 5);
    if (link.on && link.central && !link.new_map) {
        memcpy(link.map_want, map, 5);
        link.want |= WANT_MAP;
    }
    return LL_OK;
}

uint8_t ll_read_channels(uint8_t map[5]) {
    memcpy(map, link.channels.map, 5);
    return link.on ? LL_OK : LL_NO_CONNECTION;
}

uint8_t ll_encrypt(const uint8_t random[8], uint16_t diversifier, const uint8_t key[16]) {
    if (link.on && !link.central)
        return LL_NOT_ALLOWED;
    uint8_t e = want(WANT_ENCRYPT);
    if (e)
        return e;
    memcpy(link.name, random, 8);
    put16(link.name + 8, diversifier);
    memcpy(link.long_term, key, 16);
    return LL_OK;
}

uint8_t ll_key(const uint8_t *key) {
    if (!link.on || link.central || link.enc != ENC_KEYS)
        return link.on ? LL_NOT_ALLOWED : LL_NO_CONNECTION;
    if (!key) {  // the answer names the rejected kind if the other side can read that
        uint8_t d[2] = {ENC_REQ, LL_KEY_MISSING};
        if (link.peer_features[0] & 1 << 2)
            say(REJECT_EXT_IND, d, 2);
        else
            say(REJECT_IND, d + 1, 1);
        link.enc = ENC_OFF;
        if (link.paused)
            fail(LL_KEY_MISSING);  // it was encrypted before and would go on in the open
        return LL_OK;
    }
    ccm_key(&link.ccm, false, key, link.diversifier, link.iv);
    link.hear_enc = true;  // from here on the central says nothing in the open
    say(START_ENC_REQ, NULL, 0);
    link.enc = ENC_STARTING;
    return LL_OK;
}

uint8_t ll_ask_features(void) {
    return want(WANT_FEATURES);
}

uint8_t ll_ask_version(void) {
    return want(WANT_VERSION);
}

uint8_t ll_ask_length(uint16_t send_most) {
    if (send_most < LL_DATA_FIRST || send_most > LL_DATA_MOST)
        return LL_BAD_VALUE;
    if (!link.on)
        return LL_NO_CONNECTION;
    link.length_want = send_most;
    link.want |= WANT_LENGTH;
    return LL_OK;
}
