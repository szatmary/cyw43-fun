// SPDX-License-Identifier: MIT
// The host's side of our link layer: HCI commands, events and data, in the two rings that the vendor's controller has too.
// So the host (BTstack in addons/bluetooth/chip/port.c, or the Pico in pico/bus/cyw_hci.c) is the same for both. In a
// ring each packet is: its length (3 bytes), its type, the packet, filled up to 4 bytes.
#include "hci.h"
#include "ll.h"
#include "radio.h"

enum { RING = 0x1000, COMMAND = 1, DATA = 2, EVENT = 4, PACKET_MOST = 4 + 255 };
enum {
    DISCONNECTED = 0x05, ENCRYPTED = 0x08, REMOTE_VERSION = 0x0c, COMPLETE = 0x0e, STATUS = 0x0f, HARDWARE_ERROR = 0x10,
    PACKETS_DONE = 0x13, OVERFLOW = 0x1a, KEY_RENEWED = 0x30, LE = 0x3e, QUIET = 0x57,
};
enum { LE_CONNECTED = 1, LE_HEARD, LE_UPDATED, LE_FEATURES, LE_KEY_WANTED, LE_LENGTHS = 7, LE_CHANNEL_CHOICE = 0x14 };

typedef struct {
    uint8_t down[RING], up[RING];  // from the host, to the host
    volatile uint32_t down_in, down_out, up_in, up_out;
} rings_t;

static rings_t *rings;
static struct {
    uint64_t mask, mask2, le_mask;
    bool host_counts;    // the host says how many packets it can take
    uint32_t host_room;
} hci;
uint32_t hci_faults;

static uint32_t get16(const uint8_t *p) {
    return p[0] | p[1] << 8;
}

static void put16(uint8_t *p, uint32_t v) {
    p[0] = v, p[1] = v >> 8;
}

static uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    memcpy(&v, p, 8);
    return v;
}

// ---- To the host --------------------------------------------------------------------------------------------------

static uint32_t room(void) {
    return (rings->up_out - rings->up_in - 4) % RING;
}

static void up(uint8_t type, const uint8_t *head, uint32_t head_bytes, const uint8_t *data, uint32_t bytes) {
    uint32_t in = rings->up_in % RING, whole = head_bytes + bytes, first = whole | (uint32_t)type << 24;
    uint8_t packet[4 + PACKET_MOST + 3] = {0};
    for (uint32_t i = 0; room() < 4 + ((whole + 3) & ~3u); i++) {
        if (i == 1000) {
            hci_faults++;
            return;
        }
        radio_wait(radio_now() + 100);
    }
    memcpy(packet, &first, 4);
    memcpy(packet + 4, head, head_bytes);
    memcpy(packet + 4 + head_bytes, data, bytes);
    whole = 4 + ((whole + 3) & ~3u);
    uint32_t part = whole < RING - in ? whole : RING - in;
    memcpy(rings->up + in, packet, part);
    memcpy(rings->up, packet + part, whole - part);
    rings->up_in = (in + whole) % RING;
}

static void event(uint8_t code, const uint8_t *data, uint32_t bytes) {
    uint8_t head[2] = {code, bytes};
    bool always = code == COMPLETE || code == STATUS || code == PACKETS_DONE;
    if (always || (code <= 64 ? hci.mask >> (code - 1) & 1 : code == QUIET && hci.mask2 >> 23 & 1))
        up(EVENT, head, 2, data, bytes);
}

static void le_event(uint8_t kind, uint8_t *data, uint32_t bytes) {  // data[0] is for the kind
    data[0] = kind;
    if (hci.le_mask >> (kind - 1) & 1)
        event(LE, data, bytes);
}

static void complete(uint16_t command, const uint8_t *result, uint32_t bytes) {
    uint8_t d[3 + 68] = {1, command, command >> 8};
    memcpy(d + 3, result, bytes);
    event(COMPLETE, d, 3 + bytes);
}

static void status(uint16_t command, uint8_t code) {
    uint8_t d[4] = {code, 1, command, command >> 8};
    event(STATUS, d, 4);
}

void up_connected(void) {
    const ll_link_t *l = ll_link();
    uint8_t d[19] = {0, LL_OK, LL_HANDLE, 0, !l->central, l->peer.random};
    memcpy(d + 6, l->peer.address, 6);
    put16(d + 12, l->timing.interval), put16(d + 14, l->timing.latency), put16(d + 16, l->timing.timeout);
    d[18] = l->central ? 0 : l->peer_accuracy;
    le_event(LE_CONNECTED, d, sizeof d);
    uint8_t choice[4] = {0, LL_HANDLE, 0, l->csa2};
    le_event(LE_CHANNEL_CHOICE, choice, sizeof choice);
}

void up_ended(uint8_t reason) {
    uint8_t d[4] = {LL_OK, LL_HANDLE, 0, reason};
    event(DISCONNECTED, d, sizeof d);
}

bool up_room(void) {
    return (!hci.host_counts || hci.host_room) && room() >= 4 + 4 + 256;
}

void up_data(bool first, const uint8_t *data, uint32_t bytes) {
    uint8_t head[4] = {LL_HANDLE, first ? 0x20 : 0x10, bytes, 0};
    hci.host_room -= hci.host_counts;
    up(DATA, head, 4, data, bytes);
}

void up_sent(void) {
    uint8_t d[5] = {1, LL_HANDLE, 0, 1, 0};
    event(PACKETS_DONE, d, sizeof d);
}

void up_heard(uint8_t kind, const ll_address_t *from, const uint8_t *data, uint32_t bytes, int8_t dbm) {
    static const uint8_t names[] = {[LL_ADV_IND] = 0, [LL_ADV_DIRECT_IND] = 1, [LL_ADV_SCAN_IND] = 2, [LL_ADV_NONCONN_IND] = 3, [LL_SCAN_RSP] = 4};
    uint8_t d[12 + 31] = {0, 1, names[kind], from->random};
    memcpy(d + 4, from->address, 6);
    d[10] = bytes;
    memcpy(d + 11, data, bytes);
    d[11 + bytes] = dbm;
    le_event(LE_HEARD, d, 12 + bytes);
}

void up_key_wanted(const uint8_t random[8], uint16_t diversifier) {
    uint8_t d[13] = {0, LL_HANDLE, 0};
    memcpy(d + 3, random, 8);
    put16(d + 11, diversifier);
    le_event(LE_KEY_WANTED, d, sizeof d);
}

void up_encrypted(uint8_t code, bool again) {
    uint8_t d[4] = {code, LL_HANDLE, 0, !code};
    event(again ? KEY_RENEWED : ENCRYPTED, d, again ? 3 : 4);
}

void up_features(uint8_t code, const uint8_t features[8]) {
    uint8_t d[12] = {0, code, LL_HANDLE, 0};
    memcpy(d + 4, features, 8);
    le_event(LE_FEATURES, d, sizeof d);
}

void up_version(uint8_t code, uint8_t version, uint16_t company, uint16_t sub) {
    uint8_t d[8] = {code, LL_HANDLE, 0, version};
    put16(d + 4, company), put16(d + 6, sub);
    event(REMOTE_VERSION, d, sizeof d);
}

void up_updated(uint8_t code) {
    const ll_link_t *l = ll_link();
    uint8_t d[10] = {0, code, LL_HANDLE, 0};
    put16(d + 4, l->timing.interval), put16(d + 6, l->timing.latency), put16(d + 8, l->timing.timeout);
    le_event(LE_UPDATED, d, sizeof d);
}

void up_lengths(void) {
    const ll_link_t *l = ll_link();
    uint8_t d[11] = {0, LL_HANDLE, 0};
    put16(d + 3, l->send_most), put16(d + 5, radio_air_us(l->send_most + CCM_CHECK));
    put16(d + 7, l->hear_most), put16(d + 9, radio_air_us(l->hear_most + CCM_CHECK));
    le_event(LE_LENGTHS, d, sizeof d);
}

void up_quiet(void) {
    uint8_t d[2] = {LL_HANDLE, 0};
    event(QUIET, d, sizeof d);
}

// ---- Commands -----------------------------------------------------------------------------------------------------

enum {
    DISCONNECT = 0x0406, READ_REMOTE_VERSION = 0x041d, SET_MASK = 0x0c01, RESET = 0x0c03, HOST_COUNTS = 0x0c31,
    HOST_ROOM = 0x0c33, HOST_DONE = 0x0c35, SET_MASK_2 = 0x0c63, READ_QUIET = 0x0c7b, WRITE_QUIET = 0x0c7c,
    READ_VERSION = 0x1001, READ_COMMANDS = 0x1002, READ_FEATURES = 0x1003, READ_ROOM = 0x1005, READ_ADDRESS = 0x1009,
    READ_DBM = 0x1405, LE_SET_MASK = 0x2001, LE_READ_ROOM, LE_READ_FEATURES, LE_SET_RANDOM = 0x2005, LE_ADV_SET, LE_ADV_DATA = 0x2008,
    LE_ADV_ANSWER, LE_ADV_ON, LE_SCAN_SET, LE_SCAN_ON, LE_CONNECT, LE_CONNECT_CANCEL, LE_WHITE_SIZE, LE_WHITE_CLEAR,
    LE_WHITE_ADD, LE_WHITE_REMOVE, LE_UPDATE, LE_SET_CHANNELS, LE_READ_CHANNELS, LE_ASK_FEATURES, LE_ENCRYPT_BLOCK, LE_RANDOM,
    LE_ENCRYPT, LE_KEY, LE_NO_KEY, LE_READ_STATES, LE_SET_LENGTH = 0x2022, LE_READ_LENGTH, LE_WRITE_LENGTH, LE_READ_LENGTH_MOST = 0x202f,
    SET_ADDRESS = 0xfc01,  // as the vendor's controller has it
};

// Where the standard has each command in the list of those that a controller knows: byte, bit
static const struct {
    uint16_t command;
    uint8_t byte, bit;
} known[] = {
    {DISCONNECT, 0, 5}, {READ_REMOTE_VERSION, 2, 7}, {SET_MASK, 5, 6}, {RESET, 5, 7}, {HOST_COUNTS, 10, 5}, {HOST_ROOM, 10, 6},
    {HOST_DONE, 10, 7}, {SET_MASK_2, 22, 2}, {READ_QUIET, 32, 4}, {WRITE_QUIET, 32, 5}, {READ_VERSION, 14, 3}, {READ_FEATURES, 14, 5},
    {READ_ROOM, 14, 7}, {READ_ADDRESS, 15, 1}, {READ_DBM, 15, 5}, {LE_SET_MASK, 25, 0}, {LE_READ_ROOM, 25, 1}, {LE_READ_FEATURES, 25, 2},
    {LE_SET_RANDOM, 25, 4}, {LE_ADV_SET, 25, 5}, {LE_ADV_DATA, 25, 7}, {LE_ADV_ANSWER, 26, 0}, {LE_ADV_ON, 26, 1}, {LE_SCAN_SET, 26, 2},
    {LE_SCAN_ON, 26, 3}, {LE_CONNECT, 26, 4}, {LE_CONNECT_CANCEL, 26, 5}, {LE_WHITE_SIZE, 26, 6}, {LE_WHITE_CLEAR, 26, 7},
    {LE_WHITE_ADD, 27, 0}, {LE_WHITE_REMOVE, 27, 1}, {LE_UPDATE, 27, 2}, {LE_SET_CHANNELS, 27, 3}, {LE_READ_CHANNELS, 27, 4},
    {LE_ASK_FEATURES, 27, 5}, {LE_ENCRYPT_BLOCK, 27, 6}, {LE_RANDOM, 27, 7}, {LE_ENCRYPT, 28, 0}, {LE_KEY, 28, 1}, {LE_NO_KEY, 28, 2},
    {LE_READ_STATES, 28, 3}, {LE_SET_LENGTH, 33, 6}, {LE_READ_LENGTH, 33, 7}, {LE_WRITE_LENGTH, 34, 0}, {LE_READ_LENGTH_MOST, 35, 3},
};

static void reset(void) {
    ll_reset();
    memset(&hci, 0, sizeof hci);
    hci.mask = 0x1fffffffffffull;
    hci.le_mask = 0x1f;
}

static ll_address_t address(const uint8_t *p) {  // its type, then the address
    ll_address_t a = {{0}, p[0] & 1};
    memcpy(a.address, p + 1, 6);
    return a;
}

static int white(const ll_address_t *a) {
    for (uint32_t i = 0; i < ll.white_count; i++)
        if (!memcmp(&ll.white[i], a, sizeof *a))
            return i;
    return -1;
}

// Returns the bytes that the command needs at least; with fewer it is refused
static uint32_t needs(uint16_t command) {
    switch (command) {
    case DISCONNECT: return 3;
    case SET_MASK: case SET_MASK_2: case LE_SET_MASK: return 8;
    case HOST_COUNTS: case LE_ADV_ON: case HOST_DONE: return 1;
    case HOST_ROOM: case LE_SCAN_SET: case LE_WHITE_ADD: case LE_WHITE_REMOVE: return 7;
    case READ_REMOTE_VERSION: case READ_QUIET: case READ_DBM: case LE_SCAN_ON: case LE_READ_CHANNELS: case LE_ASK_FEATURES: case LE_NO_KEY: return 2;
    case WRITE_QUIET: case LE_WRITE_LENGTH: return 4;
    case LE_SET_RANDOM: case SET_ADDRESS: case LE_SET_LENGTH: return 6;
    case LE_ADV_SET: return 15;
    case LE_ADV_DATA: case LE_ADV_ANSWER: case LE_ENCRYPT_BLOCK: return 32;
    case LE_CONNECT: return 25;
    case LE_UPDATE: return 14;
    case LE_SET_CHANNELS: return 5;
    case LE_ENCRYPT: return 28;
    case LE_KEY: return 18;
    }
    return 0;
}

static void command(uint16_t c, const uint8_t *p, uint32_t bytes) {
    uint8_t r[68] = {LL_OK}, n = 1;  // the answer: a code, then what the command gives
    bool connection = bytes >= 2 && get16(p) == LL_HANDLE && ll_connected();
    if (bytes < needs(c)) {
        r[0] = LL_BAD_VALUE;
        complete(c, r, 1);
        return;
    }
    switch (c) {
    case DISCONNECT:
        status(c, connection ? ll_end(p[2]) : LL_NO_CONNECTION);
        return;
    case READ_REMOTE_VERSION:
        status(c, connection ? ll_ask_version() : LL_NO_CONNECTION);
        return;
    case SET_MASK:
        hci.mask = get64(p);
        break;
    case SET_MASK_2:
        hci.mask2 = get64(p);
        break;
    case LE_SET_MASK:
        hci.le_mask = get64(p);
        break;
    case RESET:
        reset();
        break;
    case HOST_COUNTS:
        hci.host_counts = p[0] & 1;
        break;
    case HOST_ROOM:
        hci.host_room = get16(p + 3);
        break;
    case HOST_DONE:  // has no answer
        for (uint32_t i = 0; i < p[0] && 1 + 4 * (i + 1) <= bytes; i++)
            hci.host_room += get16(p + 3 + 4 * i);
        return;
    case READ_QUIET:
    case WRITE_QUIET:
        if (!connection)
            r[0] = LL_NO_CONNECTION;
        else if (c == WRITE_QUIET && !get16(p + 2))
            r[0] = LL_BAD_VALUE;
        else if (c == WRITE_QUIET)
            ll.quiet_10ms = get16(p + 2);
        put16(r + 1, LL_HANDLE);
        n = 3;
        if (c == READ_QUIET)
            put16(r + 3, ll.quiet_10ms), n = 5;
        break;
    case READ_VERSION:
        r[1] = r[4] = LL_VERSION;
        put16(r + 2, 1), put16(r + 5, LL_COMPANY), put16(r + 7, 1);
        n = 9;
        break;
    case READ_COMMANDS:
        for (uint32_t i = 0; i < sizeof known / sizeof *known; i++)
            r[1 + known[i].byte] |= 1 << known[i].bit;
        n = 65;
        break;
    case READ_FEATURES:
        r[5] = 0x60;  // LE, and no classic Bluetooth
        n = 9;
        break;
    case READ_ROOM:
        put16(r + 1, LL_HOST_MOST), put16(r + 4, LL_PACKETS);
        n = 8;
        break;
    case READ_ADDRESS:
        memcpy(r + 1, ll.address, 6);
        n = 7;
        break;
    case READ_DBM:
        r[0] = connection ? LL_OK : LL_NO_CONNECTION;
        put16(r + 1, LL_HANDLE);
        r[3] = ll_dbm();
        n = 4;
        break;
    case LE_READ_ROOM:
        put16(r + 1, LL_HOST_MOST), r[3] = LL_PACKETS;
        n = 4;
        break;
    case LE_READ_FEATURES:
        memcpy(r + 1, ll.features, 8);
        n = 9;
        break;
    case LE_SET_RANDOM:
        memcpy(ll.random, p, 6);
        break;
    case SET_ADDRESS:
        memcpy(ll.address, p, 6);
        break;
    case LE_ADV_SET: {  // interval from, to (0.625 ms), kind, own address, the device it is for, channels, who may answer
        static const uint8_t kinds[] = {LL_ADV_IND, 0xff, LL_ADV_SCAN_IND, LL_ADV_NONCONN_IND, LL_ADV_DIRECT_IND};
        uint32_t to = get16(p + 2);
        if (ll.adv.on)
            r[0] = LL_NOT_ALLOWED;
        else if (p[4] > 4 || kinds[p[4]] == 0xff || p[5] > 1)  // no directed ones in quick succession, no private addresses
            r[0] = LL_UNSUPPORTED_VALUE;
        else if (to < 0x20 || to > 0x4000 || get16(p) > to || !(p[13] & 7) || p[14] > 3)
            r[0] = LL_BAD_VALUE;
        else {
            ll.adv.interval_us = to * 625;  // the longest that the host allows: the radio is on least
            ll.adv.kind = kinds[p[4]], ll.adv.own_random = p[5];
            ll.adv.target = address(p + 6);
            ll.adv.channels = p[13] & 7, ll.adv.filter = p[14];
        }
        break;
    }
    case LE_ADV_DATA:
    case LE_ADV_ANSWER:
        if (p[0] > 31)
            r[0] = LL_BAD_VALUE;
        else if (c == LE_ADV_DATA)
            memcpy(ll.adv.data, p + 1, ll.adv.bytes = p[0]);
        else
            memcpy(ll.adv.answer, p + 1, ll.adv.answer_bytes = p[0]);
        break;
    case LE_ADV_ON: {
        bool connectable = ll.adv.kind == LL_ADV_IND || ll.adv.kind == LL_ADV_DIRECT_IND;
        if (p[0] && connectable && ll_connected())
            r[0] = LL_NOT_ALLOWED;  // one connection
        else
            ll.adv.on = p[0];
        break;
    }
    case LE_SCAN_SET: {  // kind, interval, window (0.625 ms), own address, who is reported
        uint32_t interval = get16(p + 1), window = get16(p + 3);
        if (ll.scan.on)
            r[0] = LL_NOT_ALLOWED;
        else if (p[5] > 1 || p[6] > 1)
            r[0] = LL_UNSUPPORTED_VALUE;
        else if (p[0] > 1 || interval < 4 || interval > 0x4000 || window < 4 || window > interval)
            r[0] = LL_BAD_VALUE;
        else {  // p[0], asking each advertiser for more, is not done: the scan hears the advertisements only
            ll.scan.interval_us = interval * 625, ll.scan.window_us = window * 625;
            ll.scan.own_random = p[5], ll.scan.listed = p[6];
        }
        break;
    }
    case LE_SCAN_ON:
        ll.scan.on = p[0], ll.scan.once = p[1];
        break;
    case LE_CONNECT: {  // scan interval, window, from the list, the device, own address, interval from, to, latency, time limit
        ll_timing_t t = {get16(p + 15), get16(p + 17), get16(p + 19)};
        if (ll.start.on)
            r[0] = LL_NOT_ALLOWED;
        else if (p[4] > 1 || p[5] > 1 || p[12] > 1)
            r[0] = LL_UNSUPPORTED_VALUE;
        else if (get16(p + 13) > t.interval || !pdu_timing_ok(&t))
            r[0] = LL_BAD_VALUE;
        else {
            ll.start.listed = p[4], ll.start.peer = address(p + 5), ll.start.own_random = p[12], ll.start.timing = t;
            r[0] = ll_start();
        }
        status(c, r[0]);
        return;
    }
    case LE_CONNECT_CANCEL:
        r[0] = ll_start_cancel();
        complete(c, r, 1);
        if (!r[0]) {  // the standard wants the event of a connection that is none
            uint8_t d[19] = {0, LL_NO_CONNECTION};
            le_event(LE_CONNECTED, d, sizeof d);
        }
        return;
    case LE_WHITE_SIZE:
        r[1] = LL_WHITE;
        n = 2;
        break;
    case LE_WHITE_CLEAR:
        ll.white_count = 0;
        break;
    case LE_WHITE_ADD: {
        ll_address_t a = address(p);
        if (p[0] > 1)
            r[0] = LL_UNSUPPORTED_VALUE;
        else if (white(&a) >= 0)
            break;
        else if (ll.white_count == LL_WHITE)
            r[0] = LL_NO_MEMORY;
        else
            ll.white[ll.white_count++] = a;
        break;
    }
    case LE_WHITE_REMOVE: {
        ll_address_t a = address(p);
        int i = white(&a);
        if (i >= 0)
            ll.white[i] = ll.white[--ll.white_count];
        break;
    }
    case LE_UPDATE: {  // interval from, to, latency, time limit
        ll_timing_t t = {get16(p + 4), get16(p + 6), get16(p + 8)};
        status(c, !connection ? LL_NO_CONNECTION : get16(p + 2) > t.interval ? LL_BAD_VALUE : ll_update(&t));
        return;
    }
    case LE_SET_CHANNELS:
        r[0] = ll_channels(p);
        break;
    case LE_READ_CHANNELS:
        r[0] = connection ? ll_read_channels(r + 3) : LL_NO_CONNECTION;
        put16(r + 1, LL_HANDLE);
        n = 8;
        break;
    case LE_ASK_FEATURES:
        status(c, connection ? ll_ask_features() : LL_NO_CONNECTION);
        return;
    case LE_ENCRYPT_BLOCK: {  // key and text, the lowest byte first
        uint8_t key[16], text[16];
        for (uint32_t i = 0; i < 16; i++)
            key[i] = p[15 - i], text[i] = p[31 - i];
        radio_aes(key, text, text);
        for (uint32_t i = 0; i < 16; i++)
            r[1 + i] = text[15 - i];
        n = 17;
        break;
    }
    case LE_RANDOM:
        for (uint32_t i = 0; i < 2; i++) {
            uint32_t v = radio_random();
            memcpy(r + 1 + 4 * i, &v, 4);
        }
        n = 9;
        break;
    case LE_ENCRYPT:  // the name of the key (a random number and a diversifier) and the key
        status(c, connection ? ll_encrypt(p + 2, get16(p + 10), p + 12) : LL_NO_CONNECTION);
        return;
    case LE_KEY:
    case LE_NO_KEY:
        r[0] = connection ? ll_key(c == LE_KEY ? p + 2 : NULL) : LL_NO_CONNECTION;
        put16(r + 1, LL_HANDLE);
        n = 3;
        break;
    case LE_READ_STATES:
        r[1] = 0xd7;  // advertising of each kind but quick directed, scanning without asking, starting, a connection
        n = 9;
        break;
    case LE_SET_LENGTH:
        r[0] = connection ? ll_ask_length(get16(p + 2) < LL_DATA_MOST ? get16(p + 2) : LL_DATA_MOST) : LL_NO_CONNECTION;
        put16(r + 1, LL_HANDLE);
        n = 3;
        break;
    case LE_READ_LENGTH:
        put16(r + 1, ll.send_most), put16(r + 3, radio_air_us(ll.send_most + CCM_CHECK));
        n = 5;
        break;
    case LE_WRITE_LENGTH:
        if (get16(p) < LL_DATA_FIRST || get16(p) > 251)
            r[0] = LL_BAD_VALUE;
        else
            ll.send_most = get16(p) < LL_DATA_MOST ? get16(p) : LL_DATA_MOST;
        break;
    case LE_READ_LENGTH_MOST:
        for (uint32_t i = 0; i < 2; i++)
            put16(r + 1 + 4 * i, LL_DATA_MOST), put16(r + 3 + 4 * i, radio_air_us(LL_DATA_MOST + CCM_CHECK));
        n = 9;
        break;
    default:
        r[0] = LL_UNKNOWN_COMMAND;
    }
    complete(c, r, n);
}

// ---- From the host ------------------------------------------------------------------------------------------------

static void data(const uint8_t *p, uint32_t bytes) {
    uint32_t to = get16(p), first = (to >> 12 & 3) != 1;
    if ((to & 0xfff) != LL_HANDLE || !ll_connected())
        return;  // for a connection that has ended meanwhile
    if (!ll_send(first, p + 4, bytes - 4)) {
        uint8_t d[1] = {1};
        event(OVERFLOW, d, 1);
    }
}

void hci_step(void) {
    uint8_t packet[PACKET_MOST + 3];
    while (rings) {
        uint32_t out = rings->down_out % RING, have = (rings->down_in - out) % RING, head;
        if (!have)
            return;
        for (uint32_t i = 0; i < 4; i++)
            ((uint8_t *)&head)[i] = rings->down[(out + i) % RING];
        uint32_t bytes = head & 0xffffff, type = head >> 24, whole = 4 + ((bytes + 3) & ~3u);
        if (have < whole || bytes > PACKET_MOST) {  // the ring is broken: what is in it goes, and the host is told
            uint8_t code = 0;
            rings->down_out = rings->down_in;
            hci_faults++;
            event(HARDWARE_ERROR, &code, 1);
            return;
        }
        for (uint32_t i = 0; i < bytes; i++)
            packet[i] = rings->down[(out + 4 + i) % RING];
        rings->down_out = (out + whole) % RING;
        if (type == COMMAND && bytes >= 3 && packet[2] == bytes - 3)
            command(get16(packet), packet + 3, bytes - 3);
        else if (type == DATA && bytes >= 4 && get16(packet + 2) == bytes - 4 && bytes - 4 <= LL_HOST_MOST)
            data(packet, bytes);
        else
            hci_faults++;
    }
}

void hci_start(void *memory, const uint8_t address[6]) {
    rings = memory;
    memcpy(ll.address, address, 6);
    reset();
}
