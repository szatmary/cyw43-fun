// SPDX-License-Identifier: MIT
// The DTLS 1.3 client of firmware/tls/dtls for libFuzzer, see dtls_fuzz.py. The fuzzer is the server and the network. It
// cannot make a tag, so records are sealed here, with the keys that the client reads with. The input is a list of steps:
// kind (1 byte), length (2 bytes, little endian) and so many bytes. Its first byte says how:
//   1 = LAX, see hs_lax.h
//   2 = messages come in pieces of 7 bytes
// With DTLS_FUZZ_TELL in the environment each datagram of the client is printed, for dtls_fuzz.py.
#include <stdio.h>
#include "hs_lax.h"
#include "dtls/dtls.h"

enum { LAX = 1, PIECES = 2 };
enum {
    MESSAGE,        // one of the handshake, as TLS has it. It gets the number that the client expects
    GOOD_FINISHED,  // a right one, in place of the bytes
    RECORD,         // its type, how (bits 0 to 3: its number, 8 = the next one; 16: with the keys before), and its text
    DATAGRAM,       // as it is
    ROUND,          // the clock goes on by so many ms (2 bytes)
    START,
    ROOT,
    GOOD_ACK,       // for all that the client has sent
    TEXT,           // of the program
    KINDS,
};
enum { NOW = 1767225600, USED = 256, SENT_MOST = 6 };

static dtls_t d;
static uint32_t ms, sent;  // sent: datagrams in this step
static uint8_t *out;
static uint32_t out_bytes;
static uint64_t used[USED];  // records that the client got, epoch << 48 | number
static uint32_t used_count;
static bool tell, pieces7;
static volatile uint32_t sum;  // so that the sanitizer sees all that is given out

static uint8_t *room(void *to, uint32_t bytes) {
    need(to == &d && !out && bytes && bytes <= DTLS_DATAGRAM);
    out_bytes = bytes;
    return out = malloc(bytes);
}

static void go(void *to, uint32_t bytes) {
    need(out && bytes == out_bytes);
    if (tell)
        printf("%d ", d.done);
    for (uint32_t i = 0; i < bytes; i++) {
        sum += out[i];
        if (tell)
            printf("%02x", out[i]);
    }
    if (tell)
        printf("\n");
    free(out);
    out = NULL;
    sent++;
}

static const dtls_out_t wire = {room, go};

static void start(void) {
    static const tls_peer_t peer = {.name = "board.test", .port = 443, .datagrams = true};
    ASAN_UNPOISON_MEMORY_REGION(&h, sizeof h);
    drawn = 0;
    proven = false;
    used_count = 0;
    dtls_begin(&d, &(dtls_setup_t){&wire, &d, &h, &peer, NOW + ms / 1000, find_root, lax ? decide : NULL, numbers}, ms);
}

static bool was_used(uint64_t record) {
    for (uint32_t i = 0; i < used_count; i++)
        if (used[i] == record)
            return true;
    return false;
}

static void note_used(uint64_t record) {
    if (used_count == USED) {  // those that the client can still take for new stay: 64 back, with the keys it has
        uint32_t kept = 0;
        for (uint32_t i = 0; i < USED; i++) {
            const dtls_keys_t *k = used[i] >> 48 == d.reader.epoch ? &d.reader : used[i] >> 48 == d.before.epoch ? &d.before : NULL;
            if (k && (used[i] & 0xffffffffffff) + 64 >= k->k.number)
                used[kept++] = used[i];
        }
        used_count = kept;
    }
    used[used_count++] = record;
}

// A datagram in memory of its own, so that the sanitizer sees every byte too many. text: what the program has to get of it
static void take(const uint8_t *data, uint32_t n, const uint8_t *text, uint32_t text_bytes) {
    uint8_t *p = malloc(n), *got;
    uint32_t got_bytes = 0;
    bool open = !d.error && !d.peer_goodbye;
    memcpy(p, data, n);
    dtls_take(&d, p, n, ms, &got, &got_bytes);
    if (text && open)
        need(d.done && got && got_bytes == text_bytes && !memcmp(got, text, text_bytes));
    else
        need(!got);
    free(p);
}

static uint32_t plain_head(uint8_t *to, int type, uint32_t bytes) {
    static uint32_t number;
    memcpy(to, (uint8_t[13]){type, 0xfe, 0xfd, 0, 0, 0, 0, number >> 24, number >> 16, number >> 8, number, bytes >> 8, bytes}, 13);
    number++;
    return 13;
}

// A record as the server would make it. how: see RECORD
static void record(int type, uint32_t how, const uint8_t *text, uint32_t n) {
    uint8_t *p = malloc(13 + DTLS_AROUND + n);
    dtls_keys_t k = how & 16 ? d.before : d.reader;
    if (!k.epoch) {
        memcpy(p + plain_head(p, type, n), text, n);
        take(p, 13 + n, NULL, 0);
    } else {
        uint64_t next = k.k.number, back = 8 - (how & 15);
        k.k.number = how & 8 ? next + (how & 7) : back > next ? 0 : next - back;
        uint64_t number = (uint64_t)k.epoch << 48 | k.k.number;
        bool fresh = !was_used(number) && (k.k.number >= next || next - 1 - k.k.number < 64);
        memcpy(p + DTLS_BEFORE, text, n);
        dtls_seal(&k, type, p + DTLS_BEFORE, n);
        aead_forget();  // k is gone
        bool open = !d.error && !d.peer_goodbye;
        take(p, n + DTLS_AROUND, type == DTLS_DATA && fresh && k.epoch > 2 ? text : NULL, n);
        if (open && fresh)
            note_used(number);
    }
    free(p);
}

static void message(const uint8_t *data, uint32_t n) {
    if (n < 4)
        return;
    uint32_t size = n - 4, piece = pieces7 ? 7 : 1100, number = d.in_number;
    uint8_t part[12 + 1100];
    for (uint32_t from = 0, bytes; from < size || !from; from += bytes) {
        bytes = size - from < piece ? size - from : piece;
        memcpy(part, (uint8_t[12]){data[0], size >> 16, size >> 8, size, number >> 8, number, from >> 16, from >> 8, from,
                                   0, bytes >> 8, bytes}, 12);
        memcpy(part + 12, data + 4 + from, bytes);
        record(DTLS_HANDSHAKE, 8, part, 12 + bytes);
        if (!size)
            break;
    }
}

static void finished(void) {
    uint8_t m[4 + HASH_MAX] = {20, 0, 0};
    if (!d.hs || h.level != HS_HANDSHAKE || h.fault.alert || h.done)
        return;
    hash_t hash = suite_hash(h.suite);
    m[3] = hash;
    finished_mac(hash, true, h.theirs, &h.transcript, m + 4);
    message(m, 4 + hash);
}

static void ack(void) {
    uint8_t text[2 + 16 * 2 * DTLS_PARTS] = {0};
    uint32_t n = 2;
    for (uint32_t part = 0; part < DTLS_PARTS; part++)
        for (int i = 0; i < 2; i++, n += 16) {
            uint64_t r = d.sent[part][i];
            memcpy(text + n, (uint8_t[16]){0, 0, 0, 0, 0, 0, r >> 56, r >> 48, 0, 0, r >> 40, r >> 32, r >> 24, r >> 16, r >> 8, r}, 16);
        }
    text[1] = n - 2;
    record(DTLS_ACK, 8, text, n);
}

static void program_text(const uint8_t *data, uint32_t n) {
    if (!d.done || d.error || n > 1450)
        return;
    uint8_t *p = malloc(n + DTLS_AROUND);
    memcpy(p + DTLS_BEFORE, data, n);
    dtls_seal_text(&d, p + DTLS_BEFORE, n);
    for (uint32_t i = 0; i < n + DTLS_AROUND; i++)
        sum += p[i];
    free(p);
}

static void step(uint32_t kind, const uint8_t *data, uint32_t n) {
    bool shook = d.hs;
    sent = 0;
    switch (kind) {
    case MESSAGE: message(data, n); break;
    case GOOD_FINISHED: finished(); break;
    case RECORD:
        if (n >= 2 && n - 2 <= 1450)
            record(data[0], data[1], data + 2, n - 2);
        break;
    case DATAGRAM: take(data, n, NULL, 0); break;
    case ROUND:
        ms += n >= 2 ? data[0] | data[1] << 8 : 0;
        dtls_round(&d, ms);
        break;
    case START: start(); break;
    case ROOT: take_root(data, n); break;
    case GOOD_ACK: ack(); break;
    case TEXT: program_text(data, n); break;
    }
    if (shook && !d.hs) {  // the memory of the handshake is not ours any more: nobody may look at it
        need(!d.done || proven || h.resumed);
        hs_wipe(&h);
        ASAN_POISON_MEMORY_REGION(&h, sizeof h);
    }
    // Whatever comes, the client answers with little: its messages once more, an ACK, an alert. A message in pieces of 7
    // bytes is many records
    need(sent <= SENT_MOST || kind == MESSAGE || kind == GOOD_FINISHED);
    need(!d.error || !d.hs);
    need(!d.done || lax);
    need(d.count <= DTLS_MESSAGES && d.small_used <= DTLS_SMALL && d.ack_count <= DTLS_ACKS);
    for (int i = 0; i < TLS_SESSIONS; i++)
        need(sessions[i].ticket.bytes <= TICKET_MAX);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n) {
    const uint8_t *end = data + n;
    if (!n)
        return 0;
    tell = getenv("DTLS_FUZZ_TELL");
    forget_all();
    aead_forget();
    ms = 1000;
    lax = *data & LAX;
    pieces7 = *data++ & PIECES;
    start();
    while (end - data >= 3) {
        uint32_t kind = data[0] % KINDS, bytes = data[1] | data[2] << 8;
        data += 3;
        bytes = bytes < end - data ? bytes : end - data;
        uint8_t *p = malloc(bytes);
        memcpy(p, data, bytes);
        step(kind, p, bytes);
        free(p);
        data += bytes;
    }
    ASAN_UNPOISON_MEMORY_REGION(&h, sizeof h);
    dtls_wipe(&d);
    hs_wipe(&h);
    fflush(stdout);
    return 0;
}
