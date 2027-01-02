// SPDX-License-Identifier: MIT
// The handshake of TLS 1.3 for libFuzzer, see hs_fuzz.py. The input is a list of steps: kind (1 byte), length (2 bytes, little
// endian) and so many bytes. Its first byte says how:
//   1 = LAX: the check of the server and its signature run, but are taken as good. Else there is no root, so nobody may get
//       to the end
//   2 = pieces of 7 bytes
#include <sanitizer/asan_interface.h>
#include <stdlib.h>
#include <string.h>

// Included, as their variables have to be as new for each input
#include "../firmware/tls/hs/later.c"
#include "../firmware/tls/hs/session.c"
#define chain_end real_chain_end
#define chain_signature real_chain_signature
#include "../firmware/tls/certificates.c"
#include "../firmware/tls/hs/chain.c"
#undef chain_end
#undef chain_signature
#include "hs.h"
#include "hs_numbers.h"

enum { LAX = 1, PIECES = 2 };
enum { TAKE, GOOD_FINISHED, LATER, START, ROOT, KINDS };  // steps. GOOD_FINISHED: a right one, in place of the bytes
enum { NOW = 1767225600 };

static hs_t h;
static later_t later;
static uint8_t root_name[32], root_key[TLS_KEY_BYTES];
static uint32_t root_bytes;
static bool lax, proven;  // proven: a chain and a signature were good

static void need(bool good) {
    if (!good)
        abort();
}

void side_pause(void) {}

hs_fault_t chain_end(void) {
    hs_fault_t fault = real_chain_end();
    return lax ? (hs_fault_t){0, HS_FINE} : fault;
}

hs_fault_t chain_signature(uint16_t scheme, const transcript_t *t, const uint8_t *signature, uint32_t n) {
    hs_fault_t fault = {0, HS_FINE};
    if (!lax || chain_verdict()->known)  // without a key there is nothing to check with
        fault = real_chain_signature(scheme, t, signature, n);
    if (lax)
        fault = (hs_fault_t){0, HS_FINE};
    proven |= !fault.alert;
    return fault;
}

static volatile uint32_t sum;  // so that the sanitizer sees all that is given out

static void send(void *to, hs_level_t level, const uint8_t *message, uint32_t bytes) {
    need(!h.fault.alert);
    for (uint32_t i = 0; i < bytes; i++)
        sum += message[i];
}

static void secret(void *to, hs_level_t level, bool ours, uint16_t suite, const uint8_t *from) {
    uint8_t key[32], iv[12];
    need(!h.fault.alert && (level != HS_APPLICATION || h.resumed || proven));
    traffic_keys(suite, from, key, iv);
    sum += key[0] + iv[0];
}

static uint32_t find_root(const uint8_t name[32], uint32_t index, uint8_t key[TLS_KEY_BYTES]) {
    if (index || memcmp(name, root_name, sizeof root_name))
        return 0;
    memcpy(key, root_key, root_bytes);
    return root_bytes;
}

static bool decide(const uint8_t key_hash[32], hs_error_t fault) {
    return true;
}

static void start(void) {
    static const hs_carrier_t carrier = {send, secret};
    static const tls_peer_t peer = {.name = "board.test", .port = 443};
    drawn = 0;
    proven = false;
    memset(&later, 0, sizeof later);
    hs_start(&h, &(hs_setup_t){&carrier, &h, &peer, true, 1024, NOW, find_root, lax ? decide : NULL, numbers});
}

static void finished(void) {
    uint8_t message[4 + HASH_MAX] = {20, 0, 0};
    if (h.level != HS_HANDSHAKE || h.fault.alert || h.done)
        return;
    hash_t hash = suite_hash(h.suite);
    message[3] = hash;
    finished_mac(hash, h.theirs, &h.transcript, message + 4);
    hs_take(&h, &later, HS_HANDSHAKE, message, 4 + message[3]);
}

// The bytes after a message in its buffer are old ones, which no sanitizer minds. So they are out of bounds while its end comes
static void guarded(uint32_t kind, const uint8_t *data, uint32_t n, uint8_t *buffer, uint32_t size, uint32_t used) {
    used = used < size ? used : size;
    ASAN_POISON_MEMORY_REGION(buffer + used, size - used);
    if (kind == TAKE)
        hs_take(&h, &later, h.level, data, n);
    else
        later_take(&later, NOW, data, n);
    ASAN_UNPOISON_MEMORY_REGION(buffer, size);
}

static void take(const uint8_t *data, uint32_t n) {  // one message or its head at a time
    for (uint32_t part; n && !h.done && !h.fault.alert; data += part, n -= part) {
        bool head = h.frame.have < 4 && !h.stream.left;
        uint32_t left = h.stream.left ? h.stream.left : head ? 4 - h.frame.have : h.frame.size - h.frame.have;
        part = n < left ? n : left;
        guarded(TAKE, data, part, h.frame.message, h.frame.room, h.stream.left ? 4 : head ? 4 : h.frame.size);
        need(!h.done);  // only finished() knows what a right Finished has in it
    }
}

static void take_later(const uint8_t *data, uint32_t n) {
    for (uint32_t part; n && !later.fault.alert; data += part, n -= part) {
        uint32_t left = later.left ? later.left : later.have < 4 ? 4 - later.have : n;
        part = n < left ? n : left;
        guarded(LATER, data, part, pieces.body, sizeof pieces.body, later.left && pieces.owner ? pieces.have + later.left : 0);
    }
}

static void step(uint32_t kind, const uint8_t *data, uint32_t n) {
    if (kind == TAKE)
        take(data, n);
    else if (kind == GOOD_FINISHED)
        finished();
    else if (kind == LATER && h.done)
        take_later(data, n);
    else if (kind == START)
        start();
    else if (kind == ROOT && lax && n > 32 && n <= 32 + sizeof root_key) {
        memcpy(root_name, data, 32);
        root_bytes = n - 32;
        memcpy(root_key, data + 32, root_bytes);
    }
    need(!h.fault.alert == !h.fault.error && !later.fault.alert == !later.fault.error);
    need(!h.done || (!h.fault.alert && (h.resumed || proven)));
    need(lax || !h.done);
    for (int i = 0; i < TLS_SESSIONS; i++)  // too long a one would only reach the next one of them
        need(sessions[i].ticket.bytes <= TICKET_MAX);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n) {
    const uint8_t *end = data + n;
    if (!n)
        return 0;
    memset(sessions, 0, sizeof sessions);
    last_number = next_place = root_bytes = 0;
    memset(&pieces, 0, sizeof pieces);
    lax = *data & LAX;
    uint32_t most = *data++ & PIECES ? 7 : 65536;
    start();
    while (end - data >= 3) {
        uint32_t kind = data[0] % KINDS, bytes = data[1] | data[2] << 8;
        data += 3;
        bytes = bytes < end - data ? bytes : end - data;
        do {  // each in memory of its own, so that the sanitizer sees every byte too many
            uint32_t part = kind == ROOT || bytes < most ? bytes : most;
            uint8_t *p = malloc(part);
            memcpy(p, data, part);
            step(kind, p, part);
            free(p);
            data += part;
            bytes -= part;
        } while (bytes);
    }
    hs_wipe(&h);
    return 0;
}

static const uint8_t message_types[] = {2, 4, 8, 11, 13, 15, 20, 24};
#include "hs_mutate.h"
