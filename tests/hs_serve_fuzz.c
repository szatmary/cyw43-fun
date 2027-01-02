// SPDX-License-Identifier: MIT
// The server's handshake of TLS 1.3 for libFuzzer, see hs_serve_fuzz.py. The input is a list of steps as in hs_fuzz.c. Its
// first byte: 2 = pieces of 7 bytes.
// The certificate and its key are fixed ones of no worth: nobody reads the certificate here, and the client has none to check.
#include <stdlib.h>
#include <string.h>

// Included, as the key of its tickets has to be as new for each input
#include "../firmware/tls/hs/server.c"
#include "hs_numbers.h"

enum { PIECES = 2 };
enum { TAKE, GOOD_FINISHED, LATER, START, KINDS };  // steps. GOOD_FINISHED: a right one, in place of the bytes
enum { NOW = 1767225600 };

static serve_t s;
static later_t later;
static bool proven;  // a right Finished came

static void need(bool good) {
    if (!good)
        abort();
}

void side_pause(void) {}

static volatile uint32_t sum;  // so that the sanitizer sees all that is given out

static void carry(void *to, hs_level_t level, const uint8_t *message, uint32_t bytes) {
    need(!s.fault.alert && (level != HS_APPLICATION || proven));
    for (uint32_t i = 0; i < bytes; i++)
        sum += message[i];
}

static void keys(void *to, hs_level_t level, bool ours, uint16_t suite, const uint8_t *from) {
    uint8_t key[32], iv[12];
    need(!s.fault.alert && (level != HS_APPLICATION || proven));
    traffic_keys(suite, from, key, iv);
    sum += key[0] + iv[0];
}

static void start(void) {
    static const hs_carrier_t carrier = {carry, keys};
    static const uint8_t chain[] = {0, 5, 0x30, 3, 2, 1, 0}, key[32] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const serve_identity_t identity = {chain, sizeof chain, key};
    drawn = 0;
    proven = false;
    memset(&later, 0, sizeof later);
    serve_start(&s, &(serve_setup_t){&carrier, &s, &identity, NOW, numbers});
}

static void finished(void) {
    uint8_t message[4 + HASH_MAX] = {FINISHED, 0, 0};
    if (s.level != HS_HANDSHAKE || s.fault.alert || s.done || s.frame.have)
        return;
    message[3] = suite_hash(s.suite);
    finished_mac(message[3], s.theirs, &s.transcript, message + 4);
    proven = true;
    serve_take(&s, &later, HS_HANDSHAKE, message, 4 + message[3]);
    need(s.done);
}

static void step(uint32_t kind, const uint8_t *data, uint32_t n) {
    if (kind == TAKE && !s.done) {
        serve_take(&s, &later, s.level, data, n);
        need(!s.done);  // only finished() knows what a right Finished has in it
    } else if (kind == GOOD_FINISHED)
        finished();
    else if (kind == LATER && s.done)
        later_take(&later, NOW, data, n);
    else if (kind == START)
        start();
    need(!s.fault.alert == !s.fault.error && !later.fault.alert == !later.fault.error);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n) {
    const uint8_t *end = data + n;
    if (!n)
        return 0;
    ticket_key_made = false;
    uint32_t most = *data++ & PIECES ? 7 : 65536;
    start();
    while (end - data >= 3) {
        uint32_t kind = data[0] % KINDS, bytes = data[1] | data[2] << 8;
        data += 3;
        bytes = bytes < end - data ? bytes : end - data;
        do {  // each in memory of its own, so that the sanitizer sees every byte too many
            uint32_t part = bytes < most ? bytes : most;
            uint8_t *p = malloc(part);
            memcpy(p, data, part);
            step(kind, p, part);
            free(p);
            data += part;
            bytes -= part;
        } while (bytes);
    }
    serve_wipe(&s);
    return 0;
}

static const uint8_t message_types[] = {CLIENT_HELLO, NEW_SESSION_TICKET, CERTIFICATE, CERTIFICATE_VERIFY, FINISHED, KEY_UPDATE};
#include "hs_mutate.h"
