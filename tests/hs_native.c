// SPDX-License-Identifier: MIT
// The handshake of TLS 1.3 in firmware/tls/hs on a PC, for hs_native.py, which carries its messages. Each job on stdin is a
// job_t and its bytes. The answer are events on stdout, the last one is always a STATE.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "chain.h"
#include "hs.h"
#include "monocypher.h"

enum { ROOT = 1, START, TAKE, LATER, SCHEDULE, PIN };     // jobs
enum { MESSAGE = 1, SECRET, STATE, NUMBERS, DECISION };  // events

typedef struct {
    uint32_t what, bytes;
    uint32_t a, b, c, d;
} job_t;

typedef struct {
    uint32_t what, bytes;
    uint32_t a, b, c, d;
} event_t;

static struct {
    uint8_t name[32], key[TLS_KEY_BYTES];
    uint32_t bytes;
} roots[16];
static uint32_t root_count;
static uint8_t seed[32], pin[32];  // pin: the key that decide() allows
static uint64_t drawn;
static tls_peer_t peer;
static hs_t h;
static later_t later;

void tls_pause(void) {}

static void need(bool good) {
    if (!good)
        abort();
}

static void tell(event_t e, const void *data) {
    fwrite(&e, sizeof e, 1, stdout);
    fwrite(data, 1, e.bytes, stdout);
}

static void tell_message(void *to, hs_level_t level, const uint8_t *message, uint32_t bytes) {
    need(to == &h);
    tell((event_t){MESSAGE, bytes, level, 0, 0, 0}, message);
}

static void tell_secret(void *to, hs_level_t level, bool ours, uint16_t suite, const uint8_t *secret) {
    uint8_t all[HASH_MAX + 32 + 12] = {0};
    need(to == &h);
    memcpy(all, secret, hash_bytes(suite_hash(suite)));
    traffic_keys(suite, secret, all + HASH_MAX, all + HASH_MAX + 32);
    tell((event_t){SECRET, sizeof all, level, ours, suite, 0}, all);
}

static const hs_carrier_t carrier = {tell_message, tell_secret};

static int numbers(uint8_t *to, unsigned n) {  // the same for the same seed, so that a handshake can be repeated
    static const uint8_t nonce[8];
    crypto_chacha20_djb(to, NULL, n, seed, nonce, drawn);
    drawn += n / 64 + 1;
    return 1;
}

static uint32_t find_root(const uint8_t wanted[32], uint32_t index, uint8_t key[TLS_KEY_BYTES]) {
    for (uint32_t i = 0; i < root_count; i++)
        if (!memcmp(wanted, roots[i].name, 32) && !index--) {
            memcpy(key, roots[i].key, roots[i].bytes);
            return roots[i].bytes;
        }
    return 0;
}

static bool decide(const uint8_t key_hash[32], int fault) {
    tell((event_t){DECISION, 32, fault, 0, 0, 0}, key_hash);
    return !memcmp(key_hash, pin, 32);
}

static void start(const job_t *j, const uint8_t *data) {
    need(j->bytes >= 32 && j->bytes < 32 + sizeof peer.name);
    memcpy(seed, data, 32);
    memset(&peer, 0, sizeof peer);
    memcpy(peer.name, data + 32, j->bytes - 32);
    peer.port = j->d;
    drawn = 0;
    memset(&later, 0, sizeof later);
    hs_start(&h, &(hs_setup_t){&carrier, &h, &peer, j->b & 1, j->c, j->a, find_root, j->b & 2 ? decide : NULL, numbers});
}

// data is cut into pieces of j->c bytes. Each is in memory of its own, so that the sanitizer sees every byte too many
static void take(const job_t *j, const uint8_t *data) {
    for (uint32_t at = 0, n; at < j->bytes; at += n) {
        n = j->bytes - at < j->c ? j->bytes - at : j->c;
        uint8_t *p = malloc(n);
        memcpy(p, data + at, n);
        if (j->what == TAKE)
            hs_take(&h, &later, j->b, p, n);
        else
            later_take(&later, j->a, p, n);
        free(p);
    }
}

// For the examples of RFC 8448. data: the shared secret, and all messages to the Finished of the client. So many bytes of
// them come before a HelloRetryRequest (b), with the ServerHello (c), and before the Finished of the server (d)
static void schedule(const job_t *j, const uint8_t *data) {
    const br_hash_class *hash = suite_hash(j->a);
    const uint8_t *messages = data + 32;
    uint32_t size = hash_bytes(hash), finished = j->d + 4 + size;
    uint8_t out[12][HASH_MAX] = {0};
    transcript_t t;
    schedule_t s;
    need(j->b <= j->c && j->c <= j->d && finished <= j->bytes - 32);
    transcript_start(&t);
    transcript_add(&t, messages, j->b);
    transcript_choose(&t, hash);
    if (j->b)
        transcript_retry(&t);
    transcript_add(&t, messages + j->b, j->c - j->b);
    schedule_start(&s, hash, NULL);
    memcpy(out[0], s.secret, size);
    schedule_next(&s, data, 32);
    memcpy(out[1], s.secret, size);
    schedule_derive(&s, "c hs traffic", &t, out[2]);
    schedule_derive(&s, "s hs traffic", &t, out[3]);
    transcript_add(&t, messages + j->c, j->d - j->c);
    finished_mac(hash, out[3], &t, out[4]);
    transcript_add(&t, messages + j->d, finished - j->d);
    finished_mac(hash, out[2], &t, out[5]);
    schedule_next(&s, NULL, 0);
    memcpy(out[6], s.secret, size);
    schedule_derive(&s, "c ap traffic", &t, out[7]);
    schedule_derive(&s, "s ap traffic", &t, out[8]);
    schedule_derive(&s, "exp master", &t, out[9]);
    transcript_add(&t, messages + finished, j->bytes - 32 - finished);
    schedule_derive(&s, "res master", &t, out[10]);
    tell((event_t){NUMBERS, sizeof out, 0, 0, 0, 0}, out);
}

int main(void) {
    job_t j;
    while (fread(&j, sizeof j, 1, stdin) == 1) {
        uint8_t *data = malloc(j.bytes + 1);
        need(fread(data, 1, j.bytes, stdin) == j.bytes);
        switch (j.what) {
        case ROOT:
            need(root_count < sizeof roots / sizeof *roots && j.bytes > 32 && j.bytes <= 32 + TLS_KEY_BYTES);
            memcpy(roots[root_count].name, data, 32);
            roots[root_count].bytes = j.bytes - 32;
            memcpy(roots[root_count++].key, data + 32, j.bytes - 32);
            break;
        case PIN:
            need(j.bytes == 32);
            memcpy(pin, data, 32);
            break;
        case START: start(&j, data); break;
        case TAKE:
        case LATER: take(&j, data); break;
        case SCHEDULE: schedule(&j, data); break;
        default: abort();
        }
        hs_fault_t f = h.fault.alert ? h.fault : later.fault;
        uint32_t state[3] = {h.suite, h.record_max, h.resumed};
        tell((event_t){STATE, sizeof state, f.alert, f.error, h.done, h.have || h.stream.left || later_inside(&later)}, state);
        fflush(stdout);
        free(data);
    }
    hs_wipe(&h);
}
