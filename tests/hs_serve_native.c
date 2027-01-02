// SPDX-License-Identifier: MIT
// The server's handshake of TLS 1.3 in firmware/tls/hs/server.c on a PC, for hs_serve_native.py, which carries its messages.
// Jobs and events as in hs_native.c: each job on stdin is a job_t and its bytes, the last event of the answer is a STATE.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hs_numbers.h"
#include "server.h"

enum { IDENTITY = 1, START, TAKE, LATER };  // jobs
enum { MESSAGE = 1, SECRET, STATE };        // events

typedef struct {
    uint32_t what, bytes;
    uint32_t a, b, c, d;
} job_t;

typedef job_t event_t;

static uint8_t key[32], chain[8192];
static serve_identity_t identity = {chain, 0, key};
static serve_t s;
static later_t later;

void side_pause(void) {}

static void need(bool good) {
    if (!good)
        abort();
}

static void tell(event_t e, const void *data) {
    fwrite(&e, sizeof e, 1, stdout);
    fwrite(data, 1, e.bytes, stdout);
}

static void tell_message(void *to, hs_level_t level, const uint8_t *message, uint32_t bytes) {
    need(to == &s);
    tell((event_t){MESSAGE, bytes, level, 0, 0, 0}, message);
}

static void tell_secret(void *to, hs_level_t level, bool ours, uint16_t suite, const uint8_t *secret) {
    uint8_t all[HASH_MAX + 32 + 12] = {0};
    need(to == &s);
    memcpy(all, secret, suite_hash(suite));
    traffic_keys(suite, secret, all + HASH_MAX, all + HASH_MAX + 32);
    tell((event_t){SECRET, sizeof all, level, ours, suite, 0}, all);
}

static const hs_carrier_t carrier = {tell_message, tell_secret};

// data is cut into pieces of j->c bytes. Each is in memory of its own, so that the sanitizer sees every byte too many
static void take(const job_t *j, const uint8_t *data) {
    for (uint32_t at = 0, n; at < j->bytes; at += n) {
        n = j->bytes - at < j->c ? j->bytes - at : j->c;
        uint8_t *p = malloc(n);
        memcpy(p, data + at, n);
        if (j->what == TAKE)
            serve_take(&s, &later, j->b, p, n);
        else
            later_take(&later, j->a, p, n);
        free(p);
    }
}

int main(void) {
    job_t j;
    while (fread(&j, sizeof j, 1, stdin) == 1) {
        uint8_t *data = malloc(j.bytes + 1);
        need(fread(data, 1, j.bytes, stdin) == j.bytes);
        uint32_t fits = 1;
        switch (j.what) {
        case IDENTITY:  // the key, then the chain
            need(j.bytes >= 32 && j.bytes - 32 <= sizeof chain);
            memcpy(key, data, 32);
            memcpy(chain, data + 32, j.bytes - 32);
            identity.chain_bytes = j.bytes - 32;
            fits = serve_identity_fits(&identity);
            break;
        case START:
            need(j.bytes == 32);
            memcpy(seed, data, 32);
            drawn = 0;
            memset(&later, 0, sizeof later);
            serve_start(&s, &(serve_setup_t){&carrier, &s, &identity, j.a, numbers});
            break;
        case TAKE:
        case LATER: take(&j, data); break;
        default: abort();
        }
        hs_fault_t f = s.fault.alert ? s.fault : later.fault;
        uint32_t state[4] = {s.suite, s.middlebox, s.resumed, fits};
        tell((event_t){STATE, sizeof state, f.alert, f.error, s.done, s.frame.have || later_inside(&later)}, state);
        fflush(stdout);
        free(data);
    }
    serve_wipe(&s);
}
