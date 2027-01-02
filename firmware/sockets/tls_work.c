// SPDX-License-Identifier: MIT
#include "tls_work.h"
#include <string.h>
#include "clock.h"
#include "crypto_random.h"
#include "loop.h"
#include "monocypher.h"
#include "tls_record.h"
#include "../base/side.h"

CYW_SHARED(net_question_t, question);

enum {
    HELLO_BYTES = 512 + 325,  // in a handshake BearSSL reads records in pieces. This is the least that it takes
    WORK_STACK = 4608,
};

tls_shake_t work;
bool work_seeded;

static struct {
    uint8_t in[HELLO_BYTES];
    uint8_t *key;  // where the root goes
    uint32_t key_bytes;
    int refused;  // the errno of the program, 0 = it has allowed the server
    const hs_carrier_t *carrier;
    bool sent;    // BearSSL: what has moved
    uint32_t moved;
} inside;
static side_work_t side;
static uint32_t work_stack[WORK_STACK / 4] __attribute__((aligned(8)));
static crypto_random_t chance;

// ---- Its stack ----------------------------------------------------------------------------------

static void work_loop(void) {
    for (;;) {
        work.run(work.with);
        work.run = NULL;
        side_wait();
    }
}

bool work_round(void) {
    if (work.run && !work.waits)
        side_go(&side);
    return work.run;
}

void work_run(void (*what)(void *with), void *with) {
    work.run = what;
    work.with = with;
}

void work_begin(const void *owner, const tls_peer_t *peer) {
    work.owner = owner;
    work.peer = peer;
    side_begin(&side, work_stack, sizeof work_stack, work_loop);
}

void work_end(void) {
    uint32_t left = side_left(&side);
    if (left < health.tls_stack_left)
        health.tls_stack_left = left;
    side_end(&side);
    crypto_wipe(&work, sizeof work);
    crypto_wipe(&inside, sizeof inside);
}

// ---- Questions to the Pico ----------------------------------------------------------------------

static int fault_for_pico(hs_error_t e) {
    static const int8_t errors[] = {[HS_FINE] = NET_OK,     [HS_PROTOCOL] = NET_E_PROTOCOL, [HS_DAMAGED] = NET_E_DAMAGED, [HS_NAME] = NET_E_NAME,
                                    [HS_DATE] = NET_E_DATE, [HS_TRUST] = NET_E_TRUST,       [HS_RANDOM] = NET_E_STATE};
    return errors[e];
}

static void ask(uint32_t kind, const uint8_t hash[32]) {
    question.kind = kind;
    memcpy(question.hash, hash, sizeof question.hash);
    work.waits = true;
    publish();
    question.number++;
    while (work.waits)
        side_wait();
}

static uint32_t find_root(const uint8_t name[32], uint32_t index, uint8_t key[TLS_KEY_BYTES]) {
    question.index = index;
    inside.key = key;
    ask(NET_ASKS_ROOT, name);
    return inside.key_bytes;
}

static bool decide(const uint8_t key_hash[32], hs_error_t fault) {
    question.socket = work.peer->socket;
    question.fault = fault_for_pico(fault);
    ask(NET_ASKS_DECISION, key_hash);
    return !inside.refused;
}

static int random_numbers(uint8_t *to, unsigned n) {
    crypto_random(&chance, to, n);
    return 1;
}

int work_error(int e) {
    health.tls_error = e;
    return e == BAD_RECORD_MAC ? NET_E_DAMAGED : NET_E_PROTOCOL;
}

// ---- Our handshake ------------------------------------------------------------------------------

static void hs_begin(void *to) {
    hs_start(&work.hs, &(hs_setup_t){.carrier = inside.carrier,
                                     .to = to,
                                     .peer = work.peer,
                                     .session_id = true,
                                     .now = clock_now(),
                                     .find_root = find_root,
                                     .decide = work.peer->decides ? decide : NULL,
                                     .random = random_numbers});
    inside.refused = 0;  // an old session: there is a full handshake instead
}

void work_hs(const hs_carrier_t *carrier, void *to) {
    inside.carrier = carrier;
    work_run(hs_begin, to);  // not here: the program may have to decide about an old session
}

int work_hs_failed(void) {
    hs_fault_t f = work.hs.fault;
    if (!f.alert)
        return 0;
    health.tls_error = f.alert;
    return inside.refused ? NET_E_ERRNO - inside.refused : fault_for_pico(f.error);
}

// ---- The handshake of BearSSL -------------------------------------------------------------------

static int engine_error(int e) {
    health.tls_error = e;
    switch (e) {
    case BR_ERR_X509_BAD_SERVER_NAME: return NET_E_NAME;
    case BR_ERR_X509_EXPIRED: return NET_E_DATE;
    case BR_ERR_X509_NOT_TRUSTED: return NET_E_TRUST;
    case BR_ERR_BAD_MAC:
    case BR_ERR_BAD_SIGNATURE:
    case BR_ERR_BAD_FINISHED: return NET_E_DAMAGED;
    default: return e > BR_ERR_X509_OK && e < BR_ERR_X509_NOT_TRUSTED ? NET_E_DAMAGED : NET_E_PROTOCOL;
    }
}

static void engine_begin(void *unused) {
    tls_client_begin(&work.client, work.peer, find_root, work.peer->decides ? decide : NULL, clock_now());
    inside.refused = 0;  // as in hs_begin()
}

static void engine_moved(void *unused) {
    (inside.sent ? br_ssl_engine_sendrec_ack : br_ssl_engine_recvrec_ack)(&work.client.eng, inside.moved);
}

void work_engine(uint8_t *out, uint32_t out_bytes) {
    uint8_t seed[32];
    tls_client_setup(&work.client, inside.in, sizeof inside.in, out, out_bytes);
    crypto_random(&chance, seed, sizeof seed);
    br_ssl_engine_inject_entropy(&work.client.eng, seed, sizeof seed);
    crypto_wipe(seed, sizeof seed);
    work_run(engine_begin, NULL);
}

void work_engine_moved(bool sent, uint32_t bytes) {
    inside.sent = sent;
    inside.moved = bytes;
    work_run(engine_moved, NULL);
}

int work_engine_failed(void) {
    if (work.run || !(br_ssl_engine_current_state(&work.client.eng) & BR_SSL_CLOSED))
        return 0;
    int e = br_ssl_engine_last_error(&work.client.eng);
    if (inside.refused)
        return NET_E_ERRNO - inside.refused;
    return e ? engine_error(e) : NET_E_PROTOCOL;  // a goodbye, which anybody can send now: there never was a connection
}

// ---- Calls of the Pico --------------------------------------------------------------------------

CYW_CALL(void, tls_seed, const uint8_t seed[NET_TLS_SEED_BYTES]) {
    crypto_random_add(&chance, seed, NET_TLS_SEED_BYTES);
    health.tls_stack_left = WORK_STACK;
    work_seeded = true;
}

uint32_t work_question(void) {
    return question.number;
}

// Answers question.number. 0 bytes = there is no such root
CYW_CALL(void, tls_root, uint32_t number, uint32_t bytes, const uint8_t key[NET_KEY_BYTES]) {
    if (number != question.number || !work.waits || question.kind != NET_ASKS_ROOT)
        return;
    memcpy(inside.key, key, NET_KEY_BYTES);
    inside.key_bytes = bytes <= NET_KEY_BYTES ? bytes : 0;
    work.waits = false;
}

CYW_CALL(void, tls_decide, uint32_t number, int refused) {  // 0, or the errno for the program
    if (number != question.number || !work.waits || question.kind != NET_ASKS_DECISION)
        return;
    inside.refused = refused;
    work.waits = false;
}

CYW_CALL(int, tls_time, uint32_t now) {
    return clock_set(now) ? NET_OK : NET_E_ARGUMENT;
}

_Static_assert((int)NET_KEY_BYTES == (int)TLS_KEY_BYTES, "");
