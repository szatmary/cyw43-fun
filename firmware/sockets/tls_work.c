// SPDX-License-Identifier: MIT
#include "tls_work.h"
#include <string.h>
#include "clock.h"
#include "loop.h"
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
} inside;
static side_work_t side;
static uint32_t work_stack[WORK_STACK / 4] __attribute__((aligned(8)));
static br_hmac_drbg_context chance;

// ---- Its stack ----------------------------------------------------------------------------------

static void work_loop(void) {
    for (;;) {
        work.run(&work.client.eng, work.bytes);
        work.run = NULL;
        side_wait();
    }
}

bool work_round(void) {
    if (work.run && !work.waits)
        side_go(&side);
    return work.run;
}

// ---- Handshake ----------------------------------------------------------------------------------

static int for_pico(int e) {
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

static int fault_for_pico(hs_error_t e) {
    static const int8_t errors[] = {[HS_FINE] = NET_OK,     [HS_PROTOCOL] = NET_E_PROTOCOL, [HS_DAMAGED] = NET_E_DAMAGED, [HS_NAME] = NET_E_NAME,
                                    [HS_DATE] = NET_E_DATE, [HS_TRUST] = NET_E_TRUST,       [HS_RANDOM] = NET_E_STATE};
    return errors[e];
}

static bool decide(const uint8_t key_hash[32], hs_error_t fault) {
    question.socket = work.peer->socket;
    question.fault = fault_for_pico(fault);
    ask(NET_ASKS_DECISION, key_hash);
    return !inside.refused;
}

static void begin(br_ssl_engine_context *engine, size_t unused) {
    tls_client_begin(&work.client, work.peer, find_root, work.peer->decides ? decide : NULL, clock_now());
    inside.refused = 0;  // an old session: there is a full handshake instead
}

void work_begin(const void *owner, const tls_peer_t *peer, uint8_t *out, uint32_t out_bytes) {
    uint8_t seed[32];
    work.owner = owner;
    work.peer = peer;
    side_begin(&side, work_stack, sizeof work_stack, work_loop);
    tls_client_setup(&work.client, inside.in, sizeof inside.in, out, out_bytes);
    br_hmac_drbg_generate(&chance, seed, sizeof seed);
    br_ssl_engine_inject_entropy(&work.client.eng, seed, sizeof seed);
    memset(seed, 0, sizeof seed);
    __asm volatile("" : : "r"(seed) : "memory");  // keeps the clearing
    work_run(begin, 0);  // not here: the program may have to decide about an old session
}

void work_run(void (*what)(br_ssl_engine_context *, size_t), size_t bytes) {
    work.run = what;
    work.bytes = bytes;
}

void work_end(void) {
    uint32_t left = side_left(&side);
    if (left < health.tls_stack_left)
        health.tls_stack_left = left;
    side_end(&side);
    memset(&work, 0, sizeof work);
    memset(&inside, 0, sizeof inside);
}

int work_error(int e) {
    health.tls_error = e;
    return for_pico(e);
}

int work_failed(void) {
    if (work.run || !(br_ssl_engine_current_state(&work.client.eng) & BR_SSL_CLOSED))
        return 0;
    int e = br_ssl_engine_last_error(&work.client.eng);
    if (inside.refused)
        return NET_E_ERRNO - inside.refused;
    return e ? work_error(e) : NET_E_PROTOCOL;  // a goodbye, which anybody can send now: there never was a connection
}

// ---- Calls of the Pico --------------------------------------------------------------------------

CYW_CALL(void, tls_seed, const uint8_t seed[NET_TLS_SEED_BYTES]) {
    br_hmac_drbg_init(&chance, &br_sha256_vtable, seed, NET_TLS_SEED_BYTES);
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
