// SPDX-License-Identifier: MIT
// The handshake of TLS with BearSSL. The engine of BearSSL checks certificates and keys inside of one call, and asks for
// roots there. These calls run on a stack of their own, so that the main loop goes on meanwhile. All of this, 9 KB with
// the stack, is there once: one handshake runs at a time, and after it a connection only has its keys.
// Used by tls.c (lwIP) and tls_tight.c.
#pragma once
#include "tls_client.h"

enum {
    TLS_TIME_MS = 5000,        // for the time server, after TCP has connected
    TLS_HANDSHAKE_MS = 15000,  // without the wait for the handshake of another connection
    TLS_SLICE_US = 5000,       // then others get a turn
};

typedef struct {
    const void *owner;  // whose handshake it is, NULL = free
    br_ssl_client_context client;
    void (*run)(br_ssl_engine_context *engine, size_t bytes);  // NULL = done
    size_t bytes;
    bool waits;         // for the Pico
    const tls_peer_t *peer;
} tls_shake_t;
extern tls_shake_t work;
extern bool work_seeded;  // the Pico has given random numbers

// Begins a handshake. Before that nobody may have one, and the time has to be known. out: for what we send. peer has to stay
void work_begin(const void *owner, const tls_peer_t *peer, uint8_t *out, uint32_t out_bytes);
void work_run(void (*what)(br_ssl_engine_context *, size_t), size_t bytes);  // next: br_ssl_engine_..._ack()
bool work_round(void);      // goes on with it. True = it needs more rounds
void work_end(void);        // also erases all secrets
uint32_t work_question(void);  // another number for each question to the Pico
int work_failed(void);      // the error for the Pico, 0 = none
int work_error(int error);  // BR_ERR_... for the Pico. Keeps it in health
