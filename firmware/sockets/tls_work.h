// SPDX-License-Identifier: MIT
// A handshake of TLS beside the main loop. It checks certificates and keys inside of one call, and asks the Pico for roots
// and decisions there. These calls run on a stack of their own, so that the main loop goes on meanwhile. All of this is
// there once: one handshake runs at a time, and after it a connection only has its keys.
// Two handshakes use it: ours for TLS 1.3 (../tls/hs), and that of BearSSL for TLS 1.2 (../tls/tls_client.h).
// Used by tls.c (lwIP) and tls_tight.c.
#pragma once
#include "hs.h"
#include "tls_client.h"

enum {
    TLS_TIME_MS = 5000,        // for the time server, after TCP has connected
    TLS_HANDSHAKE_MS = 15000,  // without the wait for the handshake of another connection
};

typedef struct {
    const void *owner;  // whose handshake it is, NULL = free
    void (*run)(void *with);  // NULL = done
    void *with;
    bool waits;         // for the Pico
    const tls_peer_t *peer;
    hs_t hs;
    br_ssl_client_context client;
} tls_shake_t;
extern tls_shake_t work;
extern bool work_seeded;  // the Pico has given random numbers

// Begins a handshake. Before that nobody may have one, and the time has to be known. peer has to stay
void work_begin(const void *owner, const tls_peer_t *peer);
void work_run(void (*what)(void *with), void *with);  // on the other stack, in the next work_round()
bool work_round(void);      // goes on with it. True = it needs more rounds
void work_end(void);        // also erases all secrets
uint32_t work_question(void);  // another number for each question to the Pico
int work_error(int error);  // of a record, see TLS_THEIRS, for the Pico. Keeps it in health

// Ours: begins with the first message. carrier->send() may call side_wait() until there is room
void work_hs(const hs_carrier_t *carrier, void *to);
int work_hs_failed(void);   // the error for the Pico, 0 = none

// BearSSL's. out: for what it sends
void work_engine(uint8_t *out, uint32_t out_bytes);
void work_engine_moved(bool sent, uint32_t bytes);  // next: br_ssl_engine_sendrec_ack() or br_ssl_engine_recvrec_ack()
int work_engine_failed(void);
