// SPDX-License-Identifier: MIT
// The handshake of a TLS 1.3 server (RFC 8446), the other role of hs.h with the same carrier, secrets and later_t: it takes
// and gives messages and knows nothing of records or sockets. See docs/tls13.md. Whoever carries the messages
//
//   serve_start()
//   serve_take()               for what came, cut in any way
//   until s.done or s.fault.alert. Then later_t has what the connection still needs, and serve_wipe() clears the rest
//
// The board has one certificate, with a key for P-256, and shows it to every client whatever name that asks for: a board is
// reached by its address and by names that it does not know. The name is the client's to check.
// A call may take as long as a signature; that calls side_pause() in between.
#pragma once
#include "common.h"
#include "curve.h"
#include "fault.h"
#include "later.h"

enum {
    // Of the ClientHello, and of our Certificate, which are the long ones. A browser's ClientHello with a key for after
    // quantum computers has 1.8 KB
    SERVE_MESSAGE_MAX = 3072,
    SERVE_TICKET_S = 24 * 3600,  // how long a client may go on with a session
};

typedef struct {
    const uint8_t *chain;  // certificates in DER, ours first, each after its length in 2 bytes
    uint32_t chain_bytes;
    const uint8_t *key;    // of the first one: the secret number of P-256, 32 bytes
} serve_identity_t;

// Whether a handshake can show this chain: it is well formed and fits into a message
bool serve_identity_fits(const serve_identity_t *identity);

typedef struct {
    const hs_carrier_t *carrier;
    void *to;  // for the carrier
    const serve_identity_t *identity;  // stays until the end of the handshake
    uint32_t now;                      // Unix time, or any clock in seconds that does not go back: only for the age of sessions
    curve_random_t random;
} serve_setup_t;

typedef struct {
    serve_setup_t setup;
    bool done;
    hs_fault_t fault;  // alert: the carrier sends it, and the connection is over
    hs_level_t level;  // of the next message
    uint16_t suite;
    bool resumed;      // the client goes on with an old session, and has seen no certificate
    bool middlebox;    // the client sent a session ID: one ChangeCipherSpec goes after our first message (RFC 8446, D.4)

    uint8_t state;
    uint16_t group;
    bool retried;
    transcript_t transcript;
    schedule_t schedule;
    uint8_t ours[HASH_MAX], theirs[HASH_MAX];  // traffic secrets of the handshake
    uint8_t psk[HASH_MAX];
    frame_t frame;
    uint8_t message[SERVE_MESSAGE_MAX];  // the one in work, theirs or ours
} serve_t;

void serve_start(serve_t *s, const serve_setup_t *setup);
void serve_take(serve_t *s, later_t *later, hs_level_t level, const uint8_t *data, uint32_t n);
void serve_wipe(serve_t *s);
