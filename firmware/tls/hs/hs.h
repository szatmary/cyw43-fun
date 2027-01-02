// SPDX-License-Identifier: MIT
// The handshake of a TLS 1.3 client (RFC 8446), on its own: it takes and gives messages and secrets and knows nothing of
// records, sockets or packets. See docs/tls13.md. Whoever carries the messages
//
//   hs_start()                 gives the first message to send()
//   hs_take()                  for what came, cut in any way
//   until hs.done or hs.fault.alert. Then later_t has what the connection still needs, and hs_wipe() clears the rest
//
// One handshake at a time, as the check of certificates is there once. A call may take as long as a signature; it calls
// side_pause() in between.
#pragma once
#include "common.h"
#include "curve.h"
#include "fault.h"
#include "later.h"
#include "session.h"
#include "../certificates.h"

enum {
    HS_MESSAGE_MAX = 1024,  // of one message. Certificates and requests for one are not stored, and may be longer
    HS_HELLO_MAX = 1900,    // what we send. The longest name, ticket and cookie fit together
};

typedef struct {
    const hs_carrier_t *carrier;
    void *to;             // for the carrier
    const tls_peer_t *peer;  // the server. Stays until the end of the handshake
    bool session_id;      // as if there were a session of TLS 1.2, for middleboxes. Not with QUIC and DTLS
    uint16_t record_max;  // the longest text that we want in a record, with its type (RFC 8449). 0 = we do not say
    uint32_t now;         // Unix time
    tls_find_root_t find_root;
    tls_decide_t decide;  // NULL = only our own check counts
    curve_random_t random;
} hs_setup_t;

typedef struct {
    hs_setup_t setup;
    bool done;
    hs_fault_t fault;     // alert: the carrier sends it, and the connection is over. Can come with done: look here first
    hs_level_t level;     // of the next message
    uint16_t suite;
    bool resumed;         // the server goes on with an old session, and has shown no certificate
    uint16_t record_max;  // the longest text with its type that the server wants in a record. 0 = it did not say

    uint8_t state;
    uint16_t group;       // of the key that we have sent
    bool retried, wants_certificate;
    bool offers;          // ticket was in our last ClientHello
    ticket_t ticket;
    uint8_t random[32], session[32], secret[32];
    transcript_t transcript;
    schedule_t schedule;
    uint8_t ours[HASH_MAX], theirs[HASH_MAX];  // traffic secrets of the handshake

    frame_t frame;                // the message in work, or what we need of a long one
    uint8_t message[HS_MESSAGE_MAX];
    uint8_t hello[HS_HELLO_MAX];  // not on the stack, which has no room for it
    struct {  // Certificate and CertificateRequest, which are used as they come
        uint8_t type, part;
        uint32_t left;  // of the message after its head
        uint32_t item;  // of the certificate or the extension in work
        bool found;     // signature_algorithms, in a request
    } stream;
} hs_t;

void hs_start(hs_t *h, const hs_setup_t *setup);
void hs_take(hs_t *h, later_t *later, hs_level_t level, const uint8_t *data, uint32_t n);
void hs_wipe(hs_t *h);
