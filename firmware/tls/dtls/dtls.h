// SPDX-License-Identifier: MIT
// A DTLS 1.3 client (RFC 9147): the handshake of ../hs over datagrams, and the records of a connection. See docs/dtls.md.
// It has no buffer for datagrams: what comes is opened where it lies, and what goes is written where the caller says.
//
//   dtls_begin()      sends the ClientHello
//   dtls_take()       for each datagram that came; gives the text of the program in it
//   dtls_round()      often: it sends again what got no answer
//   until d->hs is NULL: then d->error tells if it failed, and the memory of the handshake is free for the next one
//   dtls_seal()       makes a record of text of the program
//
// One handshake at a time, as ../hs. A call of dtls_take() may take as long as a signature.
#pragma once
#include "dtls_record.h"
#include "../hs/hs.h"

enum {
    // The longest datagram of a handshake that we send. Nobody cuts ours into pieces, and 1200 bytes get through where
    // 1472 do not (tunnels, PPPoE); a ClientHello with a ticket is the only one that comes near
    DTLS_DATAGRAM = 1200,
    DTLS_ACKS = 16,       // records of the server that one ACK can name
    DTLS_FIRST_MS = 1000, // until we send again. Twice as long each time (RFC 9147, 5.8.2)
    DTLS_SILENT_MS = 15000,  // without a step forward: the connection is over
    DTLS_ACK_MS = 250,    // a part of the server's messages came, and then nothing
    DTLS_ACK_SOON_MS = 50,  // after the handshake: tickets come as several records, and the server waits 1 s for the ACK
    DTLS_SMALL = 64,      // our messages but the ClientHello: "no certificate" and Finished, or new keys
};

typedef struct {
    // Where a datagram of so many bytes can be written. NULL = not now: it is tried in the next round
    uint8_t *(*room)(void *to, uint32_t bytes);
    void (*go)(void *to, uint32_t bytes);  // it is written
} dtls_out_t;

typedef struct {
    const dtls_out_t *out;
    void *to;                // for out
    hs_t *hs;                // memory for the handshake. Ours until d->hs is NULL
    const tls_peer_t *peer;  // datagrams is set. Stays until then
    uint32_t now;            // Unix time
    tls_find_root_t find_root;
    tls_decide_t decide;
    curve_random_t random;
} dtls_setup_t;

typedef struct {  // a message of ours that may have to be sent again
    const uint8_t *data;
    uint16_t bytes, number;
    uint8_t level;
} dtls_message_t;

enum { DTLS_MESSAGES = 2, DTLS_PARTS = 2 * DTLS_MESSAGES };  // each message fits two records

typedef struct {
    const dtls_out_t *out;
    void *to;
    hs_t *hs;               // NULL = the handshake is over. See error
    hs_error_t error;       // HS_FINE = none. The connection is over
    uint8_t alert;          // that we have sent then, or that came (theirs)
    bool theirs;
    bool done;              // the handshake is. Text can be sent
    bool peer_goodbye;
    uint32_t dropped;       // records with text for the program that were not the first of their datagram
    later_t later;
    uint32_t ms, began_ms, began;  // the time now, and that of dtls_begin() with its Unix time
    uint32_t heard_ms;      // the last step forward

    dtls_keys_t reader, writer;
    // The keys before a KeyUpdate of the server: it goes on with them until it has our ACK, which can get lost. They go when
    // the first record with the new ones has come
    dtls_keys_t before;
    // One more set for sending: those of the handshake until the server has our Finished, later the next ones until it has
    // our KeyUpdate
    dtls_keys_t spare;
    enum { DTLS_SPARE_NONE, DTLS_SPARE_FLIGHT, DTLS_SPARE_NEXT } spare_for;

    // The message of the server in work: its number, and how much of it the handshake has
    uint16_t in_number;
    uint8_t in_type;
    bool in_begun;
    uint32_t in_size, in_have;

    // Our messages that the server has not confirmed
    dtls_message_t messages[DTLS_MESSAGES];
    uint8_t count;
    uint8_t acked;          // a bit for each part
    bool due;               // send them in the next round
    uint16_t out_number;
    uint32_t sent_ms, wait_ms;
    uint64_t sent[DTLS_PARTS][2];  // the records that had each part the last two times: epoch << 48 | number
    uint8_t small[DTLS_SMALL], small_used;

    // Records of the server to confirm
    uint64_t acks[DTLS_ACKS];
    uint8_t ack_count;
    bool ack_due;           // now
    bool ack_waits;         // when nothing more comes for DTLS_ACK_MS
    uint32_t ack_ms, ack_wait_ms;
} dtls_t;

void dtls_begin(dtls_t *d, const dtls_setup_t *setup, uint32_t ms);
// A datagram, which is changed. *text: what it has for the program, NULL = nothing. ms: a clock that need not be right
void dtls_take(dtls_t *d, uint8_t *datagram, uint32_t bytes, uint32_t ms, uint8_t **text, uint32_t *text_bytes);
void dtls_round(dtls_t *d, uint32_t ms);
// A record of text, as dtls_seal() of dtls_record.h. Only with d->done and without d->error
void dtls_seal_text(dtls_t *d, uint8_t *text, uint32_t bytes);
void dtls_goodbye(dtls_t *d);  // tells the server that nothing follows. Nobody confirms it
void dtls_wipe(dtls_t *d);     // no key stays
