// SPDX-License-Identifier: MIT
// HTTP/1.1 for one TCP connection, as client or server, without sockets, clock, buffers or blocking.
// The owner of the connection moves the bytes. In every round, in this order:
//
//   1. http_conn_rx()    turns what TCP has put in the receive ring into what the application reads
//   2. http_conn_tx()    gives the next piece to send; http_conn_tx_done() says how much of it TCP took.
//                        Until there is none, or TCP takes nothing
//   3. http_conn_poll()  with the time. Says what to do with the connection
//
// Receiving: TCP adds raw bytes at ring.end, and the application reads up to ring.out. There is room for
// size - (ring.end - what it has read) bytes. First comes the head as a list of texts (see http_in.h),
// c->in.head_out bytes long, then the body. Nothing is for the application before http_conn_ready():
// until then ring.out can also go back.
// The end of the body is http_conn_received().
//
// Sending: the application puts its texts and then its body in a ring. The pieces HTTP_PIECE_RING are the next
// bytes of this ring, so they need no copy.
//
// A server connection lives longer than a request: after http_conn_close() it waits for the next one, and
// http_conn_ready() becomes true again. Raw bytes of the next request stay in the ring until then. What the
// application has not read by http_conn_close() is skipped: its reading goes on at ring.out.
//
// The application may give bytes and close at once: look at the send ring after the close, before step 2.
#pragma once
#include "http_in.h"

typedef enum {
    HTTP_E_TIMEOUT = 1,  // ETIMEDOUT
    HTTP_E_CUT,          // ECONNRESET: the connection ended too early
    HTTP_E_PROTOCOL,     // EPROTO: the other side does not speak HTTP/1.1 correctly
    HTTP_E_TOO_BIG,      // EMSGSIZE: head over HTTP_HEAD_MAX, or a body of 2 GB
    HTTP_E_STATE,        // EINVAL: wrong order of calls, or already answered
    HTTP_E_ARGUMENT,     // EINVAL
    HTTP_E_LENGTH,       // EINVAL: less or more body than promised
} http_error_t;

typedef enum {
    HTTP_GO,     // nothing special
    HTTP_END,    // everything is sent: end our side (FIN), and go on with the rounds
    HTTP_CLOSE,  // finished: close it. Received bytes are still for the application
    HTTP_RESET,  // broken, see c->error: abort it
} http_want_t;

enum { HTTP_TEXTS = 3, HTTP_OWN_MAX = 136 };

typedef struct {
    http_in_t in;
    uint8_t error;      // http_error_t, 0 = none. The application gets it instead of more data
    bool server;
    bool accepted;      // the application has the request
    bool closed;        // it is done with it
    bool ended;         // it gives no more bytes
    bool answered;      // the head of the reply is fixed
    bool keep;          // another request may follow
    bool crowded;       // set from outside: others wait for a socket, so none follows after the next reply
    bool typed;         // the reply has a Content-Type
    bool discards;      // the body is not to be sent: the request was HEAD
    bool chunks;        // one has been sent
    bool peer_ended, broken, lingers;
    bool started;       // a request has begun
    bool progress;      // since the last poll
    bool in_body;       // of a request, at the last poll
    bool refused;       // TCP did not take all of the last piece
    uint8_t stage, piece;
    uint8_t own_left;
    uint16_t texts[HTTP_TEXTS];  // bytes of each in the ring
    int32_t length;     // of our body, -1 = not known
    uint32_t left;      // of our body or chunk
    uint32_t since;     // start of the current time limit
    uint32_t polled;    // time of the last poll
    uint32_t body_ms, body_bytes;  // of the current HTTP_RATE_MS, and what came of the body in it
    const char *own;
    char buffer[HTTP_OWN_MAX];
} http_conn_t;

// ---- Start --------------------------------------------------------------------------------------

void http_conn_serve(http_conn_t *c, uint32_t now_ms);
// length of the body: 0 = none, -1 = not known yet. The ring gets the path with the query, "host" or
// "host:port", more header lines ("Name: value\r\n"...), each of this many bytes, and then the body.
// Returns 0 or HTTP_E_ARGUMENT
int http_conn_request(http_conn_t *c, uint32_t now_ms, const char *method, int32_t length, uint16_t path,
                      uint16_t host, uint16_t headers);

// ---- Rounds -------------------------------------------------------------------------------------

void http_conn_rx(http_conn_t *c, http_ring_t *r);
void http_conn_rx_end(http_conn_t *c);  // the other side has ended, and ring.in == ring.end

typedef enum {
    HTTP_PIECE_NONE,
    HTTP_PIECE_OWN,   // from `data`, which changes after http_conn_tx_done(): TCP must copy it
    HTTP_PIECE_RING,  // the next bytes of the ring
    HTTP_PIECE_DROP,  // the next bytes of the ring, but they are not sent
} http_piece_kind_t;
typedef struct {
    http_piece_kind_t kind;
    uint32_t bytes;
    const char *data;
} http_piece_t;
http_piece_t http_conn_tx(http_conn_t *c, uint32_t ready);  // so many bytes wait in the ring
void http_conn_tx_done(http_conn_t *c, uint32_t bytes);     // 0 = TCP has no room now

// window: the other side may send, the receive ring is not full
http_want_t http_conn_poll(http_conn_t *c, uint32_t now_ms, bool window);

// ---- Application --------------------------------------------------------------------------------

// The head is there and nobody has it. Server: a request for accept()
bool http_conn_ready(const http_conn_t *c);
void http_conn_accept(http_conn_t *c);
static inline bool http_conn_received(const http_conn_t *c) {
    return c->in.phase == HTTP_IN_DONE;
}

// length of the body: -1 = not known. The ring gets the content type and more header lines, each of this many
// bytes, and then the body. type 0 = no such header. Returns 0 or an http_error_t; then the ring gets nothing
int http_conn_reply(http_conn_t *c, int status, int32_t length, uint16_t type, uint16_t headers);
void http_conn_end(http_conn_t *c);    // the ring gets no more: ends a body of unknown length
void http_conn_close(http_conn_t *c);  // the same, and received bytes are of no interest
// No request has begun: the owner may close it when it needs the memory for somebody else
bool http_conn_idle(const http_conn_t *c);
