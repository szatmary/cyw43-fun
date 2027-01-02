// SPDX-License-Identifier: MIT
// Memory and calls shared by the Pico (socket.c) and the chip program (firmware/lwip/net.c or firmware/sockets/tight.c).
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "../../addons/homekit/homekit_record.h"

#ifdef CYW_NET_TLS
#ifndef CYW_NET_TLS_CONNECTIONS
#define CYW_NET_TLS_CONNECTIONS 1  // at a time, see "TLS" in docs/protocols.md for their memory
#endif
#if !defined CYW_NET_SOCKETS && !defined CYW_NET_TIGHT
#define CYW_NET_SOCKETS 3     // TLS needs the room
#endif
#ifndef CYW_NET_RX_BYTES
#define CYW_NET_RX_BYTES 4096
#endif
#ifndef CYW_NET_PACKETS
#define CYW_NET_PACKETS (4 + CYW_NET_TLS_CONNECTIONS * 4)
#endif
#endif
#ifndef CYW_NET_SOCKETS
#define CYW_NET_SOCKETS 8     // at a time, also the ones that wait in a backlog or still send after close
#endif
#ifndef CYW_NET_RX_BYTES
#define CYW_NET_RX_BYTES 8192  // ring of each socket, a power of two
#endif
#ifndef CYW_NET_TX_BYTES
#define CYW_NET_TX_BYTES 4096  // the same
#endif
#ifndef CYW_NET_PACKETS
#define CYW_NET_PACKETS 12     // received ones that wait for the chip program, at most 15. 1.5 KB each
#endif
#if CYW_NET_RX_BYTES < 2 * 1460 || CYW_NET_TX_BYTES < 2 * 1460
#define CYW_NET_MSS      1024  // TCP needs room for two segments
#else
#define CYW_NET_MSS      1460
#endif
#define CYW_NET_DATAGRAM 1472  // longest UDP payload, there are no fragments
#define CYW_NET_NAME     128   // longest host name and its end

enum {  // net_status_t.state
    NET_FREE,
    NET_OPEN,        // TCP before connect or listen; UDP always
    NET_LISTENS,
    NET_CONNECTS,
    NET_CONNECTED,
    NET_ENDED,       // TCP: reset, failed or completely closed, see error
    NET_CLOSING,     // the Pico has closed it, the rest of the data is on its way
};

enum { NET_TCP, NET_UDP };

enum {  // errors, mapped to errno in socket.c
    NET_OK = 0,
    NET_E_MEMORY = -1,
    NET_E_SOCKETS = -2,     // all in use
    NET_E_IN_USE = -3,      // the port
    NET_E_ROUTE = -4,
    NET_E_REFUSED = -5,
    NET_E_RESET = -6,
    NET_E_TIMEOUT = -7,
    NET_E_STATE = -8,       // wrong state for this call
    NET_E_ARGUMENT = -9,
    NET_E_PROTOCOL = -10,   // the other side breaks the rules
    NET_E_TOO_BIG = -11,
    NET_E_ACCESS = -12,
    NET_E_UNSUPPORTED = -13,
    NET_E_TIME = -14,       // TLS: the chip does not know the time
    NET_E_DATE = -15,       // the certificate is too old, or not valid yet
    NET_E_NAME = -16,       // it is for another name
    NET_E_TRUST = -17,      // no root that we have has signed it
    NET_E_DAMAGED = -18,    // a signature or a record is wrong
    NET_E_ERRNO = -10000,   // minus an errno: what the program has said, see cyw_tls_on_verify()
};

// Byte counts run freely; the place in the ring is count % size. Each word has one writer.
// Written by the chip. The Pico reads it from the first word to the last, and the chip writes `error` and rx_in, then
// `eof`, then NET_ENDED: whoever sees one of them gets what was written before it from the words after it. In another
// order a connection that breaks during the read looks like a proper end: the bus fetches blocks of 64 bytes, and
// microseconds can pass between two of them.
// Connections that wait for accept() are taken in the order they came: number grows with each
#define NET_PARENT(listener, number) ((uint32_t)(number) << 8 | ((listener) + 1))
#define NET_LISTENER(parent) ((int)((parent) & 0xff) - 1)  // -1 = none

typedef struct {
    uint32_t state;
    uint32_t eof;              // the other side has ended
    int32_t error;
    uint32_t rx_in;
#if defined CYW_NET_TLS && defined CYW_NET_TIGHT
    uint32_t starves;          // TLS: a record waits for memory, and for 5 s only records that the program does not read have it
#elif defined CYW_NET_TLS
    uint32_t rx_ahead;         // TLS: text up to here is in the ring, but after rx_in it may be forged. It goes into the
                               // holding buffer of tls/tls.c and no further. Written before rx_in, so it is never behind it
#endif
    uint32_t tx_out;           // CYW_NET_TIGHT: the end of the room that the Pico may fill
#ifdef CYW_NET_TIGHT
    uint32_t head_bytes;       // in front of the text of each TLS record to send, see NET_TLS_AROUND. 0 = no TLS
#endif
    uint32_t parent;           // NET_PARENT() of the socket it came from, while it waits for accept(); 0 = it does not
    uint32_t local_ip, remote_ip;
    uint16_t local_port, remote_port;  // host byte order
    uint32_t rx_start;         // an accepted socket is read from here
    uint32_t lost;             // UDP: datagrams that did not fit. CYW_NET_TIGHT, a listener: clients that wait for a socket
    uint32_t head;             // ESPHome: clients that get the states
                               // HomeKit: bits HOMEKIT_HAS_...
    uint32_t reply;            // HomeKit: 1 = paired
} net_status_t;

// Written by the Pico
typedef struct {
    uint16_t spare;  // 1: the chip may give the connection up when a new one needs its place. Before rx_out, so that it
                     // never gives up one of which the Pico has just read a part of a request
    uint16_t tx_end;  // the end of a message, as the low bits of tx_in: a packet that is not full waits while the chip has not come that far,
                      // or is beyond it. In whatever order the chip sees this and tx_in change, they are only equal if that is true
    uint32_t rx_out, tx_in;
#ifdef CYW_NET_TIGHT
    uint32_t tx_wanted;  // the Pico would like to write up to here
#endif
#ifdef CYW_NET_MQTT
    uint32_t whole;  // up to here there are whole packets, so a ping may stand there, see firmware/sockets/ping.h. In whatever order
                     // the chip sees this and tx_in change, they are only equal to what it has sent if that is true
#endif
} net_control_t;

#ifdef CYW_NET_TIGHT
// Without rings: lists of places in the chip where the data is, or where there is room for it. Address | bytes << 19.
// What is listed covers the bytes up to rx_in and tx_out. Each list is a ring of its own, and a place in it is used again
// when rx_out or tx_in has gone past its last byte
enum { NET_RX_PLACES = 8, NET_TX_PLACES = 16 };
typedef struct {
    uint32_t rx[NET_RX_PLACES], tx[NET_TX_PLACES];
} net_places_t;

// With TLS the Pico writes whole records: head_bytes, of which the last two are the number of bytes of text (the high one
// first), the text, and room for the tag. The chip seals them in their place. The longest fills one segment.
// While a program sends, the chip seals one record and the Pico writes the next. A word of 4 bytes may then only be written
// by one of them: the Pico writes whole words, and puts back what it has read there before. So it leaves the first three
// bytes of a record alone, which can be in one word with the end of the last one, and the tag is behind what it writes
enum { NET_TLS_TAG = 16, NET_TLS_AROUND = 13 + NET_TLS_TAG, NET_TLS_RECORD = 1460,
       NET_TLS_LENGTH = 2, NET_TLS_HEAD_LEAST = 5 };
_Static_assert(NET_TLS_HEAD_LEAST - NET_TLS_LENGTH >= 3 && NET_TLS_TAG >= 3, "");

static inline uint32_t net_place_address(uint32_t place) {
    return place & 0x7ffff;
}

static inline uint32_t net_place_bytes(uint32_t place) {
    return place >> 19;
}

#endif

// Before each UDP datagram in a ring; the data is filled up to 4 bytes
typedef struct {
    uint32_t ip;
    uint16_t port, bytes;
} net_datagram_t;

// What a datagram to send takes, where a received one has its data, and what it takes
#ifdef CYW_NET_TIGHT
typedef struct {  // a received one, in one place: this, and from `start` on its data
    uintptr_t unused[2];
    uint32_t ip;
    uint16_t start, bytes, room, port;
} net_received_t;
enum { NET_ROOM_FOR_ANY = sizeof(net_datagram_t) + 1 };  // a program that waits for room gets the rest in send()
static inline uint32_t net_datagram_size(uint32_t bytes) { return sizeof(net_datagram_t) + bytes; }
static inline uint32_t net_received_start(const net_received_t *h) { return h->start; }
static inline uint32_t net_received_size(const net_received_t *h) { return h->start + h->bytes; }
#else
typedef net_datagram_t net_received_t;
enum { NET_ROOM_FOR_ANY = sizeof(net_datagram_t) + CYW_NET_DATAGRAM };
static inline uint32_t net_datagram_size(uint32_t bytes) { return sizeof(net_datagram_t) + ((bytes + 3) & ~3u); }
static inline uint32_t net_received_start(const net_received_t *h) { return sizeof *h; }
static inline uint32_t net_received_size(const net_received_t *h) { return net_datagram_size(h->bytes); }
#endif

typedef struct {
    uint8_t rx[CYW_NET_RX_BYTES], tx[CYW_NET_TX_BYTES];
} __attribute__((aligned(4))) net_ring_t;

typedef struct {
    uint32_t ip, mask, gateway, dns;  // network byte order
} net_address_t;

typedef struct {
    uint8_t mac[8];
    uint32_t seed[8];
} net_setup_t;

enum { NAME_NONE, NAME_WAITS, NAME_FOUND, NAME_UNKNOWN, NAME_NO_ANSWER };
typedef struct {
    uint32_t state, ip;
} net_name_t;

enum { NET_ECHO_NONE, NET_ECHO_WAITS, NET_ECHO_ANSWERED, NET_ECHO_NO_ANSWER, NET_ECHO_NO_HOST };
typedef struct {  // of the last cyw_ping(), CYW_NET_TIGHT
    uint32_t state, us;
} net_echo_t;

typedef struct {  // name and password of a network, then only its key
    uint32_t name_bytes, text_bytes;  // text_bytes 0 = the key is not ready. Before text, so a reader sees it first
    uint8_t name[32], text[64];       // the key as hexadecimal digits
} net_key_t;

typedef struct {
    uint32_t frames_in, frames_out, no_room, no_send;
    uint32_t lwip_assert;  // where the first failed check of lwIP is in the program, see tools/where.py; 0 = none
    uint32_t stack_left;
    uint32_t longest_us;  // round of the main loop. The Pico may set it to 0
    uint32_t tcp_timeouts, tcp_fast;  // segments sent again: nobody acknowledged them in time, or later ones arrived
    uint32_t tcp_rto_ms;  // the longest of these times. The Pico may set it to 0
#ifdef CYW_NET_TIGHT
    uint32_t blocks, blocks_free, blocks_least;  // of the pool: all, those free now, and the fewest that were free since the start
    uint32_t refused;  // resets for clients, as too many waited for a socket, or for too long. Who asks again gets one more
#endif
#ifdef CYW_NET_TLS
    uint32_t tls_stack_left;
    uint32_t tls_error;  // the last one, its number in BearSSL; 0 = none
    uint32_t tls_records;  // CYW_NET_TIGHT: so many connections always have memory for a record of 16 KB at the same time
#endif
} net_health_t;

#ifdef CYW_NET_TIGHT
typedef struct {  // how a connection is doing and the memory of all, for tests. Times in ms until now
    uint32_t state;                    // TIP_...
    uint32_t sent, unsent, window;     // not acknowledged, not sent, and what the other side has room for
    uint32_t congestion, tries, rto, stuck;
    uint32_t heard, heard_data;        // since the last segment, and the last with data
    uint32_t offered, unread, after_gap;  // bytes that they may send, that wait for the Pico, and after a gap
    uint32_t rx_in, rx_out, tx_in, tx_out, tx_wanted;  // what the chip and the Pico tell each other
    uint32_t record, waits, owner;     // TLS: blocks granted for a record, since when it waits for some, who has them, 1 = this one
    uint32_t free, out, kept;          // blocks: free, for sending, with received data of all
    uint32_t no_room, timeouts, fast;
    uint32_t round;                    // since the last round of the main loop
} net_watch_t;
#endif

enum { NET_REUSE, NET_KEEPALIVE, NET_BROADCAST, NET_NODELAY };  // options

#ifndef CYW_NET_TIME_GOOD_MS
#define CYW_NET_TIME_GOOD_MS 100  // the chip asks a time server so often that its clock is wrong by less
#endif
typedef struct {  // the time of day
    uint32_t seconds, nanoseconds;  // since 1970
    uint32_t wrong_ms;              // by this at most, if the server was right
    uint32_t answers;               // of time servers so far
} net_clock_t;

enum { NET_TLS_SEED_BYTES = 32, NET_KEY_BYTES = 552 };
enum { NET_ASKS_ROOT, NET_ASKS_DECISION };
typedef struct {  // of a handshake of TLS to the Pico
    uint32_t number;   // another one for each question, written last
    uint32_t kind;     // NET_ASKS_ROOT: the answer is tls_root(), NET_ASKS_DECISION: tls_decide()
    uint32_t index;    // of the root: 0 = the first one with this name, 1 = the next one ...
    uint32_t socket;   // for the decision, and the next one
    int32_t fault;     // the first one that our own check has found, NET_E_... or 0
    uint8_t hash[32];  // SHA-256 of the root's DER name, or of the server's key
} net_question_t;
