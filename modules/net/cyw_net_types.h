// SPDX-License-Identifier: MIT
// Memory and calls shared by the Pico (socket.c) and the chip program (chip/net.c).
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "homekit/homekit_record.h"
#include "mqtt/mqtt_record.h"

#ifdef CYW_NET_TLS
#ifndef CYW_NET_TLS_CONNECTIONS
#define CYW_NET_TLS_CONNECTIONS 1  // at a time, see "TLS" in DESIGN.md for their memory
#endif
#ifndef CYW_NET_SOCKETS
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
};

// Byte counts run freely; the place in the ring is count % size. Each word has one writer.
// Written by the chip. The Pico reads it from the first word to the last, and the chip writes `error` and rx_in, then
// `eof`, then NET_ENDED: whoever sees one of them gets what was written before it from the words after it. In another
// order a connection that breaks during the read looks like a proper end: the bus fetches blocks of 64 bytes, and
// microseconds can pass between two of them.
typedef struct {
    uint32_t state;
    uint32_t eof;              // the other side has ended
    int32_t error;
    uint32_t rx_in;
#ifdef CYW_NET_TLS
    uint32_t rx_ahead;         // TLS: text up to here is in the ring, but after rx_in it may be forged. It goes into the
                               // holding buffer of tls/tls.c and no further. Written before rx_in, so it is never behind it
#endif
    uint32_t tx_out;
    uint32_t parent;           // socket + 1 it came from, while it waits for accept()
    uint32_t local_ip, remote_ip;
    uint16_t local_port, remote_port;  // host byte order
    uint32_t rx_start;         // an accepted socket is read from here
    uint32_t lost;             // UDP datagrams that did not fit
    uint32_t head;             // HTTP: bytes of the head, they come first. 0 = not there yet
                               // MQTT: 0 = not connected, 2 = the broker has the subscriptions
                               // ESPHome: clients that get the states
                               // HomeKit: bits HOMEKIT_HAS_...
    int32_t length;            // HTTP: of the body, -1 = not known
    uint32_t reply;            // HTTP: status of the reply. MQTT: subscription << 16 | its answer
                               // HomeKit: 1 = paired
} net_status_t;

// Written by the Pico
typedef struct {
    uint32_t rx_out, tx_in;
} net_control_t;

// Before each UDP datagram in a ring; the data is filled up to 4 bytes
typedef struct {
    uint32_t ip;
    uint16_t port, bytes;
} net_datagram_t;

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

typedef struct {  // HTTP request of a client. Its texts go first into the send ring
    uint32_t ip;
    uint16_t port, path, host, headers;  // bytes of each text
    int32_t length;
    char method[16];
} net_request_t;

enum { NAME_NONE, NAME_WAITS, NAME_FOUND, NAME_UNKNOWN, NAME_NO_ANSWER };
typedef struct {
    uint32_t state, ip;
} net_name_t;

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
#ifdef CYW_NET_TLS
    uint32_t tls_stack_left;
    uint32_t tls_error;  // the last one, its number in BearSSL; 0 = none
#endif
} net_health_t;

enum { NET_REUSE, NET_KEEPALIVE, NET_BROADCAST, NET_NODELAY };  // options

enum { NET_TLS_SEED_BYTES = 192, NET_KEY_BYTES = 552 };
typedef struct {  // TLS: the chip wants a root. The Pico answers with tls_root()
    uint32_t number;    // another one for each question, written last
    uint32_t index;     // 0 = the first root with this name, 1 = the next one ...
    uint8_t name[32];   // SHA-256 of its DER name
} net_root_t;
