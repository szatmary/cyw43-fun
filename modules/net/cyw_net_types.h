// SPDX-License-Identifier: MIT
// Memory and calls shared by the Pico (socket.c) and the chip program (chip/net.c).
#pragma once
#include <stdbool.h>
#include <stdint.h>

#ifndef CYW_NET_SOCKETS
#define CYW_NET_SOCKETS 8     // at a time, also the ones that wait in a backlog or still send after close
#endif
#ifndef CYW_NET_RX_BYTES
#define CYW_NET_RX_BYTES 8192  // ring of each socket, a power of two
#endif
#ifndef CYW_NET_TX_BYTES
#define CYW_NET_TX_BYTES 4096  // the same
#endif
#define CYW_NET_MSS      1460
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
};

// Byte counts run freely; the place in the ring is count % size. Each word has one writer.
// Written by the chip. The Pico reads it from the first word to the last, so `eof` comes before rx_in:
// if eof is seen, the rx_in read after it is final.
typedef struct {
    uint32_t state;
    int32_t error;
    uint32_t eof;              // the other side has ended
    uint32_t rx_in, tx_out;
    uint32_t parent;           // socket + 1 it came from, while it waits for accept()
    uint32_t local_ip, remote_ip;
    uint16_t local_port, remote_port;  // host byte order
    uint32_t lost;             // UDP datagrams that did not fit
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
} net_ring_t;

typedef struct {
    uint32_t ip, mask, gateway, dns;  // network byte order
} net_address_t;

typedef struct {
    uint8_t mac[8];
    uint32_t seed[8];
} net_setup_t;

enum { NAME_NONE, NAME_WAITS, NAME_FOUND, NAME_UNKNOWN };
typedef struct {
    uint32_t state, ip;
} net_name_t;

typedef struct {
    uint32_t frames_in, frames_out, no_room, no_send, lwip_assert, stack_left;
} net_health_t;

enum { NET_REUSE, NET_KEEPALIVE, NET_BROADCAST, NET_NODELAY };  // options
