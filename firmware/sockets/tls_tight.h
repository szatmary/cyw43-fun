// SPDX-License-Identifier: MIT
// TLS for tight.c, see "TLS" in docs/tcpip.md. It has no buffers of its own: records are decrypted in the packets in which
// they came, and sealed in the blocks into which the Pico has written them.
#pragma once
#include "../../pico/sockets/cyw_net_types.h"
#include "../ip/tcpip.h"

typedef struct net_tls net_tls_t;

net_tls_t *tls_open(uint32_t socket, const char *name, uint32_t trust);  // every socket can have one
void tls_asks(net_tls_t *l, bool on);                   // the program decides about the server
bool tls_least(net_tls_t *l, uint32_t version);         // 0x0303 or 0x0304: no older version. False = there is no such
void tls_close(net_tls_t *l);                           // no keys stay
void tls_again(net_tls_t *l);                           // for a new connection to the same name

// The handshake, in every round after TCP has connected. 1 = done, 0 = goes on, less = failed, NET_E_...
int tls_shake(net_tls_t *l, tip_socket_t *s);
bool tls_busy(const net_tls_t *l);      // it can go on at once
uint32_t tls_head(const net_tls_t *l);  // net_status_t.head_bytes, see NET_TLS_HEAD()

typedef enum {
    TLS_NOTHING,  // all that came is looked at, see tls_error() and tls_peer_goodbye()
    TLS_PACKET,   // one more packet is read, which can take 4 ms: call it again
    TLS_PLACE,    // here is text for the Pico, and its record is genuine. This place has the number `place`
} tls_took_t;
tls_took_t tls_take(net_tls_t *l, tip_socket_t *s, uint32_t place, uint8_t **text, uint32_t *bytes);
void tls_read(net_tls_t *l, tip_socket_t *s, uint32_t place);  // the Pico has read this one
void tls_read_all(net_tls_t *l, tip_socket_t *s);              // all that it knows of
int tls_error(const net_tls_t *l);      // NET_E_..., of a broken record
bool tls_peer_goodbye(const net_tls_t *l);
bool tls_starves(net_tls_t *l, const tip_socket_t *s);  // net_status_t.starves. In every round

// The Pico has written one more record, in `bytes`. Gives its length, or 0 if what the Pico says about it cannot be
uint32_t tls_written(net_tls_t *l, tip_socket_t *s, uint32_t bytes);
bool tls_goodbye(net_tls_t *l, tip_socket_t *s);      // false = not now
bool tls_ping(net_tls_t *l, tip_socket_t *s, uint16_t text);  // the same. These two bytes, between records of the Pico
