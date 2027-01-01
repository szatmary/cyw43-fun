// SPDX-License-Identifier: MIT
// Inside of the chip program: what net.c shares with the protocols on top of TCP (mqtt.c ...).
#pragma once
#include "cyw_chip.h"
#include "lwip/netif.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include "../cyw_net_types.h"

// A protocol between a connection and the rings. All functions run in the main loop.
typedef struct {
    void (*accepted)(int i);                   // a listening socket with this protocol got connection i
    void (*received)(int i, const uint8_t *data, uint32_t bytes);  // copies it; there is room, see net_window()
    void (*sent)(int i, uint32_t bytes);       // acknowledged
    void (*round)(int i);                      // moves everything that can be moved
    void (*end)(int i);                        // shutdown() of the sending side
    void (*close)(int i);                      // the Pico has closed it
    int (*gone)(int i, int error);             // the connection ended. Gives the error for the Pico
    uint32_t (*spare)(int i);                  // may go if somebody else needs the socket: ms without use. 0 = no
    // These three may be NULL
    bool (*listens)(int i);                    // round of a listening socket. True = has more to do: no sleep now
    void (*stop)(int i);                       // the Pico closes it. Connections whose listener this sets to 0 stay
    void (*unlistens)(int i);                  // the Pico has closed it, and its connections are gone
} net_protocol_t;

typedef struct {
    uint8_t kind;
    uint8_t listener;            // + 1, of an accepted connection; 0 = none, or it is closed
    bool owned;                  // the Pico has it: open, and accepted
    bool connected;
    bool end_wanted, end_sent;   // our FIN
    bool end_received;           // everything it sent before has been given to the protocol
    const net_protocol_t *protocol;  // NULL = the plain bytes
#ifdef CYW_NET_TLS
    struct net_tls *tls;         // NULL = without
    uint32_t room;               // for the plain text of a protocol, from net_window()
#endif
    union {
        struct tcp_pcb *tcp;
        struct udp_pcb *udp;
    };
    uint8_t resent;      // p->nrtx and p->rto in the last round
    int16_t rto;
    uint32_t tx_given;  // up to here lwIP has the ring
    uint32_t unacked;   // bytes from net_write() not acknowledged yet. lwIP may need them in the ring
    uint32_t closes_at;  // 0 = not closing
    uint32_t spare_since;
} net_socket_t;

extern net_socket_t sockets[CYW_NET_SOCKETS];
extern net_status_t status[CYW_NET_SOCKETS];
extern net_ring_t rings[CYW_NET_SOCKETS];
extern net_health_t health;
extern volatile net_control_t *const pico;  // changes at any time

// What was written before must be there before what is written next: the Pico reads at any time
static inline void publish(void) {
    __asm volatile("dmb" ::: "memory");
}

bool key_round(void);                     // key.c. True = has more to do: no sleep now
extern struct netif *net_interfaces[2];   // by the number of the firmware: station, access point. NULL = off
err_t net_link_init(struct netif *n);     // for netif_add()

// The radio: link.c with the vendor firmware, ../bare/link.c without
err_t link_out(struct netif *n, struct pbuf *p);
bool net_frame(const uint8_t *frame, uint32_t bytes, uint32_t interface);  // one came. True = it was for this program
#if CYW_NET_BARE
void link_round(void);                    // work of the main loop, before that for the packets
bool link_idle(void);
uint32_t cyw_stack_left(void);            // of the 4 KB that are sure; more is free below them
#else
static inline void link_round(void) {}
static inline bool link_idle(void) { return true; }
#endif

int net_error(err_t e);
bool net_used(uint32_t i);                // the Pico may use it
void net_ring_put(int i, uint32_t count, const void *data, uint32_t bytes);  // into the receive ring

// What a protocol uses of a connection, the same with and without TLS
void net_window(int i, uint32_t room);    // free bytes of the receive ring
uint32_t net_writable(int i);             // net_write() takes so many bytes now
bool net_write(int i, const void *data, uint32_t bytes, uint8_t flags);  // false = not now
void net_flush(int i);                    // after the last net_write() for now
bool net_send(int i, uint32_t to);        // the send ring up to this byte, without a copy. True = all of it
void net_end(int i);                      // sends our FIN once
void net_over(int i, int error);          // lwIP has no connection any more
void net_give_up(int i, int error);       // resets it
void net_finish(int i, bool reset);       // closes it when everything is acknowledged. Call it in every round
int net_connect(int i, uint32_t ip, uint32_t port);
int net_renew(int i);                     // a new connection for a socket whose last one ended

// What TLS uses of it
void net_received(int i, const uint8_t *data, uint32_t bytes);  // not more than net_window() said
void net_ended(int i);                    // the other side sends no more

// ---- TLS between TCP and all of this (tls.c) -----------------------------------------------------

#ifdef CYW_NET_TLS
static inline bool net_tls(int i) {
    return sockets[i].tls;
}
#else
static inline bool net_tls(int i) {  // so the calls of the functions below go away
    return false;
}
#endif

// Only for sockets with net_tls()
void tls_connected(int i);                  // TCP is
err_t tls_received(int i, struct pbuf *b);  // takes it. NULL = the end
uint32_t tls_acknowledged(int i, uint32_t bytes);  // gives how many bytes from net_write() that were
void tls_round(int i);                      // before the round of what is above. Can end the connection
bool tls_busy(int i);                       // another round can do something at once
void tls_window(int i, uint32_t room);
uint32_t tls_uncollected(int i);            // text in the ring that the Pico has not read, genuine or not
uint32_t tls_room(int i);
void tls_write(int i, const void *data, uint32_t bytes);  // takes what tls_room() says
void tls_flush(int i);
bool tls_goodbye(int i);                    // false = TCP has no room for it, call it again
void tls_over(int i);                       // the connection is gone
void tls_free(int i);                       // the socket too
