// SPDX-License-Identifier: MIT
// Inside of the library on the Pico: what socket.c shares with the APIs of the protocols.
#pragma once
#define CYW_NET_NO_POSIX_NAMES
#include "cyw_net.h"
#include "cyw_net_chip.h"  // made from chip/net.c

enum { NET_BYTES, NET_MQTT, NET_HOMEKIT, NET_ESPHOME };

typedef struct {
    bool open, nonblocking, read_ended, write_ended, error_taken;
    uint8_t kind, options;   // options: a bit for each of NET_REUSE and so on
    uint8_t records;         // NET_MQTT ...: the rings are not for cyw_send() and cyw_recv()
    bool reconnects;         // for mqtt_reconnect()
    uint32_t rx_out, tx_in;  // as in net_control_t
    uint32_t rx_timeout_ms, tx_timeout_ms;  // 0 = none
#ifdef CYW_NET_TIGHT
    net_places_t places;     // copies of those in the chip that are still of use
    uint32_t tx_wanted;
    struct {                 // [0] for receiving, [1] for sending
        uint32_t first, start;    // the place with the byte rx_out or tx_in, and the count of its first byte
        uint32_t known, listed;   // up to where `places` is right, and where the list in the chip ends
    } lists[2];
#endif
} net_fd_t;
extern net_fd_t net_fds[CYW_NET_SOCKETS];

typedef struct {
    uint64_t start, checked, limit_us;  // limit 0 = none
} net_wait_t;

int net_fail(int e);                    // sets errno, gives -1
int net_errno(int net_error);
int net_outcome(int bus, int result);   // of a call of the chip: bus = error of the call itself
bool net_valid(int fd);
bool net_joined(void);                  // the station is in a network, with or without an address
int net_key(const char *name, const char *password, char key[65]);  // for the firmware. "" = open network
int net_look(int fd, net_status_t *s);  // also answers the chip's questions for roots
int net_tell(int fd);                   // rx_out and tx_in to the chip
uint32_t net_room(int fd, const net_status_t *s);  // so many bytes can be written now
bool net_want(int fd, uint32_t bytes);  // room for so many is needed soon. True = net_tell() has to follow
void net_ring_read(int fd, uint32_t count, void *to, uint32_t n);
void net_ring_write(int fd, uint32_t count, const void *from, uint32_t n);
#ifdef CYW_NET_TIGHT  // places.c: the same functions without rings
void net_places_begin(int fd);          // rx_out and tx_in are new
void net_places_used(int fd);           // they have moved
void net_seen(int first, int count, const net_status_t *s);  // the status of these sockets was read
#else
static inline void net_seen(int first, int count, const net_status_t *s) {}
#endif
int net_adopt(int fd, int kind, const net_status_t *s);
net_wait_t net_wait_begin(uint32_t ms);
int net_wait_more(net_wait_t *w, int late);  // before the next look. -1 = no use in waiting, see errno

// TLS, tls/tls.c
#ifdef CYW_NET_TLS
enum { NET_HAS_TLS = 1 };
int net_tls_name(int fd, const char *name, uint32_t bytes);
int net_tls_serve(void);  // answers the question of a handshake for a root, if there is one
#else
enum { NET_HAS_TLS = 0 };
static inline int net_tls_name(int fd, const char *name, uint32_t bytes) {
    return net_fail(ENOPROTOOPT);
}
static inline int net_tls_serve(void) {
    return 0;
}
#endif

// For tests: hears every event of the Wi-Fi firmware, in the interrupt of the driver. NULL = nobody
struct _cyw43_async_event_t;
extern void (*net_wifi_watch)(const struct _cyw43_async_event_t *event);
