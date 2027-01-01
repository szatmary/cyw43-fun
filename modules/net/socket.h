// SPDX-License-Identifier: MIT
// Inside of the library on the Pico: what socket.c shares with the APIs of the protocols.
#pragma once
#define CYW_NET_NO_POSIX_NAMES
#include "cyw_net.h"
#include "cyw_net_chip.h"  // made from chip/net.c

enum { NET_BYTES, NET_MQTT, NET_MQTT_ENDS, NET_HOMEKIT, NET_ESPHOME };  // ENDS: closed, but mqtt/mqtt.c still has it
enum { HTTP_NONE, HTTP_LISTENS, HTTP_WAITS, HTTP_OPEN };  // WAITS: http/http.c has it, the application does not know it

typedef struct {
    bool open, nonblocking, read_ended, write_ended, error_taken;
    uint8_t kind, options;   // options: a bit for each of NET_REUSE and so on
    uint8_t records;         // NET_MQTT ...: the rings are not for cyw_send() and cyw_recv()
    bool reconnects;         // for mqtt_reconnect()
    uint8_t http;            // HTTP_LISTENS ...
    bool spare;              // as in net_control_t
    uint32_t rx_out, tx_in;  // as in net_control_t
#ifdef CYW_NET_MQTT
    uint32_t whole;
#endif
    uint32_t rx_timeout_ms, tx_timeout_ms;  // 0 = none
#ifdef CYW_NET_TLS
    uint8_t hold;            // + 1, its holding buffer; 0 = none
    uint16_t held, held_at;  // what the application has not read there, and where that starts. It is before rx_out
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
// What the chip knows of sockets. Also does what has to be done meanwhile for TLS, HTTP and MQTT
int net_look(int fd, net_status_t *s);
int net_look_at(int first, int count, net_status_t *s);
int net_tell(int fd);                   // the numbers of net_control_t to the chip
uint32_t net_readable(int fd, const net_status_t *s);  // bytes of TCP for net_recv_stream()
int net_recv_stream(int fd, const net_status_t *s, void *data, size_t bytes, int flags);
void net_ring_read(int fd, uint32_t count, void *to, uint32_t n);
void net_ring_write(int fd, uint32_t count, const void *from, uint32_t n);
int net_adopt(int fd, int kind, const net_status_t *s);
net_wait_t net_wait_begin(uint32_t ms);
int net_wait_more(net_wait_t *w, int late);  // before the next look. -1 = no use in waiting, see errno

// TLS, tls/tls.c
#ifdef CYW_NET_TLS
enum { NET_HAS_TLS = 1 };
int net_tls_name(int fd, const char *name, uint32_t bytes);
int net_tls_serve(void);  // answers the question of a handshake for a root, if there is one
int net_tls_collect(int fd, const net_status_t *s);  // makes room in the ring while a record is not complete
uint32_t net_tls_held(int fd);
uint32_t net_tls_read(int fd, void *to, uint32_t n, bool peek);  // gives how many of n bytes were held
void net_tls_forget(int fd);  // what is held
#else
enum { NET_HAS_TLS = 0 };
static inline int net_tls_name(int fd, const char *name, uint32_t bytes) {
    return net_fail(ENOPROTOOPT);
}
static inline int net_tls_serve(void) {
    return 0;
}
static inline int net_tls_collect(int fd, const net_status_t *s) {
    return 0;
}
static inline uint32_t net_tls_held(int fd) {
    return 0;
}
static inline uint32_t net_tls_read(int fd, void *to, uint32_t n, bool peek) {
    return 0;
}
static inline void net_tls_forget(int fd) {}
#endif

// Protocols on the Pico, others.c
int net_round(int first, int count, const net_status_t *s);  // for the sockets in s
int net_others(void);  // the same for all, but not each time
uint32_t net_watched_ms(void);  // the clock for their time limits. Pauses without a call hardly count

// HTTP, http/http.c. These stand for the calls of cyw_net.h
#ifdef CYW_NET_HTTP
int net_http_round(int first, int count, const net_status_t *s);
int net_http_recv(int fd, void *data, size_t bytes, int flags);
int net_http_send(int fd, const void *data, size_t bytes, int flags);
int net_http_end(int fd);
int net_http_close(int fd);
short net_http_events(int fd, const net_status_t *s);
#define HTTP_HAS(fd, call)  \
    if (net_fds[fd].http)   \
        return call
#else
static inline int net_http_round(int first, int count, const net_status_t *s) {
    return 0;
}
#define HTTP_HAS(fd, call)
#endif

// MQTT, mqtt/mqtt.c
static inline bool net_is_mqtt(int fd) {
    return net_fds[fd].records == NET_MQTT || net_fds[fd].records == NET_MQTT_ENDS;
}
#ifdef CYW_NET_MQTT
int net_mqtt_round(int first, int count, const net_status_t *s);
int net_mqtt_close(int fd);
short net_mqtt_events(int fd, const net_status_t *s);
#define MQTT_HAS(fd, call)  \
    if (net_is_mqtt(fd))    \
        return call
#else
static inline int net_mqtt_round(int first, int count, const net_status_t *s) {
    return 0;
}
#define MQTT_HAS(fd, call)
#endif

// For tests: hears every event of the Wi-Fi firmware, in the interrupt of the driver. NULL = nobody
struct _cyw43_async_event_t;
extern void (*net_wifi_watch)(const struct _cyw43_async_event_t *event);
