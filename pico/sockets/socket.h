// SPDX-License-Identifier: MIT
// Inside of the library on the Pico: what socket.c shares with the APIs of the protocols.
#pragma once
#define CYW_NET_NO_POSIX_NAMES
#include "cyw_net.h"
#include "pico/time.h"
#include "../tls/tls_verify.h"
#include "cyw_net_chip.h"  // made from the program in the chip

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
    bool more;               // follows after tx_in, see tx_end there
    bool untold;             // the chip does not know all of it yet
    uint16_t room_low;       // SO_SNDLOWAT, 0 = 1
#ifdef CYW_NET_MQTT
    uint32_t whole;
#endif
    uint32_t rx_timeout_ms, tx_timeout_ms;  // 0 = none
#ifdef CYW_NET_TIGHT
    net_places_t places;     // copies of those in the chip that are still of use
    uint32_t tx_wanted;
    struct {                 // [0] for receiving, [1] for sending
        uint32_t first, start;    // the place with the byte rx_out or tx_in, and the count of its first byte
        uint32_t known, listed;   // up to where `places` is right, and where the list in the chip ends
    } lists[2];
#endif
#ifdef CYW_NET_TLS
    cyw_tls_verify_t verify;  // NULL = none
    void *verify_arg;
    uint8_t head;            // CYW_NET_TIGHT: head_bytes of net_status_t
    uint16_t record;         // bytes of text in the record that begins at tx_in
    uint8_t hold;            // + 1, its holding buffer; 0 = none
    uint16_t held, held_at;  // what the application has not read there, and where that starts. It is before rx_out
#endif
} net_fd_t;
extern net_fd_t net_fds[CYW_NET_SOCKETS];

typedef struct {
    uint64_t start, checked, limit_us;  // limit 0 = none
    uint32_t ask_us;  // where the chip cannot say that something has changed: the pause before the next look
} net_wait_t;

// Before another look: until something has changed or until_us, if the chip can say so, and else for ask_us
int net_pause(uint64_t until_us, uint32_t ask_us);
#ifdef CYW_NET_SIGNALS  // signal.c: it can
void net_signals_begin(void);
int net_call_next(void);           // before the look of a cyw_poll() that does not wait, see cyw_net_on_ready()
#else
static inline void net_signals_begin(void) {}
static inline int net_call_next(void) { return 0; }
#endif

int net_fail(int e);                    // sets errno, gives -1
int net_errno(int net_error);
int net_outcome(int bus, int result);   // of a call of the chip: bus = error of the call itself
bool net_valid(int fd);
int net_key(const char *name, const char *password, char key[65]);  // for the firmware. "" = open network
// What the chip knows of sockets. Also does what has to be done meanwhile for TLS, HTTP and MQTT
int net_look(int fd, net_status_t *s);
int net_look_at(int first, int count, net_status_t *s);
int net_tell(int fd);                   // the numbers of net_control_t to the chip
int net_tell_news(int fd);              // only if the chip does not know them
void net_more(int fd, bool more);       // whether more to send follows soon. net_tell_news() has to follow
uint32_t net_readable(int fd, const net_status_t *s);  // bytes of TCP for net_recv_stream()
int net_recv_stream(int fd, const net_status_t *s, void *data, size_t bytes, int flags);
uint32_t net_room(int fd, const net_status_t *s);  // so many bytes can be written now
void net_want(int fd, uint32_t bytes);  // room for so many is needed soon. net_tell_news() has to follow
void net_ring_read(int fd, uint32_t count, void *to, uint32_t n);
void net_ring_write(int fd, uint32_t count, const void *from, uint32_t n);
#ifdef CYW_NET_TIGHT  // what the chip has is not ours any more, and it gives room in small parts
static inline uint32_t net_unacked(int fd, const net_status_t *s) { return 0; }
static inline bool net_room_grows(uint32_t room) { return false; }
#else
static inline uint32_t net_unacked(int fd, const net_status_t *s) { return net_fds[fd].tx_in - s->tx_out; }
static inline bool net_room_grows(uint32_t room) { return room < CYW_NET_TX_BYTES; }  // when more is acknowledged
#endif
static inline uint32_t net_room_low(int fd) { return net_fds[fd].room_low ? net_fds[fd].room_low : 1; }  // for POLLOUT
void net_put(int fd, const void *data, uint32_t n);  // the next bytes to send, at most net_room(). net_tell_news() has to follow
void net_put_end(int fd);  // tx_in is at the end of it then. net_tell() does that too
#ifdef CYW_NET_TIGHT  // places.c: the same functions without rings
void net_places_begin(int fd);          // rx_out and tx_in are new
void net_places_used(int fd);           // they have moved
void net_seen(int first, int count, const net_status_t *s);  // the status of these sockets was read
#else
static inline void net_places_begin(int fd) {}
static inline void net_seen(int first, int count, const net_status_t *s) {}
#endif
int net_adopt(int fd, int kind, const net_status_t *s);
net_wait_t net_wait_begin(uint32_t ms);  // 0 = no limit
net_wait_t net_wait_until(uint64_t end_us);
bool net_wait_late(const net_wait_t *w);      // its time is over: for work between two waits
int net_wait_more(net_wait_t *w, int late);  // before the next look. -1 = no use in waiting, see errno
int net_wait_received(net_wait_t *w, const net_status_t *s);  // the same for data

// The station: wifi.c with the vendor firmware, bare/wifi.c without
bool net_joined(void);                   // in a network, with or without an address
int net_wifi_start(uint8_t mac[6]);      // the chip and the program in it. Gives our address, returns CYW_OK or an error
int net_wifi_join(const char *ssid, const char *password, absolute_time_t end);
int net_wifi_leave(void);
extern volatile uint32_t net_link_changes;  // it counts every change of net_joined()
int net_follow_link(void);               // tells the chip of them

// TLS, tls/tls.c
#ifdef CYW_NET_TLS
enum { NET_HAS_TLS = 1 };
int net_tls_name(int fd, const char *name, uint32_t bytes);
int net_tls_verify(int fd, cyw_tls_verify_t verify, void *arg);  // cyw_tls_on_verify()
int net_tls_serve(void);  // answers the question of a handshake, if there is one
int net_tls_collect(int fd, const net_status_t *s);  // makes room in the ring while a record is not complete
uint32_t net_tls_held(int fd);
// CYW_NET_TIGHT, for sockets with `head`
void net_tls_put(int fd, const void *data, uint32_t n);
void net_tls_end(int fd);                       // the chip can have the record now
uint32_t net_tls_room(int fd, uint32_t bytes);  // for text in so many bytes from tx_in on
uint32_t net_tls_size(int fd, uint32_t text);   // what they need from there on
uint32_t net_tls_read(int fd, void *to, uint32_t n, bool peek);  // gives how many of n bytes were held
void net_tls_forget(int fd);  // what is held
#else
enum { NET_HAS_TLS = 0 };
static inline int net_tls_name(int fd, const char *name, uint32_t bytes) {
    return net_fail(ENOPROTOOPT);
}
static inline int net_tls_verify(int fd, cyw_tls_verify_t verify, void *arg) {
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
uint64_t net_protocols_due(uint64_t now_us);  // a call that waits has to look again then, for their time limits

// HTTP, http/http.c. These stand for the calls of cyw_net.h
#ifdef CYW_NET_HTTP
int net_http_round(int first, int count, const net_status_t *s);
int net_http_recv(int fd, void *data, size_t bytes, int flags);
int net_http_send(int fd, const void *data, size_t bytes, int flags);
int net_http_end(int fd);
int net_http_close(int fd);
uint32_t net_http_room(int fd, const net_status_t *s);  // for bytes of the application
int net_http_want(int fd, const net_status_t *s, uint32_t bytes);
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
