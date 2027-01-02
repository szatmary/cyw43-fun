// SPDX-License-Identifier: MIT
// The Pico side of the sockets: moves bytes to and from the rings in the chip, and waits.
#include <ctype.h>
#include <string.h>
#include "pico/stdlib.h"
#include "cyw/program.h"
#include "cyw/regs.h"
#include "../../firmware/crypto/monocypher.h"
#include "../random/cyw_random.h"
#include "socket.h"
#if CYW_NET_BLUETOOTH  // descriptors from CYW_BT_FD on are not ours
#include "../../addons/bluetooth/cyw_bt.h"
#define BLUETOOTH_HAS(fd, call)  \
    if ((fd) >= CYW_BT_FD)       \
        return call
#else
#define BLUETOOTH_HAS(fd, call)
#endif

enum { KEY_MS = 20000, KEY_ASK_US = 5000, ASK_US = 20 };
// A call that waits asks this often if the chip still runs. Where the chip signals each change nothing else is periodic, and
// a signal that got lost shows as a wait of a second
#ifdef CYW_NET_SIGNALS
enum { CHECK_US = 1000000 };
#else
enum { CHECK_US = 10000 };
#endif

net_fd_t net_fds[CYW_NET_SOCKETS];

static net_address_t fixed;
static uint8_t mac[6];
static bool started;

int net_fail(int e) {
    errno = e;
    return -1;
}

int net_errno(int net_error) {
    if (net_error <= NET_E_ERRNO)
        return NET_E_ERRNO - net_error;
    switch (net_error) {
    case NET_E_SOCKETS: return ENFILE;
    case NET_E_IN_USE: return EADDRINUSE;
    case NET_E_ROUTE: return EHOSTUNREACH;
    case NET_E_REFUSED: return ECONNREFUSED;
    case NET_E_RESET: return ECONNRESET;
    case NET_E_TIMEOUT: return ETIMEDOUT;
    case NET_E_PROTOCOL: return EPROTO;
    case NET_E_TOO_BIG: return EMSGSIZE;
    case NET_E_ACCESS: return EACCES;
    case NET_E_UNSUPPORTED: return EOPNOTSUPP;
    case NET_E_TIME: return ETIME;
    case NET_E_DATE: return ESTALE;
    case NET_E_NAME: return ENXIO;
    case NET_E_TRUST: return EPERM;
    case NET_E_DAMAGED: return EBADMSG;
    case NET_E_STATE:
    case NET_E_ARGUMENT: return EINVAL;
    default: return ENOBUFS;
    }
}

// Result of a call of the chip: bus is the error of the call itself
int net_outcome(int bus, int result) {
    if (bus)
        return net_fail(EIO);
    return result < 0 ? net_fail(net_errno(result)) : result;
}

// ---- Network ------------------------------------------------------------------------------------

volatile uint32_t net_link_changes;  // the chip hears of it in the next call of ours
static uint32_t link_seen;

int net_follow_link(void) {
    uint32_t now = net_link_changes;
    if (now == link_seen)
        return 0;
    int result = 0, e = cyw_net_chip_link(net_joined(), &fixed, &result);
    if (net_outcome(e, result) < 0)
        return -1;
    link_seen = now;
    return 0;
}

int cyw_net_start(void) {
    if (started)
        return CYW_OK;
    int e = net_wifi_start(mac);
    if (e)
        return e;
    net_setup_t setup;
    memcpy(setup.mac, mac, sizeof mac);
    if (!cyw_random((uint8_t *)setup.seed))
        return CYW_E_RANDOM;
    e = cyw_net_chip_begin(&setup);
    crypto_wipe(&setup, sizeof setup);
    if (!e)
        net_signals_begin();
    started = !e;
    return e;
}

static int make_key(net_key_t *k) {  // in the chip
    if (cyw_net_chip_write_wpa(k) || cyw_net_chip_key_make())
        return net_fail(EIO);
    net_wait_t w = net_wait_begin(KEY_MS);
    for (w.ask_us = KEY_ASK_US;;) {
        if (cyw_net_chip_read_wpa(k))
            return net_fail(EIO);
        if (k->text_bytes)
            break;
        if (net_wait_more(&w, EIO))
            return -1;
    }
    return cyw_net_chip_key_wipe() ? net_fail(EIO) : 0;
}

static bool password_fits(const char *name, const char *password) {
    size_t name_bytes = strlen(name), bytes = strlen(password), digits = 0;
    while (digits < bytes && isxdigit((unsigned char)password[digits]))
        digits++;
    return name_bytes && name_bytes <= 32 && (!bytes || bytes >= 8) && bytes <= 64 && (bytes < 64 || digits == 64);
}

int net_key(const char *name, const char *password, char key[65]) {
    if (!password)
        password = "";
    if (!password_fits(name, password))
        return net_fail(EINVAL);
    size_t name_bytes = strlen(name), bytes = strlen(password);
    if (bytes && bytes < 64) {
        net_key_t k = {name_bytes, bytes};
        memcpy(k.name, name, name_bytes);
        memcpy(k.text, password, bytes);
        int r = make_key(&k);
        if (!r)
            memcpy(key, k.text, sizeof k.text), key[sizeof k.text] = 0;
        crypto_wipe(&k, sizeof k);
        return r;
    }
    memcpy(key, password, bytes + 1);  // the key itself
    return 0;
}

int cyw_net_join(const char *ssid, const char *password, uint32_t timeout_ms) {
    if (!started)
        return net_fail(ENETDOWN);
    if (!password)
        password = "";
    return password_fits(ssid, password) ? net_wifi_join(ssid, password, make_timeout_time_ms(timeout_ms)) : net_fail(EINVAL);
}

void cyw_net_leave(void) {
    if (started)
        net_wifi_leave();
}

int cyw_net_info(cyw_net_info_t *info) {
    net_address_t a;
    if (!started)
        return net_fail(ENETDOWN);
    if (net_follow_link())
        return -1;
    if (cyw_net_chip_read_address(&a))
        return net_fail(EIO);
    *info = (cyw_net_info_t){a.ip, a.mask, a.gateway, a.dns, .up = a.ip && net_joined()};
    memcpy(info->mac, mac, sizeof mac);
    return 0;
}

int cyw_net_static(uint32_t ip, uint32_t mask, uint32_t gateway, uint32_t dns) {
    fixed = (net_address_t){ip, mask, gateway, dns};
    net_link_changes++;  // also takes effect when joined already
    return started ? net_follow_link() : 0;
}

// ---- Waiting ------------------------------------------------------------------------------------

net_wait_t net_wait_begin(uint32_t ms) {
    uint64_t now = time_us_64();
    return (net_wait_t){now, now, ms * 1000ull, ASK_US};
}

net_wait_t net_wait_until(uint64_t end_us) {
    uint64_t now = time_us_64();
    return (net_wait_t){now, now, end_us > now ? end_us - now : 1, ASK_US};
}

bool net_wait_late(const net_wait_t *w) {
    return w->limit_us && time_us_64() - w->start >= w->limit_us;
}

// Before the next look at the chip. -1 = no use in waiting any longer, see errno
int net_wait_more(net_wait_t *w, int late) {
    uint64_t now = time_us_64();
    if (net_wait_late(w))
        return net_fail(late);
    if (now - w->checked >= CHECK_US) {
        w->checked = now;
        if (net_follow_link())
            return -1;
        if (cyw_box(&cyw_net_chip).state != CYW_ALIVE)
            return net_fail(EIO);  // cyw_print_log() tells why
    }
    uint64_t next = MIN(w->checked + CHECK_US, net_protocols_due(now));
    return net_pause(w->limit_us ? MIN(next, w->start + w->limit_us) : next, w->ask_us);
}

int net_wait_received(net_wait_t *w, const net_status_t *s) {
#if defined CYW_NET_TLS && defined CYW_NET_TIGHT
    if (s->starves)  // the program has to read from its other connections
        return net_fail(ENOBUFS);
#endif
    return net_wait_more(w, EAGAIN);
}

// All calls for a socket come through here. Without net_follow_link() a program that never waits, for example one that
// only tries connect() again and again, would not get back into the network after a loss
int net_look_at(int first, int count, net_status_t *s) {
    if (net_follow_link() || net_tls_serve() || (count < CYW_NET_SOCKETS && net_others()))
        return -1;
    if (cyw_net_chip_read_status(first, count, s))
        return net_fail(EIO);
    net_seen(first, count, s);
    for (int i = 0; i < count; i++)
        if (net_tls_collect(first + i, &s[i]))
            return -1;
    return net_round(first, count, s);
}

int net_look(int fd, net_status_t *s) {
    return net_look_at(fd, 1, s);
}

bool net_valid(int fd) {
    return fd >= 0 && fd < CYW_NET_SOCKETS && net_fds[fd].open && net_fds[fd].http != HTTP_WAITS &&
           net_fds[fd].records != NET_MQTT_ENDS;
}

int net_tell(int fd) {
    net_put_end(fd);
#ifdef CYW_NET_TIGHT
    net_places_used(fd);
#endif
    net_control_t c = {.spare = net_fds[fd].spare, .rx_out = net_fds[fd].rx_out, .tx_in = net_fds[fd].tx_in,
                       .tx_end = net_fds[fd].tx_in - net_fds[fd].more};
#ifdef CYW_NET_TIGHT
    c.tx_wanted = net_fds[fd].tx_wanted;
#endif
#ifdef CYW_NET_MQTT
    c.whole = net_fds[fd].whole;
#endif
    if (cyw_net_chip_write_control(fd, 1, &c))
        return net_fail(EIO);
    cyw_w32(SDIO_MAILBOX, SDIO_MAILBOX_INT_ACK_M);  // wakes the program
    net_fds[fd].untold = false;
    return 0;
}

int net_tell_news(int fd) {
    return net_fds[fd].untold ? net_tell(fd) : 0;
}

void net_more(int fd, bool more) {
    net_fds[fd].untold |= more != net_fds[fd].more;
    net_fds[fd].more = more;
}

// ---- Rings --------------------------------------------------------------------------------------

#ifndef CYW_NET_TIGHT  // else in places.c
static uint32_t ring_at(int fd, bool rx) {
    return cyw_net_chip_rings + fd * sizeof(net_ring_t) + (rx ? offsetof(net_ring_t, rx) : offsetof(net_ring_t, tx));
}

void net_ring_read(int fd, uint32_t count, void *to, uint32_t n) {
    uint32_t at = count % CYW_NET_RX_BYTES, first = MIN(n, CYW_NET_RX_BYTES - at);
    cyw_read(ring_at(fd, true) + at, to, first);
    cyw_read(ring_at(fd, true), (uint8_t *)to + first, n - first);
}

void net_ring_write(int fd, uint32_t count, const void *from, uint32_t n) {
    uint32_t at = count % CYW_NET_TX_BYTES, first = MIN(n, CYW_NET_TX_BYTES - at);
    cyw_write(ring_at(fd, false) + at, from, first);
    cyw_write(ring_at(fd, false), (const uint8_t *)from + first, n - first);
}

uint32_t net_room(int fd, const net_status_t *s) {
    return CYW_NET_TX_BYTES - (net_fds[fd].tx_in - s->tx_out);
}

void net_want(int fd, uint32_t bytes) {}  // all the room there can be is there
#endif

void net_put(int fd, const void *data, uint32_t n) {
    net_fds[fd].untold = true;
#if defined CYW_NET_TIGHT && defined CYW_NET_TLS
    if (net_fds[fd].head) {
        net_tls_put(fd, data, n);
        return;
    }
#endif
    net_ring_write(fd, net_fds[fd].tx_in, data, n);
    net_fds[fd].tx_in += n;
}

void net_put_end(int fd) {
#if defined CYW_NET_TIGHT && defined CYW_NET_TLS
    if (net_fds[fd].record)
        net_tls_end(fd);
#endif
}

// ---- Sockets ------------------------------------------------------------------------------------

int net_adopt(int fd, int kind, const net_status_t *s) {
    net_control_t c;  // the chip starts its indexes at ours, see take_free() there
    if (cyw_net_chip_read_control(fd, 1, &c))
        return net_fail(EIO);
    memset(&net_fds[fd], 0, sizeof net_fds[fd]);
    net_fds[fd].open = true;
    net_fds[fd].kind = kind;
    net_fds[fd].rx_out = s->rx_start;
    net_fds[fd].tx_in = c.tx_in;
    net_places_begin(fd);
    return net_tell(fd);
}

int cyw_socket(int domain, int type, int protocol) {
    if (!started)
        return net_fail(ENETDOWN);
#if CYW_NET_BLUETOOTH
    if (domain == AF_BLUETOOTH)
        return cyw_bt_socket(type, protocol);
#endif
    if (domain != AF_INET)
        return net_fail(EAFNOSUPPORT);
    if (type != SOCK_STREAM && type != SOCK_DGRAM)
        return net_fail(EPROTOTYPE);
    if (protocol && protocol != (type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP))
        return net_fail(EPROTONOSUPPORT);
    int fd = 0, kind = type == SOCK_STREAM ? NET_TCP : NET_UDP;
    fd = net_outcome(cyw_net_chip_open(kind, &fd), fd);
    net_status_t s;
    return fd < 0 || net_look(fd, &s) || net_adopt(fd, kind, &s) ? -1 : fd;
}

static int check_address(const struct sockaddr *address, socklen_t bytes) {
    if (!address || bytes < sizeof(struct sockaddr_in))
        return net_fail(EINVAL);
    return address->sa_family == AF_INET ? 0 : net_fail(EAFNOSUPPORT);
}

static void give_address(struct sockaddr *to, socklen_t *bytes, uint32_t ip, uint16_t port) {
    if (!to)
        return;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = ip};
    memcpy(to, &a, MIN(*bytes, sizeof a));
    *bytes = sizeof a;
}

int cyw_bind(int fd, const struct sockaddr *address, socklen_t bytes) {
    BLUETOOTH_HAS(fd, cyw_bt_bind(fd, address, bytes));
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (check_address(address, bytes))
        return -1;
    const struct sockaddr_in *a = (const struct sockaddr_in *)address;
    int r = 0, e = cyw_net_chip_bind(fd, a->sin_addr.s_addr, ntohs(a->sin_port), &r);
    return net_outcome(e, r);
}

int cyw_listen(int fd, int backlog) {
    BLUETOOTH_HAS(fd, cyw_bt_listen(fd, backlog));
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (net_fds[fd].kind != NET_TCP)
        return net_fail(EOPNOTSUPP);
    int r = 0, e = cyw_net_chip_listen(fd, MAX(backlog, 1), &r);
    return net_outcome(e, r);
}

// The connection that waits the longest for accept() on this socket, or -1
static int waiting_for(int fd, const net_status_t all[CYW_NET_SOCKETS]) {
    int first = -1;
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (all[i].state != NET_FREE && NET_LISTENER(all[i].parent) == fd &&
            (first < 0 || (int32_t)(all[i].parent - all[first].parent) < 0))
            first = i;
    return first;
}

int cyw_accept(int fd, struct sockaddr *address, socklen_t *bytes) {
    BLUETOOTH_HAS(fd, cyw_bt_accept(fd, address, bytes));
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (net_fds[fd].records || net_fds[fd].http)
        return net_fail(EOPNOTSUPP);
    net_status_t all[CYW_NET_SOCKETS];
    for (net_wait_t w = net_wait_begin(net_fds[fd].rx_timeout_ms);;) {
        if (net_look_at(0, CYW_NET_SOCKETS, all))
            return -1;
        if (all[fd].state != NET_LISTENS)
            return net_fail(EINVAL);
        int i = waiting_for(fd, all);
        if (i >= 0) {
            int r = 0;
            if (net_adopt(i, NET_TCP, &all[i]))
                return -1;
            if (cyw_net_chip_take(i, &r))
                return net_fail(EIO);
            if (r == NET_OK) {
                give_address(address, bytes, all[i].remote_ip, all[i].remote_port);
                return i;
            }
            net_fds[i].open = false;  // it was reset just now
            continue;
        }
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
}

int cyw_connect(int fd, const struct sockaddr *address, socklen_t bytes) {
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (check_address(address, bytes))
        return -1;
    const struct sockaddr_in *a = (const struct sockaddr_in *)address;
    net_status_t s;
    if (net_look(fd, &s))
        return -1;
    if (net_fds[fd].kind == NET_TCP && s.state != NET_OPEN)
        return net_fail(s.state == NET_CONNECTS ? EALREADY : s.state == NET_CONNECTED ? EISCONN : EINVAL);
    int r = 0, e = cyw_net_chip_connect(fd, a->sin_addr.s_addr, ntohs(a->sin_port), &r);
    if (net_outcome(e, r) < 0)
        return -1;
    if (net_fds[fd].kind == NET_UDP)
        return 0;
    if (net_fds[fd].nonblocking)
        return net_fail(EINPROGRESS);
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {
        if (net_look(fd, &s))
            return -1;
        if (s.state == NET_CONNECTED)
            return 0;
        if (s.state == NET_ENDED)
            return s.error ? net_fail(net_errno(s.error)) : 0;
        if (net_wait_more(&w, EINPROGRESS))
            return -1;
    }
}

static int send_stream(int fd, const uint8_t *data, size_t bytes, int flags) {
    size_t sent = 0;
    bool waits = !net_fds[fd].nonblocking && !(flags & MSG_DONTWAIT), more = flags & MSG_MORE;
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {
        net_status_t s;
        if (net_fds[fd].write_ended)
            return net_fail(EPIPE);
        if (net_look(fd, &s))
            return -1;
        if (s.state != NET_CONNECTED || s.error)
            return sent ? (int)sent : net_fail(s.error ? net_errno(s.error) : s.state != NET_ENDED ? ENOTCONN : EPIPE);
        uint32_t n = MIN(bytes - sent, net_room(fd, &s));
        if (n) {
            net_put(fd, data + sent, n);
            sent += n;
            w = net_wait_begin(net_fds[fd].tx_timeout_ms);
        }
        net_want(fd, bytes - sent);
        net_more(fd, more || (sent < bytes && waits));
        if (sent == bytes && more)
            return sent;  // the chip hears of it with the rest
        if (net_tell_news(fd))
            return -1;
        if (sent == bytes)
            return sent;
        if (!waits)
            return sent ? (int)sent : net_fail(EAGAIN);
        if (!n && net_wait_more(&w, EAGAIN)) {
            net_more(fd, more);
            return !net_tell_news(fd) && sent ? (int)sent : -1;
        }
    }
}

static int send_datagram(int fd, const void *data, size_t bytes, int flags, uint32_t ip, uint16_t port) {
    if (bytes > CYW_NET_DATAGRAM)
        return net_fail(EMSGSIZE);
    if (flags & MSG_MORE)
        return net_fail(EOPNOTSUPP);
    uint32_t size = net_datagram_size(bytes);
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (!ip) {
            ip = s.remote_ip;
            port = s.remote_port;
            if (!ip)
                return net_fail(EDESTADDRREQ);
        }
        if (ip == INADDR_BROADCAST && !(net_fds[fd].options & 1 << NET_BROADCAST))
            return net_fail(EACCES);
        if (size <= net_room(fd, &s)) {
            net_datagram_t h = {ip, port, bytes};
            net_put(fd, &h, sizeof h);
            net_put(fd, data, bytes);
            net_fds[fd].tx_in += size - sizeof h - bytes;
            return net_tell(fd) ? -1 : (int)bytes;
        }
        net_want(fd, size);
        if (net_tell_news(fd))
            return -1;
        if (net_fds[fd].nonblocking || flags & MSG_DONTWAIT)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
}

int cyw_sendto(int fd, const void *data, size_t bytes, int flags, const struct sockaddr *to, socklen_t to_bytes) {
    BLUETOOTH_HAS(fd, to ? net_fail(EISCONN) : cyw_bt_send(fd, data, bytes, flags));
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (net_fds[fd].records)
        return net_fail(EOPNOTSUPP);
    HTTP_HAS(fd, to ? net_fail(EISCONN) : net_http_send(fd, data, bytes, flags));
    if (net_fds[fd].kind == NET_TCP)
        return to ? net_fail(EISCONN) : send_stream(fd, data, bytes, flags);
    if (to && check_address(to, to_bytes))
        return -1;
    const struct sockaddr_in *a = (const struct sockaddr_in *)to;
    return send_datagram(fd, data, bytes, flags, a ? a->sin_addr.s_addr : 0, a ? ntohs(a->sin_port) : 0);
}

int cyw_send(int fd, const void *data, size_t bytes, int flags) {
    return cyw_sendto(fd, data, bytes, flags, NULL, 0);
}

// What the application may read. With TLS rx_out can be ahead of rx_in: then the last bytes held may be forged
uint32_t net_readable(int fd, const net_status_t *s) {
    return s->rx_in - net_fds[fd].rx_out + net_tls_held(fd);
}

int net_recv_stream(int fd, const net_status_t *s, void *data, size_t bytes, int flags) {
    uint32_t n = MIN(bytes, net_readable(fd, s)), held = net_tls_read(fd, data, n, flags & MSG_PEEK), rest = n - held;
    net_ring_read(fd, net_fds[fd].rx_out, (uint8_t *)data + held, rest);
    if (flags & MSG_PEEK || !rest)
        return n;
    net_fds[fd].rx_out += rest;
    return net_tell(fd) ? -1 : (int)n;
}

static int recv_datagram(int fd, void *data, size_t bytes, int flags, struct sockaddr *from, socklen_t *from_bytes) {
    net_received_t h;
    net_ring_read(fd, net_fds[fd].rx_out, &h, sizeof h);
    uint32_t n = MIN(bytes, h.bytes);  // the rest of a longer one is lost, as in POSIX
    net_ring_read(fd, net_fds[fd].rx_out + net_received_start(&h), data, n);
    give_address(from, from_bytes, h.ip, h.port);
    if (flags & MSG_PEEK)
        return n;
    net_fds[fd].rx_out += net_received_size(&h);
    return net_tell(fd) ? -1 : (int)n;
}

int cyw_recvfrom(int fd, void *data, size_t bytes, int flags, struct sockaddr *from, socklen_t *from_bytes) {
    BLUETOOTH_HAS(fd, cyw_bt_recv(fd, data, bytes, flags));
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (net_fds[fd].records)
        return net_fail(EOPNOTSUPP);
    bool tcp = net_fds[fd].kind == NET_TCP;
    if (net_fds[fd].read_ended || (tcp && !bytes))
        return 0;
    HTTP_HAS(fd, net_http_recv(fd, data, bytes, flags));
    for (net_wait_t w = net_wait_begin(net_fds[fd].rx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (net_readable(fd, &s))
            return tcp ? net_recv_stream(fd, &s, data, bytes, flags) : recv_datagram(fd, data, bytes, flags, from, from_bytes);
        if (tcp && s.state != NET_CONNECTED && s.state != NET_ENDED)
            return net_fail(ENOTCONN);
        if (tcp && (s.eof || s.error))
            return s.error ? net_fail(net_errno(s.error)) : 0;
        if (net_fds[fd].nonblocking || flags & MSG_DONTWAIT)
            return net_fail(EAGAIN);
        if (net_wait_received(&w, &s))
            return -1;
    }
}

int cyw_recv(int fd, void *data, size_t bytes, int flags) {
    return cyw_recvfrom(fd, data, bytes, flags, NULL, NULL);
}

int cyw_shutdown(int fd, int how) {
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (how < SHUT_RD || how > SHUT_RDWR)
        return net_fail(EINVAL);
    if (net_fds[fd].records)
        return net_fail(EOPNOTSUPP);
    if (net_fds[fd].kind != NET_TCP)
        return net_fail(ENOTCONN);
    if (how != SHUT_WR)
        net_fds[fd].read_ended = true;
    if (how == SHUT_RD || net_fds[fd].write_ended)
        return 0;
    HTTP_HAS(fd, net_http_end(fd));
    net_more(fd, false);
    if (net_tell_news(fd))
        return -1;
    int r = 0, e = cyw_net_chip_end(fd, &r);
    if (!e && r == NET_E_STATE)
        return net_fail(ENOTCONN);
    net_fds[fd].write_ended = !e;
    return net_outcome(e, r);
}

int cyw_closesocket(int fd) {
    BLUETOOTH_HAS(fd, cyw_bt_close(fd));
    if (!net_valid(fd))
        return net_fail(EBADF);
    HTTP_HAS(fd, net_http_close(fd));
    MQTT_HAS(fd, net_mqtt_close(fd));
    net_more(fd, false);
    bool lost = net_tell_news(fd);
    net_fds[fd].open = false;
    int r = 0, e = cyw_net_chip_close(fd, &r);
    if (lost)
        return net_fail(EIO);
    return net_outcome(e, r);
}

// ---- Room to send -------------------------------------------------------------------------------

static uint32_t writable(int fd, const net_status_t *s) {
    HTTP_HAS(fd, net_http_room(fd, s));
    return net_room(fd, s);
}

// Room for `bytes` at once comes later: the chip gives more only to those who ask, and only when it knows what is written
static int ask_room(int fd, const net_status_t *s, uint32_t bytes) {
    if (s->state != NET_CONNECTED || writable(fd, s) >= bytes)
        return 0;
    HTTP_HAS(fd, net_http_want(fd, s, bytes));
    net_want(fd, bytes);
    return net_tell_news(fd);
}

static bool can_ask(int fd) {
    return net_valid(fd) && net_fds[fd].kind == NET_TCP && !net_fds[fd].records;
}

int cyw_room(int fd, size_t bytes) {
    net_status_t s;
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (!can_ask(fd))
        return net_fail(EOPNOTSUPP);
    if (net_look(fd, &s))
        return -1;
    if (net_fds[fd].write_ended || s.state == NET_ENDED || s.error)
        return net_fail(s.error ? net_errno(s.error) : EPIPE);
    if (s.state != NET_CONNECTED)
        return net_fail(ENOTCONN);
    return ask_room(fd, &s, bytes) ? -1 : (int)writable(fd, &s);
}

// ---- Options and addresses ----------------------------------------------------------------------

// NET_REUSE and so on, or -1
static int option_of(int level, int option) {
    return level == IPPROTO_TCP && option == TCP_NODELAY     ? NET_NODELAY
           : level == SOL_SOCKET && option == SO_REUSEADDR ? NET_REUSE
           : level == SOL_SOCKET && option == SO_KEEPALIVE ? NET_KEEPALIVE
           : level == SOL_SOCKET && option == SO_BROADCAST ? NET_BROADCAST
                                                           : -1;
}

int cyw_setsockopt(int fd, int level, int option, const void *value, socklen_t bytes) {
    BLUETOOTH_HAS(fd, cyw_bt_setsockopt(fd, level, option, value, bytes));
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (level == SOL_SOCKET && (option == SO_RCVTIMEO || option == SO_SNDTIMEO)) {
        const struct timeval *t = value;
        if (bytes < sizeof *t)
            return net_fail(EINVAL);
        uint32_t ms = t->tv_sec * 1000 + (t->tv_usec + 999) / 1000;
        *(option == SO_RCVTIMEO ? &net_fds[fd].rx_timeout_ms : &net_fds[fd].tx_timeout_ms) = ms;
        return 0;
    }
    if (level == SOL_SOCKET && option == SO_SNDLOWAT) {
        int low = bytes < sizeof low ? 0 : *(const int *)value;
        if (low < 1 || low > CYW_NET_TX_BYTES / 2)
            return net_fail(EINVAL);
        net_fds[fd].room_low = low;
        return 0;
    }
    if (level == SOL_TLS && option == TLS_HOSTNAME)
        return net_tls_name(fd, value, bytes);
    int what = option_of(level, option);
    if (what < 0)
        return net_fail(ENOPROTOOPT);
    if (bytes < sizeof(int))
        return net_fail(EINVAL);
    bool on = *(const int *)value;
    int r = 0, e = cyw_net_chip_option(fd, what, on, &r);
    if (net_outcome(e, r) < 0)
        return -1;
    net_fds[fd].options = (net_fds[fd].options & ~(1 << what)) | on << what;
    return 0;
}

int cyw_getsockopt(int fd, int level, int option, void *value, socklen_t *bytes) {
    net_status_t s;
    if (!net_valid(fd))
        return net_fail(EBADF);
    int what = option_of(level, option);
    if (what < 0 && (level != SOL_SOCKET || (option != SO_ERROR && option != SO_SNDLOWAT)))
        return net_fail(ENOPROTOOPT);
    if (*bytes < sizeof(int))
        return net_fail(EINVAL);
    *bytes = sizeof(int);
    if (what >= 0) {
        *(int *)value = net_fds[fd].options >> what & 1;
        return 0;
    }
    if (option == SO_SNDLOWAT) {
        *(int *)value = net_room_low(fd);
        return 0;
    }
    if (net_look(fd, &s))
        return -1;
    *(int *)value = s.error && !net_fds[fd].error_taken ? net_errno(s.error) : 0;
    net_fds[fd].error_taken = s.error;  // it is told once, as in POSIX
    return 0;
}

int cyw_getsockname(int fd, struct sockaddr *address, socklen_t *bytes) {
    BLUETOOTH_HAS(fd, cyw_bt_getsockname(fd, address, bytes));
    net_status_t s;
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (net_look(fd, &s))
        return -1;
    give_address(address, bytes, s.local_ip, s.local_port);
    return 0;
}

int cyw_getpeername(int fd, struct sockaddr *address, socklen_t *bytes) {
    BLUETOOTH_HAS(fd, cyw_bt_getpeername(fd, address, bytes));
    net_status_t s;
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (net_look(fd, &s))
        return -1;
    if (!s.remote_port)
        return net_fail(ENOTCONN);
    give_address(address, bytes, s.remote_ip, s.remote_port);
    return 0;
}

int cyw_nonblock(int fd, bool on) {
    BLUETOOTH_HAS(fd, cyw_bt_nonblock(fd, on));
    if (!net_valid(fd))
        return net_fail(EBADF);
    net_fds[fd].nonblocking = on;
    return 0;
}

static short events_of(int fd, const net_status_t all[CYW_NET_SOCKETS]) {
    const net_status_t *s = &all[fd];
    HTTP_HAS(fd, net_http_events(fd, s));
    MQTT_HAS(fd, net_mqtt_events(fd, s));
    bool data = net_readable(fd, s);
    uint32_t room = net_room(fd, s);
    if (net_fds[fd].kind == NET_UDP)
        return (data ? POLLIN : 0) | (room >= NET_ROOM_FOR_ANY ? POLLOUT : 0);
    switch (s->state) {
    case NET_LISTENS:
        if (net_fds[fd].records == NET_ESPHOME)
            return (data ? POLLIN : 0) | (room >= CYW_NET_TX_BYTES / 2 ? POLLOUT : 0);
        return (net_fds[fd].records == NET_HOMEKIT ? s->head : waiting_for(fd, all) >= 0) ? POLLIN : 0;
    case NET_CONNECTED:
        return (data || s->eof || net_fds[fd].read_ended ? POLLIN : 0) |
               (room >= net_room_low(fd) && !net_fds[fd].write_ended ? POLLOUT : 0);
    case NET_ENDED: return POLLIN | POLLOUT | POLLHUP | (s->error ? POLLERR : 0);
    default: return 0;
    }
}

static short look_at(int fd, const net_status_t all[CYW_NET_SOCKETS]) {
    BLUETOOTH_HAS(fd, cyw_bt_ready(fd));
    return net_valid(fd) ? events_of(fd, all) : POLLNVAL;
}

int cyw_poll(struct pollfd *fds, uint32_t count, int timeout_ms) {
    net_status_t all[CYW_NET_SOCKETS];
    if (!started)
        return net_fail(ENETDOWN);
    if (!timeout_ms && net_call_next())
        return -1;
    for (net_wait_t w = net_wait_begin(MAX(timeout_ms, 0));;) {
        int ready = 0;
        if (net_look_at(0, CYW_NET_SOCKETS, all))
            return -1;
        for (uint32_t i = 0; i < count; i++) {
            fds[i].revents = 0;
            if (fds[i].fd < 0)
                continue;
            fds[i].revents = look_at(fds[i].fd, all) & (fds[i].events | POLLERR | POLLHUP | POLLNVAL);
            ready += fds[i].revents != 0;
            if (fds[i].events & POLLOUT && !fds[i].revents && can_ask(fds[i].fd) &&
                ask_room(fds[i].fd, &all[fds[i].fd], net_room_low(fds[i].fd)))
                return -1;
        }
        if (ready || !timeout_ms)
            return ready;
        if (net_wait_more(&w, ETIMEDOUT))
            return errno == ETIMEDOUT ? 0 : -1;
    }
}

#ifndef CYW_NET_SIGNALS
int net_pause(uint64_t until_us, uint32_t ask_us) {
    sleep_us(ask_us);
    return 0;
}

int cyw_net_on_ready(void (*f)(void *context), void *context) {
    return net_fail(EOPNOTSUPP);
}
#endif

// ---- Names --------------------------------------------------------------------------------------

int cyw_resolve(const char *text, uint32_t *to) {
    enum { LIMIT_MS = 15000 };  // longer than all tries of lwIP
    char padded[CYW_NET_NAME] = {0};
    net_name_t n;
    if (inet_pton(AF_INET, text, to) == 1)
        return 0;
    if (!started)
        return net_fail(ENETDOWN);
    if (strlen(text) >= sizeof padded)
        return net_fail(ENAMETOOLONG);
    strcpy(padded, text);
    int r = 0, e = cyw_net_chip_resolve(padded, &r);
    if (net_outcome(e, r) < 0)
        return -1;
    for (net_wait_t w = net_wait_begin(LIMIT_MS);;) {
        if (cyw_net_chip_read_name(&n))
            return net_fail(EIO);
        if (n.state == NAME_UNKNOWN)
            return net_fail(ENOENT);
        if (n.state == NAME_NO_ANSWER)
            return net_fail(ETIMEDOUT);
        if (n.state == NAME_FOUND) {
            *to = n.ip;
            return 0;
        }
        if (net_tls_serve() || net_others() || net_wait_more(&w, ETIMEDOUT))
            return -1;
    }
}

#ifdef CYW_NET_TIGHT
int cyw_net_time_server(const char *server, bool first_of_network) {
    char padded[CYW_NET_NAME] = {0};
    uint32_t ip = 0;
    if (!started)
        return net_fail(ENETDOWN);
    if (server && inet_pton(AF_INET, server, &ip) != 1) {
        if (strlen(server) >= sizeof padded)
            return net_fail(ENAMETOOLONG);
        strcpy(padded, server);
    }
    int r = 0, e = cyw_net_chip_time_server(padded, ip, first_of_network, &r);
    return net_outcome(e, r);
}

int cyw_net_time(struct timespec *now, uint32_t *wrong_ms) {
    net_clock_t c;
    if (!started)
        return net_fail(ENETDOWN);
    int r = 0, e = cyw_net_chip_time_read(&c, &r);
    if (net_outcome(e, r) < 0)
        return -1;
    *now = (struct timespec){c.seconds, c.nanoseconds};
    if (wrong_ms)
        *wrong_ms = c.wrong_ms;
    return 0;
}

int cyw_ping(uint32_t address, uint32_t timeout_ms, uint32_t *us) {
    enum { MORE_MS = 1000 };  // the chip has the limit. This one is for a chip that says nothing
    net_echo_t p;
    if (!started)
        return net_fail(ENETDOWN);
    int r = 0, e = cyw_net_chip_echo_ask(address, timeout_ms, &r);
    if (net_outcome(e, r) < 0)
        return -1;
    for (net_wait_t w = net_wait_begin(timeout_ms + MORE_MS);;) {
        if (cyw_net_chip_read_echo(&p))
            return net_fail(EIO);
        if (p.state == NET_ECHO_NO_ANSWER)
            return net_fail(ETIMEDOUT);
        if (p.state == NET_ECHO_NO_HOST)
            return net_fail(EHOSTUNREACH);
        if (p.state == NET_ECHO_ANSWERED) {
            *us = p.us;
            return 0;
        }
        if (net_tls_serve() || net_others() || net_wait_more(&w, EIO))
            return -1;
    }
}
#endif

int inet_pton(int family, const char *text, void *address) {
    uint8_t *to = address;
    if (family != AF_INET)
        return net_fail(EAFNOSUPPORT);
    for (int i = 0; i < 4; i++) {
        uint32_t v = 0, digits = 0;
        for (; *text >= '0' && *text <= '9' && digits < 4; digits++)
            v = v * 10 + *text++ - '0';
        if (!digits || digits > 3 || v > 255 || *text++ != (i < 3 ? '.' : 0))
            return 0;
        to[i] = v;
    }
    return 1;
}

const char *inet_ntop(int family, const void *address, char *text, socklen_t bytes) {
    const uint8_t *a = address;
    if (family != AF_INET || bytes < INET_ADDRSTRLEN) {
        errno = family != AF_INET ? EAFNOSUPPORT : ENOSPC;
        return NULL;
    }
    char *p = text;
    for (int i = 0; i < 4; i++) {
        if (a[i] >= 100)
            *p++ = '0' + a[i] / 100;
        if (a[i] >= 10)
            *p++ = '0' + a[i] / 10 % 10;
        *p++ = '0' + a[i] % 10;
        *p++ = i < 3 ? '.' : 0;
    }
    return text;
}
