// SPDX-License-Identifier: MIT
// The Pico side of the sockets: moves bytes to and from the rings in the chip, and waits.
#include <ctype.h>
#include <string.h>
#include "pico/cyw43_arch.h"
#include "pico/rand.h"
#include "pico/stdlib.h"
#include "cyw/program.h"
#include "cyw/regs.h"
#include "socket.h"
#if CYW_NET_AP
#include "ap/net_ap.h"
#endif
#if CYW_NET_BLUETOOTH  // descriptors from CYW_BT_FD on are not ours
#include "../bluetooth/cyw_bt.h"
#define BLUETOOTH_HAS(fd, call)  \
    if ((fd) >= CYW_BT_FD)       \
        return call
#else
#define BLUETOOTH_HAS(fd, call)
#endif

enum { POLL_US = 20, CHECK_US = 10000, LEAVE_MS = 1000, KEY_MS = 20000 };
enum { NO_KEYS_STATUS = 4, NO_KEYS_REASON = 15 };  // of CYW43_EV_PSK_SUP: the access point sent no keys in time

net_fd_t net_fds[CYW_NET_SOCKETS];

static net_address_t fixed;
static uint8_t mac[6];
static bool started;

int net_fail(int e) {
    errno = e;
    return -1;
}

int net_errno(int net_error) {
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

// The Wi-Fi driver tells about the link in its interrupt; the chip hears of it in the next call of ours
static volatile uint32_t link_changes;
static uint32_t link_seen;
// CYW43_LINK_JOIN of the driver also means that it still tries, and it does not tell when it is back in an open network
static volatile bool associated, keyed;
static bool open_network;
static volatile bool renews;  // the link ends and begins anew, see on_link_event()

bool net_joined(void) {
    return associated && (keyed || open_network);
}

static void unlinked(void) {
    associated = keyed = renews = false;
    link_changes++;
}

// on_link_event() knows better
void cyw43_cb_tcpip_set_link_up(cyw43_t *self, int itf) {}
void cyw43_cb_tcpip_set_link_down(cyw43_t *self, int itf) {}

static void on_link_event(const cyw43_async_event_t *event) {
    bool was = net_joined();
    // 6 = done. Other events can come when the access point renews its keys; if that fails, it ends the link
    if (event->event_type == CYW43_EV_PSK_SUP && event->status == 6)
        keyed = true;
    if (event->event_type == CYW43_EV_LINK && event->interface == CYW43_ITF_STA && !event->status) {
        associated = event->flags & 1;
        keyed &= associated;
    }
    if (net_joined() != was)
        link_changes++;
    // After a loss the firmware asks the access point to take it back. Some do and then send no keys, like that of a
    // Pico W, and the driver would ask the same again for ever. Leaving first makes it a new connection. The firmware
    // only takes the request after the end of the old one
    if (event->event_type == CYW43_EV_PSK_SUP && event->status == NO_KEYS_STATUS && event->reason == NO_KEYS_REASON) {
        cyw43_state.pend_rejoin = false;
        cyw43_state.pend_disassoc = true;  // the driver has just asked for its poll function, which does this
        renews = true;
    } else if (renews && !associated) {
        renews = false;
        cyw43_state.pend_rejoin = true;
        cyw43_schedule_internal_poll_dispatch(cyw43_poll);
    }
}

// Frames that are no IP. The firmware and the driver handle what matters of them
void cyw43_cb_process_ethernet(void *self, int itf, size_t bytes, const uint8_t *frame) {}

int cyw43_tcpip_link_status(cyw43_t *self, int itf) {
    return cyw43_wifi_link_status(self, itf);
}

// The driver calls both a wrong password: a key exchange that failed, and an access point that did not
// answer. The second is common after a reset of the board, when the access point still has the old
// session, and goes away with another try. net.cmake puts this function before the driver's.
static volatile bool key_failed, key_refused;
void __real_cyw43_cb_process_async_event(void *self, const cyw43_async_event_t *event);
void espnow_on_event(const cyw43_async_event_t *event);

void (*net_wifi_watch)(const cyw43_async_event_t *event);

void __wrap_cyw43_cb_process_async_event(void *self, const cyw43_async_event_t *event) {
    if (net_wifi_watch)
        net_wifi_watch(event);
#ifdef CYW_NET_ESPNOW
    espnow_on_event(event);  // in ../espnow/espnow.c
#endif
    if (event->interface == CYW43_ITF_AP)
        return;  // the driver would take a device that leaves our access point for the end of our own connection
#if CYW_NET_AP
    if (event->event_type == CYW43_EV_LINK && event->flags & 1)
        net_ap_on_link();
#endif
    __real_cyw43_cb_process_async_event(self, event);
    on_link_event(event);
    if (event->event_type != CYW43_EV_PSK_SUP)
        return;
    key_failed = event->status != 6;  // 6 = done. Some access points say nothing to a wrong password
    if (cyw43_wifi_link_status(&cyw43_state, CYW43_ITF_STA) == CYW43_LINK_BADAUTH)
        key_refused = true;
}

static int follow_link(void) {
    uint32_t now = link_changes;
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
    if (cyw43_arch_init())
        return CYW_E_NO_CHIP;
    cyw43_arch_enable_sta_mode();
    cyw43_wifi_pm(&cyw43_state, CYW43_PERFORMANCE_PM);
    int e = cyw_run(&cyw_net_chip);
    if (e)
        return e;
#if CYW_NET_MDNS
    static uint8_t groups[2][6] = {{1, 0, 0x5e, 0, 0, 1}, {1, 0, 0x5e, 0, 0, 251}};  // the firmware drops others
    for (int i = 0; i < 2; i++)
        if (cyw43_wifi_update_multicast_filter(&cyw43_state, groups[i], true))
            return CYW_E_NO_CHIP;
#endif
    net_setup_t setup;
    cyw43_wifi_get_mac(&cyw43_state, CYW43_ITF_STA, mac);
    memcpy(setup.mac, mac, sizeof mac);
    for (int i = 0; i < 4; i++)
        ((uint64_t *)setup.seed)[i] = get_rand_64();
    e = cyw_net_chip_begin(&setup);
    started = !e;
    return e;
}

// The firmware is not done at once, up to 36 ms were seen. Until then it drops a request to join, without any event
static int disconnect(void) {
    bool there = associated;
#if CYW_NET_MDNS
    for (int i = 0; there && i < 2; i++) {  // multicast frames are not acknowledged, one can get lost
        cyw_net_chip_mdns_goodbye();
        sleep_ms(50);
    }
#endif
    renews = cyw43_state.pend_rejoin = false;
    if (cyw43_wifi_leave(&cyw43_state, CYW43_ITF_STA))
        return net_fail(EIO);
    for (absolute_time_t late = make_timeout_time_ms(LEAVE_MS); there && associated;) {
        if (time_reached(late))
            return net_fail(EIO);
        sleep_ms(1);
    }
    unlinked();
    return follow_link();
}

static int make_key(const char *name, size_t name_bytes, const char *password, size_t bytes, char key[65]) {
    net_key_t k = {name_bytes, bytes};
    memcpy(k.name, name, name_bytes);
    memcpy(k.text, password, bytes);
    if (cyw_net_chip_write_wpa(&k) || cyw_net_chip_key_make())
        return net_fail(EIO);
    for (absolute_time_t late = make_timeout_time_ms(KEY_MS);;) {
        if (cyw_net_chip_read_wpa(&k) || (!k.text_bytes && time_reached(late)))
            return net_fail(EIO);
        if (k.text_bytes)
            break;
        sleep_ms(5);
    }
    if (cyw_net_chip_key_wipe())
        return net_fail(EIO);
    memcpy(key, k.text, sizeof k.text);
    key[sizeof k.text] = 0;
    return 0;
}

int net_key(const char *name, const char *password, char key[65]) {
    size_t name_bytes = strlen(name), bytes = password ? strlen(password) : 0, digits = 0;
    while (digits < bytes && isxdigit((unsigned char)password[digits]))
        digits++;
    if (!name_bytes || name_bytes > 32 || (bytes && bytes < 8) || bytes > 64 || (bytes == 64 && digits < 64))
        return net_fail(EINVAL);
    if (bytes && bytes < 64)
        return make_key(name, name_bytes, password, bytes, key);
    memcpy(key, bytes ? password : "", bytes + 1);  // the key itself
    return 0;
}

int cyw_net_join(const char *ssid, const char *password, uint32_t timeout_ms) {
    if (!started)
        return net_fail(ENETDOWN);
    absolute_time_t end = make_timeout_time_ms(timeout_ms);
    char key[65];
    if (net_key(ssid, password, key))
        return -1;
    if (disconnect())  // otherwise an old address looks like a success, and a wrong password stays in use
        return -1;
    key_failed = false;
    open_network = !*key;
    bool unseen = false;  // the last search found no such network, and there was no link since
    for (bool ask = true;;) {
        if (ask) {
            key_refused = false;
            unlinked();
            if (cyw43_arch_wifi_connect_async(ssid, open_network ? NULL : key,
                                              open_network ? CYW43_AUTH_OPEN : CYW43_AUTH_WPA2_MIXED_PSK))
                return net_fail(EIO);
        }
        int s = cyw43_wifi_link_status(&cyw43_state, CYW43_ITF_STA);
        if (s == CYW43_LINK_BADAUTH && key_refused)
            return net_fail(EACCES);
        ask = s == CYW43_LINK_BADAUTH || s == CYW43_LINK_FAIL;
        if (s == CYW43_LINK_NONET)
            unseen = true;
        else if (ask || associated)
            unseen = false;
        cyw_net_info_t info;
        if (cyw_net_info(&info))
            return -1;
        if (info.up)
            return 0;
        if (time_reached(end))
            return net_fail(key_failed ? EACCES : unseen ? ENOENT : ETIMEDOUT);
        ask |= s == CYW43_LINK_NONET;  // one scan can miss it
        sleep_ms(10);
    }
}

void cyw_net_leave(void) {
    if (started)
        disconnect();
}

int cyw_net_info(cyw_net_info_t *info) {
    net_address_t a;
    if (!started)
        return net_fail(ENETDOWN);
    if (follow_link())
        return -1;
    if (cyw_net_chip_read_address(&a))
        return net_fail(EIO);
    *info = (cyw_net_info_t){a.ip, a.mask, a.gateway, a.dns, .up = a.ip && net_joined()};
    memcpy(info->mac, mac, sizeof mac);
    return 0;
}

int cyw_net_static(uint32_t ip, uint32_t mask, uint32_t gateway, uint32_t dns) {
    fixed = (net_address_t){ip, mask, gateway, dns};
    link_changes++;  // also takes effect when joined already
    return started ? follow_link() : 0;
}

// ---- Waiting ------------------------------------------------------------------------------------

net_wait_t net_wait_begin(uint32_t ms) {
    uint64_t now = time_us_64();
    return (net_wait_t){now, now, ms * 1000ull};
}

// Before the next look at the chip. -1 = no use in waiting any longer, see errno
int net_wait_more(net_wait_t *w, int late) {
    uint64_t now = time_us_64();
    if (w->limit_us && now - w->start >= w->limit_us)
        return net_fail(late);
    if (now - w->checked >= CHECK_US) {
        w->checked = now;
        if (follow_link())
            return -1;
        if (cyw_box(&cyw_net_chip).state != CYW_ALIVE)
            return net_fail(EIO);  // cyw_print_log() tells why
    }
    sleep_us(POLL_US);
    return 0;
}

// All calls for a socket come through here. Without follow_link() a program that never waits, for example one that only
// tries connect() again and again, would not get back into the network after a loss
int net_look_at(int first, int count, net_status_t *s) {
    if (follow_link() || net_tls_serve() || (count < CYW_NET_SOCKETS && net_others()))
        return -1;
    if (cyw_net_chip_read_status(first, count, s))
        return net_fail(EIO);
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
    net_control_t c = {.spare = net_fds[fd].spare, .rx_out = net_fds[fd].rx_out, .tx_in = net_fds[fd].tx_in};
#ifdef CYW_NET_MQTT
    c.whole = net_fds[fd].whole;
#endif
    if (cyw_net_chip_write_control(fd, 1, &c))
        return net_fail(EIO);
    cyw_w32(SDIO_MAILBOX, SDIO_MAILBOX_INT_ACK_M);  // wakes the program
    return 0;
}

// ---- Rings --------------------------------------------------------------------------------------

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

// A connection that waits for accept() on this socket, or -1
static int waiting_for(int fd, const net_status_t all[CYW_NET_SOCKETS]) {
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        if (all[i].state != NET_FREE && all[i].parent == (uint32_t)fd + 1)
            return i;
    return -1;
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
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {
        net_status_t s;
        if (net_fds[fd].write_ended)
            return net_fail(EPIPE);
        if (net_look(fd, &s))
            return -1;
        if (s.state != NET_CONNECTED || s.error)
            return sent ? (int)sent : net_fail(s.error ? net_errno(s.error) : s.state != NET_ENDED ? ENOTCONN : EPIPE);
        uint32_t n = MIN(bytes - sent, CYW_NET_TX_BYTES - (net_fds[fd].tx_in - s.tx_out));
        if (n) {
            net_ring_write(fd, net_fds[fd].tx_in, data + sent, n);
            net_fds[fd].tx_in += n;
            if (net_tell(fd))
                return -1;
            sent += n;
            w = net_wait_begin(net_fds[fd].tx_timeout_ms);
        }
        if (sent == bytes)
            return sent;
        if (net_fds[fd].nonblocking || flags & MSG_DONTWAIT)
            return sent ? (int)sent : net_fail(EAGAIN);
        if (!n && net_wait_more(&w, EAGAIN))
            return sent ? (int)sent : -1;
    }
}

static int send_datagram(int fd, const void *data, size_t bytes, int flags, uint32_t ip, uint16_t port) {
    if (bytes > CYW_NET_DATAGRAM)
        return net_fail(EMSGSIZE);
    uint32_t size = sizeof(net_datagram_t) + ((bytes + 3) & ~3u);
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
        if (size <= CYW_NET_TX_BYTES - (net_fds[fd].tx_in - s.tx_out)) {
            net_datagram_t h = {ip, port, bytes};
            net_ring_write(fd, net_fds[fd].tx_in, &h, sizeof h);
            net_ring_write(fd, net_fds[fd].tx_in + sizeof h, data, bytes);
            net_fds[fd].tx_in += size;
            return net_tell(fd) ? -1 : (int)bytes;
        }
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
    net_datagram_t h;
    net_ring_read(fd, net_fds[fd].rx_out, &h, sizeof h);
    uint32_t n = MIN(bytes, h.bytes);  // the rest of a longer one is lost, as in POSIX
    net_ring_read(fd, net_fds[fd].rx_out + sizeof h, data, n);
    give_address(from, from_bytes, h.ip, h.port);
    if (flags & MSG_PEEK)
        return n;
    net_fds[fd].rx_out += sizeof h + ((h.bytes + 3) & ~3u);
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
        if (net_wait_more(&w, EAGAIN))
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
    net_fds[fd].open = false;
    int r = 0, e = cyw_net_chip_close(fd, &r);
    return net_outcome(e, r);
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
    if (what < 0 && (level != SOL_SOCKET || option != SO_ERROR))
        return net_fail(ENOPROTOOPT);
    if (*bytes < sizeof(int))
        return net_fail(EINVAL);
    *bytes = sizeof(int);
    if (what >= 0) {
        *(int *)value = net_fds[fd].options >> what & 1;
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
    uint32_t room = CYW_NET_TX_BYTES - (net_fds[fd].tx_in - s->tx_out);
    if (net_fds[fd].kind == NET_UDP)
        return (data ? POLLIN : 0) | (room >= sizeof(net_datagram_t) + CYW_NET_DATAGRAM ? POLLOUT : 0);
    switch (s->state) {
    case NET_LISTENS:
        if (net_fds[fd].records == NET_ESPHOME)
            return (data ? POLLIN : 0) | (room >= CYW_NET_TX_BYTES / 2 ? POLLOUT : 0);
        return (net_fds[fd].records == NET_HOMEKIT ? s->head : waiting_for(fd, all) >= 0) ? POLLIN : 0;
    case NET_CONNECTED:
        return (data || s->eof || net_fds[fd].read_ended ? POLLIN : 0) |
               (room && !net_fds[fd].write_ended ? POLLOUT : 0);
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
        }
        if (ready || !timeout_ms)
            return ready;
        if (net_wait_more(&w, ETIMEDOUT))
            return errno == ETIMEDOUT ? 0 : -1;
    }
}

// ---- Names --------------------------------------------------------------------------------------

int cyw_resolve(const char *text, uint32_t *to) {
    enum { LIMIT_MS = 15000 };  // longer than all tries of lwIP
    char padded[CYW_NET_NAME] = {0};
    net_name_t n;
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
