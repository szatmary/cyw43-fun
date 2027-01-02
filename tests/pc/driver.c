// SPDX-License-Identifier: MIT
// What is below http.c and mqtt.c, on the sockets of a PC: the chip with its rings, and the part of socket.c that they use.
// In one thread, so each look at the chip also runs a round of it.
// The environment variable SLOW=n limits every read and write of TCP to 1 to n bytes.
// Like the chip with CYW_NET_TIGHT it gives little room for data to send, and more only if net_want() has asked.
#include "pico/stdlib.h"
#include <string.h>
#include "socket.h"
#include "driver.h"
#include "os.h"
#include "../../firmware/sockets/ping.h"

enum { EVICT_MS = 400, GRANT = 512 };

// ---- The chip -----------------------------------------------------------------------------------

static struct {
    int os;
    bool owned, end_wanted, end_sent;
    uint32_t spare_since;
    uint32_t tx_wanted, tx_granted;  // up to there in the ring
    net_ping_t ping;
} chips[CYW_NET_SOCKETS];
static net_status_t status[CYW_NET_SOCKETS];
static net_control_t pico[CYW_NET_SOCKETS];
static net_ring_t rings[CYW_NET_SOCKETS];
static uint32_t wanted[CYW_NET_SOCKETS];  // by net_want(), the chip knows it after net_tell()
static bool moved;
uint16_t driver_port;

static uint32_t limit(uint32_t n) {
    static int slow = -1;
    if (slow < 0)
        slow = getenv("SLOW") ? atoi(getenv("SLOW")) : 0;
    uint32_t most = slow ? 1 + rand() % slow : n;
    return MIN(n, most);
}

static void over(int i, int error, bool reset) {
    if (chips[i].os >= 0)
        os_close(chips[i].os, reset);
    chips[i].os = -1;
    status[i].error = error;
    status[i].eof = true;
    status[i].state = chips[i].owned ? NET_ENDED : NET_FREE;
}

static uint32_t spare_ms(int i) {
    bool spare = pico[i].spare && status[i].rx_in == pico[i].rx_out && !os_unacked(chips[i].os);
    return status[i].state == NET_CONNECTED && spare ? os_ms() - chips[i].spare_since : 0;
}

static int find_free(void) {
    int oldest = -1;
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        if (status[i].state == NET_FREE)
            return i;
        if (spare_ms(i) > EVICT_MS && (oldest < 0 || spare_ms(i) > spare_ms(oldest)))
            oldest = i;
    }
    if (oldest >= 0) {  // the real one does so only if somebody waits
        chips[oldest].owned = false;
        over(oldest, NET_OK, true);
    }
    return oldest;
}

static int take_free(int state) {
    int i = find_free();
    if (i < 0)
        return i;
    if (!pico[i].rx_out)
        pico[i].rx_out = pico[i].tx_in = -(uint32_t)(rand() % CYW_NET_RX_BYTES);  // the counts overflow early
    uint32_t rx = pico[i].rx_out;
    status[i] = (net_status_t){.state = state, .rx_start = rx, .rx_in = rx, .tx_out = pico[i].tx_in};
    memset(&chips[i], 0, sizeof chips[i]);
    chips[i].os = -1;
    chips[i].tx_granted = chips[i].tx_wanted = wanted[i] = pico[i].tx_in;
    return i;
}

static bool swallows(int i) {  // net_swallows() in firmware/sockets/ping.h
    return status[i].state == NET_CLOSING && chips[i].ping.every_ms;
}

static void swallow(int i) {
    uint8_t lost[1000];
    int n = os_recv(chips[i].os, lost, sizeof lost);
    if (n == OS_BROKEN)
        over(i, NET_E_RESET, true);
}

static void receive(int i) {
    net_status_t *s = &status[i];
    uint32_t at = s->rx_in % CYW_NET_RX_BYTES, room = CYW_NET_RX_BYTES - (s->rx_in - pico[i].rx_out);
    if (!room || s->eof)
        return;
    int n = os_recv(chips[i].os, rings[i].rx + at, limit(MIN(room, CYW_NET_RX_BYTES - at)));
    if (n == OS_BROKEN)
        over(i, NET_E_RESET, true);
    else if (n >= 0) {
        s->eof = !n;
        s->rx_in += n;
        chips[i].ping.heard = true;
        moved = true;
    }
}

static void transmit(int i) {
    net_status_t *s = &status[i];
    for (uint32_t ready; (ready = pico[i].tx_in - s->tx_out);) {
        uint32_t at = s->tx_out % CYW_NET_TX_BYTES;
        int n = os_send(chips[i].os, rings[i].tx + at, limit(MIN(ready, CYW_NET_TX_BYTES - at)));
        if (n <= 0)
            return;  // receive() sees a broken connection
        s->tx_out += n;
        chips[i].ping.sent = true;
        moved = true;
    }
    if (chips[i].end_wanted && !chips[i].end_sent)
        os_end(chips[i].os);
    chips[i].end_sent = chips[i].end_wanted;
    if (s->state == NET_CLOSING && !os_unacked(chips[i].os))
        over(i, NET_OK, !swallows(i) && s->rx_in != pico[i].rx_out);
}

static void grant(int i) {
    uint32_t end = chips[i].tx_granted, most = status[i].tx_out + CYW_NET_TX_BYTES;
    if (end != pico[i].tx_in && (int32_t)(chips[i].tx_wanted - end) <= 0)
        return;
    chips[i].tx_granted = (int32_t)(end + GRANT - most) > 0 ? most : end + GRANT;
}

#ifdef CYW_NET_MQTT
static void step_ping(int i) {  // as in firmware/lwip/net.c
    net_ping_t *p = &chips[i].ping;
    if (!os_unacked(chips[i].os))
        ping_acknowledged(p, p->left);
    if (!ping_round(p, status[i].rx_in - pico[i].rx_out > CYW_NET_RX_BYTES / 2, os_ms()))
        over(i, NET_E_TIMEOUT, true);
    else if (ping_due(p) && pico[i].whole == status[i].tx_out && os_send(chips[i].os, &p->bytes, 2) == 2)
        ping_sent(p, 0);
}
#else
static void step_ping(int i) {}
#endif

static void round_of(int i) {
    if (!pico[i].spare)
        chips[i].spare_since = os_ms();
    if (status[i].state == NET_CONNECTS) {
        int e = os_connected(chips[i].os);
        if (!e)
            status[i].state = NET_CONNECTED;
        else if (e != OS_LATER)
            over(i, e == OS_REFUSED ? NET_E_REFUSED : NET_E_RESET, true);
    }
    if (status[i].state == NET_CONNECTED) {
        receive(i);
        grant(i);
    }
    if (status[i].state == NET_CONNECTED || status[i].state == NET_CLOSING)
        transmit(i);
    if (status[i].state == NET_CONNECTED)
        step_ping(i);
    if (swallows(i))
        swallow(i);
    if (status[i].state != NET_LISTENS)
        return;
    int child = find_free(), os = child < 0 ? OS_LATER : os_accept(chips[i].os);
    if (os < 0)
        return;
    take_free(NET_CONNECTED);
    chips[child].os = os;
    status[child].parent = i + 1;
}

int cyw_net_chip_take(uint32_t i, int *r) {
    status[i].parent = 0;
    chips[i].owned = true;
    return 0;
}

int cyw_net_chip_connect(uint32_t i, uint32_t ip, uint32_t port, int *r) {
    chips[i].os = os_connect(ip, port);
    status[i].state = NET_CONNECTS;
    return 0;
}

int cyw_net_chip_option(uint32_t i, uint32_t what, bool on, int *r) {
    return 0;
}

int cyw_net_chip_end(uint32_t i, int *r) {
    chips[i].end_wanted = true;
    return 0;
}

int cyw_net_chip_reset(uint32_t i, int *r) {
    over(i, NET_E_RESET, true);
    return 0;
}

int cyw_net_chip_close(uint32_t i, int *r) {
    chips[i].owned = false;
    if (status[i].state == NET_CONNECTED)
        status[i].state = NET_CLOSING;
    else
        over(i, NET_OK, true);
    return 0;
}

#ifdef CYW_NET_MQTT
int cyw_net_chip_again(uint32_t i, uint32_t ip, uint32_t port, int *r) {
    uint32_t rx = pico[i].rx_out;
    status[i] = (net_status_t){.rx_start = rx, .rx_in = rx, .tx_out = pico[i].tx_in};
    memset(&chips[i], 0, sizeof chips[i]);
    chips[i].tx_granted = chips[i].tx_wanted = wanted[i] = pico[i].tx_in;
    chips[i].owned = true;
    return cyw_net_chip_connect(i, ip, port, r);
}

int cyw_net_chip_ping(uint32_t i, uint32_t every_ms, uint32_t reply_ms, uint32_t bytes, int *r) {
    ping_start(&chips[i].ping, every_ms, reply_ms, bytes, os_ms());
    return 0;
}
#endif

static void chip_round(void) {
    for (int i = 0; i < CYW_NET_SOCKETS; i++)
        round_of(i);
}

void driver_busy(uint32_t ms) {
    for (uint32_t start = os_ms(); os_ms() - start < ms; os_wait())
        chip_round();
}

// ---- socket.c -----------------------------------------------------------------------------------

net_fd_t net_fds[CYW_NET_SOCKETS];

int net_fail(int e) {
    errno = e;
    return -1;
}

int net_errno(int e) {
    return e == NET_E_REFUSED ? ECONNREFUSED : e == NET_E_TIMEOUT ? ETIMEDOUT : ECONNRESET;
}

int net_outcome(int bus, int result) {
    return result < 0 ? net_fail(net_errno(result)) : result;
}

bool net_valid(int fd) {
    return fd >= 0 && fd < CYW_NET_SOCKETS && net_fds[fd].open && net_fds[fd].http != HTTP_WAITS &&
           net_fds[fd].records != NET_MQTT_ENDS;
}

int net_look_at(int first, int count, net_status_t *s) {
    if (count < CYW_NET_SOCKETS && net_others())
        return -1;
    chip_round();
    memcpy(s, status + first, count * sizeof *s);
    return net_round(first, count, s);
}

int net_look(int fd, net_status_t *s) {
    return net_look_at(fd, 1, s);
}

int net_tell(int fd) {
    pico[fd] = (net_control_t){.spare = net_fds[fd].spare, .rx_out = net_fds[fd].rx_out, .tx_in = net_fds[fd].tx_in};
#ifdef CYW_NET_MQTT
    pico[fd].whole = net_fds[fd].whole;
#endif
    chips[fd].tx_wanted = wanted[fd];
    net_fds[fd].untold = false;
    moved = true;
    return 0;
}

int net_tell_news(int fd) {
    return net_fds[fd].untold ? net_tell(fd) : 0;
}

void net_more(int fd, bool more) {
    net_fds[fd].untold |= more != net_fds[fd].more;
    net_fds[fd].more = more;
}

uint32_t net_readable(int fd, const net_status_t *s) {
    return s->rx_in - net_fds[fd].rx_out;
}

int net_recv_stream(int fd, const net_status_t *s, void *data, size_t bytes, int flags) {
    for (size_t i = 0; i < bytes; i++)
        ((uint8_t *)data)[i] = rings[fd].rx[net_fds[fd].rx_out++ % CYW_NET_RX_BYTES];
    return net_tell(fd) ? -1 : (int)bytes;
}

void net_put(int fd, const void *data, uint32_t n) {
    net_fds[fd].untold = true;
    for (uint32_t i = 0; i < n; i++)
        rings[fd].tx[net_fds[fd].tx_in++ % CYW_NET_TX_BYTES] = ((const uint8_t *)data)[i];
}

void net_put_end(int fd) {}

uint32_t net_room(int fd, const net_status_t *s) {
    return chips[fd].tx_granted - net_fds[fd].tx_in;
}

void net_want(int fd, uint32_t bytes) {
    uint32_t to = net_fds[fd].tx_in + bytes;
    net_fds[fd].untold |= to != wanted[fd];
    wanted[fd] = to;
}

int net_adopt(int fd, int kind, const net_status_t *s) {
    net_fds[fd] = (net_fd_t){.open = true, .kind = kind, .rx_out = s->rx_start, .tx_in = pico[fd].tx_in};
    return net_tell(fd);
}

// Waits here have no limit. Work between two waits has one, by a clock that goes on by 1 ms with each look at it, so that a
// test gets the same result on every PC
static uint64_t looks;

net_wait_t net_wait_begin(uint32_t ms) {
    return (net_wait_t){.start = looks, .limit_us = ms * 1000ull};
}

bool net_wait_late(const net_wait_t *w) {
    return w->limit_us && (++looks - w->start) * 1000 >= w->limit_us;
}

int net_wait_more(net_wait_t *w, int late) {
    if (!moved)
        os_wait();
    moved = false;
    return 0;
}

int net_wait_received(net_wait_t *w, const net_status_t *s) {
    return net_wait_more(w, EAGAIN);
}

// ---- cyw_net.h ----------------------------------------------------------------------------------

int cyw_socket(int domain, int type, int protocol) {
    int i = take_free(NET_OPEN);
    if (i < 0)
        return net_fail(ENFILE);
    chips[i].owned = true;
    return net_adopt(i, NET_TCP, &status[i]) ? -1 : i;
}

int cyw_setsockopt(int fd, int level, int option, const void *value, socklen_t bytes) {
    if (level == SOL_SOCKET && option == SO_RCVTIMEO) {
        const struct timeval *t = value;
        net_fds[fd].rx_timeout_ms = t->tv_sec * 1000 + (t->tv_usec + 999) / 1000;
    }
    return 0;
}

int cyw_bind(int fd, const struct sockaddr *address, socklen_t bytes) {
    driver_port = ntohs(((const struct sockaddr_in *)address)->sin_port);
    return 0;
}

int cyw_listen(int fd, int backlog) {
    chips[fd].os = os_listen(&driver_port);
    status[fd].state = NET_LISTENS;
    return chips[fd].os < 0 ? net_fail(EADDRINUSE) : 0;
}

int cyw_resolve(const char *name, uint32_t *ip) {
    return os_resolve(name, ip) ? net_fail(ENOENT) : 0;
}

int cyw_net_info(cyw_net_info_t *info) {
    *info = (cyw_net_info_t){0};
    return 0;
}

int driver_events(int fd) {
    net_status_t s;
    if (!net_valid(fd) || net_look(fd, &s))
        return -1;
    HTTP_HAS(fd, net_http_events(fd, &s));
    MQTT_HAS(fd, net_mqtt_events(fd, &s));
    return 0;
}

int cyw_nonblock(int fd, bool on) {
    net_fds[fd].nonblocking = on;
    return 0;
}

int cyw_closesocket(int fd) {
    int r;
    if (!net_valid(fd))
        return net_fail(EBADF);
    HTTP_HAS(fd, net_http_close(fd));
    MQTT_HAS(fd, net_mqtt_close(fd));
    net_fds[fd].open = false;
    return cyw_net_chip_close(fd, &r);
}

#ifdef CYW_NET_HTTP
int cyw_send(int fd, const void *data, size_t bytes, int flags) {
    return net_valid(fd) ? net_http_send(fd, data, bytes, flags) : net_fail(EBADF);
}

int cyw_recv(int fd, void *data, size_t bytes, int flags) {
    return net_valid(fd) ? net_http_recv(fd, data, bytes, flags) : net_fail(EBADF);
}

int cyw_shutdown(int fd, int how) {
    return net_valid(fd) ? net_http_end(fd) : net_fail(EBADF);
}
#endif
