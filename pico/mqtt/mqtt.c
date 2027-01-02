// SPDX-License-Identifier: MIT
// MQTT on the Pico: puts mqtt_conn.c between the sockets and the application. See "MQTT" in docs/protocols.md.
//
// The application and the engine share two rings of records (mqtt_record.h). net_mqtt_round() goes on with all
// connections. Every call that looks at a socket runs it, see ../others.c.
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "pico/stdlib.h"
#include "../sockets/socket.h"
#include "cyw_mqtt.h"
#include "mqtt_args.h"
#include "mqtt_conn.h"

enum { PIECE = 1024 };  // bytes for one access to the bus
_Static_assert(PIECE <= CYW_NET_TX_BYTES, "");

typedef struct {
    bool used;
    bool started;        // TCP has connected, and the engine knows it
    bool pings;          // the chip does
    bool over;           // the connection is of no use any more
    int error;           // errno, if not that of the engine
    uint32_t ip;
    uint16_t port, keep_alive_s;
    uint32_t rx_out;     // the application has read up to here
    uint32_t tx_in;      // and written up to here
    mqtt_conn_t conn;
    uint8_t rx[CYW_NET_RX_BYTES], tx[CYW_NET_TX_BYTES];
} broker_t;
static broker_t brokers[CYW_NET_MQTT_CLIENTS];
static uint8_t broker_of[CYW_NET_SOCKETS];
static uint8_t piece[PIECE];  // on its way to the engine, or from it

static int over(const broker_t *b) {
    static const uint8_t all[] = {
        ENOTCONN, [MQTT_E_TIMEOUT] = ETIMEDOUT, [MQTT_E_CUT] = ECONNRESET, [MQTT_E_PROTOCOL] = EPROTO,
        [MQTT_E_CLIENT_ID] = EINVAL, [MQTT_E_UNAVAILABLE] = ECONNREFUSED, [MQTT_E_ACCESS] = EACCES,
        [MQTT_E_TOO_BIG] = EMSGSIZE, [MQTT_E_ARGUMENT] = EINVAL,
    };
    return net_fail(b->error ? b->error : all[b->conn.error]);
}

// ---- Rounds -------------------------------------------------------------------------------------

static int receive(broker_t *b, int fd, const net_status_t *s) {
    mqtt_conn_t *c = &b->conn;
    while (!c->error) {
        uint32_t n = MIN(net_readable(fd, s), MIN(mqtt_conn_room(c), sizeof piece));
        if (!n)
            break;
        if (net_recv_stream(fd, s, piece, n, 0) < 0)
            return -1;
        mqtt_conn_rx(c, piece, n);
    }
    if (!net_readable(fd, s) && s->eof && !s->error)
        mqtt_conn_rx_end(c);
    return 0;
}

// A packet only begins when all of it has room in the chip, so that a ping can follow while the application does
// something else. The longest ones have a few bytes more than the ring, and need it empty
static int transmit(broker_t *b, int fd, const net_status_t *s) {
    net_fd_t *f = &net_fds[fd];
    uint32_t room = net_room(fd, s), filled = 0, left;
    bool whole = f->whole == f->tx_in, any = false;
    for (;;) {
        mqtt_piece_t p = mqtt_conn_tx(&b->conn);
        left = mqtt_conn_left(&b->conn);
        bool waits = whole && left > room && net_room_grows(room);
        uint32_t n = waits ? 0 : MIN(MIN(p.bytes, room), sizeof piece - filled);
        if (n)
            memcpy(piece + filled, p.data, n);
        mqtt_conn_tx_done(&b->conn, n);
        filled += n;
        room -= n;
        if (n)
            whole = n == left;
        if (filled && (!n || filled == sizeof piece)) {
            net_put(fd, piece, filled);
            filled = 0;
            any = true;
        }
        if (!n)
            break;
    }
    if (any && whole) {
        net_put_end(fd);
        f->whole = f->tx_in;
    }
    net_want(fd, left);
    net_more(fd, left);
    return net_tell_news(fd);
}

// After the application has read or written
static int go_on(broker_t *b, int fd, const net_status_t *s) {
    mqtt_conn_app(&b->conn, b->rx_out, b->tx_in);
    return b->started && !b->over && s->state == NET_CONNECTED ? transmit(b, fd, s) : 0;
}

static int drop(broker_t *b, int fd) {
    int r = 0, e = cyw_net_chip_close(fd, &r);
    net_fds[fd].open = b->used = false;
    return e ? net_fail(EIO) : 0;
}

static int ask_for_pings(broker_t *b, int fd) {
    int r = 0;
    const uint8_t ping[] = {MQTT_PINGREQ << 4, 0};
    uint32_t every_ms = b->keep_alive_s * 750u;  // well before the broker gives up
    b->pings = true;
    return cyw_net_chip_ping(fd, every_ms, MQTT_REPLY_MS, ping[0] | ping[1] << 8, &r) ? net_fail(EIO) : 0;
}

static int round_of(int fd, const net_status_t *s) {
    broker_t *b = &brokers[broker_of[fd]];
    mqtt_conn_t *c = &b->conn;
    if (b->over)
        return 0;
    if (!b->started && s->state == NET_CONNECTED) {
        mqtt_conn_start(c, net_watched_ms());
        b->started = true;
    }
    if (b->started && receive(b, fd, s))
        return -1;
    if (s->state == NET_ENDED && !(b->started && !c->error && net_readable(fd, s))) {
        if (!c->error)
            b->error = s->error ? net_errno(s->error) : ECONNRESET;
        mqtt_conn_rx_end(c);
        b->over = true;
        return c->closing ? drop(b, fd) : 0;
    }
    if (go_on(b, fd, s))
        return -1;
    if (c->connected && !b->pings && ask_for_pings(b, fd))
        return -1;
    mqtt_want_t want = b->started || c->closing ? mqtt_conn_poll(c, net_watched_ms()) : MQTT_GO;
    if (want == MQTT_GO)
        return 0;
    b->over = true;
    if (c->closing)
        return drop(b, fd);
    int r = 0;
    return cyw_net_chip_reset(fd, &r) ? net_fail(EIO) : 0;
}

int net_mqtt_round(int first, int count, const net_status_t *s) {
    for (int i = 0; i < count; i++)
        if (net_fds[first + i].open && net_is_mqtt(first + i) && round_of(first + i, &s[i]))
            return -1;
    return 0;
}

// Until the chip has all that may go out. A program that does something else for minutes after its call must not leave the
// rest here, and a ping cannot follow half a packet
static int hand_over(const broker_t *b, int fd, net_wait_t *w) {
    while (!net_fds[fd].nonblocking && b->used && !b->over && mqtt_conn_left(&b->conn)) {
        net_status_t s;
        if (net_wait_more(w, EAGAIN))
            return errno == EAGAIN ? 0 : -1;  // later calls go on with it
        if (net_look(fd, &s))
            return -1;
    }
    return 0;
}

// ---- Calls of cyw_net.h for these sockets -------------------------------------------------------

int net_mqtt_close(int fd) {
    broker_t *b = &brokers[broker_of[fd]];
    net_status_t s;
    if (b->over)
        return drop(b, fd);
    net_fds[fd].records = NET_MQTT_ENDS;
    mqtt_conn_app(&b->conn, b->rx_out, b->tx_in);
    mqtt_conn_close(&b->conn);
    net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);
    return net_look(fd, &s) ? -1 : hand_over(b, fd, &w);
}

static uint32_t room_of(broker_t *b, int fd, const net_status_t *s) {
    return CYW_NET_TX_BYTES - (b->tx_in - mqtt_conn_tx_out(&b->conn, net_unacked(fd, s)));
}

short net_mqtt_events(int fd, const net_status_t *s) {
    broker_t *b = &brokers[broker_of[fd]];
    if (b->over)
        return POLLIN | POLLOUT | POLLHUP | POLLERR;
    return (b->rx_out != b->conn.in.out ? POLLIN : 0) |
           (b->conn.connected && room_of(b, fd, s) >= CYW_NET_TX_BYTES / 2 ? POLLOUT : 0);
}

// ---- Connection ---------------------------------------------------------------------------------

static broker_t *check(int fd) {
    if (net_valid(fd) && net_fds[fd].records == NET_MQTT)
        return &brokers[broker_of[fd]];
    net_fail(EBADF);
    return NULL;
}

static void put(broker_t *b, const void *data, uint32_t bytes) {
    uint32_t at = b->tx_in % sizeof b->tx, first = MIN(bytes, sizeof b->tx - at);
    memcpy(b->tx + at, data, first);
    memcpy(b->tx, (const uint8_t *)data + first, bytes - first);
    b->tx_in += bytes;
}

static void get(const broker_t *b, uint32_t from, void *to, uint32_t bytes) {
    uint32_t at = from % sizeof b->rx, first = MIN(bytes, sizeof b->rx - at);
    memcpy(to, b->rx + at, first);
    memcpy((uint8_t *)to + first, b->rx, bytes - first);
}

// 1 = the broker has accepted and knows the subscriptions, 0 = accepted
static int wait_connected(broker_t *b, int fd) {
    for (net_wait_t w = net_wait_begin(0);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (b->over)
            return over(b);
        if (b->conn.connected)
            return b->conn.session;
        if (net_fds[fd].nonblocking)
            return net_fail(EINPROGRESS);
        if (net_wait_more(&w, ETIMEDOUT))
            return -1;
    }
}

static int close_with(int fd, int e) {
    cyw_closesocket(fd);
    return net_fail(e);
}

static int take_broker(void) {
    for (int k = 0; k < CYW_NET_MQTT_CLIENTS; k++)
        if (!brokers[k].used)
            return k;
    return net_fail(ENFILE);
}

static int setup_broker(broker_t *b, const mqtt_options_t *options) {
    mqtt_setup_t setup;
    const void *texts[MQTT_TEXTS];
    cyw_net_info_t info;
    char id[17];
    uint32_t all = 0;
    if (cyw_net_info(&info))
        return -1;
    const uint8_t *m = info.mac;
    snprintf(id, sizeof id, "cyw-%02x%02x%02x%02x%02x%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    int e = mqtt_options_check(options, id, &setup, texts);
    for (int i = 0; i < MQTT_TEXTS && !e; i++)
        all += setup.texts[i];
    if (e || all > CYW_NET_TX_BYTES)
        return net_fail(e ? e : EMSGSIZE);
    memset(b, 0, offsetof(broker_t, rx));
    for (int i = 0; i < MQTT_TEXTS; i++)
        put(b, texts[i], setup.texts[i]);
    b->keep_alive_s = setup.keep_alive_s;
    mqtt_rings_t rings = {b->rx, b->tx, sizeof b->rx, sizeof b->tx, 0, 0};
    e = mqtt_conn_open(&b->conn, &rings, &setup);
    return e ? net_fail(e == MQTT_E_TOO_BIG ? EMSGSIZE : EINVAL) : 0;
}

int mqtt_open(const char *host, uint16_t port, const mqtt_options_t *options) {
    int k = take_broker(), on = 1, r = 0;
    if (k < 0)
        return -1;
    broker_t *b = &brokers[k];
    if (setup_broker(b, options) || cyw_resolve(host, &b->ip))
        return -1;
    b->port = port;
    int fd = cyw_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    // A small message would wait for the acknowledgement of the last one without TCP_NODELAY
    if ((options && options->tls_name &&
         cyw_setsockopt(fd, SOL_TLS, TLS_HOSTNAME, options->tls_name, strlen(options->tls_name))) ||
        (options && options->tls_verify && net_tls_verify(fd, options->tls_verify, options->tls_arg)) ||
        cyw_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on) ||
        net_outcome(cyw_net_chip_connect(fd, b->ip, port, &r), r) < 0)
        return close_with(fd, errno);
    broker_of[fd] = k;
    b->used = true;
    net_fds[fd].whole = net_fds[fd].tx_in;
    net_fds[fd].records = NET_MQTT;
    return wait_connected(b, fd) < 0 ? close_with(fd, errno) : fd;
}

static int connect_again(broker_t *b, int fd) {
    int r = 0, on = 1;
    net_tls_forget(fd);
    if (net_outcome(cyw_net_chip_again(fd, b->ip, b->port, &r), r) < 0 ||
        cyw_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on))
        return -1;
    net_places_begin(fd);
    b->rx_out = b->conn.in.out;
    net_fds[fd].whole = net_fds[fd].tx_in;
    b->started = b->pings = b->over = false;
    b->error = b->conn.error = 0;
    net_fds[fd].reconnects = true;
    return 0;
}

int mqtt_reconnect(int fd) {
    broker_t *b = check(fd);
    net_status_t s;
    if (!b)
        return -1;
    if (!net_fds[fd].reconnects) {
        if (net_look(fd, &s))
            return -1;
        if (!b->over)
            return net_fail(EISCONN);
        if (connect_again(b, fd))
            return -1;
    }
    int r = wait_connected(b, fd);
    if (r >= 0 || errno != EINPROGRESS)
        net_fds[fd].reconnects = false;
    return r;
}

// ---- Messages -----------------------------------------------------------------------------------

static int send_record(broker_t *b, int fd, mqtt_record_t r, const char *topic, const void *data) {
    uint32_t topic_bytes = r.topic & MQTT_TOPIC_BYTES;
    uint32_t data_bytes = r.topic & (MQTT_SUBSCRIBE | MQTT_UNSUBSCRIBE) ? 0 : r.bytes;
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (b->over || !b->conn.connected)
            return over(b);
        if (sizeof r + topic_bytes + data_bytes <= room_of(b, fd, &s)) {
            put(b, &r, sizeof r);
            put(b, topic, topic_bytes);
            put(b, data, data_bytes);
            return go_on(b, fd, &s) ? -1 : hand_over(b, fd, &w);
        }
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
}

int mqtt_publish(int fd, const char *topic, const void *data, size_t bytes, int qos, bool retain) {
    broker_t *b = check(fd);
    if (!b)
        return -1;
    int e = mqtt_topic_check(topic);
    if (e || qos < 0 || qos > 1)
        return net_fail(e ? e : EINVAL);
    size_t topic_bytes = strlen(topic);
    if (bytes > CYW_NET_TX_BYTES - sizeof(mqtt_record_t) - topic_bytes)
        return net_fail(EMSGSIZE);
    mqtt_record_t r = {topic_bytes | (qos ? MQTT_QOS1 : 0) | (retain ? MQTT_RETAIN : 0), bytes};
    return send_record(b, fd, r, topic, data);
}

int mqtt_flush(int fd) {
    broker_t *b = check(fd);
    if (!b)
        return -1;
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (room_of(b, fd, &s) == CYW_NET_TX_BYTES)
            return 0;
        if (b->over)
            return over(b);
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
}

// The next record is there as a whole
static int read_message(broker_t *b, mqtt_message_t *m, uint8_t *data, size_t size) {
    mqtt_record_t r;
    uint32_t at = b->rx_out;
    get(b, at, &r, sizeof r);
    at += sizeof r;
    uint32_t topic = r.topic & MQTT_TOPIC_BYTES, bytes = r.bytes;
    bool big = r.topic & MQTT_TOO_BIG;
    get(b, at, m->topic, topic);
    m->topic[topic] = 0;
    at += topic + (r.topic & MQTT_QOS1 ? 2 : 0);
    if (big)
        get(b, at, &bytes, sizeof bytes);
    m->bytes = bytes;
    m->qos = !!(r.topic & MQTT_QOS1);
    m->retain = r.topic & MQTT_RETAIN;
    m->again = r.topic & MQTT_AGAIN;
    big |= bytes >= size;
    if (!big) {
        get(b, at, data, bytes);
        data[bytes] = 0;
    }
    b->rx_out = at + r.bytes;
    return big ? net_fail(EMSGSIZE) : (int)bytes;
}

int mqtt_receive(int fd, mqtt_message_t *message, void *data, size_t size) {
    broker_t *b = check(fd);
    if (!b)
        return -1;
    for (net_wait_t w = net_wait_begin(net_fds[fd].rx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (b->rx_out != b->conn.in.out) {
            int n = read_message(b, message, data, size), e = errno;
            if (go_on(b, fd, &s))  // acknowledges it
                return -1;
            errno = e;
            return n;
        }
        if (b->over)
            return over(b);
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
}

// ---- Subscriptions ------------------------------------------------------------------------------

static int ask(int fd, const char *filter, int flags) {
    static uint16_t last;
    broker_t *b = check(fd);
    if (!b)
        return -1;
    int e = mqtt_filter_check(filter);
    if (e)
        return net_fail(e);
    if (!++last)
        last = 1;
    if (send_record(b, fd, (mqtt_record_t){strlen(filter) | flags, last}, filter, NULL))
        return -1;
    for (net_wait_t w = net_wait_begin(MQTT_REPLY_MS);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (b->conn.answered == last)
            return b->conn.answer > 1 ? net_fail(EACCES) : b->conn.answer;
        if (b->over)
            return over(b);
        if (net_wait_more(&w, ETIMEDOUT))
            return -1;
    }
}

int mqtt_subscribe(int fd, const char *filter, int qos) {
    return qos < 0 || qos > 1 ? net_fail(EINVAL) : ask(fd, filter, MQTT_SUBSCRIBE | (qos ? MQTT_QOS1 : 0));
}

int mqtt_unsubscribe(int fd, const char *filter) {
    return ask(fd, filter, MQTT_UNSUBSCRIBE) < 0 ? -1 : 0;
}
