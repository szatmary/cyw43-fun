// SPDX-License-Identifier: MIT
// HTTP on the Pico: puts http_conn.c between the sockets and the application. See "HTTP" in docs/protocols.md.
//
// A connection keeps its number, whoever has it: the library while it waits for a request and after the application has
// closed it, in between the application. net_http_round() goes on with all of them. Every call that looks at a socket
// runs it, see socket.c.
#include <stddef.h>
#include <string.h>
#include "pico/stdlib.h"
#include "socket.h"
#include "cyw_http.h"
#include "http_args.h"
#include "http_conn.h"
#include "http_unpack.h"

// A power of two that has room for the head
#define RING_BYTES (HTTP_HEAD_MAX <= 1024 ? 1024 : HTTP_HEAD_MAX <= 2048 ? 2048 : HTTP_HEAD_MAX <= 4096 ? 4096 : 8192)
_Static_assert(HTTP_HEAD_MAX <= RING_BYTES, "HTTP_HEAD_MAX is at most 8192");

enum {
    AROUND = 16,           // more than stands before the bytes of a chunk
    HEAD_BYTES = HTTP_OWN_MAX + AROUND,  // of a reply, without the texts of the application
};

typedef struct {
    http_conn_t http;
    http_ring_t rx;
    uint32_t read;         // the application has the bytes of the ring up to here
    uint32_t text, texts;  // of a request: the next and the last byte of its texts in data[], until they are sent
    uint32_t taken;        // tx_out of the last round
    uint8_t listener;      // + 1, 0 = none, or it is closed
    bool told_end;         // the engine knows that the other side has ended
    bool ended;            // so have we
    bool over;             // the socket is of no use any more
    bool sends;            // http_send() has more for it at once
    bool crowded;          // of a listener: clients wait for a socket
    int error;             // errno of the socket
    char data[RING_BYTES];
} conn_t;
static conn_t conns[CYW_NET_SOCKETS];

static int error_of(const conn_t *c) {
    static const uint8_t all[] = {
        [HTTP_E_TIMEOUT] = ETIMEDOUT, [HTTP_E_CUT] = ECONNRESET, [HTTP_E_PROTOCOL] = EPROTO, [HTTP_E_TOO_BIG] = EMSGSIZE,
        [HTTP_E_STATE] = EINVAL,      [HTTP_E_ARGUMENT] = EINVAL, [HTTP_E_LENGTH] = EINVAL,
    };
    return c->http.error ? all[c->http.error] : c->error;
}

static void begin(int fd) {
    conn_t *c = &conns[fd];
    memset(c, 0, offsetof(conn_t, data));
    c->rx = (http_ring_t){.data = c->data, .size = RING_BYTES};
    c->taken = net_fds[fd].tx_in;
}

static void drop(int fd) {
    int r;
    net_fds[fd].open = false;
    cyw_net_chip_close(fd, &r);
}

// ---- Rounds -------------------------------------------------------------------------------------

static int receive(int fd, const net_status_t *s) {
    conn_t *c = &conns[fd];
    http_ring_t *r = &c->rx;
    while (c->text == c->texts) {  // before, the ring has the texts
        uint32_t at = r->end % RING_BYTES, room = RING_BYTES - (r->end - c->read);
        uint32_t n = MIN(net_readable(fd, s), MIN(room, RING_BYTES - at));
        if (!n)
            break;
        net_fds[fd].spare = false;
        if (net_recv_stream(fd, s, c->data + at, n, 0) < 0)
            return -1;
        r->end += n;
    }
    http_conn_rx(&c->http, r);
    if (net_readable(fd, s) || r->in != r->end)
        return 0;
    if (s->eof && !s->error && !c->told_end) {
        if (http_conn_ready(&c->http))
            return 0;  // an end that comes too early would take the head away from the application
        c->told_end = true;
        http_conn_rx_end(&c->http);
    }
    c->over = s->error || s->state == NET_ENDED;
    if (c->over && !http_conn_received(&c->http))
        c->error = s->error ? net_errno(s->error) : ECONNRESET;
    return 0;
}

static uint32_t room_of(int fd, const net_status_t *s) {
    return s->state == NET_CONNECTED ? net_room(fd, s) : 0;
}

// Without it net_tell_news() has to follow: the chip may give more room only to those who want it
static bool room_for(int fd, const net_status_t *s, uint32_t bytes) {
    bool enough = room_of(fd, s) >= bytes;
    if (!enough && s->state == NET_CONNECTED)
        net_want(fd, bytes);
    return enough;
}

// Gives the engine n bytes to send, and the chip what it makes of them. Returns how many of them it took. What begins a
// chunk or the texts of a reply has room for all of it, so the rest never depends on the application
static uint32_t transmit(int fd, const net_status_t *s, const char *data, uint32_t n) {
    conn_t *c = &conns[fd];
    for (uint32_t done = 0;;) {
        uint32_t room = room_of(fd, s), most = c->http.left ? room : MAX(room, AROUND) - AROUND;
        http_piece_t p = http_conn_tx(&c->http, MIN(n - done, most));
        uint32_t k = p.kind == HTTP_PIECE_DROP ? p.bytes : MIN(p.bytes, room);
        if (!k) {
            uint32_t rest = n - done + (p.kind == HTTP_PIECE_OWN ? p.bytes : 0);
            if (rest)
                room_for(fd, s, AROUND + rest);
            return done;
        }
        if (p.kind != HTTP_PIECE_DROP)
            net_put(fd, p.kind == HTTP_PIECE_OWN ? p.data : data + done, k);
        http_conn_tx_done(&c->http, k);
        if (p.kind != HTTP_PIECE_OWN)
            done += k;
    }
}

static int end_of_round(int fd, const net_status_t *s) {
    conn_t *c = &conns[fd];
    bool waits = net_fds[fd].http == HTTP_WAITS;
    int r = 0, e = 0;
    // Time only counts against the other side when it does not take what we have
    c->http.progress |= s->tx_out != c->taken || s->state == NET_CONNECTS;
    c->http.refused = s->state == NET_CONNECTED && room_of(fd, s) <= AROUND;
    c->taken = s->tx_out;
    switch (http_conn_poll(&c->http, net_watched_ms(), c->rx.end - c->read < RING_BYTES)) {
    case HTTP_GO:
        break;
    case HTTP_END:
        if (!c->ended)
            e = cyw_net_chip_end(fd, &r);
        c->ended = true;
        break;
    case HTTP_CLOSE:
        c->over |= waits;  // that of a client stays until the application closes it
        break;
    case HTTP_RESET:
        c->over = true;
        e = cyw_net_chip_reset(fd, &r);
        break;
    }
    if (e)
        return net_fail(EIO);
    if (c->over && waits) {
        drop(fd);
        return 0;
    }
    bool spare = waits && http_conn_idle(&c->http);
    if (spare == net_fds[fd].spare)
        return 0;
    net_fds[fd].spare = spare;
    return net_tell(fd);
}

static int round_of(int fd, const net_status_t *s) {
    conn_t *c = &conns[fd];
    if (net_fds[fd].http == HTTP_WAITS && (s->state == NET_FREE || s->parent)) {
        net_fds[fd].open = false;  // it was spare, and the chip has given it to somebody else
        return 0;
    }
    if (c->over)
        return 0;
    if (receive(fd, s))
        return -1;
    c->text += transmit(fd, s, c->data + c->text, c->texts - c->text);
    if (!c->sends && net_tell_news(fd))
        return -1;
    return end_of_round(fd, s);
}

static int adopt(int fd, const net_status_t *s) {
    int listener = NET_LISTENER(s->parent), r = 0;
    if (net_adopt(fd, NET_TCP, s))
        return -1;
    net_fds[fd].http = HTTP_WAITS;
    if (cyw_net_chip_take(fd, &r) || cyw_net_chip_option(fd, NET_NODELAY, true, &r))
        return net_fail(EIO);
    begin(fd);
    conns[fd].listener = listener + 1;
    http_conn_serve(&conns[fd].http, net_watched_ms());
    return 0;
}

static bool is_http(int fd) {
    return net_fds[fd].open && (net_fds[fd].http == HTTP_WAITS || net_fds[fd].http == HTTP_OPEN);
}

int net_http_round(int first, int count, const net_status_t *s) {
    for (int i = 0; i < count; i++) {
        int fd = first + i, parent = NET_LISTENER(s[i].parent);
        if (is_http(fd) && round_of(fd, &s[i]))
            return -1;
        if (net_fds[fd].open && net_fds[fd].http == HTTP_LISTENS)
            conns[fd].crowded = s[i].lost;
        if (!net_fds[fd].open && s[i].state != NET_FREE && parent >= 0 && net_fds[parent].open &&
            net_fds[parent].http == HTTP_LISTENS && adopt(fd, &s[i]))
            return -1;
    }
    return 0;
}

// ---- Calls of cyw_net.h for these sockets -------------------------------------------------------

static uint32_t unread(const conn_t *c) {
    return http_conn_ready(&c->http) || c->http.in.phase == HTTP_IN_HEAD ? 0 : c->rx.out - c->read;
}

static uint32_t take(conn_t *c, void *to, uint32_t n, bool peek) {
    uint32_t at = c->read % RING_BYTES, first = MIN(n, RING_BYTES - at);
    memcpy(to, c->data + at, first);
    memcpy((char *)to + first, c->data, n - first);
    c->read += peek ? 0 : n;
    return n;
}

enum { UNPACK_STEP = 256 };  // packed bytes between two looks at the clock

// The same for a body that came packed. Returns 0 if there is nothing now, or an error as -errno. A server can send
// megabytes that unpack to nothing, and each of these bytes costs far more time than one that is copied: -EAGAIN when the
// time of `w` is over before something came out, and at once without `w`. The next call goes on
static int take_unpacked(conn_t *c, void *to, uint32_t n, bool peek, const net_wait_t *w) {
    for (;;) {
        uint32_t at = c->read % RING_BYTES, used = MIN(MIN(unread(c), RING_BYTES - at), UNPACK_STEP);
        int got = http_unpack(c->data + at, &used, to, n, peek);
        c->read += used;
        if (got || !used)
            return got ? got : http_conn_received(&c->http) && !http_unpack_complete() ? -EPROTO : 0;
        bool late = !w || net_wait_late(w);
        if (late && unread(c))
            return -EAGAIN;
    }
}

int net_http_recv(int fd, void *data, size_t bytes, int flags) {
    conn_t *c = &conns[fd];
    bool waits = !net_fds[fd].nonblocking && !(flags & MSG_DONTWAIT);
    for (net_wait_t w = net_wait_begin(net_fds[fd].rx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (http_unpacks(fd)) {
            int n = bytes ? take_unpacked(c, data, bytes, flags & MSG_PEEK, waits ? &w : NULL) : 0;
            if (n)
                return n < 0 ? net_fail(-n) : n;
        } else if (unread(c)) {
            return take(c, data, MIN(bytes, unread(c)), flags & MSG_PEEK);
        }
        if (http_conn_received(&c->http) && c->http.accepted)
            return 0;
        if (error_of(c))
            return net_fail(error_of(c));
        if (!waits)
            return net_fail(EAGAIN);
        if (net_wait_received(&w, &s))
            return -1;
    }
}

int net_http_send(int fd, const void *data, size_t bytes, int flags) {
    conn_t *c = &conns[fd];
    size_t sent = 0;
    bool waits = !net_fds[fd].nonblocking && !(flags & MSG_DONTWAIT), more = flags & MSG_MORE;
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {
        net_status_t s;
        if (net_fds[fd].write_ended)
            return net_fail(EPIPE);
        c->sends = true;
        int e = net_look(fd, &s);
        uint32_t n = e || c->over || c->text < c->texts ? 0 : transmit(fd, &s, (const char *)data + sent, bytes - sent);
        c->sends = false;
        if (e)
            return -1;
        net_more(fd, more || (sent + n < bytes && waits));
        if ((!more || sent + n < bytes) && net_tell_news(fd))
            return -1;
        if (c->over || c->http.error)
            return sent ? (int)sent : net_fail(error_of(c) ? error_of(c) : EPIPE);
        sent += n;
        if (sent == bytes)
            return sent;
        if (n)
            w = net_wait_begin(net_fds[fd].tx_timeout_ms);
        else if (!waits)
            return sent ? (int)sent : net_fail(EAGAIN);
        else if (net_wait_more(&w, EAGAIN)) {
            net_more(fd, more);
            return !net_tell_news(fd) && sent ? (int)sent : -1;
        }
    }
}

int net_http_end(int fd) {
    net_status_t s;
    http_conn_end(&conns[fd].http);
    net_fds[fd].write_ended = true;
    net_more(fd, false);
    return net_look(fd, &s);
}

int net_http_close(int fd) {
    conn_t *c = &conns[fd];
    net_status_t s;
    if (net_fds[fd].http == HTTP_LISTENS) {
        for (int i = 0; i < CYW_NET_SOCKETS; i++) {
            if (!is_http(i) || conns[i].listener != fd + 1)
                continue;
            conns[i].listener = 0;
            if (net_fds[i].http == HTTP_WAITS)
                drop(i);
        }
        drop(fd);
        return 0;
    }
    http_unpack_release(fd);
    http_conn_close(&c->http);
    net_more(fd, false);
    if (!c->listener)
        c->http.keep = false;  // nobody waits for another request
    c->read = c->rx.out;  // the rest of the body is skipped
    net_fds[fd].http = HTTP_WAITS;
    if (!c->over && c->http.server)
        return net_look(fd, &s);
    int r = 0;
    if (!c->over && c->http.broken && cyw_net_chip_reset(fd, &r))
        return net_fail(EIO);
    drop(fd);
    return 0;
}

static int request_for(int listener) {  // or -1
    static int last;  // everybody gets a turn
    for (int k = 1; k <= CYW_NET_SOCKETS; k++) {
        int i = (last + k) % CYW_NET_SOCKETS;
        if (net_fds[i].open && net_fds[i].http == HTTP_WAITS && conns[i].listener == listener + 1 && !conns[i].http.closed &&
            http_conn_ready(&conns[i].http)) {
            last = i;
            return i;
        }
    }
    return -1;
}

uint32_t net_http_room(int fd, const net_status_t *s) {
    const conn_t *c = &conns[fd];
    uint32_t room = room_of(fd, s);
    return c->text < c->texts || room < AROUND ? 0 : room - AROUND;
}

int net_http_want(int fd, const net_status_t *s, uint32_t bytes) {
    if (conns[fd].text == conns[fd].texts)
        room_for(fd, s, AROUND + bytes);
    return net_tell_news(fd);
}

short net_http_events(int fd, const net_status_t *s) {
    const conn_t *c = &conns[fd];
    if (net_fds[fd].http == HTTP_LISTENS)
        return request_for(fd) >= 0 ? POLLIN : 0;
    if (error_of(c))
        return POLLIN | POLLOUT | POLLHUP | POLLERR;
    bool data = http_conn_ready(&c->http) || unread(c) || http_conn_received(&c->http) || net_fds[fd].read_ended;
    bool room = c->over || (net_http_room(fd, s) >= net_room_low(fd) && !net_fds[fd].write_ended);
    return (data ? POLLIN : 0) | (room ? POLLOUT : 0);
}

// ---- Heads --------------------------------------------------------------------------------------

static void read_head(int fd, http_head_t *head) {
    conn_t *c = &conns[fd];
    uint32_t bytes = c->http.in.head_out;
    http_conn_accept(&c->http);
    if (!head) {
        c->read += bytes;
        return;
    }
    take(c, head->text, bytes, false);
    const char *p = head->text;
    head->length = c->http.in.length;
    head->method = head->path = head->query = NULL;
    if (c->http.server) {
        head->method = p;
        head->path = p += strlen(p) + 1;
        head->query = p += strlen(p) + 1;
        p += strlen(p) + 1;
    }
    head->headers = p;
}

static int close_with(int fd, int e) {
    cyw_closesocket(fd);
    return net_fail(e);
}

// ---- Client -------------------------------------------------------------------------------------

static const char agent[] = "User-Agent: pico-http\r\n";  // some servers refuse requests without one

static void add_text(conn_t *c, const char *text, uint32_t bytes) {
    memcpy(c->data + c->texts, text, bytes);
    c->texts += bytes;
}

int http_open(const char *method, const char *url, const char *headers, int32_t length) {
    return http_open_verify(method, url, headers, length, NULL, NULL);
}

int http_open_verify(const char *method, const char *url, const char *headers, int32_t length, cyw_tls_verify_t verify,
                     void *arg) {
    http_url_t u;
    char name[CYW_NET_NAME];
    uint32_t header_bytes = headers ? strlen(headers) : 0, ip;
    int e = http_url_parse(url, &u);
    if (e || !http_lines_valid(headers) || (verify && !u.tls))
        return net_fail(e ? e : EINVAL);
    if (u.tls && !NET_HAS_TLS)
        return net_fail(EPROTONOSUPPORT);
    if (u.name_bytes >= sizeof name)
        return net_fail(ENAMETOOLONG);
    bool no_slash = *u.path != '/';
    uint32_t agent_bytes = http_lines_have(headers, "User-Agent:") ? 0 : strlen(agent);
    bool unpacks = http_unpack_free() && !http_lines_have(headers, "Accept-Encoding:");
    uint32_t accept_bytes = unpacks ? strlen(HTTP_ACCEPT) : 0;
    if (no_slash + u.path_bytes + u.host_bytes + agent_bytes + accept_bytes + header_bytes > RING_BYTES)
        return net_fail(EMSGSIZE);
    memcpy(name, u.host, u.name_bytes);
    name[u.name_bytes] = 0;
    if (cyw_resolve(name, &ip))
        return -1;
    int fd = cyw_socket(AF_INET, SOCK_STREAM, 0), on = 1, r = 0;
    if (fd < 0)
        return -1;
    if ((u.tls && cyw_setsockopt(fd, SOL_TLS, TLS_HOSTNAME, name, u.name_bytes)) ||
        (verify && net_tls_verify(fd, verify, arg)) ||
        cyw_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on))
        return close_with(fd, errno);
    conn_t *c = &conns[fd];
    begin(fd);
    if (http_conn_request(&c->http, net_watched_ms(), method, length, no_slash + u.path_bytes,
                          u.host_bytes, agent_bytes + accept_bytes + header_bytes))
        return close_with(fd, EINVAL);
    add_text(c, "/", no_slash);
    add_text(c, u.path, u.path_bytes);
    add_text(c, u.host, u.host_bytes);
    add_text(c, agent, agent_bytes);
    add_text(c, HTTP_ACCEPT, accept_bytes);
    add_text(c, headers, header_bytes);
    net_more(fd, length > 0);  // the body follows
    e = cyw_net_chip_connect(fd, ip, u.port, &r);
    if (net_outcome(e, r) < 0)
        return close_with(fd, errno);
    net_fds[fd].http = HTTP_OPEN;
    if (unpacks)
        http_unpack_claim(fd);
    return fd;
}

int http_status(int fd, http_head_t *head) {
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (net_fds[fd].http != HTTP_OPEN || conns[fd].http.server || conns[fd].http.accepted)
        return net_fail(EINVAL);
    conn_t *c = &conns[fd];
    for (net_wait_t w = net_wait_begin(net_fds[fd].rx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (http_conn_ready(&c->http)) {
            read_head(fd, head);
            if (!http_unpack_begin(fd, &c->http.in))
                return net_fail(EPROTO);
            if (head && http_unpacks(fd))
                head->length = -1;
            return c->http.in.status;
        }
        if (error_of(c))
            return net_fail(error_of(c));
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_received(&w, &s))
            return -1;
    }
}

// ---- Server -------------------------------------------------------------------------------------

int http_listen(uint16_t port) {
    struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = htons(port)};
    int one = 1, fd = cyw_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    if (cyw_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) ||
        cyw_bind(fd, (const struct sockaddr *)&any, sizeof any) || cyw_listen(fd, CYW_NET_SOCKETS))
        return close_with(fd, errno);
    net_fds[fd].http = HTTP_LISTENS;
    return fd;
}

int http_accept(int fd, http_head_t *head) {
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (net_fds[fd].http != HTTP_LISTENS)
        return net_fail(EINVAL);
    for (net_wait_t w = net_wait_begin(net_fds[fd].rx_timeout_ms);;) {
        net_status_t all[CYW_NET_SOCKETS];
        if (net_look_at(0, CYW_NET_SOCKETS, all))
            return -1;
        int i = request_for(fd);
        if (i >= 0) {
            net_fd_t *f = &net_fds[i];
            f->http = HTTP_OPEN;
            f->nonblocking = f->read_ended = f->write_ended = false;
            f->rx_timeout_ms = f->tx_timeout_ms = f->room_low = 0;
            read_head(i, head);
            return i;
        }
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
}

int http_reply(int fd, int status, const char *type, int32_t length, const char *headers) {
    uint32_t type_bytes = type ? strlen(type) : 0, header_bytes = headers ? strlen(headers) : 0;
    if (!net_valid(fd))
        return net_fail(EBADF);
    if (net_fds[fd].http != HTTP_OPEN || !http_lines_valid(headers) || (type && !http_value_valid(type)))
        return net_fail(EINVAL);
    if (HEAD_BYTES + type_bytes + header_bytes > CYW_NET_TX_BYTES)
        return net_fail(EMSGSIZE);
    conn_t *c = &conns[fd];
    net_status_t s;
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {  // the last reply may still be there
        if (net_look(fd, &s))
            return -1;
        if (c->over)
            return net_fail(error_of(c) ? error_of(c) : EPIPE);
        if (room_for(fd, &s, HEAD_BYTES + type_bytes + header_bytes))
            break;
        if (net_tell_news(fd))
            return -1;
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
    c->http.crowded = c->listener && conns[c->listener - 1].crowded;
    if (http_conn_reply(&c->http, status, length, type_bytes, header_bytes))
        return net_fail(error_of(c) ? error_of(c) : EINVAL);
    transmit(fd, &s, type, type_bytes);
    transmit(fd, &s, headers, header_bytes);
    net_more(fd, length > 0);  // the body follows, and goes into the same packet
    return length > 0 ? 0 : net_tell_news(fd);
}
