// SPDX-License-Identifier: MIT
// cyw_http.h and the calls of cyw_net.h that it needs, on the sockets of a PC. Does in one thread
// what the chip and the Pico do together: each call that waits also runs the rounds of the chip.
// The environment variable SLOW=n limits every read and write of TCP to 1 to n bytes.
#include "pc.h"
#include <string.h>
#define CYW_NET_NO_POSIX_NAMES
#include "cyw_http.h"
#include "driver.h"
#include "http_args.h"
#include "http_conn.h"
#include "os.h"

enum { CONNECTIONS = 4, RX = 4096, TX = 1024, FIRST_FD = 100, LISTEN_FD = 99, EVICT_MS = 400 };

_Static_assert(RX >= HTTP_HEAD_MAX, "a head must fit");

typedef struct {
    bool used;
    bool connects;
    bool open;  // the application has it
    bool nonblocking, peer_ended, fin_sent;
    int os;     // -1 = the connection is over
    int error;  // errno
    http_conn_t http;
    http_ring_t rx;
    uint32_t rx_out;  // what the application has read
    uint32_t tx_in, tx_out;
    char rx_data[RX], tx_data[TX];
} conn_t;

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
static conn_t conns[CONNECTIONS];

static int listener = -1;
static bool listener_nonblocking, moved;
uint16_t driver_port;

static int fail(int e) {
    errno = e;
    return -1;
}

static int errno_of(int http_error) {
    static const int all[] = {
        [HTTP_E_TIMEOUT] = ETIMEDOUT, [HTTP_E_CUT] = ECONNRESET, [HTTP_E_PROTOCOL] = EPROTO,
        [HTTP_E_TOO_BIG] = EMSGSIZE,  [HTTP_E_STATE] = EINVAL,   [HTTP_E_ARGUMENT] = EINVAL,
        [HTTP_E_LENGTH] = EINVAL,
    };
    return all[http_error];
}

static uint32_t limit(uint32_t n) {
    static int slow = -1;
    if (slow < 0)
        slow = getenv("SLOW") ? atoi(getenv("SLOW")) : 0;
    uint32_t most = slow ? 1 + rand() % slow : n;
    return MIN(n, most);
}

// ---- The chip -----------------------------------------------------------------------------------

static conn_t *take_free(int os) {
    for (conn_t *c = conns; c < conns + CONNECTIONS; c++) {
        if (c->used)
            continue;
        uint32_t start = -(uint32_t)(rand() % RX);  // the counts overflow early
        *c = (conn_t){
            .used = true, .os = os, .rx = {c->rx_data, RX, start, start, start}, .rx_out = start};
        return c;
    }
    return NULL;
}

static void over(conn_t *c, int error, bool reset) {
    os_close(c->os, reset);
    c->os = -1;
    c->error = error;
    c->used = c->open;
}

static void receive(conn_t *c) {
    http_ring_t *r = &c->rx;
    uint32_t at = r->end % RX, room = RX - (r->end - c->rx_out);
    if (room && !c->peer_ended) {
        int n = os_recv(c->os, r->data + at, limit(MIN(room, RX - at)));
        if (n == OS_BROKEN) {
            over(c, ECONNRESET, true);
            return;
        }
        c->peer_ended = !n;
        r->end += MAX(n, 0);
        moved |= n > 0;
    }
    http_conn_rx(&c->http, r);
    if (c->peer_ended && r->in == r->end)
        http_conn_rx_end(&c->http);
}

static void transmit(conn_t *c) {
    for (;;) {
        uint32_t at = c->tx_out % TX, ready = c->tx_in - c->tx_out;
        http_piece_t p = http_conn_tx(&c->http, MIN(ready, TX - at));
        if (p.kind == HTTP_PIECE_NONE)
            return;
        const char *data = p.kind == HTTP_PIECE_OWN ? p.data : c->tx_data + at;
        int n = p.kind == HTTP_PIECE_DROP ? (int)p.bytes : os_send(c->os, data, limit(p.bytes));
        n = MAX(n, 0);  // receive() sees a broken connection
        http_conn_tx_done(&c->http, n);
        c->tx_out += p.kind == HTTP_PIECE_OWN ? 0 : n;
        if (!n)
            return;
        moved = true;
    }
}

static void round_of(conn_t *c) {
    if (c->connects) {
        int e = os_connected(c->os);
        c->connects = e == OS_LATER;
        if (e == OS_REFUSED || e == OS_BROKEN)
            over(c, e == OS_REFUSED ? ECONNREFUSED : ECONNRESET, true);
        if (e)
            return;
    }
    receive(c);
    if (c->os < 0)
        return;
    transmit(c);
    switch (http_conn_poll(&c->http, os_ms(), c->rx.end - c->rx_out < RX)) {
    case HTTP_GO:
        break;
    case HTTP_END:
        if (!c->fin_sent)
            os_end(c->os);
        c->fin_sent = true;
        break;
    case HTTP_CLOSE:  // as net_finish() of the chip
        if (!os_unacked(c->os))
            over(c, 0, false);
        break;
    case HTTP_RESET:
        over(c, c->http.error ? errno_of(c->http.error) : 0, true);
        break;
    }
}

static void make_room(void) {  // closes the connection that has waited longest for a request
    conn_t *oldest = NULL;
    uint32_t now = os_ms();
    for (conn_t *c = conns; c < conns + CONNECTIONS; c++)
        if (c->used && c->os >= 0 && !c->open && http_conn_idle(&c->http) &&
            now - c->http.since > EVICT_MS && !os_unacked(c->os) &&
            (!oldest || now - c->http.since > now - oldest->http.since))
            oldest = c;
    if (oldest)
        over(oldest, 0, false);
}

static bool all_used(void) {
    for (int i = 0; i < CONNECTIONS; i++)
        if (!conns[i].used)
            return false;
    return true;
}

static void chip(void) {
    moved = false;
    for (conn_t *c = conns; c < conns + CONNECTIONS; c++)
        if (c->used && c->os >= 0)
            round_of(c);
    if (listener < 0)
        return;
    if (all_used())
        make_room();  // a real driver would do so only if somebody waits
    int os = all_used() ? OS_LATER : os_accept(listener);
    if (os >= 0)
        http_conn_serve(&take_free(os)->http, os_ms());
}

static void work(void) {
    chip();
    if (!moved)
        os_wait();
}

// ---- The Pico -----------------------------------------------------------------------------------

static conn_t *conn_of(int fd) {
    conn_t *c = fd >= FIRST_FD && fd < FIRST_FD + CONNECTIONS ? &conns[fd - FIRST_FD] : NULL;
    return c && c->open ? c : NULL;
}

static int error_of(const conn_t *c) {
    return c->error ? c->error : c->http.error ? errno_of(c->http.error) : 0;
}

static void read_head(conn_t *c, bool request, http_head_t *head) {
    uint32_t bytes = c->http.in.head_out;
    for (uint32_t i = 0; head && i < bytes; i++)
        head->text[i] = c->rx_data[(c->rx_out + i) % RX];
    c->rx_out += bytes;
    if (!head)
        return;
    const char *p = head->text;
    head->length = c->http.in.length;
    head->method = head->path = head->query = NULL;
    if (request) {
        head->method = p;
        head->path = p += strlen(p) + 1;
        head->query = p += strlen(p) + 1;
        p += strlen(p) + 1;
    }
    head->headers = p;
}

static uint32_t add_text(conn_t *c, const char *text, uint32_t bytes) {
    return cyw_send(FIRST_FD + (c - conns), text, bytes, 0) == (int)bytes;
}

int http_open(const char *method, const char *url, const char *headers, int32_t length) {
    http_url_t u;
    char name[256];
    int e = http_url_parse(url, &u);
    if (!e && u.tls)
        e = EPROTONOSUPPORT;
    if (e || !http_lines_valid(headers) || u.name_bytes >= sizeof name)
        return fail(e ? e : EINVAL);
    memcpy(name, u.host, u.name_bytes);
    name[u.name_bytes] = 0;
    bool no_slash = *u.path != '/';
    uint32_t header_bytes = headers ? strlen(headers) : 0;
    int os = os_connect(name, u.port);
    if (os < 0)
        return fail(ENOENT);
    conn_t *c = take_free(os);
    if (!c) {
        os_close(os, true);
        return fail(ENFILE);
    }
    e = http_conn_request(&c->http, os_ms(), method, length, no_slash + u.path_bytes, u.host_bytes,
                          header_bytes);
    if (e) {
        over(c, 0, true);
        return fail(errno_of(e));
    }
    c->open = c->connects = true;
    if (!(add_text(c, "/", no_slash) && add_text(c, u.path, u.path_bytes) &&
          add_text(c, u.host, u.host_bytes) && add_text(c, headers, header_bytes))) {
        e = errno;
        cyw_closesocket(FIRST_FD + (c - conns));
        return fail(e);
    }
    return FIRST_FD + (c - conns);
}

int http_status(int fd, http_head_t *head) {
    conn_t *c = conn_of(fd);
    if (!c || c->http.server || c->http.accepted)
        return fail(c ? EINVAL : EBADF);
    for (;; work()) {
        if (http_conn_ready(&c->http))
            break;
        if (c->os < 0)
            return fail(error_of(c));
        if (c->nonblocking)
            return chip(), fail(EAGAIN);
    }
    http_conn_accept(&c->http);
    read_head(c, false, head);
    return c->http.in.status;
}

int http_listen(uint16_t port) {
    listener = os_listen(&port);
    driver_port = port;
    return listener < 0 ? fail(EADDRINUSE) : LISTEN_FD;
}

int http_accept(int fd, http_head_t *head) {
    if (fd != LISTEN_FD)
        return fail(EBADF);
    for (;; work()) {
        for (conn_t *c = conns; c < conns + CONNECTIONS; c++) {
            if (!c->used || c->os < 0 || !c->http.server || c->open || !http_conn_ready(&c->http))
                continue;
            http_conn_accept(&c->http);
            c->open = true;
            read_head(c, true, head);
            return FIRST_FD + (c - conns);
        }
        if (listener_nonblocking)
            return chip(), fail(EAGAIN);
    }
}

int http_reply(int fd, int status, const char *type, int32_t length, const char *headers) {
    conn_t *c = conn_of(fd);
    if (!c)
        return fail(EBADF);
    uint32_t type_bytes = type ? strlen(type) : 0, header_bytes = headers ? strlen(headers) : 0;
    if (!http_lines_valid(headers) || (type && !http_value_valid(type)) ||
        type_bytes + header_bytes > HTTP_HEAD_MAX)
        return fail(EINVAL);
    if (c->os < 0)
        return fail(error_of(c) ? error_of(c) : EPIPE);
    int e = http_conn_reply(&c->http, status, length, type_bytes, header_bytes);
    if (e)
        return fail(errno_of(e));
    return add_text(c, type, type_bytes) && add_text(c, headers, header_bytes) ? 0 : -1;
}

int cyw_send(int fd, const void *data, size_t bytes, int flags) {
    conn_t *c = conn_of(fd);
    if (!c)
        return fail(EBADF);
    size_t sent = 0;
    while (sent < bytes) {
        if (error_of(c) || c->os < 0)
            return fail(error_of(c) ? error_of(c) : EPIPE);
        uint32_t at = c->tx_in % TX,
                 n = MIN(MIN(TX - (c->tx_in - c->tx_out), TX - at), bytes - sent);
        memcpy(c->tx_data + at, (const char *)data + sent, n);
        c->tx_in += n;
        sent += n;
        if (!n && (c->nonblocking || flags & MSG_DONTWAIT))
            return chip(), sent ? (int)sent : fail(EAGAIN);
        if (!n)
            work();
    }
    return sent;
}

int cyw_recv(int fd, void *data, size_t bytes, int flags) {
    conn_t *c = conn_of(fd);
    if (!c || !c->http.accepted)
        return fail(c ? EINVAL : EBADF);
    for (;; work()) {
        uint32_t at = c->rx_out % RX, n = MIN(MIN(c->rx.out - c->rx_out, RX - at), bytes);
        if (n) {
            memcpy(data, c->rx_data + at, n);
            c->rx_out += n;
            return n;
        }
        if (http_conn_received(&c->http))
            return 0;
        if (error_of(c) || c->os < 0)
            return fail(error_of(c) ? error_of(c) : ECONNRESET);
        if (c->nonblocking || flags & MSG_DONTWAIT)
            return chip(), fail(EAGAIN);
    }
}

int cyw_shutdown(int fd, int how) {
    conn_t *c = conn_of(fd);
    if (!c || how != SHUT_WR)
        return fail(c ? EINVAL : EBADF);
    http_conn_end(&c->http);
    return 0;
}

int cyw_closesocket(int fd) {
    conn_t *c = conn_of(fd);
    if (!c)
        return fail(EBADF);
    c->open = false;
    if (c->os < 0)
        c->used = false;
    else
        http_conn_close(&c->http);
    c->rx_out = c->rx.out;
    return 0;
}

int cyw_nonblock(int fd, bool on) {
    conn_t *c = conn_of(fd);
    if (fd != LISTEN_FD && !c)
        return fail(EBADF);
    *(c ? &c->nonblocking : &listener_nonblocking) = on;
    return 0;
}
