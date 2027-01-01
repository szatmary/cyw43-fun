// SPDX-License-Identifier: MIT
// HTTP between TCP and the rings: drives the engine in ../http/http_conn.c.
#include "net.h"
#include "../http/http_config.h"
#include "../http/http_conn.h"

_Static_assert(HTTP_HEAD_MAX <= CYW_NET_RX_BYTES, "HTTP_HEAD_MAX needs room in the receive ring");

enum { RUNS = 12 };

static struct {
    http_conn_t conn;
    http_ring_t rx;
    uint32_t read;    // the Pico reads from here on when it gets the next request
    uint32_t tx_end;  // the Pico wrote up to here before it closed the last request
    bool told_end;
    // What lwIP has, in order: pieces of the ring and of the engine. Tells which part of the ring is free again
    struct {
        uint32_t bytes;
        http_piece_kind_t kind;
    } runs[RUNS];
    uint32_t first, count;
} web[CYW_NET_SOCKETS];

static void start(int i) {
    memset(&web[i], 0, sizeof web[i]);
    uint32_t rx = status[i].rx_in;
    web[i].rx = (http_ring_t){(char *)rings[i].rx, CYW_NET_RX_BYTES, rx, rx, rx};
    web[i].read = rx;
    web[i].tx_end = sockets[i].tx_given;
    tcp_nagle_disable(sockets[i].tcp);
}

static void accepted(int i) {
    start(i);
    http_conn_serve(&web[i].conn, cyw_time_ms());
}

static void received(int i, struct pbuf *b) {
    http_ring_t *r = &web[i].rx;
    uint32_t at = r->end % r->size, n = b->tot_len, first = LWIP_MIN(n, r->size - at);
    pbuf_copy_partial(b, r->data + at, first, 0);
    if (n > first)
        pbuf_copy_partial(b, r->data, n - first, first);
    r->end += n;
}

// ---- Sending ------------------------------------------------------------------------------------

static void drops_over(int i) {
    while (web[i].count && web[i].runs[web[i].first].kind == HTTP_PIECE_DROP) {
        status[i].tx_out += web[i].runs[web[i].first].bytes;
        web[i].first = (web[i].first + 1) % RUNS;
        web[i].count--;
    }
}

static void sent(int i, uint32_t bytes) {
    while (bytes) {
        uint32_t first = web[i].first, n = LWIP_MIN(bytes, web[i].runs[first].bytes);
        if (web[i].runs[first].kind == HTTP_PIECE_RING)
            status[i].tx_out += n;
        web[i].runs[first].bytes -= n;
        bytes -= n;
        if (!web[i].runs[first].bytes) {
            web[i].first = (first + 1) % RUNS;
            web[i].count--;
        }
        drops_over(i);
    }
}

static void add_run(int i, http_piece_kind_t kind, uint32_t bytes) {
    uint32_t last = (web[i].first + web[i].count - 1) % RUNS;
    if (web[i].count && web[i].runs[last].kind == kind) {
        web[i].runs[last].bytes += bytes;
        return;
    }
    last = (web[i].first + web[i].count++) % RUNS;
    web[i].runs[last].kind = kind;
    web[i].runs[last].bytes = bytes;
}

static void transmit(int i) {
    bool moved = false;
    while (web[i].count < RUNS) {
        uint32_t ready = (sockets[i].owned ? pico[i].tx_in : web[i].tx_end) - sockets[i].tx_given;
        http_piece_t p = http_conn_tx(&web[i].conn, ready);
        if (p.kind == HTTP_PIECE_NONE)
            break;
        uint32_t n = p.bytes, at = sockets[i].tx_given % CYW_NET_TX_BYTES;
        if (p.kind != HTTP_PIECE_DROP)
            n = LWIP_MIN(n, tcp_sndbuf(sockets[i].tcp));
        if (p.kind == HTTP_PIECE_RING)
            n = LWIP_MIN(n, CYW_NET_TX_BYTES - at);
        if (p.kind == HTTP_PIECE_OWN)
            n = n && net_write(i, p.data, n, TCP_WRITE_FLAG_COPY | TCP_WRITE_FLAG_MORE) ? n : 0;
        else if (p.kind == HTTP_PIECE_RING)
            n = n && net_write(i, rings[i].tx + at, n, n < ready ? TCP_WRITE_FLAG_MORE : 0) ? n : 0;
        http_conn_tx_done(&web[i].conn, n);
        if (!n)
            break;
        add_run(i, p.kind, n);
        if (p.kind != HTTP_PIECE_OWN)
            sockets[i].tx_given += n;
        moved = true;
    }
    drops_over(i);
    if (moved)
        tcp_output(sockets[i].tcp);
}

// ---- Rounds -------------------------------------------------------------------------------------

static int error_of(const http_conn_t *c) {
    switch (c->error) {
    case 0: return NET_OK;
    case HTTP_E_TIMEOUT: return NET_E_TIMEOUT;
    case HTTP_E_CUT: return NET_E_RESET;
    case HTTP_E_PROTOCOL: return NET_E_PROTOCOL;
    case HTTP_E_TOO_BIG: return NET_E_TOO_BIG;
    default: return NET_E_ARGUMENT;
    }
}

// Turns what was received into what the Pico reads
static void receive(int i) {
    http_conn_t *c = &web[i].conn;
    http_conn_rx(c, &web[i].rx);
    if (sockets[i].end_received && !web[i].told_end && web[i].rx.in == web[i].rx.end) {
        web[i].told_end = true;
        http_conn_rx_end(c);
    }
    bool ready = http_conn_ready(c);
    if (c->closed || !(ready || c->accepted))
        return;
    status[i].head = c->in.head_out;
    status[i].length = c->in.length;
    status[i].reply = c->in.status;
    status[i].rx_start = web[i].read;
    publish();
    status[i].rx_in = web[i].rx.out;
    status[i].error = error_of(c);
    publish();
    status[i].eof = http_conn_received(c);
    if (ready && !sockets[i].owned)
        status[i].parent = sockets[i].listener;
}

static void go_round(int i) {
    http_conn_t *c = &web[i].conn;
    receive(i);
    transmit(i);
    uint32_t room = CYW_NET_RX_BYTES - (web[i].rx.end - (sockets[i].owned ? pico[i].rx_out : web[i].read));
    net_window(i, room);
    switch (http_conn_poll(c, cyw_time_ms(), room)) {
    case HTTP_GO:
        break;
    case HTTP_END:
        net_end(i);
        break;
    case HTTP_CLOSE:
        net_finish(i, false);
        break;
    case HTTP_RESET:
        net_give_up(i, error_of(c));
        break;
    }
}

static int gone(int i, int error) {
    http_conn_t *c = &web[i].conn;
    receive(i);
    if (http_conn_received(c))
        return NET_OK;
    return c->error ? error_of(c) : error ? error : NET_E_RESET;
}

static void take(int i) {
    http_conn_accept(&web[i].conn);
}

static void end(int i) {
    http_conn_end(&web[i].conn);
}

static void closed(int i) {
    http_conn_t *c = &web[i].conn;
    web[i].tx_end = pico[i].tx_in;
    web[i].read = web[i].rx.out;  // the rest of the body is skipped
    status[i].eof = false;
    status[i].head = 0;
    http_conn_close(c);
    if (!sockets[i].listener)
        c->keep = false;  // nobody waits for another request
}

static uint32_t spare(int i) {
    return http_conn_idle(&web[i].conn) ? cyw_time_ms() - web[i].conn.since + 1 : 0;
}

static const net_protocol_t http = {accepted, received, sent, go_round, take, end, closed, gone, spare};

// ---- Calls of the Pico --------------------------------------------------------------------------

CYW_CALL(int, http_serve, uint32_t i) {  // before listen()
    if (!net_used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    sockets[i].protocol = &http;
    return NET_OK;
}

// The texts go into the send ring after this, in the order of net_request_t, then the body
CYW_CALL(int, http_request, uint32_t i, const net_request_t *q) {
    if (!net_used(i) || status[i].state != NET_OPEN)
        return NET_E_STATE;
    start(i);
    if (http_conn_request(&web[i].conn, cyw_time_ms(), q->method, q->length, q->path, q->host, q->headers))
        return NET_E_ARGUMENT;
    sockets[i].protocol = &http;
    int e = net_connect(i, q->ip, q->port);
    if (e == NET_OK)
        status[i].state = NET_CONNECTED;  // the Pico can send at once
    return e;
}

CYW_CALL(int, http_take, uint32_t i) {  // the reply, when status.head is not 0
    if (!net_used(i) || sockets[i].protocol != &http || !http_conn_ready(&web[i].conn))
        return NET_E_STATE;
    http_conn_accept(&web[i].conn);
    return NET_OK;
}

// Then the type and the other headers go into the send ring, and the body
CYW_CALL(int, http_reply, uint32_t i, uint32_t code, int32_t length, uint32_t type_and_headers) {
    if (!net_used(i) || sockets[i].protocol != &http || status[i].state != NET_CONNECTED)
        return NET_E_STATE;
    http_conn_t *c = &web[i].conn;
    int e = http_conn_reply(c, code, length, type_and_headers >> 16, type_and_headers & 0xffff);
    return !e ? NET_OK : c->error ? error_of(c) : NET_E_ARGUMENT;
}
