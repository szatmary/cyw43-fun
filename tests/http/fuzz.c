// SPDX-License-Identifier: MIT
// Random tests of the engine without sockets: fuzz SEED ROUNDS. Ends with an assertion at the first
// failure.
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "pc.h"
#include "cyw_http.h"
#include "http_args.h"
#include "http_conn.h"

enum { RING = 4096, TEXT = 3000 };

static uint32_t below(uint32_t n) {
    return n ? (uint32_t)rand() % n : 0;
}

// ---- Receiving: the same result however the bytes arrive ----------------------------------------

static const char *const seeds[] = {
    "GET /a%20b/c?d=e HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, close\r\n\r\nGET / "
    "HTTP/1.0\r\n\r\n",
    "POST http://host/p HTTP/1.1\r\nHost: x\r\nContent-Length: 12\r\nExpect: "
    "100-continue\r\n\r\nhello, world",
    "POST / HTTP/1.1\r\nhost:x\r\nTransfer-Encoding: "
    "chunked\r\n\r\n5;a=b\r\nhello\r\n0A\r\n0123456789\r\n0\r\nT: 1\r\n\r\n",
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX:  a  b  \r\n\r\nhello",
    "HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 \r\nTransfer-Encoding: "
    "chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    "HTTP/1.0 404 Not Found\r\nServer: y\r\n\r\nuntil the end",
};
static const char *const pieces[] = {"\r\n",
                                     "\r\n\r\n",
                                     "\r",
                                     "\n",
                                     " ",
                                     "\t",
                                     ":",
                                     "%00",
                                     "%2e%2e/",
                                     "/../",
                                     "/.",
                                     "0",
                                     "ffffffff\r\n",
                                     "Content-Length: 3\r\n",
                                     "Transfer-Encoding: chunked\r\n",
                                     "Content-Encoding: gzip\r\n",
                                     "Content-Encoding:deflate \r\n",
                                     "x-gzip",
                                     "identity",
                                     "99999999999",
                                     "HTTP/1.1",
                                     "HEAD ",
                                     "Host: a\r\n",
                                     ";",
                                     ",",
                                     "close",
                                     "\x80"};

static size_t mutate(char *text) {
    size_t n = strlen(strcpy(text, seeds[below(sizeof seeds / sizeof seeds[0])]));
    for (int k = below(6); k > 0; k--) {
        size_t at = below(n + 1), cut = below(4) ? 0 : below(n - at + 1);
        const char *add = pieces[below(sizeof pieces / sizeof pieces[0])];
        size_t bytes = below(3) ? strlen(add) : 0;
        if (n - cut + bytes > TEXT)
            continue;
        memmove(text + at + bytes, text + at + cut, n - at - cut);
        memcpy(text + at, add, bytes);
        n += bytes - cut;
        if (n && !below(3))
            text[below(n)] = rand();
    }
    return n;
}

static void feed(http_in_t *in, const char *text, size_t bytes, uint32_t most, char *result,
                 size_t *size) {
    static char data[RING];
    uint32_t start = rand();
    http_ring_t r = {data, RING, start, start, start};
    size_t at = 0;
    while (at < bytes && (in->phase == HTTP_IN_HEAD || in->phase == HTTP_IN_BODY)) {
        uint32_t n = 1 + below(most);
        for (; n && at < bytes; n--)
            data[r.end++ % RING] = text[at++];
        uint32_t out = r.out, from = r.in;
        http_in(in, &r);
        assert((int32_t)(r.out - out) <= (int32_t)(r.in - from) && r.in - from <= r.end - from);
        assert(in->phase == HTTP_IN_DONE || in->phase == HTTP_IN_BAD || r.in == r.end);
        if (r.in == r.end)
            r.in = r.end = r.out;  // as http_conn_rx() does
    }
    *size = r.out - start;
    for (size_t i = 0; i < *size; i++)
        result[i] = data[(start + i) % RING];
}

static void check_list(const http_in_t *in, const char *list) {  // what the Pico relies on
    size_t at = 0, texts = 0;
    if (in->kind == HTTP_REQUEST)
        for (; texts < 3; texts++)
            at += strlen(list + at) + 1;
    while (list[at]) {
        for (int i = 0; i < 2; i++)
            at += strlen(list + at) + 1;
        assert(at < in->head_out);
    }
    assert(at + 1 == in->head_out && at < HTTP_HEAD_MAX);
}

static void receiving(void) {
    static char text[TEXT + 20], a[RING], b[RING];
    size_t bytes = mutate(text), a_size, b_size;
    http_in_t one, other;
    int kind = below(3);
    http_in_start(&one, kind);
    http_in_start(&other, kind);
    feed(&one, text, bytes, bytes, a, &a_size);
    feed(&other, text, bytes, below(3) ? 1 : 20, b, &b_size);
    assert(one.phase == other.phase && one.status == other.status && one.length == other.length);
    assert(one.coding == other.coding && one.coding <= HTTP_CODING_OTHER);
    assert(a_size == b_size && !memcmp(a, b, a_size));
    if (one.phase == HTTP_IN_BODY || one.phase == HTTP_IN_DONE)
        check_list(&one, a);
}

// ---- A client and a server connected to each other ----------------------------------------------

typedef struct {
    http_conn_t http;
    http_ring_t rx;
    uint32_t rx_out;
    char data[RING];
    const char *give;  // what the application still sends
    uint32_t give_bytes;
    uint32_t ring;  // of it is in the ring
    char got[2 * RING];
    uint32_t got_bytes;
} side_t;

static bool move(side_t *from, side_t *to) {
    uint32_t more = below(from->give_bytes - from->ring + 1);
    from->ring += more;
    if (from->ring == from->give_bytes && !from->http.ended)
        http_conn_end(&from->http);
    http_piece_t p = http_conn_tx(&from->http, from->ring);
    if (p.kind == HTTP_PIECE_NONE)
        return more;
    assert(p.bytes && (p.kind == HTTP_PIECE_OWN || p.bytes <= from->ring));
    uint32_t room = RING - (to->rx.end - to->rx_out), n = below(p.bytes + 1);
    n = p.kind == HTTP_PIECE_DROP || n <= room ? n : room;
    const char *data = p.kind == HTTP_PIECE_OWN ? p.data : from->give;
    for (uint32_t i = 0; i < n && p.kind != HTTP_PIECE_DROP; i++)
        to->data[to->rx.end++ % RING] = data[i];
    if (p.kind != HTTP_PIECE_OWN) {
        from->give += n;
        from->give_bytes -= n;
        from->ring -= n;
    }
    http_conn_tx_done(&from->http, n);
    return true;
}

static void take(side_t *s) {
    http_conn_rx(&s->http, &s->rx);
    if (!http_conn_ready(&s->http) && !s->http.accepted)
        return;
    http_conn_accept(&s->http);
    for (uint32_t n = below(s->rx.out - s->rx_out + 1); n; n--)
        s->got[s->got_bytes++] = s->data[s->rx_out++ % RING];
}

static void begin(side_t *s) {
    uint32_t start = rand();
    s->rx = (http_ring_t){s->data, RING, start, start, start};
    s->rx_out = start;
    s->got_bytes = s->ring = 0;
}

static uint32_t body(char *to) {
    uint32_t n = below(4) ? below(3000) : 0;
    for (uint32_t i = 0; i < n; i++)
        to[i] = rand();
    return n;
}

static void talking(void) {
    static side_t client, server;
    static char question[RING], answer[RING];
    begin(&client);
    begin(&server);
    http_conn_serve(&server.http, 0);
    for (int request = 0; request < 3; request++) {
        bool head = !below(4);
        uint32_t lead = strlen(strcpy(question, "/a?bhostX: 1\r\n")), sent = body(question + lead);
        int32_t length = below(2) ? -1 : (int32_t)sent;
        begin(&client);  // a new connection for the client, the old one for the server
        assert(!http_conn_request(&client.http, 0, head ? "HEAD" : "PUT", length, 4, 4, 6));
        client.give = question;
        client.give_bytes = lead + sent;
        server.give_bytes = server.ring = server.got_bytes = 0;
        uint32_t start = strlen(strcpy(answer, "a/bY: 2\r\n")), replied = body(answer + start);
        bool answers = false;
        for (int k = 0;
             !answers || !http_conn_received(&client.http) || client.rx_out != client.rx.out; k++) {
            assert(k < 100000 && !client.http.error && !server.http.error);
            move(&client, &server);
            take(&server);
            if (!answers && http_conn_received(&server.http) && server.rx_out == server.rx.out) {
                answers = true;
                assert(!http_conn_reply(&server.http, 200, below(2) ? -1 : (int32_t)replied, 3, 6));
                server.give = answer;
                server.give_bytes = start + replied;
            }
            if (answers)
                move(&server, &client);
            take(&client);
        }
        assert(server.got_bytes == server.http.in.head_out + sent);
        assert(!memcmp(server.got + server.http.in.head_out, question + lead, sent));
        uint32_t expected = head ? 0 : replied;
        assert(client.got_bytes == client.http.in.head_out + expected);
        assert(!memcmp(client.got + client.http.in.head_out, answer + start, expected));
        assert(http_conn_poll(&client.http, 0, true) == HTTP_CLOSE);
        while (server.give_bytes)  // after HEAD
            move(&server, &client);
        http_conn_tx(&server.http, 0);
        http_conn_close(&server.http);
        // The client always asks for the end
        assert(!server.http.keep && http_conn_poll(&server.http, 0, true) == HTTP_END);
        http_conn_serve(&server.http, 0);
        begin(&server);
    }
}

// ---- Any calls in any order: no wrong access, and it always ends
// ---------------------------------

static void chaos(void) {
    static char text[TEXT + 20], data[RING];
    http_conn_t c;
    uint32_t start = rand(), now = rand(), rx_out = start, ready = 0;
    http_ring_t r = {data, RING, start, start, start};
    size_t bytes = mutate(text), at = 0;
    if (below(3))
        http_conn_serve(&c, now);
    else
        assert(!http_conn_request(&c, now, "GET", below(50) - 1, 3, 4, below(9)));
    bool closed = false, ended = false;
    for (int k = 0;; k++) {
        assert(k < 1000);
        if (k > 100 && !closed)
            http_conn_close(&c), closed = true;
        for (uint32_t n = below(60); n && at < bytes && r.end - rx_out < RING; n--)
            data[r.end++ % RING] = text[at++];
        http_conn_rx(&c, &r);
        assert(r.out - rx_out <= r.end - rx_out && r.end - rx_out <= RING);
        if (!ended && at == bytes && r.in == r.end && !below(20))
            http_conn_rx_end(&c), ended = true;
        if (!closed && http_conn_ready(&c))
            http_conn_accept(&c);
        if (!closed && c.accepted && c.server && !below(4) &&
            !http_conn_reply(&c, 200, below(40) - 1, below(9), below(9)))
            ready += below(50);
        if (!closed && !below(30))
            http_conn_close(&c), closed = true;
        rx_out = closed ? r.out : c.accepted ? rx_out + below(r.out - rx_out + 1) : rx_out;
        ready += closed ? 0 : below(3);
        http_piece_t p = http_conn_tx(&c, ready);
        assert(!p.bytes == (p.kind == HTTP_PIECE_NONE));
        if (p.kind != HTTP_PIECE_NONE) {
            uint32_t n = below(p.bytes + 1);
            assert(p.kind == HTTP_PIECE_OWN || p.bytes <= ready);
            assert(p.kind != HTTP_PIECE_OWN || (p.data && strnlen(p.data, p.bytes) == p.bytes));
            ready -= p.kind == HTTP_PIECE_OWN ? 0 : n;
            http_conn_tx_done(&c, n);
        }
        now += below(2000);
        http_want_t want = http_conn_poll(&c, now, r.end - rx_out < RING);
        if (want == HTTP_CLOSE || want == HTTP_RESET)
            return;
        if (closed && c.server && !c.closed)
            closed = false;  // the next request
    }
}

// ---- Texts of the application
// ---------------------------------------------------------------------

static void texts(void) {
    static const char *const urls[] = {"http://a.b:80/c?d#e", "http://1.2.3.4", "https://x/",
                                       "http://[::1]/", "http://a?b"};
    static const char *const forms[] = {"a=b&c=%41%42+d", "v=%0", "c", "=&&c=%00", "c=1&c=2"};
    char url[64] = {0}, form[64] = {0}, value[8];
    http_url_t u;
    strcpy(url, urls[below(5)]);
    strcpy(form, forms[below(5)]);
    for (int k = below(3); k > 0; k--) {
        url[below(strlen(url) + 1)] = 1 + below(127);
        size_t n = strlen(form);
        if (n)
            form[below(n)] = 1 + below(255);
    }
    if (!http_url_parse(url, &u)) {
        assert(u.name_bytes && u.name_bytes <= u.host_bytes && u.port);
        assert(u.path + u.path_bytes <= url + strlen(url) && !memchr(u.path, ' ', u.path_bytes));
    }
    int n = http_form_value(form, "c", value, below(sizeof value + 1));
    assert(n < (int)sizeof value && (n < 0 || (int)strlen(value) == n));
    http_lines_valid(form);
}

int main(int count, char **args) {
    assert(count == 3);
    srand(atoi(args[1]));
    for (int i = atoi(args[2]); i > 0; i--) {
        receiving();
        chaos();
        texts();
        if (i % 16 == 0)
            talking();
    }
    printf("ok\n");
    return 0;
}
