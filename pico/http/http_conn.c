// SPDX-License-Identifier: MIT
#include "http_conn.h"
#include <stddef.h>
#include <string.h>
#include "http_config.h"

enum { WAITS, TEXT, BODY = TEXT + HTTP_TEXTS, SENT };  // stage

static const char interim[] = "HTTP/1.1 100 Continue\r\n\r\n";

// ---- Texts of our own ---------------------------------------------------------------------------

static void own(http_conn_t *c, const char *text) {
    c->own = text;
    c->own_left = strlen(text);
}

static char *add(char *to, const char *text) {
    size_t n = strlen(text);
    memcpy(to, text, n + 1);
    return to + n;
}

static char *add_number(char *to, uint32_t n, uint32_t base) {
    char digits[10];
    int count = 0;
    do {
        digits[count++] = "0123456789abcdef"[n % base];
        n /= base;
    } while (n);
    while (count)
        *to++ = digits[--count];
    *to = 0;
    return to;
}

static const char *reason(int status) {
    static const struct {
        uint16_t status;
        const char *text;
    } all[] = {
        {200, "OK"},
        {201, "Created"},
        {202, "Accepted"},
        {204, "No Content"},
        {207, "Multi-Status"},
        {301, "Moved Permanently"},
        {302, "Found"},
        {303, "See Other"},
        {304, "Not Modified"},
        {307, "Temporary Redirect"},
        {400, "Bad Request"},
        {401, "Unauthorized"},
        {403, "Forbidden"},
        {404, "Not Found"},
        {405, "Method Not Allowed"},
        {408, "Request Timeout"},
        {409, "Conflict"},
        {413, "Content Too Large"},
        {414, "URI Too Long"},
        {415, "Unsupported Media Type"},
        {417, "Expectation Failed"},
        {429, "Too Many Requests"},
        {431, "Request Header Fields Too Large"},
        {470, "Connection Authorization Required"},  // of HomeKit
        {500, "Internal Server Error"},
        {501, "Not Implemented"},
        {503, "Service Unavailable"},
        {505, "HTTP Version Not Supported"},
    };

    for (unsigned i = 0; i < sizeof all / sizeof all[0]; i++)
        if (all[i].status == status)
            return all[i].text;
    return "";  // the text is optional
}

static char *add_length(const http_conn_t *c, char *to) {
    if (c->length < 0)
        return add(to, "Transfer-Encoding: chunked\r\n");
    return add(add_number(add(to, "Content-Length: "), c->length, 10), "\r\n");
}

// The start of a reply, up to where the texts of the application begin
static char *start_reply(http_conn_t *c, int status) {
    char *to = c->buffer;
    if (c->own_left && c->own_left < sizeof interim - 1) {  // "100 Continue" is half sent
        memcpy(to, c->own, c->own_left);
        to += c->own_left;
    }
    to = add(add_number(add(to, "HTTP/1.1 "), status, 10), " ");
    to = add(add(to, reason(status)), "\r\n");
    bool to_end =
        c->length < 0 && !c->in.http11;  // HTTP/1.0 has no chunks: the connection ends the body
    if (status != 204 && status != 304 && !to_end)
        to = add_length(c, to);
    return c->keep ? to : add(to, "Connection: close\r\n");
}

// What stands between the texts of the application
static void after_text(http_conn_t *c, int i) {
    if (c->server) {
        own(c, i == 1 || (i == 0 && c->typed) ? "\r\n" : "");
    } else if (i == 1) {
        char *to = add(c->buffer, "\r\n");
        if (c->length)
            to = add_length(c, to);
        add(to, "Connection: close\r\n");
        own(c, c->buffer);
    } else {
        own(c, i == 0 ? " HTTP/1.1\r\nHost: " : "\r\n");
    }
}

// ---- Start --------------------------------------------------------------------------------------

static void start(http_conn_t *c, bool server, uint32_t now) {
    memset(c, 0, offsetof(http_conn_t, buffer));
    c->server = server;
    c->since = now;
    http_in_start(&c->in, HTTP_REQUEST);
}

void http_conn_serve(http_conn_t *c, uint32_t now) {
    start(c, true, now);
}

int http_conn_request(http_conn_t *c, uint32_t now, const char *method, int32_t length,
                      uint16_t path, uint16_t host, uint16_t headers) {
    enum { METHOD_MAX = 16 };

    size_t n = 0;
    while (n <= METHOD_MAX && http_is_token(method[n]))
        n++;
    if (!n || n > METHOD_MAX || method[n] || !path || !host || length < -1)
        return HTTP_E_ARGUMENT;
    start(c, false, now);
    http_in_start(&c->in, strcmp(method, "HEAD") ? HTTP_REPLY : HTTP_REPLY_TO_HEAD);
    c->length = length;
    c->texts[0] = path;
    c->texts[1] = host;
    c->texts[2] = headers;
    c->stage = TEXT;
    c->progress = true;
    add(add(c->buffer, method), " ");
    own(c, c->buffer);
    return 0;
}

// ---- Errors -------------------------------------------------------------------------------------

static void answer_alone(http_conn_t *c, int status) {  // without the application
    c->answered = true;
    c->keep = false;
    c->length = 0;
    add(start_reply(c, status), "\r\n");
    own(c, c->buffer);
    c->stage = SENT;
}

static void fail(http_conn_t *c, http_error_t error, int status) {
    if (!c->error)
        c->error = error;
    c->in.phase = HTTP_IN_BAD;  // what still comes is thrown away
    if (!c->server || c->answered) {
        c->broken = true;
        return;
    }
    answer_alone(c, status);
    if (!c->accepted)
        c->closed = true;
}

// ---- Receiving ----------------------------------------------------------------------------------

static void receive(http_conn_t *c, http_ring_t *r) {
    bool over = c->in.phase == HTTP_IN_DONE;
    if (over && c->server && (c->keep || !c->answered))
        return;  // what follows is the next request
    if (over || c->in.phase == HTTP_IN_BAD) {
        r->in = r->end;
        return;
    }
    uint32_t was = r->in;
    bool head = c->in.phase == HTTP_IN_HEAD;
    http_in(&c->in, r);
    c->progress |= r->in != was;
    c->body_bytes += head ? 0 : r->in - was;
    if (c->in.phase == HTTP_IN_BAD) {
        int status = c->in.status;
        fail(c, status == 413 || status == 414 || status == 431 ? HTTP_E_TOO_BIG : HTTP_E_PROTOCOL,
             status);
    } else if (head && c->in.phase == HTTP_IN_BODY && c->in.expects && c->in.http11) {
        own(c, interim);
    }
}

void http_conn_rx(http_conn_t *c, http_ring_t *r) {
    receive(c, r);
    if (r->in == r->end)
        r->in = r->end = r->out;  // the gap is free again
}

void http_conn_rx_end(http_conn_t *c) {
    c->peer_ended = true;
    bool idle = c->server && c->in.phase == HTTP_IN_HEAD;  // http_conn_poll() closes it
    if (idle || c->in.phase == HTTP_IN_BAD || http_in_end(&c->in))
        return;
    c->error = HTTP_E_CUT;
    c->broken |= !c->answered;  // a reply may still go out
}

// ---- Sending ------------------------------------------------------------------------------------

static http_piece_t offer(http_conn_t *c, http_piece_kind_t kind, uint32_t bytes) {
    c->piece = kind;
    return (http_piece_t){kind, bytes, kind == HTTP_PIECE_OWN ? c->own : NULL};
}

static uint32_t smaller(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

static void start_chunk(http_conn_t *c, uint32_t bytes) {  // 0 = the last one
    char *to = add(c->buffer, c->chunks ? "\r\n" : "");    // ends the one before
    to = add_number(to, bytes, 16);
    c->chunks = true;
    c->left = bytes;
    add(to, bytes ? "\r\n" : "\r\n\r\n");
    own(c, c->buffer);
}

// The next piece of the body, or NONE and maybe a new stage or a text of our own
static http_piece_t body(http_conn_t *c, uint32_t ready) {
    bool over = c->ended && !ready;
    if (c->discards) {
        if (over)
            c->stage = SENT;
        return offer(c, ready ? HTTP_PIECE_DROP : HTTP_PIECE_NONE, ready);
    }
    bool to_end = c->length < 0 && c->server && !c->in.http11;
    if (c->length < 0 && !to_end && !c->left) {
        if (ready || over)
            start_chunk(c, ready);
        if (over)
            c->stage = SENT;
        return offer(c, HTTP_PIECE_NONE, 0);
    }
    if (c->length >= 0 && !c->left) {
        c->stage = SENT;
        return offer(c, HTTP_PIECE_NONE, 0);
    }
    if (over) {
        c->stage = SENT;
        if (!to_end)
            fail(c, HTTP_E_LENGTH, 0);
        return offer(c, HTTP_PIECE_NONE, 0);
    }
    return offer(c, ready ? HTTP_PIECE_RING : HTTP_PIECE_NONE,
                 to_end ? ready : smaller(ready, c->left));
}

http_piece_t http_conn_tx(http_conn_t *c, uint32_t ready) {
    while (!c->broken) {
        if (c->own_left)
            return offer(c, HTTP_PIECE_OWN, c->own_left);
        if (c->stage == WAITS)
            break;
        if (c->stage == SENT) {
            if (ready && !c->error && !c->discards)
                c->error = HTTP_E_LENGTH;  // more than promised
            return offer(c, ready ? HTTP_PIECE_DROP : HTTP_PIECE_NONE, ready);
        }
        if (c->stage < BODY) {
            int i = c->stage - TEXT;
            if (c->texts[i] && c->ended && !ready) {
                fail(c, HTTP_E_LENGTH, 0);
                break;
            }
            if (c->texts[i])
                return offer(c, ready ? HTTP_PIECE_RING : HTTP_PIECE_NONE,
                             smaller(ready, c->texts[i]));
            after_text(c, i);
            c->stage++;
            c->left = c->length < 0 ? 0 : c->length;
            continue;
        }
        http_piece_t p = body(c, ready);
        if (p.kind != HTTP_PIECE_NONE || (!c->own_left && c->stage == BODY))
            return p;
    }
    return offer(c, HTTP_PIECE_NONE, 0);
}

void http_conn_tx_done(http_conn_t *c, uint32_t bytes) {
    c->refused = !bytes;
    c->progress |= bytes > 0;
    if (c->piece == HTTP_PIECE_OWN) {
        c->own += bytes;
        c->own_left -= bytes;
    } else if (c->piece == HTTP_PIECE_RING && c->stage < BODY) {
        c->texts[c->stage - TEXT] -= bytes;
    } else if (c->piece == HTTP_PIECE_RING) {
        c->left -= bytes;
    }
}

// ---- Time and end -------------------------------------------------------------------------------

static bool all_sent(const http_conn_t *c) {
    return c->stage == SENT && !c->own_left;
}

// A body that comes byte by byte would keep the connection for days
static bool too_slow(http_conn_t *c, uint32_t now, bool window) {
    bool before = c->in_body;
    c->in_body = c->server && c->in.phase == HTTP_IN_BODY;
    c->body_ms += before && window ? now - c->polled : 0;
    c->polled = now;
    if (!c->in_body)
        return false;
    if (c->body_ms < HTTP_RATE_MS)
        return false;
    bool slow = c->body_bytes < HTTP_RATE_BYTES;
    c->body_ms = c->body_bytes = 0;
    return slow;
}

static bool expired(http_conn_t *c, uint32_t now, bool window) {
    if (c->server &&
        c->in.phase == HTTP_IN_HEAD) {  // the whole head counts, or a slow one never ends
        bool started = c->in.head_in;
        if (started != c->started) {
            c->started = started;
            c->since = now;
        }
        return now - c->since >= (started ? HTTP_REQUEST_MS : HTTP_IDLE_MS);
    }
    if (too_slow(c, now, window))
        return true;
    bool their_turn = c->server || all_sent(c);
    bool receives = c->in.phase == HTTP_IN_HEAD || c->in.phase == HTTP_IN_BODY;
    if (c->progress || !(c->refused || (their_turn && receives && window)))
        c->since = now;
    c->progress = false;
    return now - c->since >= HTTP_STALL_MS;
}

static http_want_t finish(http_conn_t *c, uint32_t now) {  // the last reply is sent
    if (c->closed && !c->lingers) {
        c->lingers = true;
        c->since = now;
    }
    bool over = c->lingers && (c->peer_ended || now - c->since >= HTTP_LINGER_MS);
    return over ? HTTP_CLOSE : HTTP_END;
}

http_want_t http_conn_poll(http_conn_t *c, uint32_t now, bool window) {
    if (c->broken)
        return HTTP_RESET;
    if (!c->server && http_conn_received(c))
        return HTTP_CLOSE;
    if (c->server && all_sent(c)) {
        if (!c->keep)
            return finish(c, now);
        if (!c->closed)
            return HTTP_GO;
        bool peer_ended = c->peer_ended;
        http_conn_serve(c, now);
        c->peer_ended = peer_ended;
    }
    if (c->server && c->in.phase == HTTP_IN_HEAD && c->peer_ended)
        return HTTP_CLOSE;
    if (!expired(c, now, window))
        return HTTP_GO;
    if (http_conn_idle(c))
        return HTTP_CLOSE;
    fail(c, HTTP_E_TIMEOUT, 408);
    return c->broken ? HTTP_RESET : HTTP_GO;
}

// ---- Application --------------------------------------------------------------------------------

bool http_conn_ready(const http_conn_t *c) {
    return !c->error && !c->accepted && c->in.phase != HTTP_IN_HEAD;
}

void http_conn_accept(http_conn_t *c) {
    c->accepted = true;
}

int http_conn_reply(http_conn_t *c, int status, int32_t length, uint16_t type, uint16_t headers) {
    if (c->error)
        return c->error;
    if (!c->server || !c->accepted || c->answered || c->closed)
        return HTTP_E_STATE;
    bool none = status == 204 || status == 304;
    if (status < 200 || status > 599 || length < -1 || (none && length))
        return HTTP_E_ARGUMENT;
    c->answered = true;
    c->length = length;
    c->discards = c->in.head;
    // What is left of the body could be long or never come, so nothing can follow it
    bool to_end = length < 0 && !c->in.http11;
    c->keep = c->in.http11 && !c->in.close && !to_end && !c->crowded && http_conn_received(c);
    c->typed = type;
    c->texts[0] = type;
    c->texts[1] = headers;
    char *to = start_reply(c, status);
    if (type)
        add(to, "Content-Type: ");
    own(c, c->buffer);
    c->stage = TEXT;
    return 0;
}

void http_conn_end(http_conn_t *c) {
    c->ended = true;
}

void http_conn_close(http_conn_t *c) {
    c->ended = c->closed = c->in.mute = true;
    if (!c->server)
        c->broken |= !http_conn_received(c);
    else if (!c->answered)
        answer_alone(c, 500);
}

bool http_conn_idle(const http_conn_t *c) {
    return c->server && c->in.phase == HTTP_IN_HEAD && !c->in.head_in;
}
