// SPDX-License-Identifier: MIT
#include "tls_tight.h"
#include <string.h>
#include "../base/side.h"
#include "../tls/tls_record.h"
#include "clock.h"
#include "loop.h"
#include "tls_work.h"

enum {
    OUT_BYTES = TLS_BEFORE + 1024 + TLS_AFTER,  // for what we send in a handshake
    // Text of a received record. It stays in its packets until its end tells that it is genuine. Without tip_expect() nobody
    // keeps memory for the whole of it
    TEXT_MAX = TIP_RECORD ? TLS_RECORD_MAX : 4096,
    STARVES_MS = 5000,
};

struct net_tls {
    enum {
        CONNECTS,  // TCP does
        WAITS,     // for the clock, and for the handshake of another connection
        SHAKES,
        READY,
    } stage;
    bool more;              // it has stopped early, for the others
    bool peer_goodbye;
    bool asked;             // for a second handshake. There is none, and the answer has to say so
    int error;
    uint32_t begun;
    tls_peer_t peer;
    tls_reader_t reader;
    tls_keys_t writer;
    // Counts of received bytes: up to here the reader has them, and up to here their packets were given back
    uint32_t in, read;
    uint32_t start;           // of the last record that the reader has seen
    bool expects;             // it has asked for memory for this one
    bool starves;             // since then
    uint32_t starves_at;
    uint32_t text, text_end;  // what the Pico does not know yet of the last record with text. It is genuine if `sure`
    bool open, sure;          // open: there is some
    uint32_t ends[NET_RX_PLACES];  // of each place
};
// One for each socket: what a connection needs after its handshake are its keys and these counts. How many of them can get a
// record of 16 KB at the same time is a question of the pool, see tip_records()
static net_tls_t links[CYW_NET_SOCKETS];
_Static_assert(sizeof links[0].peer.name >= CYW_NET_NAME, "");
_Static_assert(NET_TLS_AROUND == TLS_BEFORE + TLS_AFTER && TIP_INSERT >= TLS_BEFORE + 2 + TLS_AFTER, "");
// Else a socket could wait for room with the rest of a block that is too small for a record
_Static_assert(TIP_SHARE_PARTS > 1, "");
_Static_assert(!TIP_RECORD || TIP_SHARE_PACKETS > 1, "the header can be in two segments, and only then we ask for memory");

net_tls_t *tls_open(uint32_t socket, const char *name, uint32_t trust) {
    net_tls_t *l = &links[socket];
    l->peer.socket = socket;
    l->peer.trust = trust;
    memcpy(l->peer.name, name, CYW_NET_NAME - 1);
    return l;
}

void tls_asks(net_tls_t *l, bool on) {
    l->peer.decides = on;
}

void tls_close(net_tls_t *l) {
    if (work.owner == l)
        work_end();
    memset(l, 0, sizeof *l);
    aead_forget();
}

void tls_again(net_tls_t *l) {
    tls_peer_t peer = l->peer;
    tls_close(l);
    l->peer = peer;
}

// ---- Handshake ----------------------------------------------------------------------------------

static bool shake_send(tip_socket_t *s) {
    size_t n;
    uint32_t room = 0;
    const uint8_t *from = br_ssl_engine_sendrec_buf(&work.client.eng, &n);
    room = from ? n : 0;
    uint8_t *to = from ? tip_space(s, &room) : NULL;
    if (!to)
        return false;
    n = least(n, room);
    memcpy(to, from, n);
    tip_written(s, n);
    work_run(br_ssl_engine_sendrec_ack, n);
    return true;
}

// Never goes over the end of a record, so what follows the last one of the handshake stays for the reader
static bool shake_take(tip_socket_t *s) {
    size_t room;
    uint8_t *to = br_ssl_engine_recvrec_buf(&work.client.eng, &room);
    if (!to || !s->rx)
        return false;
    uint32_t n = least(s->rx->bytes, room);
    memcpy(to, tip_piece_data(s->rx), n);
    tip_read(s, n);
    work_run(br_ssl_engine_recvrec_ack, n);
    return true;
}

static bool shake(net_tls_t *l, tip_socket_t *s) {  // true = done
    uint32_t start = cyw_time_us();
    for (;;) {
        l->more = cyw_time_us() - start > SIDE_SLICE_US;
        if (l->more || work_round())
            return false;
        if (br_ssl_engine_current_state(&work.client.eng) & BR_SSL_SENDAPP)
            return true;
        if (!shake_send(s) && !shake_take(s))
            break;
    }
    s->ack_now |= s->unacked > 0;  // many servers wait for it before they send the rest
    return false;
}

int tls_shake(net_tls_t *l, tip_socket_t *s) {
    uint32_t now = cyw_time_ms();
    if (l->stage == CONNECTS) {
        l->stage = WAITS;
        l->begun = now;
        s->hurries = true;
    }
    if (l->stage == WAITS) {
        if (!clock_now())
            return now - l->begun > TLS_TIME_MS ? NET_E_TIME : 0;
        if (work.owner)
            return 0;
        static uint8_t out[OUT_BYTES];
        l->stage = SHAKES;
        l->begun = now;
        l->peer.port = s->ends.to_port;
        work_begin(l, &l->peer, out, sizeof out);
    }
    if (shake(l, s)) {
        tls_client_remember(&work.client, &l->peer);
        tls_record_keys(&l->reader, &l->writer, &work.client.eng);
        work_end();
        s->hurries = false;  // the program's small records may share a segment
        l->stage = READY;
        return 1;
    }
    int e = work_failed();
    return e ? e : now - l->begun > TLS_HANDSHAKE_MS ? NET_E_TIMEOUT : 0;
}

bool tls_busy(const net_tls_t *l) {
    if (l->stage == WAITS)
        return clock_now() && !work.owner;
    return l->stage == SHAKES && (work.run ? !work.waits : l->more);
}

// ---- Received records ---------------------------------------------------------------------------

// Where the received byte with this count is, and how many follow it there. NULL = it is not here yet
static uint8_t *find(const net_tls_t *l, const tip_socket_t *s, uint32_t count, uint32_t *bytes) {
    uint32_t at = count - l->read;
    const tip_piece_t *p = s->rx;
    for (; p && at >= p->bytes; p = p->next)
        at -= p->bytes;
    if (!p)
        return NULL;
    *bytes = p->bytes - at;
    return tip_piece_data(p) + at;
}

static void look_at(net_tls_t *l, tls_found_t found, uint32_t from) {
    switch (found) {
    case TLS_TEXT:
        if (!l->open)
            l->text = from;
        l->open = true;
        l->text_end = l->in;
        break;
    case TLS_SURE: l->sure = l->open; break;
    case TLS_GOODBYE: l->peer_goodbye = true; break;
    case TLS_BROKEN: l->error = work_error(l->reader.error); break;
    case TLS_ASKS: l->asked = true; break;
    default: break;
    }
    if (!l->error && l->reader.work.text > TEXT_MAX)
        l->error = NET_E_TOO_BIG;
}

static bool send_alert(net_tls_t *l, tip_socket_t *s, int what);

#if TIP_RECORD
// After all that came was looked at. Memory for the rest of a record, as soon as the Pico has read everything before it
static void expect_rest(net_tls_t *l, tip_socket_t *s) {
    uint32_t left = tls_reader_left(&l->reader);
    if (left && after(l->read, l->start) >= 0) {
        tip_expect(s, l->in + left - l->read);
        l->expects = true;
    }
    if (tip_stalls(s))
        l->error = NET_E_TIMEOUT;
}

static void record_complete(net_tls_t *l, tip_socket_t *s) {
    if (l->expects) {
        tip_expect(s, l->in - l->read);  // it may still wait for memory that it does not need now
        tip_proved(s);
    }
    l->expects = false;
}

bool tls_starves(net_tls_t *l, const tip_socket_t *s) {
    bool before = l->starves;
    l->starves = tip_starves(s);
    if (!before)
        l->starves_at = tip.now;
    return l->starves && tip.now - l->starves_at >= STARVES_MS;
}
#else
static void expect_rest(net_tls_t *l, tip_socket_t *s) {}
static void record_complete(net_tls_t *l, tip_socket_t *s) {}
bool tls_starves(net_tls_t *l, const tip_socket_t *s) { return false; }
#endif

tls_took_t tls_take(net_tls_t *l, tip_socket_t *s, uint32_t place, uint8_t **text, uint32_t *bytes) {
    if (l->sure) {
        *text = find(l, s, l->text, bytes);
        *bytes = least(*bytes, l->text_end - l->text);
        l->text += *bytes;
        l->ends[place % NET_RX_PLACES] = l->text;
        l->open = l->sure = l->text != l->text_end;
        return TLS_PLACE;
    }
    uint32_t n;
    uint8_t *data = l->error || l->peer_goodbye ? NULL : find(l, s, l->in, &n);
    if (data) {
        uint32_t from = l->in, left = tls_reader_left(&l->reader);
        if (!left && !l->reader.have)
            l->start = from;
        tls_found_t found = tls_reader_take(&l->reader, data, &n, n);
        l->in += n;
        look_at(l, found, from);
        if (left && !tls_reader_left(&l->reader) && !l->error)
            record_complete(l, s);
        return TLS_PACKET;
    }
    if (l->asked)
        l->asked = !send_alert(l, s, TLS_NO_RENEGOTIATION);
    if (!l->error)
        expect_rest(l, s);
    return TLS_NOTHING;
}

static void read_to(net_tls_t *l, tip_socket_t *s, uint32_t to) {
    if (to != l->read && s->rx)  // a connection that broke has no half record any more
        tip_read(s, to - l->read);
    l->read = to;
}

void tls_read(net_tls_t *l, tip_socket_t *s, uint32_t place) {
    read_to(l, s, l->ends[place % NET_RX_PLACES]);
}

void tls_read_all(net_tls_t *l, tip_socket_t *s) {
    read_to(l, s, l->open ? l->text : l->in);
}

int tls_error(const net_tls_t *l) {
    return l->error;
}

bool tls_peer_goodbye(const net_tls_t *l) {
    return l->peer_goodbye;
}

// ---- Records to send ----------------------------------------------------------------------------

uint32_t tls_head(const net_tls_t *l) {
    return tls_before(&l->writer);
}

static void put(const tip_socket_t *s, uint32_t at, const uint8_t *from, uint32_t n) {
    for (uint32_t part; n; n -= part, from += part, at += part) {
        uint8_t *to = tip_ahead(s, at, &part);
        part = least(part, n);
        memcpy(to, from, part);
    }
}

uint32_t tls_written(net_tls_t *l, tip_socket_t *s, uint32_t bytes) {
    uint8_t head[TLS_BEFORE], tag[TLS_AFTER];
    uint32_t n, before = tls_head(l), around = before + sizeof tag;
    if (bytes < around)
        return 0;
    uint32_t text = *tip_ahead(s, before - 2, &n) << 8;  // net_tls_end() on the Pico has written this
    text |= *tip_ahead(s, before - 1, &n);
    if (text > bytes - around)
        return 0;
    tls_seal_begin(&l->writer, TLS_DATA, text, head);
    put(s, 0, head, before);
    for (uint32_t at = 0; at < text; at += n) {
        uint8_t *data = tip_ahead(s, before + at, &n);
        n = least(n, text - at);
        tls_seal_text(&l->writer, data, n);
    }
    tls_seal_end(&l->writer, tag);
    put(s, before + text, tag, sizeof tag);
    tip_written(s, around + text);
    return around + text;
}

static bool send_short(net_tls_t *l, tip_socket_t *s, int type, const void *text) {  // 2 bytes. False = not now
    uint8_t record[TLS_BEFORE + 2 + TLS_AFTER];
    size_t n = 2;
    if (s->inserted)
        return false;
    memcpy(record + TLS_BEFORE, text, n);
    const uint8_t *start = tls_seal(&l->writer, type, record + TLS_BEFORE, &n);
    return tip_insert(s, start, n);
}

static bool send_alert(net_tls_t *l, tip_socket_t *s, int what) {
    return send_short(l, s, TLS_ALERT, (uint8_t[2]){1, what});
}

bool tls_ping(net_tls_t *l, tip_socket_t *s, uint16_t text) {
    return send_short(l, s, TLS_DATA, &text);
}

bool tls_goodbye(net_tls_t *l, tip_socket_t *s) {
    if (!send_alert(l, s, TLS_CLOSE_NOTIFY))
        return false;
    tip_expect_over(s);  // others may get the memory now
    return true;
}
