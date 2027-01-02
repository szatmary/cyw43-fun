// SPDX-License-Identifier: MIT
#include "tls_tight.h"
#include <string.h>
#include "../base/side.h"
#include "../tls/tls_record.h"
#include "clock.h"
#include "loop.h"
#include "monocypher.h"
#include "tls_work.h"

enum {
    OUT_BYTES = TLS_BEFORE + 1024 + TLS_AFTER,  // for what BearSSL sends in a handshake
    SEALED_MAX = 96,  // text of a record with a message of our handshake. Finished has up to 52 bytes
    // Text of a received record. It stays in its packets until its end tells that it is genuine. Without tip_expect() nobody
    // keeps memory for the whole of it
    TEXT_MAX = TIP_RECORD ? TLS_RECORD_MAX : 4096,
    AFTER_TEXT = 8,  // TLS 1.3 has the type of a record after its text, and then zeros. This is where AES of TLS 1.2 has a number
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
    bool needs_room;        // our handshake has a message and waits for room to send it
    int error;
    uint32_t begun;
    uint16_t least;         // the oldest version that the program allows
    tls_peer_t peer;
    tip_socket_t *socket;   // from the handshake on
    tls_reader_t reader;
    tls_writer_t writer;
    later_t later;          // TLS 1.3: for new keys and tickets
    uint8_t level;          // hs_level_t of what comes in
    uint8_t flights;        // messages of our handshake that were sent
    // Counts of received bytes: up to here the reader has them, and up to here their packets were given back
    uint32_t in, read;
    uint32_t start;           // of the last record that the reader has seen
    bool expects;             // it has asked for memory for this one
    bool starves;             // since then
    uint32_t starves_at;
    // The text of the last record that nobody has used yet: for the Pico, or a message for the handshake. It is genuine if
    // `sure`, and then `kind` is the type of its record
    uint32_t text, text_end;
    bool open, sure;          // open: there is some
    uint8_t kind;
    uint32_t ends[NET_RX_PLACES];  // of each place
};
// One for each socket: what a connection needs after its handshake are its keys and these counts. How many of them can get a
// record of 16 KB at the same time is a question of the pool, see tip_records()
static net_tls_t links[CYW_NET_SOCKETS];
_Static_assert(sizeof links[0].peer.name >= CYW_NET_NAME, "");
_Static_assert(NET_TLS_AROUND >= TLS_BEFORE + AEAD_TAG && NET_TLS_AROUND >= 5 + TLS_AFTER, "the two kinds of records");
_Static_assert(TIP_INSERT >= TLS_BEFORE + 2 + AEAD_TAG && TIP_INSERT >= 5 + 5 + TLS_AFTER, "an alert, and new keys with TLS 1.3");
// Else a socket could wait for room with the rest of a block that is too small for a record
_Static_assert(!TIP_RECORD || TIP_RECORD_MOST >= 5 + TEXT_MAX + AFTER_TEXT + AEAD_TAG, "");
_Static_assert(TIP_SHARE_PARTS > 1, "");
_Static_assert(!TIP_RECORD || TIP_SHARE_PACKETS > 1, "the header can be in two segments, and only then we ask for memory");

net_tls_t *tls_open(uint32_t socket, const char *name, uint32_t trust) {
    net_tls_t *l = &links[socket];
    l->peer.socket = socket;
    l->least = TLS_1_2;
    l->peer.trust = trust;
    memcpy(l->peer.name, name, CYW_NET_NAME - 1);
    return l;
}

void tls_asks(net_tls_t *l, bool on) {
    l->peer.decides = on;
}

bool tls_least(net_tls_t *l, uint32_t version) {
    if (version != TLS_1_2 && version != TLS_1_3)
        return false;
    l->least = version;
    return true;
}

void tls_close(net_tls_t *l) {
    if (work.owner == l)
        work_end();
    crypto_wipe(l, sizeof *l);
    aead_forget();
}

void tls_again(net_tls_t *l) {
    tls_peer_t peer = l->peer;
    uint32_t least = l->least;
    tls_close(l);
    l->peer = peer;
    l->least = least;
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
    const tls_reader_t *r = &l->reader;
    if (r->gave) {
        if (!l->open)
            l->text = from;
        l->open = true;
        l->text_end = l->in;
    }
    switch (found) {
    case TLS_SURE:
        if (r->content > TEXT_MAX)
            l->error = NET_E_TOO_BIG;
        else if (r->type == TLS_DATA && (l->stage != READY || later_inside(&l->later)))
            l->error = work_error(UNEXPECTED_MESSAGE);
        if (l->error)
            break;
        if (l->open)
            l->text_end = l->text + r->content;  // TLS 1.3: its type and zeros follow
        l->sure = l->open = l->open && r->content;
        l->kind = r->type;
        break;
    case TLS_GOODBYE:
        if (l->stage == READY)
            l->peer_goodbye = true;
        else
            l->error = NET_E_PROTOCOL;  // anybody can send it now: there never was a connection
        break;
    case TLS_BROKEN: l->error = work_error(r->error); break;
    case TLS_ASKS: l->asked = true; break;
    default: break;
    }
    if (found != TLS_SURE && found != TLS_BROKEN && !tls_reader_left(r))
        l->open = false;  // a record that was for nobody but the reader
    if (!l->error && r->work.text > TEXT_MAX + (r->form == TLS_13 ? AFTER_TEXT : 0))
        l->error = NET_E_TOO_BIG;
}

static bool send_alert(net_tls_t *l, tip_socket_t *s, int level, int what);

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

// One more piece of what came goes through the reader, which can take 4 ms. False = there is none
static bool read_packet(net_tls_t *l, tip_socket_t *s) {
    uint32_t n;
    uint8_t *data = l->error || l->peer_goodbye ? NULL : find(l, s, l->in, &n);
    if (!data)
        return false;
    uint32_t from = l->in, left = tls_reader_left(&l->reader);
    if (!left && !l->reader.have)
        l->start = from;
    tls_found_t found = tls_reader_take(&l->reader, data, &n, n);
    l->in += n;
    look_at(l, found, from);
    if (left && !tls_reader_left(&l->reader) && !l->error)
        record_complete(l, s);
    return true;
}

static void read_to(net_tls_t *l, tip_socket_t *s, uint32_t to);

// ---- Our handshake ------------------------------------------------------------------------------
// The messages go to ../tls/hs and come from it on the stack of tls_work.c. What it sends waits there for room

static void put(net_tls_t *l, const uint8_t *data, uint32_t n) {
    while (n) {
        uint32_t room = n;
        uint8_t *to = tip_space(l->socket, &room);
        if (!to) {
            l->needs_room = true;
            side_wait();
            l->needs_room = false;
            continue;
        }
        room = least(room, n);
        memcpy(to, data, room);
        tip_written(l->socket, room);
        data += room;
        n -= room;
    }
}

static void carry_message(void *to, hs_level_t level, const uint8_t *message, uint32_t bytes) {
    static const uint8_t change[] = {TLS_CHANGE, 3, 3, 0, 1, 1};
    net_tls_t *l = to;
    uint8_t record[TLS_BEFORE + SEALED_MAX + TLS_AFTER];
    if (level == HS_APPLICATION) {  // the answer to new keys. take_later() has seen to it that there is room
        uint32_t n = bytes;
        memcpy(record + TLS_BEFORE, message, n);
        const uint8_t *start = tls_seal(&l->writer, TLS_HANDSHAKE, record + TLS_BEFORE, &n);
        tip_insert(l->socket, start, n);
        return;
    }
    // Before our second message a ChangeCipherSpec that means nothing, so that boxes on the way take this for TLS 1.2
    // (RFC 8446, D.4). The first record says an old version for the same reason
    if (l->flights++ == 1)
        put(l, change, sizeof change);
    if (l->writer.form == TLS_PLAIN) {
        put(l, (uint8_t[]){TLS_HANDSHAKE, 3, l->flights == 1 ? 1 : 3, bytes >> 8, bytes}, 5);
        put(l, message, bytes);
        return;
    }
    for (uint32_t n; bytes; message += n, bytes -= n) {
        uint32_t all = n = least(bytes, SEALED_MAX);
        memcpy(record + TLS_BEFORE, message, n);
        const uint8_t *start = tls_seal(&l->writer, TLS_HANDSHAKE, record + TLS_BEFORE, &all);
        put(l, start, all);
    }
}

static void carry_secret(void *to, hs_level_t level, bool ours, uint16_t suite, const uint8_t *secret) {
    net_tls_t *l = to;
    tls_keys_t k = {.aes_bytes = suite == CHACHA20_POLY1305 ? 0 : suite_key_bytes(suite)};
    traffic_keys(suite, secret, k.key, k.iv);
    if (ours)
        l->writer = (tls_writer_t){k, TLS_13};
    else {
        l->reader.keys = k;
        l->reader.form = TLS_13;
        l->level = level;
    }
    aead_forget();  // keys have changed in their place
    crypto_wipe(&k, sizeof k);
}

static const hs_carrier_t carrier = {carry_message, carry_secret};

// The record that is complete was read before its message changes the keys, so it has the level of then
static void feed(void *with) {
    net_tls_t *l = with;
    hs_level_t level = l->level;
    for (uint32_t n; l->text != l->text_end && !work.hs.fault.alert; l->text += n) {
        const uint8_t *data = find(l, l->socket, l->text, &n);
        n = least(n, l->text_end - l->text);
        hs_take(&work.hs, &l->later, level, data, n);
    }
}

static void record_used(net_tls_t *l) {
    l->open = l->sure = false;
    read_to(l, l->socket, l->in);
}

static bool shake_ours(net_tls_t *l, tip_socket_t *s) {  // true = done
    uint32_t start = cyw_time_us();
    for (;;) {
        l->more = cyw_time_us() - start > SIDE_SLICE_US;
        if (l->more || l->error || (work.run && work_round()))
            return false;
        if (work.hs.fault.alert) {
            send_alert(l, s, 2, work.hs.fault.alert);  // if it fits. The connection is over anyway
            return false;
        }
        if (l->sure && l->text != l->text_end && l->kind == TLS_HANDSHAKE)
            work_run(feed, l);
        else if (l->sure)
            record_used(l);  // also a ChangeCipherSpec, which means nothing
        else if (work.hs.done)
            return true;
        else if (!read_packet(l, s))
            break;
    }
    s->ack_now |= s->unacked > 0;  // many servers wait for it before they send the rest
    expect_rest(l, s);
    return false;
}

// TLS 1.3, after the handshake: new keys, or a ticket for the next connection. On the stack of the main loop
static void take_later(net_tls_t *l, tip_socket_t *s) {
    for (uint32_t n; l->text != l->text_end && !l->later.fault.alert; l->text += n) {
        const uint8_t *data = find(l, s, l->text, &n);
        n = least(n, l->text_end - l->text);
        later_take(&l->later, clock_now(), data, n);
    }
    l->open = l->sure = false;
    if (l->later.fault.alert)
        l->error = work_error(l->later.fault.alert);
}

// ---- The handshake of BearSSL -------------------------------------------------------------------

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
    work_engine_moved(true, n);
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
    work_engine_moved(false, n);
    return true;
}

static bool shake_engine(net_tls_t *l, tip_socket_t *s) {  // true = done
    uint32_t start = cyw_time_us();
    for (;;) {
        l->more = cyw_time_us() - start > SIDE_SLICE_US;
        if (l->more || work_round())
            return false;
        if (br_ssl_engine_current_state(&work.client.eng) & BR_SSL_SENDAPP) {
            tls_client_remember(&work.client, &l->peer);
            tls_client_keys(&l->reader, &l->writer, &work.client);
            return true;
        }
        if (!shake_send(s) && !shake_take(s))
            break;
    }
    s->ack_now |= s->unacked > 0;  // many servers wait for it before they send the rest
    return false;
}

// ---- Handshake ----------------------------------------------------------------------------------

int tls_shake(net_tls_t *l, tip_socket_t *s) {
    uint32_t now = cyw_time_ms();
    bool ours = l->least > TLS_1_2;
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
        l->socket = s;
        l->reader.shaking = true;
        work_begin(l, &l->peer);
        if (ours)
            work_hs(&carrier, l);
        else
            work_engine(out, sizeof out);
    }
    if (ours ? shake_ours(l, s) : shake_engine(l, s)) {
        work_end();
        l->reader.shaking = false;
        s->hurries = false;  // the program's small records may share a segment
        l->stage = READY;
        return 1;
    }
    int e = l->error ? l->error : ours ? work_hs_failed() : work_engine_failed();
    return e ? e : now - l->begun > TLS_HANDSHAKE_MS ? NET_E_TIMEOUT : 0;
}

bool tls_busy(const net_tls_t *l) {
    if (l->stage == WAITS)
        return clock_now() && !work.owner;
    return l->stage == SHAKES && (work.run ? !work.waits && !l->needs_room : l->more);
}

// ---- Received text ------------------------------------------------------------------------------

tls_took_t tls_take(net_tls_t *l, tip_socket_t *s, uint32_t place, uint8_t **text, uint32_t *bytes) {
    if (l->sure && l->kind == TLS_DATA) {
        *text = find(l, s, l->text, bytes);
        *bytes = least(*bytes, l->text_end - l->text);
        l->text += *bytes;
        l->ends[place % NET_RX_PLACES] = l->text;
        l->open = l->sure = l->text != l->text_end;
        return TLS_PLACE;
    }
    if (l->sure) {
        if (s->inserted)
            return TLS_NOTHING;  // the answer to new keys will need that room
        take_later(l, s);
        return TLS_PACKET;
    }
    if (read_packet(l, s))
        return TLS_PACKET;
    if (l->asked)
        l->asked = !send_alert(l, s, 1, TLS_NO_RENEGOTIATION);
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
    return tls_before(&l->writer) | tls_after(&l->writer) << 8;
}

static void put_ahead(const tip_socket_t *s, uint32_t at, const uint8_t *from, uint32_t n) {
    for (uint32_t part; n; n -= part, from += part, at += part) {
        uint8_t *to = tip_ahead(s, at, &part);
        part = least(part, n);
        memcpy(to, from, part);
    }
}

uint32_t tls_written(net_tls_t *l, tip_socket_t *s, uint32_t bytes) {
    uint8_t head[TLS_BEFORE], tail[TLS_AFTER];
    uint32_t n, before = tls_before(&l->writer), after = tls_after(&l->writer), around = before + after;
    if (bytes < around)
        return 0;
    uint32_t text = *tip_ahead(s, before - 2, &n) << 8;  // net_tls_end() on the Pico has written this
    text |= *tip_ahead(s, before - 1, &n);
    if (text > bytes - around)
        return 0;
    tls_seal_begin(&l->writer, TLS_DATA, text, head);
    put_ahead(s, 0, head, before);
    for (uint32_t at = 0; at < text; at += n) {
        uint8_t *data = tip_ahead(s, before + at, &n);
        n = least(n, text - at);
        tls_seal_text(&l->writer, data, n);
    }
    tls_seal_end(&l->writer, tail);
    put_ahead(s, before + text, tail, after);
    tip_written(s, around + text);
    return around + text;
}

static bool send_short(net_tls_t *l, tip_socket_t *s, int type, const void *text) {  // 2 bytes. False = not now
    uint8_t record[TLS_BEFORE + 2 + TLS_AFTER];
    uint32_t n = 2;
    if (s->inserted)
        return false;
    memcpy(record + TLS_BEFORE, text, n);
    const uint8_t *start = tls_seal(&l->writer, type, record + TLS_BEFORE, &n);
    return tip_insert(s, start, n);
}

static bool send_alert(net_tls_t *l, tip_socket_t *s, int level, int what) {
    return send_short(l, s, TLS_ALERT, (uint8_t[2]){level, what});
}

bool tls_ping(net_tls_t *l, tip_socket_t *s, uint16_t text) {
    return send_short(l, s, TLS_DATA, &text);
}

bool tls_goodbye(net_tls_t *l, tip_socket_t *s) {
    if (!send_alert(l, s, 1, TLS_CLOSE_NOTIFY))
        return false;
    tip_expect_over(s);  // others may get the memory now
    return true;
}
