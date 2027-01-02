// SPDX-License-Identifier: MIT
#include "dtls.h"
#include <string.h>
#include "monocypher.h"
#include "../hs/wire.h"

enum {
    PLAIN_HEAD = 13,    // of a record without keys: type, version, epoch 0, number, length
    MESSAGE_HEAD = 12,  // type and length as in TLS, then the number of the message and which part of it this is
    PART = DTLS_DATAGRAM - DTLS_AROUND - MESSAGE_HEAD,  // of a message, in one record
    ACK_ENTRY = 16,
    OLD_VERSION = 0xfefd,
    NOT_SENT = ~0ull,
};
enum { WARNING = 1, FATAL = 2, CLOSE_NOTIFY = 0 };

_Static_assert(HS_HELLO_MAX - 4 <= 2 * PART && PLAIN_HEAD <= DTLS_AROUND, "a message fits two records");

static uint32_t least(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

static void send_alert(dtls_t *d, int level, int what);

static void fail(dtls_t *d, int alert, hs_error_t error) {
    if (d->error)
        return;
    d->error = error;
    d->alert = alert;
    d->hs = NULL;
    if (alert)
        send_alert(d, FATAL, alert);
}

// ---- What we send beside messages ---------------------------------------------------------------

// The keys for what is no message of the handshake. NULL = nothing is encrypted yet
static dtls_keys_t *keys_now(dtls_t *d) {
    return d->writer.epoch ? &d->writer : d->spare_for == DTLS_SPARE_FLIGHT ? &d->spare : NULL;
}

static uint8_t *put_plain(dtls_t *d, uint8_t *to, int type, uint32_t bytes) {  // returns where the text goes
    writer_t w = {to, to + PLAIN_HEAD, false};
    put_number(&w, type, 1);
    put_number(&w, OLD_VERSION, 2);
    put_number(&w, 0, 4);  // the epoch, and the high part of the number
    put_number(&w, d->writer.k.number++, 4);
    put_number(&w, bytes, 2);
    return w.at;
}

static void send_alert(dtls_t *d, int level, int what) {
    dtls_keys_t *k = keys_now(d);
    uint32_t size = (k ? DTLS_AROUND : PLAIN_HEAD) + 2;
    uint8_t *to = d->out->room(d->to, size);
    if (!to)  // it is not sent again either: the server finds out by itself
        return;
    uint8_t *text = k ? to + DTLS_BEFORE : put_plain(d, to, DTLS_ALERT, 2);
    text[0] = level, text[1] = what;
    if (k)
        dtls_seal(k, DTLS_ALERT, text, 2);
    d->out->go(d->to, size);
}

static void add_ack(dtls_t *d, uint64_t record) {
    if (d->ack_count == DTLS_ACKS)  // the oldest one goes: the server sends it once more
        memmove(d->acks, d->acks + 1, --d->ack_count * sizeof *d->acks);
    d->acks[d->ack_count++] = record;
}

// Names the records whose messages we have, so that the server sends only the others again (RFC 9147, 7)
static void send_ack(dtls_t *d) {
    dtls_keys_t *k = keys_now(d);
    uint32_t bytes = 2 + ACK_ENTRY * d->ack_count;
    d->ack_due = d->ack_waits = false;
    if (!k || !d->ack_count)
        return;
    uint8_t *to = d->out->room(d->to, DTLS_AROUND + bytes);
    if (!to) {
        d->ack_due = true;
        return;
    }
    writer_t w = {to + DTLS_BEFORE, to + DTLS_BEFORE + bytes, false};
    put_number(&w, bytes - 2, 2);
    for (uint32_t i = 0; i < d->ack_count; i++) {
        put_number(&w, 0, 4);
        put_number(&w, d->acks[i] >> 48, 4);
        put_number(&w, d->acks[i] >> 32 & 0xffff, 4);
        put_number(&w, d->acks[i], 4);
    }
    dtls_seal(k, DTLS_ACK, to + DTLS_BEFORE, bytes);
    d->out->go(d->to, DTLS_AROUND + bytes);
    if (d->hs) {  // until the rest has come
        d->ack_waits = true;
        d->ack_ms = d->ms;
        d->ack_wait_ms = DTLS_FIRST_MS;
    } else
        d->ack_count = 0;
}

// ---- Our messages -------------------------------------------------------------------------------
// They stay until the server has confirmed them: with its next message in the handshake, with an ACK after it

// A part that still has to go: its message, and which bytes of its body. False = there is none with this number
static bool part_of(const dtls_t *d, uint32_t part, const dtls_message_t **m, uint32_t *from, uint32_t *bytes) {
    if (part / 2 >= d->count || d->acked >> part & 1)
        return false;
    *m = &d->messages[part / 2];
    uint32_t body = (*m)->bytes - 4;
    *from = part % 2 * PART;
    if (*from && body <= PART)
        return false;
    *bytes = least(body - *from, PART);
    return true;
}

static uint32_t part_size(const dtls_t *d, uint32_t part) {  // of its record. 0 = there is none
    const dtls_message_t *m;
    uint32_t from, bytes;
    if (!part_of(d, part, &m, &from, &bytes))
        return 0;
    return (m->level == HS_PLAIN ? PLAIN_HEAD : DTLS_AROUND) + MESSAGE_HEAD + bytes;
}

static void put_part(dtls_t *d, uint32_t part, uint8_t *to) {
    const dtls_message_t *m;
    uint32_t from, bytes;
    part_of(d, part, &m, &from, &bytes);
    bool plain = m->level == HS_PLAIN;
    uint8_t *text = plain ? put_plain(d, to, DTLS_HANDSHAKE, MESSAGE_HEAD + bytes) : to + DTLS_BEFORE;
    writer_t w = {text, text + MESSAGE_HEAD + bytes, false};
    put_bytes(&w, m->data, 4);
    put_number(&w, m->number, 2);
    put_number(&w, from, 3);
    put_number(&w, bytes, 3);
    put_bytes(&w, m->data + 4 + from, bytes);
    if (plain)  // the server answers it with a message, never with an ACK
        return;
    dtls_keys_t *k = m->level == HS_HANDSHAKE ? &d->spare : &d->writer;
    d->sent[part][1] = d->sent[part][0];
    d->sent[part][0] = (uint64_t)k->epoch << 48 | dtls_seal(k, DTLS_HANDSHAKE, text, MESSAGE_HEAD + bytes);
}

static void send_flight(dtls_t *d) {
    for (uint32_t part = 0, end = 0; part < DTLS_PARTS; part = end) {
        uint32_t size = 0;  // of a datagram with as many records as fit
        for (; end < DTLS_PARTS && (!size || size + part_size(d, end) <= DTLS_DATAGRAM); end++)
            size += part_size(d, end);
        if (!size)
            break;
        uint8_t *to = d->out->room(d->to, size);
        if (!to)
            return;
        for (; part < end; part++) {
            if (part_size(d, part))
                put_part(d, part, to);
            to += part_size(d, part);
        }
        d->out->go(d->to, size);
    }
    d->due = false;
    d->sent_ms = d->ms;
}

static void drop_flight(dtls_t *d) {
    d->count = d->acked = d->small_used = 0;
    d->due = false;
    if (!d->hs && d->spare_for == DTLS_SPARE_FLIGHT) {  // the keys of the handshake have sent their last record
        crypto_wipe(&d->spare, sizeof d->spare);
        d->spare_for = DTLS_SPARE_NONE;
        aead_forget();
    }
}

static void keep(void *to, hs_level_t level, const uint8_t *message, uint32_t bytes) {
    dtls_t *d = to;
    if (d->error)
        return;
    if (d->count == DTLS_MESSAGES)
        return fail(d, INTERNAL_ERROR, HS_PROTOCOL);
    if (!d->hs || message != d->hs->hello) {  // a ClientHello stays where it is
        if (bytes > sizeof d->small - d->small_used)
            return fail(d, INTERNAL_ERROR, HS_PROTOCOL);
        message = memcpy(d->small + d->small_used, message, bytes);
        d->small_used += bytes;
    }
    if (!d->count) {
        d->heard_ms = d->ms;
        d->wait_ms = DTLS_FIRST_MS;
    }
    memset(d->sent[2 * d->count], 0xff, 2 * sizeof d->sent[0]);
    d->messages[d->count++] = (dtls_message_t){message, bytes, d->out_number++, level};
    d->due = true;
    if (d->hs)  // in the handshake our message tells what has come
        d->ack_count = d->ack_due = d->ack_waits = 0;
}

static void secret(void *to, hs_level_t level, bool ours, uint16_t suite, const uint8_t *secret) {
    dtls_t *d = to;
    if (d->error)
        return;
    if (!ours) {
        uint32_t epoch = level == HS_HANDSHAKE ? 2 : d->reader.epoch < 3 ? 3 : d->reader.epoch + 1u;
        if (epoch > 0xffff)
            return fail(d, INTERNAL_ERROR, HS_PROTOCOL);
        if (epoch > 3)
            d->before = d->reader;
        dtls_keys(&d->reader, epoch, suite, secret);
    } else if (level == HS_HANDSHAKE) {
        dtls_keys(&d->spare, 2, suite, secret);
        d->spare_for = DTLS_SPARE_FLIGHT;
    } else if (d->writer.epoch < 3)
        dtls_keys(&d->writer, 3, suite, secret);
    else if (d->spare_for != DTLS_SPARE_NONE || d->writer.epoch == 0xffff)
        fail(d, INTERNAL_ERROR, HS_PROTOCOL);  // new keys once more, before the server has confirmed our last ones
    else {
        dtls_keys(&d->spare, d->writer.epoch + 1, suite, secret);
        d->spare_for = DTLS_SPARE_NEXT;
    }
}

static const hs_carrier_t carrier = {keep, secret};

// ---- What comes ---------------------------------------------------------------------------------

static void take_ack(dtls_t *d, const uint8_t *text, uint32_t bytes) {
    reader_t r = {text, text + bytes, false}, list = read_list(&r, 2);
    if (!read_all(&r) || read_left(&list) % ACK_ENTRY)
        return fail(d, DECODE_ERROR, HS_PROTOCOL);
    while (read_left(&list)) {
        uint64_t epoch = (uint64_t)read_number(&list, 4) << 32, number;
        epoch |= read_number(&list, 4);
        number = (uint64_t)read_number(&list, 4) << 32;
        number |= read_number(&list, 4);
        if ((epoch | number >> 32) > 0xffff)
            continue;
        for (uint32_t part = 0; part < 2u * d->count; part++)
            if (d->sent[part][0] == (epoch << 48 | number) || d->sent[part][1] == (epoch << 48 | number))
                d->acked |= 1 << part;
    }
    if (!d->count)
        return;
    for (uint32_t part = 0; part < DTLS_PARTS; part++)
        if (part_size(d, part))
            return;
    if (d->spare_for == DTLS_SPARE_NEXT) {  // the server has our KeyUpdate: from now on the new keys
        d->writer = d->spare;
        crypto_wipe(&d->spare, sizeof d->spare);
        d->spare_for = DTLS_SPARE_NONE;
        aead_forget();
    }
    drop_flight(d);
}

static void feed(dtls_t *d, hs_level_t level, const uint8_t *data, uint32_t bytes) {
    hs_t *h = d->hs;
    hs_fault_t fault;
    if (h) {
        hs_take(h, &d->later, level, data, bytes);
        fault = h->fault;
        if (h->done && !fault.alert && !d->error) {
            d->done = true;
            d->hs = NULL;
        }
    } else {
        later_take(&d->later, d->began + (d->ms - d->began_ms) / 1000, data, bytes);
        fault = d->later.fault;
    }
    if (fault.alert)
        fail(d, fault.alert, fault.error);
}

// The messages of a record, whole or in parts. They go to the handshake in their order and are not kept: what comes too
// early is left out of the ACK, and the server sends it again
static void take_messages(dtls_t *d, hs_level_t level, const uint8_t *text, uint32_t bytes, const uint64_t *record) {
    reader_t r = {text, text + bytes, false};
    bool known = true, before = false, forward = false;
    while (read_left(&r) && !d->error) {
        uint32_t type = read_number(&r, 1), size = read_number(&r, 3), number = read_number(&r, 2);
        uint32_t from = read_number(&r, 3), part = read_number(&r, 3);
        const uint8_t *body = read_bytes(&r, part);
        bool fits = body && from <= size && part <= size - from;
        if (fits && number != d->in_number) {
            if ((uint16_t)(number - d->in_number) < 0x8000)
                known = false;
            else
                before = true;
            continue;
        }
        if (!fits || (d->in_begun && (type != d->in_type || size != d->in_size))) {
            if (record)  // without keys anybody can have sent it
                fail(d, DECODE_ERROR, HS_PROTOCOL);
            return;
        }
        if (from > d->in_have || (from && !d->in_begun)) {
            known = false;
            continue;
        }
        if (!d->in_begun) {
            // The server goes on, so it has our last messages. After the handshake that is true for our Finished only
            if (d->hs || d->spare_for == DTLS_SPARE_FLIGHT)
                drop_flight(d);
            d->in_begun = forward = true;
            d->in_type = type;
            d->in_size = size;
            d->in_have = 0;
            feed(d, level, (uint8_t[4]){type, size >> 16, size >> 8, size}, 4);
        }
        if (from + part > d->in_have) {
            forward = true;
            feed(d, level, body + d->in_have - from, from + part - d->in_have);
            d->in_have = from + part;
        } else if (size)
            before = true;
        if (d->in_have == d->in_size) {
            d->in_begun = false;
            d->in_number++;
        }
    }
    if (d->error)
        return;
    if (forward)
        d->heard_ms = d->ms;
    if (d->count && (d->hs || d->spare_for == DTLS_SPARE_FLIGHT)) {  // in the handshake our messages are the answer
        if (before && d->ms - d->sent_ms >= d->wait_ms / 4)
            d->due = true;  // the server repeats itself: ours got lost
        return;
    }
    if (record && known)
        add_ack(d, *record);
    if (!known || before)
        d->ack_due = true;
    else if (forward) {  // in the handshake more should follow. After it one ACK serves all that comes in a row
        d->ack_waits = true;
        d->ack_ms = d->ms;
        d->ack_wait_ms = d->hs ? DTLS_ACK_MS : DTLS_ACK_SOON_MS;
    }
}

static void take_alert(dtls_t *d, const uint8_t *text, uint32_t bytes) {
    if (bytes != 2)
        return fail(d, DECODE_ERROR, HS_PROTOCOL);
    if (text[1] == CLOSE_NOTIFY) {
        d->peer_goodbye = true;
        return;
    }
    d->error = HS_PROTOCOL;
    d->alert = text[1];
    d->theirs = true;
    d->hs = NULL;
}

// A record without keys at the begin of these bytes. Returns its length, 0 = there is none
static uint32_t take_plain(dtls_t *d, const uint8_t *data, uint32_t bytes) {
    reader_t r = {data, data + bytes, false};
    uint32_t type = read_number(&r, 1), version = read_number(&r, 2), epoch = read_number(&r, 2);
    read_bytes(&r, 6);
    reader_t text = read_list(&r, 2);
    if (r.bad || version >> 8 != OLD_VERSION >> 8)
        return 0;
    // Only the answer to our ClientHello comes like this. With keys nobody can tell us anything without them
    if (epoch || d->reader.epoch || !d->hs)
        return r.at - data;
    if (type == DTLS_HANDSHAKE)
        take_messages(d, HS_PLAIN, text.at, read_left(&text), NULL);
    else if (type == DTLS_ALERT && read_left(&text) == 2 && text.at[0] == FATAL)
        take_alert(d, text.at, 2);  // "no version in common": better than to wait 15 s
    return r.at - data;
}

void dtls_take(dtls_t *d, uint8_t *datagram, uint32_t bytes, uint32_t ms, uint8_t **text, uint32_t *text_bytes) {
    d->ms = ms;
    *text = NULL;
    for (uint32_t n; bytes && !d->error && !d->peer_goodbye; datagram += n, bytes -= n) {
        dtls_record_t r = {0};
        dtls_keys_t *k = &d->reader;
        hs_level_t level = k->epoch == 2 ? HS_HANDSHAKE : HS_APPLICATION;
        bool plain = datagram[0] >= DTLS_ALERT && datagram[0] <= DTLS_ACK;
        n = plain ? take_plain(d, datagram, bytes) : dtls_open(k, datagram, bytes, &r);
        if (!n)
            break;
        if (!plain && d->before.epoch) {
            if (r.type)  // the server has our ACK
                crypto_wipe(&d->before, sizeof d->before);
            else  // with another epoch the record is still as it came
                dtls_open(k = &d->before, datagram, bytes, &r);
        }
        uint64_t record = (uint64_t)k->epoch << 48 | r.number;
        switch (r.type) {
        case DTLS_HANDSHAKE: take_messages(d, level, r.text, r.bytes, &record); break;
        case DTLS_ALERT: take_alert(d, r.text, r.bytes); break;
        case DTLS_ACK: take_ack(d, r.text, r.bytes); break;
        case DTLS_DATA:
            if (k->epoch < 3)  // with the keys of the handshake, whose server has proved nothing yet
                fail(d, UNEXPECTED_MESSAGE, HS_PROTOCOL);
            else if (*text)
                d->dropped++;
            else
                *text = r.text, *text_bytes = r.bytes;
            break;
        case 0: break;
        default: fail(d, UNEXPECTED_MESSAGE, HS_PROTOCOL);
        }
    }
    if (d->error)
        return;
    if (d->due)
        send_flight(d);
    if (d->ack_due)
        send_ack(d);
}

void dtls_round(dtls_t *d, uint32_t ms) {
    d->ms = ms;
    if (d->error)
        return;
    if ((d->hs || d->count) && ms - d->heard_ms >= DTLS_SILENT_MS)
        return fail(d, 0, HS_SILENT);
    if (d->count && !d->due && ms - d->sent_ms >= d->wait_ms) {
        d->wait_ms *= 2;
        d->due = true;
    }
    if (d->due)
        send_flight(d);
    if (d->ack_due || (d->ack_waits && ms - d->ack_ms >= d->ack_wait_ms))
        send_ack(d);
}

void dtls_begin(dtls_t *d, const dtls_setup_t *s, uint32_t ms) {
    memset(d, 0, sizeof *d);
    d->out = s->out;
    d->to = s->to;
    d->hs = s->hs;
    d->ms = d->began_ms = d->heard_ms = ms;
    d->began = s->now;
    hs_start(s->hs, &(hs_setup_t){&carrier, d, s->peer, false, 0, s->now, s->find_root, s->decide, s->random});
    if (s->hs->fault.alert)
        fail(d, s->hs->fault.alert, s->hs->fault.error);
    else
        send_flight(d);
}

void dtls_seal_text(dtls_t *d, uint8_t *text, uint32_t bytes) {
    dtls_seal(&d->writer, DTLS_DATA, text, bytes);
}

void dtls_goodbye(dtls_t *d) {
    if (d->done && !d->error)
        send_alert(d, WARNING, CLOSE_NOTIFY);
}

void dtls_wipe(dtls_t *d) {
    crypto_wipe(d, sizeof *d);
    aead_forget();
}
